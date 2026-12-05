use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use fleetcontrol_shared::{truncate_utf8, TaskStatus};
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::Command;
use tokio::task::JoinHandle;
use tokio::time::timeout;

use crate::config::AgentConfig;
use crate::security::{validate_executable, validate_working_dir};

#[derive(Debug)]
pub struct BatExecution {
    pub status: TaskStatus,
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
    pub error: Option<String>,
}

pub async fn run_bat(
    config: &AgentConfig,
    path: &str,
    working_dir: Option<&str>,
    arguments: &[String],
    timeout_sec: u64,
) -> BatExecution {
    let started_at = Utc::now();
    match run_bat_inner(config, path, working_dir, arguments, timeout_sec).await {
        Ok(mut execution) => {
            execution.started_at = started_at;
            execution.finished_at = Utc::now();
            execution
        }
        Err(error) => BatExecution {
            status: TaskStatus::Failed,
            exit_code: None,
            stdout: String::new(),
            stderr: String::new(),
            started_at,
            finished_at: Utc::now(),
            error: Some(error.to_string()),
        },
    }
}

async fn run_bat_inner(
    config: &AgentConfig,
    path: &str,
    working_dir: Option<&str>,
    arguments: &[String],
    timeout_sec: u64,
) -> Result<BatExecution> {
    let executable = validate_executable(config, path)?;
    let extension = executable
        .extension()
        .and_then(|extension| extension.to_str())
        .map(|extension| extension.to_ascii_lowercase())
        .unwrap_or_default();
    let script = matches!(extension.as_str(), "bat" | "cmd");
    if !script && !(config.execution.allow_executables && extension == "exe") {
        anyhow::bail!(
            "only .bat/.cmd files may be launched unless execution.allow_executables is enabled"
        );
    }
    let working_dir = match working_dir.filter(|value| !value.trim().is_empty()) {
        Some(dir) => Some(validate_working_dir(dir)?),
        None => executable.parent().map(|parent| parent.to_path_buf()),
    };
    let timeout_sec = if timeout_sec == 0 {
        config.execution.default_timeout_sec
    } else {
        timeout_sec
    }
    .min(config.execution.max_timeout_sec);

    let mut command = Command::new("cmd.exe");
    configure_cmd_invocation(&mut command, &executable, arguments)?;
    if let Some(dir) = working_dir {
        command.current_dir(dir);
    }
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command.kill_on_drop(true);
    #[cfg(windows)]
    if config.execution.create_no_window {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(CREATE_NO_WINDOW);
    }

    let mut child = command.spawn()?;
    let child_pid = child.id();
    let started_at = Utc::now();
    let stdout_task = child.stdout.take().map(|stdout| {
        tokio::spawn(capture_stream_limited(
            stdout,
            config.execution.max_output_bytes,
        ))
    });
    let stderr_task = child.stderr.take().map(|stderr| {
        tokio::spawn(capture_stream_limited(
            stderr,
            config.execution.max_output_bytes,
        ))
    });
    let wait_process = child.wait();
    tokio::pin!(wait_process);
    let mut timed_out = false;
    let wait_result = match timeout(Duration::from_secs(timeout_sec), wait_process.as_mut()).await {
        Ok(result) => Some(result),
        Err(_) => {
            timed_out = true;
            if let Some(pid) = child_pid {
                kill_process_tree(pid);
                timeout(Duration::from_secs(5), wait_process.as_mut())
                    .await
                    .ok()
            } else {
                None
            }
        }
    };

    let stdout_capture = finish_capture(stdout_task).await;
    let stderr_capture = finish_capture(stderr_task).await;
    let (stdout, stdout_truncated) =
        decode_capture(stdout_capture, config.execution.max_output_bytes);
    let (stderr, stderr_truncated) =
        decode_capture(stderr_capture, config.execution.max_output_bytes);
    let mut stderr = stderr;
    if stdout_truncated || stderr_truncated {
        if !stderr.is_empty() {
            stderr.push('\n');
        }
        stderr.push_str("[output truncated]");
    }

    if timed_out {
        return Ok(BatExecution {
            status: TaskStatus::Timeout,
            exit_code: None,
            stdout,
            stderr,
            started_at,
            finished_at: Utc::now(),
            error: Some(format!("execution timeout after {timeout_sec} seconds")),
        });
    }

    let status = wait_result.context("process wait did not finish")??;
    let code = status.code();
    Ok(BatExecution {
        status: if status.success() {
            TaskStatus::Completed
        } else {
            TaskStatus::Failed
        },
        exit_code: code,
        stdout,
        stderr,
        started_at,
        finished_at: Utc::now(),
        error: if status.success() {
            None
        } else {
            Some(format!("process exited with status {status}"))
        },
    })
}

#[derive(Default)]
struct StreamCapture {
    bytes: Vec<u8>,
    truncated: bool,
}

async fn capture_stream_limited<R>(mut reader: R, limit: usize) -> std::io::Result<StreamCapture>
where
    R: AsyncRead + Unpin,
{
    let mut capture = StreamCapture::default();
    let mut buffer = vec![0_u8; 8192];
    loop {
        let read = reader.read(&mut buffer).await?;
        if read == 0 {
            break;
        }
        let remaining = limit.saturating_sub(capture.bytes.len());
        let keep = remaining.min(read);
        capture.bytes.extend_from_slice(&buffer[..keep]);
        if keep < read {
            capture.truncated = true;
        }
    }
    Ok(capture)
}

async fn finish_capture(task: Option<JoinHandle<std::io::Result<StreamCapture>>>) -> StreamCapture {
    let Some(mut task) = task else {
        return StreamCapture::default();
    };
    let abort_handle = task.abort_handle();
    match timeout(Duration::from_secs(2), &mut task).await {
        Ok(Ok(Ok(capture))) => capture,
        _ => {
            abort_handle.abort();
            StreamCapture::default()
        }
    }
}

fn decode_capture(capture: StreamCapture, limit: usize) -> (String, bool) {
    let (text, utf8_truncated) =
        truncate_utf8(crate::encoding::decode_cp866(&capture.bytes), limit);
    (text, capture.truncated || utf8_truncated)
}

#[cfg(windows)]
fn configure_cmd_invocation(
    command: &mut Command,
    executable: &std::path::Path,
    arguments: &[String],
) -> Result<()> {
    command.arg("/S").arg("/C");
    let mut command_line = format!("\"{}\"", executable.display());
    for argument in arguments {
        if argument.contains(['\r', '\n', '\0', '"']) {
            anyhow::bail!("arguments must not contain quotes or control characters");
        }
        command_line.push(' ');
        command_line.push_str(&quote_cmd_argument(argument));
    }
    command.raw_arg(format!("\"{command_line}\""));
    Ok(())
}

#[cfg(not(windows))]
fn configure_cmd_invocation(
    command: &mut Command,
    executable: &std::path::Path,
    arguments: &[String],
) -> Result<()> {
    command.arg("/C").arg(executable).args(arguments);
    Ok(())
}

#[cfg(windows)]
fn quote_cmd_argument(argument: &str) -> String {
    if argument.is_empty() {
        "\"\"".into()
    } else if argument
        .chars()
        .any(|ch| ch.is_whitespace() || matches!(ch, '&' | '|' | '<' | '>' | '^'))
    {
        format!("\"{argument}\"")
    } else {
        argument.to_string()
    }
}

#[cfg(windows)]
fn kill_process_tree(pid: u32) {
    let mut command = std::process::Command::new("taskkill.exe");
    let pid = pid.to_string();
    command
        .args(["/PID", pid.as_str(), "/T", "/F"])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    use std::os::windows::process::CommandExt;
    command.creation_flags(CREATE_NO_WINDOW);
    let _ = command.output();
}

#[cfg(not(windows))]
fn kill_process_tree(_pid: u32) {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::AgentConfig;
    use std::path::{Path, PathBuf};

    fn test_root(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("fleetcontrol-exec-{name}-{}", uuid::Uuid::new_v4()))
    }

    fn test_config(root: &Path) -> AgentConfig {
        let mut config = AgentConfig::default();
        config.files.storage_dir = root.display().to_string();
        config.files.allowed_dirs = vec![root.display().to_string()];
        config.execution.default_timeout_sec = 5;
        config.execution.max_timeout_sec = 10;
        config
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn runs_successful_bat_and_captures_output() {
        let root = test_root("success");
        std::fs::create_dir_all(&root).unwrap();
        let script = root.join("ok.bat");
        std::fs::write(&script, "@echo off\r\necho EXEC_TEST_OK\r\nexit /b 0\r\n").unwrap();
        let config = test_config(&root);
        let result = run_bat(&config, &script.display().to_string(), None, &[], 5).await;
        assert_eq!(result.status, TaskStatus::Completed);
        assert_eq!(result.exit_code, Some(0));
        assert!(result.stdout.contains("EXEC_TEST_OK"));
        std::fs::remove_dir_all(&root).ok();
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn returns_nonzero_exit_code() {
        let root = test_root("failed");
        std::fs::create_dir_all(&root).unwrap();
        let script = root.join("fail.bat");
        std::fs::write(&script, "@echo off\r\nexit /b 3\r\n").unwrap();
        let config = test_config(&root);
        let result = run_bat(&config, &script.display().to_string(), None, &[], 5).await;
        assert_eq!(result.status, TaskStatus::Failed);
        assert_eq!(result.exit_code, Some(3));
        std::fs::remove_dir_all(&root).ok();
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn enforces_execution_timeout() {
        let root = test_root("timeout");
        std::fs::create_dir_all(&root).unwrap();
        let script = root.join("slow.bat");
        std::fs::write(
            &script,
            "@echo off\r\nC:\\Windows\\System32\\ping.exe -n 10 127.0.0.1 >nul\r\nexit /b 0\r\n",
        )
        .unwrap();
        let config = test_config(&root);
        let result = run_bat(&config, &script.display().to_string(), None, &[], 1).await;
        assert_eq!(
            result.status,
            TaskStatus::Timeout,
            "exit={:?} stdout={:?} stderr={:?} error={:?}",
            result.exit_code,
            result.stdout,
            result.stderr,
            result.error
        );
        std::fs::remove_dir_all(&root).ok();
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn runs_bat_from_path_with_spaces_and_arguments() {
        let root = test_root("path with spaces");
        std::fs::create_dir_all(&root).unwrap();
        let script = root.join("test script.bat");
        std::fs::write(
            &script,
            "@echo off\r\necho SPACE_ARG_OK %1 %2\r\nexit /b 0\r\n",
        )
        .unwrap();
        let config = test_config(&root);
        let result = run_bat(
            &config,
            &script.display().to_string(),
            None,
            &["hello world".to_string(), "a&b".to_string()],
            5,
        )
        .await;
        assert_eq!(result.status, TaskStatus::Completed);
        assert!(result.stdout.contains("SPACE_ARG_OK"));
        assert!(result.stdout.contains("a&b"));
        std::fs::remove_dir_all(&root).ok();
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn limits_large_process_output() {
        let root = test_root("large-output");
        std::fs::create_dir_all(&root).unwrap();
        let script = root.join("output.bat");
        std::fs::write(
            &script,
            "@echo off\r\nfor /l %%i in (1,1,200) do echo 12345678901234567890\r\nexit /b 0\r\n",
        )
        .unwrap();
        let mut config = test_config(&root);
        config.execution.max_output_bytes = 512;
        let result = run_bat(&config, &script.display().to_string(), None, &[], 5).await;
        assert_eq!(result.status, TaskStatus::Completed);
        assert!(result.stdout.len() <= 512);
        assert!(result.stderr.contains("[output truncated]"));
        std::fs::remove_dir_all(&root).ok();
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn rejects_executable_files_by_default() {
        let root = test_root("exe");
        std::fs::create_dir_all(&root).unwrap();
        let executable = root.join("whoami.exe");
        std::fs::copy(r"C:\Windows\System32\whoami.exe", &executable).unwrap();
        let config = test_config(&root);
        let result = run_bat(&config, &executable.display().to_string(), None, &[], 5).await;
        assert_eq!(result.status, TaskStatus::Failed);
        assert!(result.error.unwrap_or_default().contains("only .bat/.cmd"));
        std::fs::remove_dir_all(&root).ok();
    }
}
