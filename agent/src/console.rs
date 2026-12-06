use anyhow::{bail, Context, Result};
use fleetcontrol_shared::Message;
use portable_pty::{native_pty_system, ChildKiller, CommandBuilder, MasterPty, PtySize};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::mpsc;

use crate::config::AgentConfig;

#[derive(Clone)]
pub struct ConsoleManager {
    config: Arc<AgentConfig>,
    sessions: Arc<Mutex<HashMap<String, ConsoleHandle>>>,
}

struct ConsoleHandle {
    writer: Arc<Mutex<Box<dyn Write + Send>>>,
    killer: Arc<Mutex<Box<dyn ChildKiller + Send + Sync>>>,
    last_activity: Arc<AtomicU64>,
    _master: Mutex<Box<dyn MasterPty + Send>>,
}

impl ConsoleManager {
    pub fn new(config: Arc<AgentConfig>) -> Self {
        Self {
            config,
            sessions: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn open(
        &self,
        session_id: String,
        shell: &str,
        columns: u16,
        rows: u16,
        idle_timeout_sec: u64,
        outbound: mpsc::Sender<String>,
    ) -> Result<()> {
        if !self.config.console.enabled {
            bail!("remote console is disabled");
        }
        let shell_program = resolve_shell(&self.config, shell)?;
        {
            let sessions = self
                .sessions
                .lock()
                .map_err(|_| anyhow::anyhow!("console session lock poisoned"))?;
            if sessions.len() >= self.config.console.max_sessions {
                bail!("console session limit reached");
            }
            if sessions.contains_key(&session_id) {
                bail!("console session already exists");
            }
        }

        let pty_system = native_pty_system();
        let pair = pty_system.openpty(PtySize {
            rows: rows.max(5),
            cols: columns.max(20),
            pixel_width: 0,
            pixel_height: 0,
        })?;
        let mut command = CommandBuilder::new(shell_program);
        if shell.eq_ignore_ascii_case("cmd") {
            command.arg("/Q");
        }
        let mut child = pair
            .slave
            .spawn_command(command)
            .context("spawn shell in ConPTY")?;
        let killer = child.clone_killer();
        drop(pair.slave);

        let writer = Arc::new(Mutex::new(
            pair.master.take_writer().context("take PTY writer")?,
        ));
        let writer_for_responses = writer.clone();
        let mut reader = pair.master.try_clone_reader().context("clone PTY reader")?;
        let last_activity = Arc::new(AtomicU64::new(now_epoch()));
        let handle = ConsoleHandle {
            writer,
            killer: Arc::new(Mutex::new(killer)),
            last_activity: last_activity.clone(),
            _master: Mutex::new(pair.master),
        };
        self.sessions
            .lock()
            .map_err(|_| anyhow::anyhow!("console session lock poisoned"))?
            .insert(session_id.clone(), handle);

        {
            let session_id = session_id.clone();
            let outbound = outbound.clone();
            let last_activity_reader = last_activity.clone();
            thread::spawn(move || {
                let mut buffer = [0_u8; 8192];
                // Декодер сохраняет незавершённые UTF-8 байты между чанками,
                // иначе русский текст периодически портился бы на границах read().
                let mut decoder = crate::encoding::ConsoleDecoder::new();
                loop {
                    match reader.read(&mut buffer) {
                        Ok(0) => break,
                        Ok(read) => {
                            respond_to_terminal_queries(&writer_for_responses, &buffer[..read]);
                            // Вывод — тоже активность: иначе консоль с долгой командой
                            // (скачивание игры, chkdsk) убивалась бы idle-timeout-ом
                            // посреди работы, хотя оператор видит живой вывод.
                            last_activity_reader.store(now_epoch(), Ordering::Relaxed);
                            let data = decoder.decode(&buffer[..read]);
                            if data.is_empty() {
                                continue;
                            }
                            if let Ok(encoded) = (Message::ConsoleOutput {
                                session_id: session_id.clone(),
                                data,
                            })
                            .encode()
                            {
                                if outbound.try_send(encoded).is_err() {
                                    // Канал переполнен или закрыт: вывод этого чанка теряется,
                                    // но поток чтения PTY продолжает работу.
                                    static WARNED: std::sync::atomic::AtomicBool =
                                        std::sync::atomic::AtomicBool::new(false);
                                    if !WARNED.swap(true, std::sync::atomic::Ordering::Relaxed) {
                                        tracing::warn!(
                                            "console output channel congested; dropping output chunks"
                                        );
                                    }
                                }
                            }
                        }
                        Err(_) => break,
                    }
                }
            });
        }

        {
            let session_id = session_id.clone();
            let outbound = outbound.clone();
            let sessions = self.sessions.clone();
            thread::spawn(move || {
                let _ = child.wait();
                let existed = sessions
                    .lock()
                    .map(|mut sessions| sessions.remove(&session_id).is_some())
                    .unwrap_or(false);
                if existed {
                    if let Ok(encoded) = (Message::ConsoleClosed {
                        session_id,
                        reason: "process_exited".into(),
                    })
                    .encode()
                    {
                        let _ = outbound.blocking_send(encoded);
                    }
                }
            });
        }

        {
            let manager = self.clone();
            let session_id = session_id.clone();
            let outbound = outbound.clone();
            let idle_timeout = if idle_timeout_sec == 0 {
                self.config.console.idle_timeout_sec
            } else {
                idle_timeout_sec
            };
            tokio::spawn(async move {
                let mut interval = tokio::time::interval(std::time::Duration::from_secs(5));
                loop {
                    interval.tick().await;
                    let Some(last) = manager.last_activity(&session_id) else {
                        break;
                    };
                    if now_epoch().saturating_sub(last) > idle_timeout {
                        if manager.close_internal(&session_id) {
                            if let Ok(encoded) = (Message::ConsoleClosed {
                                session_id: session_id.clone(),
                                reason: "idle_timeout".into(),
                            })
                            .encode()
                            {
                                let _ = outbound.send(encoded).await;
                            }
                        }
                        break;
                    }
                }
            });
        }

        Ok(())
    }

    pub fn input(&self, session_id: &str, data: &str) -> Result<()> {
        let (writer, last_activity) = {
            let sessions = self
                .sessions
                .lock()
                .map_err(|_| anyhow::anyhow!("console session lock poisoned"))?;
            let session = sessions
                .get(session_id)
                .context("console session not found")?;
            (session.writer.clone(), session.last_activity.clone())
        };
        last_activity.store(now_epoch(), Ordering::Relaxed);
        let mut writer = writer
            .lock()
            .map_err(|_| anyhow::anyhow!("console writer lock poisoned"))?;
        writer.write_all(data.as_bytes())?;
        writer.flush()?;
        Ok(())
    }

    pub fn close(&self, session_id: &str) -> bool {
        self.close_internal(session_id)
    }

    fn close_internal(&self, session_id: &str) -> bool {
        let handle = self
            .sessions
            .lock()
            .map(|mut sessions| sessions.remove(session_id))
            .unwrap_or(None);
        if let Some(handle) = handle {
            if let Ok(mut killer) = handle.killer.lock() {
                let _ = killer.kill();
            }
            true
        } else {
            false
        }
    }

    pub fn close_all(&self) {
        let ids: Vec<String> = self
            .sessions
            .lock()
            .map(|sessions| sessions.keys().cloned().collect())
            .unwrap_or_default();
        for id in ids {
            self.close_internal(&id);
        }
    }

    fn last_activity(&self, session_id: &str) -> Option<u64> {
        self.sessions
            .lock()
            .ok()?
            .get(session_id)
            .map(|session| session.last_activity.load(Ordering::Relaxed))
    }
}

fn respond_to_terminal_queries(writer: &Arc<Mutex<Box<dyn Write + Send>>>, data: &[u8]) {
    let mut responses = Vec::new();
    if data.windows(4).any(|window| window == b"\x1b[6n") {
        responses.extend_from_slice(b"\x1b[1;1R");
    }
    if data.windows(4).any(|window| window == b"\x1b[5n") {
        responses.extend_from_slice(b"\x1b[0n");
    }
    if data.windows(4).any(|window| window == b"\x1b[0c")
        || data.windows(3).any(|window| window == b"\x1b[c")
    {
        responses.extend_from_slice(b"\x1b[?1;2c");
    }
    if responses.is_empty() {
        return;
    }
    if let Ok(mut writer) = writer.lock() {
        let _ = writer.write_all(&responses);
        let _ = writer.flush();
    }
}

fn resolve_shell(config: &AgentConfig, shell: &str) -> Result<&'static str> {
    fn normalize(value: &str) -> String {
        let lowered = value.trim().to_ascii_lowercase();
        lowered.strip_suffix(".exe").unwrap_or(&lowered).to_string()
    }

    let mut normalized = normalize(shell);
    if normalized.is_empty() {
        normalized = normalize(&config.console.default_shell);
    }
    if !config
        .console
        .allowed_shells
        .iter()
        .any(|allowed| normalize(allowed) == normalized)
    {
        bail!("shell '{shell}' is not allowed");
    }
    match normalized.as_str() {
        "cmd" => Ok("cmd.exe"),
        "powershell" => Ok("powershell.exe"),
        "pwsh" => Ok("pwsh.exe"),
        _ => bail!("unsupported shell '{shell}'"),
    }
}

fn now_epoch() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_shell_names_case_insensitively() {
        let config = AgentConfig::default();
        assert_eq!(resolve_shell(&config, "CMD.EXE").unwrap(), "cmd.exe");
        assert_eq!(
            resolve_shell(&config, "PowerShell").unwrap(),
            "powershell.exe"
        );
        assert!(resolve_shell(&config, "bash").is_err());
    }
}
