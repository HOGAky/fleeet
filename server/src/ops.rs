use anyhow::{Context, Result};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use chrono::Utc;
use fleetcontrol_shared::{
    AfterAction, Message, OperatorEvent, RunBatAction, TaskStatus, DEFAULT_OPERATION_ORIGIN,
};
use sha2::{Digest, Sha256};
use std::path::Path;
use std::time::{Duration, Instant};
use tokio::io::AsyncReadExt;
use uuid::Uuid;

use crate::net::NetworkState;
use crate::state::OperationEntry;

const TRANSFER_CANCELLED: &str = "transfer cancelled by administrator";
const TRANSFER_ABORTED_BY_AGENT: &str = "transfer aborted by agent";

pub async fn launch_bat(
    state: NetworkState,
    targets: Vec<String>,
    path: String,
    working_dir: Option<String>,
    arguments: Vec<String>,
    timeout_sec: u64,
) -> usize {
    launch_bat_with_origin(
        state,
        targets,
        path,
        working_dir,
        arguments,
        timeout_sec,
        DEFAULT_OPERATION_ORIGIN.to_string(),
    )
    .await
}

pub async fn launch_bat_with_origin(
    state: NetworkState,
    targets: Vec<String>,
    path: String,
    working_dir: Option<String>,
    arguments: Vec<String>,
    timeout_sec: u64,
    origin: String,
) -> usize {
    let timeout_sec = timeout_sec.min(state.config.execution.max_timeout_sec);
    let mut launched = 0;
    for agent_id in targets {
        let command_id = format!("cmd-{}", Uuid::new_v4());
        let details = format!("Запуск {path} с таймаутом {timeout_sec} c");
        state.mark_operation_queued_with_origin(
            "run_bat",
            &agent_id,
            &command_id,
            &path,
            details,
            &origin,
        );
        if !state.is_online(&agent_id) {
            state.finish_operation(
                &agent_id,
                &command_id,
                TaskStatus::Failed,
                None,
                String::new(),
                String::new(),
                Some("ПК offline, команда не отправлена".into()),
            );
            continue;
        }
        let message = Message::RunBat {
            command_id: command_id.clone(),
            path: path.clone(),
            working_dir: working_dir.clone(),
            arguments: arguments.clone(),
            timeout_sec,
        };
        match state.send_message(&agent_id, &message).await {
            Ok(()) => {
                launched += 1;
                let mut updated = None;
                if let Ok(mut ui) = state.ui.write() {
                    ui.update_operation(&agent_id, &command_id, |entry| {
                        entry.status = TaskStatus::Running;
                        updated = Some(entry.clone());
                    });
                }
                if let Some(entry) = updated {
                    let seq = state.operator_bus.next_seq();
                    state
                        .operator_bus
                        .publish(OperatorEvent::OperationUpdated { seq, entry });
                }
            }
            Err(error) => {
                state.finish_operation(
                    &agent_id,
                    &command_id,
                    TaskStatus::Failed,
                    None,
                    String::new(),
                    String::new(),
                    Some(format!("Не удалось отправить команду: {error}")),
                );
            }
        }
    }
    launched
}

pub async fn send_file_to_targets(
    state: NetworkState,
    targets: Vec<String>,
    source_path: String,
    destination: Option<String>,
    run_after: bool,
    timeout_sec: u64,
) -> Result<usize> {
    send_file_to_targets_ex(
        state,
        targets,
        source_path,
        destination,
        run_after,
        timeout_sec,
        Vec::new(),
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn send_file_to_targets_ex(
    state: NetworkState,
    targets: Vec<String>,
    source_path: String,
    destination: Option<String>,
    run_after: bool,
    timeout_sec: u64,
    action_arguments: Vec<String>,
    action_working_dir: Option<String>,
) -> Result<usize> {
    send_file_to_targets_with_origin(
        state,
        targets,
        source_path,
        destination,
        run_after,
        timeout_sec,
        action_arguments,
        action_working_dir,
        DEFAULT_OPERATION_ORIGIN.to_string(),
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn send_file_to_targets_with_origin(
    state: NetworkState,
    targets: Vec<String>,
    source_path: String,
    destination: Option<String>,
    run_after: bool,
    timeout_sec: u64,
    action_arguments: Vec<String>,
    action_working_dir: Option<String>,
    origin: String,
) -> Result<usize> {
    let source = Path::new(&source_path);
    let metadata = tokio::fs::metadata(source)
        .await
        .with_context(|| format!("read metadata {}", source_path))?;
    let size = metadata.len();
    let max_size = state
        .config
        .files
        .max_file_size_mb
        .saturating_mul(1024 * 1024);
    if size > max_size {
        anyhow::bail!(
            "Файл больше разрешённого размера {} МБ",
            state.config.files.max_file_size_mb
        );
    }
    let file_name = source
        .file_name()
        .and_then(|name| name.to_str())
        .context("invalid source file name")?
        .to_string();
    validate_extension(&state, &file_name)?;
    let sha256 = sha256_file(source).await?;
    let remote_path_template =
        destination.unwrap_or_else(|| default_remote_destination(&state, &file_name));
    validate_remote_destination(
        &state,
        &remote_path_template.replace("{agent_id}", "pc-validation"),
    )?;

    let mut queued = 0;
    for agent_id in targets {
        let transfer_state = state.clone();
        let transfer_source = source_path.clone();
        let transfer_file_name = file_name.clone();
        let transfer_hash = sha256.clone();
        let transfer_destination = substitute_agent_token(&remote_path_template, &agent_id);
        let transfer_arguments = action_arguments.clone();
        let transfer_working_dir = action_working_dir.clone();
        let transfer_origin = origin.clone();
        tokio::spawn(async move {
            send_file_to_agent(
                transfer_state,
                agent_id,
                transfer_source,
                transfer_file_name,
                transfer_hash,
                size,
                transfer_destination,
                run_after,
                timeout_sec,
                transfer_arguments,
                transfer_working_dir,
                transfer_origin,
            )
            .await;
        });
        queued += 1;
    }
    Ok(queued)
}

fn substitute_agent_token(path: &str, agent_id: &str) -> String {
    path.replace("{agent_id}", agent_id)
}

fn default_remote_destination(state: &NetworkState, file_name: &str) -> String {
    let base = state
        .config
        .security
        .allowed_file_dirs
        .first()
        .cloned()
        .unwrap_or_else(|| r"C:\ProgramData\FleetControl\files".into());
    format!("{}\\{}", base.trim_end_matches('\\'), file_name)
}

fn validate_remote_destination(state: &NetworkState, destination: &str) -> Result<()> {
    let path = Path::new(destination);
    if !path.is_absolute() {
        anyhow::bail!("Путь назначения должен быть абсолютным");
    }
    if path
        .components()
        .any(|component| matches!(component, std::path::Component::ParentDir))
    {
        anyhow::bail!("Путь назначения не должен содержать '..'");
    }
    let destination_file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .context("invalid destination file name")?;
    validate_extension(state, destination_file_name)?;

    if state.config.security.allowed_file_dirs.is_empty() {
        return Ok(());
    }
    let normalized_destination = destination.replace('/', "\\").to_ascii_lowercase();
    let allowed = state.config.security.allowed_file_dirs.iter().any(|dir| {
        let normalized_dir = dir
            .replace('/', "\\")
            .trim_end_matches('\\')
            .to_ascii_lowercase();
        normalized_destination.starts_with(&(normalized_dir + "\\"))
    });
    if !allowed {
        anyhow::bail!("Путь назначения вне списка разрешённых каталогов сервера");
    }
    Ok(())
}

fn validate_extension(state: &NetworkState, file_name: &str) -> Result<()> {
    let extension = Path::new(file_name)
        .extension()
        .and_then(|extension| extension.to_str())
        .map(|extension| format!(".{}", extension.to_ascii_lowercase()))
        .unwrap_or_default();
    let allowed = state
        .config
        .security
        .allowed_extensions
        .iter()
        .any(|allowed| allowed.eq_ignore_ascii_case(&extension));
    if !allowed {
        anyhow::bail!(
            "Расширение '{}' не разрешено настройками сервера",
            extension
        );
    }
    Ok(())
}

async fn sha256_file(path: &Path) -> Result<String> {
    let mut file = tokio::fs::File::open(path)
        .await
        .with_context(|| format!("open {}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0_u8; 1024 * 1024];
    loop {
        let read = file.read(&mut buffer).await?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hex::encode(hasher.finalize()))
}

#[allow(clippy::too_many_arguments)]
async fn send_file_to_agent(
    state: NetworkState,
    agent_id: String,
    source_path: String,
    file_name: String,
    sha256: String,
    size: u64,
    destination: String,
    run_after: bool,
    timeout_sec: u64,
    action_arguments: Vec<String>,
    action_working_dir: Option<String>,
    origin: String,
) {
    let transfer_id = format!("tr-{}", Uuid::new_v4());
    let initial_progress = crate::state::TransferProgress {
        transfer_id: transfer_id.clone(),
        agent_id: agent_id.clone(),
        file_name: file_name.clone(),
        bytes_sent: 0,
        total_bytes: size,
        status: "в очереди".into(),
        source_path: source_path.clone(),
        destination: destination.clone(),
        run_after,
        timeout_sec,
        action_arguments: action_arguments.clone(),
        action_working_dir: action_working_dir.clone(),
        retryable: false,
        finished_at: None,
    };
    if let Ok(mut ui) = state.ui.write() {
        ui.transfer_progress
            .insert(transfer_id.clone(), initial_progress.clone());
    }
    state.emit_transfer_update(initial_progress);
    state.record_operation(OperationEntry {
        timestamp: Utc::now(),
        operation_type: if run_after {
            "send_file_run".into()
        } else {
            "send_file".into()
        },
        agent_id: agent_id.clone(),
        task_id: transfer_id.clone(),
        file_name: file_name.clone(),
        status: TaskStatus::Queued,
        exit_code: None,
        stdout: String::new(),
        stderr: String::new(),
        error: None,
        details: format!("Отправка {} байт в {}", size, destination),
        origin,
    });

    if !state.is_online(&agent_id) {
        fail_transfer(
            &state,
            &agent_id,
            &transfer_id,
            "ПК offline, файл не отправлен",
        )
        .await;
        return;
    }

    let permit = match state.transfer_permits.clone().acquire_owned().await {
        Ok(permit) => permit,
        Err(_) => {
            fail_transfer(
                &state,
                &agent_id,
                &transfer_id,
                "Ошибка планировщика передач",
            )
            .await;
            return;
        }
    };
    let _permit = permit;

    let (updated_progress, updated_op) = if let Ok(mut ui) = state.ui.write() {
        let p = ui.transfer_progress.get_mut(&transfer_id).map(|progress| {
            progress.status = "передача".into();
            progress.clone()
        });
        let mut op = None;
        ui.update_operation(&agent_id, &transfer_id, |entry| {
            entry.status = TaskStatus::Running;
            op = Some(entry.clone());
        });
        (p, op)
    } else {
        (None, None)
    };
    if let Some(progress) = updated_progress {
        state.emit_transfer_update(progress);
    }
    if let Some(entry) = updated_op {
        let seq = state.operator_bus.next_seq();
        state
            .operator_bus
            .publish(OperatorEvent::OperationUpdated { seq, entry });
    }

    let result = send_file_inner(
        &state,
        &agent_id,
        &transfer_id,
        &source_path,
        &file_name,
        &sha256,
        size,
        &destination,
        run_after,
        timeout_sec,
        action_arguments,
        action_working_dir,
    )
    .await;

    if result.is_ok() {
        // Таймаут ожидания FileResult. Файл передан, но если агент оборвался и
        // успел переподключиться ДО того, как сервер заметил разрыв, cleanup
        // передачу не пометит — без таймаута она висела бы в состоянии
        // «ожидание подтверждения» бесконечно. Запас: запись на диск плюс
        // возможный запуск с таймаутом действия.
        let wait_cap = std::time::Duration::from_secs(
            timeout_sec.min(state.config.execution.max_timeout_sec) + 600,
        );
        let started = std::time::Instant::now();
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
            let settled = state
                .ui
                .read()
                .ok()
                .and_then(|ui| {
                    ui.operations
                        .iter()
                        .find(|entry| entry.task_id == transfer_id)
                        .map(|entry| {
                            !matches!(entry.status, TaskStatus::Queued | TaskStatus::Running)
                        })
                })
                // Записи могли вытеснить из памяти UI — тогда передача точно завершена.
                .unwrap_or(true);
            if settled {
                break;
            }
            if started.elapsed() > wait_cap {
                state.finish_operation(
                    &agent_id,
                    &transfer_id,
                    TaskStatus::Failed,
                    None,
                    String::new(),
                    String::new(),
                    Some("Таймаут ожидания подтверждения от агента".into()),
                );
                let updated_progress = if let Ok(mut ui) = state.ui.write() {
                    ui.transfer_progress.get_mut(&transfer_id).map(|progress| {
                        progress.status = "таймаут подтверждения".into();
                        progress.retryable = true;
                        progress.finished_at = Some(Utc::now());
                        progress.clone()
                    })
                } else {
                    None
                };
                if let Some(progress) = updated_progress {
                    state.emit_transfer_update(progress);
                }
                break;
            }
        }
    }
    if let Err(error) = result {
        if error.to_string() == TRANSFER_ABORTED_BY_AGENT {
            return;
        }
        if error.to_string() == TRANSFER_CANCELLED {
            state.finish_operation(
                &agent_id,
                &transfer_id,
                TaskStatus::Cancelled,
                None,
                String::new(),
                String::new(),
                Some("Передача отменена администратором".into()),
            );
            let updated_progress = if let Ok(mut ui) = state.ui.write() {
                ui.transfer_progress.get_mut(&transfer_id).map(|progress| {
                    progress.status = "отменена".into();
                    progress.retryable = true;
                    progress.finished_at = Some(Utc::now());
                    progress.clone()
                })
            } else {
                None
            };
            if let Some(progress) = updated_progress {
                state.emit_transfer_update(progress);
            }
        } else {
            fail_transfer(
                &state,
                &agent_id,
                &transfer_id,
                &format!("Ошибка передачи: {error}"),
            )
            .await;
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn send_file_inner(
    state: &NetworkState,
    agent_id: &str,
    transfer_id: &str,
    source_path: &str,
    file_name: &str,
    sha256: &str,
    size: u64,
    destination: &str,
    run_after: bool,
    timeout_sec: u64,
    action_arguments: Vec<String>,
    action_working_dir: Option<String>,
) -> Result<()> {
    let after_action = if run_after {
        Some(AfterAction::RunBat(RunBatAction {
            path: destination.to_string(),
            working_dir: action_working_dir.or_else(|| parent_path_string(destination)),
            arguments: action_arguments,
            timeout_sec: timeout_sec.min(state.config.execution.max_timeout_sec),
        }))
    } else {
        None
    };

    if state.cancelled_transfers.contains_key(transfer_id) {
        state.cancelled_transfers.remove(transfer_id);
        anyhow::bail!(TRANSFER_CANCELLED);
    }

    // Привязка к epoch подключения: захватываем sender ОДИН раз. Если агент
    // отключится и быстро переподключится, этот sender умрёт вместе со старым
    // соединением — chunks не попадут в новое, где агент не знает transfer state
    // и молча игнорировал бы их, оставляя сервер в вечном ожидании.
    let Some((_epoch, sender)) = state.connection_sender(agent_id) else {
        anyhow::bail!("ПК offline, файл не отправлен");
    };
    let send_epoch = |message: &Message| {
        let sender = sender.clone();
        let encoded = message.encode();
        async move {
            let encoded = encoded?;
            sender
                .send(encoded)
                .await
                .context("connection closed mid-transfer")
        }
    };

    send_epoch(&Message::FileBegin {
        transfer_id: transfer_id.to_string(),
        file_name: file_name.to_string(),
        size_bytes: size,
        sha256: sha256.to_string(),
        destination: destination.to_string(),
        after_action,
    })
    .await?;

    let mut file = tokio::fs::File::open(source_path)
        .await
        .with_context(|| format!("open {}", source_path))?;
    let protocol_line_cap = state
        .config
        .server
        .max_message_bytes
        .min(fleetcontrol_shared::DEFAULT_MAX_MESSAGE_BYTES);
    let protocol_chunk_cap = (protocol_line_cap / 4)
        .saturating_mul(3)
        .saturating_sub(4096);
    let chunk_size = state
        .config
        .server
        .chunk_size_bytes
        .min(protocol_chunk_cap)
        .clamp(16 * 1024, 4 * 1024 * 1024);
    let mut buffer = vec![0_u8; chunk_size];
    let mut offset = 0_u64;
    let mut last_emit = Instant::now();
    loop {
        if state.aborted_transfers.contains_key(transfer_id) {
            state.aborted_transfers.remove(transfer_id);
            state.cancelled_transfers.remove(transfer_id);
            anyhow::bail!(TRANSFER_ABORTED_BY_AGENT);
        }
        if state.cancelled_transfers.contains_key(transfer_id) {
            state.cancelled_transfers.remove(transfer_id);
            anyhow::bail!(TRANSFER_CANCELLED);
        }
        let read = file.read(&mut buffer).await?;
        if read == 0 {
            break;
        }
        send_epoch(&Message::FileChunk {
            transfer_id: transfer_id.to_string(),
            offset,
            data_base64: BASE64.encode(&buffer[..read]),
        })
        .await?;
        offset += read as u64;
        let should_emit = last_emit.elapsed() >= Duration::from_millis(150);
        let updated_progress = if let Ok(mut ui) = state.ui.write() {
            ui.transfer_progress
                .get_mut(transfer_id)
                .and_then(|progress| {
                    progress.bytes_sent = offset;
                    progress.status = format!("передано {} / {}", offset, size);
                    if should_emit {
                        Some(progress.clone())
                    } else {
                        None
                    }
                })
        } else {
            None
        };
        if let Some(progress) = updated_progress {
            last_emit = Instant::now();
            state.emit_transfer_update(progress);
        }
    }
    send_epoch(&Message::FileEnd {
        transfer_id: transfer_id.to_string(),
    })
    .await?;
    let updated_progress = if let Ok(mut ui) = state.ui.write() {
        ui.transfer_progress.get_mut(transfer_id).map(|progress| {
            progress.bytes_sent = size;
            progress.status = "ожидание подтверждения".into();
            progress.clone()
        })
    } else {
        None
    };
    if let Some(progress) = updated_progress {
        state.emit_transfer_update(progress);
    }
    Ok(())
}

fn parent_path_string(path: &str) -> Option<String> {
    let normalized = path.replace('/', "\\");
    normalized
        .rfind('\\')
        .filter(|index| *index > 0)
        .map(|index| normalized[..index].to_string())
}

async fn fail_transfer(state: &NetworkState, agent_id: &str, transfer_id: &str, error: &str) {
    state.finish_operation(
        agent_id,
        transfer_id,
        TaskStatus::Failed,
        None,
        String::new(),
        String::new(),
        Some(error.to_string()),
    );
    let updated_progress = if let Ok(mut ui) = state.ui.write() {
        ui.transfer_progress.get_mut(transfer_id).map(|progress| {
            progress.status = error.to_string();
            progress.retryable = true;
            progress.finished_at = Some(Utc::now());
            progress.clone()
        })
    } else {
        None
    };
    if let Some(progress) = updated_progress {
        state.emit_transfer_update(progress);
    }
}
