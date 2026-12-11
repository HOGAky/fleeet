use anyhow::{Context, Result};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use chrono::{DateTime, Utc};
use fleetcontrol_shared::{
    tls_client, AgentState, ConsoleSessionState, OperationEntry, OperatorCommand, OperatorEvent,
    OperatorMessage, ScreenFrame, ServerInfo, TransferProgressState, DEFAULT_MAX_MESSAGE_BYTES,
    OPERATOR_PROTOCOL_VERSION,
};
use futures_util::StreamExt;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot};
use tokio::time::timeout;
use tokio_util::codec::{FramedRead, LinesCodec, LinesCodecError};
use uuid::Uuid;

use crate::config::ServerEntry;

type PendingAcks = Arc<std::sync::Mutex<HashMap<String, oneshot::Sender<Result<(), String>>>>>;

const HEARTBEAT_INTERVAL_SECS: u64 = 15;
const DEAD_CONNECTION_TIMEOUT_SECS: u64 = 60;
const UPLOAD_CHUNK_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone)]
pub enum ConnectionStatus {
    Offline,
    Connecting {
        address: String,
    },
    AwaitingPinApproval {
        presented_pin: String,
        previous_pin: Option<String>,
        address: String,
    },
    Online {
        address: String,
        rtt_ms: Option<u64>,
    },
    Reconnecting {
        delay_sec: u64,
        next_attempt: Instant,
        last_error: String,
    },
    AuthError(String),
    Displaced(String),
}

impl ConnectionStatus {
    pub fn is_online(&self) -> bool {
        matches!(self, Self::Online { .. })
    }

    pub fn short_label(&self) -> String {
        match self {
            Self::Offline => "Офлайн".into(),
            Self::Connecting { .. } => "Подключение…".into(),
            Self::AwaitingPinApproval { previous_pin, .. } => {
                if previous_pin.is_some() {
                    "ВНИМАНИЕ: сертификат изменён!".into()
                } else {
                    "Подтвердите отпечаток TLS".into()
                }
            }
            Self::Online { rtt_ms, .. } => match rtt_ms {
                Some(ms) => format!("Онлайн ({ms} мс)"),
                None => "Онлайн".into(),
            },
            Self::Reconnecting { next_attempt, .. } => {
                let rem = next_attempt
                    .saturating_duration_since(Instant::now())
                    .as_secs();
                format!("Переподключение через {rem} с…")
            }
            Self::AuthError(err) => format!("Ошибка авторизации: {err}"),
            Self::Displaced(_) => "Вытеснена другим оператором".into(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct UploadProgressUi {
    pub file_name: String,
    pub bytes_sent: u64,
    pub total_bytes: u64,
    pub status: String,
    pub finished: bool,
    pub error: Option<String>,
}

#[derive(Debug)]
pub struct RemoteServerState {
    pub status: ConnectionStatus,
    pub has_snapshot: bool,
    pub server_info: Option<ServerInfo>,
    pub agents: HashMap<String, AgentState>,
    pub operations: Vec<OperationEntry>,
    pub transfers: HashMap<String, TransferProgressState>,
    pub console_sessions: HashMap<String, ConsoleSessionState>,
    pub console_outputs: HashMap<String, String>,
    pub subscribed_consoles: HashSet<String>,
    pub screen_frames: HashMap<String, ScreenFrame>,
    pub journal_page: Option<(Vec<OperationEntry>, bool, usize)>,
    pub last_status_message: Option<String>,
    pub created_operator_token: Option<(String, String)>,
    pub last_opened_console: Option<String>,
    pub upload_progress: Option<UploadProgressUi>,
    pub last_connected: Option<DateTime<Utc>>,
    pub last_ui_seen: Instant,
    pub current_operator_id: Option<String>,
    pub current_operator_label: Option<String>,
    pub installer_share_synced_at: Option<Instant>,
}

impl Default for RemoteServerState {
    fn default() -> Self {
        Self {
            status: ConnectionStatus::Offline,
            has_snapshot: false,
            server_info: None,
            agents: HashMap::new(),
            operations: Vec::new(),
            transfers: HashMap::new(),
            console_sessions: HashMap::new(),
            console_outputs: HashMap::new(),
            subscribed_consoles: HashSet::new(),
            screen_frames: HashMap::new(),
            journal_page: None,
            last_status_message: None,
            created_operator_token: None,
            last_opened_console: None,
            upload_progress: None,
            last_connected: None,
            last_ui_seen: Instant::now(),
            current_operator_id: None,
            current_operator_label: None,
            installer_share_synced_at: None,
        }
    }
}

impl RemoteServerState {
    pub fn online_agents_count(&self) -> usize {
        self.agents.values().filter(|a| a.online).count()
    }

    pub fn total_agents_count(&self) -> usize {
        self.agents.len()
    }

    pub fn apply_snapshot(
        &mut self,
        agents: Vec<AgentState>,
        operations_recent: Vec<OperationEntry>,
        transfers: Vec<TransferProgressState>,
        console_sessions: Vec<ConsoleSessionState>,
        server_info: ServerInfo,
    ) {
        self.agents = agents
            .into_iter()
            .map(|a| (a.agent_id.clone(), a))
            .collect();
        self.operations = operations_recent;
        self.transfers = transfers
            .into_iter()
            .map(|t| (t.transfer_id.clone(), t))
            .collect();
        let active_ids: HashSet<String> = console_sessions
            .iter()
            .map(|s| s.session_id.clone())
            .collect();
        self.console_sessions = console_sessions
            .into_iter()
            .map(|s| (s.session_id.clone(), s))
            .collect();
        self.console_outputs.retain(|id, _| active_ids.contains(id));
        self.subscribed_consoles
            .retain(|id| active_ids.contains(id));
        self.server_info = Some(server_info);
        self.installer_share_synced_at = Some(Instant::now());
        self.has_snapshot = true;
    }

    pub fn apply_event(&mut self, event: OperatorEvent) {
        match event {
            OperatorEvent::AgentUpsert { agent, .. } => {
                self.agents.insert(agent.agent_id.clone(), agent);
            }
            OperatorEvent::AgentRemoved { agent_id, .. } => {
                self.agents.remove(&agent_id);
            }
            OperatorEvent::OperationAdded { entry, .. } => {
                // Дедупликация: событие может быть одновременно учтено в снапшоте
                // и доставлено через шину (гонка watermark при подключении).
                if !self
                    .operations
                    .iter()
                    .any(|op| op.agent_id == entry.agent_id && op.task_id == entry.task_id)
                {
                    self.operations.insert(0, entry);
                    if self.operations.len() > 500 {
                        self.operations.truncate(500);
                    }
                }
            }
            OperatorEvent::OperationUpdated { entry, .. } => {
                if let Some(existing) = self
                    .operations
                    .iter_mut()
                    .find(|op| op.agent_id == entry.agent_id && op.task_id == entry.task_id)
                {
                    *existing = entry;
                } else {
                    self.operations.insert(0, entry);
                }
            }
            OperatorEvent::TransferUpdate { progress, .. } => {
                self.transfers
                    .insert(progress.transfer_id.clone(), progress);
            }
            OperatorEvent::TransferRemoved { transfer_id, .. } => {
                self.transfers.remove(&transfer_id);
            }
            OperatorEvent::ConsoleSessionUpsert { session, .. } => {
                self.console_sessions
                    .insert(session.session_id.clone(), session);
            }
            OperatorEvent::ConsoleOutputAppended {
                session_id, data, ..
            } => {
                let buf = self.console_outputs.entry(session_id).or_default();
                buf.push_str(&data);
                const MAX_OUTPUT: usize = 512 * 1024;
                if buf.len() > MAX_OUTPUT {
                    let mut start = buf.len() - MAX_OUTPUT;
                    while start < buf.len() && !buf.is_char_boundary(start) {
                        start += 1;
                    }
                    buf.drain(..start);
                }
            }
            OperatorEvent::ConsoleSessionRemoved { session_id, .. } => {
                self.console_sessions.remove(&session_id);
                self.console_outputs.remove(&session_id);
                self.subscribed_consoles.remove(&session_id);
            }
            OperatorEvent::InstallerShareChanged {
                active,
                url,
                expires_in_sec,
                ..
            } => {
                if let Some(info) = self.server_info.as_mut() {
                    info.installer_share.active = active;
                    info.installer_share.url = url;
                    info.installer_share.expires_in_sec = expires_in_sec;
                    self.installer_share_synced_at = Some(Instant::now());
                }
            }
            OperatorEvent::ScanUpdated { scan, .. } => {
                if let Some(info) = self.server_info.as_mut() {
                    info.scan = scan;
                }
            }
            OperatorEvent::DeployUpdated { deploy, .. } => {
                if let Some(info) = self.server_info.as_mut() {
                    info.deploy = deploy;
                }
            }
            OperatorEvent::OperatorsChanged { operators, .. } => {
                if let Some(info) = self.server_info.as_mut() {
                    info.operators = operators;
                }
            }
            OperatorEvent::ServerConfigChanged {
                operator_enabled,
                install_key,
                hall_layout,
                ..
            } => {
                if let Some(info) = self.server_info.as_mut() {
                    info.operator_enabled = operator_enabled;
                    info.install_key = install_key;
                    if let Some(hall_layout) = hall_layout {
                        info.hall_layout = hall_layout;
                    }
                }
            }
            OperatorEvent::ScreenFrame { frame, .. } => {
                self.screen_frames
                    .insert(frame.source_agent_id.clone(), frame);
            }
            OperatorEvent::ScreenStreamStopped {
                agent_id, reason, ..
            } => {
                self.screen_frames.remove(&agent_id);
                self.last_status_message = Some(format!("Screen stream {agent_id}: {reason}"));
            }
        }
    }
}

pub enum ClientAction {
    SendCommand(OperatorCommand),
    RequestShadow {
        request_id: String,
        agent_id: String,
        control: bool,
        reply: std::sync::mpsc::Sender<Result<serde_json::Value, String>>,
    },
    UploadAndSendFile {
        local_path: PathBuf,
        targets: Vec<String>,
        destination: Option<String>,
        run_after: bool,
        timeout_sec: u64,
        action_arguments: Vec<String>,
        action_working_dir: Option<String>,
    },
    ApprovePin(String),
    RejectPin,
    ReconnectNow,
    UpdateEntry(ServerEntry),
    Disconnect,
}

#[derive(Clone)]
pub struct ServerConnectionHandle {
    pub state: Arc<RwLock<RemoteServerState>>,
    pub action_tx: mpsc::Sender<ClientAction>,
}

impl ServerConnectionHandle {
    pub fn send_command(&self, cmd: OperatorCommand) {
        let _ = self.action_tx.try_send(ClientAction::SendCommand(cmd));
    }

    pub fn send_action(&self, action: ClientAction) {
        let _ = self.action_tx.try_send(action);
    }
}

pub fn spawn_server_connection(
    runtime: &tokio::runtime::Runtime,
    entry: ServerEntry,
    client_name: String,
    pin_saved_tx: std::sync::mpsc::Sender<(String, String)>,
    last_connected_tx: std::sync::mpsc::Sender<(String, DateTime<Utc>)>,
) -> ServerConnectionHandle {
    let state = Arc::new(RwLock::new(RemoteServerState {
        last_connected: entry.last_connected,
        ..Default::default()
    }));
    let (action_tx, action_rx) = mpsc::channel::<ClientAction>(128);
    let task_state = state.clone();
    runtime.spawn(async move {
        run_connection_loop(
            entry,
            client_name,
            task_state,
            action_rx,
            pin_saved_tx,
            last_connected_tx,
        )
        .await;
    });
    ServerConnectionHandle { state, action_tx }
}

enum SessionEnd {
    Disconnected(String),
    AuthFailed(String),
    Displaced(String),
    AwaitingPin {
        presented_pin: String,
        previous_pin: Option<String>,
        address: String,
    },
    ManualDisconnect,
    ReconnectRequested,
}

async fn run_connection_loop(
    mut entry: ServerEntry,
    client_name: String,
    state: Arc<RwLock<RemoteServerState>>,
    mut action_rx: mpsc::Receiver<ClientAction>,
    pin_saved_tx: std::sync::mpsc::Sender<(String, String)>,
    last_connected_tx: std::sync::mpsc::Sender<(String, DateTime<Utc>)>,
) {
    let mut backoff_sec: u64 = 1;

    loop {
        if entry.addresses.is_empty() {
            if let Ok(mut s) = state.write() {
                s.status = ConnectionStatus::AuthError("Не указаны адреса сервера".into());
            }
            if !wait_for_reconnect_or_exit(&mut entry, &mut action_rx, &state, &pin_saved_tx).await
            {
                return;
            }
            backoff_sec = 1;
            continue;
        }

        let attempt_started = Instant::now();
        let outcome = connect_and_run_once(
            &mut entry,
            &client_name,
            &state,
            &mut action_rx,
            &last_connected_tx,
        )
        .await;

        match outcome {
            SessionEnd::ManualDisconnect => {
                if let Ok(mut s) = state.write() {
                    s.status = ConnectionStatus::Offline;
                }
                return;
            }
            SessionEnd::ReconnectRequested => {
                backoff_sec = 1;
                continue;
            }
            SessionEnd::AwaitingPin {
                presented_pin,
                previous_pin,
                address,
            } => {
                if let Ok(mut s) = state.write() {
                    s.status = ConnectionStatus::AwaitingPinApproval {
                        presented_pin,
                        previous_pin,
                        address,
                    };
                }
                if !wait_for_reconnect_or_exit(&mut entry, &mut action_rx, &state, &pin_saved_tx)
                    .await
                {
                    return;
                }
                backoff_sec = 1;
            }
            SessionEnd::AuthFailed(error) => {
                if let Ok(mut s) = state.write() {
                    s.status = ConnectionStatus::AuthError(error);
                }
                if !wait_for_reconnect_or_exit(&mut entry, &mut action_rx, &state, &pin_saved_tx)
                    .await
                {
                    return;
                }
                backoff_sec = 1;
            }
            SessionEnd::Displaced(reason) => {
                if let Ok(mut s) = state.write() {
                    s.status = ConnectionStatus::Displaced(reason);
                }
                if !wait_for_reconnect_or_exit(&mut entry, &mut action_rx, &state, &pin_saved_tx)
                    .await
                {
                    return;
                }
                backoff_sec = 1;
            }
            SessionEnd::Disconnected(err) => {
                if attempt_started.elapsed() > Duration::from_secs(30) {
                    backoff_sec = 1;
                }
                let next_attempt = Instant::now() + Duration::from_secs(backoff_sec);
                if let Ok(mut s) = state.write() {
                    s.status = ConnectionStatus::Reconnecting {
                        delay_sec: backoff_sec,
                        next_attempt,
                        last_error: err,
                    };
                }
                let sleep_fut = tokio::time::sleep(Duration::from_secs(backoff_sec));
                tokio::pin!(sleep_fut);
                let mut exit = false;
                loop {
                    tokio::select! {
                        _ = &mut sleep_fut => break,
                        act = action_rx.recv() => {
                            match act {
                                None | Some(ClientAction::Disconnect) => {
                                    exit = true;
                                    break;
                                }
                                Some(ClientAction::ReconnectNow) => {
                                    backoff_sec = 1;
                                    break;
                                }
                                Some(ClientAction::UpdateEntry(updated)) => {
                                    entry = updated;
                                    backoff_sec = 1;
                                    break;
                                }
                                _ => {}
                            }
                        }
                    }
                }
                if exit {
                    if let Ok(mut s) = state.write() {
                        s.status = ConnectionStatus::Offline;
                    }
                    return;
                }
                backoff_sec = (backoff_sec * 2).min(30);
            }
        }
    }
}

async fn wait_for_reconnect_or_exit(
    entry: &mut ServerEntry,
    action_rx: &mut mpsc::Receiver<ClientAction>,
    state: &Arc<RwLock<RemoteServerState>>,
    pin_saved_tx: &std::sync::mpsc::Sender<(String, String)>,
) -> bool {
    while let Some(action) = action_rx.recv().await {
        match action {
            ClientAction::Disconnect => {
                if let Ok(mut s) = state.write() {
                    s.status = ConnectionStatus::Offline;
                }
                return false;
            }
            ClientAction::ApprovePin(pin) => {
                entry.cert_pin = pin.clone();
                let _ = pin_saved_tx.send((entry.id.clone(), pin));
                return true;
            }
            ClientAction::RejectPin => {
                if let Ok(mut s) = state.write() {
                    s.status = ConnectionStatus::Offline;
                }
                return false;
            }
            ClientAction::ReconnectNow => return true,
            ClientAction::UpdateEntry(updated) => {
                *entry = updated;
                return true;
            }
            _ => {}
        }
    }
    false
}

async fn connect_and_run_once(
    entry: &mut ServerEntry,
    client_name: &str,
    state: &Arc<RwLock<RemoteServerState>>,
    action_rx: &mut mpsc::Receiver<ClientAction>,
    last_connected_tx: &std::sync::mpsc::Sender<(String, DateTime<Utc>)>,
) -> SessionEnd {
    let mut connected: Option<(String, tokio_rustls::client::TlsStream<TcpStream>)> = None;
    let mut last_err = String::from("не удалось подключиться");
    for addr in &entry.addresses {
        if let Ok(mut s) = state.write() {
            s.status = ConnectionStatus::Connecting {
                address: addr.clone(),
            };
        }
        let tcp = match timeout(Duration::from_secs(5), TcpStream::connect(addr)).await {
            Ok(Ok(stream)) => stream,
            Ok(Err(error)) => {
                last_err = format!("{addr}: {error}");
                continue;
            }
            Err(_) => {
                last_err = format!("{addr}: таймаут подключения");
                continue;
            }
        };
        tcp.set_nodelay(true).ok();
        let connector = tokio_rustls::TlsConnector::from(tls_client::build_tofu_client_config());
        match timeout(
            Duration::from_secs(10),
            connector.connect(tls_client::server_name(), tcp),
        )
        .await
        {
            Ok(Ok(tls)) => {
                connected = Some((addr.clone(), tls));
                break;
            }
            Ok(Err(error)) => {
                last_err = format!("{addr}: TLS ошибка: {error}");
            }
            Err(_) => {
                last_err = format!("{addr}: таймаут TLS");
            }
        }
    }
    let Some((connected_addr, tls_stream)) = connected else {
        return SessionEnd::Disconnected(last_err);
    };

    // Проверка SHA-256 отпечатка ДО отправки токена!
    let presented_pin = {
        let (_, conn) = tls_stream.get_ref();
        conn.peer_certificates()
            .and_then(|certs| certs.first())
            .map(tls_client::cert_pin_hex)
            .unwrap_or_default()
    };
    if presented_pin.is_empty() {
        return SessionEnd::Disconnected("сервер не предоставил TLS-сертификат".into());
    }
    if entry.cert_pin.is_empty() {
        return SessionEnd::AwaitingPin {
            presented_pin,
            previous_pin: None,
            address: connected_addr,
        };
    }
    if !fleetcontrol_shared::constant_time_eq(&entry.cert_pin, &presented_pin) {
        return SessionEnd::AwaitingPin {
            presented_pin,
            previous_pin: Some(entry.cert_pin.clone()),
            address: connected_addr,
        };
    }

    let (reader, mut writer) = tokio::io::split(tls_stream);
    let (outbound_tx, mut outbound_rx) = mpsc::channel::<String>(256);
    let writer_task = tokio::spawn(async move {
        while let Some(line) = outbound_rx.recv().await {
            if writer.write_all(line.as_bytes()).await.is_err() {
                break;
            }
            let _ = writer.flush().await;
        }
    });

    let hello = OperatorMessage::OperatorHello {
        protocol_version: OPERATOR_PROTOCOL_VERSION,
        token: entry.token.clone(),
        client_name: client_name.to_string(),
    };
    let encoded_hello = match hello.encode() {
        Ok(s) => s,
        Err(error) => {
            writer_task.abort();
            return SessionEnd::Disconnected(error.to_string());
        }
    };
    if outbound_tx.send(encoded_hello).await.is_err() {
        writer_task.abort();
        return SessionEnd::Disconnected("канал записи закрыт".into());
    }

    let mut lines = FramedRead::new(
        reader,
        LinesCodec::new_with_max_length(DEFAULT_MAX_MESSAGE_BYTES),
    );
    let auth_line = match timeout(Duration::from_secs(10), lines.next()).await {
        Ok(Some(Ok(line))) => line,
        Ok(Some(Err(error))) => {
            writer_task.abort();
            return SessionEnd::Disconnected(format!("ошибка чтения ответа auth: {error}"));
        }
        Ok(None) => {
            writer_task.abort();
            return SessionEnd::Disconnected("сервер закрыл соединение при авторизации".into());
        }
        Err(_) => {
            writer_task.abort();
            return SessionEnd::Disconnected("таймаут ответа авторизации".into());
        }
    };
    let auth_msg = match OperatorMessage::decode(&auth_line) {
        Ok(msg) => msg,
        Err(error) => {
            writer_task.abort();
            return SessionEnd::Disconnected(format!("некорректный ответ auth: {error}"));
        }
    };
    let OperatorMessage::OperatorAuthResult {
        ok,
        error,
        operator_id,
        operator_label,
        ..
    } = auth_msg
    else {
        writer_task.abort();
        return SessionEnd::Disconnected("неожиданное первое сообщение сервера".into());
    };
    if !ok {
        writer_task.abort();
        return SessionEnd::AuthFailed(error.unwrap_or_else(|| "доступ запрещён".into()));
    }

    let now_utc = Utc::now();
    entry.last_connected = Some(now_utc);
    let _ = last_connected_tx.send((entry.id.clone(), now_utc));
    if let Ok(mut s) = state.write() {
        s.status = ConnectionStatus::Online {
            address: connected_addr.clone(),
            rtt_ms: None,
        };
        s.last_connected = Some(now_utc);
        s.current_operator_id = operator_id;
        s.current_operator_label = operator_label;
    }

    let pending_acks: PendingAcks = Arc::new(std::sync::Mutex::new(HashMap::new()));
    let mut shadow_waiters: HashMap<
        String,
        std::sync::mpsc::Sender<Result<serde_json::Value, String>>,
    > = HashMap::new();
    let mut ping_interval = tokio::time::interval(Duration::from_secs(HEARTBEAT_INTERVAL_SECS));
    ping_interval.tick().await;
    let mut last_inbound = tokio::time::Instant::now();

    let end_reason = loop {
        let dead_at = last_inbound + Duration::from_secs(DEAD_CONNECTION_TIMEOUT_SECS);
        tokio::select! {
            _ = tokio::time::sleep_until(dead_at) => {
                break SessionEnd::Disconnected("таймаут соединения (60 с без ответа)".into());
            }
            _ = ping_interval.tick() => {
                let ts_ms = now_ms();
                if let Ok(encoded) = (OperatorMessage::Ping { ts_ms }).encode() {
                    if outbound_tx.try_send(encoded).is_err() {
                        break SessionEnd::Disconnected("очередь отправки переполнена".into());
                    }
                }
            }
            act = action_rx.recv() => {
                match act {
                    None | Some(ClientAction::Disconnect) => break SessionEnd::ManualDisconnect,
                    Some(ClientAction::ReconnectNow) => break SessionEnd::ReconnectRequested,
                    Some(ClientAction::UpdateEntry(updated)) => {
                        *entry = updated;
                        break SessionEnd::ReconnectRequested;
                    }
                    Some(ClientAction::SendCommand(cmd)) => {
                        if let OperatorCommand::ConsoleSubscribe { session_id } = &cmd {
                            if let Ok(mut s) = state.write() {
                                s.subscribed_consoles.insert(session_id.clone());
                            }
                        } else if let OperatorCommand::ConsoleUnsubscribe { session_id } = &cmd {
                            if let Ok(mut s) = state.write() {
                                s.subscribed_consoles.remove(session_id);
                            }
                        }
                        if let Ok(encoded) = (OperatorMessage::Command { command: cmd }).encode() {
                            if outbound_tx.send(encoded).await.is_err() {
                                break SessionEnd::Disconnected("канал записи закрыт".into());
                            }
                        }
                    }
                    Some(ClientAction::RequestShadow {
                        request_id,
                        agent_id,
                        control,
                        reply,
                    }) => {
                        shadow_waiters.insert(request_id.clone(), reply);
                        let command = OperatorCommand::AgentShadow {
                            request_id,
                            agent_id,
                            control,
                        };
                        if let Ok(encoded) = (OperatorMessage::Command { command }).encode() {
                            if outbound_tx.send(encoded).await.is_err() {
                                break SessionEnd::Disconnected("канал записи закрыт".into());
                            }
                        }
                    }
                    Some(ClientAction::UploadAndSendFile {
                        local_path,
                        targets,
                        destination,
                        run_after,
                        timeout_sec,
                        action_arguments,
                        action_working_dir,
                    }) => {
                        let up_tx = outbound_tx.clone();
                        let up_state = state.clone();
                        let up_acks = pending_acks.clone();
                        tokio::spawn(async move {
                            if let Err(error) = upload_and_send_file(
                                up_tx,
                                up_state.clone(),
                                up_acks,
                                local_path,
                                targets,
                                destination,
                                run_after,
                                timeout_sec,
                                action_arguments,
                                action_working_dir,
                            )
                            .await
                            {
                                if let Ok(mut s) = up_state.write() {
                                    s.last_status_message =
                                        Some(format!("Ошибка загрузки файла: {error}"));
                                    if let Some(up) = s.upload_progress.as_mut() {
                                        up.finished = true;
                                        up.error = Some(error.to_string());
                                        up.status = format!("ошибка: {error}");
                                    }
                                }
                            }
                        });
                    }
                    _ => {}
                }
            }
            line_res = lines.next() => {
                let line = match line_res {
                    Some(Ok(line)) => {
                        last_inbound = tokio::time::Instant::now();
                        line
                    }
                    Some(Err(LinesCodecError::MaxLineLengthExceeded)) => {
                        tracing::warn!("oversized message from server ignored");
                        continue;
                    }
                    Some(Err(LinesCodecError::Io(error))) => {
                        break SessionEnd::Disconnected(format!("разрыв соединения: {error}"));
                    }
                    None => {
                        break SessionEnd::Disconnected("сервер закрыл соединение".into());
                    }
                };
                let msg = match OperatorMessage::decode(&line) {
                    Ok(msg) => msg,
                    Err(error) => {
                        tracing::warn!(%error, "invalid message from server");
                        continue;
                    }
                };
                match msg {
                    OperatorMessage::Pong { ts_ms } => {
                        let rtt = now_ms().saturating_sub(ts_ms);
                        if let Ok(mut s) = state.write() {
                            if let ConnectionStatus::Online { rtt_ms, .. } = &mut s.status {
                                *rtt_ms = Some(rtt);
                            }
                        }
                    }
                    OperatorMessage::OperatorSessionClosed { reason } => {
                        if reason == "displaced_by_new_session" {
                            break SessionEnd::Displaced(
                                "Сессия вытеснена новым подключением оператора".into(),
                            );
                        } else if reason == "key_revoked" {
                            break SessionEnd::AuthFailed("Ключ оператора был отозван".into());
                        } else {
                            break SessionEnd::Disconnected(format!("сессия закрыта: {reason}"));
                        }
                    }
                    OperatorMessage::OperatorSnapshot {
                        agents,
                        operations_recent,
                        transfers,
                        console_sessions,
                        server_info,
                        ..
                    } => {
                        let resub: Vec<String> = if let Ok(mut s) = state.write() {
                            let prev_subs = s.subscribed_consoles.clone();
                            s.apply_snapshot(
                                agents,
                                operations_recent,
                                transfers,
                                console_sessions,
                                *server_info,
                            );
                            prev_subs
                                .into_iter()
                                .filter(|id| s.console_sessions.contains_key(id))
                                .collect()
                        } else {
                            Vec::new()
                        };
                        for sid in resub {
                            if let Ok(encoded) = (OperatorMessage::Command {
                                command: OperatorCommand::ConsoleSubscribe { session_id: sid },
                            })
                            .encode()
                            {
                                let _ = outbound_tx.try_send(encoded);
                            }
                        }
                    }
                    OperatorMessage::OperatorEvent { event } => {
                        if let Ok(mut s) = state.write() {
                            s.apply_event(event);
                        }
                    }
                    OperatorMessage::ConsoleOutputSnapshot { session_id, data } => {
                        if let Ok(mut s) = state.write() {
                            s.console_outputs.insert(session_id, data);
                        }
                    }
                    OperatorMessage::JournalPage { entries, has_more, .. } => {
                        if let Ok(mut s) = state.write() {
                            let offset = s.journal_page.as_ref().map(|(_, _, off)| *off).unwrap_or(0);
                            s.journal_page = Some((entries, has_more, offset));
                        }
                    }
                    OperatorMessage::PresetsResponse { presets, .. } => {
                        if let Ok(mut s) = state.write() {
                            if let Some(info) = s.server_info.as_mut() {
                                info.presets = presets;
                            }
                        }
                    }
                    OperatorMessage::OperatorCommandAck {
                        request_id,
                        ok,
                        error,
                        data,
                    } => {
                        if let Some(reply) = shadow_waiters.remove(&request_id) {
                            let result = if ok {
                                data.ok_or_else(|| "пустой ответ сервера".to_string())
                            } else {
                                Err(error.unwrap_or_else(|| "ошибка выполнения".into()))
                            };
                            let _ = reply.send(result);
                            continue;
                        }
                        let waiter = pending_acks
                            .lock()
                            .ok()
                            .and_then(|mut map| map.remove(&request_id));
                        if let Some(tx) = waiter {
                            let _ = tx.send(if ok {
                                Ok(())
                            } else {
                                Err(error.unwrap_or_else(|| "ошибка выполнения".into()))
                            });
                            continue;
                        }
                        if let Ok(mut s) = state.write() {
                            if ok {
                                if let Some(val) = &data {
                                    if let (Some(token), Some(label)) = (
                                        val.get("token").and_then(|v| v.as_str()),
                                        val.get("label").and_then(|v| v.as_str()),
                                    ) {
                                        s.created_operator_token =
                                            Some((label.to_string(), token.to_string()));
                                        s.last_status_message = Some(format!(
                                            "Ключ «{label}» создан — скопируйте токен сейчас"
                                        ));
                                    } else if let Some(arr) =
                                        val.get("session_ids").and_then(|v| v.as_array())
                                    {
                                        if let Some(first) = arr.first().and_then(|v| v.as_str()) {
                                            s.last_opened_console = Some(first.to_string());
                                        }
                                        s.last_status_message = Some(format!(
                                            "Открыто консолей: {}",
                                            arr.len()
                                        ));
                                    } else if let Some(q) =
                                        val.get("queued").and_then(|v| v.as_u64())
                                    {
                                        s.last_status_message =
                                            Some(format!("Задача поставлена для {q} ПК"));
                                    } else if let Some(l) =
                                        val.get("launched").and_then(|v| v.as_u64())
                                    {
                                        s.last_status_message =
                                            Some(format!("Команда отправлена на {l} ПК"));
                                    } else {
                                        s.last_status_message = Some("Выполнено".into());
                                    }
                                } else {
                                    s.last_status_message = Some("Выполнено".into());
                                }
                            } else {
                                s.last_status_message = Some(format!(
                                    "Ошибка: {}",
                                    error.unwrap_or_else(|| "неизвестная ошибка".into())
                                ));
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    };

    drop(outbound_tx);
    writer_task.abort();
    end_reason
}

#[allow(clippy::too_many_arguments)]
async fn upload_and_send_file(
    outbound_tx: mpsc::Sender<String>,
    state: Arc<RwLock<RemoteServerState>>,
    pending_acks: PendingAcks,
    local_path: PathBuf,
    targets: Vec<String>,
    destination: Option<String>,
    run_after: bool,
    timeout_sec: u64,
    action_arguments: Vec<String>,
    action_working_dir: Option<String>,
) -> Result<()> {
    let file_name = local_path
        .file_name()
        .and_then(|n| n.to_str())
        .context("некорректное имя файла")?
        .to_string();
    let meta = tokio::fs::metadata(&local_path)
        .await
        .with_context(|| format!("read {}", local_path.display()))?;
    let total_bytes = meta.len();

    if let Ok(mut s) = state.write() {
        s.upload_progress = Some(UploadProgressUi {
            file_name: file_name.clone(),
            bytes_sent: 0,
            total_bytes,
            status: "вычисление SHA-256…".into(),
            finished: false,
            error: None,
        });
    }

    let mut file = tokio::fs::File::open(&local_path).await?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 512 * 1024];
    loop {
        let n = file.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let sha256 = hex::encode(hasher.finalize());
    drop(file);

    let upload_id = format!("up-{}", Uuid::new_v4());
    let begin_req = format!("req-{}", Uuid::new_v4());
    let (ack_tx, ack_rx) = oneshot::channel();
    if let Ok(mut map) = pending_acks.lock() {
        map.insert(begin_req.clone(), ack_tx);
    }
    let begin = OperatorMessage::OperatorFileUploadBegin {
        request_id: begin_req.clone(),
        upload_id: upload_id.clone(),
        file_name: file_name.clone(),
        size_bytes: total_bytes,
        sha256,
    };
    outbound_tx
        .send(begin.encode()?)
        .await
        .context("отправка заголовка загрузки")?;
    match timeout(Duration::from_secs(30), ack_rx).await {
        Ok(Ok(Ok(()))) => {}
        Ok(Ok(Err(err))) => anyhow::bail!(err),
        other => {
            // Удаляем осиротевшую запись, чтобы не копить мусор в pending_acks.
            if let Ok(mut map) = pending_acks.lock() {
                map.remove(&begin_req);
            }
            if let Ok(Err(_)) = other {
                anyhow::bail!("соединение закрыто до подтверждения загрузки");
            }
            anyhow::bail!("таймаут подтверждения начала загрузки");
        }
    }

    let mut file = tokio::fs::File::open(&local_path).await?;
    let mut chunk_buf = vec![0u8; UPLOAD_CHUNK_BYTES];
    let mut offset = 0u64;
    loop {
        let n = file.read(&mut chunk_buf).await?;
        if n == 0 {
            break;
        }
        let chunk = OperatorMessage::OperatorFileUploadChunk {
            upload_id: upload_id.clone(),
            offset,
            data_base64: BASE64.encode(&chunk_buf[..n]),
        };
        if outbound_tx.send(chunk.encode()?).await.is_err() {
            anyhow::bail!("соединение разорвано во время загрузки");
        }
        offset += n as u64;
        if let Ok(mut s) = state.write() {
            if let Some(up) = s.upload_progress.as_mut() {
                up.bytes_sent = offset;
                up.status = format!("загрузка на сервер: {offset} / {total_bytes} Б");
            }
        }
    }

    let end_req = format!("req-{}", Uuid::new_v4());
    let (end_tx, end_rx) = oneshot::channel();
    if let Ok(mut map) = pending_acks.lock() {
        map.insert(end_req.clone(), end_tx);
    }
    let end = OperatorMessage::OperatorFileUploadEnd {
        request_id: end_req.clone(),
        upload_id: upload_id.clone(),
    };
    outbound_tx
        .send(end.encode()?)
        .await
        .context("завершение загрузки")?;
    match timeout(Duration::from_secs(60), end_rx).await {
        Ok(Ok(Ok(()))) => {}
        Ok(Ok(Err(err))) => anyhow::bail!(err),
        other => {
            if let Ok(mut map) = pending_acks.lock() {
                map.remove(&end_req);
            }
            if let Ok(Err(_)) = other {
                anyhow::bail!("соединение закрыто до проверки файла сервером");
            }
            anyhow::bail!("таймаут проверки загруженного файла сервером");
        }
    }

    if let Ok(mut s) = state.write() {
        if let Some(up) = s.upload_progress.as_mut() {
            up.bytes_sent = total_bytes;
            up.status = "загружен на сервер, постановка рассылки…".into();
            up.finished = true;
        }
    }

    let send_cmd = OperatorMessage::Command {
        command: OperatorCommand::SendFile {
            request_id: format!("req-{}", Uuid::new_v4()),
            targets,
            upload_id,
            destination,
            run_after,
            timeout_sec,
            action_arguments,
            action_working_dir,
        },
    };
    outbound_tx
        .send(send_cmd.encode()?)
        .await
        .context("отправка команды SendFile")?;
    Ok(())
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}
