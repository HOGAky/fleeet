use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::{AgentId, RemoteInputEvent, RunBatAction, SessionId, TaskStatus, TransferId};

pub const OPERATOR_PROTOCOL_VERSION: u8 = 1;
pub const DEFAULT_OPERATOR_PORT: u16 = 9002;
pub const DEFAULT_OPERATION_ORIGIN: &str = "server-local";

pub fn default_operation_origin() -> String {
    DEFAULT_OPERATION_ORIGIN.to_string()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AgentStatus {
    Pending,
    Active,
    Revoked,
    Blocked,
}

impl AgentStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Active => "active",
            Self::Revoked => "revoked",
            Self::Blocked => "blocked",
        }
    }

    pub fn parse(value: &str) -> Self {
        match value {
            "active" => Self::Active,
            "revoked" => Self::Revoked,
            "blocked" => Self::Blocked,
            _ => Self::Pending,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentState {
    pub agent_id: AgentId,
    pub hostname: String,
    pub ip: String,
    pub agent_version: String,
    pub os: String,
    pub mac_address: Option<String>,
    pub status: AgentStatus,
    pub online: bool,
    pub connected_at: Option<DateTime<Utc>>,
    pub last_activity: Option<DateTime<Utc>>,
    pub active_task: Option<String>,
    pub last_result: Option<String>,
    pub waking_since: Option<DateTime<Utc>>,
    #[serde(default)]
    pub display_name: String,
    #[serde(default)]
    pub display_number: Option<String>,
    #[serde(default)]
    pub zone_name: Option<String>,
    #[serde(default)]
    pub grid_x: Option<i32>,
    #[serde(default)]
    pub grid_y: Option<i32>,
    #[serde(default)]
    pub notes: Option<String>,
    #[serde(default)]
    pub active_session_id: Option<u32>,
}

impl AgentState {
    pub fn display_label(&self) -> &str {
        if self.display_name.is_empty() {
            &self.agent_id
        } else {
            &self.display_name
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HallZone {
    pub name: String,
    pub grid_x: i32,
    pub grid_y: i32,
    pub columns: i32,
    pub rows: i32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HallLayout {
    #[serde(default = "default_hall_columns")]
    pub columns: i32,
    #[serde(default = "default_hall_rows")]
    pub rows: i32,
    #[serde(default)]
    pub zones: Vec<HallZone>,
}

impl Default for HallLayout {
    fn default() -> Self {
        Self {
            columns: default_hall_columns(),
            rows: default_hall_rows(),
            zones: Vec::new(),
        }
    }
}

impl HallLayout {
    pub fn sanitized(&self) -> Self {
        let columns = self.columns.clamp(1, 64);
        let rows = self.rows.clamp(1, 32);
        let zones = self
            .zones
            .iter()
            .map(|zone| {
                let grid_x = zone.grid_x.clamp(0, columns - 1);
                let grid_y = zone.grid_y.clamp(0, rows - 1);
                HallZone {
                    name: zone.name.trim().chars().take(64).collect(),
                    grid_x,
                    grid_y,
                    columns: zone.columns.clamp(1, columns - grid_x),
                    rows: zone.rows.clamp(1, rows - grid_y),
                }
            })
            .filter(|zone| !zone.name.is_empty())
            .take(32)
            .collect();
        Self {
            columns,
            rows,
            zones,
        }
    }
}

fn default_hall_columns() -> i32 {
    8
}

fn default_hall_rows() -> i32 {
    4
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OperationEntry {
    pub timestamp: DateTime<Utc>,
    pub operation_type: String,
    pub agent_id: String,
    pub task_id: String,
    pub file_name: String,
    pub status: TaskStatus,
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub error: Option<String>,
    pub details: String,
    #[serde(default = "default_operation_origin")]
    pub origin: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConsoleSessionState {
    pub session_id: SessionId,
    pub agent_id: AgentId,
    pub shell: String,
    pub active: bool,
    pub opened_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferProgressState {
    pub transfer_id: TransferId,
    pub agent_id: AgentId,
    pub file_name: String,
    pub bytes_sent: u64,
    pub total_bytes: u64,
    pub status: String,
    pub source_path: String,
    pub destination: String,
    pub run_after: bool,
    pub timeout_sec: u64,
    pub action_arguments: Vec<String>,
    pub action_working_dir: Option<String>,
    pub retryable: bool,
    pub finished_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PresetShell {
    Cmd,
    PowerShell,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PresetInfo {
    pub id: String,
    pub category: String,
    pub name: String,
    pub description: String,
    pub shell: PresetShell,
    pub dangerous: bool,
    pub script: String,
    #[serde(default)]
    pub parameters: Vec<String>,
    #[serde(default)]
    pub counter_preset_id: Option<String>,
    #[serde(default)]
    pub custom: bool,
}

/// Кадр нативного screen stream в base64. Сервер пересылает JPEG без декодирования.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScreenFrame {
    pub source_agent_id: AgentId,
    pub frame_seq: u64,
    pub width: u32,
    pub height: u32,
    pub jpeg_base64: String,
    pub captured_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveredHostInfo {
    pub ip: String,
    pub hostname: Option<String>,
    pub smb_open: bool,
    pub winrm_open: bool,
    pub is_agent: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScanProgressInfo {
    pub in_progress: bool,
    pub scanned: usize,
    pub total: usize,
    pub hosts: Vec<DiscoveredHostInfo>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeployHostResult {
    pub ip: String,
    pub state: String,
    pub message: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DeployProgressInfo {
    pub in_progress: bool,
    pub results: Vec<DeployHostResult>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OperatorKeyInfo {
    pub operator_id: String,
    pub label: String,
    pub created_at: DateTime<Utc>,
    pub last_seen: Option<DateTime<Utc>>,
    pub revoked: bool,
    #[serde(default)]
    pub is_current: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct InstallerShareInfo {
    pub active: bool,
    pub url: Option<String>,
    pub expires_in_sec: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerInfo {
    pub version: String,
    pub hostname: String,
    pub uptime_sec: u64,
    pub server_cert_pin: String,
    pub agent_port: u16,
    pub operator_port: u16,
    pub operator_enabled: bool,
    pub online_agents: usize,
    pub total_agents: usize,
    pub max_agents: usize,
    pub max_concurrent_transfers: usize,
    pub chunk_size_bytes: usize,
    pub max_file_size_mb: u64,
    pub max_timeout_sec: u64,
    pub default_timeout_sec: u64,
    pub allowed_file_dirs: Vec<String>,
    pub allowed_extensions: Vec<String>,
    pub console_enabled: bool,
    pub wol_enabled: bool,
    pub wol_broadcast: String,
    pub wol_port: u16,
    pub allow_auto_approve: bool,
    pub has_embedded_agent: bool,
    pub primary_ipv4: Option<String>,
    pub install_key: String,
    pub installer_share: InstallerShareInfo,
    pub scan: ScanProgressInfo,
    pub deploy: DeployProgressInfo,
    pub operators: Vec<OperatorKeyInfo>,
    pub presets: Vec<PresetInfo>,
    #[serde(default)]
    pub hall_layout: HallLayout,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct JournalFilter {
    #[serde(default)]
    pub agent_id: String,
    #[serde(default)]
    pub operation_type: String,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub task_id: String,
    #[serde(default)]
    pub file_name: String,
    #[serde(default)]
    pub date: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum OperatorEvent {
    AgentUpsert {
        seq: u64,
        agent: AgentState,
    },
    AgentRemoved {
        seq: u64,
        agent_id: AgentId,
    },
    OperationAdded {
        seq: u64,
        entry: OperationEntry,
    },
    OperationUpdated {
        seq: u64,
        entry: OperationEntry,
    },
    TransferUpdate {
        seq: u64,
        progress: TransferProgressState,
    },
    TransferRemoved {
        seq: u64,
        transfer_id: TransferId,
    },
    ConsoleSessionUpsert {
        seq: u64,
        session: ConsoleSessionState,
    },
    ConsoleOutputAppended {
        seq: u64,
        session_id: SessionId,
        data: String,
    },
    ConsoleSessionRemoved {
        seq: u64,
        session_id: SessionId,
    },
    InstallerShareChanged {
        seq: u64,
        active: bool,
        url: Option<String>,
        expires_in_sec: u64,
    },
    ScanUpdated {
        seq: u64,
        scan: ScanProgressInfo,
    },
    DeployUpdated {
        seq: u64,
        deploy: DeployProgressInfo,
    },
    OperatorsChanged {
        seq: u64,
        operators: Vec<OperatorKeyInfo>,
    },
    ServerConfigChanged {
        seq: u64,
        operator_enabled: bool,
        install_key: String,
        #[serde(default)]
        hall_layout: Option<HallLayout>,
    },
    ScreenFrame {
        seq: u64,
        frame: ScreenFrame,
    },
    ScreenStreamStopped {
        seq: u64,
        agent_id: AgentId,
        reason: String,
    },
}

impl OperatorEvent {
    pub fn seq(&self) -> u64 {
        match self {
            Self::AgentUpsert { seq, .. }
            | Self::AgentRemoved { seq, .. }
            | Self::OperationAdded { seq, .. }
            | Self::OperationUpdated { seq, .. }
            | Self::TransferUpdate { seq, .. }
            | Self::TransferRemoved { seq, .. }
            | Self::ConsoleSessionUpsert { seq, .. }
            | Self::ConsoleOutputAppended { seq, .. }
            | Self::ConsoleSessionRemoved { seq, .. }
            | Self::InstallerShareChanged { seq, .. }
            | Self::ScanUpdated { seq, .. }
            | Self::DeployUpdated { seq, .. }
            | Self::OperatorsChanged { seq, .. }
            | Self::ServerConfigChanged { seq, .. }
            | Self::ScreenFrame { seq, .. }
            | Self::ScreenStreamStopped { seq, .. } => *seq,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum OperatorCommand {
    SendFile {
        request_id: String,
        targets: Vec<AgentId>,
        upload_id: String,
        #[serde(default)]
        destination: Option<String>,
        run_after: bool,
        timeout_sec: u64,
        #[serde(default)]
        action_arguments: Vec<String>,
        #[serde(default)]
        action_working_dir: Option<String>,
    },
    RetryTransfer {
        request_id: String,
        transfer_id: TransferId,
    },
    CancelTransfer {
        request_id: String,
        agent_id: AgentId,
        transfer_id: TransferId,
    },
    RunBat {
        request_id: String,
        targets: Vec<AgentId>,
        action: RunBatAction,
    },
    RunPreset {
        request_id: String,
        targets: Vec<AgentId>,
        preset_id: String,
        #[serde(default)]
        custom_script: Option<String>,
        #[serde(default)]
        custom_shell: Option<PresetShell>,
        timeout_sec: u64,
    },
    ConsoleOpen {
        request_id: String,
        targets: Vec<AgentId>,
        shell: String,
    },
    ConsoleInput {
        session_id: SessionId,
        data: String,
    },
    ConsoleClose {
        session_id: SessionId,
    },
    ConsoleRemoveClosed {
        request_id: String,
    },
    ConsoleSubscribe {
        session_id: SessionId,
    },
    ConsoleUnsubscribe {
        session_id: SessionId,
    },
    AgentBlock {
        request_id: String,
        agent_id: AgentId,
    },
    AgentUnblock {
        request_id: String,
        agent_id: AgentId,
    },
    AgentRevoke {
        request_id: String,
        agent_id: AgentId,
        #[serde(default)]
        reason: Option<String>,
    },
    AgentRemove {
        request_id: String,
        agent_id: AgentId,
    },
    AgentRotateToken {
        request_id: String,
        agent_id: AgentId,
    },
    AgentSetDisplayName {
        request_id: String,
        agent_id: AgentId,
        display_name: String,
    },
    AgentSetHallLayout {
        request_id: String,
        agent_id: AgentId,
        display_number: Option<String>,
        zone_name: Option<String>,
        grid_x: Option<i32>,
        grid_y: Option<i32>,
        notes: Option<String>,
    },
    HallLayoutUpdate {
        request_id: String,
        layout: HallLayout,
    },
    AgentApprove {
        request_id: String,
        agent_id: AgentId,
    },
    AgentReject {
        request_id: String,
        agent_id: AgentId,
    },
    AgentWake {
        request_id: String,
        agent_id: AgentId,
    },
    AgentShadow {
        request_id: String,
        agent_id: AgentId,
        control: bool,
    },
    ScreenStart {
        request_id: String,
        target_agent_id: AgentId,
        fps: u32,
        quality: u32,
        scale: f32,
        control: bool,
    },
    ScreenUpdate {
        request_id: String,
        target_agent_id: AgentId,
        fps: u32,
        quality: u32,
        scale: f32,
    },
    ScreenStop {
        request_id: String,
        target_agent_id: AgentId,
    },
    ScreenInput {
        target_agent_id: AgentId,
        input: RemoteInputEvent,
    },
    ScanNetwork {
        request_id: String,
        prefix: String,
    },
    Deploy {
        request_id: String,
        targets: Vec<String>,
        username: String,
        password: String,
    },
    InstallerShareStart {
        request_id: String,
    },
    InstallerShareStop {
        request_id: String,
    },
    GetJournal {
        request_id: String,
        filter: JournalFilter,
        offset: usize,
        limit: usize,
    },
    GetPresets {
        request_id: String,
    },
    PresetSave {
        request_id: String,
        preset: PresetInfo,
    },
    PresetDelete {
        request_id: String,
        preset_id: String,
    },
    RotateInstallKey {
        request_id: String,
    },
    OperatorKeyCreate {
        request_id: String,
        label: String,
    },
    OperatorKeyRevoke {
        request_id: String,
        operator_id: String,
        #[serde(default)]
        confirm_self: bool,
    },
    OperatorKeyRename {
        request_id: String,
        operator_id: String,
        label: String,
    },
    SetOperatorPortEnabled {
        request_id: String,
        enabled: bool,
    },
    ServerRestart {
        request_id: String,
    },
    ServerShutdown {
        request_id: String,
    },
    RequestSnapshot {},
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum OperatorMessage {
    OperatorHello {
        protocol_version: u8,
        token: String,
        client_name: String,
    },
    OperatorAuthResult {
        ok: bool,
        #[serde(default)]
        error: Option<String>,
        #[serde(default)]
        server_name: Option<String>,
        #[serde(default)]
        server_cert_pin: Option<String>,
        #[serde(default)]
        operator_id: Option<String>,
        #[serde(default)]
        operator_label: Option<String>,
    },
    OperatorSessionClosed {
        reason: String,
    },
    Ping {
        #[serde(default)]
        ts_ms: u64,
    },
    Pong {
        #[serde(default)]
        ts_ms: u64,
    },
    OperatorSnapshot {
        agents: Vec<AgentState>,
        operations_recent: Vec<OperationEntry>,
        transfers: Vec<TransferProgressState>,
        console_sessions: Vec<ConsoleSessionState>,
        server_info: Box<ServerInfo>,
        seq: u64,
    },
    OperatorEvent {
        event: OperatorEvent,
    },
    ConsoleOutputSnapshot {
        session_id: SessionId,
        data: String,
    },
    OperatorCommandAck {
        request_id: String,
        ok: bool,
        #[serde(default)]
        error: Option<String>,
        #[serde(default)]
        data: Option<serde_json::Value>,
    },
    JournalPage {
        request_id: String,
        entries: Vec<OperationEntry>,
        has_more: bool,
    },
    PresetsResponse {
        request_id: String,
        presets: Vec<PresetInfo>,
    },
    OperatorFileUploadBegin {
        request_id: String,
        upload_id: String,
        file_name: String,
        size_bytes: u64,
        sha256: String,
    },
    OperatorFileUploadChunk {
        upload_id: String,
        offset: u64,
        data_base64: String,
    },
    OperatorFileUploadEnd {
        request_id: String,
        upload_id: String,
    },
    OperatorFileUploadCancel {
        upload_id: String,
    },
    Command {
        command: OperatorCommand,
    },
}

impl OperatorMessage {
    pub fn encode(&self) -> serde_json::Result<String> {
        let mut encoded = serde_json::to_string(self)?;
        encoded.push('\n');
        Ok(encoded)
    }

    pub fn decode(line: &str) -> serde_json::Result<Self> {
        serde_json::from_str(line.trim_end())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn operator_message_roundtrip() {
        let hello = OperatorMessage::OperatorHello {
            protocol_version: OPERATOR_PROTOCOL_VERSION,
            token: crate::generate_operator_token(),
            client_name: "admin-pc".into(),
        };
        let encoded = hello.encode().unwrap();
        assert!(encoded.ends_with('\n'));
        let decoded = OperatorMessage::decode(&encoded).unwrap();
        assert!(matches!(decoded, OperatorMessage::OperatorHello { .. }));

        let cmd = OperatorMessage::Command {
            command: OperatorCommand::AgentSetDisplayName {
                request_id: "req-1".into(),
                agent_id: "pc-01".into(),
                display_name: "Ряд 1".into(),
            },
        };
        let encoded = cmd.encode().unwrap();
        let decoded = OperatorMessage::decode(&encoded).unwrap();
        assert!(matches!(
            decoded,
            OperatorMessage::Command {
                command: OperatorCommand::AgentSetDisplayName { .. }
            }
        ));
    }

    #[test]
    fn agent_state_hall_fields_default_for_old_peers() {
        let raw = r#"{
            "agent_id": "pc-1",
            "hostname": "PC-1",
            "ip": "192.168.1.10",
            "agent_version": "1.0.0",
            "os": "Windows 11 Pro",
            "status": "active",
            "online": true
        }"#;
        let state: AgentState = serde_json::from_str(raw).unwrap();
        assert!(state.display_number.is_none());
        assert!(state.zone_name.is_none());
        assert!(state.grid_x.is_none());
        assert!(state.grid_y.is_none());
        assert!(state.notes.is_none());
        assert!(state.active_session_id.is_none());
        assert_eq!(state.display_name, "");

        let mut updated = state;
        updated.display_number = Some("01".into());
        updated.zone_name = Some("Общий зал".into());
        updated.grid_x = Some(2);
        updated.grid_y = Some(3);
        updated.notes = Some("у окна".into());
        updated.active_session_id = Some(7);
        let encoded = serde_json::to_string(&updated).unwrap();
        let decoded: AgentState = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded.display_number.as_deref(), Some("01"));
        assert_eq!(decoded.zone_name.as_deref(), Some("Общий зал"));
        assert_eq!(decoded.grid_x, Some(2));
        assert_eq!(decoded.grid_y, Some(3));
        assert_eq!(decoded.notes.as_deref(), Some("у окна"));
        assert_eq!(decoded.active_session_id, Some(7));
    }

    #[test]
    fn hall_layout_defaults_and_command_roundtrip() {
        let layout: HallLayout = serde_json::from_str("{}").unwrap();
        assert_eq!((layout.columns, layout.rows), (8, 4));
        assert!(layout.zones.is_empty());

        let command = OperatorCommand::HallLayoutUpdate {
            request_id: "req-2".into(),
            layout: HallLayout {
                columns: 12,
                rows: 5,
                zones: vec![HallZone {
                    name: "VIP 1".into(),
                    grid_x: 8,
                    grid_y: 0,
                    columns: 4,
                    rows: 2,
                }],
            },
        };
        let encoded = serde_json::to_string(&OperatorMessage::Command { command }).unwrap();
        let decoded = OperatorMessage::decode(&encoded).unwrap();
        assert!(matches!(
            decoded,
            OperatorMessage::Command {
                command: OperatorCommand::HallLayoutUpdate { .. }
            }
        ));

        let old_event: OperatorEvent = serde_json::from_str(
            r#"{"event":"server_config_changed","seq":7,"operator_enabled":true,"install_key":"key"}"#,
        )
        .unwrap();
        assert!(matches!(
            old_event,
            OperatorEvent::ServerConfigChanged {
                hall_layout: None,
                ..
            }
        ));
    }

    #[test]
    fn preset_commands_roundtrip_and_old_info_defaults() {
        let preset = PresetInfo {
            id: "user-1".into(),
            category: "Пользовательские".into(),
            name: "Блокировка".into(),
            description: "Тест".into(),
            shell: PresetShell::PowerShell,
            dangerous: true,
            script: "$x='{domain}'".into(),
            parameters: vec!["domain".into()],
            counter_preset_id: Some("user-2".into()),
            custom: true,
        };
        let command = OperatorMessage::Command {
            command: OperatorCommand::PresetSave {
                request_id: "req-3".into(),
                preset: preset.clone(),
            },
        };
        let decoded = OperatorMessage::decode(&command.encode().unwrap()).unwrap();
        assert!(matches!(
            decoded,
            OperatorMessage::Command {
                command: OperatorCommand::PresetSave { .. }
            }
        ));

        let delete = OperatorMessage::Command {
            command: OperatorCommand::PresetDelete {
                request_id: "req-4".into(),
                preset_id: preset.id.clone(),
            },
        };
        let decoded = OperatorMessage::decode(&delete.encode().unwrap()).unwrap();
        assert!(matches!(
            decoded,
            OperatorMessage::Command {
                command: OperatorCommand::PresetDelete { .. }
            }
        ));

        let old: PresetInfo = serde_json::from_str(
            r#"{
                "id":"old","category":"Категория","name":"Старый",
                "description":"Описание","shell":"cmd","dangerous":false,
                "script":"echo ok"
            }"#,
        )
        .unwrap();
        assert!(old.parameters.is_empty());
        assert!(old.counter_preset_id.is_none());
        assert!(!old.custom);
    }

    #[test]
    fn screen_commands_and_events_roundtrip() {
        let command = OperatorMessage::Command {
            command: OperatorCommand::ScreenStart {
                request_id: "screen-1".into(),
                target_agent_id: "pc-1".into(),
                fps: 20,
                quality: 60,
                scale: 0.75,
                control: true,
            },
        };
        assert!(matches!(
            OperatorMessage::decode(&command.encode().unwrap()).unwrap(),
            OperatorMessage::Command {
                command: OperatorCommand::ScreenStart { control: true, .. }
            }
        ));

        let input = OperatorMessage::Command {
            command: OperatorCommand::ScreenInput {
                target_agent_id: "pc-1".into(),
                input: crate::RemoteInputEvent::Key {
                    scan_code: 30,
                    vk_code: 65,
                    pressed: true,
                },
            },
        };
        assert!(matches!(
            OperatorMessage::decode(&input.encode().unwrap()).unwrap(),
            OperatorMessage::Command {
                command: OperatorCommand::ScreenInput { .. }
            }
        ));

        let event = OperatorEvent::ScreenFrame {
            seq: 9,
            frame: ScreenFrame {
                source_agent_id: "pc-1".into(),
                frame_seq: 4,
                width: 1280,
                height: 720,
                jpeg_base64: "anBlZw".into(),
                captured_ms: 10,
            },
        };
        let decoded: OperatorEvent =
            serde_json::from_str(&serde_json::to_string(&event).unwrap()).unwrap();
        assert!(matches!(
            decoded,
            OperatorEvent::ScreenFrame {
                frame: ScreenFrame { frame_seq: 4, .. },
                ..
            }
        ));
    }

    #[test]
    fn operation_entry_default_origin() {
        let raw = r#"{
            "timestamp": "2026-01-01T00:00:00Z",
            "operation_type": "run_bat",
            "agent_id": "pc-1",
            "task_id": "t-1",
            "file_name": "a.bat",
            "status": "completed",
            "exit_code": 0,
            "stdout": "",
            "stderr": "",
            "error": null,
            "details": ""
        }"#;
        let entry: OperationEntry = serde_json::from_str(raw).unwrap();
        assert_eq!(entry.origin, DEFAULT_OPERATION_ORIGIN);
    }
}
