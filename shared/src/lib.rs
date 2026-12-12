pub mod operator;
pub mod tls_client;

pub use operator::{
    default_operation_origin, AgentState, AgentStatus, ConsoleSessionState, DeployHostResult,
    DeployProgressInfo, DiscoveredHostInfo, HallLayout, HallZone, InstallerShareInfo,
    JournalFilter, OperationEntry, OperatorCommand, OperatorEvent, OperatorKeyInfo,
    OperatorMessage, PresetInfo, PresetShell, ScanProgressInfo, ScreenFrame, ServerInfo,
    TransferProgressState, DEFAULT_OPERATION_ORIGIN, DEFAULT_OPERATOR_PORT,
    OPERATOR_PROTOCOL_VERSION,
};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

// Версия 2: транспорт переведён на TLS с pinning сертификата сервера.
// Агенты и серверы версии 1 (plaintext TCP) несовместимы с версией 2.
pub const PROTOCOL_VERSION: u8 = 2;
pub const DEFAULT_PORT: u16 = 9000;
pub const DEFAULT_MAX_MESSAGE_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_SCREEN_FRAME_BASE64_BYTES: usize = 2 * 1024 * 1024;
pub const SCREEN_MIN_FPS: u32 = 1;
pub const SCREEN_MAX_FPS: u32 = 30;
pub const SCREEN_MIN_QUALITY: u32 = 10;
pub const SCREEN_MAX_QUALITY: u32 = 95;
pub const SCREEN_MIN_SCALE: f32 = 0.25;
pub const SCREEN_MAX_SCALE: f32 = 1.0;

pub fn clamp_screen_params(fps: u32, quality: u32, scale: f32) -> (u32, u32, f32) {
    (
        fps.clamp(SCREEN_MIN_FPS, SCREEN_MAX_FPS),
        quality.clamp(SCREEN_MIN_QUALITY, SCREEN_MAX_QUALITY),
        scale.clamp(SCREEN_MIN_SCALE, SCREEN_MAX_SCALE),
    )
}

pub type AgentId = String;
pub type CommandId = String;
pub type TransferId = String;
pub type SessionId = String;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TaskStatus {
    Queued,
    Running,
    Completed,
    Failed,
    Timeout,
    Rejected,
    Cancelled,
}

impl TaskStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Running => "running",
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Timeout => "timeout",
            Self::Rejected => "rejected",
            Self::Cancelled => "cancelled",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunBatAction {
    pub path: String,
    #[serde(default)]
    pub working_dir: Option<String>,
    #[serde(default)]
    pub arguments: Vec<String>,
    #[serde(default = "default_timeout")]
    pub timeout_sec: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShadowTarget {
    pub agent_id: AgentId,
    pub ip: String,
    pub session_id: u32,
    pub control: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RemoteMouseButton {
    Left,
    Right,
    Middle,
    X1,
    X2,
}

/// Входное событие для нативного screen stream. Координаты мыши нормализованы
/// в 0..1 относительно primary monitor удалённого ПК.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RemoteInputEvent {
    MouseMove {
        x: f32,
        y: f32,
    },
    MouseButton {
        x: f32,
        y: f32,
        button: RemoteMouseButton,
        pressed: bool,
    },
    MouseWheel {
        x: f32,
        y: f32,
        delta_x: i32,
        delta_y: i32,
    },
    Key {
        scan_code: u16,
        vk_code: u16,
        pressed: bool,
    },
    LockWorkstation,
    CtrlAltDelete,
    AltTab,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AfterAction {
    RunBat(RunBatAction),
}

fn default_timeout() -> u64 {
    300
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Message {
    Register {
        protocol_version: u8,
        agent_id: AgentId,
        hostname: String,
        ip: String,
        agent_version: String,
        os: String,
        #[serde(default)]
        token: Option<String>,
        #[serde(default)]
        install_key: Option<String>,
        #[serde(default)]
        mac_address: Option<String>,
        started_at: DateTime<Utc>,
        capabilities: Vec<String>,
    },
    RegisterResult {
        ok: bool,
        message: String,
        #[serde(default)]
        agent_token: Option<String>,
        #[serde(default)]
        status: Option<String>,
    },
    Heartbeat {
        agent_id: AgentId,
        #[serde(default)]
        active_session_id: Option<u32>,
        #[serde(default)]
        os: Option<String>,
    },
    Pong,
    TokenRotate {
        new_token: String,
    },
    TokenRotateAck {
        ok: bool,
        #[serde(default)]
        error: Option<String>,
    },
    RunBat {
        command_id: CommandId,
        path: String,
        #[serde(default)]
        working_dir: Option<String>,
        #[serde(default)]
        arguments: Vec<String>,
        timeout_sec: u64,
    },
    ShadowPrepare {
        command_id: CommandId,
        control: bool,
    },
    ShadowPrepareResult {
        command_id: CommandId,
        ok: bool,
        #[serde(default)]
        session_id: Option<u32>,
        #[serde(default)]
        error: Option<String>,
    },
    BatResult {
        command_id: CommandId,
        status: TaskStatus,
        #[serde(default)]
        exit_code: Option<i32>,
        #[serde(default)]
        stdout: String,
        #[serde(default)]
        stderr: String,
        started_at: DateTime<Utc>,
        finished_at: DateTime<Utc>,
        #[serde(default)]
        error: Option<String>,
    },
    FileBegin {
        transfer_id: TransferId,
        file_name: String,
        size_bytes: u64,
        sha256: String,
        destination: String,
        #[serde(default)]
        after_action: Option<AfterAction>,
    },
    FileChunk {
        transfer_id: TransferId,
        offset: u64,
        data_base64: String,
    },
    FileEnd {
        transfer_id: TransferId,
    },
    FileCancel {
        transfer_id: TransferId,
        #[serde(default)]
        reason: Option<String>,
    },
    FileResult {
        transfer_id: TransferId,
        status: TaskStatus,
        sha256_ok: bool,
        #[serde(default)]
        saved_path: Option<String>,
        #[serde(default)]
        action_status: Option<TaskStatus>,
        #[serde(default)]
        exit_code: Option<i32>,
        #[serde(default)]
        stdout: String,
        #[serde(default)]
        stderr: String,
        #[serde(default)]
        error: Option<String>,
    },
    ConsoleOpen {
        session_id: SessionId,
        shell: String,
        columns: u16,
        rows: u16,
        idle_timeout_sec: u64,
    },
    ConsoleOpened {
        session_id: SessionId,
        ok: bool,
        #[serde(default)]
        error: Option<String>,
    },
    ConsoleInput {
        session_id: SessionId,
        data: String,
    },
    ConsoleOutput {
        session_id: SessionId,
        data: String,
    },
    ConsoleClose {
        session_id: SessionId,
    },
    ConsoleClosed {
        session_id: SessionId,
        reason: String,
    },
    ScreenStart {
        fps: u32,
        quality: u32,
        scale: f32,
        control: bool,
    },
    ScreenUpdate {
        fps: u32,
        quality: u32,
        scale: f32,
    },
    ScreenStop,
    ScreenInput {
        input: RemoteInputEvent,
    },
    ScreenFrame {
        frame_seq: u64,
        width: u32,
        height: u32,
        jpeg_base64: String,
        captured_ms: u64,
    },
    ScreenStopped {
        reason: String,
    },
    ScreenError {
        message: String,
    },
    Error {
        message: String,
    },
}

impl Message {
    pub fn encode(&self) -> serde_json::Result<String> {
        let mut encoded = serde_json::to_string(self)?;
        encoded.push('\n');
        Ok(encoded)
    }

    pub fn decode(line: &str) -> serde_json::Result<Self> {
        serde_json::from_str(line.trim_end())
    }
}

/// Constant-time сравнение строк по байтам: для токенов и ключей обычный `==`
/// теоретически допускает timing-атаку по времени ответа сервера.
pub fn constant_time_eq(a: &str, b: &str) -> bool {
    use subtle::ConstantTimeEq;
    a.as_bytes().ct_eq(b.as_bytes()).into()
}

pub fn utc_now() -> DateTime<Utc> {
    Utc::now()
}

pub fn generate_install_key() -> String {
    format!("fkc_install_{}", random_hex_32())
}

pub fn generate_agent_token() -> String {
    format!("fkc_agent_{}", random_hex_32())
}

pub fn generate_operator_token() -> String {
    format!("fkc_operator_{}", random_hex_32())
}

fn random_hex_32() -> String {
    use rand::RngCore;
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub fn sha256_hex(data: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(data.as_bytes());
    hex::encode(hasher.finalize())
}

pub fn truncate_utf8(mut value: String, max_bytes: usize) -> (String, bool) {
    if value.len() <= max_bytes {
        return (value, false);
    }
    let mut end = max_bytes;
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    value.truncate(end);
    (value, true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protocol_roundtrip() {
        let msg = Message::RunBat {
            command_id: "cmd-1".into(),
            path: "C:\\test.bat".into(),
            working_dir: None,
            arguments: vec![],
            timeout_sec: 30,
        };
        let encoded = msg.encode().unwrap();
        assert!(encoded.ends_with('\n'));
        let decoded = Message::decode(&encoded).unwrap();
        assert!(matches!(decoded, Message::RunBat { .. }));
    }

    #[test]
    fn heartbeat_defaults_and_roundtrip() {
        let legacy: Message =
            serde_json::from_str(r#"{"type":"heartbeat","agent_id":"pc-1"}"#).unwrap();
        match legacy {
            Message::Heartbeat {
                active_session_id,
                os,
                ..
            } => {
                assert_eq!(active_session_id, None);
                assert_eq!(os, None);
            }
            other => panic!("unexpected message: {other:?}"),
        }

        let msg = Message::Heartbeat {
            agent_id: "pc-1".into(),
            active_session_id: Some(3),
            os: Some("Windows 11 Pro".into()),
        };
        let decoded = Message::decode(&msg.encode().unwrap()).unwrap();
        match decoded {
            Message::Heartbeat {
                active_session_id,
                os,
                ..
            } => {
                assert_eq!(active_session_id, Some(3));
                assert_eq!(os.as_deref(), Some("Windows 11 Pro"));
            }
            other => panic!("unexpected message: {other:?}"),
        }
    }

    #[test]
    fn shadow_prepare_roundtrip() {
        let request = Message::ShadowPrepare {
            command_id: "shadow-1".into(),
            control: true,
        };
        let decoded = Message::decode(&request.encode().unwrap()).unwrap();
        match decoded {
            Message::ShadowPrepare { control, .. } => assert!(control),
            other => panic!("unexpected message: {other:?}"),
        }

        let result = Message::ShadowPrepareResult {
            command_id: "shadow-1".into(),
            ok: true,
            session_id: Some(7),
            error: None,
        };
        let decoded = Message::decode(&result.encode().unwrap()).unwrap();
        match decoded {
            Message::ShadowPrepareResult { ok, session_id, .. } => {
                assert!(ok);
                assert_eq!(session_id, Some(7));
            }
            other => panic!("unexpected message: {other:?}"),
        }
    }

    #[test]
    fn screen_messages_roundtrip() {
        let start = Message::ScreenStart {
            fps: 20,
            quality: 60,
            scale: 0.75,
            control: true,
        };
        assert!(matches!(
            Message::decode(&start.encode().unwrap()).unwrap(),
            Message::ScreenStart {
                fps: 20,
                quality: 60,
                control: true,
                ..
            }
        ));

        let input = Message::ScreenInput {
            input: RemoteInputEvent::MouseButton {
                x: 0.25,
                y: 0.5,
                button: RemoteMouseButton::Left,
                pressed: true,
            },
        };
        assert!(matches!(
            Message::decode(&input.encode().unwrap()).unwrap(),
            Message::ScreenInput {
                input: RemoteInputEvent::MouseButton { pressed: true, .. }
            }
        ));

        let frame = Message::ScreenFrame {
            frame_seq: 42,
            width: 1280,
            height: 720,
            jpeg_base64: "anBlZw".into(),
            captured_ms: 123_456,
        };
        match Message::decode(&frame.encode().unwrap()).unwrap() {
            Message::ScreenFrame {
                frame_seq,
                width,
                height,
                jpeg_base64,
                captured_ms,
            } => {
                assert_eq!(frame_seq, 42);
                assert_eq!((width, height), (1280, 720));
                assert_eq!(jpeg_base64, "anBlZw");
                assert_eq!(captured_ms, 123_456);
            }
            other => panic!("unexpected message: {other:?}"),
        }
    }

    #[test]
    fn truncation_respects_utf8() {
        let input = "привет мир".repeat(100);
        let (out, truncated) = truncate_utf8(input, 25);
        assert!(truncated);
        assert!(out.len() <= 25);
    }

    #[test]
    fn truncation_never_panics_inside_multibyte_char() {
        let input = "привет".to_string();
        for max_bytes in [0, 1, 2, 3, 5, 24] {
            let (out, truncated) = truncate_utf8(input.clone(), max_bytes);
            assert!(out.len() <= max_bytes);
            if max_bytes < input.len() {
                assert!(truncated);
            }
        }
        let (out, _) = truncate_utf8("привет".into(), 1);
        assert!(out.is_empty());
        let (out, _) = truncate_utf8("привет".into(), 3);
        assert_eq!(out, "п");
    }
}
