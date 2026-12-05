use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    path::{Path, PathBuf},
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentConfig {
    pub agent: AgentSection,
    pub files: FilesSection,
    pub execution: ExecutionSection,
    pub console: ConsoleSection,
    pub logging: LoggingSection,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentSection {
    pub id: String,
    pub server: String,
    /// Ключ первичной установки: используется один раз для получения постоянного agent token.
    #[serde(default)]
    pub install_key: String,
    /// Legacy/резервный токен. Постоянный токен хранится в файле agent.token рядом с конфигурацией.
    #[serde(default)]
    pub token: String,
    pub reconnect_delay_sec: u64,
    pub max_reconnect_delay_sec: u64,
    #[serde(default = "default_heartbeat_interval")]
    pub heartbeat_interval_sec: u64,
    #[serde(default = "default_dead_connection")]
    pub dead_connection_timeout_sec: u64,
}

fn default_heartbeat_interval() -> u64 {
    15
}

fn default_dead_connection() -> u64 {
    45
}

/// Путь к файлу с постоянным токеном агента — рядом с конфигурацией.
pub fn token_file_path(config_path: &Path) -> PathBuf {
    config_path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .join("agent.token")
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FilesSection {
    pub storage_dir: String,
    #[serde(default)]
    pub allowed_dirs: Vec<String>,
    pub max_file_size_mb: u64,
    pub allowed_extensions: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecutionSection {
    pub default_timeout_sec: u64,
    pub max_timeout_sec: u64,
    pub max_output_bytes: usize,
    pub create_no_window: bool,
    #[serde(default)]
    pub allow_executables: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConsoleSection {
    pub enabled: bool,
    pub default_shell: String,
    pub allowed_shells: Vec<String>,
    pub idle_timeout_sec: u64,
    pub max_sessions: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoggingSection {
    pub file: String,
    pub level: String,
}

impl Default for AgentConfig {
    fn default() -> Self {
        let hostname = std::env::var("COMPUTERNAME").unwrap_or_else(|_| "unknown".into());
        let id = sanitize_agent_id(&hostname);
        Self {
            agent: AgentSection {
                id,
                server: "127.0.0.1:9000".into(),
                install_key: String::new(),
                token: String::new(),
                reconnect_delay_sec: 5,
                max_reconnect_delay_sec: 60,
                heartbeat_interval_sec: 15,
                dead_connection_timeout_sec: 45,
            },
            files: FilesSection {
                storage_dir: r"C:\ProgramData\FleetControl\files".into(),
                allowed_dirs: vec![r"C:\ProgramData\FleetControl\files".into()],
                max_file_size_mb: 2048,
                allowed_extensions: vec![
                    ".bat".into(),
                    ".cmd".into(),
                    ".exe".into(),
                    ".msi".into(),
                    ".zip".into(),
                    ".ps1".into(),
                    ".txt".into(),
                    ".json".into(),
                    ".ini".into(),
                    ".cfg".into(),
                ],
            },
            execution: ExecutionSection {
                default_timeout_sec: 300,
                max_timeout_sec: 1800,
                max_output_bytes: 1024 * 1024,
                create_no_window: true,
                allow_executables: false,
            },
            console: ConsoleSection {
                enabled: false,
                default_shell: "cmd".into(),
                allowed_shells: vec!["cmd".into(), "powershell".into()],
                idle_timeout_sec: 300,
                max_sessions: 2,
            },
            logging: LoggingSection {
                file: r"C:\ProgramData\FleetControl\logs\agent.log".into(),
                level: "info".into(),
            },
        }
    }
}

fn sanitize_agent_id(hostname: &str) -> String {
    let mut id: String = hostname
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '-' {
                ch.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    while id.contains("--") {
        id = id.replace("--", "-");
    }
    let id = id.trim_matches('-');
    if id.is_empty() {
        "pc-unknown".into()
    } else {
        format!("pc-{id}")
    }
}

pub fn default_config_path() -> PathBuf {
    if let Ok(path) = std::env::var("FLEETCONTROL_AGENT_CONFIG") {
        return PathBuf::from(path);
    }
    let local = PathBuf::from("agent.toml");
    if local.exists() || cfg!(debug_assertions) {
        local
    } else {
        PathBuf::from(r"C:\ProgramData\FleetControl\agent.toml")
    }
}

pub fn load_or_create(path: &Path) -> Result<AgentConfig> {
    if !path.exists() {
        let config = AgentConfig::default();
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).ok();
        }
        fs::create_dir_all(&config.files.storage_dir).ok();
        let serialized =
            toml::to_string_pretty(&config).context("serialize default agent config")?;
        fs::write(path, serialized).with_context(|| format!("write {}", path.display()))?;
        return Ok(config);
    }
    let text = fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    let mut config: AgentConfig =
        toml::from_str(&text).with_context(|| format!("parse {}", path.display()))?;
    // "auto" — маркер удалённой установки с сервера: реальный id заранее неизвестен,
    // поэтому выводим его из имени компьютера при первом запуске.
    if config.agent.id.is_empty() || config.agent.id == "auto" {
        let hostname = std::env::var("COMPUTERNAME").unwrap_or_else(|_| "unknown".into());
        config.agent.id = sanitize_agent_id(&hostname);
    }
    if config.files.allowed_dirs.is_empty() {
        config
            .files
            .allowed_dirs
            .push(config.files.storage_dir.clone());
    }
    fs::create_dir_all(&config.files.storage_dir).ok();
    if !config.agent.token.is_empty() && config.agent.token.len() < 32 {
        bail!("agent token must be at least 32 characters long");
    }
    if config.agent.token.is_empty() && config.agent.install_key.is_empty() {
        tracing::warn!(
            "neither agent.token nor agent.install_key configured; enrollment requires install_key"
        );
    }
    Ok(config)
}
