use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    fs,
    path::{Path, PathBuf},
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerConfig {
    pub server: ServerSection,
    #[serde(default)]
    pub operator: OperatorSection,
    pub files: FilesSection,
    pub security: SecuritySection,
    pub execution: ExecutionSection,
    pub console: ConsoleSection,
    pub logging: LoggingSection,
    #[serde(default)]
    pub wol: WolSection,
    #[serde(default)]
    pub rdp: RdpSection,
    #[serde(default)]
    pub custom_presets: Vec<CustomPresetSection>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OperatorSection {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_operator_bind")]
    pub bind_address: String,
    #[serde(default = "default_operator_port")]
    pub port: u16,
}

impl Default for OperatorSection {
    fn default() -> Self {
        Self {
            enabled: true,
            bind_address: default_operator_bind(),
            port: default_operator_port(),
        }
    }
}

fn default_operator_bind() -> String {
    "0.0.0.0".into()
}

fn default_operator_port() -> u16 {
    fleetcontrol_shared::DEFAULT_OPERATOR_PORT
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerSection {
    pub bind_address: String,
    pub port: u16,
    pub max_agents: usize,
    pub max_concurrent_transfers: usize,
    pub chunk_size_bytes: usize,
    #[serde(default = "default_max_message_bytes")]
    pub max_message_bytes: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FilesSection {
    pub storage_dir: String,
    pub max_file_size_mb: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecuritySection {
    /// Ключ первичной установки: даёт новому агенту только право зарегистрироваться
    /// и получить постоянный agent token.
    #[serde(default)]
    pub install_key: String,
    /// Автоматически подтверждать новые ПК (false = статус Pending до одобрения администратором).
    #[serde(default)]
    pub allow_auto_approve: bool,
    /// Legacy fallback/shared token. Prefer per-agent enrollment for production.
    #[serde(default)]
    pub agent_token: String,
    #[serde(default)]
    pub agent_tokens: HashMap<String, String>,
    #[serde(default = "default_max_registration_attempts")]
    pub max_registration_attempts_per_ip: u32,
    #[serde(default = "default_registration_window")]
    pub registration_window_sec: u64,
    pub allowed_file_dirs: Vec<String>,
    pub allowed_extensions: Vec<String>,
}

fn default_max_registration_attempts() -> u32 {
    10
}

fn default_registration_window() -> u64 {
    300
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WolSection {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_broadcast")]
    pub broadcast_address: String,
    #[serde(default = "default_wol_port")]
    pub port: u16,
}

impl Default for WolSection {
    fn default() -> Self {
        Self {
            enabled: true,
            broadcast_address: default_broadcast(),
            port: default_wol_port(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RdpSection {
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub saved_hosts: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CustomPresetSection {
    pub id: String,
    pub category: String,
    pub name: String,
    pub description: String,
    pub shell: fleetcontrol_shared::PresetShell,
    #[serde(default)]
    pub dangerous: bool,
    pub script: String,
}

fn default_true() -> bool {
    true
}

fn default_broadcast() -> String {
    "255.255.255.255".into()
}

fn default_wol_port() -> u16 {
    9
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecutionSection {
    pub default_timeout_sec: u64,
    pub max_timeout_sec: u64,
    pub max_output_bytes: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConsoleSection {
    pub enabled: bool,
    pub max_sessions: usize,
    pub idle_timeout_sec: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoggingSection {
    pub file: String,
    pub level: String,
    #[serde(default = "default_journal")]
    pub journal_file: String,
}

fn default_max_message_bytes() -> usize {
    fleetcontrol_shared::DEFAULT_MAX_MESSAGE_BYTES
}

fn default_journal() -> String {
    "fleetcontrol-journal.db".to_string()
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            server: ServerSection {
                bind_address: "0.0.0.0".into(),
                port: fleetcontrol_shared::DEFAULT_PORT,
                max_agents: 200,
                max_concurrent_transfers: 20,
                chunk_size_bytes: 1024 * 1024,
                max_message_bytes: fleetcontrol_shared::DEFAULT_MAX_MESSAGE_BYTES,
            },
            operator: OperatorSection::default(),
            files: FilesSection {
                storage_dir: "C:\\ProgramData\\FleetControl\\server_files".into(),
                max_file_size_mb: 2048,
            },
            security: SecuritySection {
                install_key: fleetcontrol_shared::generate_install_key(),
                allow_auto_approve: false,
                // Legacy общий токен по умолчанию ВЫКЛЮЧЕН (пустая строка).
                // Это осознанный opt-in для старых установок, а не silently включённый
                // fleet-wide секрет. Основной путь — per-agent токены через enrollment.
                agent_token: String::new(),
                agent_tokens: HashMap::new(),
                max_registration_attempts_per_ip: default_max_registration_attempts(),
                registration_window_sec: default_registration_window(),
                allowed_file_dirs: vec!["C:\\ProgramData\\FleetControl\\files".into()],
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
            },
            console: ConsoleSection {
                enabled: true,
                max_sessions: 20,
                idle_timeout_sec: 900,
            },
            logging: LoggingSection {
                file: "fleetcontrol-server.log".into(),
                level: "info".into(),
                journal_file: default_journal(),
            },
            wol: WolSection::default(),
            rdp: RdpSection::default(),
            custom_presets: Vec::new(),
        }
    }
}

pub fn default_config_path() -> PathBuf {
    if let Ok(path) = std::env::var("FLEETCONTROL_SERVER_CONFIG") {
        return PathBuf::from(path);
    }
    let local = PathBuf::from("server.toml");
    if local.exists() || cfg!(debug_assertions) {
        local
    } else {
        PathBuf::from(r"C:\ProgramData\FleetControl\server.toml")
    }
}

pub fn load_or_create(path: &Path) -> Result<ServerConfig> {
    if !path.exists() {
        let config = ServerConfig::default();
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).ok();
        }
        let serialized =
            toml::to_string_pretty(&config).context("serialize default server config")?;
        fs::write(path, serialized).with_context(|| format!("write {}", path.display()))?;
        crate::tls::restrict_file_acl(path);
        validate_config(&config)?;
        return Ok(config);
    }
    // Конфиг содержит install key и RDP-пароль: даже если файл создан давно
    // без ограничений, при каждом запуске восстанавливаем restrictive ACL.
    crate::tls::restrict_file_acl(path);
    let text = fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    let config: ServerConfig =
        toml::from_str(&text).with_context(|| format!("parse {}", path.display()))?;
    validate_config(&config)?;
    Ok(config)
}

fn validate_config(config: &ServerConfig) -> Result<()> {
    if !config.security.agent_token.is_empty() && config.security.agent_token.len() < 32 {
        bail!("security.agent_token must be at least 32 characters");
    }
    if !config.security.install_key.is_empty() && config.security.install_key.len() < 32 {
        bail!("security.install_key must be at least 32 characters");
    }
    if config.security.agent_token.is_empty() && config.security.install_key.is_empty() {
        bail!("either security.install_key or security.agent_token must be configured");
    }
    for (agent_id, token) in &config.security.agent_tokens {
        if token.len() < 32 {
            bail!("security.agent_tokens.{agent_id} must be at least 32 characters");
        }
    }
    if config.server.chunk_size_bytes == 0 {
        bail!("server.chunk_size_bytes must be positive");
    }
    if config.server.max_message_bytes < 64 * 1024 {
        bail!("server.max_message_bytes must be at least 65536");
    }
    if config.operator.enabled && config.operator.port == 0 {
        bail!("operator.port must be positive");
    }
    if config.wol.enabled {
        if config
            .wol
            .broadcast_address
            .parse::<std::net::Ipv4Addr>()
            .is_err()
        {
            // WoL работает только по IPv4 UDP broadcast — IPv6 должен отклоняться
            // при конфигурации, а не падать в runtime.
            bail!("wol.broadcast_address must be a valid IPv4 address");
        }
        if config.wol.port == 0 {
            bail!("wol.port must be positive");
        }
    }
    Ok(())
}

/// Обновляет install key в файле конфигурации, сохраняя остальные настройки.
pub fn update_install_key(path: &Path, new_key: &str) -> Result<()> {
    let text = fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    let mut value: toml::Value =
        toml::from_str(&text).with_context(|| format!("parse {}", path.display()))?;
    let table = value
        .as_table_mut()
        .context("server config is not a toml table")?;
    let security = table
        .entry("security".to_string())
        .or_insert_with(|| toml::Value::Table(toml::map::Map::new()));
    let security_table = security
        .as_table_mut()
        .context("security section is not a table")?;
    security_table.insert(
        "install_key".to_string(),
        toml::Value::String(new_key.to_string()),
    );
    let serialized = toml::to_string_pretty(&value).context("serialize config")?;
    // Атомарная замена: пишем во временный файл в том же каталоге, сбрасываем на диск
    // и только потом переименовываем — при сбое питания конфиг не останется усечённым.
    let temp_path = path.with_extension("toml.tmp");
    fs::write(&temp_path, &serialized).with_context(|| format!("write {}", temp_path.display()))?;
    fs::rename(&temp_path, path)
        .with_context(|| format!("replace {} with updated config", path.display()))?;
    // Атомарная замена создаёт НОВЫЙ файл с ACL каталога, а не старого server.toml:
    // restrictive ACL надо применить заново, иначе install key становится читаемым
    // локальным пользователям после первой же ротации.
    crate::tls::restrict_file_acl(path);
    Ok(())
}

pub fn update_rdp(path: &Path, rdp: &RdpSection) -> Result<()> {
    let text = fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    let mut value: toml::Value =
        toml::from_str(&text).with_context(|| format!("parse {}", path.display()))?;
    let table = value
        .as_table_mut()
        .context("server config is not a toml table")?;
    table.insert(
        "rdp".to_string(),
        toml::Value::try_from(rdp).context("serialize rdp section")?,
    );
    let serialized = toml::to_string_pretty(&value).context("serialize config")?;
    let temp_path = path.with_extension("toml.tmp");
    fs::write(&temp_path, &serialized).with_context(|| format!("write {}", temp_path.display()))?;
    fs::rename(&temp_path, path)
        .with_context(|| format!("replace {} with updated config", path.display()))?;
    crate::tls::restrict_file_acl(path);
    Ok(())
}

pub fn update_custom_presets(path: &Path, presets: &[CustomPresetSection]) -> Result<()> {
    let text = fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    let mut value: toml::Value =
        toml::from_str(&text).with_context(|| format!("parse {}", path.display()))?;
    let table = value
        .as_table_mut()
        .context("server config is not a toml table")?;
    table.insert(
        "custom_presets".to_string(),
        toml::Value::try_from(presets).context("serialize custom presets")?,
    );
    let serialized = toml::to_string_pretty(&value).context("serialize config")?;
    let temp_path = path.with_extension("toml.tmp");
    fs::write(&temp_path, &serialized).with_context(|| format!("write {}", temp_path.display()))?;
    fs::rename(&temp_path, path)
        .with_context(|| format!("replace {} with updated config", path.display()))?;
    crate::tls::restrict_file_acl(path);
    Ok(())
}

pub fn update_operator_enabled(path: &Path, enabled: bool) -> Result<()> {
    let text = fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    let mut value: toml::Value =
        toml::from_str(&text).with_context(|| format!("parse {}", path.display()))?;
    let table = value
        .as_table_mut()
        .context("server config is not a toml table")?;
    let operator = table
        .entry("operator".to_string())
        .or_insert_with(|| toml::Value::Table(toml::map::Map::new()));
    let operator_table = operator
        .as_table_mut()
        .context("operator section is not a table")?;
    operator_table.insert("enabled".to_string(), toml::Value::Boolean(enabled));
    let serialized = toml::to_string_pretty(&value).context("serialize config")?;
    let temp_path = path.with_extension("toml.tmp");
    fs::write(&temp_path, &serialized).with_context(|| format!("write {}", temp_path.display()))?;
    fs::rename(&temp_path, path)
        .with_context(|| format!("replace {} with updated config", path.display()))?;
    crate::tls::restrict_file_acl(path);
    Ok(())
}
