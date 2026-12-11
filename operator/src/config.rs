use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use fleetcontrol_shared::DEFAULT_OPERATOR_PORT;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct OperatorConfig {
    #[serde(default)]
    pub settings: OperatorSettings,
    #[serde(default, rename = "server")]
    pub servers: Vec<ServerEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OperatorSettings {
    #[serde(default = "default_background_idle_minutes")]
    pub background_idle_minutes: u64,
    #[serde(default = "default_client_name")]
    pub client_name: String,
    #[serde(default)]
    pub rdp_username: String,
    #[serde(default)]
    pub rdp_password: String,
    #[serde(default)]
    pub rdp_saved_hosts: Vec<String>,
}

impl Default for OperatorSettings {
    fn default() -> Self {
        Self {
            background_idle_minutes: default_background_idle_minutes(),
            client_name: default_client_name(),
            rdp_username: String::new(),
            rdp_password: String::new(),
            rdp_saved_hosts: Vec::new(),
        }
    }
}

fn default_background_idle_minutes() -> u64 {
    10
}

fn default_client_name() -> String {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "operator".into())
}

fn new_server_id() -> String {
    format!("srv-{}", Uuid::new_v4())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerEntry {
    #[serde(default = "new_server_id")]
    pub id: String,
    pub label: String,
    pub addresses: Vec<String>,
    pub token: String,
    #[serde(default)]
    pub cert_pin: String,
    #[serde(default)]
    pub last_connected: Option<DateTime<Utc>>,
}

impl ServerEntry {
    pub fn new(label: String, addresses: Vec<String>, token: String) -> Self {
        Self {
            id: new_server_id(),
            label,
            addresses,
            token,
            cert_pin: String::new(),
            last_connected: None,
        }
    }
}

pub fn parse_addresses_csv(raw: &str) -> Vec<String> {
    raw.split([',', ';', '\n'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|addr| {
            if addr.contains(':') {
                addr.to_string()
            } else {
                format!("{addr}:{DEFAULT_OPERATOR_PORT}")
            }
        })
        .collect()
}

pub fn default_config_path() -> PathBuf {
    if let Ok(path) = std::env::var("FLEETCONTROL_OPERATOR_CONFIG") {
        return PathBuf::from(path);
    }
    let local = PathBuf::from("operator.toml");
    if local.exists() || cfg!(debug_assertions) {
        local
    } else if let Ok(appdata) = std::env::var("APPDATA") {
        PathBuf::from(appdata)
            .join("FleetControl")
            .join("operator.toml")
    } else {
        local
    }
}

pub fn default_log_dir(config_path: &Path) -> PathBuf {
    config_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| p.join("logs"))
        .unwrap_or_else(|| PathBuf::from("logs"))
}

pub fn load_or_create(path: &Path) -> Result<OperatorConfig> {
    if !path.exists() {
        let cfg = OperatorConfig::default();
        save_config(path, &cfg)?;
        return Ok(cfg);
    }
    let text = fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    let mut cfg: OperatorConfig =
        toml::from_str(&text).with_context(|| format!("parse {}", path.display()))?;
    let mut fixed = false;
    for srv in &mut cfg.servers {
        if srv.id.trim().is_empty() {
            srv.id = new_server_id();
            fixed = true;
        }
    }
    if fixed {
        let _ = save_config(path, &cfg);
    }
    Ok(cfg)
}

pub fn save_config(path: &Path, config: &OperatorConfig) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).ok();
        }
    }
    let serialized = toml::to_string_pretty(config).context("serialize operator config")?;
    let temp = path.with_extension("toml.tmp");
    fs::write(&temp, &serialized).with_context(|| format!("write {}", temp.display()))?;
    fs::rename(&temp, path).with_context(|| format!("replace {}", path.display()))?;
    restrict_file_acl_current_user(path);
    Ok(())
}

fn restrict_file_acl_current_user(path: &Path) {
    if !cfg!(windows) || !path.exists() {
        return;
    }
    let Ok(username) = std::env::var("USERNAME") else {
        return;
    };
    if username.is_empty() {
        return;
    }
    let mut cmd = std::process::Command::new("icacls");
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let _ = cmd
        .arg(path)
        .args(["/inheritance:r", "/grant:r", &format!("{username}:F")])
        .output();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_multi_addresses_with_default_port() {
        let parsed = parse_addresses_csv("203.0.113.10:9002, 192.168.1.2, 10.0.0.5:9100");
        assert_eq!(
            parsed,
            vec!["203.0.113.10:9002", "192.168.1.2:9002", "10.0.0.5:9100"]
        );
    }

    #[test]
    fn config_roundtrip() {
        let path =
            std::env::temp_dir().join(format!("fc-operator-cfg-test-{}.toml", Uuid::new_v4()));
        let mut cfg = OperatorConfig::default();
        cfg.servers.push(ServerEntry::new(
            "Кабинет 204".into(),
            vec!["203.0.113.10:9002".into(), "192.168.1.2:9002".into()],
            "fkc_operator_test_token_000000000000000000000000".into(),
        ));
        save_config(&path, &cfg).unwrap();
        let loaded = load_or_create(&path).unwrap();
        assert_eq!(loaded.servers.len(), 1);
        assert_eq!(loaded.servers[0].label, "Кабинет 204");
        assert_eq!(loaded.servers[0].addresses.len(), 2);
        let _ = fs::remove_file(&path);
    }
}
