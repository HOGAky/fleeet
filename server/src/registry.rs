use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
pub use fleetcontrol_shared::AgentStatus;
use fleetcontrol_shared::{HallLayout, HallZone};
use rusqlite::{params, Connection, OptionalExtension};
use std::path::Path;
use std::sync::{Arc, Mutex};
use uuid::Uuid;

#[derive(Debug, Clone)]
pub struct OperatorRecord {
    pub operator_id: String,
    pub token_hash: String,
    pub label: String,
    pub created_at: DateTime<Utc>,
    pub last_seen: Option<DateTime<Utc>>,
    pub revoked: bool,
}

#[derive(Debug, Clone)]
pub struct AgentRecord {
    pub agent_id: String,
    pub token_hash: Option<String>,
    pub hostname: String,
    pub mac_address: Option<String>,
    pub last_ip: String,
    pub agent_version: String,
    pub os: String,
    pub status: AgentStatus,
    pub created_at: DateTime<Utc>,
    pub last_seen: Option<DateTime<Utc>>,
    /// Пользовательская метка ПК («ряд 1, место 3» и т.п.) — задаётся администратором
    /// в GUI, хранится только на сервере. Пустая = не задана, показывается agent_id.
    pub display_name: String,
    pub display_number: Option<String>,
    pub zone_name: Option<String>,
    pub grid_x: Option<i32>,
    pub grid_y: Option<i32>,
    pub notes: Option<String>,
    pub active_session_id: Option<u32>,
}

#[derive(Clone)]
pub struct Registry {
    connection: Arc<Mutex<Connection>>,
}

impl Registry {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).ok();
        }
        let connection =
            Connection::open(path).with_context(|| format!("open registry {}", path.display()))?;
        connection.execute_batch(
            r#"
            PRAGMA journal_mode = WAL;
-- Версия схемы для будущих миграций: при изменении структуры
            -- инкрементируем и выполняем ALTER-миграцию по user_version.
            PRAGMA user_version = 1;
            CREATE TABLE IF NOT EXISTS pending_rotations (
                agent_id TEXT PRIMARY KEY,
                new_hash TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS agents (
                agent_id TEXT PRIMARY KEY,
                token_hash TEXT,
                hostname TEXT NOT NULL DEFAULT '',
                mac_address TEXT,
                last_ip TEXT NOT NULL DEFAULT '',
                agent_version TEXT NOT NULL DEFAULT '',
                os TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL DEFAULT 'pending',
                created_at TEXT NOT NULL,
                last_seen TEXT
            );
            CREATE TABLE IF NOT EXISTS operators (
                operator_id TEXT PRIMARY KEY,
                token_hash TEXT NOT NULL,
                label TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL,
                last_seen TEXT,
                revoked INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS hall_layout (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                columns INTEGER NOT NULL DEFAULT 8,
                rows INTEGER NOT NULL DEFAULT 4
            );
            CREATE TABLE IF NOT EXISTS hall_zones (
                zone_id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                grid_x INTEGER NOT NULL,
                grid_y INTEGER NOT NULL,
                columns INTEGER NOT NULL,
                rows INTEGER NOT NULL
            );
            "#,
        )?;
        // Миграция: колонка display_name появилась позже CREATE TABLE. ADD COLUMN
        // идемпотентно-игнорируем: ошибка 'duplicate column name' означает, что
        // миграция уже применена, — это штатная ситуация, а не сбой.
        let _ = connection.execute(
            "ALTER TABLE agents ADD COLUMN display_name TEXT NOT NULL DEFAULT ''",
            [],
        );
        for migration in [
            "ALTER TABLE agents ADD COLUMN display_number TEXT",
            "ALTER TABLE agents ADD COLUMN zone_name TEXT",
            "ALTER TABLE agents ADD COLUMN grid_x INTEGER",
            "ALTER TABLE agents ADD COLUMN grid_y INTEGER",
            "ALTER TABLE agents ADD COLUMN notes TEXT",
            "ALTER TABLE agents ADD COLUMN active_session_id INTEGER",
        ] {
            let _ = connection.execute(migration, []);
        }
        Ok(Self {
            connection: Arc::new(Mutex::new(connection)),
        })
    }

    pub fn upsert_enrolled(&self, record: &AgentRecord) -> Result<()> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| anyhow::anyhow!("registry lock poisoned"))?;
        connection.execute(
            "INSERT INTO agents(agent_id, token_hash, hostname, mac_address, last_ip, agent_version, os, status, created_at, last_seen, display_name, display_number, zone_name, grid_x, grid_y, notes, active_session_id)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)
             ON CONFLICT(agent_id) DO UPDATE SET
                token_hash=excluded.token_hash,
                hostname=excluded.hostname,
                mac_address=excluded.mac_address,
                last_ip=excluded.last_ip,
                agent_version=excluded.agent_version,
                os=excluded.os,
                status=excluded.status,
                last_seen=excluded.last_seen",
            params![
                record.agent_id,
                record.token_hash,
                record.hostname,
                record.mac_address,
                record.last_ip,
                record.agent_version,
                record.os,
                record.status.as_str(),
                record.created_at.to_rfc3339(),
                record.last_seen.map(|time| time.to_rfc3339()),
                record.display_name,
                record.display_number,
                record.zone_name,
                record.grid_x,
                record.grid_y,
                record.notes,
                record.active_session_id,
            ],
        )
        .context("upsert agent registry record")?;
        Ok(())
    }

    pub fn touch(
        &self,
        agent_id: &str,
        hostname: &str,
        mac_address: Option<&str>,
        ip: &str,
        agent_version: &str,
        os: &str,
    ) -> Result<()> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| anyhow::anyhow!("registry lock poisoned"))?;
        connection.execute(
            "UPDATE agents SET hostname=?2, mac_address=COALESCE(?3, mac_address), last_ip=?4, agent_version=?5, os=?6, last_seen=?7
             WHERE agent_id=?1",
            params![
                agent_id,
                hostname,
                mac_address,
                ip,
                agent_version,
                os,
                Utc::now().to_rfc3339()
            ],
        )
        .context("update agent registry record")?;
        Ok(())
    }

    pub fn get(&self, agent_id: &str) -> Option<AgentRecord> {
        let connection = self.connection.lock().ok()?;
        connection
            .query_row(
                "SELECT agent_id, token_hash, hostname, mac_address, last_ip, agent_version, os, status, created_at, last_seen, display_name, display_number, zone_name, grid_x, grid_y, notes, active_session_id
                 FROM agents WHERE agent_id=?1",
                params![agent_id],
                record_from_row,
            )
            .ok()
    }

    pub fn all(&self) -> Vec<AgentRecord> {
        let Ok(connection) = self.connection.lock() else {
            return Vec::new();
        };
        let mut stmt = match connection.prepare(
            "SELECT agent_id, token_hash, hostname, mac_address, last_ip, agent_version, os, status, created_at, last_seen, display_name, display_number, zone_name, grid_x, grid_y, notes, active_session_id
             FROM agents ORDER BY agent_id",
        ) {
            Ok(stmt) => stmt,
            Err(_) => return Vec::new(),
        };
        let rows = stmt.query_map([], record_from_row);
        rows.map(|rows| rows.flatten().collect())
            .unwrap_or_default()
    }

    /// Сохраняет пользовательскую метку ПК. Пустая строка = сброс метки.
    /// Обрезается до 64 символов — это подпись в списке, а не документ.
    pub fn set_display_name(&self, agent_id: &str, display_name: &str) -> Result<()> {
        let trimmed: String = display_name.trim().chars().take(64).collect();
        let connection = self
            .connection
            .lock()
            .map_err(|_| anyhow::anyhow!("registry lock poisoned"))?;
        let affected = connection
            .execute(
                "UPDATE agents SET display_name=?2 WHERE agent_id=?1",
                params![agent_id, trimmed],
            )
            .context("update agent display name")?;
        if affected == 0 {
            anyhow::bail!("agent {agent_id} not found in registry");
        }
        Ok(())
    }

    pub fn update_heartbeat(
        &self,
        agent_id: &str,
        active_session_id: Option<u32>,
        os: Option<&str>,
    ) -> Result<()> {
        let os = clean_optional_text(os, 128);
        let connection = self
            .connection
            .lock()
            .map_err(|_| anyhow::anyhow!("registry lock poisoned"))?;
        let affected = connection
            .execute(
                "UPDATE agents SET active_session_id=?2, os=COALESCE(?3, os) WHERE agent_id=?1",
                params![agent_id, active_session_id, os],
            )
            .context("update agent heartbeat state")?;
        if affected == 0 {
            anyhow::bail!("agent {agent_id} not found in registry");
        }
        Ok(())
    }

    pub fn set_hall_layout(
        &self,
        agent_id: &str,
        display_number: Option<&str>,
        zone_name: Option<&str>,
        grid_x: Option<i32>,
        grid_y: Option<i32>,
        notes: Option<&str>,
    ) -> Result<()> {
        let display_number = clean_optional_text(display_number, 32);
        let zone_name = clean_optional_text(zone_name, 64);
        let notes = clean_optional_text(notes, 256);
        let (grid_x, grid_y) = match (grid_x, grid_y) {
            (Some(x), Some(y)) if (0..256).contains(&x) && (0..256).contains(&y) => {
                (Some(x), Some(y))
            }
            _ => (None, None),
        };
        let connection = self
            .connection
            .lock()
            .map_err(|_| anyhow::anyhow!("registry lock poisoned"))?;
        let affected = connection
            .execute(
                "UPDATE agents SET display_number=?2, zone_name=?3, grid_x=?4, grid_y=?5, notes=?6 WHERE agent_id=?1",
                params![agent_id, display_number, zone_name, grid_x, grid_y, notes],
            )
            .context("update agent hall layout")?;
        if affected == 0 {
            anyhow::bail!("agent {agent_id} not found in registry");
        }
        Ok(())
    }

    pub fn get_hall_config(&self) -> Result<HallLayout> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| anyhow::anyhow!("registry lock poisoned"))?;
        let (columns, rows) = connection
            .query_row(
                "SELECT columns, rows FROM hall_layout WHERE id=1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?
            .unwrap_or((8, 4));
        let mut stmt = connection.prepare(
            "SELECT name, grid_x, grid_y, columns, rows FROM hall_zones ORDER BY zone_id",
        )?;
        let zones = stmt
            .query_map([], |row| {
                Ok(HallZone {
                    name: row.get(0)?,
                    grid_x: row.get(1)?,
                    grid_y: row.get(2)?,
                    columns: row.get(3)?,
                    rows: row.get(4)?,
                })
            })?
            .flatten()
            .collect();
        Ok(HallLayout {
            columns,
            rows,
            zones,
        }
        .sanitized())
    }

    pub fn set_hall_config(&self, layout: &HallLayout) -> Result<()> {
        let layout = layout.sanitized();
        let connection = self
            .connection
            .lock()
            .map_err(|_| anyhow::anyhow!("registry lock poisoned"))?;
        connection
            .execute_batch("BEGIN IMMEDIATE")
            .context("begin hall layout transaction")?;
        let result = (|| -> Result<()> {
            connection.execute(
                "INSERT INTO hall_layout(id, columns, rows) VALUES (1, ?1, ?2)
                 ON CONFLICT(id) DO UPDATE SET columns=excluded.columns, rows=excluded.rows",
                params![layout.columns, layout.rows],
            )?;
            connection.execute("DELETE FROM hall_zones", [])?;
            let mut stmt = connection.prepare(
                "INSERT INTO hall_zones(name, grid_x, grid_y, columns, rows) VALUES (?1, ?2, ?3, ?4, ?5)",
            )?;
            for zone in &layout.zones {
                stmt.execute(params![
                    zone.name,
                    zone.grid_x,
                    zone.grid_y,
                    zone.columns,
                    zone.rows
                ])?;
            }
            Ok(())
        })();
        match result {
            Ok(()) => connection
                .execute_batch("COMMIT")
                .context("commit hall layout transaction")?,
            Err(error) => {
                let _ = connection.execute_batch("ROLLBACK");
                return Err(error);
            }
        }
        Ok(())
    }

    pub fn set_status(&self, agent_id: &str, status: AgentStatus) -> Result<()> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| anyhow::anyhow!("registry lock poisoned"))?;
        let affected = connection
            .execute(
                "UPDATE agents SET status=?2 WHERE agent_id=?1",
                params![agent_id, status.as_str()],
            )
            .context("update agent status")?;
        // UPDATE по несуществующему agent_id — неуспех: UI не должен показывать
        // "операция выполнена", если persistent state на самом деле не изменился.
        if affected == 0 {
            anyhow::bail!("agent {agent_id} not found in registry");
        }
        Ok(())
    }

    pub fn set_token_hash(&self, agent_id: &str, token_hash: &str) -> Result<()> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| anyhow::anyhow!("registry lock poisoned"))?;
        let affected = connection
            .execute(
                "UPDATE agents SET token_hash=?2 WHERE agent_id=?1",
                params![agent_id, token_hash],
            )
            .context("update agent token hash")?;
        if affected == 0 {
            anyhow::bail!("agent {agent_id} not found in registry");
        }
        Ok(())
    }

    /// Pending-ротации хранятся в SQLite, а не в памяти: перезапуск сервера
    /// в середине ротации не должен забывать новый хеш — иначе агент, успевший
    /// сохранить новый токен, был бы необратимо потерян.
    pub fn set_pending_rotation(&self, agent_id: &str, new_hash: &str) -> Result<()> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| anyhow::anyhow!("registry lock poisoned"))?;
        connection
            .execute(
                "INSERT INTO pending_rotations(agent_id, new_hash) VALUES (?1, ?2)
                 ON CONFLICT(agent_id) DO UPDATE SET new_hash=excluded.new_hash",
                params![agent_id, new_hash],
            )
            .context("persist pending rotation")?;
        Ok(())
    }

    pub fn pending_rotation(&self, agent_id: &str) -> Option<String> {
        let connection = self.connection.lock().ok()?;
        connection
            .query_row(
                "SELECT new_hash FROM pending_rotations WHERE agent_id=?1",
                params![agent_id],
                |row| row.get(0),
            )
            .ok()
    }

    pub fn clear_pending_rotation(&self, agent_id: &str) {
        if let Ok(connection) = self.connection.lock() {
            let _ = connection.execute(
                "DELETE FROM pending_rotations WHERE agent_id=?1",
                params![agent_id],
            );
        }
    }

    pub fn remove(&self, agent_id: &str) -> Result<()> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| anyhow::anyhow!("registry lock poisoned"))?;
        let _ = connection.execute(
            "DELETE FROM pending_rotations WHERE agent_id=?1",
            params![agent_id],
        );
        let affected = connection
            .execute("DELETE FROM agents WHERE agent_id=?1", params![agent_id])
            .context("remove agent from registry")?;
        if affected == 0 {
            anyhow::bail!("agent {agent_id} not found in registry");
        }
        Ok(())
    }

    pub fn create_operator(&self, label: &str) -> Result<(OperatorRecord, String)> {
        let trimmed: String = label.trim().chars().take(64).collect();
        let label = if trimmed.is_empty() {
            "Оператор".to_string()
        } else {
            trimmed
        };
        let operator_id = format!("op-{}", Uuid::new_v4());
        let token = fleetcontrol_shared::generate_operator_token();
        let token_hash = fleetcontrol_shared::sha256_hex(&token);
        let created_at = Utc::now();
        let connection = self
            .connection
            .lock()
            .map_err(|_| anyhow::anyhow!("registry lock poisoned"))?;
        connection
            .execute(
                "INSERT INTO operators(operator_id, token_hash, label, created_at, last_seen, revoked)
                 VALUES (?1, ?2, ?3, ?4, NULL, 0)",
                params![operator_id, token_hash, label, created_at.to_rfc3339()],
            )
            .context("insert operator")?;
        Ok((
            OperatorRecord {
                operator_id,
                token_hash,
                label,
                created_at,
                last_seen: None,
                revoked: false,
            },
            token,
        ))
    }

    pub fn list_operators(&self) -> Vec<OperatorRecord> {
        let Ok(connection) = self.connection.lock() else {
            return Vec::new();
        };
        let mut stmt = match connection.prepare(
            "SELECT operator_id, token_hash, label, created_at, last_seen, revoked
             FROM operators ORDER BY created_at DESC",
        ) {
            Ok(stmt) => stmt,
            Err(_) => return Vec::new(),
        };
        let rows = stmt.query_map([], operator_from_row);
        rows.map(|rows| rows.flatten().collect())
            .unwrap_or_default()
    }

    pub fn active_operator_count(&self) -> usize {
        self.list_operators()
            .into_iter()
            .filter(|op| !op.revoked)
            .count()
    }

    pub fn find_operator_by_token(&self, token: &str) -> Option<OperatorRecord> {
        if token.len() < 32 {
            return None;
        }
        let presented_hash = fleetcontrol_shared::sha256_hex(token);
        let operators = self.list_operators();
        let mut matched: Option<OperatorRecord> = None;
        for record in operators {
            let eq = fleetcontrol_shared::constant_time_eq(&presented_hash, &record.token_hash);
            if eq && !record.revoked && matched.is_none() {
                matched = Some(record);
            }
        }
        matched
    }

    pub fn touch_operator(&self, operator_id: &str) -> Result<()> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| anyhow::anyhow!("registry lock poisoned"))?;
        connection
            .execute(
                "UPDATE operators SET last_seen=?2 WHERE operator_id=?1",
                params![operator_id, Utc::now().to_rfc3339()],
            )
            .context("update operator last_seen")?;
        Ok(())
    }

    pub fn revoke_operator(&self, operator_id: &str) -> Result<()> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| anyhow::anyhow!("registry lock poisoned"))?;
        let affected = connection
            .execute(
                "UPDATE operators SET revoked=1 WHERE operator_id=?1",
                params![operator_id],
            )
            .context("revoke operator")?;
        if affected == 0 {
            anyhow::bail!("operator {operator_id} not found");
        }
        Ok(())
    }

    pub fn rename_operator(&self, operator_id: &str, label: &str) -> Result<()> {
        let trimmed: String = label.trim().chars().take(64).collect();
        if trimmed.is_empty() {
            anyhow::bail!("operator label must not be empty");
        }
        let connection = self
            .connection
            .lock()
            .map_err(|_| anyhow::anyhow!("registry lock poisoned"))?;
        let affected = connection
            .execute(
                "UPDATE operators SET label=?2 WHERE operator_id=?1",
                params![operator_id, trimmed],
            )
            .context("rename operator")?;
        if affected == 0 {
            anyhow::bail!("operator {operator_id} not found");
        }
        Ok(())
    }
}

fn clean_optional_text(value: Option<&str>, max_chars: usize) -> Option<String> {
    let cleaned: String = value?
        .chars()
        .filter(|ch| !ch.is_control())
        .take(max_chars)
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn operator_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<OperatorRecord> {
    let created_at: String = row.get(3)?;
    let last_seen: Option<String> = row.get(4)?;
    let revoked: i64 = row.get(5)?;
    Ok(OperatorRecord {
        operator_id: row.get(0)?,
        token_hash: row.get(1)?,
        label: row.get(2)?,
        created_at: parse_time(&created_at),
        last_seen: last_seen.map(|value| parse_time(&value)),
        revoked: revoked != 0,
    })
}

fn record_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<AgentRecord> {
    let created_at: String = row.get(8)?;
    let last_seen: Option<String> = row.get(9)?;
    let status: String = row.get(7)?;
    Ok(AgentRecord {
        agent_id: row.get(0)?,
        token_hash: row.get(1)?,
        hostname: row.get(2)?,
        mac_address: row.get(3)?,
        last_ip: row.get(4)?,
        agent_version: row.get(5)?,
        os: row.get(6)?,
        status: AgentStatus::parse(&status),
        created_at: parse_time(&created_at),
        last_seen: last_seen.map(|value| parse_time(&value)),
        display_name: row.get(10).unwrap_or_default(),
        display_number: row.get(11).unwrap_or_default(),
        zone_name: row.get(12).unwrap_or_default(),
        grid_x: row.get(13).unwrap_or_default(),
        grid_y: row.get(14).unwrap_or_default(),
        notes: row.get(15).unwrap_or_default(),
        active_session_id: row.get(16).unwrap_or_default(),
    })
}

fn parse_time(value: &str) -> DateTime<Utc> {
    // При повреждённой записи подставляем MIN_UTC, а не "сейчас": иначе
    // старая история реестра выглядела бы как свежая активность.
    DateTime::parse_from_rfc3339(value)
        .map(|time| time.with_timezone(&Utc))
        .unwrap_or(DateTime::<Utc>::MIN_UTC)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upsert_and_read_back() {
        let path = std::env::temp_dir().join(format!(
            "fleetcontrol-registry-test-{}.db",
            uuid::Uuid::new_v4()
        ));
        let registry = Registry::open(&path).unwrap();
        let record = AgentRecord {
            agent_id: "pc-test".into(),
            token_hash: Some("hash".into()),
            hostname: "TEST-PC".into(),
            mac_address: Some("AA:BB:CC:DD:EE:FF".into()),
            last_ip: "192.168.1.5".into(),
            agent_version: "1.0.0".into(),
            os: "Windows 11".into(),
            status: AgentStatus::Pending,
            created_at: Utc::now(),
            last_seen: None,
            display_name: String::new(),
            display_number: None,
            zone_name: None,
            grid_x: None,
            grid_y: None,
            notes: None,
            active_session_id: None,
        };
        registry.upsert_enrolled(&record).unwrap();
        let loaded = registry.get("pc-test").unwrap();
        assert_eq!(loaded.status, AgentStatus::Pending);
        assert_eq!(loaded.mac_address.as_deref(), Some("AA:BB:CC:DD:EE:FF"));
        registry.set_status("pc-test", AgentStatus::Active).unwrap();
        assert_eq!(registry.get("pc-test").unwrap().status, AgentStatus::Active);
        registry
            .touch(
                "pc-test",
                "TEST-PC",
                None,
                "192.168.1.6",
                "1.0.1",
                "Windows 11",
            )
            .unwrap();
        let loaded = registry.get("pc-test").unwrap();
        assert_eq!(loaded.last_ip, "192.168.1.6");
        assert_eq!(loaded.mac_address.as_deref(), Some("AA:BB:CC:DD:EE:FF"));
        // Метка: сохранение, обрезка по длине, выживание после upsert, ошибка на чужом id.
        assert!(loaded.display_name.is_empty());
        registry.set_display_name("pc-test", "ПК-7").unwrap();
        assert_eq!(registry.get("pc-test").unwrap().display_name, "ПК-7");
        let long_name = "x".repeat(200);
        registry.set_display_name("pc-test", &long_name).unwrap();
        assert_eq!(registry.get("pc-test").unwrap().display_name.len(), 64);
        registry.set_display_name("pc-test", "").unwrap();
        assert!(registry.get("pc-test").unwrap().display_name.is_empty());
        assert!(registry.set_display_name("pc-ghost", "x").is_err());
        registry.upsert_enrolled(&record).unwrap();
        assert!(registry.get("pc-test").unwrap().display_name.is_empty());
        registry.set_display_name("pc-test", "ряд 2").unwrap();
        registry.upsert_enrolled(&record).unwrap();
        // ON CONFLICT не трогает display_name: метка администратора переживает re-enrollment.
        assert_eq!(registry.get("pc-test").unwrap().display_name, "ряд 2");
        registry
            .set_hall_layout(
                "pc-test",
                Some(" 07 "),
                Some("Общий зал"),
                Some(2),
                Some(3),
                Some("у окна"),
            )
            .unwrap();
        registry
            .update_heartbeat("pc-test", Some(5), Some("Windows 11 Pro"))
            .unwrap();
        let loaded = registry.get("pc-test").unwrap();
        assert_eq!(loaded.display_number.as_deref(), Some("07"));
        assert_eq!(loaded.zone_name.as_deref(), Some("Общий зал"));
        assert_eq!(loaded.grid_x, Some(2));
        assert_eq!(loaded.grid_y, Some(3));
        assert_eq!(loaded.notes.as_deref(), Some("у окна"));
        assert_eq!(loaded.active_session_id, Some(5));
        assert_eq!(loaded.os, "Windows 11 Pro");
        registry.upsert_enrolled(&record).unwrap();
        let loaded = registry.get("pc-test").unwrap();
        assert_eq!(loaded.display_number.as_deref(), Some("07"));
        assert_eq!(loaded.zone_name.as_deref(), Some("Общий зал"));
        assert_eq!(loaded.grid_x, Some(2));
        assert_eq!(loaded.grid_y, Some(3));
        assert_eq!(loaded.notes.as_deref(), Some("у окна"));
        registry.remove("pc-test").unwrap();
        assert!(registry.get("pc-test").is_none());
        drop(registry);
        std::fs::remove_file(&path).ok();
        std::fs::remove_file(path.with_extension("db-shm")).ok();
        std::fs::remove_file(path.with_extension("db-wal")).ok();
    }

    #[test]
    fn legacy_registry_migrates_hall_fields() {
        let path = std::env::temp_dir().join(format!(
            "fleetcontrol-registry-migration-test-{}.db",
            uuid::Uuid::new_v4()
        ));
        {
            let connection = Connection::open(&path).unwrap();
            connection
                .execute_batch(
                    "CREATE TABLE agents (
                        agent_id TEXT PRIMARY KEY,
                        token_hash TEXT,
                        hostname TEXT NOT NULL DEFAULT '',
                        mac_address TEXT,
                        last_ip TEXT NOT NULL DEFAULT '',
                        agent_version TEXT NOT NULL DEFAULT '',
                        os TEXT NOT NULL DEFAULT '',
                        status TEXT NOT NULL DEFAULT 'pending',
                        created_at TEXT NOT NULL,
                        last_seen TEXT
                    );
                    INSERT INTO agents(agent_id, token_hash, hostname, last_ip, agent_version, os, status, created_at)
                    VALUES ('pc-legacy', 'hash', 'LEGACY-PC', '192.168.1.20', '1.0.0', 'Windows 10', 'active', '2026-01-01T00:00:00Z');",
                )
                .unwrap();
        }

        let registry = Registry::open(&path).unwrap();
        let loaded = registry.get("pc-legacy").unwrap();
        assert_eq!(loaded.hostname, "LEGACY-PC");
        assert!(loaded.display_name.is_empty());
        assert!(loaded.display_number.is_none());
        assert!(loaded.zone_name.is_none());
        assert!(loaded.grid_x.is_none());
        assert!(loaded.grid_y.is_none());
        assert!(loaded.notes.is_none());
        assert!(loaded.active_session_id.is_none());

        registry
            .set_hall_layout(
                "pc-legacy",
                Some("01"),
                Some("VIP 1"),
                Some(4),
                Some(5),
                Some("migration"),
            )
            .unwrap();
        registry
            .update_heartbeat("pc-legacy", Some(2), Some("Windows 10 Pro"))
            .unwrap();
        let loaded = registry.get("pc-legacy").unwrap();
        assert_eq!(loaded.display_number.as_deref(), Some("01"));
        assert_eq!(loaded.zone_name.as_deref(), Some("VIP 1"));
        assert_eq!(loaded.grid_x, Some(4));
        assert_eq!(loaded.grid_y, Some(5));
        assert_eq!(loaded.notes.as_deref(), Some("migration"));
        assert_eq!(loaded.active_session_id, Some(2));
        assert_eq!(loaded.os, "Windows 10 Pro");

        drop(registry);
        std::fs::remove_file(&path).ok();
        std::fs::remove_file(path.with_extension("db-shm")).ok();
        std::fs::remove_file(path.with_extension("db-wal")).ok();
    }

    #[test]
    fn hall_config_roundtrip() {
        let path = std::env::temp_dir().join(format!(
            "fleetcontrol-hall-config-test-{}.db",
            uuid::Uuid::new_v4()
        ));
        let registry = Registry::open(&path).unwrap();
        assert_eq!(registry.get_hall_config().unwrap(), HallLayout::default());

        let layout = HallLayout {
            columns: 12,
            rows: 5,
            zones: vec![
                HallZone {
                    name: "Общий зал".into(),
                    grid_x: 0,
                    grid_y: 0,
                    columns: 8,
                    rows: 4,
                },
                HallZone {
                    name: "VIP".into(),
                    grid_x: 8,
                    grid_y: 0,
                    columns: 4,
                    rows: 2,
                },
            ],
        };
        registry.set_hall_config(&layout).unwrap();
        assert_eq!(registry.get_hall_config().unwrap(), layout);

        drop(registry);
        std::fs::remove_file(&path).ok();
        std::fs::remove_file(path.with_extension("db-shm")).ok();
        std::fs::remove_file(path.with_extension("db-wal")).ok();
    }

    #[test]
    fn operator_tokens_lifecycle() {
        let path = std::env::temp_dir().join(format!(
            "fleetcontrol-operator-registry-test-{}.db",
            uuid::Uuid::new_v4()
        ));
        let registry = Registry::open(&path).unwrap();
        assert_eq!(registry.active_operator_count(), 0);

        let (rec, token) = registry.create_operator("Админ-1").unwrap();
        assert!(token.starts_with("fkc_operator_"));
        assert_eq!(registry.active_operator_count(), 1);

        let found = registry.find_operator_by_token(&token).unwrap();
        assert_eq!(found.operator_id, rec.operator_id);
        assert_eq!(found.label, "Админ-1");
        assert!(registry
            .find_operator_by_token("fkc_operator_wrong_token_000000000000000000000000")
            .is_none());

        registry
            .rename_operator(&rec.operator_id, "Главный оператор")
            .unwrap();
        registry.touch_operator(&rec.operator_id).unwrap();
        let found = registry.find_operator_by_token(&token).unwrap();
        assert_eq!(found.label, "Главный оператор");
        assert!(found.last_seen.is_some());

        registry.revoke_operator(&rec.operator_id).unwrap();
        assert_eq!(registry.active_operator_count(), 0);
        assert!(registry.find_operator_by_token(&token).is_none());

        drop(registry);
        std::fs::remove_file(&path).ok();
        std::fs::remove_file(path.with_extension("db-shm")).ok();
        std::fs::remove_file(path.with_extension("db-wal")).ok();
    }
}
