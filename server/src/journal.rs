use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use fleetcontrol_shared::TaskStatus;
use rusqlite::{params, Connection};
use std::path::Path;
use std::sync::{Arc, Mutex};

use crate::state::OperationEntry;

#[derive(Clone)]
pub struct Journal {
    connection: Arc<Mutex<Connection>>,
}

impl Journal {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).ok();
        }
        let connection =
            Connection::open(path).with_context(|| format!("open journal {}", path.display()))?;
        connection.execute_batch(
            r#"
            PRAGMA journal_mode = WAL;
-- Версия схемы для будущих миграций: при изменении структуры
            -- инкрементируем и выполняем ALTER-миграцию по user_version.
            PRAGMA user_version = 1;
            CREATE TABLE IF NOT EXISTS operations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                operation_type TEXT NOT NULL,
                agent_id TEXT NOT NULL,
                task_id TEXT NOT NULL,
                file_name TEXT NOT NULL,
                status TEXT NOT NULL,
                exit_code INTEGER,
                stdout TEXT NOT NULL,
                stderr TEXT NOT NULL,
                error TEXT,
                details TEXT NOT NULL,
                origin TEXT NOT NULL DEFAULT 'server-local'
            );
            CREATE INDEX IF NOT EXISTS idx_operations_timestamp ON operations(timestamp);
            CREATE INDEX IF NOT EXISTS idx_operations_agent ON operations(agent_id);
            CREATE INDEX IF NOT EXISTS idx_operations_type ON operations(operation_type);
            CREATE INDEX IF NOT EXISTS idx_operations_status ON operations(status);
            "#,
        )?;
        let _ = connection.execute(
            "ALTER TABLE operations ADD COLUMN origin TEXT NOT NULL DEFAULT 'server-local'",
            [],
        );
        Ok(Self {
            connection: Arc::new(Mutex::new(connection)),
        })
    }

    pub fn insert(&self, entry: &OperationEntry) -> Result<()> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| anyhow::anyhow!("operation journal lock poisoned"))?;
        let origin = if entry.origin.is_empty() {
            fleetcontrol_shared::DEFAULT_OPERATION_ORIGIN
        } else {
            entry.origin.as_str()
        };
        connection.execute(
            "INSERT INTO operations(timestamp, operation_type, agent_id, task_id, file_name, status, exit_code, stdout, stderr, error, details, origin)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                entry.timestamp.to_rfc3339(),
                &entry.operation_type,
                &entry.agent_id,
                &entry.task_id,
                &entry.file_name,
                entry.status.as_str(),
                entry.exit_code,
                &entry.stdout,
                &entry.stderr,
                entry.error.as_deref(),
                &entry.details,
                origin,
            ],
        )
        .context("write operation journal")?;
        Ok(())
    }

    pub fn update_status(
        &self,
        task_id: &str,
        status: TaskStatus,
        exit_code: Option<i32>,
        stdout: &str,
        stderr: &str,
        error: Option<&str>,
    ) -> Result<()> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| anyhow::anyhow!("operation journal lock poisoned"))?;
        connection
            .execute(
                "UPDATE operations SET status=?1, exit_code=?2, stdout=?3, stderr=?4, error=?5 WHERE task_id=?6",
                params![status.as_str(), exit_code, stdout, stderr, error, task_id],
            )
            .context("update operation journal")?;
        Ok(())
    }

    /// Удаляет записи старше retention. Вызывается при старте сервера,
    /// чтобы журнал не рос бессрочно.
    pub fn purge_older_than(&self, retention: chrono::Duration) -> Result<u64> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| anyhow::anyhow!("operation journal lock poisoned"))?;
        let cutoff = (Utc::now() - retention).to_rfc3339();
        let deleted = connection
            .execute(
                "DELETE FROM operations WHERE timestamp < ?1",
                params![cutoff],
            )
            .context("purge old journal entries")?;
        Ok(deleted as u64)
    }

    pub fn latest_entries(&self, limit: usize) -> Vec<OperationEntry> {
        self.query_entries(
            "SELECT timestamp, operation_type, agent_id, task_id, file_name, status, exit_code, stdout, stderr, error, details, origin
             FROM operations ORDER BY timestamp DESC LIMIT ?1",
            params![limit as i64],
        )
    }

    #[allow(dead_code)]
    pub fn entries_since(&self, since: DateTime<Utc>) -> Vec<OperationEntry> {
        self.query_entries(
            "SELECT timestamp, operation_type, agent_id, task_id, file_name, status, exit_code, stdout, stderr, error, details, origin
             FROM operations WHERE timestamp >= ?1 ORDER BY timestamp DESC LIMIT 1000",
            params![since.to_rfc3339()],
        )
    }

    pub fn query_filtered(
        &self,
        filter: &fleetcontrol_shared::JournalFilter,
        offset: usize,
        limit: usize,
    ) -> (Vec<OperationEntry>, bool) {
        let limit = limit.clamp(1, 500);
        let Ok(connection) = self.connection.lock() else {
            return (Vec::new(), false);
        };
        let mut clauses: Vec<String> = Vec::new();
        let mut bound: Vec<String> = Vec::new();
        if !filter.agent_id.trim().is_empty() {
            clauses.push(format!("LOWER(agent_id) LIKE ?{}", bound.len() + 1));
            bound.push(format!("%{}%", filter.agent_id.trim().to_lowercase()));
        }
        if !filter.operation_type.trim().is_empty() {
            clauses.push(format!("LOWER(operation_type) LIKE ?{}", bound.len() + 1));
            bound.push(format!("%{}%", filter.operation_type.trim().to_lowercase()));
        }
        if !filter.status.trim().is_empty() {
            clauses.push(format!("LOWER(status) LIKE ?{}", bound.len() + 1));
            bound.push(format!("%{}%", filter.status.trim().to_lowercase()));
        }
        if !filter.task_id.trim().is_empty() {
            clauses.push(format!("LOWER(task_id) LIKE ?{}", bound.len() + 1));
            bound.push(format!("%{}%", filter.task_id.trim().to_lowercase()));
        }
        if !filter.file_name.trim().is_empty() {
            clauses.push(format!("LOWER(file_name) LIKE ?{}", bound.len() + 1));
            bound.push(format!("%{}%", filter.file_name.trim().to_lowercase()));
        }
        if !filter.date.trim().is_empty() {
            clauses.push(format!("timestamp LIKE ?{}", bound.len() + 1));
            bound.push(format!("{}%", filter.date.trim()));
        }
        let where_sql = if clauses.is_empty() {
            String::new()
        } else {
            format!("WHERE {}", clauses.join(" AND "))
        };
        let limit_idx = bound.len() + 1;
        let offset_idx = bound.len() + 2;
        let sql = format!(
            "SELECT timestamp, operation_type, agent_id, task_id, file_name, status, exit_code, stdout, stderr, error, details, origin
             FROM operations {where_sql} ORDER BY timestamp DESC LIMIT ?{limit_idx} OFFSET ?{offset_idx}"
        );
        let mut stmt = match connection.prepare(&sql) {
            Ok(stmt) => stmt,
            Err(_) => return (Vec::new(), false),
        };
        let mut param_values: Vec<rusqlite::types::Value> = bound
            .into_iter()
            .map(rusqlite::types::Value::Text)
            .collect();
        param_values.push(rusqlite::types::Value::Integer((limit + 1) as i64));
        param_values.push(rusqlite::types::Value::Integer(offset as i64));
        let rows = stmt.query_map(rusqlite::params_from_iter(param_values), row_to_operation);
        let mut entries: Vec<OperationEntry> = rows
            .map(|rows| rows.flatten().collect())
            .unwrap_or_default();
        let has_more = entries.len() > limit;
        if has_more {
            entries.truncate(limit);
        }
        for entry in &mut entries {
            crate::state::cap_stream_in_memory(&mut entry.stdout);
            crate::state::cap_stream_in_memory(&mut entry.stderr);
        }
        (entries, has_more)
    }

    fn query_entries(&self, sql: &str, params: impl rusqlite::Params) -> Vec<OperationEntry> {
        let Ok(connection) = self.connection.lock() else {
            return Vec::new();
        };
        let mut stmt = match connection.prepare(sql) {
            Ok(stmt) => stmt,
            Err(_) => return Vec::new(),
        };
        let rows = stmt.query_map(params, row_to_operation);
        rows.map(|rows| rows.flatten().collect())
            .unwrap_or_default()
    }
}

fn row_to_operation(row: &rusqlite::Row<'_>) -> rusqlite::Result<OperationEntry> {
    let timestamp: String = row.get(0)?;
    let status: String = row.get(5)?;
    let origin: String = row
        .get(11)
        .unwrap_or_else(|_| fleetcontrol_shared::default_operation_origin());
    Ok(OperationEntry {
        timestamp: DateTime::parse_from_rfc3339(&timestamp)
            .map(|dt| dt.with_timezone(&Utc))
            .unwrap_or_else(|_| Utc::now()),
        operation_type: row.get(1)?,
        agent_id: row.get(2)?,
        task_id: row.get(3)?,
        file_name: row.get(4)?,
        status: match status.as_str() {
            "queued" => TaskStatus::Queued,
            "running" => TaskStatus::Running,
            "completed" => TaskStatus::Completed,
            "timeout" => TaskStatus::Timeout,
            "rejected" => TaskStatus::Rejected,
            "cancelled" => TaskStatus::Cancelled,
            _ => TaskStatus::Failed,
        },
        exit_code: row.get(6)?,
        stdout: row.get(7)?,
        stderr: row.get(8)?,
        error: row.get(9)?,
        details: row.get(10)?,
        origin,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stores_and_updates_operation_entries() {
        let path = std::env::temp_dir().join(format!(
            "fleetcontrol-journal-test-{}.db",
            uuid::Uuid::new_v4()
        ));
        let journal = Journal::open(&path).unwrap();
        let entry = OperationEntry {
            timestamp: Utc::now(),
            operation_type: "run_bat".into(),
            agent_id: "pc-test".into(),
            task_id: "cmd-test".into(),
            file_name: "test.bat".into(),
            status: TaskStatus::Queued,
            exit_code: None,
            stdout: String::new(),
            stderr: String::new(),
            error: None,
            details: "test".into(),
            origin: "operator:admin".into(),
        };
        journal.insert(&entry).unwrap();
        journal
            .update_status("cmd-test", TaskStatus::Completed, Some(0), "ok", "", None)
            .unwrap();
        let entries = journal.latest_entries(10);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].status, TaskStatus::Completed);
        assert_eq!(entries[0].exit_code, Some(0));
        assert_eq!(entries[0].stdout, "ok");
        assert_eq!(entries[0].origin, "operator:admin");
        let (filtered, has_more) = journal.query_filtered(
            &fleetcontrol_shared::JournalFilter {
                agent_id: "pc-test".into(),
                ..Default::default()
            },
            0,
            10,
        );
        assert_eq!(filtered.len(), 1);
        assert!(!has_more);
        drop(journal);
        std::fs::remove_file(&path).ok();
        std::fs::remove_file(path.with_extension("db-shm")).ok();
        std::fs::remove_file(path.with_extension("db-wal")).ok();
    }
}
