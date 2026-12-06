use chrono::{DateTime, Utc};
use fleetcontrol_shared::TaskStatus;
use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use crate::registry::AgentStatus;

pub type SharedUi = Arc<RwLock<UiState>>;

#[derive(Debug, Default)]
pub struct UiState {
    pub server_running: bool,
    pub server_error: Option<String>,
    pub agents: HashMap<String, AgentUi>,
    pub operations: Vec<OperationEntry>,
    pub console_sessions: HashMap<String, ConsoleSessionUi>,
    pub transfer_progress: HashMap<String, TransferProgress>,
    /// Сообщения автоустановки первого запуска — показываются в UI один раз.
    pub setup_messages: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct AgentUi {
    pub agent_id: String,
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
    /// Пользовательская метка ПК из реестра (пустая = показывать agent_id).
    pub display_name: String,
}

impl AgentUi {
    /// Метка для списков: пользовательская, если задана, иначе agent_id.
    pub fn display_label(&self) -> &str {
        if self.display_name.is_empty() {
            &self.agent_id
        } else {
            &self.display_name
        }
    }
}

#[derive(Debug, Clone)]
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
}

#[derive(Debug, Clone)]
pub struct ConsoleSessionUi {
    pub session_id: String,
    pub agent_id: String,
    pub shell: String,
    pub active: bool,
    pub output: String,
    pub opened_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct TransferProgress {
    pub transfer_id: String,
    pub agent_id: String,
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

/// Сколько байт stdout/stderr хранится в памяти UI на одну операцию.
/// Полный вывод остаётся в SQLite-журнале; в памяти держать мегабайты на операцию
/// при лимите в 2000 операций означало бы гигабайты RAM.
const MAX_STREAM_IN_MEMORY: usize = 64 * 1024;

pub fn cap_stream_in_memory(value: &mut String) {
    if value.len() <= MAX_STREAM_IN_MEMORY {
        return;
    }
    let mut end = MAX_STREAM_IN_MEMORY;
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    value.truncate(end);
    value.push_str("\n… [обрезано в памяти UI; полный вывод — в журнале SQLite]");
}

impl UiState {
    pub fn push_operation(&mut self, mut entry: OperationEntry) {
        cap_stream_in_memory(&mut entry.stdout);
        cap_stream_in_memory(&mut entry.stderr);
        self.operations.insert(0, entry);
        const MAX_OPERATIONS: usize = 2000;
        if self.operations.len() > MAX_OPERATIONS {
            self.operations.truncate(MAX_OPERATIONS);
        }
    }

    pub fn update_operation(
        &mut self,
        agent_id: &str,
        task_id: &str,
        update: impl FnOnce(&mut OperationEntry),
    ) {
        if let Some(entry) = self
            .operations
            .iter_mut()
            .find(|entry| entry.agent_id == agent_id && entry.task_id == task_id)
        {
            update(entry);
        }
    }

    pub fn online_count(&self) -> usize {
        self.agents.values().filter(|agent| agent.online).count()
    }

    pub fn offline_count(&self) -> usize {
        self.agents.values().filter(|agent| !agent.online).count()
    }

    /// Ограничивает рост памяти: завершённые передачи удаляются через час,
    /// неактивные консольные сессии — сверх лимита в 20 штук (самые старые первыми).
    /// Активные передачи и сессии никогда не удаляются.
    pub fn prune_history(&mut self) {
        let now = Utc::now();
        self.transfer_progress
            .retain(|_, progress| match progress.finished_at {
                Some(finished) => (now - finished) < chrono::Duration::hours(1),
                None => true,
            });
        // Защитный потолок даже для активных записей.
        const MAX_TRANSFERS: usize = 500;
        if self.transfer_progress.len() > MAX_TRANSFERS {
            let mut finished: Vec<(String, DateTime<Utc>)> = self
                .transfer_progress
                .iter()
                .filter_map(|(id, progress)| progress.finished_at.map(|at| (id.clone(), at)))
                .collect();
            finished.sort_by_key(|(_, at)| *at);
            let excess = self.transfer_progress.len() - MAX_TRANSFERS;
            for (id, _) in finished.into_iter().take(excess) {
                self.transfer_progress.remove(&id);
            }
        }

        const MAX_INACTIVE_SESSIONS: usize = 20;
        let inactive_count = self
            .console_sessions
            .values()
            .filter(|session| !session.active)
            .count();
        if inactive_count > MAX_INACTIVE_SESSIONS {
            let mut inactive: Vec<(String, DateTime<Utc>)> = self
                .console_sessions
                .iter()
                .filter(|(_, session)| !session.active)
                .map(|(id, session)| (id.clone(), session.opened_at))
                .collect();
            inactive.sort_by_key(|(_, opened)| *opened);
            for (id, _) in inactive
                .into_iter()
                .take(inactive_count - MAX_INACTIVE_SESSIONS)
            {
                self.console_sessions.remove(&id);
            }
        }
    }

    pub fn append_console_output(&mut self, session_id: &str, data: &str) {
        if let Some(session) = self.console_sessions.get_mut(session_id) {
            session
                .output
                .push_str(&normalize_console_text(&strip_ansi_codes(data)));
            const MAX_CONSOLE_OUTPUT: usize = 512 * 1024;
            if session.output.len() > MAX_CONSOLE_OUTPUT {
                let mut start = session.output.len() - MAX_CONSOLE_OUTPUT;
                while start < session.output.len() && !session.output.is_char_boundary(start) {
                    start += 1;
                }
                session.output.drain(..start);
            }
        }
    }
}

/// ConPTY выдаёт Windows-переводы строк CRLF, а egui ждёт LF: без нормализации
/// строки либо склеиваются, либо удваиваются. Одиночный CR (возврат каретки для
/// перерисовки строки) заменяем на LF — перерисовку в текстовом виджете всё равно
/// не воспроизвести, а склейка хуже.
fn normalize_console_text(input: &str) -> String {
    let unified = input.replace("\r\n", "\n");
    if !unified.contains('\r') {
        return unified;
    }
    // Одиночный \r — возврат каретки: терминал откатывает курсор в начало строки,
    // и следующий текст пишется ПОВЕРХ. Так работают прогресс-бары Invoke-WebRequest,
    // steamcmd и им подобные. Раньше мы заменяли \r на \n — и каждый тик прогресса
    // становился новой строкой: секунды скачивания превращались в сотни строк мусора,
    // консолью было невозможно пользоваться. Здесь эмулируем перезапись как в
    // терминале: видно только последнее состояние строки прогресса.
    let mut out: Vec<char> = Vec::with_capacity(unified.len());
    let mut cursor = 0_usize;
    let mut line_start = 0_usize;
    for ch in unified.chars() {
        match ch {
            '\r' => cursor = line_start,
            '\n' => {
                // Если перевод строки пришёл посреди перезаписи, хвост за курсором —
                // остатки старой, более длинной версии строки: отрезаем.
                if cursor < out.len() {
                    out.truncate(cursor);
                }
                out.push('\n');
                cursor = out.len();
                line_start = cursor;
            }
            _ => {
                if cursor == out.len() {
                    out.push(ch);
                } else {
                    out[cursor] = ch;
                }
                cursor += 1;
            }
        }
    }
    out.into_iter().collect()
}

fn strip_ansi_codes(input: &str) -> String {
    let mut output = String::with_capacity(input.len());
    let mut chars = input.chars();
    while let Some(ch) = chars.next() {
        if ch != '\u{1b}' {
            output.push(ch);
            continue;
        }
        match chars.next() {
            Some('[') => {
                for inner in chars.by_ref() {
                    if ('@'..='~').contains(&inner) {
                        break;
                    }
                }
            }
            Some(']') => {
                let mut escaped = false;
                for inner in chars.by_ref() {
                    if escaped {
                        if inner == '\\' {
                            break;
                        }
                        escaped = false;
                    } else if inner == '\u{7}' {
                        break;
                    } else if inner == '\u{1b}' {
                        escaped = true;
                    }
                }
            }
            Some(_) | None => {}
        }
    }
    output
}

pub fn new_shared_ui() -> SharedUi {
    Arc::new(RwLock::new(UiState::default()))
}

#[cfg(test)]
mod tests {
    use super::strip_ansi_codes;

    #[test]
    fn strips_csi_sequences() {
        assert_eq!(strip_ansi_codes("ok\u{1b}[1;31mred\u{1b}[0m"), "okred");
    }

    #[test]
    fn carriage_return_overwrites_progress_line() {
        use super::normalize_console_text;
        // Прогресс-бар: перерисовки схлопываются в последнее состояние.
        assert_eq!(
            normalize_console_text("load: 10%\rload: 55%\rload: 100%\n"),
            "load: 100%\n"
        );
        // CRLF не должен трактоваться как перерисовка.
        assert_eq!(normalize_console_text("a\r\nb\r\n"), "a\nb\n");
        // Хвост более длинной старой версии строки отрезается при переводе строки.
        assert_eq!(normalize_console_text("abcdef\rxYz\n"), "xYz\n");
        // Первая строка без прогресса не страдает.
        assert_eq!(
            normalize_console_text("first line\nprogress 1%\rprogress 2%\n"),
            "first line\nprogress 2%\n"
        );
    }
}
