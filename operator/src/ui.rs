use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, Sender};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use eframe::egui::{self, Color32, RichText, ScrollArea, TextEdit};
use fleetcontrol_shared::{
    AgentState, AgentStatus, HallLayout, JournalFilter, OperationEntry, OperatorCommand,
    PresetInfo, PresetShell, RunBatAction, ShadowTarget, TaskStatus,
};
use fleetcontrol_ui_kit::{
    clear_saved_rdp_credentials, hall_handbook_ui, launch_rdp_shadow, show_hall_map,
    view_mode_switcher, AgentViewMode, HallHandbookAction, HallHandbookState, HallMapOptions,
    HallMapState, HallMenuAction, HallTileEditor, HallZoneEditor,
};
use tokio::runtime::Runtime;
use uuid::Uuid;

use crate::client::{
    spawn_server_connection, ClientAction, ConnectionStatus, ServerConnectionHandle,
};
use crate::config::{parse_addresses_csv, save_config, OperatorConfig, ServerEntry};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ServerTab {
    Computers,
    Network,
    Files,
    Bat,
    Console,
    Journal,
    Settings,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TargetMode {
    Selected,
    AllOnline,
}

struct PerServerUi {
    tab: ServerTab,
    selected_agents: HashSet<String>,
    hall_view_mode: AgentViewMode,
    hall_map_state: HallMapState,
    hall_edit_mode: bool,
    hall_layout_draft: Option<HallLayout>,
    hall_zone_draft: HallZoneEditor,
    hall_tile_editor: Option<HallTileEditor>,
    hall_power_confirm: Option<(HallMenuAction, Vec<String>)>,
    handbook_open: bool,
    handbook_state: HallHandbookState,
    shadow_pending: Option<Receiver<Result<serde_json::Value, String>>>,
    target_mode: TargetMode,
    alias_editing: Option<(String, String)>,

    file_path: String,
    file_destination: String,
    file_run_after: bool,
    file_timeout: u64,

    bat_local_path: String,
    bat_remote_path: String,
    bat_working_dir: String,
    bat_arguments: String,
    bat_timeout: u64,
    bat_send_first: bool,
    preset_selected: Option<String>,
    preset_confirm: Option<String>,
    preset_editor_script: String,
    preset_editor_shell: PresetShell,
    preset_editor_dirty: bool,

    console_targets: BTreeSet<String>,
    console_broadcast: bool,
    console_shell: String,
    console_input: String,
    active_console_session: Option<String>,
    local_subscribed: HashSet<String>,

    journal_filter: JournalFilter,
    journal_offset: usize,
    journal_server_mode: bool,

    scan_prefix: String,
    scan_prefix_initialized: bool,
    deploy_selected: HashSet<String>,
    deploy_username: String,
    deploy_password: String,

    show_install_key: bool,
    new_operator_label: String,
    operator_rename_editing: Option<(String, String)>,
    confirm_revoke_self: Option<String>,
    confirm_disable_port: bool,
    confirm_restart: bool,
    confirm_shutdown: bool,
}

impl Default for PerServerUi {
    fn default() -> Self {
        Self {
            tab: ServerTab::Computers,
            selected_agents: HashSet::new(),
            hall_view_mode: AgentViewMode::Map,
            hall_map_state: HallMapState::default(),
            hall_edit_mode: false,
            hall_layout_draft: None,
            hall_zone_draft: HallZoneEditor::default(),
            hall_tile_editor: None,
            hall_power_confirm: None,
            handbook_open: false,
            handbook_state: HallHandbookState::default(),
            shadow_pending: None,
            target_mode: TargetMode::Selected,
            alias_editing: None,
            file_path: String::new(),
            file_destination: String::new(),
            file_run_after: true,
            file_timeout: 300,
            bat_local_path: String::new(),
            bat_remote_path: String::new(),
            bat_working_dir: String::new(),
            bat_arguments: String::new(),
            bat_timeout: 300,
            bat_send_first: true,
            preset_selected: None,
            preset_confirm: None,
            preset_editor_script: String::new(),
            preset_editor_shell: PresetShell::Cmd,
            preset_editor_dirty: false,
            console_targets: BTreeSet::new(),
            console_broadcast: true,
            console_shell: "cmd".into(),
            console_input: String::new(),
            active_console_session: None,
            local_subscribed: HashSet::new(),
            journal_filter: JournalFilter::default(),
            journal_offset: 0,
            journal_server_mode: false,
            scan_prefix: "192.168.1".into(),
            scan_prefix_initialized: false,
            deploy_selected: HashSet::new(),
            deploy_username: ".\\Administrator".into(),
            deploy_password: String::new(),
            show_install_key: false,
            new_operator_label: String::new(),
            operator_rename_editing: None,
            confirm_revoke_self: None,
            confirm_disable_port: false,
            confirm_restart: false,
            confirm_shutdown: false,
        }
    }
}

struct ServerDialogState {
    editing_id: Option<String>,
    label: String,
    addresses: String,
    token: String,
    show_token: bool,
    reset_pin: bool,
    error: String,
}

pub struct OperatorApp {
    config: OperatorConfig,
    config_path: PathBuf,
    runtime: Runtime,
    connections: HashMap<String, ServerConnectionHandle>,
    per_server_ui: HashMap<String, PerServerUi>,
    /// None = главный экран списка серверов; Some(id) = открыт экран сервера.
    active_server_id: Option<String>,
    open_tabs: Vec<String>,
    server_rename_editing: Option<(String, String)>,
    server_dialog: Option<ServerDialogState>,
    confirm_delete_server: Option<String>,
    global_status: String,
    pin_saved_tx: Sender<(String, String)>,
    pin_saved_rx: Receiver<(String, String)>,
    last_connected_tx: Sender<(String, DateTime<Utc>)>,
    last_connected_rx: Receiver<(String, DateTime<Utc>)>,
}

impl OperatorApp {
    pub fn new(config: OperatorConfig, config_path: PathBuf, runtime: Runtime) -> Self {
        let (pin_saved_tx, pin_saved_rx) = std::sync::mpsc::channel();
        let (last_connected_tx, last_connected_rx) = std::sync::mpsc::channel();
        Self {
            config,
            config_path,
            runtime,
            connections: HashMap::new(),
            per_server_ui: HashMap::new(),
            active_server_id: None,
            open_tabs: Vec::new(),
            server_rename_editing: None,
            server_dialog: None,
            confirm_delete_server: None,
            global_status: String::new(),
            pin_saved_tx,
            pin_saved_rx,
            last_connected_tx,
            last_connected_rx,
        }
    }

    fn save_config_or_warn(&mut self) {
        if let Err(error) = save_config(&self.config_path, &self.config) {
            self.global_status = format!("Не удалось сохранить operator.toml: {error}");
        }
    }

    fn ensure_connected(&mut self, server_id: &str) {
        if let Some(handle) = self.connections.get(server_id) {
            let need_reconnect = handle
                .state
                .read()
                .map(|s| matches!(s.status, ConnectionStatus::Offline))
                .unwrap_or(true);
            if !need_reconnect {
                return;
            }
        }
        let Some(entry) = self
            .config
            .servers
            .iter()
            .find(|s| s.id == server_id)
            .cloned()
        else {
            return;
        };
        let handle = spawn_server_connection(
            &self.runtime,
            entry,
            self.config.settings.client_name.clone(),
            self.pin_saved_tx.clone(),
            self.last_connected_tx.clone(),
        );
        self.connections.insert(server_id.to_string(), handle);
    }

    fn open_server(&mut self, server_id: &str) {
        self.ensure_connected(server_id);
        if !self.open_tabs.iter().any(|id| id == server_id) {
            self.open_tabs.push(server_id.to_string());
        }
        self.active_server_id = Some(server_id.to_string());
        if let Some(handle) = self.connections.get(server_id) {
            if let Ok(mut s) = handle.state.write() {
                s.last_ui_seen = Instant::now();
            }
        }
    }

    fn disconnect_server(&mut self, server_id: &str) {
        if let Some(handle) = self.connections.remove(server_id) {
            handle.send_action(ClientAction::Disconnect);
        }
        self.open_tabs.retain(|id| id != server_id);
        if self.active_server_id.as_deref() == Some(server_id) {
            self.active_server_id = None;
        }
    }

    fn poll_background_events(&mut self) {
        let mut config_dirty = false;
        while let Ok((server_id, pin)) = self.pin_saved_rx.try_recv() {
            if let Some(entry) = self.config.servers.iter_mut().find(|s| s.id == server_id) {
                entry.cert_pin = pin;
                config_dirty = true;
            }
        }
        while let Ok((server_id, ts)) = self.last_connected_rx.try_recv() {
            if let Some(entry) = self.config.servers.iter_mut().find(|s| s.id == server_id) {
                entry.last_connected = Some(ts);
                config_dirty = true;
            }
        }
        if config_dirty {
            self.save_config_or_warn();
        }

        // Обновляем время активности для открытого сервера и закрываем фоновые по idle timeout.
        if let Some(active_id) = &self.active_server_id {
            if let Some(handle) = self.connections.get(active_id) {
                if let Ok(mut s) = handle.state.write() {
                    s.last_ui_seen = Instant::now();
                }
            }
        }
        let idle_mins = self.config.settings.background_idle_minutes;
        if idle_mins > 0 {
            let limit = Duration::from_secs(idle_mins * 60);
            let active_id = self.active_server_id.clone();
            let expired: Vec<String> = self
                .connections
                .iter()
                .filter_map(|(id, handle)| {
                    if active_id.as_deref() == Some(id.as_str()) {
                        return None;
                    }
                    let last_seen = handle.state.read().ok()?.last_ui_seen;
                    if last_seen.elapsed() >= limit {
                        Some(id.clone())
                    } else {
                        None
                    }
                })
                .collect();
            for id in expired {
                self.disconnect_server(&id);
            }
        }
    }

    fn top_navigation_bar(&mut self, ctx: &egui::Context) {
        egui::TopBottomPanel::top("operator_nav").show(ctx, |ui| {
            ui.horizontal(|ui| {
                if ui
                    .selectable_label(self.active_server_id.is_none(), "Список серверов")
                    .clicked()
                {
                    self.active_server_id = None;
                }
                let tabs = self.open_tabs.clone();
                let mut close_tab: Option<String> = None;
                for tab_id in tabs {
                    let label = self
                        .config
                        .servers
                        .iter()
                        .find(|s| s.id == tab_id)
                        .map(|s| s.label.clone())
                        .unwrap_or_else(|| tab_id.clone());
                    let online = self
                        .connections
                        .get(&tab_id)
                        .and_then(|h| h.state.read().ok().map(|s| s.status.is_online()))
                        .unwrap_or(false);
                    let dot = if online { "● " } else { "○ " };
                    ui.separator();
                    let is_active = self.active_server_id.as_deref() == Some(tab_id.as_str());
                    if ui
                        .selectable_label(is_active, format!("{dot}{label}"))
                        .clicked()
                    {
                        self.active_server_id = Some(tab_id.clone());
                    }
                    if ui
                        .small_button("×")
                        .on_hover_text(
                            "Закрыть вкладку (сессия останется в фоне до истечения таймаута)",
                        )
                        .clicked()
                    {
                        close_tab = Some(tab_id);
                    }
                }
                if let Some(id) = close_tab {
                    self.open_tabs.retain(|t| t != &id);
                    if self.active_server_id.as_deref() == Some(id.as_str()) {
                        self.active_server_id = self.open_tabs.last().cloned();
                    }
                }
            });
            if !self.global_status.is_empty() {
                ui.label(RichText::new(&self.global_status).color(Color32::YELLOW));
            }
        });
    }

    fn server_list_screen(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.heading("FleetControl Operator — Серверы");
            ui.separator();
            if ui.button("+ Добавить сервер").clicked() {
                self.server_dialog = Some(ServerDialogState {
                    editing_id: None,
                    label: String::new(),
                    addresses: String::new(),
                    token: String::new(),
                    show_token: false,
                    reset_pin: false,
                    error: String::new(),
                });
            }
        });
        ui.separator();

        if self.config.servers.is_empty() {
            ui.label("Список серверов пуст. Нажмите «+ Добавить сервер», чтобы подключиться к серверу FleetControl.");
            ui.label(
                RichText::new(
                    "Токен оператора создаётся на сервере во вкладке «Настройки» → «Операторы».",
                )
                .color(Color32::GRAY),
            );
        } else {
            let mut open_id: Option<String> = None;
            let mut reconnect_id: Option<String> = None;
            let mut disconnect_id: Option<String> = None;
            let mut edit_entry: Option<ServerEntry> = None;
            let mut rename_commit: Option<(String, String)> = None;

            let servers_snapshot = self.config.servers.clone();
            ScrollArea::vertical().show(ui, |ui| {
                egui::Grid::new("operator_servers_table")
                    .striped(true)
                    .num_columns(6)
                    .show(ui, |ui| {
                        ui.strong("Метка");
                        ui.strong("Адреса");
                        ui.strong("Статус");
                        ui.strong("Агенты");
                        ui.strong("Последнее подключение");
                        ui.strong("Действия");
                        ui.end_row();

                        for srv in &servers_snapshot {
                            let editing_this = self
                                .server_rename_editing
                                .as_ref()
                                .is_some_and(|(id, _)| id == &srv.id);
                            if editing_this {
                                let mut save = false;
                                let mut cancel = false;
                                if let Some((_, text)) = self.server_rename_editing.as_mut() {
                                    let resp =
                                        ui.add(TextEdit::singleline(text).desired_width(150.0));
                                    if resp.lost_focus() {
                                        if ui.input(|i| i.key_pressed(egui::Key::Escape)) {
                                            cancel = true;
                                        } else {
                                            save = true;
                                        }
                                    }
                                    resp.request_focus();
                                }
                                if cancel {
                                    self.server_rename_editing = None;
                                } else if save {
                                    if let Some((id, text)) = self.server_rename_editing.take() {
                                        rename_commit = Some((id, text));
                                    }
                                }
                            } else {
                                let resp = ui
                                    .add(
                                        egui::Label::new(
                                            RichText::new(format!("✎ {}", srv.label))
                                                .strong()
                                                .color(Color32::from_rgb(140, 200, 255)),
                                        )
                                        .sense(egui::Sense::click()),
                                    )
                                    .on_hover_text("Двойной клик — переименовать, клик — открыть");
                                if resp.double_clicked() {
                                    self.server_rename_editing =
                                        Some((srv.id.clone(), srv.label.clone()));
                                } else if resp.clicked() {
                                    open_id = Some(srv.id.clone());
                                }
                            }

                            ui.monospace(srv.addresses.join(", "));

                            let (status_text, status_color, agents_text) =
                                if let Some(handle) = self.connections.get(&srv.id) {
                                    if let Ok(s) = handle.state.read() {
                                        let color = match &s.status {
                                            ConnectionStatus::Online { .. } => Color32::GREEN,
                                            ConnectionStatus::Connecting { .. }
                                            | ConnectionStatus::Reconnecting { .. }
                                            | ConnectionStatus::AwaitingPinApproval { .. } => {
                                                Color32::YELLOW
                                            }
                                            ConnectionStatus::AuthError(_)
                                            | ConnectionStatus::Displaced(_) => Color32::RED,
                                            ConnectionStatus::Offline => Color32::GRAY,
                                        };
                                        let agents = if s.has_snapshot {
                                            format!(
                                                "{} / {}",
                                                s.online_agents_count(),
                                                s.total_agents_count()
                                            )
                                        } else {
                                            "—".into()
                                        };
                                        (s.status.short_label(), color, agents)
                                    } else {
                                        ("Офлайн".into(), Color32::GRAY, "—".into())
                                    }
                                } else {
                                    ("Офлайн".into(), Color32::GRAY, "—".into())
                                };
                            ui.label(RichText::new(status_text).color(status_color));
                            ui.label(agents_text);
                            ui.label(
                                srv.last_connected
                                    .map(|t| format_local_time(t, "%d.%m.%Y %H:%M:%S"))
                                    .unwrap_or_else(|| "—".into()),
                            );
                            ui.horizontal(|ui| {
                                if ui.button("Открыть").clicked() {
                                    open_id = Some(srv.id.clone());
                                }
                                if self.connections.contains_key(&srv.id) {
                                    if ui.small_button("Переподключить").clicked() {
                                        reconnect_id = Some(srv.id.clone());
                                    }
                                    if ui.small_button("Отключить").clicked() {
                                        disconnect_id = Some(srv.id.clone());
                                    }
                                } else if ui.small_button("Подключить").clicked() {
                                    reconnect_id = Some(srv.id.clone());
                                }
                                if ui.small_button("Изменить").clicked() {
                                    edit_entry = Some(srv.clone());
                                }
                                if ui.small_button("Удалить").clicked() {
                                    self.confirm_delete_server = Some(srv.id.clone());
                                }
                            });
                            ui.end_row();
                        }
                    });
            });

            if let Some((id, new_label)) = rename_commit {
                let trimmed = new_label.trim();
                if !trimmed.is_empty() {
                    if let Some(srv) = self.config.servers.iter_mut().find(|s| s.id == id) {
                        srv.label = trimmed.chars().take(64).collect();
                        self.save_config_or_warn();
                    }
                }
            }
            if let Some(id) = open_id {
                self.open_server(&id);
            }
            if let Some(id) = reconnect_id {
                if let Some(handle) = self.connections.get(&id) {
                    handle.send_action(ClientAction::ReconnectNow);
                } else {
                    self.ensure_connected(&id);
                }
            }
            if let Some(id) = disconnect_id {
                self.disconnect_server(&id);
            }
            if let Some(entry) = edit_entry {
                self.server_dialog = Some(ServerDialogState {
                    editing_id: Some(entry.id),
                    label: entry.label,
                    addresses: entry.addresses.join(", "),
                    token: entry.token,
                    show_token: false,
                    reset_pin: false,
                    error: String::new(),
                });
            }
        }

        ui.separator();
        ui.horizontal(|ui| {
            ui.label("Хранить фоновые сессии:");
            let mut mins = self.config.settings.background_idle_minutes;
            if ui
                .add(
                    egui::DragValue::new(&mut mins)
                        .range(0..=120)
                        .suffix(" мин"),
                )
                .changed()
            {
                self.config.settings.background_idle_minutes = mins;
                self.save_config_or_warn();
            }
            ui.separator();
            ui.label("Имя клиента:");
            let resp = ui.add(
                TextEdit::singleline(&mut self.config.settings.client_name).desired_width(180.0),
            );
            if resp.lost_focus() {
                self.save_config_or_warn();
            }
            ui.separator();
            ui.label("RDP:");
            let user_resp = ui.add(
                TextEdit::singleline(&mut self.config.settings.rdp_username)
                    .desired_width(130.0)
                    .hint_text("пользователь"),
            );
            let pass_resp = ui.add(
                TextEdit::singleline(&mut self.config.settings.rdp_password)
                    .password(true)
                    .desired_width(130.0)
                    .hint_text("пароль"),
            );
            if user_resp.lost_focus() || pass_resp.lost_focus() {
                self.save_config_or_warn();
            }
            if ui
                .add_enabled(
                    !self.config.settings.rdp_saved_hosts.is_empty(),
                    egui::Button::new("Очистить RDP-креды"),
                )
                .clicked()
            {
                let cleanup = clear_saved_rdp_credentials(&self.config.settings.rdp_saved_hosts);
                self.config.settings.rdp_saved_hosts.clear();
                self.save_config_or_warn();
                self.global_status = if cleanup.errors.is_empty() {
                    format!("Очищено TERMSRV-записей: {}", cleanup.cleared)
                } else {
                    format!("Часть кредов не очищена: {}", cleanup.errors.join("; "))
                };
            }
            ui.separator();
            ui.label(
                RichText::new(format!("Конфиг: {}", self.config_path.display()))
                    .color(Color32::GRAY)
                    .small(),
            );
        });
    }

    fn show_dialogs(&mut self, ctx: &egui::Context) {
        // Диалог добавления/редактирования сервера
        type DialogSave = (Option<String>, String, Vec<String>, String, bool);
        let mut dialog_save: Option<DialogSave> = None;
        let mut dialog_close = false;
        if let Some(dialog) = self.server_dialog.as_mut() {
            let title = if dialog.editing_id.is_some() {
                "Изменить сервер"
            } else {
                "Добавить сервер"
            };
            egui::Window::new(title)
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .show(ctx, |ui| {
                    egui::Grid::new("add_server_grid")
                        .num_columns(2)
                        .show(ui, |ui| {
                            ui.label("Метка:");
                            ui.add(
                                TextEdit::singleline(&mut dialog.label)
                                    .desired_width(300.0)
                                    .hint_text("Например: Кабинет 204"),
                            );
                            ui.end_row();

                            ui.label("Адреса (через запятую):");
                            ui.add(
                                TextEdit::singleline(&mut dialog.addresses)
                                    .desired_width(300.0)
                                    .hint_text("203.0.113.10:9002, 192.168.1.2:9002"),
                            );
                            ui.end_row();

                            ui.label("Токен оператора:");
                            ui.horizontal(|ui| {
                                ui.add(
                                    TextEdit::singleline(&mut dialog.token)
                                        .password(!dialog.show_token)
                                        .desired_width(240.0)
                                        .hint_text("fkc_operator_..."),
                                );
                                if ui
                                    .small_button(if dialog.show_token {
                                        "Скрыть"
                                    } else {
                                        "Показать"
                                    })
                                    .clicked()
                                {
                                    dialog.show_token = !dialog.show_token;
                                }
                            });
                            ui.end_row();
                        });
                    if dialog.editing_id.is_some() {
                        ui.checkbox(
                            &mut dialog.reset_pin,
                            "Сбросить сохранённый TLS-отпечаток (TOFU заново)",
                        );
                    }
                    if !dialog.error.is_empty() {
                        ui.label(RichText::new(&dialog.error).color(Color32::RED));
                    }
                    ui.horizontal(|ui| {
                        if ui.button("Сохранить").clicked() {
                            let label = dialog.label.trim().to_string();
                            let addresses = parse_addresses_csv(&dialog.addresses);
                            let token = dialog.token.trim().to_string();
                            if label.is_empty() {
                                dialog.error = "Укажите метку сервера".into();
                            } else if addresses.is_empty() {
                                dialog.error = "Укажите хотя бы один адрес (IP:порт)".into();
                            } else if token.len() < 32 {
                                dialog.error = "Токен слишком короткий".into();
                            } else {
                                dialog_save = Some((
                                    dialog.editing_id.clone(),
                                    label,
                                    addresses,
                                    token,
                                    dialog.reset_pin,
                                ));
                                dialog_close = true;
                            }
                        }
                        if ui.button("Отмена").clicked() {
                            dialog_close = true;
                        }
                    });
                });
        }
        if dialog_close {
            self.server_dialog = None;
        }
        if let Some((editing_id, label, addresses, token, reset_pin)) = dialog_save {
            if let Some(id) = editing_id {
                if let Some(srv) = self.config.servers.iter_mut().find(|s| s.id == id) {
                    srv.label = label;
                    srv.addresses = addresses;
                    srv.token = token;
                    if reset_pin {
                        srv.cert_pin.clear();
                    }
                    let updated = srv.clone();
                    if let Some(handle) = self.connections.get(&id) {
                        handle.send_action(ClientAction::UpdateEntry(updated));
                    }
                }
            } else {
                self.config
                    .servers
                    .push(ServerEntry::new(label, addresses, token));
            }
            self.save_config_or_warn();
        }

        // Подтверждение удаления сервера
        if let Some(del_id) = self.confirm_delete_server.clone() {
            let label = self
                .config
                .servers
                .iter()
                .find(|s| s.id == del_id)
                .map(|s| s.label.clone())
                .unwrap_or_default();
            egui::Window::new("Удалить сервер?")
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .show(ctx, |ui| {
                    ui.label(format!("Удалить сервер «{label}» из списка?"));
                    ui.horizontal(|ui| {
                        if ui.button("Удалить").clicked() {
                            self.disconnect_server(&del_id);
                            self.config.servers.retain(|s| s.id != del_id);
                            self.per_server_ui.remove(&del_id);
                            self.save_config_or_warn();
                            self.confirm_delete_server = None;
                        }
                        if ui.button("Отмена").clicked() {
                            self.confirm_delete_server = None;
                        }
                    });
                });
        }

        // Модальное окно TOFU / смены отпечатка TLS для активного (или любого ожидающего) сервера
        let pin_prompt = self
            .active_server_id
            .clone()
            .into_iter()
            .chain(self.connections.keys().cloned())
            .find_map(|id| {
                let handle = self.connections.get(&id)?;
                let s = handle.state.read().ok()?;
                if let ConnectionStatus::AwaitingPinApproval {
                    presented_pin,
                    previous_pin,
                    address,
                } = &s.status
                {
                    let label = self
                        .config
                        .servers
                        .iter()
                        .find(|srv| srv.id == id)
                        .map(|srv| srv.label.clone())
                        .unwrap_or_else(|| id.clone());
                    Some((
                        id,
                        label,
                        address.clone(),
                        presented_pin.clone(),
                        previous_pin.clone(),
                    ))
                } else {
                    None
                }
            });
        if let Some((srv_id, label, addr, presented_pin, previous_pin)) = pin_prompt {
            let is_change = previous_pin.is_some();
            let title = if is_change {
                "ВНИМАНИЕ: TLS-сертификат сервера изменился!"
            } else {
                "Подтверждение отпечатка TLS-сертификата"
            };
            egui::Window::new(title)
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .show(ctx, |ui| {
                    ui.label(format!("Сервер: {label} ({addr})"));
                    if let Some(old_pin) = &previous_pin {
                        ui.label(
                            RichText::new(
                                "ОПАСНОСТЬ: отпечаток сертификата НЕ совпадает с сохранённым! \
                                 Возможна атака перехвата (MITM) либо сертификат был перегенерирован на сервере.",
                            )
                            .color(Color32::RED)
                            .strong(),
                        );
                        ui.label("Прежний отпечаток:");
                        ui.monospace(old_pin);
                        ui.label("Предъявленный отпечаток:");
                        ui.monospace(&presented_pin);
                    } else {
                        ui.label("Первое подключение к этому серверу. Сверьте SHA-256 отпечаток с вкладкой «Настройки» на сервере:");
                        ui.monospace(&presented_pin);
                    }
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        let accept_label = if is_change {
                            "Принять новый отпечаток"
                        } else {
                            "Доверять и подключиться"
                        };
                        if ui.button(accept_label).clicked() {
                            if let Some(handle) = self.connections.get(&srv_id) {
                                handle.send_action(ClientAction::ApprovePin(presented_pin.clone()));
                            }
                        }
                        if ui
                            .button(if is_change {
                                "Прервать (рекомендуется)"
                            } else {
                                "Отмена"
                            })
                            .clicked()
                        {
                            if let Some(handle) = self.connections.get(&srv_id) {
                                handle.send_action(ClientAction::RejectPin);
                            }
                        }
                    });
                });
        }
    }

    fn server_screen(&mut self, ctx: &egui::Context, server_id: String) {
        self.ensure_connected(&server_id);
        let Some(handle) = self.connections.get(&server_id).cloned() else {
            return;
        };
        let srv_label = self
            .config
            .servers
            .iter()
            .find(|s| s.id == server_id)
            .map(|s| s.label.clone())
            .unwrap_or_else(|| server_id.clone());

        let (
            status,
            has_snapshot,
            server_info,
            mut agents,
            operations,
            transfers,
            console_sessions,
            console_outputs,
            journal_page,
            status_msg,
            created_token,
            last_opened_console,
            upload_progress,
            current_operator_id,
            installer_share_synced_at,
        ) = {
            let Ok(mut s) = handle.state.write() else {
                return;
            };
            let opened = s.last_opened_console.take();
            let mut agents: Vec<_> = s.agents.values().cloned().collect();
            agents.sort_by(|a, b| a.agent_id.cmp(&b.agent_id));
            let mut transfers: Vec<_> = s.transfers.values().cloned().collect();
            transfers.sort_by(|a, b| a.transfer_id.cmp(&b.transfer_id));
            let mut sessions: Vec<_> = s.console_sessions.values().cloned().collect();
            sessions.sort_by_key(|c| std::cmp::Reverse(c.opened_at));
            (
                s.status.clone(),
                s.has_snapshot,
                s.server_info.clone(),
                agents,
                s.operations.clone(),
                transfers,
                sessions,
                s.console_outputs.clone(),
                s.journal_page.clone(),
                s.last_status_message.clone(),
                s.created_operator_token.clone(),
                opened,
                s.upload_progress.clone(),
                s.current_operator_id.clone(),
                s.installer_share_synced_at,
            )
        };

        let ui_state = self.per_server_ui.entry(server_id.clone()).or_default();
        poll_shadow_result(
            ui_state,
            &handle,
            &mut self.config,
            &self.config_path,
            &mut self.global_status,
        );
        if let Some(sid) = last_opened_console {
            ui_state.active_console_session = Some(sid);
        }
        if !ui_state.scan_prefix_initialized {
            if let Some(ip) = server_info.as_ref().and_then(|i| i.primary_ipv4.as_deref()) {
                let parts: Vec<&str> = ip.split('.').collect();
                if parts.len() == 4 {
                    ui_state.scan_prefix = format!("{}.{}.{}", parts[0], parts[1], parts[2]);
                    ui_state.scan_prefix_initialized = true;
                }
            }
        }
        if let Some(info) = &server_info {
            if ui_state.file_timeout == 300 && info.default_timeout_sec != 300 {
                ui_state.file_timeout = info.default_timeout_sec;
                ui_state.bat_timeout = info.default_timeout_sec;
            }
        }

        // Автоматическая подписка/отписка консольных сессий в зависимости от вкладки.
        let desired_subs: HashSet<String> = if ui_state.tab == ServerTab::Console {
            if ui_state.console_broadcast {
                console_sessions
                    .iter()
                    .filter(|s| s.active)
                    .map(|s| s.session_id.clone())
                    .chain(ui_state.active_console_session.clone())
                    .collect()
            } else {
                ui_state
                    .active_console_session
                    .clone()
                    .into_iter()
                    .collect()
            }
        } else {
            HashSet::new()
        };
        if status.is_online() {
            for sid in desired_subs.difference(&ui_state.local_subscribed) {
                handle.send_command(OperatorCommand::ConsoleSubscribe {
                    session_id: sid.clone(),
                });
            }
            for sid in ui_state.local_subscribed.difference(&desired_subs) {
                handle.send_command(OperatorCommand::ConsoleUnsubscribe {
                    session_id: sid.clone(),
                });
            }
            ui_state.local_subscribed = desired_subs;
        }

        // Верхняя панель конкретного сервера + диагностика соединения (4.5)
        let mut go_back = false;
        egui::TopBottomPanel::top("server_header").show(ctx, |ui| {
            ui.horizontal(|ui| {
                if ui.button("← Список серверов").clicked() {
                    go_back = true;
                }
                ui.heading(&srv_label);
                ui.separator();
                let online_count = agents.iter().filter(|a| a.online).count();
                let offline_count = agents.len().saturating_sub(online_count);
                let active_tasks = agents.iter().filter(|a| a.active_task.is_some()).count();
                ui.label(format!("Онлайн ПК: {online_count}"));
                ui.label(format!("Офлайн ПК: {offline_count}"));
                ui.label(format!("Активные задачи: {active_tasks}"));

                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button("Переподключить").clicked() {
                        handle.send_action(ClientAction::ReconnectNow);
                    }
                    let (diag_text, diag_color) = match &status {
                        ConnectionStatus::Online { address, rtt_ms } => (
                            match rtt_ms {
                                Some(ms) => format!("● Онлайн · {address} · RTT {ms} мс"),
                                None => format!("● Онлайн · {address}"),
                            },
                            Color32::GREEN,
                        ),
                        ConnectionStatus::Connecting { address } => {
                            (format!("◌ Подключение к {address}…"), Color32::YELLOW)
                        }
                        ConnectionStatus::Reconnecting {
                            next_attempt,
                            delay_sec,
                            ..
                        } => {
                            let rem = next_attempt
                                .saturating_duration_since(Instant::now())
                                .as_secs();
                            (
                                format!("◌ Переподключение через {rem} с (интервал {delay_sec} с)"),
                                Color32::YELLOW,
                            )
                        }
                        ConnectionStatus::AwaitingPinApproval { .. } => {
                            ("⚠ Ожидание подтверждения TLS".into(), Color32::YELLOW)
                        }
                        ConnectionStatus::AuthError(e) => (format!("✖ Auth: {e}"), Color32::RED),
                        ConnectionStatus::Displaced(e) => (format!("✖ {e}"), Color32::RED),
                        ConnectionStatus::Offline => ("○ Офлайн".into(), Color32::GRAY),
                    };
                    ui.label(RichText::new(diag_text).color(diag_color));
                });
            });
            ui.horizontal(|ui| {
                ui.selectable_value(&mut ui_state.tab, ServerTab::Computers, "ПК");
                ui.selectable_value(&mut ui_state.tab, ServerTab::Network, "Сеть");
                ui.selectable_value(&mut ui_state.tab, ServerTab::Files, "Отправка файлов");
                ui.selectable_value(&mut ui_state.tab, ServerTab::Bat, "Запуск BAT");
                ui.selectable_value(&mut ui_state.tab, ServerTab::Console, "Консоль");
                ui.selectable_value(&mut ui_state.tab, ServerTab::Journal, "Журнал");
                ui.selectable_value(&mut ui_state.tab, ServerTab::Settings, "Настройки сервера");
                ui.separator();
                if ui.button("Справочник команд").clicked() {
                    ui_state.handbook_open = true;
                    handle.send_command(OperatorCommand::GetPresets {
                        request_id: new_req_id(),
                    });
                }
            });
            if let Some(msg) = &status_msg {
                ui.label(RichText::new(msg).color(Color32::YELLOW));
            }
        });

        egui::CentralPanel::default().show(ctx, |ui| {
            // Баннер при разрыве связи: экран остаётся видимым (greyed out), не стирается! (4.5)
            let is_online = status.is_online();
            if !is_online {
                let banner = match &status {
                    ConnectionStatus::Reconnecting {
                        next_attempt,
                        last_error,
                        ..
                    } => {
                        let rem = next_attempt
                            .saturating_duration_since(Instant::now())
                            .as_secs();
                        format!(
                            "Соединение потеряно ({last_error}), переподключение через {rem} с…"
                        )
                    }
                    ConnectionStatus::Displaced(reason) => {
                        format!("{reason}. Нажмите «Переподключить», чтобы забрать управление.")
                    }
                    ConnectionStatus::AuthError(err) => {
                        format!("Ошибка авторизации: {err}. Проверьте токен в настройках сервера.")
                    }
                    ConnectionStatus::Connecting { address } => {
                        format!("Подключение к {address}…")
                    }
                    ConnectionStatus::AwaitingPinApproval { .. } => {
                        "Требуется подтверждение отпечатка TLS-сертификата сервера.".into()
                    }
                    ConnectionStatus::Offline => "Нет подключения к серверу.".into(),
                    ConnectionStatus::Online { .. } => String::new(),
                };
                ui.group(|ui| {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(banner).color(Color32::YELLOW).strong());
                        if ui.button("Переподключить").clicked() {
                            handle.send_action(ClientAction::ReconnectNow);
                        }
                    });
                });
                ui.separator();
            }

            if !has_snapshot {
                ui.centered_and_justified(|ui| {
                    ui.label("Ожидание снимка состояния от сервера…");
                });
                return;
            }

            ui.add_enabled_ui(is_online, |ui| match ui_state.tab {
                ServerTab::Computers => {
                    render_computers_tab(ui, ui_state, &handle, &mut agents, server_info.as_ref())
                }
                ServerTab::Network => render_network_tab(
                    ui,
                    ui_state,
                    &handle,
                    server_info.as_ref(),
                    installer_share_synced_at,
                ),
                ServerTab::Files => render_files_tab(
                    ui,
                    ui_state,
                    &handle,
                    &agents,
                    &transfers,
                    upload_progress.as_ref(),
                    server_info.as_ref(),
                ),
                ServerTab::Bat => render_bat_tab(
                    ui,
                    ui_state,
                    &handle,
                    &agents,
                    &operations,
                    server_info.as_ref(),
                ),
                ServerTab::Console => render_console_tab(
                    ui,
                    ui_state,
                    &handle,
                    &agents,
                    &console_sessions,
                    &console_outputs,
                ),
                ServerTab::Journal => {
                    render_journal_tab(ui, ui_state, &handle, &operations, journal_page.as_ref())
                }
                ServerTab::Settings => render_settings_tab(
                    ui,
                    ui_state,
                    &handle,
                    server_info.as_ref(),
                    created_token.as_ref(),
                    current_operator_id.as_deref(),
                ),
            });
        });
        render_hall_power_confirm(ctx, ui_state, &handle);
        render_hall_handbook(
            ctx,
            ui_state,
            &handle,
            server_info
                .as_ref()
                .map(|info| info.presets.as_slice())
                .unwrap_or(&[]),
        );

        if go_back {
            self.active_server_id = None;
        }
    }
}

impl eframe::App for OperatorApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll_background_events();
        self.top_navigation_bar(ctx);
        if let Some(server_id) = self.active_server_id.clone() {
            self.server_screen(ctx, server_id);
        } else {
            egui::CentralPanel::default().show(ctx, |ui| {
                self.server_list_screen(ui);
            });
        }
        self.show_dialogs(ctx);
        ctx.request_repaint_after(Duration::from_millis(120));
    }
}

fn new_req_id() -> String {
    format!("req-{}", Uuid::new_v4())
}

fn target_ids(ui_state: &PerServerUi, agents: &[AgentState]) -> Vec<String> {
    match ui_state.target_mode {
        TargetMode::Selected => agents
            .iter()
            .filter(|a| ui_state.selected_agents.contains(&a.agent_id))
            .map(|a| a.agent_id.clone())
            .collect(),
        TargetMode::AllOnline => agents
            .iter()
            .filter(|a| a.online)
            .map(|a| a.agent_id.clone())
            .collect(),
    }
}

fn render_target_selector(
    ui: &mut egui::Ui,
    ui_state: &mut PerServerUi,
    agents: &[AgentState],
) -> Vec<String> {
    ui.horizontal(|ui| {
        ui.radio_value(
            &mut ui_state.target_mode,
            TargetMode::Selected,
            "Выбранные ПК",
        );
        ui.radio_value(
            &mut ui_state.target_mode,
            TargetMode::AllOnline,
            "Все онлайн-ПК",
        );
    });
    let targets = target_ids(ui_state, agents);
    ui.label(format!("Целей: {}", targets.len()));
    if targets.is_empty() {
        ui.label(
            RichText::new("Выберите ПК на вкладке «ПК» или используйте режим всех онлайн-ПК")
                .color(Color32::YELLOW),
        );
    }
    targets
}

fn render_computers_tab(
    ui: &mut egui::Ui,
    ui_state: &mut PerServerUi,
    handle: &ServerConnectionHandle,
    agents: &mut [AgentState],
    server_info: Option<&fleetcontrol_shared::ServerInfo>,
) {
    let pending: Vec<_> = agents
        .iter()
        .filter(|a| a.status == AgentStatus::Pending)
        .cloned()
        .collect();
    if !pending.is_empty() {
        ui.group(|ui| {
            ui.label(
                RichText::new(format!("Заявки на подключение: {}", pending.len()))
                    .color(Color32::YELLOW)
                    .strong(),
            );
            for agent in &pending {
                ui.horizontal(|ui| {
                    ui.label(format!(
                        "{} ({}, {})",
                        agent.agent_id, agent.hostname, agent.ip
                    ));
                    if ui.button("Подтвердить").clicked() {
                        handle.send_command(OperatorCommand::AgentApprove {
                            request_id: new_req_id(),
                            agent_id: agent.agent_id.clone(),
                        });
                    }
                    if ui.button("Отклонить").clicked() {
                        handle.send_command(OperatorCommand::AgentReject {
                            request_id: new_req_id(),
                            agent_id: agent.agent_id.clone(),
                        });
                    }
                });
            }
        });
        ui.separator();
    }

    let current_hall_layout = server_info
        .map(|info| info.hall_layout.clone())
        .unwrap_or_default();
    ui.horizontal(|ui| {
        view_mode_switcher(ui, &mut ui_state.hall_view_mode);
        ui.separator();
        let edit_text = if ui_state.hall_edit_mode {
            "Завершить редактирование"
        } else {
            "Редактировать карту"
        };
        if ui.button(edit_text).clicked() {
            ui_state.hall_edit_mode = !ui_state.hall_edit_mode;
            ui_state.hall_layout_draft = if ui_state.hall_edit_mode {
                Some(current_hall_layout.clone())
            } else {
                None
            };
            ui_state.hall_tile_editor = None;
        }
        if ui.button("Выбрать все онлайн").clicked() {
            ui_state.selected_agents = agents
                .iter()
                .filter(|a| a.online)
                .map(|a| a.agent_id.clone())
                .collect();
        }
        if ui.button("Снять выбор").clicked() {
            ui_state.selected_agents.clear();
        }
        ui.label(format!("Выбрано: {}", ui_state.selected_agents.len()));
    });
    ui.separator();

    if ui_state.hall_view_mode == AgentViewMode::List {
        ScrollArea::vertical().show(ui, |ui| {
            egui::Grid::new("op_agents_table")
                .striped(true)
                .num_columns(14)
                .show(ui, |ui| {
                    ui.strong("Выбор");
                    ui.strong("Статус");
                    ui.strong("Agent ID");
                    ui.strong("Метка");
                    ui.strong("Имя ПК");
                    ui.strong("IP");
                    ui.strong("MAC");
                    ui.strong("Версия");
                    ui.strong("ОС");
                    ui.strong("Подключён");
                    ui.strong("Активность");
                    ui.strong("Задача");
                    ui.strong("Результат");
                    ui.strong("Действия");
                    ui.end_row();

                    for agent in agents.iter() {
                        let mut selected = ui_state.selected_agents.contains(&agent.agent_id);
                        if ui.checkbox(&mut selected, "").changed() {
                            if selected {
                                ui_state.selected_agents.insert(agent.agent_id.clone());
                            } else {
                                ui_state.selected_agents.remove(&agent.agent_id);
                            }
                        }
                        ui.label(status_label(agent));
                        ui.label(&agent.agent_id);

                        let editing_this = ui_state
                            .alias_editing
                            .as_ref()
                            .is_some_and(|(id, _)| id == &agent.agent_id);
                        if editing_this {
                            let mut save = false;
                            let mut cancel = false;
                            if let Some((_, text)) = ui_state.alias_editing.as_mut() {
                                let resp = ui.add(
                                    TextEdit::singleline(text)
                                        .desired_width(110.0)
                                        .hint_text("Например: ПК-7"),
                                );
                                if resp.lost_focus() {
                                    if ui.input(|i| i.key_pressed(egui::Key::Escape)) {
                                        cancel = true;
                                    } else {
                                        save = true;
                                    }
                                }
                                resp.request_focus();
                            }
                            if cancel {
                                ui_state.alias_editing = None;
                            } else if save {
                                if let Some((id, text)) = ui_state.alias_editing.take() {
                                    handle.send_command(OperatorCommand::AgentSetDisplayName {
                                        request_id: new_req_id(),
                                        agent_id: id,
                                        display_name: text.trim().to_string(),
                                    });
                                }
                            }
                        } else {
                            let caption = if agent.display_name.is_empty() {
                                RichText::new("✎ подписать").weak().small()
                            } else {
                                RichText::new(format!("✎ {}", agent.display_name))
                                    .color(Color32::from_rgb(140, 200, 255))
                            };
                            if ui
                                .add(egui::Label::new(caption).sense(egui::Sense::click()))
                                .on_hover_text("Клик — редактировать метку ПК на сервере")
                                .clicked()
                            {
                                ui_state.alias_editing =
                                    Some((agent.agent_id.clone(), agent.display_name.clone()));
                            }
                        }

                        ui.label(&agent.hostname);
                        ui.label(&agent.ip);
                        ui.label(agent.mac_address.as_deref().unwrap_or("—"));
                        ui.label(&agent.agent_version);
                        ui.label(&agent.os);
                        ui.label(
                            agent
                                .connected_at
                                .map(|t| format_local_time(t, "%d.%m %H:%M:%S"))
                                .unwrap_or_else(|| "—".into()),
                        );
                        ui.label(
                            agent
                                .last_activity
                                .map(|t| format_local_time(t, "%d.%m %H:%M:%S"))
                                .unwrap_or_else(|| "—".into()),
                        );
                        ui.label(agent.active_task.as_deref().unwrap_or("—"));
                        ui.label(agent.last_result.as_deref().unwrap_or("—"));
                        ui.horizontal(|ui| {
                            if agent.online {
                                if ui.small_button("Файл").clicked() {
                                    ui_state.selected_agents.insert(agent.agent_id.clone());
                                    ui_state.tab = ServerTab::Files;
                                }
                                if ui.small_button("BAT").clicked() {
                                    ui_state.selected_agents.insert(agent.agent_id.clone());
                                    ui_state.tab = ServerTab::Bat;
                                }
                                if ui.small_button("Консоль").clicked() {
                                    ui_state.console_targets.insert(agent.agent_id.clone());
                                    ui_state.tab = ServerTab::Console;
                                }
                            } else if agent.mac_address.is_some()
                                && agent.status == AgentStatus::Active
                                && ui.small_button("Включить").clicked()
                            {
                                handle.send_command(OperatorCommand::AgentWake {
                                    request_id: new_req_id(),
                                    agent_id: agent.agent_id.clone(),
                                });
                            }
                            ui.menu_button("Управление", |ui| {
                                if agent.status == AgentStatus::Blocked {
                                    if ui.button("Разблокировать").clicked() {
                                        handle.send_command(OperatorCommand::AgentUnblock {
                                            request_id: new_req_id(),
                                            agent_id: agent.agent_id.clone(),
                                        });
                                        ui.close_menu();
                                    }
                                } else if ui.button("Заблокировать").clicked() {
                                    handle.send_command(OperatorCommand::AgentBlock {
                                        request_id: new_req_id(),
                                        agent_id: agent.agent_id.clone(),
                                    });
                                    ui.close_menu();
                                }
                                if ui.button("Сбросить токен").clicked() {
                                    handle.send_command(OperatorCommand::AgentRotateToken {
                                        request_id: new_req_id(),
                                        agent_id: agent.agent_id.clone(),
                                    });
                                    ui.close_menu();
                                }
                                if ui.button("Отозвать доступ").clicked() {
                                    handle.send_command(OperatorCommand::AgentRevoke {
                                        request_id: new_req_id(),
                                        agent_id: agent.agent_id.clone(),
                                        reason: Some("отозван оператором".into()),
                                    });
                                    ui.close_menu();
                                }
                                if ui.button("Удалить из реестра").clicked() {
                                    handle.send_command(OperatorCommand::AgentRemove {
                                        request_id: new_req_id(),
                                        agent_id: agent.agent_id.clone(),
                                    });
                                    ui.close_menu();
                                }
                            });
                        });
                        ui.end_row();
                    }
                });
        });
    } else {
        if ui_state.hall_edit_mode {
            let selected_id = agents
                .iter()
                .find(|agent| ui_state.selected_agents.contains(&agent.agent_id))
                .map(|agent| agent.agent_id.clone());
            if ui_state
                .hall_tile_editor
                .as_ref()
                .map(|editor| editor.agent_id.as_str())
                != selected_id.as_deref()
            {
                ui_state.hall_tile_editor = selected_id
                    .as_deref()
                    .and_then(|id| agents.iter().find(|agent| agent.agent_id == id))
                    .map(HallTileEditor::from_agent);
            }
            render_hall_editor(ui, ui_state, handle);
        }
        let effective_layout = if ui_state.hall_edit_mode {
            ui_state
                .hall_layout_draft
                .get_or_insert_with(|| current_hall_layout.clone())
        } else {
            &current_hall_layout
        };
        let output = show_hall_map(
            ui,
            agents,
            &mut ui_state.selected_agents,
            &mut ui_state.hall_map_state,
            HallMapOptions {
                layout: effective_layout,
                edit_mode: ui_state.hall_edit_mode,
            },
        );
        if let Some(action) = output.menu_action {
            handle_hall_menu_action(
                ui_state,
                handle,
                action,
                output.context_agent.as_deref(),
                agents,
                &current_hall_layout,
            );
        }
        if let Some(moved) = output.move_agent {
            if let Some(agent) = agents.iter().find(|agent| agent.agent_id == moved.agent_id) {
                handle.send_command(OperatorCommand::AgentSetHallLayout {
                    request_id: new_req_id(),
                    agent_id: agent.agent_id.clone(),
                    display_number: agent.display_number.clone(),
                    zone_name: agent.zone_name.clone(),
                    grid_x: Some(moved.grid_x),
                    grid_y: Some(moved.grid_y),
                    notes: agent.notes.clone(),
                });
            }
        }
    }
}

fn report_shadow_status(handle: &ServerConnectionHandle, status: &mut String, message: String) {
    *status = message.clone();
    if let Ok(mut state) = handle.state.write() {
        state.last_status_message = Some(message);
    }
}

fn poll_shadow_result(
    ui_state: &mut PerServerUi,
    handle: &ServerConnectionHandle,
    config: &mut OperatorConfig,
    config_path: &Path,
    status: &mut String,
) {
    let Some(rx) = &ui_state.shadow_pending else {
        return;
    };
    let result = match rx.try_recv() {
        Ok(result) => result,
        Err(std::sync::mpsc::TryRecvError::Empty) => return,
        Err(std::sync::mpsc::TryRecvError::Disconnected) => {
            ui_state.shadow_pending = None;
            report_shadow_status(
                handle,
                status,
                "Соединение закрыто до ответа RDP Shadow".into(),
            );
            return;
        }
    };
    ui_state.shadow_pending = None;
    let target = match result.and_then(|data| {
        serde_json::from_value::<ShadowTarget>(data)
            .map_err(|error| format!("неверный ответ сервера: {error}"))
    }) {
        Ok(target) => target,
        Err(error) => {
            report_shadow_status(
                handle,
                status,
                format!("RDP Shadow не подготовлен: {error}"),
            );
            return;
        }
    };
    match launch_rdp_shadow(
        &target.ip,
        target.session_id,
        target.control,
        &config.settings.rdp_username,
        &config.settings.rdp_password,
    ) {
        Ok(saved_host) => {
            if let Some(host) = saved_host {
                if !config.settings.rdp_saved_hosts.iter().any(|ip| ip == &host) {
                    config.settings.rdp_saved_hosts.push(host);
                }
                if let Err(error) = save_config(config_path, config) {
                    report_shadow_status(
                        handle,
                        status,
                        format!("mstsc запущен, но operator.toml не сохранён: {error}"),
                    );
                    return;
                }
            }
            report_shadow_status(
                handle,
                status,
                format!("RDP Shadow запущен для {}", target.agent_id),
            );
        }
        Err(error) => report_shadow_status(
            handle,
            status,
            format!("Не удалось запустить mstsc: {error}"),
        ),
    }
}

fn handle_hall_menu_action(
    ui_state: &mut PerServerUi,
    handle: &ServerConnectionHandle,
    action: HallMenuAction,
    context_agent: Option<&str>,
    agents: &[AgentState],
    current_hall_layout: &HallLayout,
) {
    let mut targets: Vec<String> = agents
        .iter()
        .filter(|agent| ui_state.selected_agents.contains(&agent.agent_id))
        .map(|agent| agent.agent_id.clone())
        .collect();
    if targets.is_empty() {
        if let Some(agent_id) = context_agent {
            targets.push(agent_id.to_string());
        }
    }
    match action {
        HallMenuAction::ShadowView | HallMenuAction::ShadowControl => {
            let agent_id = context_agent
                .map(str::to_string)
                .or_else(|| targets.first().cloned());
            if let Some(agent_id) = agent_id {
                let (tx, rx) = std::sync::mpsc::channel();
                if let Ok(mut state) = handle.state.write() {
                    state.last_status_message =
                        Some(format!("Подготовка RDP Shadow для {agent_id}…"));
                }
                handle.send_action(ClientAction::RequestShadow {
                    request_id: new_req_id(),
                    agent_id,
                    control: action == HallMenuAction::ShadowControl,
                    reply: tx,
                });
                ui_state.shadow_pending = Some(rx);
            }
        }
        HallMenuAction::RemoteConsole => {
            if !targets.is_empty() {
                ui_state.console_targets.extend(targets.iter().cloned());
                ui_state.tab = ServerTab::Console;
                handle.send_command(OperatorCommand::ConsoleOpen {
                    request_id: new_req_id(),
                    targets,
                    shell: ui_state.console_shell.clone(),
                });
            }
        }
        HallMenuAction::OpenHandbook => {
            ui_state.handbook_open = true;
            handle.send_command(OperatorCommand::GetPresets {
                request_id: new_req_id(),
            });
        }
        HallMenuAction::SendFile => ui_state.tab = ServerTab::Files,
        HallMenuAction::RunBat => ui_state.tab = ServerTab::Bat,
        HallMenuAction::Wake => {
            for agent_id in targets {
                handle.send_command(OperatorCommand::AgentWake {
                    request_id: new_req_id(),
                    agent_id,
                });
            }
        }
        HallMenuAction::Reboot | HallMenuAction::Shutdown => {
            ui_state.hall_power_confirm = Some((action, targets));
        }
        HallMenuAction::ConfigureTile => {
            ui_state.hall_edit_mode = true;
            ui_state.hall_layout_draft = Some(current_hall_layout.clone());
            ui_state.hall_tile_editor = context_agent
                .and_then(|id| agents.iter().find(|agent| agent.agent_id == id))
                .map(HallTileEditor::from_agent);
        }
        _ => {
            if let Some(preset_id) = action.preset_id() {
                handle.send_command(OperatorCommand::RunPreset {
                    request_id: new_req_id(),
                    targets,
                    preset_id: preset_id.to_string(),
                    custom_script: None,
                    custom_shell: None,
                    timeout_sec: ui_state.bat_timeout,
                });
            }
        }
    }
}

fn render_hall_power_confirm(
    ctx: &egui::Context,
    ui_state: &mut PerServerUi,
    handle: &ServerConnectionHandle,
) {
    let Some((action, targets)) = ui_state.hall_power_confirm.clone() else {
        return;
    };
    let title = match action {
        HallMenuAction::Reboot => "Перезагрузить выбранные ПК?",
        _ => "Выключить выбранные ПК?",
    };
    let mut confirmed = false;
    let mut cancelled = false;
    egui::Window::new(title)
        .collapsible(false)
        .resizable(false)
        .anchor(egui::Align2::CENTER_CENTER, egui::Vec2::ZERO)
        .show(ctx, |ui| {
            ui.label(format!("Целей: {}", targets.len()));
            ui.label("Действие выполнится немедленно.");
            ui.horizontal(|ui| {
                if ui.button("Подтвердить").clicked() {
                    confirmed = true;
                }
                if ui.button("Отмена").clicked() {
                    cancelled = true;
                }
            });
        });
    if confirmed {
        if let Some(preset_id) = action.preset_id() {
            handle.send_command(OperatorCommand::RunPreset {
                request_id: new_req_id(),
                targets,
                preset_id: preset_id.to_string(),
                custom_script: None,
                custom_shell: None,
                timeout_sec: ui_state.bat_timeout,
            });
        }
        ui_state.hall_power_confirm = None;
    } else if cancelled {
        ui_state.hall_power_confirm = None;
    }
}

fn render_hall_handbook(
    ctx: &egui::Context,
    ui_state: &mut PerServerUi,
    handle: &ServerConnectionHandle,
    presets: &[PresetInfo],
) {
    if !ui_state.handbook_open {
        return;
    }
    let mut open = ui_state.handbook_open;
    let mut action = HallHandbookAction::None;
    egui::Window::new("Справочник команд")
        .open(&mut open)
        .default_size(egui::Vec2::new(980.0, 640.0))
        .show(ctx, |ui| {
            action = hall_handbook_ui(
                ui,
                &mut ui_state.handbook_state,
                presets,
                &ui_state.selected_agents,
            );
        });
    ui_state.handbook_open = open;
    let mut targets: Vec<String> = ui_state.selected_agents.iter().cloned().collect();
    targets.sort();
    match action {
        HallHandbookAction::RunSelected(execution) => {
            if !targets.is_empty() {
                handle.send_command(OperatorCommand::RunPreset {
                    request_id: new_req_id(),
                    targets,
                    preset_id: execution.preset_id,
                    custom_script: execution.custom_script,
                    custom_shell: execution.custom_shell,
                    timeout_sec: ui_state.bat_timeout,
                });
            }
        }
        HallHandbookAction::Copy(script) => ctx.copy_text(script),
        HallHandbookAction::Save(preset) => {
            handle.send_command(OperatorCommand::PresetSave {
                request_id: new_req_id(),
                preset,
            });
        }
        HallHandbookAction::Delete(preset_id) => {
            handle.send_command(OperatorCommand::PresetDelete {
                request_id: new_req_id(),
                preset_id,
            });
        }
        HallHandbookAction::None => {}
    }
}

fn render_hall_editor(
    ui: &mut egui::Ui,
    ui_state: &mut PerServerUi,
    handle: &ServerConnectionHandle,
) {
    ui.group(|ui| {
        ui.label(RichText::new("Конструктор карты зала").strong());
        if let Some(draft) = ui_state.hall_layout_draft.as_mut() {
            ui.horizontal(|ui| {
                ui.label("Сетка:");
                ui.add(egui::DragValue::new(&mut draft.columns).range(1..=64));
                ui.label("×");
                ui.add(egui::DragValue::new(&mut draft.rows).range(1..=32));
                if ui.button("Сохранить карту").clicked() {
                    handle.send_command(OperatorCommand::HallLayoutUpdate {
                        request_id: new_req_id(),
                        layout: draft.clone(),
                    });
                }
            });
            ui.horizontal(|ui| {
                ui.label("Зона:");
                ui.add(
                    TextEdit::singleline(&mut ui_state.hall_zone_draft.name)
                        .desired_width(110.0)
                        .hint_text("VIP 1"),
                );
                ui.label("X");
                ui.add(
                    egui::DragValue::new(&mut ui_state.hall_zone_draft.grid_x)
                        .range(0..=draft.columns - 1),
                );
                ui.label("Y");
                ui.add(
                    egui::DragValue::new(&mut ui_state.hall_zone_draft.grid_y)
                        .range(0..=draft.rows - 1),
                );
                ui.label("Размер");
                ui.add(
                    egui::DragValue::new(&mut ui_state.hall_zone_draft.columns)
                        .range(1..=draft.columns),
                );
                ui.label("×");
                ui.add(
                    egui::DragValue::new(&mut ui_state.hall_zone_draft.rows).range(1..=draft.rows),
                );
                if ui.button("Добавить").clicked() {
                    if let Some(zone) = ui_state.hall_zone_draft.to_zone() {
                        draft.zones.push(zone);
                        draft.zones = draft.sanitized().zones;
                    }
                }
            });
            let mut remove_zone = None;
            for (index, zone) in draft.zones.iter().enumerate() {
                ui.horizontal(|ui| {
                    ui.label(format!(
                        "{}: {},{} — {}×{}",
                        zone.name, zone.grid_x, zone.grid_y, zone.columns, zone.rows
                    ));
                    if ui.small_button("Удалить").clicked() {
                        remove_zone = Some(index);
                    }
                });
            }
            if let Some(index) = remove_zone {
                draft.zones.remove(index);
            }
        }

        ui.separator();
        if let Some(editor) = ui_state.hall_tile_editor.as_mut() {
            ui.label(format!("Плитка: {}", editor.agent_id));
            ui.horizontal(|ui| {
                ui.label("Номер");
                ui.add(TextEdit::singleline(&mut editor.display_number).desired_width(70.0));
                ui.label("Зона");
                ui.add(TextEdit::singleline(&mut editor.zone_name).desired_width(110.0));
            });
            ui.horizontal(|ui| {
                ui.label("X");
                ui.add(TextEdit::singleline(&mut editor.grid_x).desired_width(45.0));
                ui.label("Y");
                ui.add(TextEdit::singleline(&mut editor.grid_y).desired_width(45.0));
                ui.label("Заметка");
                ui.add(TextEdit::singleline(&mut editor.notes).desired_width(240.0));
            });
            if ui.button("Сохранить плитку").clicked() {
                if let Ok((grid_x, grid_y)) = editor.grid_position() {
                    handle.send_command(OperatorCommand::AgentSetHallLayout {
                        request_id: new_req_id(),
                        agent_id: editor.agent_id.clone(),
                        display_number: if editor.display_number.trim().is_empty() {
                            None
                        } else {
                            Some(editor.display_number.trim().to_string())
                        },
                        zone_name: if editor.zone_name.trim().is_empty() {
                            None
                        } else {
                            Some(editor.zone_name.trim().to_string())
                        },
                        grid_x,
                        grid_y,
                        notes: if editor.notes.trim().is_empty() {
                            None
                        } else {
                            Some(editor.notes.trim().to_string())
                        },
                    });
                }
            }
        } else {
            ui.label("Выберите плитку ЛКМ, затем задайте номер, зону, координаты и заметку.");
        }
    });
}

fn render_network_tab(
    ui: &mut egui::Ui,
    ui_state: &mut PerServerUi,
    handle: &ServerConnectionHandle,
    server_info: Option<&fleetcontrol_shared::ServerInfo>,
    installer_share_synced_at: Option<Instant>,
) {
    ScrollArea::vertical().show(ui, |ui| {
        ui.heading("Сканирование локальной сети сервера");
        let scan = server_info.map(|i| &i.scan);
        let scanning = scan.is_some_and(|s| s.in_progress);
        ui.horizontal(|ui| {
            ui.label("Подсеть:");
            ui.add(TextEdit::singleline(&mut ui_state.scan_prefix).desired_width(110.0));
            ui.label(".0/24");
            if ui
                .add_enabled(!scanning, egui::Button::new("Сканировать"))
                .clicked()
            {
                handle.send_command(OperatorCommand::ScanNetwork {
                    request_id: new_req_id(),
                    prefix: ui_state.scan_prefix.trim().to_string(),
                });
            }
            if let Some(s) = scan {
                if s.in_progress {
                    ui.label(format!("сканировано {} / {}", s.scanned, s.total));
                }
            }
        });
        ui.separator();

        if let Some(s) = scan {
            if !s.hosts.is_empty() {
                ui.horizontal(|ui| {
                    if ui.button("Выбрать все без агента").clicked() {
                        ui_state.deploy_selected = s
                            .hosts
                            .iter()
                            .filter(|h| !h.is_agent && h.smb_open)
                            .map(|h| h.ip.clone())
                            .collect();
                    }
                    if ui.button("Снять выбор").clicked() {
                        ui_state.deploy_selected.clear();
                    }
                    ui.label(format!("Выбрано: {}", ui_state.deploy_selected.len()));
                });
                egui::Grid::new("op_scan_grid").striped(true).show(ui, |ui| {
                    ui.strong("Выбор");
                    ui.strong("IP");
                    ui.strong("Имя");
                    ui.strong("SMB");
                    ui.strong("WinRM");
                    ui.strong("Статус");
                    ui.end_row();
                    for host in &s.hosts {
                        let mut sel = ui_state.deploy_selected.contains(&host.ip);
                        if ui.checkbox(&mut sel, "").changed() {
                            if sel {
                                ui_state.deploy_selected.insert(host.ip.clone());
                            } else {
                                ui_state.deploy_selected.remove(&host.ip);
                            }
                        }
                        ui.monospace(&host.ip);
                        ui.label(host.hostname.as_deref().unwrap_or("-"));
                        ui.label(if host.smb_open { "да" } else { "нет" });
                        ui.label(if host.winrm_open { "да" } else { "нет" });
                        if host.is_agent {
                            ui.label(RichText::new("агент уже есть").color(Color32::GREEN));
                        } else if host.smb_open {
                            ui.label("можно установить");
                        } else {
                            ui.label(RichText::new("SMB закрыт").color(Color32::GRAY));
                        }
                        ui.end_row();
                    }
                });
            } else {
                ui.label("Нажмите «Сканировать» — сервер просканирует свою локальную подсеть.");
            }
        }
        ui.separator();

        ui.heading("Удалённая установка агента");
        let deploy = server_info.map(|i| &i.deploy);
        let deploying = deploy.is_some_and(|d| d.in_progress);
        ui.horizontal(|ui| {
            ui.label("Пользователь:");
            ui.add(TextEdit::singleline(&mut ui_state.deploy_username).desired_width(160.0));
            ui.label("Пароль:");
            ui.add(
                TextEdit::singleline(&mut ui_state.deploy_password)
                    .password(true)
                    .desired_width(160.0),
            );
            let can_deploy = !deploying && !ui_state.deploy_selected.is_empty();
            if ui
                .add_enabled(can_deploy, egui::Button::new("Установить агент"))
                .clicked()
            {
                let targets: Vec<String> = ui_state.deploy_selected.iter().cloned().collect();
                let username = ui_state.deploy_username.trim().to_string();
                let password = std::mem::take(&mut ui_state.deploy_password);
                handle.send_command(OperatorCommand::Deploy {
                    request_id: new_req_id(),
                    targets,
                    username,
                    password,
                });
            }
        });
        ui.label(
            RichText::new(
                "Пароль передаётся только по TLS на сервер и никогда не сохраняется в конфиг оператора.",
            )
            .color(Color32::GRAY)
            .small(),
        );
        if let Some(d) = deploy {
            if !d.results.is_empty() {
                ui.separator();
                for res in &d.results {
                    ui.horizontal(|ui| {
                        ui.monospace(&res.ip);
                        let color = match res.state.as_str() {
                            "success" => Color32::GREEN,
                            "failed" => Color32::RED,
                            _ => Color32::YELLOW,
                        };
                        ui.label(RichText::new(&res.message).color(color));
                    });
                }
            }
        }

        ui.separator();
        ui.heading("Раздача установщика по LAN сервера (временная)");
        if let Some(info) = server_info {
            let elapsed = installer_share_synced_at
                .map(|t| t.elapsed().as_secs())
                .unwrap_or(0);
            let remaining = info.installer_share.expires_in_sec.saturating_sub(elapsed);
            if info.installer_share.active && remaining > 0 {
                if let Some(url) = &info.installer_share.url {
                    ui.horizontal(|ui| {
                        ui.label("Ссылка для ПК в локальной сети сервера:");
                        ui.monospace(url);
                        if ui.button("Копировать").clicked() {
                            ui.ctx().copy_text(url.clone());
                        }
                    });
                }
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(format!(
                            "Раздача активна, авто-выключение через {}:{:02}",
                            remaining / 60,
                            remaining % 60
                        ))
                        .color(Color32::YELLOW),
                    );
                    if ui.button("Выключить сейчас").clicked() {
                        handle.send_command(OperatorCommand::InstallerShareStop {
                            request_id: new_req_id(),
                        });
                    }
                });
            } else {
                ui.label("Временно открыть HTTP-ссылку установки для ПК в локальной сети сервера (15 минут).");
                if ui.button("Включить раздачу на 15 минут").clicked() {
                    handle.send_command(OperatorCommand::InstallerShareStart {
                        request_id: new_req_id(),
                    });
                }
            }
            if !info.has_embedded_agent {
                ui.separator();
                ui.label(
                    RichText::new("Внимание: на сервере не найден agent.exe — раздача и удалённая установка недоступны.")
                        .color(Color32::RED),
                );
            }
        }
    });
}

fn render_files_tab(
    ui: &mut egui::Ui,
    ui_state: &mut PerServerUi,
    handle: &ServerConnectionHandle,
    agents: &[AgentState],
    transfers: &[fleetcontrol_shared::TransferProgressState],
    upload_progress: Option<&crate::client::UploadProgressUi>,
    server_info: Option<&fleetcontrol_shared::ServerInfo>,
) {
    let max_timeout = server_info.map(|i| i.max_timeout_sec).unwrap_or(1800);
    ui.heading("Отправка файла (через сервер)");
    ui.horizontal(|ui| {
        if ui.button("Выбрать локальный файл…").clicked() {
            if let Some(path) = rfd::FileDialog::new().pick_file() {
                ui_state.file_path = path.display().to_string();
            }
        }
        ui.label(if ui_state.file_path.is_empty() {
            "Файл не выбран"
        } else {
            &ui_state.file_path
        });
    });
    ui.horizontal(|ui| {
        ui.label("Путь назначения:");
        ui.add(
            TextEdit::singleline(&mut ui_state.file_destination)
                .desired_width(520.0)
                .hint_text("Пусто — C:\\ProgramData\\FleetControl\\files\\<имя файла>"),
        );
    });
    ui.horizontal(|ui| {
        ui.checkbox(&mut ui_state.file_run_after, "Запустить после загрузки");
        ui.label("Таймаут:");
        ui.add(egui::DragValue::new(&mut ui_state.file_timeout).range(1..=max_timeout));
        ui.label("сек");
    });
    let targets = render_target_selector(ui, ui_state, agents);
    ui.add_space(6.0);
    if ui.button("Загрузить на сервер и отправить").clicked()
        && !ui_state.file_path.is_empty()
        && !targets.is_empty()
    {
        let dest = if ui_state.file_destination.trim().is_empty() {
            None
        } else {
            Some(ui_state.file_destination.trim().to_string())
        };
        handle.send_action(ClientAction::UploadAndSendFile {
            local_path: PathBuf::from(&ui_state.file_path),
            targets,
            destination: dest,
            run_after: ui_state.file_run_after,
            timeout_sec: ui_state.file_timeout,
            action_arguments: Vec::new(),
            action_working_dir: None,
        });
    }
    if let Some(up) = upload_progress {
        let frac = if up.total_bytes == 0 {
            1.0
        } else {
            up.bytes_sent as f32 / up.total_bytes as f32
        };
        ui.horizontal(|ui| {
            ui.label(format!("Загрузка на сервер ({}):", up.file_name));
            ui.add(
                egui::ProgressBar::new(frac)
                    .show_percentage()
                    .desired_width(220.0),
            );
            let color = if up.error.is_some() {
                Color32::RED
            } else if up.finished {
                Color32::GREEN
            } else {
                Color32::YELLOW
            };
            ui.label(RichText::new(&up.status).color(color));
        });
    }
    ui.separator();
    ui.heading("Прогресс передач с сервера на ПК");
    ScrollArea::vertical().max_height(300.0).show(ui, |ui| {
        for item in transfers {
            let fraction = if item.total_bytes == 0 {
                1.0
            } else {
                item.bytes_sent as f32 / item.total_bytes as f32
            };
            ui.horizontal(|ui| {
                ui.label(format!("{} → {}", item.file_name, item.agent_id));
                ui.add(
                    egui::ProgressBar::new(fraction)
                        .show_percentage()
                        .desired_width(240.0),
                );
                ui.label(&item.status);
                if !item.retryable
                    && item.bytes_sent < item.total_bytes
                    && ui.small_button("Отмена").clicked()
                {
                    handle.send_command(OperatorCommand::CancelTransfer {
                        request_id: new_req_id(),
                        agent_id: item.agent_id.clone(),
                        transfer_id: item.transfer_id.clone(),
                    });
                } else if item.retryable && ui.small_button("Повторить").clicked() {
                    handle.send_command(OperatorCommand::RetryTransfer {
                        request_id: new_req_id(),
                        transfer_id: item.transfer_id.clone(),
                    });
                }
            });
        }
    });
}

fn render_bat_tab(
    ui: &mut egui::Ui,
    ui_state: &mut PerServerUi,
    handle: &ServerConnectionHandle,
    agents: &[AgentState],
    operations: &[OperationEntry],
    server_info: Option<&fleetcontrol_shared::ServerInfo>,
) {
    let max_timeout = server_info.map(|i| i.max_timeout_sec).unwrap_or(1800);
    let presets = server_info.map(|i| i.presets.as_slice()).unwrap_or(&[]);

    ScrollArea::vertical().show(ui, |ui| {
        ui.heading("Запуск BAT/CMD");
        ui.group(|ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("Готовые скрипты").strong());
                let current_name = ui_state
                    .preset_selected
                    .as_deref()
                    .and_then(|id| presets.iter().find(|p| p.id == id))
                    .map(|p| p.name.as_str())
                    .unwrap_or("Выберите скрипт…");
                egui::ComboBox::from_id_salt("op_preset_picker")
                    .selected_text(current_name)
                    .show_ui(ui, |ui| {
                        let mut last_cat = "";
                        for preset in presets {
                            if preset.category != last_cat {
                                last_cat = &preset.category;
                                ui.separator();
                                ui.label(RichText::new(&preset.category).strong());
                            }
                            let label = if preset.dangerous {
                                format!("⚠ {}", preset.name)
                            } else {
                                preset.name.clone()
                            };
                            if ui
                                .selectable_label(
                                    ui_state.preset_selected.as_deref() == Some(preset.id.as_str()),
                                    label,
                                )
                                .clicked()
                            {
                                ui_state.preset_selected = Some(preset.id.clone());
                                ui_state.preset_confirm = None;
                                ui_state.preset_editor_script = preset.script.clone();
                                ui_state.preset_editor_shell = preset.shell;
                                ui_state.preset_editor_dirty = false;
                            }
                        }
                    });
                if ui.small_button("Обновить список").clicked() {
                    handle.send_command(OperatorCommand::GetPresets {
                        request_id: new_req_id(),
                    });
                }
            });

            if let Some(preset) = ui_state
                .preset_selected
                .as_deref()
                .and_then(|id| presets.iter().find(|p| p.id == id))
            {
                ui.label(&preset.description);
                if preset.dangerous {
                    ui.label(
                        RichText::new("⚠ ОПАСНЫЙ СКРИПТ: требует подтверждения перед запуском.")
                            .color(Color32::RED)
                            .strong(),
                    );
                }
                let shell_name = match ui_state.preset_editor_shell {
                    PresetShell::Cmd => "cmd",
                    PresetShell::PowerShell => "PowerShell",
                };
                egui::CollapsingHeader::new(format!(
                    "Редактировать текст скрипта перед отправкой ({shell_name})"
                ))
                .id_salt("op_preset_editor")
                .show(ui, |ui| {
                    if ui
                        .add(
                            TextEdit::multiline(&mut ui_state.preset_editor_script)
                                .font(egui::TextStyle::Monospace)
                                .desired_width(f32::INFINITY)
                                .desired_rows(8),
                        )
                        .changed()
                    {
                        ui_state.preset_editor_dirty = true;
                    }
                    if ui_state.preset_editor_dirty
                        && ui.small_button("Сбросить к шаблону").clicked()
                    {
                        ui_state.preset_editor_script = preset.script.clone();
                        ui_state.preset_editor_dirty = false;
                    }
                });
            }
        });

        let targets = render_target_selector(ui, ui_state, agents);

        if let Some(preset) = ui_state
            .preset_selected
            .as_deref()
            .and_then(|id| presets.iter().find(|p| p.id == id))
        {
            ui.horizontal(|ui| {
                let awaiting = ui_state.preset_confirm.as_deref() == Some(preset.id.as_str());
                if preset.dangerous && !awaiting {
                    if ui
                        .button(format!("Запустить: {} (опасно)", preset.name))
                        .clicked()
                    {
                        ui_state.preset_confirm = Some(preset.id.clone());
                    }
                } else {
                    let btn = if preset.dangerous {
                        format!("ПОДТВЕРДИТЬ запуск: {}", preset.name)
                    } else {
                        format!("Запустить: {}", preset.name)
                    };
                    if ui.button(btn).clicked() && !targets.is_empty() {
                        ui_state.preset_confirm = None;
                        handle.send_command(OperatorCommand::RunPreset {
                            request_id: new_req_id(),
                            targets: targets.clone(),
                            preset_id: preset.id.clone(),
                            custom_script: if ui_state.preset_editor_dirty {
                                Some(ui_state.preset_editor_script.clone())
                            } else {
                                None
                            },
                            custom_shell: if ui_state.preset_editor_dirty {
                                Some(ui_state.preset_editor_shell)
                            } else {
                                None
                            },
                            timeout_sec: ui_state.bat_timeout,
                        });
                    }
                    if awaiting && ui.button("Отмена").clicked() {
                        ui_state.preset_confirm = None;
                    }
                }
            });
        }

        ui.separator();
        ui.horizontal(|ui| {
            ui.radio_value(
                &mut ui_state.bat_send_first,
                true,
                "Отправить локальный BAT/CMD и запустить",
            );
            ui.radio_value(
                &mut ui_state.bat_send_first,
                false,
                "Запустить уже существующий BAT/CMD на ПК",
            );
        });
        if ui_state.bat_send_first {
            ui.horizontal(|ui| {
                if ui.button("Выбрать BAT/CMD…").clicked() {
                    if let Some(path) = rfd::FileDialog::new()
                        .add_filter("BAT/CMD", &["bat", "cmd"])
                        .pick_file()
                    {
                        ui_state.bat_local_path = path.display().to_string();
                    }
                }
                ui.label(if ui_state.bat_local_path.is_empty() {
                    "Файл не выбран"
                } else {
                    &ui_state.bat_local_path
                });
            });
        } else {
            ui.horizontal(|ui| {
                ui.label("Путь на удалённом ПК:");
                ui.add(TextEdit::singleline(&mut ui_state.bat_remote_path).desired_width(480.0));
            });
        }
        ui.horizontal(|ui| {
            ui.label("Рабочий каталог:");
            ui.add(TextEdit::singleline(&mut ui_state.bat_working_dir).desired_width(240.0));
            ui.label("Аргументы:");
            ui.add(TextEdit::singleline(&mut ui_state.bat_arguments).desired_width(240.0));
            ui.label("Таймаут:");
            ui.add(egui::DragValue::new(&mut ui_state.bat_timeout).range(1..=max_timeout));
            ui.label("сек");
        });
        if ui.button("Запустить").clicked() && !targets.is_empty() {
            let args = split_arguments(&ui_state.bat_arguments);
            let workdir = if ui_state.bat_working_dir.trim().is_empty() {
                None
            } else {
                Some(ui_state.bat_working_dir.trim().to_string())
            };
            if ui_state.bat_send_first {
                if !ui_state.bat_local_path.is_empty() {
                    handle.send_action(ClientAction::UploadAndSendFile {
                        local_path: PathBuf::from(&ui_state.bat_local_path),
                        targets,
                        destination: None,
                        run_after: true,
                        timeout_sec: ui_state.bat_timeout,
                        action_arguments: args,
                        action_working_dir: workdir,
                    });
                }
            } else if !ui_state.bat_remote_path.trim().is_empty() {
                handle.send_command(OperatorCommand::RunBat {
                    request_id: new_req_id(),
                    targets,
                    action: RunBatAction {
                        path: ui_state.bat_remote_path.trim().to_string(),
                        working_dir: workdir,
                        arguments: args,
                        timeout_sec: ui_state.bat_timeout,
                    },
                });
            }
        }
        ui.separator();
        ui.heading("Последние результаты");
        let recent: Vec<_> = operations
            .iter()
            .filter(|e| e.operation_type == "run_bat" || e.operation_type == "send_file_run")
            .take(8)
            .collect();
        if recent.is_empty() {
            ui.label("Результаты появятся после выполнения команды.");
        }
        for entry in recent {
            operation_view(ui, entry);
        }
    });
}

fn render_console_tab(
    ui: &mut egui::Ui,
    ui_state: &mut PerServerUi,
    handle: &ServerConnectionHandle,
    agents: &[AgentState],
    sessions: &[fleetcontrol_shared::ConsoleSessionState],
    outputs: &HashMap<String, String>,
) {
    ui.heading("Удалённая консоль");
    ui.horizontal(|ui| {
        let count = ui_state.console_targets.len();
        let btn_text = if count == 0 {
            "Выберите ПК".to_string()
        } else {
            format!("ПК выбрано: {count}")
        };
        ui.menu_button(btn_text, |ui| {
            let online: Vec<_> = agents.iter().filter(|a| a.online).collect();
            if online.is_empty() {
                ui.label("Нет ПК онлайн");
            }
            for agent in online {
                let mut checked = ui_state.console_targets.contains(&agent.agent_id);
                if ui
                    .checkbox(
                        &mut checked,
                        format!("{} ({})", agent.display_label(), agent.hostname),
                    )
                    .changed()
                {
                    if checked {
                        ui_state.console_targets.insert(agent.agent_id.clone());
                    } else {
                        ui_state.console_targets.remove(&agent.agent_id);
                    }
                }
            }
        });
        egui::ComboBox::from_label("Оболочка")
            .selected_text(&ui_state.console_shell)
            .show_ui(ui, |ui| {
                ui.selectable_value(&mut ui_state.console_shell, "cmd".into(), "cmd");
                ui.selectable_value(
                    &mut ui_state.console_shell,
                    "powershell".into(),
                    "PowerShell",
                );
                ui.selectable_value(&mut ui_state.console_shell, "pwsh".into(), "PowerShell 7");
            });
        if ui.button("Подключиться").clicked() && !ui_state.console_targets.is_empty() {
            let targets: Vec<String> = ui_state.console_targets.iter().cloned().collect();
            handle.send_command(OperatorCommand::ConsoleOpen {
                request_id: new_req_id(),
                targets,
                shell: ui_state.console_shell.clone(),
            });
        }
        if ui.button("Отключиться").clicked() {
            if let Some(sid) = ui_state.active_console_session.take() {
                handle.send_command(OperatorCommand::ConsoleClose { session_id: sid });
            }
        }
        ui.checkbox(
            &mut ui_state.console_broadcast,
            "Ввод — во все активные консоли",
        );
    });

    if !sessions.is_empty() {
        ui.horizontal(|ui| {
            ui.label("Сессии:");
            if ui.small_button("Очистить закрытые").clicked() {
                handle.send_command(OperatorCommand::ConsoleRemoveClosed {
                    request_id: new_req_id(),
                });
            }
        });
        ScrollArea::vertical().max_height(110.0).show(ui, |ui| {
            for session in sessions {
                ui.horizontal(|ui| {
                    let (mark, color) = if session.active {
                        ("●", Color32::GREEN)
                    } else {
                        ("○", Color32::GRAY)
                    };
                    ui.label(RichText::new(mark).color(color));
                    let label = agents
                        .iter()
                        .find(|a| a.agent_id == session.agent_id)
                        .map(|a| a.display_label())
                        .unwrap_or(session.agent_id.as_str());
                    let text = format!(
                        "{} · {} · {}",
                        label,
                        session.shell,
                        format_local_time(session.opened_at, "%H:%M:%S")
                    );
                    if ui
                        .selectable_label(
                            ui_state.active_console_session.as_deref()
                                == Some(session.session_id.as_str()),
                            text,
                        )
                        .clicked()
                    {
                        ui_state.active_console_session = Some(session.session_id.clone());
                    }
                    if ui.small_button("✖").clicked() {
                        if session.active {
                            handle.send_command(OperatorCommand::ConsoleClose {
                                session_id: session.session_id.clone(),
                            });
                        }
                        if ui_state.active_console_session.as_deref()
                            == Some(session.session_id.as_str())
                        {
                            ui_state.active_console_session = None;
                        }
                    }
                });
            }
        });
    }

    let active_sessions: Vec<_> = sessions.iter().filter(|s| s.active).cloned().collect();
    let broadcast_multi = ui_state.console_broadcast && active_sessions.len() > 1;
    if broadcast_multi {
        ui.label(
            RichText::new(format!(
                "Трансляция: команда уйдёт на {} ПК. Вывод каждой консоли — ниже:",
                active_sessions.len()
            ))
            .color(Color32::YELLOW)
            .small(),
        );
        ScrollArea::vertical().max_height(420.0).show(ui, |ui| {
            for session in &active_sessions {
                let (label, hostname) = agents
                    .iter()
                    .find(|a| a.agent_id == session.agent_id)
                    .map(|a| (a.display_label(), a.hostname.as_str()))
                    .unwrap_or((session.agent_id.as_str(), ""));
                ui.label(
                    RichText::new(format!("▼ {label} · {hostname} · {}", session.shell)).strong(),
                );
                let mut text = outputs
                    .get(&session.session_id)
                    .cloned()
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "(пока нет вывода)".into());
                ScrollArea::vertical()
                    .id_salt(&session.session_id)
                    .max_height(150.0)
                    .stick_to_bottom(true)
                    .show(ui, |ui| {
                        ui.add(
                            TextEdit::multiline(&mut text)
                                .font(egui::TextStyle::Monospace)
                                .desired_width(f32::INFINITY)
                                .interactive(false),
                        );
                    });
            }
        });
    } else {
        let mut output_text = ui_state
            .active_console_session
            .as_ref()
            .and_then(|sid| outputs.get(sid).cloned())
            .unwrap_or_else(|| "Консоль не подключена.".into());
        ScrollArea::vertical()
            .max_height(420.0)
            .stick_to_bottom(true)
            .show(ui, |ui| {
                ui.add(
                    TextEdit::multiline(&mut output_text)
                        .font(egui::TextStyle::Monospace)
                        .desired_width(f32::INFINITY)
                        .desired_rows(22)
                        .interactive(false),
                );
            });
    }

    ui.horizontal(|ui| {
        let resp = ui.add(
            TextEdit::singleline(&mut ui_state.console_input)
                .desired_width(650.0)
                .hint_text("Введите команду и нажмите Enter"),
        );
        let enter_pressed = resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
        if ui.button("Отправить").clicked() || enter_pressed {
            let targets: Vec<String> = if ui_state.console_broadcast {
                active_sessions
                    .iter()
                    .map(|s| s.session_id.clone())
                    .collect()
            } else {
                ui_state
                    .active_console_session
                    .clone()
                    .into_iter()
                    .collect()
            };
            if !targets.is_empty() {
                let mut data = std::mem::take(&mut ui_state.console_input);
                if !data.ends_with("\r\n") {
                    data.push_str("\r\n");
                }
                for sid in targets {
                    handle.send_command(OperatorCommand::ConsoleInput {
                        session_id: sid,
                        data: data.clone(),
                    });
                }
            }
        }
    });
}

fn render_journal_tab(
    ui: &mut egui::Ui,
    ui_state: &mut PerServerUi,
    handle: &ServerConnectionHandle,
    recent_operations: &[OperationEntry],
    journal_page: Option<&(Vec<OperationEntry>, bool, usize)>,
) {
    ui.heading("Журнал операций");
    ui.horizontal(|ui| {
        ui.label("Agent ID:");
        ui.add(TextEdit::singleline(&mut ui_state.journal_filter.agent_id).desired_width(120.0));
        ui.label("Тип:");
        ui.add(
            TextEdit::singleline(&mut ui_state.journal_filter.operation_type).desired_width(120.0),
        );
        ui.label("Статус:");
        ui.add(TextEdit::singleline(&mut ui_state.journal_filter.status).desired_width(120.0));
    });
    ui.horizontal(|ui| {
        ui.label("ID задачи:");
        ui.add(TextEdit::singleline(&mut ui_state.journal_filter.task_id).desired_width(150.0));
        ui.label("Файл:");
        ui.add(TextEdit::singleline(&mut ui_state.journal_filter.file_name).desired_width(150.0));
        ui.label("Дата:");
        ui.add(
            TextEdit::singleline(&mut ui_state.journal_filter.date)
                .desired_width(100.0)
                .hint_text("ГГГГ-ММ-ДД"),
        );
        if ui.button("Загрузить из SQLite сервера").clicked() {
            ui_state.journal_offset = 0;
            ui_state.journal_server_mode = true;
            handle.send_command(OperatorCommand::GetJournal {
                request_id: new_req_id(),
                filter: ui_state.journal_filter.clone(),
                offset: 0,
                limit: 200,
            });
        }
        if ui_state.journal_server_mode && ui.button("Живой режим (последние 200)").clicked()
        {
            ui_state.journal_server_mode = false;
        }
    });
    ui.separator();

    if ui_state.journal_server_mode {
        if let Some((entries, has_more, _)) = journal_page {
            ui.horizontal(|ui| {
                ui.label(format!(
                    "Показано с сервера: {} (смещение {})",
                    entries.len(),
                    ui_state.journal_offset
                ));
                if ui_state.journal_offset > 0 && ui.small_button("← Назад").clicked() {
                    ui_state.journal_offset = ui_state.journal_offset.saturating_sub(200);
                    handle.send_command(OperatorCommand::GetJournal {
                        request_id: new_req_id(),
                        filter: ui_state.journal_filter.clone(),
                        offset: ui_state.journal_offset,
                        limit: 200,
                    });
                }
                if *has_more && ui.small_button("Далее →").clicked() {
                    ui_state.journal_offset += 200;
                    handle.send_command(OperatorCommand::GetJournal {
                        request_id: new_req_id(),
                        filter: ui_state.journal_filter.clone(),
                        offset: ui_state.journal_offset,
                        limit: 200,
                    });
                }
            });
            ScrollArea::vertical().show(ui, |ui| {
                for entry in entries {
                    operation_view(ui, entry);
                }
            });
        } else {
            ui.label("Загрузка истории с сервера…");
        }
    } else {
        let f = &ui_state.journal_filter;
        let filtered: Vec<_> = recent_operations
            .iter()
            .filter(|e| {
                (f.agent_id.is_empty()
                    || e.agent_id
                        .to_lowercase()
                        .contains(&f.agent_id.to_lowercase()))
                    && (f.operation_type.is_empty()
                        || e.operation_type
                            .to_lowercase()
                            .contains(&f.operation_type.to_lowercase()))
                    && (f.status.is_empty()
                        || e.status
                            .as_str()
                            .to_lowercase()
                            .contains(&f.status.to_lowercase()))
                    && (f.task_id.is_empty()
                        || e.task_id.to_lowercase().contains(&f.task_id.to_lowercase()))
                    && (f.file_name.is_empty()
                        || e.file_name
                            .to_lowercase()
                            .contains(&f.file_name.to_lowercase()))
                    && (f.date.is_empty()
                        || format_local_time(e.timestamp, "%Y-%m-%d").contains(&f.date))
            })
            .collect();
        ScrollArea::vertical().show(ui, |ui| {
            for entry in filtered {
                operation_view(ui, entry);
            }
        });
    }
}

fn render_settings_tab(
    ui: &mut egui::Ui,
    ui_state: &mut PerServerUi,
    handle: &ServerConnectionHandle,
    server_info: Option<&fleetcontrol_shared::ServerInfo>,
    created_token: Option<&(String, String)>,
    current_operator_id: Option<&str>,
) {
    let Some(info) = server_info else {
        ui.label("Нет данных о настройках сервера.");
        return;
    };
    ScrollArea::vertical().show(ui, |ui| {
        ui.heading("Настройки сервера");
        egui::Grid::new("op_settings_grid")
            .num_columns(2)
            .striped(true)
            .show(ui, |ui| {
                ui.label("Хост / версия");
                ui.label(format!("{} (v{})", info.hostname, info.version));
                ui.end_row();
                ui.label("Uptime");
                ui.label(format!("{} с", info.uptime_sec));
                ui.end_row();
                ui.label("Порт агентов / операторов");
                ui.label(format!("{} / {}", info.agent_port, info.operator_port));
                ui.end_row();
                ui.label("Максимум агентов / передач");
                ui.label(format!(
                    "{} / {}",
                    info.max_agents, info.max_concurrent_transfers
                ));
                ui.end_row();
                ui.label("Макс. размер файла");
                ui.label(format!("{} МБ", info.max_file_size_mb));
                ui.end_row();
                ui.label("Разрешённые каталоги");
                ui.label(info.allowed_file_dirs.join("\n"));
                ui.end_row();
                ui.label("Разрешённые расширения");
                ui.label(info.allowed_extensions.join(", "));
                ui.end_row();
                ui.label("Консоль");
                ui.label(if info.console_enabled {
                    "включена"
                } else {
                    "отключена"
                });
                ui.end_row();
                ui.label("Wake-on-LAN");
                ui.label(if info.wol_enabled {
                    format!("включён ({}:{})", info.wol_broadcast, info.wol_port)
                } else {
                    "отключён".into()
                });
                ui.end_row();
                ui.label("Автоподтверждение новых ПК");
                ui.label(if info.allow_auto_approve {
                    "включено"
                } else {
                    "выключено"
                });
                ui.end_row();
            });

        ui.separator();
        ui.heading("Ключ установки (install key)");
        ui.horizontal(|ui| {
            if ui_state.show_install_key {
                ui.monospace(&info.install_key);
            } else {
                ui.monospace(mask_secret(&info.install_key));
            }
            if ui
                .button(if ui_state.show_install_key {
                    "Скрыть"
                } else {
                    "Показать"
                })
                .clicked()
            {
                ui_state.show_install_key = !ui_state.show_install_key;
            }
            if ui.button("Копировать").clicked() {
                ui.ctx().copy_text(info.install_key.clone());
            }
            if ui.button("Сгенерировать новый ключ").clicked() {
                handle.send_command(OperatorCommand::RotateInstallKey {
                    request_id: new_req_id(),
                });
            }
        });

        ui.separator();
        ui.heading("TLS-сертификат сервера");
        ui.horizontal(|ui| {
            ui.label("SHA-256 отпечаток:");
            ui.monospace(&info.server_cert_pin);
            if ui.button("Копировать").clicked() {
                ui.ctx().copy_text(info.server_cert_pin.clone());
            }
        });

        ui.separator();
        ui.heading("Операторы и ключи доступа");
        ui.horizontal(|ui| {
            ui.label(format!(
                "Операторский порт ({}): {}",
                info.operator_port,
                if info.operator_enabled {
                    "включён"
                } else {
                    "выключен"
                }
            ));
            if info.operator_enabled {
                if !ui_state.confirm_disable_port {
                    if ui.button("Выключить операторский порт").clicked() {
                        ui_state.confirm_disable_port = true;
                    }
                } else {
                    ui.label(
                        RichText::new("Внимание: связь после разрыва будет потеряна до локального вмешательства!")
                            .color(Color32::RED),
                    );
                    if ui.button("Подтвердить выключение").clicked() {
                        ui_state.confirm_disable_port = false;
                        handle.send_command(OperatorCommand::SetOperatorPortEnabled {
                            request_id: new_req_id(),
                            enabled: false,
                        });
                    }
                    if ui.button("Отмена").clicked() {
                        ui_state.confirm_disable_port = false;
                    }
                }
            } else if ui.button("Включить операторский порт").clicked() {
                handle.send_command(OperatorCommand::SetOperatorPortEnabled {
                    request_id: new_req_id(),
                    enabled: true,
                });
            }
        });

        ui.horizontal(|ui| {
            ui.label("Новый ключ оператора:");
            ui.add(
                TextEdit::singleline(&mut ui_state.new_operator_label)
                    .desired_width(220.0)
                    .hint_text("Имя/метка оператора"),
            );
            if ui.button("Сгенерировать токен").clicked() {
                let label = std::mem::take(&mut ui_state.new_operator_label);
                handle.send_command(OperatorCommand::OperatorKeyCreate {
                    request_id: new_req_id(),
                    label,
                });
            }
        });
        if let Some((label, token)) = created_token {
            ui.group(|ui| {
                ui.label(
                    RichText::new(format!("Новый токен для «{label}» (показывается ОДИН раз):"))
                        .color(Color32::YELLOW)
                        .strong(),
                );
                ui.horizontal(|ui| {
                    ui.monospace(token);
                    if ui.button("Копировать").clicked() {
                        ui.ctx().copy_text(token.clone());
                    }
                    if ui.button("Скрыть").clicked() {
                        if let Ok(mut s) = handle.state.write() {
                            s.created_operator_token = None;
                        }
                    }
                });
            });
        }

        egui::Grid::new("op_remote_keys_grid")
            .striped(true)
            .num_columns(5)
            .show(ui, |ui| {
                ui.strong("Метка");
                ui.strong("Статус");
                ui.strong("Создан");
                ui.strong("Последний вход");
                ui.strong("Действия");
                ui.end_row();
                for op in &info.operators {
                    let is_self = op.is_current || current_operator_id == Some(op.operator_id.as_str());
                    let editing = ui_state
                        .operator_rename_editing
                        .as_ref()
                        .is_some_and(|(id, _)| id == &op.operator_id);
                    if editing {
                        let mut save = false;
                        let mut cancel = false;
                        if let Some((_, text)) = ui_state.operator_rename_editing.as_mut() {
                            let resp = ui.add(TextEdit::singleline(text).desired_width(140.0));
                            if resp.lost_focus() {
                                if ui.input(|i| i.key_pressed(egui::Key::Escape)) {
                                    cancel = true;
                                } else {
                                    save = true;
                                }
                            }
                            resp.request_focus();
                        }
                        if cancel {
                            ui_state.operator_rename_editing = None;
                        } else if save {
                            if let Some((id, text)) = ui_state.operator_rename_editing.take() {
                                handle.send_command(OperatorCommand::OperatorKeyRename {
                                    request_id: new_req_id(),
                                    operator_id: id,
                                    label: text.trim().to_string(),
                                });
                            }
                        }
                    } else {
                        let caption = if is_self {
                            format!("✎ {} (текущий)", op.label)
                        } else {
                            format!("✎ {}", op.label)
                        };
                        if ui
                            .add(
                                egui::Label::new(
                                    RichText::new(caption).color(Color32::from_rgb(140, 200, 255)),
                                )
                                .sense(egui::Sense::click()),
                            )
                            .clicked()
                        {
                            ui_state.operator_rename_editing =
                                Some((op.operator_id.clone(), op.label.clone()));
                        }
                    }
                    if op.revoked {
                        ui.label(RichText::new("отозван").color(Color32::RED));
                    } else {
                        ui.label(RichText::new("активен").color(Color32::GREEN));
                    }
                    ui.label(format_local_time(op.created_at, "%d.%m.%Y %H:%M"));
                    ui.label(
                        op.last_seen
                            .map(|t| format_local_time(t, "%d.%m.%Y %H:%M:%S"))
                            .unwrap_or_else(|| "—".into()),
                    );
                    if !op.revoked {
                        if is_self {
                            if ui_state.confirm_revoke_self.as_deref() == Some(op.operator_id.as_str())
                            {
                                ui.horizontal(|ui| {
                                    if ui.small_button("Подтвердить отзыв СВОЕГО ключа").clicked() {
                                        ui_state.confirm_revoke_self = None;
                                        handle.send_command(OperatorCommand::OperatorKeyRevoke {
                                            request_id: new_req_id(),
                                            operator_id: op.operator_id.clone(),
                                            confirm_self: true,
                                        });
                                    }
                                    if ui.small_button("Отмена").clicked() {
                                        ui_state.confirm_revoke_self = None;
                                    }
                                });
                            } else if ui.small_button("Отозвать").clicked() {
                                ui_state.confirm_revoke_self = Some(op.operator_id.clone());
                            }
                        } else if ui.small_button("Отозвать").clicked() {
                            handle.send_command(OperatorCommand::OperatorKeyRevoke {
                                request_id: new_req_id(),
                                operator_id: op.operator_id.clone(),
                                confirm_self: false,
                            });
                        }
                    } else {
                        ui.label("—");
                    }
                    ui.end_row();
                }
            });

        ui.separator();
        ui.heading("Управление процессом сервера (привилегии оператора)");
        ui.horizontal(|ui| {
            if !ui_state.confirm_restart {
                if ui.button("Перезапустить сервер").clicked() {
                    ui_state.confirm_restart = true;
                }
            } else {
                ui.label(RichText::new("Перезапустить процесс сервера?").color(Color32::YELLOW));
                if ui.button("Да, перезапустить").clicked() {
                    ui_state.confirm_restart = false;
                    handle.send_command(OperatorCommand::ServerRestart {
                        request_id: new_req_id(),
                    });
                }
                if ui.button("Отмена").clicked() {
                    ui_state.confirm_restart = false;
                }
            }
            ui.separator();
            if !ui_state.confirm_shutdown {
                if ui.button("Остановить сервер").clicked() {
                    ui_state.confirm_shutdown = true;
                }
            } else {
                ui.label(
                    RichText::new("Остановить сервер? Потребуется локальный запуск на серверном ПК!")
                        .color(Color32::RED),
                );
                if ui.button("Да, остановить").clicked() {
                    ui_state.confirm_shutdown = false;
                    handle.send_command(OperatorCommand::ServerShutdown {
                        request_id: new_req_id(),
                    });
                }
                if ui.button("Отмена").clicked() {
                    ui_state.confirm_shutdown = false;
                }
            }
        });
    });
}

fn operation_view(ui: &mut egui::Ui, entry: &OperationEntry) {
    let color = match entry.status {
        TaskStatus::Completed => Color32::GREEN,
        TaskStatus::Failed | TaskStatus::Rejected | TaskStatus::Timeout => Color32::RED,
        TaskStatus::Running | TaskStatus::Queued => Color32::YELLOW,
        TaskStatus::Cancelled => Color32::GRAY,
    };
    ui.group(|ui| {
        ui.horizontal_wrapped(|ui| {
            ui.label(format_local_time(entry.timestamp, "%d.%m.%Y %H:%M:%S"));
            ui.label(&entry.operation_type);
            ui.label(&entry.agent_id);
            ui.label(&entry.file_name);
            ui.label(RichText::new(entry.status.as_str()).color(color));
            if !entry.origin.is_empty()
                && entry.origin != fleetcontrol_shared::DEFAULT_OPERATION_ORIGIN
            {
                ui.label(
                    RichText::new(format!("[{}]", entry.origin))
                        .color(Color32::from_rgb(140, 200, 255))
                        .small(),
                );
            }
            if let Some(code) = entry.exit_code {
                ui.label(format!("exit {code}"));
            }
        });
        ui.collapsing(format!("Подробности {}", entry.task_id), |ui| {
            ui.label(&entry.details);
            if let Some(error) = &entry.error {
                ui.label(RichText::new(format!("Ошибка: {error}")).color(Color32::RED));
            }
            if !entry.stdout.is_empty() {
                ui.label("stdout:");
                ui.monospace(&entry.stdout);
            }
            if !entry.stderr.is_empty() {
                ui.label("stderr:");
                ui.monospace(&entry.stderr);
            }
        });
    });
}

fn format_local_time(time: DateTime<Utc>, fmt: &str) -> String {
    time.with_timezone(&chrono::Local).format(fmt).to_string()
}

fn status_label(agent: &AgentState) -> &'static str {
    match agent.status {
        AgentStatus::Pending => "Ожидает одобрения",
        AgentStatus::Revoked => "Отозван",
        AgentStatus::Blocked => "Заблокирован",
        AgentStatus::Active => {
            if agent.online {
                "Онлайн"
            } else if let Some(since) = agent.waking_since {
                if Utc::now() - since > chrono::Duration::minutes(10) {
                    "Не удалось разбудить"
                } else {
                    "Включается"
                }
            } else {
                "Оффлайн"
            }
        }
    }
}

fn mask_secret(secret: &str) -> String {
    let length = secret.chars().count();
    if length <= 12 {
        return "********".into();
    }
    let prefix: String = secret.chars().take(12).collect();
    let suffix: String = secret.chars().skip(length.saturating_sub(4)).collect();
    format!("{prefix}********{suffix}")
}

fn split_arguments(input: &str) -> Vec<String> {
    let chars: Vec<char> = input.chars().collect();
    let mut args = Vec::new();
    let mut index = 0;
    while index < chars.len() {
        while index < chars.len() && matches!(chars[index], ' ' | '\t') {
            index += 1;
        }
        if index >= chars.len() {
            break;
        }
        let mut current = String::new();
        let mut in_quotes = false;
        while index < chars.len() {
            let mut backslashes = 0;
            while index < chars.len() && chars[index] == '\\' {
                backslashes += 1;
                index += 1;
            }
            if index < chars.len() && chars[index] == '"' {
                for _ in 0..backslashes / 2 {
                    current.push('\\');
                }
                if backslashes % 2 == 1 {
                    current.push('"');
                } else {
                    in_quotes = !in_quotes;
                }
                index += 1;
            } else {
                for _ in 0..backslashes {
                    current.push('\\');
                }
                if index >= chars.len() || (!in_quotes && matches!(chars[index], ' ' | '\t')) {
                    break;
                }
                current.push(chars[index]);
                index += 1;
            }
        }
        args.push(current);
    }
    args
}
