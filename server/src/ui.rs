use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::mpsc::{Receiver, Sender};
use std::sync::Arc;

use chrono::Utc;
use eframe::egui::{self, Color32, RichText, ScrollArea, TextEdit};
use fleetcontrol_shared::{HallLayout, PresetInfo, TaskStatus};
use fleetcontrol_ui_kit::{
    clear_saved_rdp_credentials, hall_handbook_ui, launch_rdp_shadow, show_hall_map,
    view_mode_switcher, AgentViewMode, HallHandbookAction, HallHandbookState, HallMapOptions,
    HallMapState, HallMenuAction, HallPresetExecution, HallTileEditor, HallZoneEditor,
};
use sha2::{Digest, Sha256};
use std::io::Read;
use tokio::runtime::Runtime;

use crate::config::{RdpSection, ServerConfig};
use crate::net::{
    cancel_file_transfer, close_console, open_console, send_console_input, NetworkState,
};
use crate::ops::{launch_bat, send_file_to_targets, send_file_to_targets_ex};
use crate::state::{AgentUi, OperationEntry, SharedUi};

/// Результат фонового вычисления размера и SHA-256 выбранного файла:
/// (путь, результат с размером и хешем).
type FileInfoResult = (String, Result<(u64, String), String>);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tab {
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

pub struct FleetControlApp {
    shared: SharedUi,
    network: NetworkState,
    config: Arc<ServerConfig>,
    config_path: PathBuf,
    rdp: RdpSection,
    rdp_tx: Sender<RdpSection>,
    rdp_rx: Receiver<RdpSection>,
    runtime: Runtime,
    tab: Tab,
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
    target_mode: TargetMode,
    status_message: String,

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

    console_targets: std::collections::BTreeSet<String>,
    console_broadcast: bool,
    preset_selected: Option<String>,
    preset_confirm: Option<String>,
    console_shell: String,
    console_input: String,
    active_console_session: Option<String>,
    console_tx: Sender<Result<String, String>>,
    console_rx: Receiver<Result<String, String>>,
    file_tx: Sender<Result<usize, String>>,
    file_rx: Receiver<Result<usize, String>>,
    admin_tx: Sender<String>,
    admin_rx: Receiver<String>,
    file_info_tx: Sender<FileInfoResult>,
    file_info_rx: Receiver<FileInfoResult>,
    file_size: Option<u64>,
    file_sha256: String,

    journal_agent_filter: String,
    journal_type_filter: String,
    journal_status_filter: String,
    journal_task_filter: String,
    journal_file_filter: String,
    journal_date_filter: String,
    show_install_key: bool,

    scan_prefix: String,
    deploy_username: String,
    deploy_password: String,
    deploy_selected: HashSet<std::net::Ipv4Addr>,
    /// Редактирование метки ПК в таблице: (agent_id, текущий текст поля).
    alias_editing: Option<(String, String)>,
    /// UI управления ключами операторов.
    new_operator_label: String,
    created_operator_token: Option<(String, String)>,
    operator_rename_editing: Option<(String, String)>,
    operator_banner_dismissed: bool,
}

impl FleetControlApp {
    pub fn new(
        shared: SharedUi,
        network: NetworkState,
        config: Arc<ServerConfig>,
        config_path: PathBuf,
        runtime: Runtime,
    ) -> Self {
        let (console_tx, console_rx) = std::sync::mpsc::channel();
        let (file_tx, file_rx) = std::sync::mpsc::channel();
        let (admin_tx, admin_rx) = std::sync::mpsc::channel();
        let (file_info_tx, file_info_rx) = std::sync::mpsc::channel();
        let (rdp_tx, rdp_rx) = std::sync::mpsc::channel();
        let default_timeout = config.execution.default_timeout_sec;
        let rdp = config.rdp.clone();
        Self {
            shared,
            network,
            config,
            config_path,
            rdp,
            rdp_tx,
            rdp_rx,
            runtime,
            tab: Tab::Computers,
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
            target_mode: TargetMode::Selected,
            status_message: String::new(),
            file_path: String::new(),
            file_destination: String::new(),
            file_run_after: true,
            file_timeout: default_timeout,
            bat_local_path: String::new(),
            bat_remote_path: String::new(),
            bat_working_dir: String::new(),
            bat_arguments: String::new(),
            bat_timeout: default_timeout,
            bat_send_first: true,
            console_targets: Default::default(),
            console_broadcast: true,
            preset_selected: None,
            preset_confirm: None,
            console_shell: "cmd".into(),
            console_input: String::new(),
            active_console_session: None,
            console_tx,
            console_rx,
            file_tx,
            file_rx,
            admin_tx,
            admin_rx,
            file_info_tx,
            file_info_rx,
            file_size: None,
            file_sha256: String::new(),
            journal_agent_filter: String::new(),
            journal_type_filter: String::new(),
            journal_status_filter: String::new(),
            journal_task_filter: String::new(),
            journal_file_filter: String::new(),
            journal_date_filter: String::new(),
            show_install_key: false,
            scan_prefix: crate::discovery::primary_ipv4()
                .map(|ip| {
                    let octets = ip.octets();
                    format!("{}.{}.{}", octets[0], octets[1], octets[2])
                })
                .unwrap_or_else(|| "192.168.1".into()),
            deploy_username: ".\\Administrator".into(),
            deploy_password: String::new(),
            deploy_selected: HashSet::new(),
            alias_editing: None,
            new_operator_label: String::new(),
            created_operator_token: None,
            operator_rename_editing: None,
            operator_banner_dismissed: false,
        }
    }

    fn targets(&self, agents: &[AgentUi]) -> Vec<String> {
        match self.target_mode {
            TargetMode::Selected => agents
                .iter()
                .filter(|agent| self.selected_agents.contains(&agent.agent_id))
                .map(|agent| agent.agent_id.clone())
                .collect(),
            TargetMode::AllOnline => agents
                .iter()
                .filter(|agent| agent.online)
                .map(|agent| agent.agent_id.clone())
                .collect(),
        }
    }

    fn snapshot_agents(&self) -> Vec<AgentUi> {
        self.shared
            .read()
            .map(|ui| {
                let mut agents: Vec<_> = ui.agents.values().cloned().collect();
                agents.sort_by(|a, b| a.agent_id.cmp(&b.agent_id));
                agents
            })
            .unwrap_or_default()
    }

    fn top_panel(&mut self, ctx: &egui::Context) {
        egui::TopBottomPanel::top("top_panel").show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.heading("FleetControl Server");
                ui.separator();
                let (running, online, offline, active_tasks, active_op) = self
                    .shared
                    .read()
                    .map(|state| {
                        (
                            state.server_running,
                            state.online_count(),
                            state.offline_count(),
                            state
                                .agents
                                .values()
                                .filter(|agent| agent.active_task.is_some())
                                .count(),
                            state.active_operator.clone(),
                        )
                    })
                    .unwrap_or((false, 0, 0, 0, None));
                if running {
                    ui.label(RichText::new("Сервер: Online").color(Color32::GREEN));
                } else {
                    ui.label(RichText::new("Сервер: Offline").color(Color32::RED));
                }
                ui.label(format!("Порт: {}", self.config.server.port));
                ui.label(format!("Онлайн ПК: {online}"));
                ui.label(format!("Офлайн ПК: {offline}"));
                ui.label(format!("Активные задачи: {active_tasks}"));
                ui.separator();
                if let Some(op) = active_op {
                    ui.label(
                        RichText::new(format!("Оператор: подключён ({})", op.label))
                            .color(Color32::from_rgb(120, 210, 255)),
                    )
                    .on_hover_text(format!(
                        "Клиент: {} ({})\nID ключа: {}\nПодключён: {}",
                        op.client_name,
                        op.peer_ip,
                        op.operator_id,
                        format_local_time(op.connected_at, "%d.%m.%Y %H:%M:%S")
                    ));
                } else {
                    ui.label(RichText::new("Оператор: не подключён").color(Color32::GRAY));
                }
            });
            if !self.operator_banner_dismissed
                && self
                    .network
                    .operator_enabled
                    .load(std::sync::atomic::Ordering::Relaxed)
                && self.network.registry.active_operator_count() == 0
            {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(format!(
                            "Операторский доступ включён (порт {}), но ключей операторов ещё нет.",
                            self.config.operator.port
                        ))
                        .color(Color32::YELLOW),
                    );
                    if ui.small_button("Создать ключ").clicked() {
                        self.tab = Tab::Settings;
                    }
                    if ui.small_button("Скрыть").clicked() {
                        self.operator_banner_dismissed = true;
                    }
                });
            }
            ui.horizontal(|ui| {
                ui.selectable_value(&mut self.tab, Tab::Computers, "ПК");
                ui.selectable_value(&mut self.tab, Tab::Network, "Сеть");
                ui.selectable_value(&mut self.tab, Tab::Files, "Отправка файлов");
                ui.selectable_value(&mut self.tab, Tab::Bat, "Запуск BAT");
                ui.selectable_value(&mut self.tab, Tab::Console, "Консоль");
                ui.selectable_value(&mut self.tab, Tab::Journal, "Журнал");
                ui.selectable_value(&mut self.tab, Tab::Settings, "Настройки");
                ui.separator();
                if ui.button("Справочник команд").clicked() {
                    self.handbook_open = true;
                }
            });
            if !self.status_message.is_empty() {
                ui.label(RichText::new(&self.status_message).color(Color32::YELLOW));
            }
        });
    }

    fn computers_tab(&mut self, ui: &mut egui::Ui) {
        let agents = self.snapshot_agents();

        // Заявки новых ПК, ожидающие подтверждения администратором
        let pending: Vec<_> = agents
            .iter()
            .filter(|agent| agent.status == crate::registry::AgentStatus::Pending)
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
                            crate::net::approve_agent(&self.network, &agent.agent_id);
                            self.status_message = format!("ПК {} подтверждён", agent.agent_id);
                        }
                        if ui.button("Отклонить").clicked() {
                            crate::net::reject_agent(&self.network, &agent.agent_id);
                            self.status_message = format!("Заявка {} отклонена", agent.agent_id);
                        }
                    });
                }
            });
            ui.separator();
        }

        let current_hall_layout = crate::net::hall_layout(&self.network);
        ui.horizontal(|ui| {
            view_mode_switcher(ui, &mut self.hall_view_mode);
            ui.separator();
            let edit_text = if self.hall_edit_mode {
                "Завершить редактирование"
            } else {
                "Редактировать карту"
            };
            if ui.button(edit_text).clicked() {
                self.hall_edit_mode = !self.hall_edit_mode;
                self.hall_layout_draft = if self.hall_edit_mode {
                    Some(current_hall_layout.clone())
                } else {
                    None
                };
                self.hall_tile_editor = None;
            }
            if ui.button("Выбрать все онлайн").clicked() {
                self.selected_agents = agents
                    .iter()
                    .filter(|agent| agent.online)
                    .map(|agent| agent.agent_id.clone())
                    .collect();
            }
            if ui.button("Снять выбор").clicked() {
                self.selected_agents.clear();
            }
            ui.label(format!("Выбрано: {}", self.selected_agents.len()));
        });
        ui.separator();
        if self.hall_view_mode == AgentViewMode::List {
            ScrollArea::vertical().show(ui, |ui| {
                egui::Grid::new("agents_table")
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

                    for agent in &agents {
                        let mut selected = self.selected_agents.contains(&agent.agent_id);
                        if ui.checkbox(&mut selected, "").changed() {
                            if selected {
                                self.selected_agents.insert(agent.agent_id.clone());
                            } else {
                                self.selected_agents.remove(&agent.agent_id);
                            }
                        }
                        ui.label(status_label(agent));
                        ui.label(&agent.agent_id);
                        // Метка: в режиме редактирования — поле ввода, иначе кликабельный текст.
                        // Enter/потеря фокуса сохраняет, Esc отменяет.
                        let editing_this = self
                            .alias_editing
                            .as_ref()
                            .map(|(id, _)| id == &agent.agent_id)
                            .unwrap_or(false);
                        if editing_this {
                            let mut save = false;
                            let mut cancel = false;
                            if let Some((_, text)) = self.alias_editing.as_mut() {
                                let response = ui.add(
                                    egui::TextEdit::singleline(text)
                                        .desired_width(110.0)
                                        .hint_text("Например: ПК-7"),
                                );
                                if response.lost_focus() {
                                    if ui.input(|input| input.key_pressed(egui::Key::Escape)) {
                                        cancel = true;
                                    } else {
                                        save = true;
                                    }
                                }
                                if response.changed() {
                                    // живой ввод, сохранение только по завершении
                                }
                                response.request_focus();
                            }
                            if cancel {
                                self.alias_editing = None;
                            } else if save {
                                if let Some((id, text)) = self.alias_editing.take() {
                                    match crate::net::set_display_name(
                                        &self.network,
                                        &id,
                                        text.trim(),
                                    ) {
                                        Ok(()) => {
                                            self.status_message = if text.trim().is_empty() {
                                                format!("Метка {id} сброшена")
                                            } else {
                                                format!("{} подписан как «{}»", id, text.trim())
                                            }
                                        }
                                        Err(error) => {
                                            self.status_message =
                                                format!("Не удалось сохранить метку: {error}")
                                        }
                                    }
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
                                .on_hover_text(
                                    "Пользовательская метка ПК (видна только на сервере). Клик — редактировать",
                                )
                                .clicked()
                            {
                                self.alias_editing = Some((
                                    agent.agent_id.clone(),
                                    agent.display_name.clone(),
                                ));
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
                                .map(|time| format_local_time(time, "%d.%m %H:%M:%S"))
                                .unwrap_or_else(|| "—".into()),
                        );
                        ui.label(
                            agent
                                .last_activity
                                .map(|time| format_local_time(time, "%d.%m %H:%M:%S"))
                                .unwrap_or_else(|| "—".into()),
                        );
                        ui.label(agent.active_task.as_deref().unwrap_or("—"));
                        ui.label(agent.last_result.as_deref().unwrap_or("—"));
                        ui.horizontal(|ui| {
                            if agent.online {
                                if ui.small_button("Файл").clicked() {
                                    self.selected_agents.insert(agent.agent_id.clone());
                                    self.tab = Tab::Files;
                                }
                                if ui.small_button("BAT").clicked() {
                                    self.selected_agents.insert(agent.agent_id.clone());
                                    self.tab = Tab::Bat;
                                }
                                if ui.small_button("Консоль").clicked() {
                                    self.console_targets.insert(agent.agent_id.clone());
                                    self.tab = Tab::Console;
                                }
                            } else if agent.mac_address.is_some()
                                && agent.status == crate::registry::AgentStatus::Active
                                && ui.small_button("Включить").clicked()
                            {
                                match crate::net::wake_agent(&self.network, &agent.agent_id) {
                                    Ok(()) => {
                                        self.status_message =
                                            format!("Magic packet отправлен на {}", agent.agent_id)
                                    }
                                    Err(error) => {
                                        self.status_message = format!("WoL ошибка: {error}")
                                    }
                                }
                            }
                            ui.menu_button("Управление", |ui| {
                                if agent.status == crate::registry::AgentStatus::Blocked {
                                    if ui.button("Разблокировать").clicked() {
                                        crate::net::unblock_agent(&self.network, &agent.agent_id);
                                        ui.close_menu();
                                    }
                                } else if ui.button("Заблокировать").clicked() {
                                    crate::net::block_agent(&self.network, &agent.agent_id);
                                    ui.close_menu();
                                }
                                if ui.button("Сбросить токен").clicked() {
                                    let network = self.network.clone();
                                    let agent_id = agent.agent_id.clone();
                                    let tx = self.admin_tx.clone();
                                    self.runtime.spawn(async move {
                                        let message = match crate::net::rotate_agent_token(
                                            &network, &agent_id,
                                        )
                                        .await
                                        {
                                            Ok(()) => {
                                                format!("Ротация токена запущена для {agent_id}")
                                            }
                                            Err(error) => format!(
                                                "Не удалось сбросить токен {agent_id}: {error}"
                                            ),
                                        };
                                        let _ = tx.send(message);
                                    });
                                    ui.close_menu();
                                }
                                if ui.button("Отозвать доступ").clicked() {
                                    crate::net::revoke_agent(
                                        &self.network,
                                        &agent.agent_id,
                                        "отозван администратором",
                                    );
                                    ui.close_menu();
                                }
                                if ui.button("Удалить из реестра").clicked() {
                                    crate::net::remove_agent(&self.network, &agent.agent_id);
                                    ui.close_menu();
                                }
                            });
                        });
                        ui.end_row();
                    }
                });
            });
        } else {
            if self.hall_edit_mode {
                let selected_id = agents
                    .iter()
                    .find(|agent| self.selected_agents.contains(&agent.agent_id))
                    .map(|agent| agent.agent_id.clone());
                if self
                    .hall_tile_editor
                    .as_ref()
                    .map(|editor| editor.agent_id.as_str())
                    != selected_id.as_deref()
                {
                    self.hall_tile_editor = selected_id
                        .as_deref()
                        .and_then(|id| agents.iter().find(|agent| agent.agent_id == id))
                        .map(HallTileEditor::from_agent);
                }
                self.hall_editor_panel(ui);
            }
            let effective_layout = if self.hall_edit_mode {
                self.hall_layout_draft
                    .get_or_insert_with(|| current_hall_layout.clone())
            } else {
                &current_hall_layout
            };
            let output = show_hall_map(
                ui,
                &agents,
                &mut self.selected_agents,
                &mut self.hall_map_state,
                HallMapOptions {
                    layout: effective_layout,
                    edit_mode: self.hall_edit_mode,
                },
            );
            if let Some(action) = output.menu_action {
                self.handle_hall_menu_action(action, output.context_agent.as_deref(), &agents);
            }
            if let Some(moved) = output.move_agent {
                if let Some(agent) = agents.iter().find(|agent| agent.agent_id == moved.agent_id) {
                    match crate::net::set_agent_hall_layout(
                        &self.network,
                        &agent.agent_id,
                        agent.display_number.as_deref(),
                        agent.zone_name.as_deref(),
                        Some(moved.grid_x),
                        Some(moved.grid_y),
                        agent.notes.as_deref(),
                    ) {
                        Ok(()) => {
                            self.status_message = format!(
                                "{} перемещён в ячейку {},{}",
                                agent.agent_id, moved.grid_x, moved.grid_y
                            );
                        }
                        Err(error) => {
                            self.status_message =
                                format!("Не удалось переместить {}: {error}", agent.agent_id);
                        }
                    }
                }
            }
        }
    }

    fn hall_targets(&self) -> Vec<String> {
        let mut targets: Vec<_> = self.selected_agents.iter().cloned().collect();
        targets.sort();
        targets
    }

    fn preset_infos(&self) -> Vec<PresetInfo> {
        let custom = self
            .network
            .custom_presets
            .read()
            .map(|presets| presets.clone())
            .unwrap_or_default();
        crate::presets::preset_infos(&custom)
    }

    fn run_preset_by_id(&mut self, preset_id: &str, targets: Vec<String>) {
        let custom = self
            .network
            .custom_presets
            .read()
            .map(|presets| presets.clone())
            .unwrap_or_default();
        let Some(preset) = crate::presets::preset_by_id(&custom, preset_id) else {
            self.status_message = format!("Пресет {preset_id} не найден");
            return;
        };
        self.run_preset(&preset, targets);
    }

    fn run_preset_execution(&mut self, execution: HallPresetExecution, targets: Vec<String>) {
        if targets.is_empty() {
            self.status_message = "Не выбраны целевые ПК".into();
            return;
        }
        let Some(script) = execution.custom_script else {
            self.run_preset_by_id(&execution.preset_id, targets);
            return;
        };
        let shell = execution
            .custom_shell
            .unwrap_or(fleetcontrol_shared::PresetShell::Cmd);
        self.run_script_text(&execution.preset_id, shell, &script, targets);
    }

    fn save_custom_preset(&mut self, preset: PresetInfo) {
        let mut custom = self
            .network
            .custom_presets
            .read()
            .map(|presets| presets.clone())
            .unwrap_or_default();
        let section = crate::config::CustomPresetSection {
            id: preset.id.clone(),
            category: preset.category,
            name: preset.name.clone(),
            description: preset.description,
            shell: preset.shell,
            dangerous: preset.dangerous,
            script: preset.script,
        };
        if let Some(existing) = custom.iter_mut().find(|item| item.id == section.id) {
            *existing = section;
        } else {
            custom.push(section);
        }
        match crate::config::update_custom_presets(&self.config_path, &custom) {
            Ok(()) => {
                if let Ok(mut guard) = self.network.custom_presets.write() {
                    *guard = custom;
                }
                self.handbook_state.editor = None;
                self.status_message = format!("Пресет «{}» сохранён", preset.name);
            }
            Err(error) => {
                self.status_message = format!("Не удалось сохранить пресет: {error}");
            }
        }
    }

    fn delete_custom_preset(&mut self, preset_id: String) {
        let mut custom = self
            .network
            .custom_presets
            .read()
            .map(|presets| presets.clone())
            .unwrap_or_default();
        custom.retain(|preset| preset.id != preset_id);
        match crate::config::update_custom_presets(&self.config_path, &custom) {
            Ok(()) => {
                if let Ok(mut guard) = self.network.custom_presets.write() {
                    *guard = custom;
                }
                self.status_message = format!("Пресет {preset_id} удалён");
            }
            Err(error) => {
                self.status_message = format!("Не удалось удалить пресет: {error}");
            }
        }
    }

    fn handbook_window(&mut self, ctx: &egui::Context) {
        if !self.handbook_open {
            return;
        }
        let presets = self.preset_infos();
        let selected = self.selected_agents.clone();
        let mut open = self.handbook_open;
        let mut action = HallHandbookAction::None;
        egui::Window::new("Справочник команд")
            .open(&mut open)
            .default_size(egui::Vec2::new(980.0, 640.0))
            .show(ctx, |ui| {
                action = hall_handbook_ui(ui, &mut self.handbook_state, &presets, &selected);
            });
        self.handbook_open = open;
        match action {
            HallHandbookAction::RunSelected(execution) => {
                self.run_preset_execution(execution, self.hall_targets());
            }
            HallHandbookAction::Copy(script) => {
                ctx.copy_text(script);
                self.status_message = "Скрипт скопирован".into();
            }
            HallHandbookAction::Save(preset) => self.save_custom_preset(preset),
            HallHandbookAction::Delete(preset_id) => self.delete_custom_preset(preset_id),
            HallHandbookAction::None => {}
        }
    }

    fn open_hall_consoles(&mut self, targets: Vec<String>) {
        if targets.is_empty() {
            return;
        }
        self.console_targets.extend(targets.iter().cloned());
        self.tab = Tab::Console;
        for target in targets {
            let tx = self.console_tx.clone();
            let network = self.network.clone();
            let shell = self.console_shell.clone();
            self.runtime.spawn(async move {
                let result = open_console(network, target, shell)
                    .await
                    .map_err(|error| error.to_string());
                let _ = tx.send(result);
            });
        }
    }

    fn handle_hall_menu_action(
        &mut self,
        action: HallMenuAction,
        context_agent: Option<&str>,
        agents: &[AgentUi],
    ) {
        let targets = self.hall_targets();
        match action {
            HallMenuAction::ShadowView | HallMenuAction::ShadowControl => {
                let target = context_agent
                    .map(str::to_string)
                    .or_else(|| targets.first().cloned());
                if let Some(target) = target {
                    self.start_shadow(target, action == HallMenuAction::ShadowControl);
                }
            }
            HallMenuAction::RemoteConsole => self.open_hall_consoles(targets),
            HallMenuAction::OpenHandbook => self.handbook_open = true,
            HallMenuAction::SendFile => self.tab = Tab::Files,
            HallMenuAction::RunBat => self.tab = Tab::Bat,
            HallMenuAction::Wake => {
                let mut errors = Vec::new();
                for target in &targets {
                    if let Err(error) = crate::net::wake_agent(&self.network, target) {
                        errors.push(format!("{target}: {error}"));
                    }
                }
                self.status_message = if errors.is_empty() {
                    format!("WoL отправлен на {} ПК", targets.len())
                } else {
                    format!("WoL ошибки: {}", errors.join("; "))
                };
            }
            HallMenuAction::Reboot | HallMenuAction::Shutdown => {
                self.hall_power_confirm = Some((action, targets));
            }
            HallMenuAction::ConfigureTile => {
                self.hall_edit_mode = true;
                self.hall_layout_draft = Some(crate::net::hall_layout(&self.network));
                self.hall_tile_editor = context_agent
                    .and_then(|id| agents.iter().find(|agent| agent.agent_id == id))
                    .map(HallTileEditor::from_agent);
            }
            _ => {
                if let Some(preset_id) = action.preset_id() {
                    self.run_preset_by_id(preset_id, targets);
                }
            }
        }
    }

    fn start_shadow(&mut self, agent_id: String, control: bool) {
        self.status_message = format!("Подготовка RDP Shadow для {agent_id}…");
        let network = self.network.clone();
        let config_path = self.config_path.clone();
        let admin_tx = self.admin_tx.clone();
        let rdp_tx = self.rdp_tx.clone();
        let mut rdp = self.rdp.clone();
        self.runtime.spawn(async move {
            let status = match network
                .prepare_shadow_with_origin(
                    &agent_id,
                    control,
                    fleetcontrol_shared::DEFAULT_OPERATION_ORIGIN,
                )
                .await
            {
                Ok(target) => match launch_rdp_shadow(
                    &target.ip,
                    target.session_id,
                    target.control,
                    &rdp.username,
                    &rdp.password,
                ) {
                    Ok(saved_host) => {
                        if let Some(host) = saved_host {
                            if !rdp.saved_hosts.iter().any(|saved| saved == &host) {
                                rdp.saved_hosts.push(host);
                            }
                            match crate::config::update_rdp(&config_path, &rdp) {
                                Ok(()) => {
                                    let _ = rdp_tx.send(rdp);
                                    format!("RDP Shadow запущен для {agent_id}; креды сохранены")
                                }
                                Err(error) => format!(
                                    "RDP Shadow запущен для {agent_id}, но server.toml не обновлён: {error}"
                                ),
                            }
                        } else {
                            format!("RDP Shadow запущен для {agent_id}")
                        }
                    }
                    Err(error) => format!("Не удалось запустить mstsc: {error}"),
                },
                Err(error) => format!("RDP Shadow не подготовлен для {agent_id}: {error}"),
            };
            let _ = admin_tx.send(status);
        });
    }

    fn poll_rdp_updates(&mut self) {
        while let Ok(rdp) = self.rdp_rx.try_recv() {
            self.rdp = rdp;
        }
    }

    fn hall_power_confirmation(&mut self, ctx: &egui::Context) {
        let Some((action, targets)) = self.hall_power_confirm.clone() else {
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
                self.run_preset_by_id(preset_id, targets);
            }
            self.hall_power_confirm = None;
        } else if cancelled {
            self.hall_power_confirm = None;
        }
    }

    fn hall_editor_panel(&mut self, ui: &mut egui::Ui) {
        let mut save_layout: Option<HallLayout> = None;
        ui.group(|ui| {
            ui.label(RichText::new("Конструктор карты зала").strong());
            if let Some(draft) = self.hall_layout_draft.as_mut() {
                ui.horizontal(|ui| {
                    ui.label("Сетка:");
                    ui.add(egui::DragValue::new(&mut draft.columns).range(1..=64));
                    ui.label("×");
                    ui.add(egui::DragValue::new(&mut draft.rows).range(1..=32));
                    if ui.button("Сохранить карту").clicked() {
                        save_layout = Some(draft.clone());
                    }
                });
                ui.horizontal(|ui| {
                    ui.label("Зона:");
                    ui.add(
                        TextEdit::singleline(&mut self.hall_zone_draft.name)
                            .desired_width(110.0)
                            .hint_text("VIP 1"),
                    );
                    ui.label("X");
                    ui.add(
                        egui::DragValue::new(&mut self.hall_zone_draft.grid_x)
                            .range(0..=draft.columns - 1),
                    );
                    ui.label("Y");
                    ui.add(
                        egui::DragValue::new(&mut self.hall_zone_draft.grid_y)
                            .range(0..=draft.rows - 1),
                    );
                    ui.label("Размер");
                    ui.add(
                        egui::DragValue::new(&mut self.hall_zone_draft.columns)
                            .range(1..=draft.columns),
                    );
                    ui.label("×");
                    ui.add(
                        egui::DragValue::new(&mut self.hall_zone_draft.rows).range(1..=draft.rows),
                    );
                    if ui.button("Добавить").clicked() {
                        if let Some(zone) = self.hall_zone_draft.to_zone() {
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
            if let Some(editor) = self.hall_tile_editor.as_mut() {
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
                    match editor.grid_position() {
                        Ok((grid_x, grid_y)) => {
                            match crate::net::set_agent_hall_layout(
                                &self.network,
                                &editor.agent_id,
                                Some(editor.display_number.trim()),
                                Some(editor.zone_name.trim()),
                                grid_x,
                                grid_y,
                                Some(editor.notes.trim()),
                            ) {
                                Ok(()) => {
                                    self.status_message =
                                        format!("Плитка {} сохранена", editor.agent_id)
                                }
                                Err(error) => {
                                    self.status_message =
                                        format!("Не удалось сохранить плитку: {error}")
                                }
                            }
                        }
                        Err(error) => self.status_message = error,
                    }
                }
            } else {
                ui.label("Выберите плитку ЛКМ, затем задайте номер, зону, координаты и заметку.");
            }
        });
        if let Some(layout) = save_layout {
            match crate::net::set_hall_config(&self.network, &layout) {
                Ok(()) => self.status_message = "Карта зала сохранена".into(),
                Err(error) => {
                    self.status_message = format!("Не удалось сохранить карту зала: {error}")
                }
            }
        }
    }

    fn target_selector(&mut self, ui: &mut egui::Ui, agents: &[AgentUi]) -> Vec<String> {
        ui.horizontal(|ui| {
            ui.radio_value(&mut self.target_mode, TargetMode::Selected, "Выбранные ПК");
            ui.radio_value(
                &mut self.target_mode,
                TargetMode::AllOnline,
                "Все онлайн-ПК",
            );
        });
        let targets = self.targets(agents);
        ui.label(format!("Целей: {}", targets.len()));
        if targets.is_empty() {
            ui.label(
                RichText::new("Выберите ПК на вкладке «ПК» или используйте режим всех онлайн-ПК")
                    .color(Color32::YELLOW),
            );
        }
        targets
    }

    fn poll_file_results(&mut self) {
        while let Ok(message) = self.admin_rx.try_recv() {
            self.status_message = message;
        }
        while let Ok(result) = self.file_rx.try_recv() {
            self.status_message = match result {
                Ok(count) => format!("Передача поставлена в очередь для {count} ПК"),
                Err(error) => format!("Не удалось начать передачу: {error}"),
            };
        }
        while let Ok((path, result)) = self.file_info_rx.try_recv() {
            if path != self.file_path {
                continue;
            }
            match result {
                Ok((size, sha256)) => {
                    self.file_size = Some(size);
                    self.file_sha256 = sha256;
                }
                Err(error) => {
                    self.file_size = None;
                    self.file_sha256 = format!("ошибка: {error}");
                }
            }
        }
    }

    fn files_tab(&mut self, ui: &mut egui::Ui) {
        let agents = self.snapshot_agents();
        ui.heading("Отправка файла");
        ui.horizontal(|ui| {
            if ui.button("Выбрать файл…").clicked() {
                if let Some(path) = rfd::FileDialog::new().pick_file() {
                    self.file_path = path.display().to_string();
                    self.file_size = None;
                    self.file_sha256 = "вычисляется…".into();
                    let tx = self.file_info_tx.clone();
                    let file_name = self.file_path.clone();
                    std::thread::spawn(move || {
                        let result = calculate_file_info(&file_name);
                        let _ = tx.send((file_name, result));
                    });
                }
            }
            ui.label(if self.file_path.is_empty() {
                "Файл не выбран"
            } else {
                &self.file_path
            });
        });
        if !self.file_path.is_empty() {
            ui.horizontal_wrapped(|ui| {
                ui.label(format!(
                    "Размер: {}",
                    self.file_size
                        .map(format_bytes)
                        .unwrap_or_else(|| "—".into())
                ));
                ui.separator();
                ui.label(format!("SHA-256: {}", self.file_sha256));
            });
        }
        ui.horizontal(|ui| {
            ui.label("Путь назначения:");
            ui.add(
                TextEdit::singleline(&mut self.file_destination)
                    .desired_width(520.0)
                    .hint_text("Пусто — C:\\ProgramData\\FleetControl\\files\\<имя файла>"),
            );
        });
        ui.horizontal(|ui| {
            ui.checkbox(&mut self.file_run_after, "Запустить после загрузки");
            ui.label("Таймаут:");
            ui.add(
                egui::DragValue::new(&mut self.file_timeout)
                    .range(1..=self.config.execution.max_timeout_sec),
            );
            ui.label("сек");
        });
        let targets = self.target_selector(ui, &agents);
        ui.add_space(8.0);
        if ui.button("Отправить").clicked() {
            if self.file_path.is_empty() {
                self.status_message = "Не выбран файл".into();
            } else if targets.is_empty() {
                self.status_message = "Не выбраны целевые ПК".into();
            } else {
                let network = self.network.clone();
                let source = self.file_path.clone();
                let destination = if self.file_destination.trim().is_empty() {
                    None
                } else {
                    Some(self.file_destination.trim().to_string())
                };
                let run_after = self.file_run_after;
                let timeout = self.file_timeout;
                let tx = self.file_tx.clone();
                self.runtime.spawn(async move {
                    let result = send_file_to_targets(
                        network,
                        targets,
                        source,
                        destination,
                        run_after,
                        timeout,
                    )
                    .await
                    .map_err(|error| error.to_string());
                    let _ = tx.send(result);
                });
                self.status_message = "Подготовка передачи…".into();
            }
        }
        ui.separator();
        ui.heading("Прогресс передач");
        let progress = self
            .shared
            .read()
            .map(|state| {
                let mut progress: Vec<_> = state.transfer_progress.values().cloned().collect();
                progress.sort_by(|a, b| a.transfer_id.cmp(&b.transfer_id));
                progress
            })
            .unwrap_or_default();
        ScrollArea::vertical().max_height(280.0).show(ui, |ui| {
            for item in progress {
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
                            .desired_width(260.0),
                    );
                    ui.label(&item.status);
                    if !item.retryable
                        && item.bytes_sent < item.total_bytes
                        && ui.small_button("Отмена").clicked()
                    {
                        let network = self.network.clone();
                        let agent_id = item.agent_id.clone();
                        let transfer_id = item.transfer_id.clone();
                        self.runtime.spawn(async move {
                            let _ = cancel_file_transfer(&network, &agent_id, &transfer_id).await;
                        });
                    } else if item.retryable && ui.small_button("Повторить").clicked() {
                        let network = self.network.clone();
                        let agent_id = item.agent_id.clone();
                        let source_path = item.source_path.clone();
                        let destination = item.destination.clone();
                        let run_after = item.run_after;
                        let timeout_sec = item.timeout_sec;
                        let action_arguments = item.action_arguments.clone();
                        let action_working_dir = item.action_working_dir.clone();
                        let tx = self.file_tx.clone();
                        self.runtime.spawn(async move {
                            let result = send_file_to_targets_ex(
                                network,
                                vec![agent_id],
                                source_path,
                                Some(destination),
                                run_after,
                                timeout_sec,
                                action_arguments,
                                action_working_dir,
                            )
                            .await
                            .map_err(|error| error.to_string());
                            let _ = tx.send(result);
                        });
                    }
                });
            }
        });
    }

    /// Пишет скрипт во временный .bat (PowerShell — через EncodedCommand-обёртку)
    /// и рассылает на цели стандартным механизмом «отправить и запустить».
    fn run_script_text(
        &mut self,
        name: &str,
        shell: fleetcontrol_shared::PresetShell,
        text: &str,
        targets: Vec<String>,
    ) {
        if targets.is_empty() {
            self.status_message = "Не выбраны целевые ПК".into();
            return;
        }
        let script = crate::presets::wrap_custom_script(shell, text);
        // Скрипты стейджим в подкаталоге files.storage_dir (ProgramData, ACL-защищён),
        // а не в общем temp — там их мог подсмотреть/подменить любой локальный пользователь.
        let staging = std::path::Path::new(&self.config.files.storage_dir).join("staging");
        let _ = std::fs::create_dir_all(&staging);
        let temp = staging.join(format!("fc-preset-{}.bat", uuid::Uuid::new_v4()));
        if let Err(error) = std::fs::write(&temp, script) {
            self.status_message = format!("Не удалось записать временный скрипт: {error}");
            return;
        }
        let network = self.network.clone();
        let timeout = self.bat_timeout;
        let source = temp.display().to_string();
        let tx = self.file_tx.clone();
        self.runtime.spawn(async move {
            let result = send_file_to_targets_ex(
                network,
                targets,
                source,
                None,
                true,
                timeout,
                Vec::new(),
                None,
            )
            .await
            .map_err(|error| error.to_string());
            let _ = tx.send(result);
        });
        self.status_message = format!("Скрипт «{name}» отправлен на выполнение");
    }

    fn run_preset(&mut self, preset: &PresetInfo, targets: Vec<String>) {
        self.run_script_text(&preset.name, preset.shell, &preset.script, targets);
    }

    fn bat_tab(&mut self, ui: &mut egui::Ui) {
        let agents = self.snapshot_agents();
        ui.heading("Запуск BAT/CMD");

        // ---- Готовые скрипты ----
        ui.group(|ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("Готовые скрипты").strong());
                let presets = self.preset_infos();
                let current_name = self
                    .preset_selected
                    .as_deref()
                    .and_then(|id| presets.iter().find(|preset| preset.id == id))
                    .map(|preset| preset.name.as_str())
                    .unwrap_or("Выберите скрипт\u{2026}");
                egui::ComboBox::from_id_salt("preset_picker")
                    .selected_text(current_name)
                    .show_ui(ui, |ui| {
                        let mut last_category = "";
                        for preset in &presets {
                            if preset.category.as_str() != last_category {
                                last_category = preset.category.as_str();
                                ui.separator();
                                ui.label(RichText::new(preset.category.as_str()).strong());
                            }
                            let mut label = preset.name.to_string();
                            if preset.dangerous {
                                label = format!("\u{26a0} {label}");
                            }
                            if preset.custom {
                                label = format!("{label} •");
                            }
                            if ui
                                .selectable_label(
                                    self.preset_selected.as_deref() == Some(preset.id.as_str()),
                                    label,
                                )
                                .clicked()
                            {
                                self.preset_selected = Some(preset.id.to_string());
                                self.preset_confirm = None;
                            }
                        }
                    });
            });
            if let Some(preset) = self
                .preset_selected
                .as_deref()
                .and_then(|id| self.preset_infos().into_iter().find(|p| p.id == id))
            {
                ui.label(&preset.description);
                if preset.dangerous {
                    ui.label(
                        RichText::new(
                            "\u{26a0} ОПАСНЫЙ СКРИПТ: уничтожает данные. Запуск — только с подтверждением.",
                        )
                        .color(Color32::RED)
                        .strong(),
                    );
                }
                let shell_name = match preset.shell {
                    fleetcontrol_shared::PresetShell::Cmd => "cmd",
                    fleetcontrol_shared::PresetShell::PowerShell => "PowerShell",
                };
                egui::CollapsingHeader::new(format!("Показать текст скрипта ({shell_name})"))
                    .id_salt("preset_preview")
                    .show(ui, |ui| {
                        let mut text = preset.script.clone();
                        ui.add(
                            TextEdit::multiline(&mut text)
                                .font(egui::TextStyle::Monospace)
                                .desired_width(f32::INFINITY)
                                .desired_rows(8)
                                .interactive(false),
                        );
                    });
            }
        });

        let targets = self.target_selector(ui, &agents);

        // Кнопка запуска пресета — после выбора целей, использует их же.
        if let Some(preset) = self
            .preset_selected
            .as_deref()
            .and_then(|id| self.preset_infos().into_iter().find(|p| p.id == id))
        {
            ui.horizontal(|ui| {
                let awaiting_confirm = self.preset_confirm.as_deref() == Some(preset.id.as_str());
                if preset.dangerous && !awaiting_confirm {
                    if ui
                        .button(format!("Запустить: {} (опасно)", preset.name))
                        .clicked()
                    {
                        self.preset_confirm = Some(preset.id.to_string());
                    }
                } else if preset.dangerous && awaiting_confirm {
                    ui.label(
                        RichText::new("Уничтожить данные на целевых ПК?")
                            .color(Color32::RED)
                            .strong(),
                    );
                    if ui.button("ДА, ЗАПУСТИТЬ").clicked() {
                        self.preset_confirm = None;
                        self.run_preset(&preset, targets.clone());
                    }
                    if ui.button("Отмена").clicked() {
                        self.preset_confirm = None;
                    }
                } else if ui.button(format!("Запустить: {}", preset.name)).clicked() {
                    self.run_preset(&preset, targets.clone());
                }
            });
        }

        ui.separator();
        ui.checkbox(
            &mut self.bat_send_first,
            "Сначала отправить локальный файл на ПК",
        );
        if self.bat_send_first {
            ui.horizontal(|ui| {
                if ui.button("Выбрать .bat/.cmd…").clicked() {
                    if let Some(path) = rfd::FileDialog::new()
                        .add_filter("BAT/CMD", &["bat", "cmd"])
                        .pick_file()
                    {
                        self.bat_local_path = path.display().to_string();
                    }
                }
                ui.label(if self.bat_local_path.is_empty() {
                    "Файл не выбран"
                } else {
                    &self.bat_local_path
                });
            });
        } else {
            ui.horizontal(|ui| {
                ui.label("Путь на удалённом ПК:");
                ui.add(
                    TextEdit::singleline(&mut self.bat_remote_path)
                        .desired_width(520.0)
                        .hint_text("C:\\ProgramData\\FleetControl\\files\\script.bat"),
                );
            });
        }
        ui.horizontal(|ui| {
            ui.label("Аргументы:");
            ui.add(TextEdit::singleline(&mut self.bat_arguments).desired_width(360.0));
            ui.label("Рабочая директория:");
            ui.add(TextEdit::singleline(&mut self.bat_working_dir).desired_width(300.0));
        });
        ui.horizontal(|ui| {
            ui.label("Таймаут:");
            ui.add(
                egui::DragValue::new(&mut self.bat_timeout)
                    .range(1..=self.config.execution.max_timeout_sec),
            );
            ui.label("сек");
        });
        if ui.button("Запустить").clicked() {
            if targets.is_empty() {
                self.status_message = "Не выбраны целевые ПК".into();
            } else if self.bat_send_first {
                if self.bat_local_path.is_empty() {
                    self.status_message = "Не выбран BAT/CMD файл".into();
                } else {
                    let network = self.network.clone();
                    let source = self.bat_local_path.clone();
                    let timeout = self.bat_timeout;
                    let args = split_arguments(&self.bat_arguments);
                    let workdir = if self.bat_working_dir.trim().is_empty() {
                        None
                    } else {
                        Some(self.bat_working_dir.trim().to_string())
                    };
                    let tx = self.file_tx.clone();
                    self.runtime.spawn(async move {
                        let result = send_file_to_targets_ex(
                            network, targets, source, None, true, timeout, args, workdir,
                        )
                        .await
                        .map_err(|error| error.to_string());
                        let _ = tx.send(result);
                    });
                    self.status_message = "Подготовка файла к отправке…".into();
                }
            } else {
                let remote = self.bat_remote_path.trim().to_string();
                if remote.is_empty() {
                    self.status_message = "Укажите путь к BAT/CMD на удалённом ПК".into();
                } else {
                    let args = split_arguments(&self.bat_arguments);
                    let workdir = if self.bat_working_dir.trim().is_empty() {
                        None
                    } else {
                        Some(self.bat_working_dir.trim().to_string())
                    };
                    let network = self.network.clone();
                    let timeout = self.bat_timeout;
                    self.runtime.spawn(async move {
                        launch_bat(network, targets, remote, workdir, args, timeout).await;
                    });
                    self.status_message = "Команда отправлена".into();
                }
            }
        }
        ui.separator();
        ui.heading("Последние результаты");
        let entries = self
            .shared
            .read()
            .map(|state| {
                state
                    .operations
                    .iter()
                    .filter(|entry| {
                        entry.operation_type == "run_bat" || entry.operation_type == "send_file_run"
                    })
                    .take(8)
                    .cloned()
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        ScrollArea::vertical().max_height(280.0).show(ui, |ui| {
            if entries.is_empty() {
                ui.label("Результаты появятся после выполнения команды.");
            }
            for entry in &entries {
                operation_view(ui, entry);
            }
        });
    }

    fn console_tab(&mut self, ui: &mut egui::Ui) {
        while let Ok(result) = self.console_rx.try_recv() {
            match result {
                Ok(session_id) => {
                    self.active_console_session = Some(session_id.clone());
                    self.status_message =
                        format!("Запрос открытия консоли отправлен: {session_id}");
                }
                Err(error) => self.status_message = format!("Не удалось открыть консоль: {error}"),
            }
        }

        let agents = self.snapshot_agents();
        ui.heading("Удалённая консоль");
        ui.label(
            RichText::new("Внимание: ввод и вывод консоли записываются в логи на сервере (console-*.log). Не вводите пароли и секреты в открытом виде — вводимые команды логируются.")
                .color(Color32::YELLOW)
                .small(),
        );
        ui.horizontal(|ui| {
            // Мультивыбор ПК: консоль открывается сразу на нескольких машинах.
            let selected_count = self.console_targets.len();
            let button_text = if selected_count == 0 {
                "Выберите ПК".to_string()
            } else {
                format!("ПК выбрано: {selected_count}")
            };
            ui.menu_button(button_text, |ui| {
                let online: Vec<_> = agents.iter().filter(|agent| agent.online).collect();
                if online.is_empty() {
                    ui.label("Нет ПК онлайн");
                }
                for agent in online {
                    let mut checked = self.console_targets.contains(&agent.agent_id);
                    if ui
                        .checkbox(
                            &mut checked,
                            format!("{} ({})", agent.display_label(), agent.hostname),
                        )
                        .changed()
                    {
                        if checked {
                            self.console_targets.insert(agent.agent_id.clone());
                        } else {
                            self.console_targets.remove(&agent.agent_id);
                        }
                    }
                }
            });
            egui::ComboBox::from_label("Оболочка")
                .selected_text(&self.console_shell)
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut self.console_shell, "cmd".to_string(), "cmd");
                    ui.selectable_value(
                        &mut self.console_shell,
                        "powershell".to_string(),
                        "PowerShell",
                    );
                    ui.selectable_value(
                        &mut self.console_shell,
                        "pwsh".to_string(),
                        "PowerShell 7",
                    );
                });
            if ui.button("Подключиться").clicked() {
                if self.console_targets.is_empty() {
                    self.status_message = "Выберите ПК".into();
                } else {
                    // Машины с уже активной консолью не дублируем.
                    let busy: std::collections::HashSet<String> = self
                        .shared
                        .read()
                        .map(|state| {
                            state
                                .console_sessions
                                .values()
                                .filter(|session| session.active)
                                .map(|session| session.agent_id.clone())
                                .collect()
                        })
                        .unwrap_or_default();
                    for target in self.console_targets.clone() {
                        if busy.contains(&target) {
                            continue;
                        }
                        let tx = self.console_tx.clone();
                        let network = self.network.clone();
                        let shell = self.console_shell.clone();
                        self.runtime.spawn(async move {
                            let result = open_console(network, target, shell)
                                .await
                                .map_err(|error| error.to_string());
                            let _ = tx.send(result);
                        });
                    }
                }
            }
            if ui.button("Отключиться").clicked() {
                if let Some(session_id) = self.active_console_session.take() {
                    let network = self.network.clone();
                    self.runtime.spawn(async move {
                        let _ = close_console(&network, &session_id).await;
                    });
                }
            }
            ui.checkbox(
                &mut self.console_broadcast,
                "Ввод — во все активные консоли",
            );
        });

        let mut sessions = self
            .shared
            .read()
            .map(|state| state.console_sessions.values().cloned().collect::<Vec<_>>())
            .unwrap_or_default();
        sessions.sort_by_key(|session| std::cmp::Reverse(session.opened_at));
        if !sessions.is_empty() {
            ui.horizontal(|ui| {
                ui.label("Сессии:");
                if ui.small_button("Очистить закрытые").clicked() {
                    let mut removed_ids: Vec<String> = Vec::new();
                    let removed_active = if let Ok(mut state) = self.shared.write() {
                        let active_before: Vec<String> = state
                            .console_sessions
                            .values()
                            .filter(|session| session.active)
                            .map(|session| session.session_id.clone())
                            .collect();
                        removed_ids = state
                            .console_sessions
                            .values()
                            .filter(|session| !session.active)
                            .map(|session| session.session_id.clone())
                            .collect();
                        state.console_sessions.retain(|_, session| session.active);
                        self.active_console_session
                            .as_ref()
                            .is_some_and(|id| !active_before.iter().any(|open| open == id))
                    } else {
                        false
                    };
                    if removed_active {
                        self.active_console_session = None;
                    }
                    // Вместе с закрытыми сессиями удаляем и их лог-файлы — именно
                    // они годами копятся в каталоге логов. Активные не трогаем.
                    if !removed_ids.is_empty() {
                        crate::net::delete_console_logs(&self.network, &removed_ids);
                        for sid in &removed_ids {
                            self.network.emit_console_session_removed(sid);
                        }
                        self.status_message =
                            format!("Закрытые сессии и их логи удалены: {}", removed_ids.len());
                    }
                }
            });
            egui::ScrollArea::vertical()
                .max_height(110.0)
                .show(ui, |ui| {
                    for session in &sessions {
                        ui.horizontal(|ui| {
                            let (mark, color) = if session.active {
                                ("\u{25cf}", Color32::GREEN)
                            } else {
                                ("\u{25cb}", Color32::GRAY)
                            };
                            ui.label(RichText::new(mark).color(color));
                            let label = agents
                                .iter()
                                .find(|agent| agent.agent_id == session.agent_id)
                                .map(|agent| agent.display_label())
                                .unwrap_or(session.agent_id.as_str());
                            let text = format!(
                                "{} \u{00b7} {} \u{00b7} {}",
                                label,
                                session.shell,
                                format_local_time(session.opened_at, "%H:%M:%S")
                            );
                            if ui
                                .selectable_label(
                                    self.active_console_session.as_deref()
                                        == Some(&session.session_id),
                                    text,
                                )
                                .clicked()
                            {
                                self.active_console_session = Some(session.session_id.clone());
                            }
                            if ui.small_button("\u{2716}").clicked() {
                                if session.active {
                                    let network = self.network.clone();
                                    let session_id = session.session_id.clone();
                                    self.runtime.spawn(async move {
                                        let _ = close_console(&network, &session_id).await;
                                    });
                                } else if let Ok(mut state) = self.shared.write() {
                                    state.console_sessions.remove(&session.session_id);
                                    self.network
                                        .emit_console_session_removed(&session.session_id);
                                }
                                if self.active_console_session.as_deref()
                                    == Some(&session.session_id)
                                {
                                    self.active_console_session = None;
                                }
                            }
                        });
                    }
                });
        }

        // В режиме трансляции на несколько ПК показываем вывод ВСЕХ активных
        // консолей одновременно: иначе команда уходит на все машины, а результат
        // виден только у одной — и кажется, что выполнилась она одна.
        let active_sessions: Vec<_> = sessions
            .iter()
            .filter(|session| session.active)
            .cloned()
            .collect();
        // Панели: активные сессии + недавно закрытые, у которых есть вывод.
        // Иначе при закрытии сессии (например idle-timeout) её вывод исчезал
        // из режима трансляции целиком — «консоль пропадала» вместе с результатами.
        let mut panel_sessions: Vec<_> = active_sessions.clone();
        let mut closed_with_output: Vec<_> = sessions
            .iter()
            .filter(|session| !session.active && !session.output.is_empty())
            .cloned()
            .collect();
        closed_with_output.sort_by_key(|session| std::cmp::Reverse(session.opened_at));
        panel_sessions.extend(closed_with_output.into_iter().take(4));
        let broadcast_multi = self.console_broadcast && panel_sessions.len() > 1;
        if broadcast_multi {
            ui.label(
                RichText::new(format!(
                    "Трансляция: команда уйдёт на {} ПК. Вывод каждой консоли — ниже:",
                    active_sessions.len()
                ))
                .color(Color32::YELLOW)
                .small(),
            );
            for session in &panel_sessions {
                let (label, hostname) = agents
                    .iter()
                    .find(|agent| agent.agent_id == session.agent_id)
                    .map(|agent| (agent.display_label(), agent.hostname.as_str()))
                    .unwrap_or((session.agent_id.as_str(), ""));
                let state_mark = if session.active {
                    ""
                } else {
                    " [закрыта]"
                };
                ui.label(
                    RichText::new(format!(
                        "▼ {} · {} · {}{}",
                        label, hostname, session.shell, state_mark
                    ))
                    .strong(),
                );
                let mut text = if session.output.is_empty() {
                    "(пока нет вывода)".to_string()
                } else {
                    session.output.clone()
                };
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
        } else {
            let output = self.active_console_session.as_ref().and_then(|session_id| {
                self.shared.read().ok().and_then(|state| {
                    state
                        .console_sessions
                        .get(session_id)
                        .map(|session| session.output.clone())
                })
            });
            let mut output_text = output.unwrap_or_else(|| "Консоль не подключена.".into());
            ScrollArea::vertical()
                .max_height(430.0)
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
            let response = ui.add(
                TextEdit::singleline(&mut self.console_input)
                    .desired_width(650.0)
                    .hint_text("Введите команду и нажмите Enter"),
            );
            let enter_pressed =
                response.lost_focus() && ui.input(|input| input.key_pressed(egui::Key::Enter));
            if ui.button("Отправить").clicked() || enter_pressed {
                let targets: Vec<String> = if self.console_broadcast {
                    self.shared
                        .read()
                        .map(|state| {
                            state
                                .console_sessions
                                .values()
                                .filter(|session| session.active)
                                .map(|session| session.session_id.clone())
                                .collect()
                        })
                        .unwrap_or_default()
                } else {
                    self.active_console_session.clone().into_iter().collect()
                };
                if !targets.is_empty() {
                    let mut data = self.console_input.clone();
                    self.console_input.clear();
                    if !data.ends_with("\r\n") {
                        data.push_str("\r\n");
                    }
                    for session_id in targets {
                        let network = self.network.clone();
                        let data = data.clone();
                        self.runtime.spawn(async move {
                            let _ = send_console_input(&network, &session_id, data).await;
                        });
                    }
                }
            }
        });
    }

    fn journal_tab(&mut self, ui: &mut egui::Ui) {
        ui.heading("Журнал операций");
        ui.horizontal(|ui| {
            ui.label("Agent ID:");
            ui.add(TextEdit::singleline(&mut self.journal_agent_filter).desired_width(120.0));
            ui.label("Тип:");
            ui.add(TextEdit::singleline(&mut self.journal_type_filter).desired_width(120.0));
            ui.label("Статус:");
            ui.add(TextEdit::singleline(&mut self.journal_status_filter).desired_width(120.0));
        });
        ui.horizontal(|ui| {
            ui.label("ID задачи:");
            ui.add(TextEdit::singleline(&mut self.journal_task_filter).desired_width(150.0));
            ui.label("Файл:");
            ui.add(TextEdit::singleline(&mut self.journal_file_filter).desired_width(150.0));
            ui.label("Дата:");
            ui.add(
                TextEdit::singleline(&mut self.journal_date_filter)
                    .desired_width(100.0)
                    .hint_text("ГГГГ-ММ-ДД"),
            );
        });
        let entries = self
            .shared
            .read()
            .map(|state| state.operations.clone())
            .unwrap_or_default()
            .into_iter()
            .filter(|entry| {
                self.journal_agent_filter.is_empty()
                    || entry.agent_id.contains(&self.journal_agent_filter)
            })
            .filter(|entry| {
                self.journal_type_filter.is_empty()
                    || entry.operation_type.contains(&self.journal_type_filter)
            })
            .filter(|entry| {
                self.journal_status_filter.is_empty()
                    || entry.status.as_str().contains(&self.journal_status_filter)
            })
            .filter(|entry| {
                self.journal_task_filter.is_empty()
                    || entry.task_id.contains(&self.journal_task_filter)
            })
            .filter(|entry| {
                self.journal_file_filter.is_empty()
                    || entry.file_name.contains(&self.journal_file_filter)
            })
            .filter(|entry| {
                self.journal_date_filter.is_empty()
                    || format_local_time(entry.timestamp, "%Y-%m-%d")
                        .contains(&self.journal_date_filter)
            })
            .collect::<Vec<_>>();
        ScrollArea::vertical().show(ui, |ui| {
            for entry in entries.iter().take(300) {
                operation_view(ui, entry);
            }
        });
    }

    /// Вкладка «Сеть»: сканирование LAN и удалённая установка агентов.
    /// Поток простой: сканируем подсеть -> видим включённые ПК -> вводим учётные
    /// данные локального администратора тех машин -> агент ставится сам через
    /// административный ресурс C$ и sc.exe, без хождения по классу.
    fn network_tab(&mut self, ui: &mut egui::Ui) {
        // Одноразовый баннер автоустановки первого запуска.
        if let Ok(mut shared) = self.shared.write() {
            if !shared.setup_messages.is_empty() {
                let messages = std::mem::take(&mut shared.setup_messages);
                self.status_message = format!("Автоустановка: {}", messages.join("; "));
            }
        }

        ui.heading("Сканирование локальной сети");
        ui.horizontal(|ui| {
            ui.label("Подсеть:");
            ui.add(TextEdit::singleline(&mut self.scan_prefix).desired_width(110.0));
            ui.label(".0/24");
            let scanning = self
                .network
                .scan_state
                .lock()
                .map(|state| state.in_progress)
                .unwrap_or(false);
            if ui
                .add_enabled(!scanning, egui::Button::new("Сканировать"))
                .clicked()
            {
                let agent_ips: Vec<std::net::Ipv4Addr> = self
                    .shared
                    .read()
                    .map(|state| {
                        state
                            .agents
                            .values()
                            .filter_map(|agent| agent.ip.parse().ok())
                            .collect()
                    })
                    .unwrap_or_default();
                let cb_net = self.network.clone();
                let on_update: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
                    cb_net.emit_scan_updated();
                });
                crate::discovery::scan_subnet(
                    self.network.scan_state.clone(),
                    self.scan_prefix.trim().to_string(),
                    agent_ips,
                    Some(on_update),
                );
            }
            if let Ok(state) = self.network.scan_state.lock() {
                if state.in_progress {
                    ui.label(format!("сканировано {} / {}", state.scanned, state.total));
                }
            }
        });
        ui.label(RichText::new("Находим компьютеры по открытому порту SMB (445). Если ПК не найден — проверьте, что он включён и в той же сети.").color(Color32::GRAY).small());
        ui.separator();

        // Таблица найденных хостов.
        let hosts = self
            .network
            .scan_state
            .lock()
            .map(|state| state.hosts.clone())
            .unwrap_or_default();
        if !hosts.is_empty() {
            ui.horizontal(|ui| {
                if ui.button("Выбрать все без агента").clicked() {
                    self.deploy_selected = hosts
                        .iter()
                        .filter(|host| !host.is_agent && host.smb_open)
                        .map(|host| host.ip)
                        .collect();
                }
                if ui.button("Снять выбор").clicked() {
                    self.deploy_selected.clear();
                }
                ui.label(format!("Выбрано: {}", self.deploy_selected.len()));
            });
            egui::Grid::new("scan_grid").striped(true).show(ui, |ui| {
                ui.strong("Выбор");
                ui.strong("IP");
                ui.strong("Имя");
                ui.strong("SMB");
                ui.strong("WinRM");
                ui.strong("Статус");
                ui.end_row();
                for host in &hosts {
                    let mut selected = self.deploy_selected.contains(&host.ip);
                    if ui.checkbox(&mut selected, "").changed() {
                        if selected {
                            self.deploy_selected.insert(host.ip);
                        } else {
                            self.deploy_selected.remove(&host.ip);
                        }
                    }
                    ui.monospace(host.ip.to_string());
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
            ui.label("Нажмите «Сканировать» — покажем все включённые ПК в подсети.");
        }
        ui.separator();

        // Форма удалённой установки.
        ui.heading("Удалённая установка агента");
        ui.label(
            "Учётные данные администратора на целевых ПК (например, общий локальный админ класса):",
        );
        ui.horizontal(|ui| {
            ui.label("Пользователь:");
            ui.add(TextEdit::singleline(&mut self.deploy_username).desired_width(160.0));
            ui.label("Пароль:");
            ui.add(
                TextEdit::singleline(&mut self.deploy_password)
                    .password(true)
                    .desired_width(160.0),
            );
            let deploying = self
                .network
                .deploy_state
                .lock()
                .map(|state| state.in_progress)
                .unwrap_or(false);
            // Пароль может быть пустым: на части систем сетевой вход с пустым паролем разрешён.
            let can_deploy = !deploying && !self.deploy_selected.is_empty();
            if ui
                .add_enabled(can_deploy, egui::Button::new("Установить агент"))
                .clicked()
            {
                self.start_deploy();
            }
        });
        ui.label(RichText::new("Логин формата .\\Administrator — локальная учётка целевого ПК. Пароль можно оставить пустым: если на целевых ПК разрешён сетевой вход с пустым паролем, установка пройдёт. Если нет — используйте экспорт установщика ниже.").color(Color32::GRAY).small());

        // Результаты установки по хостам.
        if let Ok(state) = self.network.deploy_state.lock() {
            if !state.results.is_empty() {
                ui.separator();
                for (ip, status) in &state.results {
                    ui.horizontal(|ui| {
                        ui.monospace(ip.to_string());
                        let colored = match status {
                            crate::deploy::DeployStatus::Success(_) => {
                                RichText::new(status.to_string()).color(Color32::GREEN)
                            }
                            crate::deploy::DeployStatus::Failed(_) => {
                                RichText::new(status.to_string()).color(Color32::RED)
                            }
                            _ => RichText::new(status.to_string()).color(Color32::YELLOW),
                        };
                        ui.label(colored);
                    });
                }
                if state.in_progress {
                    ui.label("установка идёт...");
                } else {
                    ui.label(RichText::new("Готовые ПК появятся на вкладке «ПК» как «Ожидает одобрения» — подтвердите их там.").color(Color32::YELLOW));
                }
            }
        }

        ui.separator();
        ui.heading("Установка вручную (флешка)");
        ui.label("Если сетевой вход не работает — выгрузите папку установщика, скопируйте на флешку и запустите install.bat на каждом ПК (правой кнопкой — «от имени администратора»). Пароли не нужны.");
        ui.separator();
        ui.heading("Раздача по сети (временная)");
        // Раздача выключена по умолчанию: открытый HTTP с install key на весь LAN —
        // главный вектор атаки. Включается вручную на 15 минут, URL с одноразовым
        // токеном знает только администратор.
        let share_info = self.network.installer_share_info();
        if share_info.active {
            if let Some(url) = &share_info.url {
                ui.horizontal(|ui| {
                    ui.label("На целевом ПК откройте в браузере:");
                    ui.monospace(url);
                    if ui.button("Копировать").clicked() {
                        ui.ctx().copy_text(url.clone());
                    }
                });
            }
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(format!(
                        "Раздача активна, авто-выключение через {}:{:02}. Ссылку видите только вы — не публикуйте её.",
                        share_info.expires_in_sec / 60,
                        share_info.expires_in_sec % 60
                    ))
                    .color(Color32::YELLOW),
                );
                if ui.button("Выключить сейчас").clicked() {
                    self.network.stop_installer_share();
                    self.status_message = "Раздача установщика выключена".into();
                }
            });
        } else {
            ui.label("Без флешки: временно открыть страницу установки для ПК класса. Автоматически выключится через 15 минут.");
            if ui.button("Включить раздачу на 15 минут").clicked() {
                match self.network.start_installer_share() {
                    Ok(_) => {
                        self.status_message = "Раздача установщика включена на 15 минут".into();
                    }
                    Err(error) => {
                        self.status_message = error.to_string();
                    }
                }
            }
        }
        if ui.button("Экспортировать установщик в папку...").clicked()
        {
            self.export_installer();
        }

        if !crate::setup::has_embedded_agent() && crate::setup::agent_binary_bytes().is_none() {
            ui.separator();
            ui.label(RichText::new("Внимание: agent.exe не найден ни внутри сервера, ни рядом с ним. Положите fleetcontrol-agent.exe рядом с server.exe или пересоберите scripts\\build-release.ps1.").color(Color32::RED));
        }
    }

    /// Выгружает самодостаточную папку установки агента: agent.exe, готовый конфиг
    /// с адресом этого сервера и install key, сертификат сервера и install.bat,
    /// который при запуске от администратора сам копирует файлы, создаёт и запускает службу.
    fn export_installer(&mut self) {
        let Some(agent_binary) = crate::setup::agent_binary_bytes() else {
            self.status_message = "agent.exe не найден внутри сервера".into();
            return;
        };
        let Some(ip) = crate::discovery::primary_ipv4() else {
            self.status_message = "Не удалось определить локальный IP сервера".into();
            return;
        };
        let Some(dir) = rfd::FileDialog::new()
            .set_title("Выберите папку, куда выгрузить установщик (например флешку)")
            .pick_folder()
        else {
            return;
        };
        let target = dir.join("agent-setup");
        if let Err(error) = std::fs::create_dir_all(&target) {
            self.status_message = format!("Не удалось создать {}: {error}", target.display());
            return;
        }
        let server_address = format!("{}:{}", ip, self.config.server.port);
        let install_key = self
            .network
            .install_key
            .read()
            .map(|key| key.clone())
            .unwrap_or_default();
        // Канонический сертификат — из NetworkState, а не угадыванием путей.
        let cert_pem = self.network.cert_pem.as_ref().clone();

        let config_text = crate::deploy::render_agent_config_public(&server_address, &install_key);
        let files = crate::installer::InstallerFiles {
            agent_exe: agent_binary,
            agent_toml: config_text.clone(),
            server_cert_pem: cert_pem.clone(),
            install_bat: crate::installer::INSTALLER_BAT,
        };
        // Один самоустанавливающийся exe + комплект отдельных файлов как запасной вариант.
        let bundle = files.bundle_exe();
        let writes: Vec<(String, &[u8])> = vec![
            ("fleetcontrol-setup.exe".to_string(), bundle.as_slice()),
            ("agent.exe".to_string(), files.agent_exe.as_slice()),
            ("agent.toml".to_string(), config_text.as_bytes()),
            ("server-cert.pem".to_string(), cert_pem.as_slice()),
            (
                "install.bat".to_string(),
                crate::installer::INSTALLER_BAT.as_bytes(),
            ),
        ];
        for (name, content) in writes {
            if content.is_empty() {
                continue;
            }
            if let Err(error) = std::fs::write(target.join(&name), content) {
                self.status_message = format!("Не удалось записать {name}: {error}");
                return;
            }
        }
        self.status_message = format!(
            "Установщик выгружен в {}. На каждом ПК — просто двойной клик по fleetcontrol-setup.exe и кнопка «Да».",
            target.display()
        );
    }

    fn start_deploy(&mut self) {
        let Some(agent_binary) = crate::setup::agent_binary_bytes() else {
            self.status_message = "agent.exe не найден: положите его рядом с server.exe".into();
            return;
        };
        // Адрес сервера для агентов — основной IP этой машины + порт из конфига.
        let Some(ip) = crate::discovery::primary_ipv4() else {
            self.status_message = "Не удалось определить локальный IP сервера".into();
            return;
        };
        let server_address = format!("{}:{}", ip, self.config.server.port);
        let install_key = self
            .network
            .install_key
            .read()
            .map(|key| key.clone())
            .unwrap_or_default();
        // Сертификат сервера для строгого pinning с первого подключения.
        // Канонический источник — NetworkState, а не угадывание путей.
        let cert_pem = self.network.cert_pem.as_ref().clone();
        let hosts: Vec<_> = self.deploy_selected.iter().copied().collect();
        let params = crate::deploy::DeployParams {
            hosts,
            username: self.deploy_username.trim().to_string(),
            password: self.deploy_password.clone(),
            server_address,
            install_key,
            server_cert_pem: cert_pem,
        };
        let cb_net = self.network.clone();
        let on_update: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
            cb_net.emit_deploy_updated();
        });
        crate::deploy::deploy_agents(
            self.network.deploy_state.clone(),
            params,
            agent_binary,
            Some(on_update),
        );
        // Пароль из поля ввода затираем сразу: в params ушла копия, держать вторую
        // в памяти GUI всё время, пока открыто окно, незачем. Поле придётся ввести
        // заново при следующем развёртывании — это осознанная цена безопасности.
        unsafe {
            self.deploy_password.as_bytes_mut().fill(0);
        }
        self.deploy_password.clear();
        self.status_message = "Удалённая установка запущена (поле пароля очищено)".into();
    }

    fn settings_tab(&mut self, ui: &mut egui::Ui) {
        ScrollArea::vertical().show(ui, |ui| {
        ui.heading("Настройки сервера");
        ui.label(format!("Файл конфигурации: {}", self.config_path.display()));
        ui.separator();
        egui::Grid::new("settings_grid")
            .num_columns(2)
            .striped(true)
            .show(ui, |ui| {
                ui.label("Адрес прослушивания");
                ui.label(format!(
                    "{}:{}",
                    self.config.server.bind_address, self.config.server.port
                ));
                ui.end_row();
                ui.label("Максимум агентов");
                ui.label(self.config.server.max_agents.to_string());
                ui.end_row();
                ui.label("Максимум одновременных передач");
                ui.label(self.config.server.max_concurrent_transfers.to_string());
                ui.end_row();
                ui.label("Размер чанка");
                ui.label(format!("{} байт", self.config.server.chunk_size_bytes));
                ui.end_row();
                ui.label("Максимальный размер файла");
                ui.label(format!("{} МБ", self.config.files.max_file_size_mb));
                ui.end_row();
                ui.label("Разрешённые каталоги");
                ui.label(self.config.security.allowed_file_dirs.join("\n"));
                ui.end_row();
                ui.label("Разрешённые расширения");
                ui.label(self.config.security.allowed_extensions.join(", "));
                ui.end_row();
                ui.label("Консоль");
                ui.label(if self.config.console.enabled {
                    "включена"
                } else {
                    "отключена"
                });
                ui.end_row();
                ui.label("Wake-on-LAN");
                ui.label(if self.config.wol.enabled {
                    format!(
                        "включён ({}:{})",
                        self.config.wol.broadcast_address, self.config.wol.port
                    )
                } else {
                    "отключён".into()
                });
                ui.end_row();
                ui.label("Автоподтверждение новых ПК");
                ui.label(if self.config.security.allow_auto_approve {
                    "включено"
                } else {
                    "выключено (ручное подтверждение)"
                });
                ui.end_row();
            });
        ui.separator();
        ui.heading("Ключ установки (install key)");
        let current_key = self
            .network
            .install_key
            .read()
            .map(|key| key.clone())
            .unwrap_or_default();
        ui.horizontal(|ui| {
            ui.label("Текущий ключ:");
            if self.show_install_key {
                ui.monospace(&current_key);
            } else {
                ui.monospace(mask_secret(&current_key));
            }
            if ui
                .button(if self.show_install_key {
                    "Скрыть"
                } else {
                    "Показать"
                })
                .clicked()
            {
                self.show_install_key = !self.show_install_key;
            }
            if ui.button("Копировать").clicked() {
                ui.ctx().copy_text(current_key.clone());
            }
        });
        ui.horizontal(|ui| {
            if ui.button("Сгенерировать новый ключ").clicked() {
                let new_key = fleetcontrol_shared::generate_install_key();
                match crate::config::update_install_key(&self.config_path, &new_key) {
                    Ok(()) => {
                        if let Ok(mut key) = self.network.install_key.write() {
                            *key = new_key;
                        }
                        self.network.emit_server_config_changed();
                        self.status_message =
                            "Install key обновлён и сохранён в server.toml. Действующие агенты не затронуты.".into();
                    }
                    Err(error) => {
                        self.status_message = format!("Не удалось сохранить ключ: {error}");
                    }
                }
            }
        });
        ui.label(RichText::new("Install key используется только для первичной регистрации новых ПК. Его ротация не влияет на уже подключённые агенты — у каждого постоянный токен.").color(Color32::YELLOW));
        ui.separator();
        ui.heading("RDP Shadowing (локально)");
        ui.label(RichText::new("Креды используются только cmdkey на этом ПК и не передаются операторам.").color(Color32::GRAY).small());
        ui.horizontal(|ui| {
            ui.label("Пользователь:");
            ui.add(TextEdit::singleline(&mut self.rdp.username).desired_width(180.0));
            ui.label("Пароль:");
            ui.add(
                TextEdit::singleline(&mut self.rdp.password)
                    .password(true)
                    .desired_width(180.0),
            );
            if ui.button("Сохранить").clicked() {
                match crate::config::update_rdp(&self.config_path, &self.rdp) {
                    Ok(()) => self.status_message = "RDP-креды сохранены локально".into(),
                    Err(error) => {
                        self.status_message = format!("Не удалось сохранить RDP-креды: {error}")
                    }
                }
            }
        });
        ui.horizontal(|ui| {
            ui.label(format!(
                "Сохранённых TERMSRV-записей: {}",
                self.rdp.saved_hosts.len()
            ));
            if ui
                .add_enabled(
                    !self.rdp.saved_hosts.is_empty(),
                    egui::Button::new("Очистить сохранённые креды"),
                )
                .clicked()
            {
                let cleanup = clear_saved_rdp_credentials(&self.rdp.saved_hosts);
                self.rdp.saved_hosts.clear();
                match crate::config::update_rdp(&self.config_path, &self.rdp) {
                    Ok(()) if cleanup.errors.is_empty() => {
                        self.status_message =
                            format!("Очищено TERMSRV-записей: {}", cleanup.cleared)
                    }
                    Ok(()) => {
                        self.status_message =
                            format!("Часть кредов не очищена: {}", cleanup.errors.join("; "))
                    }
                    Err(error) => {
                        self.status_message = format!("Не удалось обновить server.toml: {error}")
                    }
                }
            }
        });
        ui.separator();
        ui.heading("TLS-сертификат сервера");
        ui.horizontal(|ui| {
            ui.label("SHA-256 отпечаток:");
            ui.monospace(&self.network.server_cert_pin);
            if ui.button("Копировать").clicked() {
                ui.ctx().copy_text(self.network.server_cert_pin.clone());
            }
        });
        ui.label("Агенты проверяют сервер по этому сертификату (pinning). При первом подключении сертификат принимается по trust-on-first-use и сохраняется в server-cert.pem рядом с agent.token; для строгой установки скопируйте server-cert.pem с сервера заранее.");
        ui.separator();
        ui.heading("Операторы (удалённое управление сервером)");
        let op_enabled = self
            .network
            .operator_enabled
            .load(std::sync::atomic::Ordering::Relaxed);
        ui.horizontal(|ui| {
            ui.label(format!(
                "Операторский порт: {}:{} ({})",
                self.config.operator.bind_address,
                self.config.operator.port,
                if op_enabled { "включён" } else { "выключен" }
            ));
            let toggle_text = if op_enabled {
                "Выключить порт"
            } else {
                "Включить порт"
            };
            if ui.button(toggle_text).clicked() {
                match self
                    .network
                    .set_operator_port_enabled(!op_enabled, fleetcontrol_shared::DEFAULT_OPERATION_ORIGIN)
                {
                    Ok(()) => {
                        self.status_message = if !op_enabled {
                            "Операторский порт включён".into()
                        } else {
                            "Операторский порт выключен".into()
                        };
                    }
                    Err(error) => {
                        self.status_message = format!("Не удалось переключить порт: {error}");
                    }
                }
            }
        });
        ui.horizontal(|ui| {
            ui.label("Имя нового ключа:");
            ui.add(
                TextEdit::singleline(&mut self.new_operator_label)
                    .desired_width(220.0)
                    .hint_text("Например: Домашний ПК"),
            );
            if ui.button("Сгенерировать токен").clicked() {
                match self
                    .network
                    .registry
                    .create_operator(&self.new_operator_label)
                {
                    Ok((rec, token)) => {
                        self.created_operator_token = Some((rec.label.clone(), token));
                        self.new_operator_label.clear();
                        self.network.emit_operators_changed();
                        self.status_message = format!(
                            "Создан ключ оператора «{}». Скопируйте токен сейчас — повторно он не показывается.",
                            rec.label
                        );
                    }
                    Err(error) => {
                        self.status_message = format!("Не удалось создать ключ оператора: {error}");
                    }
                }
            }
        });
        if let Some((label, token)) = self.created_operator_token.clone() {
            ui.group(|ui| {
                ui.label(
                    RichText::new(format!(
                        "Новый токен для «{label}» (показывается ОДИН раз — скопируйте сейчас):"
                    ))
                    .color(Color32::YELLOW)
                    .strong(),
                );
                ui.horizontal(|ui| {
                    ui.monospace(&token);
                    if ui.button("Копировать").clicked() {
                        ui.ctx().copy_text(token.clone());
                    }
                    if ui.button("Скрыть").clicked() {
                        self.created_operator_token = None;
                    }
                });
            });
        }
        let operators = self.network.registry.list_operators();
        if operators.is_empty() {
            ui.label(RichText::new("Ключи операторов пока не созданы.").color(Color32::GRAY));
        } else {
            egui::Grid::new("operators_grid")
                .striped(true)
                .num_columns(5)
                .show(ui, |ui| {
                    ui.strong("Метка");
                    ui.strong("Статус");
                    ui.strong("Создан");
                    ui.strong("Последний вход");
                    ui.strong("Действия");
                    ui.end_row();
                    for op in &operators {
                        let editing = self
                            .operator_rename_editing
                            .as_ref()
                            .is_some_and(|(id, _)| id == &op.operator_id);
                        if editing {
                            let mut save = false;
                            let mut cancel = false;
                            if let Some((_, text)) = self.operator_rename_editing.as_mut() {
                                let resp =
                                    ui.add(TextEdit::singleline(text).desired_width(140.0));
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
                                self.operator_rename_editing = None;
                            } else if save {
                                if let Some((id, text)) = self.operator_rename_editing.take() {
                                    match self.network.registry.rename_operator(&id, text.trim()) {
                                        Ok(()) => {
                                            self.network.emit_operators_changed();
                                            self.status_message = "Метка оператора обновлена".into();
                                        }
                                        Err(error) => {
                                            self.status_message =
                                                format!("Ошибка переименования: {error}");
                                        }
                                    }
                                }
                            }
                        } else if ui
                            .add(
                                egui::Label::new(
                                    RichText::new(format!("✎ {}", op.label))
                                        .color(Color32::from_rgb(140, 200, 255)),
                                )
                                .sense(egui::Sense::click()),
                            )
                            .on_hover_text("Клик — переименовать метку оператора")
                            .clicked()
                        {
                            self.operator_rename_editing =
                                Some((op.operator_id.clone(), op.label.clone()));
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
                            if ui.small_button("Отозвать").clicked() {
                                match self.network.registry.revoke_operator(&op.operator_id) {
                                    Ok(()) => {
                                        // Если отозван ключ текущего подключённого оператора — закрываем его сессию.
                                        if let Ok(guard) = self.network.active_operator.lock() {
                                            if let Some(active) = guard.as_ref() {
                                                if active.operator_id == op.operator_id {
                                                    let _ = active
                                                        .close_tx
                                                        .send(Some("key_revoked".into()));
                                                }
                                            }
                                        }
                                        self.network.emit_operators_changed();
                                        self.status_message =
                                            format!("Ключ оператора «{}» отозван", op.label);
                                    }
                                    Err(error) => {
                                        self.status_message = format!("Ошибка отзыва: {error}");
                                    }
                                }
                            }
                        } else {
                            ui.label("—");
                        }
                        ui.end_row();
                    }
                });
        }
        ui.separator();
        ui.label("Измените server.toml и перезапустите сервер для применения остальных настроек.");
        });
    }
}

impl eframe::App for FleetControlApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll_file_results();
        self.poll_rdp_updates();
        // Периодическая очистка завершённых передач и старых консольных сессий.
        if let Ok(mut ui) = self.shared.write() {
            ui.prune_history();
        }
        self.top_panel(ctx);
        egui::CentralPanel::default().show(ctx, |ui| match self.tab {
            Tab::Computers => self.computers_tab(ui),
            Tab::Network => self.network_tab(ui),
            Tab::Files => self.files_tab(ui),
            Tab::Bat => self.bat_tab(ui),
            Tab::Console => self.console_tab(ui),
            Tab::Journal => self.journal_tab(ui),
            Tab::Settings => self.settings_tab(ui),
        });
        self.hall_power_confirmation(ctx);
        self.handbook_window(ctx);
        ctx.request_repaint_after(std::time::Duration::from_millis(100));
    }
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

fn calculate_file_info(path: &str) -> Result<(u64, String), String> {
    let mut file = std::fs::File::open(path).map_err(|error| error.to_string())?;
    let size = file.metadata().map_err(|error| error.to_string())?.len();
    let mut hasher = Sha256::new();
    let mut buffer = vec![0_u8; 1024 * 1024];
    loop {
        let read = file.read(&mut buffer).map_err(|error| error.to_string())?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok((size, hex::encode(hasher.finalize())))
}

fn format_bytes(bytes: u64) -> String {
    const KIB: u64 = 1024;
    const MIB: u64 = 1024 * KIB;
    const GIB: u64 = 1024 * MIB;
    if bytes >= GIB {
        format!("{:.2} ГБ", bytes as f64 / GIB as f64)
    } else if bytes >= MIB {
        format!("{:.2} МБ", bytes as f64 / MIB as f64)
    } else if bytes >= KIB {
        format!("{:.1} КБ", bytes as f64 / KIB as f64)
    } else {
        format!("{bytes} Б")
    }
}

fn format_local_time(time: chrono::DateTime<chrono::Utc>, format: &str) -> String {
    time.with_timezone(&chrono::Local)
        .format(format)
        .to_string()
}

/// Человекочитаемый статус агента в таблице. «Включается» старше 10 минут
/// считаем неудачной попыткой пробуждения, чтобы не вводить оператора в заблуждение.
fn status_label(agent: &crate::state::AgentUi) -> &'static str {
    use crate::registry::AgentStatus;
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

/// Разбор аргументов по правилам Windows (CommandLineToArgvW/MSVCRT), а не Unix shell:
/// обратный слэш в путях вроде `C:\Temp\my file.txt` не является escape-символом.
/// Правила: `2n` слэшей перед кавычкой = n слэшей, кавычка переключает quoting;
/// `2n+1` слэшей перед кавычкой = n слэшей и литеральная кавычка; вне кавычек
/// слэши литеральны, пробел/табуляция разделяют аргументы.
fn split_arguments(input: &str) -> Vec<String> {
    let chars: Vec<char> = input.chars().collect();
    let mut args = Vec::new();
    let mut index = 0;
    while index < chars.len() {
        // Пропускаем разделители между аргументами.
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
                    // Нечётное число слэшей: кавычка литеральная.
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

fn mask_secret(secret: &str) -> String {
    // Считаем в символах, а не в байтах: иначе String не попадает на границу
    // символа и обрезка многобайтовой строки вызвала бы panic.
    let length = secret.chars().count();
    if length <= 12 {
        return "********".into();
    }
    let prefix: String = secret.chars().take(12).collect();
    let suffix: String = secret.chars().skip(length.saturating_sub(4)).collect();
    format!("{prefix}********{suffix}")
}

#[cfg(test)]
mod tests {
    use super::split_arguments;

    #[test]
    fn windows_paths_with_backslashes_survive() {
        // shell_words разбирал бы это неправильно из-за escape-семантики Unix.
        assert_eq!(
            split_arguments("C:\\Temp\\file.txt /q"),
            vec!["C:\\Temp\\file.txt", "/q"]
        );
    }

    #[test]
    fn quoted_path_with_spaces_is_single_argument() {
        assert_eq!(
            split_arguments("\"C:\\My Documents\\run.bat\" /silent"),
            vec!["C:\\My Documents\\run.bat", "/silent"]
        );
    }

    #[test]
    fn escaped_quote_inside_quotes() {
        assert_eq!(split_arguments("\"a\\\"b\""), vec!["a\"b"]);
    }

    #[test]
    fn backslashes_before_closing_quote() {
        // Два слэша перед кавычкой = один литеральный слэш, кавычка закрывает.
        assert_eq!(split_arguments("\"a\\\\\""), vec!["a\\"]);
    }
}
