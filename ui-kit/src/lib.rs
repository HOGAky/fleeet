use std::collections::{BTreeMap, HashSet};

use egui::{Align2, Color32, FontId, Pos2, Rect, RichText, Sense, Stroke, StrokeKind, Vec2};
use fleetcontrol_shared::{AgentState, AgentStatus, HallLayout, HallZone, PresetInfo, PresetShell};

const TILE_WIDTH: f32 = 146.0;
const TILE_HEIGHT: f32 = 96.0;
const TILE_GAP: f32 = 12.0;
const MAP_PADDING: f32 = 14.0;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum AgentViewMode {
    #[default]
    Map,
    List,
}

pub fn view_mode_switcher(ui: &mut egui::Ui, mode: &mut AgentViewMode) {
    ui.selectable_value(mode, AgentViewMode::Map, "Карта зала");
    ui.selectable_value(mode, AgentViewMode::List, "Список");
}

#[derive(Debug, Default)]
pub struct HallMapState {
    drag_start: Option<Pos2>,
    drag_current: Option<Pos2>,
    drag_additive: bool,
    dragged_agent: Option<String>,
    context_agent: Option<String>,
}

#[derive(Debug)]
pub struct HallMapOptions<'a> {
    pub layout: &'a HallLayout,
    pub edit_mode: bool,
}

#[derive(Debug, Clone, Default)]
pub struct HallTileEditor {
    pub agent_id: String,
    pub display_number: String,
    pub zone_name: String,
    pub grid_x: String,
    pub grid_y: String,
    pub notes: String,
}

impl HallTileEditor {
    pub fn from_agent(agent: &AgentState) -> Self {
        Self {
            agent_id: agent.agent_id.clone(),
            display_number: agent.display_number.clone().unwrap_or_default(),
            zone_name: agent.zone_name.clone().unwrap_or_default(),
            grid_x: agent.grid_x.map(|x| x.to_string()).unwrap_or_default(),
            grid_y: agent.grid_y.map(|y| y.to_string()).unwrap_or_default(),
            notes: agent.notes.clone().unwrap_or_default(),
        }
    }

    pub fn grid_position(&self) -> Result<(Option<i32>, Option<i32>), String> {
        let x = self.grid_x.trim();
        let y = self.grid_y.trim();
        if x.is_empty() && y.is_empty() {
            return Ok((None, None));
        }
        let x = x
            .parse::<i32>()
            .map_err(|_| "X должен быть целым числом".to_string())?;
        let y = y
            .parse::<i32>()
            .map_err(|_| "Y должен быть целым числом".to_string())?;
        if !(0..256).contains(&x) || !(0..256).contains(&y) {
            return Err("X и Y должны быть в диапазоне 0..255".to_string());
        }
        Ok((Some(x), Some(y)))
    }
}

#[derive(Debug, Clone)]
pub struct HallZoneEditor {
    pub name: String,
    pub grid_x: i32,
    pub grid_y: i32,
    pub columns: i32,
    pub rows: i32,
}

impl Default for HallZoneEditor {
    fn default() -> Self {
        Self {
            name: String::new(),
            grid_x: 0,
            grid_y: 0,
            columns: 2,
            rows: 1,
        }
    }
}

impl HallZoneEditor {
    pub fn to_zone(&self) -> Option<HallZone> {
        let name = self.name.trim();
        if name.is_empty() {
            return None;
        }
        Some(HallZone {
            name: name.to_string(),
            grid_x: self.grid_x,
            grid_y: self.grid_y,
            columns: self.columns,
            rows: self.rows,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HallTileMove {
    pub agent_id: String,
    pub grid_x: i32,
    pub grid_y: i32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HallMenuAction {
    ShadowView,
    ShadowControl,
    RemoteConsole,
    QuickUsbBlock,
    QuickUsbAllow,
    QuickUsbList,
    QuickMute,
    QuickUnmute,
    QuickLock,
    OpenHandbook,
    SendFile,
    RunBat,
    Wake,
    Reboot,
    Shutdown,
    ConfigureTile,
}

impl HallMenuAction {
    pub fn preset_id(self) -> Option<&'static str> {
        match self {
            Self::QuickUsbBlock => Some("ctx-usb-block"),
            Self::QuickUsbAllow => Some("ctx-usb-allow"),
            Self::QuickUsbList => Some("ctx-usb-list"),
            Self::QuickMute => Some("ctx-audio-mute"),
            Self::QuickUnmute => Some("ctx-audio-unmute"),
            Self::QuickLock => Some("ctx-lock-workstation"),
            Self::Reboot => Some("ctx-power-reboot"),
            Self::Shutdown => Some("ctx-power-shutdown"),
            _ => None,
        }
    }
}

#[derive(Debug, Default)]
pub struct HallMapOutput {
    pub context_agent: Option<String>,
    pub context_position: Option<Pos2>,
    pub move_agent: Option<HallTileMove>,
    pub menu_action: Option<HallMenuAction>,
}

#[derive(Debug, Clone)]
pub struct HallTile<'a> {
    pub agent: &'a AgentState,
    pub grid_x: i32,
    pub grid_y: i32,
    pub automatic_position: bool,
}

pub fn layout_hall_tiles(agents: &[AgentState]) -> Vec<HallTile<'_>> {
    let mut occupied = HashSet::new();
    let mut explicit_positions = Vec::with_capacity(agents.len());
    for agent in agents {
        let explicit = match (agent.grid_x, agent.grid_y) {
            (Some(x), Some(y)) if x >= 0 && y >= 0 && occupied.insert((x, y)) => Some((x, y)),
            _ => None,
        };
        explicit_positions.push(explicit);
    }

    agents
        .iter()
        .zip(explicit_positions)
        .map(|(agent, explicit)| {
            let (grid_x, grid_y, automatic_position) = if let Some((x, y)) = explicit {
                (x, y, false)
            } else {
                let (x, y) = first_free_cell(&occupied);
                occupied.insert((x, y));
                (x, y, true)
            };
            HallTile {
                agent,
                grid_x,
                grid_y,
                automatic_position,
            }
        })
        .collect()
}

fn first_free_cell(occupied: &HashSet<(i32, i32)>) -> (i32, i32) {
    let limit = occupied.len() as i32;
    for y in 0..=limit {
        for x in 0..=limit {
            if !occupied.contains(&(x, y)) {
                return (x, y);
            }
        }
    }
    (limit + 1, 0)
}

pub fn show_hall_map(
    ui: &mut egui::Ui,
    agents: &[AgentState],
    selected: &mut HashSet<String>,
    state: &mut HallMapState,
    options: HallMapOptions<'_>,
) -> HallMapOutput {
    let tiles = layout_hall_tiles(agents);
    let layout = options.layout.sanitized();
    let max_x = tiles
        .iter()
        .map(|tile| tile.grid_x)
        .max()
        .unwrap_or(layout.columns - 1)
        .max(layout.columns - 1);
    let max_y = tiles
        .iter()
        .map(|tile| tile.grid_y)
        .max()
        .unwrap_or(layout.rows - 1)
        .max(layout.rows - 1);
    let columns = (max_x + 1).max(1);
    let rows = (max_y + 1).max(1);
    let required_width = map_width(columns);
    let required_height = map_height(rows);

    egui::ScrollArea::both()
        .auto_shrink([false, false])
        .show_viewport(ui, |ui, viewport| {
            let viewport_width = if viewport.width().is_finite() {
                viewport.width()
            } else {
                required_width
            };
            let viewport_height = if viewport.height().is_finite() {
                viewport.height()
            } else {
                required_height
            };
            let size = Vec2::new(
                required_width.max(viewport_width),
                required_height.max(viewport_height),
            );
            let (canvas, painter) = ui.allocate_painter(size, Sense::click_and_drag());
            let canvas_rect = canvas.rect;
            painter.rect_filled(canvas_rect, 6.0, Color32::from_rgb(14, 18, 26));

            paint_zones(&painter, canvas_rect, &layout.zones);
            paint_empty_grid(&painter, canvas_rect, columns, rows);

            if canvas.drag_started() {
                state.drag_start = canvas.interact_pointer_pos();
                state.drag_current = state.drag_start;
                state.drag_additive = ui.input(|input| input.modifiers.ctrl);
            }
            if canvas.dragged() {
                if let Some(pointer) = canvas.interact_pointer_pos() {
                    state.drag_current = Some(pointer);
                }
            }

            let mut output = HallMapOutput::default();
            let mut tile_rects = Vec::with_capacity(tiles.len());
            for tile in &tiles {
                let rect = tile_rect(canvas_rect, tile.grid_x, tile.grid_y);
                tile_rects.push((tile.agent.agent_id.clone(), rect));
                let sense = if options.edit_mode {
                    Sense::click_and_drag()
                } else {
                    Sense::click()
                };
                let response = ui.interact(
                    rect,
                    ui.id().with(("hall_tile", &tile.agent.agent_id)),
                    sense,
                );
                if options.edit_mode && response.drag_started() {
                    state.dragged_agent = Some(tile.agent.agent_id.clone());
                }
                let is_selected = selected.contains(&tile.agent.agent_id);
                paint_tile(&painter, rect, tile, is_selected, response.hovered());
                let response = response.on_hover_text(tile_tooltip(tile.agent));
                response.context_menu(|ui| {
                    if let Some(action) = render_hall_context_menu(ui, tile.agent) {
                        output.menu_action = Some(action);
                        ui.close_menu();
                    }
                });

                if options.edit_mode && response.dragged() {
                    if let Some(pointer) = response.interact_pointer_pos() {
                        if let Some((grid_x, grid_y)) =
                            grid_cell_at(canvas_rect, pointer, layout.columns, layout.rows)
                        {
                            let target = tile_rect(canvas_rect, grid_x, grid_y);
                            painter.rect_stroke(
                                target,
                                8.0,
                                Stroke::new(2.0_f32, Color32::from_rgb(255, 220, 90)),
                                StrokeKind::Inside,
                            );
                        }
                    }
                }
                if options.edit_mode
                    && response.drag_stopped()
                    && state.dragged_agent.as_deref() == Some(tile.agent.agent_id.as_str())
                {
                    if let Some(pointer) = response.interact_pointer_pos() {
                        if let Some((grid_x, grid_y)) =
                            grid_cell_at(canvas_rect, pointer, layout.columns, layout.rows)
                        {
                            let occupied = tiles.iter().any(|other| {
                                other.agent.agent_id != tile.agent.agent_id
                                    && other.grid_x == grid_x
                                    && other.grid_y == grid_y
                            });
                            if !occupied {
                                output.move_agent = Some(HallTileMove {
                                    agent_id: tile.agent.agent_id.clone(),
                                    grid_x,
                                    grid_y,
                                });
                            }
                        }
                    }
                    state.dragged_agent = None;
                }

                if response.secondary_clicked() {
                    if !selected.contains(&tile.agent.agent_id) {
                        selected.clear();
                        selected.insert(tile.agent.agent_id.clone());
                    }
                    state.context_agent = Some(tile.agent.agent_id.clone());
                    output.context_agent = state.context_agent.clone();
                    output.context_position = response.interact_pointer_pos();
                } else if response.clicked() {
                    let additive = ui.input(|input| input.modifiers.ctrl);
                    if additive {
                        if !selected.insert(tile.agent.agent_id.clone()) {
                            selected.remove(&tile.agent.agent_id);
                        }
                    } else {
                        selected.clear();
                        selected.insert(tile.agent.agent_id.clone());
                    }
                }
            }

            if canvas.clicked() {
                if let Some(pointer) = canvas.interact_pointer_pos() {
                    if !tile_rects.iter().any(|(_, rect)| rect.contains(pointer)) {
                        selected.clear();
                        state.context_agent = None;
                    }
                } else {
                    selected.clear();
                    state.context_agent = None;
                }
            }
            output.context_agent = state.context_agent.clone();

            if canvas.drag_stopped() {
                if let (Some(start), Some(end)) = (state.drag_start, state.drag_current) {
                    let drag_rect = Rect::from_two_pos(start, end);
                    let hit_ids: Vec<String> = tile_rects
                        .iter()
                        .filter(|(_, rect)| rect.intersects(drag_rect))
                        .map(|(agent_id, _)| agent_id.clone())
                        .collect();
                    if !state.drag_additive {
                        selected.clear();
                    }
                    selected.extend(hit_ids);
                }
                state.drag_start = None;
                state.drag_current = None;
                state.drag_additive = false;
            }

            if canvas.dragged() {
                if let (Some(start), Some(end)) = (state.drag_start, state.drag_current) {
                    let drag_rect = Rect::from_two_pos(start, end);
                    painter.rect_filled(
                        drag_rect,
                        2.0,
                        Color32::from_rgba_unmultiplied(60, 160, 255, 32),
                    );
                    painter.rect_stroke(
                        drag_rect,
                        2.0,
                        Stroke::new(1.0_f32, Color32::from_rgb(90, 190, 255)),
                        StrokeKind::Inside,
                    );
                }
            }

            output
        })
        .inner
}

pub fn render_hall_context_menu(ui: &mut egui::Ui, agent: &AgentState) -> Option<HallMenuAction> {
    let mut action = None;
    let interactive = agent.online && agent.status == AgentStatus::Active;
    let shadow_supported = supports_rdp_shadowing(agent);
    ui.label(RichText::new(agent.display_label()).strong());
    ui.separator();
    if ui
        .add_enabled(
            interactive && shadow_supported,
            egui::Button::new("Экран: просмотр"),
        )
        .on_disabled_hover_text(if !shadow_supported {
            "Windows Home не поддерживает RDP Shadowing"
        } else {
            "ПК должен быть онлайн"
        })
        .clicked()
    {
        action = Some(HallMenuAction::ShadowView);
    }
    if ui
        .add_enabled(
            interactive && shadow_supported,
            egui::Button::new("Экран: управление"),
        )
        .on_disabled_hover_text(if !shadow_supported {
            "Windows Home не поддерживает RDP Shadowing"
        } else {
            "ПК должен быть онлайн"
        })
        .clicked()
    {
        action = Some(HallMenuAction::ShadowControl);
    }
    if ui
        .add_enabled(interactive, egui::Button::new("Удалённая консоль"))
        .clicked()
    {
        action = Some(HallMenuAction::RemoteConsole);
    }

    ui.menu_button("Быстрые команды", |ui| {
        ui.add_enabled_ui(interactive, |ui| {
            for (label, item) in [
                ("Запретить USB-флешки", HallMenuAction::QuickUsbBlock),
                ("Разрешить USB-флешки", HallMenuAction::QuickUsbAllow),
                ("Показать USB-устройства", HallMenuAction::QuickUsbList),
                ("Отключить звук", HallMenuAction::QuickMute),
                ("Включить звук", HallMenuAction::QuickUnmute),
                ("Заблокировать экран", HallMenuAction::QuickLock),
            ] {
                if ui.button(label).clicked() {
                    action = Some(item);
                    ui.close_menu();
                }
            }
        });
        ui.separator();
        if ui.button("Открыть справочник команд…").clicked() {
            action = Some(HallMenuAction::OpenHandbook);
            ui.close_menu();
        }
    });
    ui.menu_button("Файлы и скрипты", |ui| {
        ui.add_enabled_ui(interactive, |ui| {
            if ui.button("Отправить файл…").clicked() {
                action = Some(HallMenuAction::SendFile);
                ui.close_menu();
            }
            if ui.button("Запустить BAT/CMD…").clicked() {
                action = Some(HallMenuAction::RunBat);
                ui.close_menu();
            }
        });
    });
    ui.menu_button("Питание и настройки", |ui| {
        if ui
            .add_enabled(
                agent.mac_address.is_some(),
                egui::Button::new("Включить по WoL"),
            )
            .clicked()
        {
            action = Some(HallMenuAction::Wake);
            ui.close_menu();
        }
        ui.separator();
        if ui
            .add_enabled(interactive, egui::Button::new("Перезагрузить ПК…"))
            .clicked()
        {
            action = Some(HallMenuAction::Reboot);
            ui.close_menu();
        }
        if ui
            .add_enabled(interactive, egui::Button::new("Выключить ПК…"))
            .clicked()
        {
            action = Some(HallMenuAction::Shutdown);
            ui.close_menu();
        }
        ui.separator();
        if ui.button("Настроить плитку…").clicked() {
            action = Some(HallMenuAction::ConfigureTile);
            ui.close_menu();
        }
    });
    action
}

pub fn supports_rdp_shadowing(agent: &AgentState) -> bool {
    let os = agent.os.to_lowercase();
    !os.contains("home") && !os.contains("домаш")
}

#[derive(Debug, Default)]
pub struct RdpCredentialCleanup {
    pub cleared: usize,
    pub errors: Vec<String>,
}

pub fn launch_rdp_shadow(
    host: &str,
    session_id: u32,
    control: bool,
    username: &str,
    password: &str,
) -> Result<Option<String>, String> {
    let host = host.trim();
    if host.is_empty() {
        return Err("unknown target host".into());
    }
    if !is_lan_shadow_host(host) {
        return Err("RDP Shadow is allowed only for LAN IPv4 targets".into());
    }
    if username.trim().is_empty() != password.is_empty() {
        return Err("fill both RDP username and password or leave both empty".into());
    }
    let credential_host = if username.trim().is_empty() {
        None
    } else {
        save_rdp_credential(host, username.trim(), password)?;
        Some(host.to_string())
    };
    std::process::Command::new("mstsc.exe")
        .args(mstsc_shadow_args(host, session_id, control))
        .spawn()
        .map_err(|error| format!("failed to launch mstsc.exe: {error}"))?;
    Ok(credential_host)
}

pub fn clear_saved_rdp_credentials(hosts: &[String]) -> RdpCredentialCleanup {
    let mut result = RdpCredentialCleanup::default();
    for host in hosts {
        match run_cmdkey(&[format!("/delete:TERMSRV/{host}")]) {
            Ok(()) => result.cleared += 1,
            Err(error) => result.errors.push(format!("{host}: {error}")),
        }
    }
    result
}

#[cfg(windows)]
fn save_rdp_credential(host: &str, username: &str, password: &str) -> Result<(), String> {
    run_cmdkey(&[
        format!("/generic:TERMSRV/{host}"),
        format!("/user:{username}"),
        format!("/pass:{password}"),
    ])
}

#[cfg(not(windows))]
fn save_rdp_credential(_host: &str, _username: &str, _password: &str) -> Result<(), String> {
    Err("RDP credentials can be saved only on Windows".into())
}

fn is_lan_shadow_host(host: &str) -> bool {
    host.parse::<std::net::Ipv4Addr>()
        .map(|ip| ip.is_private() || ip.is_loopback() || ip.is_link_local())
        .unwrap_or(false)
}

fn mstsc_shadow_args(host: &str, session_id: u32, control: bool) -> Vec<String> {
    let mut args = vec![
        format!("/v:{host}"),
        format!("/shadow:{session_id}"),
        "/noConsentPrompt".to_string(),
    ];
    if control {
        args.push("/control".to_string());
    }
    args
}

#[cfg(windows)]
fn run_cmdkey(args: &[String]) -> Result<(), String> {
    let mut command = std::process::Command::new("cmdkey.exe");
    command.args(args);
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    use std::os::windows::process::CommandExt;
    command.creation_flags(CREATE_NO_WINDOW);
    let output = command
        .output()
        .map_err(|error| format!("failed to run cmdkey.exe: {error}"))?;
    if output.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&output.stderr).trim().to_string())
    }
}

#[cfg(not(windows))]
fn run_cmdkey(_args: &[String]) -> Result<(), String> {
    Err("cmdkey is available only on Windows".into())
}

fn map_width(columns: i32) -> f32 {
    MAP_PADDING * 2.0 + columns as f32 * TILE_WIDTH + (columns - 1).max(0) as f32 * TILE_GAP
}

fn map_height(rows: i32) -> f32 {
    MAP_PADDING * 2.0 + rows as f32 * TILE_HEIGHT + (rows - 1).max(0) as f32 * TILE_GAP
}

fn tile_rect(canvas: Rect, grid_x: i32, grid_y: i32) -> Rect {
    let x = canvas.min.x + MAP_PADDING + grid_x as f32 * (TILE_WIDTH + TILE_GAP);
    let y = canvas.min.y + MAP_PADDING + grid_y as f32 * (TILE_HEIGHT + TILE_GAP);
    Rect::from_min_size(egui::pos2(x, y), Vec2::new(TILE_WIDTH, TILE_HEIGHT))
}

fn zone_rect(canvas: Rect, zone: &HallZone) -> Rect {
    let min = tile_rect(canvas, zone.grid_x, zone.grid_y).min;
    let max = tile_rect(
        canvas,
        zone.grid_x + zone.columns - 1,
        zone.grid_y + zone.rows - 1,
    )
    .max;
    Rect::from_min_max(min, max).expand(TILE_GAP * 0.5)
}

fn paint_zones(painter: &egui::Painter, canvas: Rect, zones: &[HallZone]) {
    for zone in zones {
        let rect = zone_rect(canvas, zone);
        painter.rect_filled(
            rect,
            10.0,
            Color32::from_rgba_unmultiplied(54, 112, 156, 24),
        );
        painter.rect_stroke(
            rect,
            10.0,
            Stroke::new(1.5_f32, Color32::from_rgb(67, 126, 170)),
            StrokeKind::Inside,
        );
        painter.text(
            rect.left_top() + Vec2::new(10.0, 12.0),
            Align2::LEFT_CENTER,
            ellipsize(&zone.name, 28),
            FontId::proportional(13.0),
            Color32::from_rgb(134, 199, 242),
        );
    }
}

fn grid_cell_at(canvas: Rect, pointer: Pos2, columns: i32, rows: i32) -> Option<(i32, i32)> {
    let local = pointer - canvas.min - Vec2::new(MAP_PADDING, MAP_PADDING);
    let x = (local.x / (TILE_WIDTH + TILE_GAP)).floor() as i32;
    let y = (local.y / (TILE_HEIGHT + TILE_GAP)).floor() as i32;
    if (0..columns).contains(&x) && (0..rows).contains(&y) {
        Some((x, y))
    } else {
        None
    }
}

fn paint_empty_grid(painter: &egui::Painter, canvas: Rect, columns: i32, rows: i32) {
    for y in 0..rows {
        for x in 0..columns {
            let rect = tile_rect(canvas, x, y).shrink(1.0);
            painter.rect_stroke(
                rect,
                6.0,
                Stroke::new(1.0_f32, Color32::from_rgb(29, 35, 48)),
                StrokeKind::Inside,
            );
        }
    }
}

fn paint_tile(
    painter: &egui::Painter,
    rect: Rect,
    tile: &HallTile<'_>,
    selected: bool,
    hovered: bool,
) {
    let (fill, border, indicator) = tile_colors(tile.agent);
    let fill = if hovered {
        fill.gamma_multiply(1.18)
    } else {
        fill
    };
    painter.rect_filled(rect, 8.0, fill);
    painter.rect_stroke(
        rect,
        8.0,
        Stroke::new(if selected { 2.5_f32 } else { 1.5_f32 }, border),
        StrokeKind::Inside,
    );
    if selected {
        painter.rect_stroke(
            rect.expand(2.0),
            9.0,
            Stroke::new(1.0_f32, Color32::from_rgb(215, 238, 255)),
            StrokeKind::Inside,
        );
    }

    painter.circle_filled(rect.right_top() + Vec2::new(-13.0, 13.0), 5.0, indicator);

    let primary = tile
        .agent
        .display_number
        .as_deref()
        .filter(|value| !value.trim().is_empty())
        .unwrap_or(&tile.agent.hostname);
    painter.text(
        rect.center_top() + Vec2::new(0.0, 27.0),
        Align2::CENTER_CENTER,
        ellipsize(primary, 13),
        FontId::proportional(22.0),
        Color32::from_rgb(235, 242, 250),
    );
    painter.text(
        rect.center_top() + Vec2::new(0.0, 51.0),
        Align2::CENTER_CENTER,
        ellipsize(&tile.agent.hostname, 20),
        FontId::proportional(11.0),
        Color32::from_rgb(168, 181, 198),
    );

    let subtitle = tile
        .agent
        .zone_name
        .as_deref()
        .filter(|value| !value.trim().is_empty())
        .or(if tile.agent.display_name.is_empty() {
            None
        } else {
            Some(tile.agent.display_name.as_str())
        })
        .unwrap_or(&tile.agent.agent_id);
    painter.text(
        rect.center_bottom() + Vec2::new(0.0, -23.0),
        Align2::CENTER_CENTER,
        ellipsize(subtitle, 21),
        FontId::proportional(11.0),
        Color32::from_rgb(126, 204, 230),
    );
    painter.text(
        rect.center_bottom() + Vec2::new(0.0, -8.0),
        Align2::CENTER_CENTER,
        status_text(tile.agent),
        FontId::proportional(10.0),
        indicator,
    );
}

fn tile_colors(agent: &AgentState) -> (Color32, Color32, Color32) {
    match agent.status {
        AgentStatus::Pending => (
            Color32::from_rgb(45, 39, 28),
            Color32::from_rgb(235, 198, 65),
            Color32::from_rgb(235, 198, 65),
        ),
        AgentStatus::Revoked | AgentStatus::Blocked => (
            Color32::from_rgb(34, 36, 42),
            Color32::from_rgb(82, 87, 96),
            Color32::from_rgb(105, 110, 120),
        ),
        AgentStatus::Active => {
            if agent.online && agent.active_task.is_some() {
                (
                    Color32::from_rgb(42, 40, 31),
                    Color32::from_rgb(238, 151, 49),
                    Color32::from_rgb(238, 151, 49),
                )
            } else if agent.online {
                (
                    Color32::from_rgb(19, 45, 75),
                    Color32::from_rgb(41, 196, 222),
                    Color32::from_rgb(41, 222, 184),
                )
            } else if agent.waking_since.is_some() {
                (
                    Color32::from_rgb(39, 38, 32),
                    Color32::from_rgb(180, 132, 52),
                    Color32::from_rgb(180, 132, 52),
                )
            } else {
                (
                    Color32::from_rgb(32, 34, 40),
                    Color32::from_rgb(76, 82, 94),
                    Color32::from_rgb(105, 110, 120),
                )
            }
        }
    }
}

fn status_text(agent: &AgentState) -> &'static str {
    match agent.status {
        AgentStatus::Pending => "Ожидает одобрения",
        AgentStatus::Revoked => "Отозван",
        AgentStatus::Blocked => "Заблокирован",
        AgentStatus::Active => {
            if agent.online {
                if agent.active_task.is_some() {
                    "Онлайн · задача"
                } else {
                    "Онлайн"
                }
            } else if agent.waking_since.is_some() {
                "Включается"
            } else {
                "Оффлайн"
            }
        }
    }
}

fn tile_tooltip(agent: &AgentState) -> String {
    format!(
        "Hostname: {}\nAgent ID: {}\nIP: {}\nMAC: {}\nВерсия агента: {}\nОС: {}\nSessionId: {}\nМетка: {}\nНомер: {}\nЗона: {}\nПозиция: {}\nЗаметка: {}",
        agent.hostname,
        agent.agent_id,
        agent.ip,
        agent.mac_address.as_deref().unwrap_or("—"),
        agent.agent_version,
        agent.os,
        agent
            .active_session_id
            .map(|id| id.to_string())
            .unwrap_or_else(|| "—".into()),
        if agent.display_name.is_empty() {
            "—"
        } else {
            &agent.display_name
        },
        agent.display_number.as_deref().unwrap_or("—"),
        agent.zone_name.as_deref().unwrap_or("—"),
        match (agent.grid_x, agent.grid_y) {
            (Some(x), Some(y)) => format!("{x}, {y}"),
            _ => "авто".into(),
        },
        agent.notes.as_deref().unwrap_or("—"),
    )
}

fn ellipsize(value: &str, max_chars: usize) -> String {
    let mut chars = value.chars();
    let mut result: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        result.pop();
        result.push('…');
    }
    result
}

/// Параметры запуска пресета после подстановки значений в `{param}`.
#[derive(Debug, Clone)]
pub struct HallPresetExecution {
    pub preset_id: String,
    pub custom_script: Option<String>,
    pub custom_shell: Option<PresetShell>,
}

#[derive(Debug, Clone)]
pub struct PresetEditorState {
    pub preset_id: Option<String>,
    pub category: String,
    pub name: String,
    pub description: String,
    pub shell: PresetShell,
    pub dangerous: bool,
    pub script: String,
    pub error: Option<String>,
}

impl Default for PresetEditorState {
    fn default() -> Self {
        Self {
            preset_id: None,
            category: String::new(),
            name: String::new(),
            description: String::new(),
            shell: PresetShell::Cmd,
            dangerous: false,
            script: String::new(),
            error: None,
        }
    }
}

impl PresetEditorState {
    fn new() -> Self {
        Self {
            category: "Пользовательские".to_string(),
            shell: PresetShell::PowerShell,
            ..Self::default()
        }
    }

    fn from_preset(preset: &PresetInfo) -> Self {
        Self {
            preset_id: Some(preset.id.clone()),
            category: preset.category.clone(),
            name: preset.name.clone(),
            description: preset.description.clone(),
            shell: preset.shell,
            dangerous: preset.dangerous,
            script: preset.script.clone(),
            error: None,
        }
    }

    fn validate(&self) -> Result<(), String> {
        if self.name.trim().is_empty() {
            return Err("Название обязательно".to_string());
        }
        if self.script.trim().is_empty() {
            return Err("Скрипт обязателен".to_string());
        }
        Ok(())
    }

    fn to_preset(&self) -> PresetInfo {
        PresetInfo {
            id: self
                .preset_id
                .clone()
                .unwrap_or_else(|| format!("user-{}", uuid_like_id(&self.name))),
            category: self.category.trim().to_string(),
            name: self.name.trim().to_string(),
            description: self.description.trim().to_string(),
            shell: self.shell,
            dangerous: self.dangerous,
            script: self.script.clone(),
            parameters: preset_parameters(&self.script),
            counter_preset_id: None,
            custom: true,
        }
    }
}

/// Локальное состояние окна справочника команд.
#[derive(Debug, Default)]
pub struct HallHandbookState {
    pub search: String,
    pub selected_id: Option<String>,
    pub params: BTreeMap<String, String>,
    pub editor: Option<PresetEditorState>,
}

impl HallHandbookState {
    fn select(&mut self, preset: &PresetInfo) {
        if self.selected_id.as_deref() != Some(preset.id.as_str()) {
            self.selected_id = Some(preset.id.clone());
            self.params = preset
                .parameters
                .iter()
                .map(|name| (name.clone(), String::new()))
                .collect();
        }
    }
}

/// Действие, которое нужно выполнить приложению после отрисовки справочника.
#[derive(Debug)]
pub enum HallHandbookAction {
    None,
    RunSelected(HallPresetExecution),
    Copy(String),
    Save(PresetInfo),
    Delete(String),
}

fn uuid_like_id(name: &str) -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or_default();
    let stem: String = name
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric())
        .map(|ch| ch.to_ascii_lowercase())
        .collect();
    format!(
        "{}-{nanos:x}",
        if stem.is_empty() { "preset" } else { &stem }
    )
}

fn preset_parameters(script: &str) -> Vec<String> {
    let mut names = Vec::new();
    let mut rest = script;
    while let Some(start) = rest.find('{') {
        rest = &rest[start + 1..];
        if let Some(end) = rest.find('}') {
            let name = rest[..end].trim();
            if !name.is_empty()
                && name
                    .chars()
                    .all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
                && !names.iter().any(|existing| existing == name)
            {
                names.push(name.to_string());
            }
            rest = &rest[end + 1..];
        } else {
            break;
        }
    }
    names
}

fn escape_preset_parameter(shell: PresetShell, value: &str) -> String {
    let single_line = value.replace(['\r', '\n'], " ");
    match shell {
        PresetShell::Cmd => single_line.replace('%', "%%").replace('"', "\"\""),
        PresetShell::PowerShell => single_line.replace('\'', "''"),
    }
}

fn render_preset_script(
    script: &str,
    shell: PresetShell,
    params: &BTreeMap<String, String>,
) -> String {
    let mut rendered = script.to_string();
    for (name, value) in params {
        rendered = rendered.replace(
            &format!("{{{name}}}"),
            &escape_preset_parameter(shell, value),
        );
    }
    rendered
}

/// Тело окна справочника команд: категории, параметры, предпросмотр и действия.
pub fn hall_handbook_ui(
    ui: &mut egui::Ui,
    state: &mut HallHandbookState,
    presets: &[PresetInfo],
    selected_agents: &HashSet<String>,
) -> HallHandbookAction {
    let mut action = HallHandbookAction::None;

    ui.horizontal(|ui| {
        ui.label("Поиск:");
        ui.add(egui::TextEdit::singleline(&mut state.search).desired_width(220.0));
        ui.separator();
        if ui.button("Новый пресет").clicked() {
            state.editor = Some(PresetEditorState::new());
        }
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            ui.label(format!("Выбрано агентов: {}", selected_agents.len()));
        });
    });
    ui.separator();

    let query = state.search.trim().to_lowercase();
    let filtered: Vec<&PresetInfo> = presets
        .iter()
        .filter(|preset| {
            query.is_empty()
                || preset.name.to_lowercase().contains(&query)
                || preset.category.to_lowercase().contains(&query)
                || preset.description.to_lowercase().contains(&query)
        })
        .collect();
    if state.selected_id.is_none() {
        if let Some(first) = filtered.first() {
            state.select(first);
        }
    }
    let selected = filtered
        .iter()
        .find(|preset| Some(preset.id.as_str()) == state.selected_id.as_deref())
        .copied()
        .or_else(|| filtered.first().copied());
    if let Some(preset) = selected {
        state.select(preset);
    }

    let categories_height = ui.available_height();
    ui.horizontal(|ui| {
        ui.allocate_ui_with_layout(
            Vec2::new(
                (ui.available_width() * 0.38).clamp(240.0, 360.0),
                categories_height,
            ),
            egui::Layout::top_down(egui::Align::LEFT),
            |ui| {
                egui::ScrollArea::vertical()
                    .id_salt("handbook-list")
                    .show(ui, |ui| {
                        let mut by_category: BTreeMap<&str, Vec<&PresetInfo>> = BTreeMap::new();
                        for preset in &filtered {
                            by_category
                                .entry(preset.category.as_str())
                                .or_default()
                                .push(*preset);
                        }
                        for (category, items) in by_category {
                            ui.add_space(6.0);
                            ui.label(RichText::new(category).strong());
                            for preset in items {
                                let selected_row =
                                    Some(preset.id.as_str()) == state.selected_id.as_deref();
                                let text = if preset.custom {
                                    format!("{}  •", preset.name)
                                } else {
                                    preset.name.clone()
                                };
                                if ui.selectable_label(selected_row, text).clicked() {
                                    state.select(preset);
                                }
                                ui.add_space(2.0);
                            }
                        }
                    });
            },
        );
        ui.separator();
        ui.vertical(|ui| {
            egui::ScrollArea::vertical()
                .id_salt("handbook-details")
                .show(ui, |ui| {
                    if let Some(preset) = selected {
                        ui.heading(&preset.name);
                        if preset.dangerous {
                            ui.colored_label(Color32::from_rgb(255, 140, 80), "Опасный пресет");
                        }
                        ui.label(RichText::new(&preset.description).small());
                        ui.add_space(8.0);

                        if preset.parameters.is_empty() {
                            ui.label("Параметры не требуются");
                        } else {
                            ui.label("Параметры:");
                            egui::Grid::new("handbook-params")
                                .num_columns(2)
                                .show(ui, |ui| {
                                    for name in &preset.parameters {
                                        ui.label(format!("{{{name}}}"));
                                        let value = state.params.entry(name.clone()).or_default();
                                        ui.add(
                                            egui::TextEdit::singleline(value).desired_width(320.0),
                                        );
                                        ui.end_row();
                                    }
                                });
                        }
                        ui.add_space(8.0);

                        let rendered =
                            render_preset_script(&preset.script, preset.shell, &state.params);
                        ui.label("Предпросмотр скрипта:");
                        egui::ScrollArea::both()
                            .id_salt("handbook-preview")
                            .max_height(220.0)
                            .show(ui, |ui| {
                                ui.monospace(&rendered);
                            });
                        ui.add_space(8.0);

                        ui.horizontal_wrapped(|ui| {
                            if ui
                                .add_enabled(
                                    !selected_agents.is_empty(),
                                    egui::Button::new("Выполнить на выбранных"),
                                )
                                .clicked()
                            {
                                action = HallHandbookAction::RunSelected(HallPresetExecution {
                                    preset_id: preset.id.clone(),
                                    custom_script: Some(rendered.clone()),
                                    custom_shell: Some(preset.shell),
                                });
                            }
                            if ui.button("Скопировать").clicked() {
                                action = HallHandbookAction::Copy(rendered.clone());
                            }
                            if let Some(counter_id) = &preset.counter_preset_id {
                                if let Some(counter) =
                                    presets.iter().find(|item| &item.id == counter_id)
                                {
                                    if ui.button(format!("Обратное: {}", counter.name)).clicked()
                                    {
                                        let mut counter_params = BTreeMap::new();
                                        for name in &counter.parameters {
                                            counter_params.insert(
                                                name.clone(),
                                                state.params.get(name).cloned().unwrap_or_default(),
                                            );
                                        }
                                        action =
                                            HallHandbookAction::RunSelected(HallPresetExecution {
                                                preset_id: counter.id.clone(),
                                                custom_script: Some(render_preset_script(
                                                    &counter.script,
                                                    counter.shell,
                                                    &counter_params,
                                                )),
                                                custom_shell: Some(counter.shell),
                                            });
                                    }
                                }
                            }
                        });
                        if preset.custom {
                            ui.horizontal(|ui| {
                                if ui.button("Изменить").clicked() {
                                    state.editor = Some(PresetEditorState::from_preset(preset));
                                }
                                if ui.button("Удалить").clicked() {
                                    action = HallHandbookAction::Delete(preset.id.clone());
                                }
                            });
                        }
                    } else {
                        ui.centered_and_justified(|ui| {
                            ui.label("Нет пресетов по фильтру");
                        });
                    }
                });
        });
    });

    let mut close_editor = false;
    if let Some(editor) = &mut state.editor {
        ui.separator();
        ui.heading(if editor.preset_id.is_some() {
            "Изменить пресет"
        } else {
            "Новый пресет"
        });
        egui::Grid::new("preset-editor")
            .num_columns(2)
            .show(ui, |ui| {
                ui.label("Категория");
                ui.text_edit_singleline(&mut editor.category);
                ui.end_row();
                ui.label("Название");
                ui.text_edit_singleline(&mut editor.name);
                ui.end_row();
                ui.label("Описание");
                ui.text_edit_singleline(&mut editor.description);
                ui.end_row();
                ui.label("Shell");
                ui.horizontal(|ui| {
                    ui.selectable_value(&mut editor.shell, PresetShell::Cmd, "CMD");
                    ui.selectable_value(&mut editor.shell, PresetShell::PowerShell, "PowerShell");
                });
                ui.end_row();
                ui.label("Опасный");
                ui.checkbox(&mut editor.dangerous, "");
                ui.end_row();
            });
        ui.add(
            egui::TextEdit::multiline(&mut editor.script)
                .font(egui::TextStyle::Monospace)
                .desired_rows(8)
                .desired_width(f32::INFINITY),
        );
        if let Some(error) = &editor.error {
            ui.colored_label(Color32::RED, error);
        }
        ui.horizontal(|ui| {
            if ui.button("Сохранить").clicked() {
                match editor.validate() {
                    Ok(()) => action = HallHandbookAction::Save(editor.to_preset()),
                    Err(error) => editor.error = Some(error),
                }
            }
            if ui.button("Отмена").clicked() {
                close_editor = true;
            }
        });
    }
    if close_editor || matches!(action, HallHandbookAction::Save(_)) {
        state.editor = None;
    }

    action
}

/// Все имена `{param}` в scripts, отсортированные для стабильного UI.
pub fn preset_parameter_names(script: &str) -> Vec<String> {
    let mut names = preset_parameters(script);
    names.sort();
    names
}

#[cfg(test)]
mod tests {
    use super::*;

    fn agent(id: &str, grid_x: Option<i32>, grid_y: Option<i32>) -> AgentState {
        AgentState {
            agent_id: id.into(),
            hostname: format!("HOST-{id}"),
            ip: "192.168.1.10".into(),
            agent_version: "1.0.0".into(),
            os: "Windows 11 Pro".into(),
            mac_address: None,
            status: AgentStatus::Active,
            online: true,
            connected_at: None,
            last_activity: None,
            active_task: None,
            last_result: None,
            waking_since: None,
            display_name: String::new(),
            display_number: None,
            zone_name: None,
            grid_x,
            grid_y,
            notes: None,
            active_session_id: None,
        }
    }

    #[test]
    fn layout_preserves_unique_explicit_positions() {
        let agents = vec![agent("a", Some(3), Some(2)), agent("b", Some(0), Some(0))];
        let layout = layout_hall_tiles(&agents);
        assert_eq!((layout[0].grid_x, layout[0].grid_y), (3, 2));
        assert!(!layout[0].automatic_position);
        assert_eq!((layout[1].grid_x, layout[1].grid_y), (0, 0));
    }

    #[test]
    fn layout_assigns_unpositioned_agents_to_free_cells_in_order() {
        let agents = vec![
            agent("explicit", Some(0), Some(0)),
            agent("auto-1", None, None),
            agent("auto-2", None, None),
        ];
        let layout = layout_hall_tiles(&agents);
        assert_eq!((layout[1].grid_x, layout[1].grid_y), (1, 0));
        assert_eq!((layout[2].grid_x, layout[2].grid_y), (2, 0));
        assert!(layout[1].automatic_position);
    }

    #[test]
    fn layout_moves_duplicate_and_invalid_positions_to_free_cells() {
        let agents = vec![
            agent("a", Some(1), Some(1)),
            agent("b", Some(1), Some(1)),
            agent("c", Some(-1), Some(0)),
        ];
        let layout = layout_hall_tiles(&agents);
        assert_eq!((layout[0].grid_x, layout[0].grid_y), (1, 1));
        assert_ne!((layout[1].grid_x, layout[1].grid_y), (1, 1));
        assert_ne!((layout[2].grid_x, layout[2].grid_y), (1, 1));
        let positions: HashSet<_> = layout
            .iter()
            .map(|tile| (tile.grid_x, tile.grid_y))
            .collect();
        assert_eq!(positions.len(), 3);
    }

    #[test]
    fn detects_windows_home_for_shadowing() {
        let mut pc = agent("home", None, None);
        pc.os = "Windows 11 Home".into();
        assert!(!supports_rdp_shadowing(&pc));
        pc.os = "Windows 11 Pro".into();
        assert!(supports_rdp_shadowing(&pc));
    }

    #[test]
    fn shadow_launch_is_lan_only() {
        assert!(is_lan_shadow_host("192.168.1.10"));
        assert!(is_lan_shadow_host("10.0.0.5"));
        assert!(!is_lan_shadow_host("8.8.8.8"));
        assert!(!is_lan_shadow_host("pc-01"));
    }

    #[test]
    fn builds_mstsc_shadow_arguments() {
        assert_eq!(
            mstsc_shadow_args("192.168.1.10", 7, true),
            vec![
                "/v:192.168.1.10",
                "/shadow:7",
                "/noConsentPrompt",
                "/control"
            ]
        );
        assert!(!mstsc_shadow_args("192.168.1.10", 7, false).contains(&"/control".to_string()));
    }

    #[test]
    fn hall_tile_editor_parses_grid_pair() {
        let mut editor = HallTileEditor::default();
        assert_eq!(editor.grid_position().unwrap(), (None, None));
        editor.grid_x = "2".into();
        editor.grid_y = "3".into();
        assert_eq!(editor.grid_position().unwrap(), (Some(2), Some(3)));
        editor.grid_y = "bad".into();
        assert!(editor.grid_position().is_err());
    }

    #[test]
    fn ellipsize_is_multibyte_safe() {
        assert_eq!(ellipsize("Привет", 4), "При…");
        assert_eq!(ellipsize("abc", 4), "abc");
    }

    #[test]
    fn preset_parameters_are_unique_and_sorted() {
        assert_eq!(
            preset_parameter_names("run {service_name} then {domain} and {service_name}"),
            vec!["domain", "service_name"]
        );
    }

    #[test]
    fn preset_rendering_escapes_shell_parameters() {
        let mut params = BTreeMap::new();
        params.insert("process_name".to_string(), "a%b \"x\"\ncalc".to_string());
        let cmd =
            render_preset_script("taskkill /IM \"{process_name}\"", PresetShell::Cmd, &params);
        assert_eq!(cmd, "taskkill /IM \"a%%b \"\"x\"\" calc\"");

        params.insert("domain".to_string(), "bad'example\r\nwhoami".to_string());
        let powershell =
            render_preset_script("$domain = '{domain}'", PresetShell::PowerShell, &params);
        assert_eq!(powershell, "$domain = 'bad''example  whoami'");
    }
}
