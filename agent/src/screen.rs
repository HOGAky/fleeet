use anyhow::{anyhow, Context, Result};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use fleetcontrol_shared::{
    clamp_screen_params, Message, RemoteInputEvent, RemoteMouseButton,
    MAX_SCREEN_FRAME_BASE64_BYTES,
};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot};

pub const PIPE_NAME_PREFIX: &str = r"\\.\pipe\fleetcontrol_screen_";
pub const MAX_PIPE_PAYLOAD_BYTES: usize = 2 * 1024 * 1024 + 1024;
pub const WORKER_FRAME_JPEG: u8 = 0x01;
pub const WORKER_FRAME_DIAGNOSTIC: u8 = 0x02;
pub const CONTROL_PARAMS: u8 = 0x01;
pub const CONTROL_INPUT: u8 = 0x02;
pub const CONTROL_STOP: u8 = 0x03;
pub const WORKER_RESTART_MIN_DELAY: Duration = Duration::from_secs(5);
pub const WORKER_MAX_CONSECUTIVE_FAILURES: u32 = 5;
const WORKER_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const SUPERVISOR_TICK: Duration = Duration::from_millis(500);
const NO_ACTIVE_SESSION_ERROR: &str = "no active console user session";

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ScreenParams {
    pub fps: u32,
    pub quality: u32,
    pub scale: f32,
    pub control: bool,
}

impl ScreenParams {
    pub fn new(fps: u32, quality: u32, scale: f32, control: bool) -> Self {
        let (fps, quality, scale) = clamp_screen_params(fps, quality, scale);
        Self {
            fps,
            quality,
            scale,
            control,
        }
    }

    fn update(&mut self, fps: u32, quality: u32, scale: f32) {
        let (fps, quality, scale) = clamp_screen_params(fps, quality, scale);
        self.fps = fps;
        self.quality = quality;
        self.scale = scale;
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum PipeControlMessage {
    Params(ScreenParams),
    Input(RemoteInputEvent),
    Stop,
}

impl PipeControlMessage {
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Self::Params(params) => {
                let mut out = Vec::with_capacity(14);
                out.push(CONTROL_PARAMS);
                out.extend_from_slice(&params.fps.to_le_bytes());
                out.extend_from_slice(&params.quality.to_le_bytes());
                out.extend_from_slice(&params.scale.to_le_bytes());
                out.push(u8::from(params.control));
                out
            }
            Self::Input(input) => {
                let mut out = vec![CONTROL_INPUT];
                encode_input_payload(*input, &mut out);
                out
            }
            Self::Stop => vec![CONTROL_STOP],
        }
    }

    pub fn decode(payload: &[u8]) -> Result<Self> {
        let Some(&kind) = payload.first() else {
            anyhow::bail!("empty pipe control payload");
        };
        match kind {
            CONTROL_PARAMS => {
                if payload.len() != 14 {
                    anyhow::bail!("invalid params payload length {}", payload.len());
                }
                let fps = u32::from_le_bytes(payload[1..5].try_into().unwrap());
                let quality = u32::from_le_bytes(payload[5..9].try_into().unwrap());
                let scale = f32::from_le_bytes(payload[9..13].try_into().unwrap());
                let control = payload[13] != 0;
                Ok(Self::Params(ScreenParams::new(
                    fps, quality, scale, control,
                )))
            }
            CONTROL_INPUT => Ok(Self::Input(decode_input_payload(&payload[1..])?)),
            CONTROL_STOP if payload.len() == 1 => Ok(Self::Stop),
            other => anyhow::bail!("unknown pipe control kind 0x{other:02x}"),
        }
    }
}

fn encode_input_payload(input: RemoteInputEvent, out: &mut Vec<u8>) {
    match input {
        RemoteInputEvent::MouseMove { x, y } => {
            out.push(1);
            out.extend_from_slice(&x.to_le_bytes());
            out.extend_from_slice(&y.to_le_bytes());
        }
        RemoteInputEvent::MouseButton {
            x,
            y,
            button,
            pressed,
        } => {
            out.push(2);
            out.extend_from_slice(&x.to_le_bytes());
            out.extend_from_slice(&y.to_le_bytes());
            out.push(match button {
                RemoteMouseButton::Left => 1,
                RemoteMouseButton::Right => 2,
                RemoteMouseButton::Middle => 3,
                RemoteMouseButton::X1 => 4,
                RemoteMouseButton::X2 => 5,
            });
            out.push(u8::from(pressed));
        }
        RemoteInputEvent::MouseWheel {
            x,
            y,
            delta_x,
            delta_y,
        } => {
            out.push(3);
            out.extend_from_slice(&x.to_le_bytes());
            out.extend_from_slice(&y.to_le_bytes());
            out.extend_from_slice(&delta_x.to_le_bytes());
            out.extend_from_slice(&delta_y.to_le_bytes());
        }
        RemoteInputEvent::Key {
            scan_code,
            vk_code,
            pressed,
        } => {
            out.push(4);
            out.extend_from_slice(&scan_code.to_le_bytes());
            out.extend_from_slice(&vk_code.to_le_bytes());
            out.push(u8::from(pressed));
        }
        RemoteInputEvent::LockWorkstation => out.push(5),
        RemoteInputEvent::CtrlAltDelete => out.push(6),
        RemoteInputEvent::AltTab => out.push(7),
    }
}

fn take_f32(payload: &[u8], offset: &mut usize) -> Result<f32> {
    let end = *offset + 4;
    let bytes = payload
        .get(*offset..end)
        .ok_or_else(|| anyhow!("truncated f32 input field"))?;
    *offset = end;
    Ok(f32::from_le_bytes(bytes.try_into().unwrap()))
}

fn take_u8(payload: &[u8], offset: &mut usize) -> Result<u8> {
    let value = *payload
        .get(*offset)
        .ok_or_else(|| anyhow!("truncated u8 input field"))?;
    *offset += 1;
    Ok(value)
}

fn decode_input_payload(payload: &[u8]) -> Result<RemoteInputEvent> {
    let mut offset = 1usize;
    let Some(&kind) = payload.first() else {
        anyhow::bail!("empty input payload");
    };
    let event = match kind {
        1 => {
            let x = take_f32(payload, &mut offset)?;
            let y = take_f32(payload, &mut offset)?;
            RemoteInputEvent::MouseMove { x, y }
        }
        2 => {
            let x = take_f32(payload, &mut offset)?;
            let y = take_f32(payload, &mut offset)?;
            let button = match take_u8(payload, &mut offset)? {
                1 => RemoteMouseButton::Left,
                2 => RemoteMouseButton::Right,
                3 => RemoteMouseButton::Middle,
                4 => RemoteMouseButton::X1,
                5 => RemoteMouseButton::X2,
                other => anyhow::bail!("unknown mouse button {other}"),
            };
            let pressed = take_u8(payload, &mut offset)? != 0;
            RemoteInputEvent::MouseButton {
                x,
                y,
                button,
                pressed,
            }
        }
        3 => {
            let x = take_f32(payload, &mut offset)?;
            let y = take_f32(payload, &mut offset)?;
            let end = offset + 8;
            let fields = payload
                .get(offset..end)
                .ok_or_else(|| anyhow!("truncated mouse wheel input"))?;
            let delta_x = i32::from_le_bytes(fields[..4].try_into().unwrap());
            let delta_y = i32::from_le_bytes(fields[4..].try_into().unwrap());
            offset = end;
            RemoteInputEvent::MouseWheel {
                x,
                y,
                delta_x,
                delta_y,
            }
        }
        4 => {
            let end = offset + 5;
            let fields = payload
                .get(offset..end)
                .ok_or_else(|| anyhow!("truncated key input"))?;
            let scan_code = u16::from_le_bytes(fields[..2].try_into().unwrap());
            let vk_code = u16::from_le_bytes(fields[2..4].try_into().unwrap());
            let pressed = fields[4] != 0;
            offset = end;
            RemoteInputEvent::Key {
                scan_code,
                vk_code,
                pressed,
            }
        }
        5 => RemoteInputEvent::LockWorkstation,
        6 => RemoteInputEvent::CtrlAltDelete,
        7 => RemoteInputEvent::AltTab,
        other => anyhow::bail!("unknown input kind {other}"),
    };
    if offset != payload.len() {
        anyhow::bail!("trailing bytes in input payload");
    }
    Ok(event)
}

pub async fn write_pipe_payload<W>(writer: &mut W, payload: &[u8]) -> std::io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    if payload.len() > MAX_PIPE_PAYLOAD_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "pipe payload too large",
        ));
    }
    writer
        .write_all(&(payload.len() as u32).to_le_bytes())
        .await?;
    writer.write_all(payload).await?;
    writer.flush().await
}

pub async fn read_pipe_payload<R>(reader: &mut R) -> std::io::Result<Option<Vec<u8>>>
where
    R: AsyncRead + Unpin,
{
    let mut len_buf = [0u8; 4];
    let mut filled = 0usize;
    while filled < len_buf.len() {
        let read = reader.read(&mut len_buf[filled..]).await?;
        if read == 0 {
            if filled == 0 {
                return Ok(None);
            }
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "truncated pipe length",
            ));
        }
        filled += read;
    }
    let len = u32::from_le_bytes(len_buf) as usize;
    if len > MAX_PIPE_PAYLOAD_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "pipe payload length exceeds limit",
        ));
    }
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload).await?;
    Ok(Some(payload))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkerFrame {
    pub captured_ms: u64,
    pub jpeg: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkerPipeMessage {
    Frame(WorkerFrame),
    Diagnostic(String),
}

impl WorkerPipeMessage {
    pub fn encode_frame(captured_ms: u64, jpeg: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(9 + jpeg.len());
        out.push(WORKER_FRAME_JPEG);
        out.extend_from_slice(&captured_ms.to_le_bytes());
        out.extend_from_slice(jpeg);
        out
    }

    pub fn encode_diagnostic(text: &str) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + text.len());
        out.push(WORKER_FRAME_DIAGNOSTIC);
        out.extend_from_slice(text.as_bytes());
        out
    }

    pub fn decode(payload: &[u8]) -> Result<Self> {
        let Some(&kind) = payload.first() else {
            anyhow::bail!("empty worker payload");
        };
        match kind {
            WORKER_FRAME_JPEG => {
                if payload.len() < 10 {
                    anyhow::bail!("truncated jpeg frame payload");
                }
                let captured_ms = u64::from_le_bytes(payload[1..9].try_into().unwrap());
                Ok(Self::Frame(WorkerFrame {
                    captured_ms,
                    jpeg: payload[9..].to_vec(),
                }))
            }
            WORKER_FRAME_DIAGNOSTIC => {
                let text = std::str::from_utf8(&payload[1..])
                    .context("diagnostic payload is not UTF-8")?;
                Ok(Self::Diagnostic(text.to_string()))
            }
            other => anyhow::bail!("unknown worker payload kind 0x{other:02x}"),
        }
    }
}

/// Ищет размеры в JPEG SOF0-SOF15 без полного декодирования. Это позволяет
/// держать JPEG в пайпе сырым и не передавать дублирующий текстовый заголовок.
pub fn jpeg_dimensions(jpeg: &[u8]) -> Option<(u32, u32)> {
    if jpeg.len() < 4 || jpeg[0] != 0xff || jpeg[1] != 0xd8 {
        return None;
    }
    let mut pos = 2usize;
    while pos + 4 <= jpeg.len() {
        if jpeg[pos] != 0xff {
            pos += 1;
            continue;
        }
        while pos < jpeg.len() && jpeg[pos] == 0xff {
            pos += 1;
        }
        if pos >= jpeg.len() {
            return None;
        }
        let marker = jpeg[pos];
        pos += 1;
        if marker == 0xd8 || marker == 0xd9 || (0xd0..=0xd7).contains(&marker) || marker == 0x01 {
            continue;
        }
        if pos + 2 > jpeg.len() {
            return None;
        }
        let segment_len = u16::from_be_bytes([jpeg[pos], jpeg[pos + 1]]) as usize;
        if segment_len < 2 || pos + segment_len > jpeg.len() {
            return None;
        }
        let is_sof = (0xc0..=0xcf).contains(&marker) && !matches!(marker, 0xc4 | 0xc8 | 0xcc);
        if is_sof && segment_len >= 7 {
            let height = u16::from_be_bytes([jpeg[pos + 3], jpeg[pos + 4]]) as u32;
            let width = u16::from_be_bytes([jpeg[pos + 5], jpeg[pos + 6]]) as u32;
            return (width > 0 && height > 0).then_some((width, height));
        }
        pos += segment_len;
    }
    None
}

pub fn make_synthetic_jpeg(
    width: u16,
    height: u16,
    quality: u8,
    frame_seq: u64,
) -> Result<Vec<u8>> {
    let width = width.max(16);
    let height = height.max(16);
    let mut rgb = vec![0u8; width as usize * height as usize * 3];
    for y in 0..height as usize {
        for x in 0..width as usize {
            let idx = (y * width as usize + x) * 3;
            rgb[idx] = ((x + frame_seq as usize * 3) % 256) as u8;
            rgb[idx + 1] = ((y * 2 + frame_seq as usize) % 256) as u8;
            rgb[idx + 2] = ((x + y + frame_seq as usize * 7) % 256) as u8;
        }
    }
    let mut jpeg = Vec::new();
    jpeg_encoder::Encoder::new(&mut jpeg, quality.clamp(1, 100)).encode(
        &rgb,
        width,
        height,
        jpeg_encoder::ColorType::Rgb,
    )?;
    Ok(jpeg)
}

fn unix_ms_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

// ---------- worker process mode ----------

#[cfg(windows)]
pub async fn run_screen_worker(pipe_name: String) -> Result<()> {
    use tokio::net::windows::named_pipe::ClientOptions;

    tracing::info!(pipe = %pipe_name, "screen worker starting");
    let mut pipe = None;
    let started = Instant::now();
    while started.elapsed() < WORKER_CONNECT_TIMEOUT {
        match ClientOptions::new().open(&pipe_name) {
            Ok(client) => {
                pipe = Some(client);
                break;
            }
            Err(error) if error.raw_os_error() == Some(231) => {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Err(error) => return Err(error).context("open screen pipe"),
        }
    }
    let pipe = pipe.ok_or_else(|| anyhow!("timed out connecting to screen pipe"))?;
    let (mut reader, mut writer) = tokio::io::split(pipe);
    let (control_tx, mut control_rx) = mpsc::channel::<PipeControlMessage>(16);
    let control_reader = tokio::spawn(async move {
        loop {
            match read_pipe_payload(&mut reader).await {
                Ok(Some(payload)) => match PipeControlMessage::decode(&payload) {
                    Ok(message) => {
                        if control_tx.send(message).await.is_err() {
                            break;
                        }
                    }
                    Err(error) => {
                        tracing::warn!(%error, "invalid control payload in screen worker");
                    }
                },
                Ok(None) => break,
                Err(error) => {
                    tracing::debug!(%error, "screen worker pipe read ended");
                    break;
                }
            }
        }
    });

    let startup = WorkerPipeMessage::encode_diagnostic("screen worker connected");
    if write_pipe_payload(&mut writer, &startup).await.is_err() {
        control_reader.abort();
        anyhow::bail!("failed to write startup diagnostic to pipe");
    }

    let mut params = ScreenParams::new(10, 60, 0.5, false);
    let mut streaming = false;
    let mut frame_seq = 0u64;
    let mut last_frame = Instant::now()
        .checked_sub(Duration::from_secs(1))
        .unwrap_or_else(Instant::now);
    let mut tick = tokio::time::interval(Duration::from_millis(20));
    loop {
        tokio::select! {
            control = control_rx.recv() => {
                let Some(control) = control else {
                    tracing::info!("screen pipe closed; worker exiting");
                    break;
                };
                match control {
                    PipeControlMessage::Params(next) => {
                        params = next;
                        streaming = true;
                        tracing::info!(fps = params.fps, quality = params.quality, scale = params.scale, control = params.control, "screen worker parameters updated");
                    }
                    PipeControlMessage::Input(_) => {
                        // Реальный SendInput появляется в итерации 4. Контракт пайпа
                        // уже разбирается здесь, чтобы служба могла использовать его без переделки.
                    }
                    PipeControlMessage::Stop => {
                        tracing::info!("screen worker received stop");
                        break;
                    }
                }
            }
            _ = tick.tick() => {
                if !streaming {
                    continue;
                }
                let interval = Duration::from_secs_f64(1.0 / params.fps.max(1) as f64);
                if last_frame.elapsed() < interval {
                    continue;
                }
                last_frame = Instant::now();
                frame_seq = frame_seq.saturating_add(1);
                let captured_ms = unix_ms_now();
                let width = (640.0 * params.scale).round().max(64.0) as u16;
                let height = (360.0 * params.scale).round().max(36.0) as u16;
                let jpeg = match make_synthetic_jpeg(width, height, params.quality as u8, frame_seq) {
                    Ok(jpeg) => jpeg,
                    Err(error) => {
                        let diagnostic = WorkerPipeMessage::encode_diagnostic(&format!("synthetic jpeg encode failed: {error}"));
                        let _ = write_pipe_payload(&mut writer, &diagnostic).await;
                        break;
                    }
                };
                let payload = WorkerPipeMessage::encode_frame(captured_ms, &jpeg);
                if let Err(error) = write_pipe_payload(&mut writer, &payload).await {
                    tracing::debug!(%error, "screen worker pipe write failed; exiting");
                    break;
                }
            }
        }
    }
    control_reader.abort();
    Ok(())
}

#[cfg(not(windows))]
pub async fn run_screen_worker(_pipe_name: String) -> Result<()> {
    anyhow::bail!("screen worker is supported only on Windows")
}

// ---------- service-side supervisor ----------

enum ScreenCommand {
    Start(ScreenParams),
    Update {
        fps: u32,
        quality: u32,
        scale: f32,
    },
    Input(RemoteInputEvent),
    Stop {
        reason: String,
        notify_agent: bool,
        ack: Option<oneshot::Sender<()>>,
    },
}

#[derive(Clone)]
pub struct ScreenManager {
    commands: mpsc::Sender<ScreenCommand>,
}

impl ScreenManager {
    pub fn spawn(outbound: mpsc::Sender<String>) -> Self {
        let (commands, rx) = mpsc::channel(32);
        tokio::spawn(supervisor_loop(outbound, rx));
        Self { commands }
    }

    pub async fn start(&self, fps: u32, quality: u32, scale: f32, control: bool) {
        let _ = self
            .commands
            .send(ScreenCommand::Start(ScreenParams::new(
                fps, quality, scale, control,
            )))
            .await;
    }

    pub async fn update(&self, fps: u32, quality: u32, scale: f32) {
        let _ = self
            .commands
            .send(ScreenCommand::Update {
                fps,
                quality,
                scale,
            })
            .await;
    }

    pub async fn input(&self, input: RemoteInputEvent) {
        // Input по природе lossy так же, как кадры: движения мыши нельзя
        // накапливать в очередь, иначе оператор управляет прошлым. Потому
        // переполнение command-channel просто отбрасывает событие.
        let _ = self.commands.try_send(ScreenCommand::Input(input));
    }

    pub async fn stop(&self, reason: &str, notify_agent: bool) {
        let (ack, wait) = oneshot::channel();
        let _ = self
            .commands
            .send(ScreenCommand::Stop {
                reason: reason.to_string(),
                notify_agent,
                ack: Some(ack),
            })
            .await;
        let _ = tokio::time::timeout(Duration::from_secs(2), wait).await;
    }
}

enum WorkerEvent {
    Frame(WorkerFrame),
    Diagnostic(String),
    Closed,
}

struct ActiveWorker {
    params: ScreenParams,
    session_id: u32,
    control_tx: mpsc::Sender<Vec<u8>>,
    reader_task: tokio::task::JoinHandle<()>,
    writer_task: tokio::task::JoinHandle<()>,
    process: WindowsChildProcess,
    spawned_at: Instant,
}

struct WorkerBundle {
    worker: ActiveWorker,
    events: mpsc::Receiver<WorkerEvent>,
}

async fn supervisor_loop(
    outbound: mpsc::Sender<String>,
    mut commands: mpsc::Receiver<ScreenCommand>,
) {
    let mut desired: Option<ScreenParams> = None;
    let mut active: Option<ActiveWorker> = None;
    let mut events: Option<mpsc::Receiver<WorkerEvent>> = None;
    let mut consecutive_failures = 0u32;
    let mut next_restart_at: Option<Instant> = None;
    let mut next_frame_seq = 0u64;
    let mut tick = tokio::time::interval(SUPERVISOR_TICK);
    tick.tick().await;

    loop {
        tokio::select! {
            command = commands.recv() => {
                let Some(command) = command else {
                    cleanup_active(&mut active, &mut events, "command channel closed", true).await;
                    break;
                };
                match command {
                    ScreenCommand::Start(params) => {
                        desired = Some(params);
                        consecutive_failures = 0;
                        next_restart_at = None;
                        next_frame_seq = 0;
                        cleanup_active(&mut active, &mut events, "screen stream restarted", true).await;
                        match spawn_worker(params).await {
                            Ok(bundle) => {
                                events = Some(bundle.events);
                                active = Some(bundle.worker);
                            }
                            Err(error) => {
                                if handle_spawn_failure(&outbound, &mut desired, &mut consecutive_failures, &mut next_restart_at, error).await {
                                    continue;
                                }
                            }
                        }
                    }
                    ScreenCommand::Update { fps, quality, scale } => {
                        if let Some(params) = desired.as_mut() {
                            params.update(fps, quality, scale);
                            if let Some(worker) = active.as_mut() {
                                worker.params = *params;
                                let payload = PipeControlMessage::Params(*params).encode();
                                if worker.control_tx.try_send(payload).is_err() {
                                    tracing::warn!("screen params update dropped because worker control queue is full");
                                }
                            }
                        }
                    }
                    ScreenCommand::Input(input) => {
                        if let Some(worker) = active.as_ref() {
                            if worker.params.control {
                                let payload = PipeControlMessage::Input(input).encode();
                                if worker.control_tx.try_send(payload).is_err() {
                                    tracing::debug!("screen input dropped because worker control queue is full");
                                }
                            }
                        }
                    }
                    ScreenCommand::Stop { reason, notify_agent, ack } => {
                        desired = None;
                        next_restart_at = None;
                        cleanup_active(&mut active, &mut events, &reason, true).await;
                        if notify_agent {
                            send_reliable(&outbound, &Message::ScreenStopped { reason }).await;
                        }
                        if let Some(ack) = ack {
                            let _ = ack.send(());
                        }
                    }
                }
            }
            event = async {
                match events.as_mut() {
                    Some(rx) => rx.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                match event {
                    Some(WorkerEvent::Frame(frame)) => {
                        if active.is_some() {
                            handle_worker_frame(&outbound, &mut next_frame_seq, frame);
                        }
                    }
                    Some(WorkerEvent::Diagnostic(text)) => {
                        let text: String = text.chars().take(4096).collect();
                        tracing::info!(target: "screen_worker", "{text}");
                    }
                    Some(WorkerEvent::Closed) | None => {
                        if active.is_some() {
                            restart_after_failure(
                                &outbound,
                                &mut desired,
                                &mut active,
                                &mut events,
                                &mut consecutive_failures,
                                &mut next_restart_at,
                                "worker pipe closed",
                                true,
                            ).await;
                        }
                    }
                }
            }
            _ = tick.tick() => {
                if let Some(worker) = active.as_ref() {
                    // Воркер, проживший минуту, считается здоровым: счётчик
                    // consecutive failures обнуляется, иначе пять редких падений
                    // за несколько дней ошибочно склеивались бы в «подряд».
                    if consecutive_failures > 0
                        && worker.spawned_at.elapsed() >= Duration::from_secs(60)
                    {
                        consecutive_failures = 0;
                    }
                    if worker.process.has_exited() {
                        restart_after_failure(
                            &outbound,
                            &mut desired,
                            &mut active,
                            &mut events,
                            &mut consecutive_failures,
                            &mut next_restart_at,
                            "worker process exited",
                            true,
                        ).await;
                        continue;
                    }
                    let current_session = active_console_session_id();
                    if current_session != Some(worker.session_id) {
                        // Смена пользователя — не падение воркера, поэтому не считается
                        // в consecutive failures; rate-limit перезапуска при этом сохраняется.
                        restart_after_failure(
                            &outbound,
                            &mut desired,
                            &mut active,
                            &mut events,
                            &mut consecutive_failures,
                            &mut next_restart_at,
                            "console session changed",
                            false,
                        ).await;
                        continue;
                    }
                }
                if active.is_none()
                    && desired.is_some()
                    && next_restart_at.is_some_and(|at| Instant::now() >= at)
                {
                    next_restart_at = None;
                    let params = desired.unwrap();
                    match spawn_worker(params).await {
                        Ok(bundle) => {
                            events = Some(bundle.events);
                            active = Some(bundle.worker);
                        }
                        Err(error) => {
                            let _ = handle_spawn_failure(&outbound, &mut desired, &mut consecutive_failures, &mut next_restart_at, error).await;
                        }
                    }
                }
            }
        }
    }
}

async fn handle_spawn_failure(
    outbound: &mpsc::Sender<String>,
    desired: &mut Option<ScreenParams>,
    consecutive_failures: &mut u32,
    next_restart_at: &mut Option<Instant>,
    error: anyhow::Error,
) -> bool {
    tracing::warn!(%error, "failed to start screen worker");
    if error.to_string().contains(NO_ACTIVE_SESSION_ERROR) {
        *desired = None;
        *consecutive_failures = 0;
        send_reliable(
            outbound,
            &Message::ScreenError {
                message: NO_ACTIVE_SESSION_ERROR.into(),
            },
        )
        .await;
        return true;
    }
    *consecutive_failures += 1;
    if *consecutive_failures >= WORKER_MAX_CONSECUTIVE_FAILURES {
        *desired = None;
        send_reliable(
            outbound,
            &Message::ScreenError {
                message: format!(
                    "screen worker failed {WORKER_MAX_CONSECUTIVE_FAILURES} times in a row: {error}"
                ),
            },
        )
        .await;
    } else {
        *next_restart_at = Some(Instant::now() + WORKER_RESTART_MIN_DELAY);
    }
    false
}

#[allow(clippy::too_many_arguments)]
async fn restart_after_failure(
    outbound: &mpsc::Sender<String>,
    desired: &mut Option<ScreenParams>,
    active: &mut Option<ActiveWorker>,
    events: &mut Option<mpsc::Receiver<WorkerEvent>>,
    consecutive_failures: &mut u32,
    next_restart_at: &mut Option<Instant>,
    reason: &str,
    count_failure: bool,
) {
    tracing::warn!(reason, "screen worker stopped unexpectedly");
    cleanup_active(active, events, reason, false).await;
    if desired.is_none() {
        return;
    }
    if count_failure {
        *consecutive_failures += 1;
    }
    if *consecutive_failures >= WORKER_MAX_CONSECUTIVE_FAILURES {
        *desired = None;
        send_reliable(
            outbound,
            &Message::ScreenError {
                message: format!(
                    "screen worker failed {WORKER_MAX_CONSECUTIVE_FAILURES} times in a row: {reason}"
                ),
            },
        )
        .await;
    } else {
        *next_restart_at = Some(Instant::now() + WORKER_RESTART_MIN_DELAY);
    }
}

async fn cleanup_active(
    active: &mut Option<ActiveWorker>,
    events: &mut Option<mpsc::Receiver<WorkerEvent>>,
    reason: &str,
    graceful: bool,
) {
    let Some(worker) = active.take() else {
        events.take();
        return;
    };
    if graceful {
        let _ = worker
            .control_tx
            .try_send(PipeControlMessage::Stop.encode());
    }
    // Закрытие control_tx не выбрасывает уже поставленный stop-пакет. Дальше
    // короткое окно завершения: reader-task продолжает читать кадры, а мы ещё и
    // освобождаем event-channel, чтобы воркер не остался заблокированным записью
    // в полный пайп и смог прочитать stop.
    drop(worker.control_tx);
    if graceful {
        for _ in 0..13 {
            if let Some(rx) = events.as_mut() {
                while rx.try_recv().is_ok() {}
            }
            if worker.process.has_exited() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
    worker.reader_task.abort();
    worker.writer_task.abort();
    if !worker.process.has_exited() {
        tracing::debug!(reason, "terminating unresponsive screen worker process");
        worker.process.terminate();
    }
    events.take();
}

async fn send_reliable(outbound: &mpsc::Sender<String>, message: &Message) {
    if let Ok(encoded) = message.encode() {
        let _ = outbound.send(encoded).await;
    }
}

fn handle_worker_frame(
    outbound: &mpsc::Sender<String>,
    next_frame_seq: &mut u64,
    frame: WorkerFrame,
) {
    if frame.jpeg.len() > crate::screen::MAX_PIPE_PAYLOAD_BYTES {
        tracing::warn!(bytes = frame.jpeg.len(), "oversized worker jpeg dropped");
        return;
    }
    let Some((width, height)) = jpeg_dimensions(&frame.jpeg) else {
        tracing::warn!("worker jpeg without valid SOF dimensions dropped");
        return;
    };
    let jpeg_base64 = BASE64.encode(frame.jpeg);
    if jpeg_base64.len() > MAX_SCREEN_FRAME_BASE64_BYTES {
        tracing::warn!(
            bytes = jpeg_base64.len(),
            "oversized screen frame dropped before network send"
        );
        return;
    }
    *next_frame_seq = next_frame_seq.saturating_add(1);
    let message = Message::ScreenFrame {
        frame_seq: *next_frame_seq,
        width,
        height,
        jpeg_base64,
        captured_ms: frame.captured_ms,
    };
    if !crate::net::try_send_lossy_message(outbound, &message) {
        // Lossy по дизайну: старый кадр уступает heartbeat/консоли/результатам задач.
        tracing::trace!("screen frame dropped because agent outbound queue is busy");
    }
}

async fn spawn_worker(params: ScreenParams) -> Result<WorkerBundle> {
    #[cfg(not(windows))]
    {
        let _ = params;
        anyhow::bail!("screen streaming is supported only on Windows")
    }
    #[cfg(windows)]
    {
        spawn_worker_windows(params).await
    }
}

#[cfg(windows)]
async fn spawn_worker_windows(params: ScreenParams) -> Result<WorkerBundle> {
    use tokio::net::windows::named_pipe::{PipeMode, ServerOptions};

    let session = active_console_session_id().context(NO_ACTIVE_SESSION_ERROR)?;
    let launch = prepare_session_launch(session)?;
    let pipe_name = format!("{}{}", PIPE_NAME_PREFIX, uuid::Uuid::new_v4().simple());
    let sddl = pipe_sddl(&launch.user_sid);
    let pipe = create_pipe_with_sddl::<ServerOptions>(&pipe_name, &sddl, |options| {
        options
            .pipe_mode(PipeMode::Byte)
            .reject_remote_clients(true)
            .max_instances(1)
    })?;
    let process = launch_process_as_user(&launch, &pipe_name)?;
    let connect = tokio::time::timeout(WORKER_CONNECT_TIMEOUT, pipe.connect()).await;
    let pipe = match connect {
        Ok(Ok(())) => pipe,
        Ok(Err(error)) => {
            process.terminate();
            return Err(error).context("screen worker pipe connect failed");
        }
        Err(_) => {
            process.terminate();
            anyhow::bail!("screen worker did not connect to pipe within 5 seconds");
        }
    };

    let (reader, writer) = tokio::io::split(pipe);
    let (event_tx, event_rx) = mpsc::channel(16);
    let reader_task = tokio::spawn(async move {
        worker_pipe_reader(reader, event_tx).await;
    });
    let (control_tx, control_rx) = mpsc::channel(16);
    let writer_task = tokio::spawn(async move {
        worker_pipe_writer(writer, control_rx).await;
    });
    if let Err(error) = control_tx
        .send(PipeControlMessage::Params(params).encode())
        .await
    {
        reader_task.abort();
        writer_task.abort();
        process.terminate();
        return Err(error).context("failed to send initial screen params");
    }

    Ok(WorkerBundle {
        worker: ActiveWorker {
            params,
            session_id: session,
            control_tx,
            reader_task,
            writer_task,
            process,
            spawned_at: Instant::now(),
        },
        events: event_rx,
    })
}

async fn worker_pipe_reader<R>(mut reader: R, events: mpsc::Sender<WorkerEvent>)
where
    R: AsyncRead + Unpin,
{
    loop {
        match read_pipe_payload(&mut reader).await {
            Ok(Some(payload)) => match WorkerPipeMessage::decode(&payload) {
                Ok(WorkerPipeMessage::Frame(frame)) => {
                    if events.send(WorkerEvent::Frame(frame)).await.is_err() {
                        return;
                    }
                }
                Ok(WorkerPipeMessage::Diagnostic(text)) => {
                    if events.send(WorkerEvent::Diagnostic(text)).await.is_err() {
                        return;
                    }
                }
                Err(error) => {
                    let text = format!("invalid worker pipe payload: {error}");
                    let _ = events.send(WorkerEvent::Diagnostic(text)).await;
                }
            },
            Ok(None) => {
                let _ = events.send(WorkerEvent::Closed).await;
                return;
            }
            Err(error) => {
                let _ = events
                    .send(WorkerEvent::Diagnostic(format!(
                        "worker pipe read error: {error}"
                    )))
                    .await;
                let _ = events.send(WorkerEvent::Closed).await;
                return;
            }
        }
    }
}

async fn worker_pipe_writer<W>(mut writer: W, mut control_rx: mpsc::Receiver<Vec<u8>>)
where
    W: AsyncWrite + Unpin,
{
    while let Some(payload) = control_rx.recv().await {
        if write_pipe_payload(&mut writer, &payload).await.is_err() {
            return;
        }
    }
}

// ---------- Windows session/process/pipe implementation ----------

#[cfg(windows)]
fn active_console_session_id() -> Option<u32> {
    let session_id =
        unsafe { windows_sys::Win32::System::RemoteDesktop::WTSGetActiveConsoleSessionId() };
    (session_id != u32::MAX && session_id != 0).then_some(session_id)
}

#[cfg(not(windows))]
fn active_console_session_id() -> Option<u32> {
    None
}

#[cfg(not(windows))]
struct WindowsChildProcess;

#[cfg(not(windows))]
impl WindowsChildProcess {
    fn has_exited(&self) -> bool {
        true
    }

    fn terminate(&self) {}
}

#[cfg(windows)]
struct HandleGuard(windows_sys::Win32::Foundation::HANDLE);

#[cfg(windows)]
impl Drop for HandleGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                windows_sys::Win32::Foundation::CloseHandle(self.0);
            }
        }
    }
}

#[cfg(windows)]
unsafe impl Send for HandleGuard {}

#[cfg(windows)]
pub struct WindowsChildProcess {
    handle: windows_sys::Win32::Foundation::HANDLE,
    pid: u32,
}

#[cfg(windows)]
unsafe impl Send for WindowsChildProcess {}

#[cfg(windows)]
impl Drop for WindowsChildProcess {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe {
                windows_sys::Win32::Foundation::CloseHandle(self.handle);
            }
        }
    }
}

#[cfg(windows)]
impl WindowsChildProcess {
    fn has_exited(&self) -> bool {
        unsafe {
            let mut exit_code = 0u32;
            if windows_sys::Win32::System::Threading::GetExitCodeProcess(
                self.handle,
                &mut exit_code,
            ) == 0
            {
                return true;
            }
            exit_code != windows_sys::Win32::Foundation::STILL_ACTIVE as u32
        }
    }

    fn terminate(&self) {
        unsafe {
            windows_sys::Win32::System::Threading::TerminateProcess(self.handle, 1);
        }
    }

    #[allow(dead_code)]
    pub fn pid(&self) -> u32 {
        self.pid
    }
}

#[cfg(windows)]
struct SessionLaunch {
    session_id: u32,
    user_sid: String,
    primary_token: HandleGuard,
}

#[cfg(windows)]
fn wide_null(text: &str) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    std::ffi::OsStr::new(text)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

#[cfg(windows)]
fn last_error(context: &str) -> anyhow::Error {
    anyhow!("{context}: {}", std::io::Error::last_os_error())
}

#[cfg(windows)]
fn token_user_sid(token: windows_sys::Win32::Foundation::HANDLE) -> Result<String> {
    use windows_sys::Win32::Security::{GetTokenInformation, TokenUser, TOKEN_USER};
    unsafe {
        let mut needed = 0u32;
        let _ = GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed);
        if needed == 0 {
            return Err(last_error("GetTokenInformation size query"));
        }
        let mut buffer = vec![0u8; needed as usize];
        if GetTokenInformation(
            token,
            TokenUser,
            buffer.as_mut_ptr().cast(),
            needed,
            &mut needed,
        ) == 0
        {
            return Err(last_error("GetTokenInformation(TokenUser)"));
        }
        let token_user = std::ptr::read_unaligned(buffer.as_ptr() as *const TOKEN_USER);
        sid_to_string(token_user.User.Sid)
    }
}

#[cfg(windows)]
fn sid_to_string(sid: windows_sys::Win32::Security::PSID) -> Result<String> {
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    unsafe {
        let mut text = std::ptr::null_mut::<u16>();
        if ConvertSidToStringSidW(sid, &mut text) == 0 {
            return Err(last_error("ConvertSidToStringSidW"));
        }
        let mut len = 0usize;
        while *text.add(len) != 0 {
            len += 1;
        }
        let value = String::from_utf16(std::slice::from_raw_parts(text, len))
            .context("user SID is not valid UTF-16");
        windows_sys::Win32::Foundation::LocalFree(text.cast());
        value
    }
}

#[cfg(windows)]
fn prepare_session_launch(session_id: u32) -> Result<SessionLaunch> {
    use windows_sys::Win32::Security::{
        DuplicateTokenEx, SecurityImpersonation, TokenPrimary, TOKEN_ALL_ACCESS,
    };
    use windows_sys::Win32::System::RemoteDesktop::WTSQueryUserToken;
    unsafe {
        let mut user_token = std::ptr::null_mut();
        if WTSQueryUserToken(session_id, &mut user_token) == 0 {
            let error = std::io::Error::last_os_error();
            // ERROR_NO_TOKEN (1008): консольная сессия есть, но интерактивный
            // пользователь уже вышел или ещё не вошёл. Это штатное отсутствие
            // пользовательской сессии, а не повод пять раз перезапускать воркер.
            if error.raw_os_error() == Some(1008) {
                anyhow::bail!(NO_ACTIVE_SESSION_ERROR);
            }
            return Err(error).context("WTSQueryUserToken");
        }
        let user_token = HandleGuard(user_token);
        let user_sid = token_user_sid(user_token.0)?;
        let mut primary = std::ptr::null_mut();
        if DuplicateTokenEx(
            user_token.0,
            TOKEN_ALL_ACCESS,
            std::ptr::null(),
            SecurityImpersonation,
            TokenPrimary,
            &mut primary,
        ) == 0
        {
            return Err(last_error("DuplicateTokenEx"));
        }
        Ok(SessionLaunch {
            session_id,
            user_sid,
            primary_token: HandleGuard(primary),
        })
    }
}

pub fn pipe_sddl(user_sid: &str) -> String {
    // FA только SYSTEM/Administrators; пользователь сессии получает лишь чтение+запись.
    // Без этой явной ACE пользовательский воркер не может писать в пайп, созданный службой.
    format!("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;GRGW;;;{user_sid})")
}

#[cfg(windows)]
fn create_pipe_with_sddl<O>(
    pipe_name: &str,
    sddl: &str,
    configure: impl FnOnce(&mut O) -> &mut O,
) -> Result<O::Output>
where
    O: PipeServerOptionsExt,
{
    use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
    use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
    unsafe {
        let sddl_wide = wide_null(sddl);
        let mut descriptor = std::ptr::null_mut();
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl_wide.as_ptr(),
            1,
            &mut descriptor,
            std::ptr::null_mut(),
        ) == 0
        {
            return Err(last_error(
                "ConvertStringSecurityDescriptorToSecurityDescriptorW",
            ));
        }
        let mut attrs = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor,
            bInheritHandle: 0,
        };
        let mut options = O::new_options();
        let _ = configure(&mut options);
        let result = options.create_with_attrs(pipe_name, &mut attrs as *mut _ as *mut _);
        windows_sys::Win32::Foundation::LocalFree(descriptor.cast());
        result
    }
}

#[cfg(windows)]
trait PipeServerOptionsExt {
    type Output;
    fn new_options() -> Self;
    unsafe fn create_with_attrs(
        &mut self,
        pipe_name: &str,
        attrs: *mut std::ffi::c_void,
    ) -> Result<Self::Output>;
}

#[cfg(windows)]
impl PipeServerOptionsExt for tokio::net::windows::named_pipe::ServerOptions {
    type Output = tokio::net::windows::named_pipe::NamedPipeServer;

    fn new_options() -> Self {
        tokio::net::windows::named_pipe::ServerOptions::new()
    }

    unsafe fn create_with_attrs(
        &mut self,
        pipe_name: &str,
        attrs: *mut std::ffi::c_void,
    ) -> Result<Self::Output> {
        self.create_with_security_attributes_raw(pipe_name, attrs)
            .with_context(|| format!("create named pipe {pipe_name}"))
    }
}

#[cfg(windows)]
fn quote_command_arg(arg: &str) -> String {
    format!("\"{}\"", arg.replace('"', "\\\""))
}

#[cfg(windows)]
fn launch_process_as_user(launch: &SessionLaunch, pipe_name: &str) -> Result<WindowsChildProcess> {
    use windows_sys::Win32::System::Environment::{
        CreateEnvironmentBlock, DestroyEnvironmentBlock,
    };
    use windows_sys::Win32::System::Threading::{
        CreateProcessAsUserW, CREATE_NO_WINDOW, CREATE_UNICODE_ENVIRONMENT, PROCESS_INFORMATION,
        STARTUPINFOW,
    };
    unsafe {
        let exe = std::env::current_exe().context("current exe path")?;
        let exe_text = exe.to_string_lossy();
        let command = format!(
            "{} --screen-worker --pipe {}",
            quote_command_arg(&exe_text),
            quote_command_arg(pipe_name)
        );
        let mut command_wide = wide_null(&command);
        let mut desktop_wide = wide_null("winsta0\\default");
        let startup = STARTUPINFOW {
            cb: std::mem::size_of::<STARTUPINFOW>() as u32,
            lpDesktop: desktop_wide.as_mut_ptr(),
            ..Default::default()
        };

        let mut environment = std::ptr::null_mut();
        if CreateEnvironmentBlock(&mut environment, launch.primary_token.0, 0) == 0 {
            return Err(last_error("CreateEnvironmentBlock"));
        }
        let mut process_info = PROCESS_INFORMATION::default();
        let ok = CreateProcessAsUserW(
            launch.primary_token.0,
            std::ptr::null(),
            command_wide.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            0,
            CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT,
            environment,
            std::ptr::null(),
            &startup,
            &mut process_info,
        );
        DestroyEnvironmentBlock(environment);
        if ok == 0 {
            return Err(last_error("CreateProcessAsUserW"));
        }
        if !process_info.hThread.is_null() {
            windows_sys::Win32::Foundation::CloseHandle(process_info.hThread);
        }
        tracing::info!(
            pid = process_info.dwProcessId,
            session_id = launch.session_id,
            "screen worker process started"
        );
        Ok(WindowsChildProcess {
            handle: process_info.hProcess,
            pid: process_info.dwProcessId,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pipe_control_params_roundtrip() {
        let message = PipeControlMessage::Params(ScreenParams::new(100, 1, 2.0, true));
        let decoded = PipeControlMessage::decode(&message.encode()).unwrap();
        assert_eq!(
            decoded,
            PipeControlMessage::Params(ScreenParams {
                fps: 30,
                quality: 10,
                scale: 1.0,
                control: true
            })
        );
    }

    #[test]
    fn pipe_control_input_roundtrip_all_shapes() {
        let inputs = [
            RemoteInputEvent::MouseMove { x: 0.2, y: 0.4 },
            RemoteInputEvent::MouseButton {
                x: 0.2,
                y: 0.4,
                button: RemoteMouseButton::Right,
                pressed: true,
            },
            RemoteInputEvent::MouseWheel {
                x: 0.5,
                y: 0.5,
                delta_x: -120,
                delta_y: 240,
            },
            RemoteInputEvent::Key {
                scan_code: 30,
                vk_code: 65,
                pressed: false,
            },
            RemoteInputEvent::LockWorkstation,
            RemoteInputEvent::CtrlAltDelete,
            RemoteInputEvent::AltTab,
        ];
        for input in inputs {
            let message = PipeControlMessage::Input(input);
            let decoded = PipeControlMessage::decode(&message.encode()).unwrap();
            assert_eq!(decoded, message);
        }
    }

    #[tokio::test]
    async fn length_prefixed_payload_roundtrip_and_eof() {
        let (mut writer, mut reader) = tokio::io::duplex(1024);
        write_pipe_payload(&mut writer, b"abc").await.unwrap();
        drop(writer);
        assert_eq!(
            read_pipe_payload(&mut reader).await.unwrap(),
            Some(b"abc".to_vec())
        );
        assert_eq!(read_pipe_payload(&mut reader).await.unwrap(), None);
    }

    #[tokio::test]
    async fn oversized_length_is_rejected_before_allocation() {
        let (mut writer, mut reader) = tokio::io::duplex(64);
        writer
            .write_all(&((MAX_PIPE_PAYLOAD_BYTES as u32 + 1).to_le_bytes()))
            .await
            .unwrap();
        drop(writer);
        let error = read_pipe_payload(&mut reader).await.unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
    }

    #[test]
    fn synthetic_jpeg_has_sof_dimensions() {
        let jpeg = make_synthetic_jpeg(320, 180, 60, 1).unwrap();
        assert_eq!(jpeg_dimensions(&jpeg), Some((320, 180)));
    }

    #[test]
    fn worker_frame_roundtrip_preserves_capture_timestamp() {
        let jpeg = make_synthetic_jpeg(64, 64, 60, 2).unwrap();
        let payload = WorkerPipeMessage::encode_frame(123456, &jpeg);
        match WorkerPipeMessage::decode(&payload).unwrap() {
            WorkerPipeMessage::Frame(frame) => {
                assert_eq!(frame.captured_ms, 123456);
                assert_eq!(frame.jpeg, jpeg);
            }
            other => panic!("unexpected payload: {other:?}"),
        }
    }

    #[tokio::test]
    async fn network_frame_sequence_is_supervisor_owned_and_monotonic() {
        let (tx, mut rx) = mpsc::channel(8);
        let jpeg = make_synthetic_jpeg(64, 64, 60, 3).unwrap();
        let mut next_frame_seq = 0u64;
        for captured_ms in [10, 20] {
            handle_worker_frame(
                &tx,
                &mut next_frame_seq,
                WorkerFrame {
                    captured_ms,
                    jpeg: jpeg.clone(),
                },
            );
        }
        let first = Message::decode(&rx.recv().await.unwrap()).unwrap();
        let second = Message::decode(&rx.recv().await.unwrap()).unwrap();
        assert!(matches!(
            first,
            Message::ScreenFrame {
                frame_seq: 1,
                captured_ms: 10,
                width: 64,
                height: 64,
                ..
            }
        ));
        assert!(matches!(
            second,
            Message::ScreenFrame {
                frame_seq: 2,
                captured_ms: 20,
                ..
            }
        ));

        handle_worker_frame(
            &tx,
            &mut next_frame_seq,
            WorkerFrame {
                captured_ms: 30,
                jpeg: b"not-a-jpeg".to_vec(),
            },
        );
        assert_eq!(next_frame_seq, 2);
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn sddl_grants_user_only_read_write() {
        let sddl = pipe_sddl("S-1-5-21-1000");
        assert!(sddl.contains("(A;;GRGW;;;S-1-5-21-1000)"));
        assert!(sddl.contains("(A;;FA;;;SY)"));
        assert!(sddl.contains("(A;;FA;;;BA)"));
        assert!(!sddl.contains("(A;;FA;;;S-1-5-21-1000)"));
    }

    #[test]
    fn malformed_pipe_payloads_are_rejected_without_panics() {
        assert!(PipeControlMessage::decode(&[]).is_err());
        assert!(PipeControlMessage::decode(&[CONTROL_PARAMS, 1, 2]).is_err());
        assert!(PipeControlMessage::decode(&[CONTROL_INPUT]).is_err());
        assert!(PipeControlMessage::decode(&[CONTROL_INPUT, 99]).is_err());
        assert!(WorkerPipeMessage::decode(&[]).is_err());
        assert!(WorkerPipeMessage::decode(&[WORKER_FRAME_JPEG, 1]).is_err());
        assert!(WorkerPipeMessage::decode(&[0xff]).is_err());
    }

    #[test]
    fn restart_policy_constants_match_acceptance() {
        assert_eq!(WORKER_RESTART_MIN_DELAY, Duration::from_secs(5));
        assert_eq!(WORKER_MAX_CONSECUTIVE_FAILURES, 5);
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn length_prefixed_frames_pass_acl_named_pipe_both_ways() {
        use tokio::net::windows::named_pipe::{ClientOptions, PipeMode, ServerOptions};
        use windows_sys::Win32::Security::TOKEN_QUERY;
        use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

        let user_sid = unsafe {
            let mut token = std::ptr::null_mut();
            assert_ne!(
                OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token),
                0
            );
            let token = HandleGuard(token);
            token_user_sid(token.0).unwrap()
        };
        let pipe_name = format!("{}{}", PIPE_NAME_PREFIX, uuid::Uuid::new_v4().simple());
        let sddl = pipe_sddl(&user_sid);
        let mut server = create_pipe_with_sddl::<ServerOptions>(&pipe_name, &sddl, |options| {
            options
                .pipe_mode(PipeMode::Byte)
                .reject_remote_clients(true)
                .max_instances(1)
        })
        .unwrap();
        let mut client = ClientOptions::new().open(&pipe_name).unwrap();
        server.connect().await.unwrap();

        let frame = WorkerPipeMessage::encode_frame(777, b"jpeg-bytes");
        write_pipe_payload(&mut client, &frame).await.unwrap();
        let received = read_pipe_payload(&mut server).await.unwrap().unwrap();
        assert_eq!(
            WorkerPipeMessage::decode(&received).unwrap(),
            WorkerPipeMessage::Frame(WorkerFrame {
                captured_ms: 777,
                jpeg: b"jpeg-bytes".to_vec(),
            })
        );

        let control = PipeControlMessage::Params(ScreenParams::new(12, 70, 0.5, true)).encode();
        write_pipe_payload(&mut server, &control).await.unwrap();
        let received = read_pipe_payload(&mut client).await.unwrap().unwrap();
        assert!(matches!(
            PipeControlMessage::decode(&received).unwrap(),
            PipeControlMessage::Params(ScreenParams {
                fps: 12,
                quality: 70,
                control: true,
                ..
            })
        ));
    }
}
