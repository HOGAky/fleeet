use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Информация о найденном в сети хосте.
#[derive(Debug, Clone)]
pub struct DiscoveredHost {
    pub ip: Ipv4Addr,
    pub hostname: Option<String>,
    /// TCP 445 открыт — значит доступен SMB/ADMIN$, удалённая установка возможна.
    pub smb_open: bool,
    /// TCP 5985 открыт — WinRM.
    pub winrm_open: bool,
    /// Этот IP уже подключён как агент (совпадает с last_ip в реестре).
    pub is_agent: bool,
}

/// Общее состояние сканирования: UI читает, фоновая задача пишет.
#[derive(Debug, Default)]
pub struct ScanState {
    pub in_progress: bool,
    pub scanned: usize,
    pub total: usize,
    pub hosts: Vec<DiscoveredHost>,
    pub error: Option<String>,
}

pub type SharedScan = Arc<Mutex<ScanState>>;

impl ScanState {
    pub fn to_info(&self) -> fleetcontrol_shared::ScanProgressInfo {
        fleetcontrol_shared::ScanProgressInfo {
            in_progress: self.in_progress,
            scanned: self.scanned,
            total: self.total,
            hosts: self
                .hosts
                .iter()
                .map(|host| fleetcontrol_shared::DiscoveredHostInfo {
                    ip: host.ip.to_string(),
                    hostname: host.hostname.clone(),
                    smb_open: host.smb_open,
                    winrm_open: host.winrm_open,
                    is_agent: host.is_agent,
                })
                .collect(),
            error: self.error.clone(),
        }
    }
}

/// Определяет основной локальный IPv4 сервера через UDP-connect:
/// сам пакет никуда не уходит, просто ядро выбирает исходящий интерфейс.
pub fn primary_ipv4() -> Option<Ipv4Addr> {
    let socket = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    // Пробуем типичные адреса: даже в изолированной LAN маршрут до них есть почти всегда.
    for target in [
        "192.168.1.1:80",
        "192.168.0.1:80",
        "10.0.0.1:80",
        "8.8.8.8:80",
    ] {
        if socket.connect(target).is_ok() {
            if let Ok(SocketAddr::V4(addr)) = socket.local_addr() {
                let ip = *addr.ip();
                if !ip.is_loopback() && !ip.is_unspecified() && !ip.is_link_local() {
                    return Some(ip);
                }
            }
        }
    }
    None
}

/// Запускает сканирование подсети /24 в фоновых потоках.
/// `prefix` — первые три октета, например "192.168.1".
pub fn scan_subnet(
    state: SharedScan,
    prefix: String,
    agent_ips: Vec<Ipv4Addr>,
    on_update: Option<Arc<dyn Fn() + Send + Sync>>,
) {
    {
        let mut guard = match state.lock() {
            Ok(guard) => guard,
            Err(_) => return,
        };
        if guard.in_progress {
            return;
        }
        guard.in_progress = true;
        guard.scanned = 0;
        guard.total = 254;
        guard.hosts.clear();
        guard.error = None;
    }
    if let Some(cb) = &on_update {
        cb();
    }
    std::thread::spawn(move || {
        let counter = Arc::new(AtomicUsize::new(1));
        let scanned = Arc::new(AtomicUsize::new(0));
        let (tx, rx) = std::sync::mpsc::channel::<(Ipv4Addr, bool, bool)>();
        let mut workers = Vec::new();
        // 8 потоков: TCP-connect к закрытому порту в LAN отвечает RST почти мгновенно,
        // таймаут ограничивает только молчащие/выключенные хосты.
        for _ in 0..8 {
            let counter = counter.clone();
            let scanned = scanned.clone();
            let state = state.clone();
            let tx = tx.clone();
            let prefix = prefix.clone();
            let on_update = on_update.clone();
            workers.push(std::thread::spawn(move || loop {
                let last = counter.fetch_add(1, Ordering::Relaxed);
                if last > 254 {
                    break;
                }
                let ip: Ipv4Addr = match format!("{prefix}.{last}").parse() {
                    Ok(ip) => ip,
                    Err(_) => continue,
                };
                let smb = probe_tcp(ip, 445, Duration::from_millis(400));
                let winrm = probe_tcp(ip, 5985, Duration::from_millis(250));
                if smb || winrm {
                    let _ = tx.send((ip, smb, winrm));
                }
                let done = scanned.fetch_add(1, Ordering::Relaxed) + 1;
                if let Ok(mut guard) = state.lock() {
                    guard.scanned = done;
                }
                if done.is_multiple_of(16) {
                    if let Some(cb) = &on_update {
                        cb();
                    }
                }
            }));
        }
        drop(tx);
        for (ip, smb, winrm) in rx.iter() {
            let hostname = reverse_dns(ip);
            let is_agent = agent_ips.contains(&ip);
            let host = DiscoveredHost {
                ip,
                hostname,
                smb_open: smb,
                winrm_open: winrm,
                is_agent,
            };
            if let Ok(mut guard) = state.lock() {
                guard.hosts.push(host);
                guard.hosts.sort_by_key(|host| host.ip.octets());
            }
            if let Some(cb) = &on_update {
                cb();
            }
        }
        for worker in workers {
            worker.join().ok();
        }
        if let Ok(mut guard) = state.lock() {
            guard.in_progress = false;
            guard.scanned = 254;
        }
        if let Some(cb) = &on_update {
            cb();
        }
    });
}

fn probe_tcp(ip: Ipv4Addr, port: u16, timeout: Duration) -> bool {
    std::net::TcpStream::connect_timeout(&SocketAddr::new(IpAddr::V4(ip), port), timeout).is_ok()
}

fn reverse_dns(ip: Ipv4Addr) -> Option<String> {
    dns_lookup::lookup_addr(&IpAddr::V4(ip)).ok()
}
