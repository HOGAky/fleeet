//! Минимальный HTTP-сервер раздачи установщика агента по локальной сети.
//!
//! Модель безопасности: раздача ВЫКЛЮЧЕНА по умолчанию, включается администратором
//! вручную из UI на ограниченное время (авто-выключение через 15 минут). URL
//! содержит одноразовый токен, поэтому ключ и установщик доступны не всей сети,
//! а только тому, кому администратор показал ссылку. Одновременные подключения
//! ограничены — это не публичный веб-сервер.
//!
//! Намеренно реализован на std::net в отдельном потоке, без зависимостей:
//! раздаётся несколько статических маршрутов, нагрузка — единицы запросов.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use crate::installer::InstallerShare;

/// Максимум одновременных HTTP-подключений: установка — единичные запросы
/// с ученических ПК, всё сверху — сканеры/шум, их просто не обслуживаем.
const MAX_CONCURRENT_CONNECTIONS: usize = 16;

/// Запускает раздачу в фоновом потоке. Возвращает порт, на котором слушаем,
/// или ошибку, если порт занят. Сервер останавливается, когда `shutdown`
/// выставляется в true (в течение ~200 мс). URL-префикс `token` обязателен:
/// запросы без правильного токена получают 404, как будто сервера нет.
pub fn spawn_installer_http(
    port: u16,
    share: InstallerShare,
    token: String,
    shutdown: Arc<AtomicBool>,
) -> std::io::Result<u16> {
    let listener = TcpListener::bind(("0.0.0.0", port))?;
    listener.set_nonblocking(true)?;
    let bound_port = listener.local_addr()?.port();
    std::thread::Builder::new()
        .name("installer-http".into())
        .spawn(move || {
            let active = Arc::new(AtomicUsize::new(0));
            loop {
                if shutdown.load(Ordering::Relaxed) {
                    tracing::info!("installer http server stopped");
                    return;
                }
                match listener.accept() {
                    Ok((stream, _peer)) => {
                        if active.load(Ordering::Relaxed) >= MAX_CONCURRENT_CONNECTIONS {
                            // Лимит потоков: лишнее соединение закрывается сразу,
                            // thread-per-connection не превращается в DoS-вектор.
                            drop(stream);
                            continue;
                        }
                        let share = share.clone();
                        let token = token.clone();
                        let active = active.clone();
                        active.fetch_add(1, Ordering::Relaxed);
                        std::thread::spawn(move || {
                            struct Decrement(Arc<AtomicUsize>);
                            impl Drop for Decrement {
                                fn drop(&mut self) {
                                    self.0.fetch_sub(1, Ordering::Relaxed);
                                }
                            }
                            let _guard = Decrement(active);
                            if let Err(error) = handle_connection(stream, &share, &token) {
                                tracing::debug!(%error, "installer http connection failed");
                            }
                        });
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(200));
                    }
                    Err(error) => {
                        tracing::debug!(%error, "installer http accept failed");
                        std::thread::sleep(Duration::from_millis(200));
                    }
                }
            }
        })?;
    Ok(bound_port)
}

fn handle_connection(
    mut stream: std::net::TcpStream,
    share: &InstallerShare,
    token: &str,
) -> std::io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    stream.set_write_timeout(Some(Duration::from_secs(60)))?;
    let mut buffer = [0u8; 4096];
    let read = stream.read(&mut buffer)?;
    if read == 0 {
        return Ok(());
    }
    let request = String::from_utf8_lossy(&buffer[..read]);
    let raw_path = request
        .split_whitespace()
        .nth(1)
        .unwrap_or("/")
        .split('?')
        .next()
        .unwrap_or("/");

    // Токен в URL: /TOKEN/, /TOKEN/install.exe и т.д. Без правильного токена сервер
    // отвечает одинаковым 404 для всех путей, не подтверждая своё существование.
    let prefix = format!("/{token}");
    let bare = format!("{prefix}/");
    let path = if raw_path == prefix || raw_path == bare {
        "/"
    } else if let Some(rest) = raw_path.strip_prefix(&bare) {
        match rest {
            "install.exe" => "/install.exe",
            "agent.exe" => "/agent.exe",
            "agent.toml" => "/agent.toml",
            "server-cert.pem" => "/server-cert.pem",
            "install.bat" => "/install.bat",
            _ => {
                return respond(&mut stream, 404, "text/plain", None, b"not found".as_ref());
            }
        }
    } else {
        return respond(&mut stream, 404, "text/plain", None, b"not found".as_ref());
    };

    match path {
        "/" => respond(
            &mut stream,
            200,
            "text/html; charset=utf-8",
            None,
            index_page(token).as_bytes(),
        ),
        file_path => {
            let files = match share.build_files() {
                Some(files) => files,
                None => {
                    return respond(
                        &mut stream,
                        503,
                        "text/plain; charset=utf-8",
                        None,
                        b"agent binary is not embedded in this server".as_ref(),
                    );
                }
            };
            if file_path == "/install.exe" {
                // Один самоустанавливающийся файл: двойной клик — и всё.
                return respond(
                    &mut stream,
                    200,
                    "application/octet-stream",
                    Some("fleetcontrol-setup.exe"),
                    &files.bundle_exe(),
                );
            }
            let filename = &file_path[1..];
            let body: &[u8] = match file_path {
                "/agent.exe" => &files.agent_exe,
                "/agent.toml" => files.agent_toml.as_bytes(),
                "/server-cert.pem" => &files.server_cert_pem,
                _ => files.install_bat.as_bytes(),
            };
            respond(
                &mut stream,
                200,
                "application/octet-stream",
                Some(filename),
                body,
            )
        }
    }
}

fn respond(
    stream: &mut std::net::TcpStream,
    status: u16,
    content_type: &str,
    download_filename: Option<&str>,
    body: &[u8],
) -> std::io::Result<()> {
    let status_text = match status {
        200 => "OK",
        404 => "Not Found",
        _ => "Service Unavailable",
    };
    let disposition = download_filename
        .map(|name| format!("Content-Disposition: attachment; filename=\"{name}\"\r\n"))
        .unwrap_or_default();
    let header = format!(
        "HTTP/1.1 {status} {status_text}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n{disposition}Connection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(header.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()
}

fn index_page(token: &str) -> String {
    // Страница на русском, но в UTF-8: браузеры с ней справляются, в отличие от cmd.
    format!(
        r#"<!DOCTYPE html>
<html lang="ru">
<head><meta charset="utf-8"><title>FleetControl Agent Setup</title></head>
<body style="font-family:sans-serif;max-width:640px;margin:40px auto">
<h1>Установка агента FleetControl</h1>
<ol>
<li><a href="/{token}/install.exe" style="font-size:1.4em"><b>Скачать fleetcontrol-setup.exe</b></a></li>
<li>Запустите скачанный файл двойным кликом.</li>
<li>Подтвердите кнопкой «Да» в окне контроля учётных записей.</li>
<li>Дождитесь надписи об установке — компьютер появится в панели управления через несколько секунд.</li>
</ol>
<p>Один файл — всё включено. Если браузер предупредит о неизвестном издателе, выберите «Сохранить».</p>
<p>Эта страница временная: раздача автоматически выключится через 15 минут после включения.</p>
<details><summary>Отдельные файлы (для ручной установки, не нужно обычно)</summary>
<ul>
<li><a href="/{token}/install.bat">install.bat</a></li>
<li><a href="/{token}/agent.exe">agent.exe</a></li>
<li><a href="/{token}/agent.toml">agent.toml</a></li>
<li><a href="/{token}/server-cert.pem">server-cert.pem</a></li>
</ul></details>
</body>
</html>"#,
        token = token
    )
}

#[cfg(test)]
mod tests {
    #[test]
    fn index_page_contains_all_files_with_token() {
        let page = super::index_page("testtoken");
        for file in [
            "/testtoken/install.bat",
            "/testtoken/agent.exe",
            "/testtoken/agent.toml",
            "/testtoken/server-cert.pem",
        ] {
            assert!(page.contains(file), "index page must link {file}");
        }
    }

    #[test]
    fn index_page_has_no_unprefixed_links() {
        let page = super::index_page("testtoken");
        assert!(!page.contains("href=\"/install.exe\""));
    }
}
