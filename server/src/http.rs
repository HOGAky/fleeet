//! Минимальный HTTP-сервер раздачи установщика агента по локальной сети.
//! Позволяет установить агента без флешки и без сетевых логинов: на целевом ПК
//! открывают браузером http://<server>:<port>, скачивают файлы и запускают
//! install.bat от имени администратора.
//!
//! Намеренно реализован на std::net в отдельном потоке, без зависимостей:
//! раздаётся пять статических маршрутов, нагрузка — единицы запросов.

use std::io::{Read, Write};
use std::net::TcpListener;

use crate::installer::InstallerShare;

/// Запускает раздачу в фоновом потоке. Возвращает порт, на котором слушаем,
/// или ошибку, если порт занят. Не паникует и не завершает процесс при сбоях
/// отдельных соединений.
pub fn spawn_installer_http(port: u16, share: InstallerShare) -> std::io::Result<u16> {
    let listener = TcpListener::bind(("0.0.0.0", port))?;
    let bound_port = listener.local_addr()?.port();
    std::thread::Builder::new()
        .name("installer-http".into())
        .spawn(move || {
            for stream in listener.incoming() {
                match stream {
                    Ok(stream) => {
                        let share = share.clone();
                        std::thread::spawn(move || {
                            if let Err(error) = handle_connection(stream, &share) {
                                tracing::debug!(%error, "installer http connection failed");
                            }
                        });
                    }
                    Err(error) => {
                        tracing::debug!(%error, "installer http accept failed");
                    }
                }
            }
        })?;
    Ok(bound_port)
}

fn handle_connection(
    mut stream: std::net::TcpStream,
    share: &InstallerShare,
) -> std::io::Result<()> {
    stream.set_read_timeout(Some(std::time::Duration::from_secs(10)))?;
    stream.set_write_timeout(Some(std::time::Duration::from_secs(60)))?;
    let mut buffer = [0u8; 4096];
    let read = stream.read(&mut buffer)?;
    if read == 0 {
        return Ok(());
    }
    let request = String::from_utf8_lossy(&buffer[..read]);
    let path = request
        .split_whitespace()
        .nth(1)
        .unwrap_or("/")
        .split('?')
        .next()
        .unwrap_or("/");

    // Index-страница отдаётся inline (браузер показывает), файлы — как attachment
    // с правильным именем: install.bat ищет остальные файлы рядом с собой,
    // поэтому имена при скачивании должны сохраняться.
    match path {
        "/" | "/index.html" => respond(
            &mut stream,
            200,
            "text/html; charset=utf-8",
            None,
            index_page().as_bytes(),
        ),
        "/install.exe" | "/agent.exe" | "/agent.toml" | "/server-cert.pem" | "/install.bat" => {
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
            if path == "/install.exe" {
                // Один самоустанавливающийся файл: двойной клик — и всё.
                return respond(
                    &mut stream,
                    200,
                    "application/octet-stream",
                    Some("fleetcontrol-setup.exe"),
                    &files.bundle_exe(),
                );
            }
            let filename = &path[1..];
            let body: &[u8] = match path {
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
        _ => respond(&mut stream, 404, "text/plain", None, b"not found".as_ref()),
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

fn index_page() -> String {
    // Страница на русском, но в UTF-8: браузеры с ней справляются, в отличие от cmd.
    r#"<!DOCTYPE html>
<html lang="ru">
<head><meta charset="utf-8"><title>FleetControl Agent Setup</title></head>
<body style="font-family:sans-serif;max-width:640px;margin:40px auto">
<h1>Установка агента FleetControl</h1>
<ol>
<li><a href="/install.exe" style="font-size:1.4em"><b>Скачать fleetcontrol-setup.exe</b></a></li>
<li>Запустите скачанный файл двойным кликом.</li>
<li>Подтвердите кнопкой «Да» в окне контроля учётных записей.</li>
<li>Дождитесь надписи об установке — компьютер появится в панели управления через несколько секунд.</li>
</ol>
<p>Один файл — всё включено. Если браузер предупредит о неизвестном издателе, выберите «Сохранить».</p>
<details><summary>Отдельные файлы (для ручной установки, не нужно обычно)</summary>
<ul>
<li><a href="/install.bat">install.bat</a></li>
<li><a href="/agent.exe">agent.exe</a></li>
<li><a href="/agent.toml">agent.toml</a></li>
<li><a href="/server-cert.pem">server-cert.pem</a></li>
</ul></details>
</body>
</html>"#
        .to_string()
}

#[cfg(test)]
mod tests {
    #[test]
    fn index_page_contains_all_files() {
        let page = super::index_page();
        for file in [
            "/install.bat",
            "/agent.exe",
            "/agent.toml",
            "/server-cert.pem",
        ] {
            assert!(page.contains(file), "index page must link {file}");
        }
    }
}
