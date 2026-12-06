//! Самоустанавливающийся комплект: сервер приклеивает к концу agent.exe
//! готовые agent.toml и server-cert.pem, после которых идёт фиксированный
//! хвост (длины + магия). PE-формат допускает overlay-данные после конца
//! секций, поэтому бинарник остаётся валидным исполняемым файлом.
//!
//! Формат хвоста (little-endian):
//!   [agent.exe bytes][toml bytes][cert bytes][toml_len u32][cert_len u32][magic 8]
//!
//! Все строки прогресса намеренно ASCII-only: консоль cmd в OEM-кодировке,
//! кириллица из UTF-8 бинарника превращается в кракозябры.

use std::path::Path;

pub const BUNDLE_MAGIC: &[u8; 8] = b"FCINST01";
const FOOTER_LEN: usize = 8 + 4 + 4;

pub struct Bundle {
    pub agent_toml: Vec<u8>,
    pub server_cert_pem: Vec<u8>,
}

/// Если к exe приклеен комплект — извлекает его. Иначе None (обычный агент).
pub fn extract_bundle(exe_path: &Path) -> Option<Bundle> {
    let bytes = std::fs::read(exe_path).ok()?;
    if bytes.len() < FOOTER_LEN || &bytes[bytes.len() - 8..] != BUNDLE_MAGIC {
        return None;
    }
    let lens_at = bytes.len() - 8 - 8;
    let toml_len = u32::from_le_bytes(bytes[lens_at..lens_at + 4].try_into().ok()?) as usize;
    let cert_len = u32::from_le_bytes(bytes[lens_at + 4..lens_at + 8].try_into().ok()?) as usize;
    let payload_end = lens_at;
    if toml_len.checked_add(cert_len)? > payload_end {
        return None;
    }
    let cert_start = payload_end - cert_len;
    let toml_start = cert_start.checked_sub(toml_len)?;
    Some(Bundle {
        agent_toml: bytes[toml_start..cert_start].to_vec(),
        server_cert_pem: bytes[cert_start..payload_end].to_vec(),
    })
}

/// Проверка прав администратора через `net session`: без зависимостей,
/// работает везде. Вывод не нужен, важен только код возврата.
pub fn is_elevated() -> bool {
    let mut command = std::process::Command::new("net");
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(CREATE_NO_WINDOW);
    }
    command
        .args(["session"])
        .output()
        .map(|output| output.status.success())
        .unwrap_or(false)
}

/// Перезапускает текущий exe с теми же аргументами через UAC (runas).
/// Возвращает true, если перезапуск удался и текущий процесс должен завершиться.
#[cfg(windows)]
pub fn relaunch_elevated() -> bool {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::UI::Shell::ShellExecuteW;

    let exe = match std::env::current_exe() {
        Ok(exe) => exe,
        Err(_) => return false,
    };
    let args: Vec<String> = std::env::args().skip(1).collect();
    let params = args.join(" ");
    let to_wide = |text: &str| -> Vec<u16> {
        std::ffi::OsStr::new(text)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    };
    let operation = to_wide("runas");
    let file = to_wide(&exe.to_string_lossy());
    let parameters = to_wide(&params);
    // ShellExecuteW с "runas" показывает стандартный UAC-диалог. Код > 32 — успех.
    let result = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            operation.as_ptr(),
            file.as_ptr(),
            parameters.as_ptr(),
            std::ptr::null(),
            1,
        )
    };
    result as usize > 32
}

#[cfg(not(windows))]
pub fn relaunch_elevated() -> bool {
    false
}

#[cfg(test)]
mod tests {
    #[test]
    fn roundtrip_bundle_extraction() {
        // Повторяем раскладку сервера: [exe bytes][toml][cert][toml_len][cert_len][magic].
        let fake_exe = b"MZ fake agent bytes";
        let toml = b"server = \"192.168.1.10:9000\"";
        let cert = b"-----BEGIN CERTIFICATE-----";
        let mut bytes = fake_exe.to_vec();
        bytes.extend_from_slice(toml);
        bytes.extend_from_slice(cert);
        bytes.extend_from_slice(&(toml.len() as u32).to_le_bytes());
        bytes.extend_from_slice(&(cert.len() as u32).to_le_bytes());
        bytes.extend_from_slice(super::BUNDLE_MAGIC);

        let dir = std::env::temp_dir().join(format!("fc-bundle-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let exe = dir.join("agent.exe");
        std::fs::write(&exe, &bytes).unwrap();

        let bundle = super::extract_bundle(&exe).expect("bundle must be detected");
        assert_eq!(bundle.agent_toml, toml);
        assert_eq!(bundle.server_cert_pem, cert);

        // Без магии — не комплект.
        std::fs::write(&exe, &bytes[..bytes.len() - 16]).unwrap();
        assert!(super::extract_bundle(&exe).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
