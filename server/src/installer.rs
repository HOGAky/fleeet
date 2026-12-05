//! Самоустанавливающийся комплект агента: bat-файл, который при запуске от
//! администратора копирует бинарник, конфиг и сертификат, создаёт и запускает
//! службу. Используется и экспортом на флешку (UI), и HTTP-раздачей по сети.

use std::sync::{Arc, RwLock};

use crate::setup;

/// Установщик агента для ручного развёртывания: копирует файлы, создаёт и запускает службу.
/// Только ASCII: bat-файлы с кириллицей ломаются от кодировок. Самоповышение прав через PowerShell.
pub const INSTALLER_BAT: &str = r#"@echo off
rem FleetControl Agent installer - run as administrator (right click, Run as administrator)
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo Requesting administrator rights...
    powershell -Command "Start-Process '%~f0' -Verb RunAs"
    exit /b
)
echo Installing FleetControl Agent...
mkdir "C:\Program Files\FleetControl" 2>nul
mkdir "C:\ProgramData\FleetControl\files" 2>nul
mkdir "C:\ProgramData\FleetControl\logs" 2>nul
copy /y "%~dp0agent.exe" "C:\Program Files\FleetControl\agent.exe" >nul
copy /y "%~dp0agent.toml" "C:\ProgramData\FleetControl\agent.toml" >nul
copy /y "%~dp0server-cert.pem" "C:\ProgramData\FleetControl\server-cert.pem" >nul
sc stop FleetControlAgent >nul 2>&1
timeout /t 1 /nobreak >nul
sc delete FleetControlAgent >nul 2>&1
sc create FleetControlAgent binPath= "\"C:\Program Files\FleetControl\agent.exe\" --service --config \"C:\ProgramData\FleetControl\agent.toml\"" start= auto obj= LocalSystem
sc failure FleetControlAgent reset= 86400 actions= restart/60000/restart/60000/restart/60000 >nul
sc start FleetControlAgent >nul
echo.
echo Done. The PC should appear in the server GUI within a few seconds.
echo If not, check C:\ProgramData\FleetControl\logs\agent.log
pause
"#;

/// Магия хвоста комплекта — должна совпадать с agent::bundle::BUNDLE_MAGIC.
const BUNDLE_MAGIC: &[u8; 8] = b"FCINST01";

/// Готовый набор файлов установщика, собранный в памяти.
pub struct InstallerFiles {
    pub agent_exe: Vec<u8>,
    pub agent_toml: String,
    pub server_cert_pem: Vec<u8>,
    pub install_bat: &'static str,
}

impl InstallerFiles {
    /// Один самоустанавливающийся exe: бинарник агента с приклеенными в хвост
    /// конфигом и сертификатом. PE допускает overlay-данные, агент при запуске
    /// с --install распознаёт хвост и распаковывает всё сам.
    pub fn bundle_exe(&self) -> Vec<u8> {
        let toml = self.agent_toml.as_bytes();
        let cert = &self.server_cert_pem;
        let mut out = Vec::with_capacity(self.agent_exe.len() + toml.len() + cert.len() + 16);
        out.extend_from_slice(&self.agent_exe);
        out.extend_from_slice(toml);
        out.extend_from_slice(cert);
        out.extend_from_slice(&(toml.len() as u32).to_le_bytes());
        out.extend_from_slice(&(cert.len() as u32).to_le_bytes());
        out.extend_from_slice(BUNDLE_MAGIC);
        out
    }
}

/// Собирает комплект из встроенного/рядом лежащего agent.exe, адреса сервера,
/// текущего install key и сертификата сервера. `None`, если бинарник агента
/// недоступен или сертификат ещё не создан.
pub fn build_installer(
    server_address: &str,
    install_key: &str,
    cert_pem: &[u8],
) -> Option<InstallerFiles> {
    let agent_exe = setup::agent_binary_bytes()?;
    if cert_pem.is_empty() {
        return None;
    }
    Some(InstallerFiles {
        agent_exe,
        agent_toml: crate::deploy::render_agent_config_public(server_address, install_key),
        server_cert_pem: cert_pem.to_vec(),
        install_bat: INSTALLER_BAT,
    })
}

/// Контекст для HTTP-раздачи: всё неизменное читается один раз, install key —
/// свежим на каждый запрос (его можно ротировать в GUI).
#[derive(Clone)]
pub struct InstallerShare {
    pub server_address: String,
    pub install_key: Arc<RwLock<String>>,
    pub cert_pem: Arc<Vec<u8>>,
}

impl InstallerShare {
    pub fn build_files(&self) -> Option<InstallerFiles> {
        let key = self.install_key.read().ok()?.clone();
        build_installer(&self.server_address, &key, &self.cert_pem)
    }
}
