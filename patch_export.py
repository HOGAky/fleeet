path = r"D:\syscont\server\src\ui.rs"
src = open(path, encoding="utf-8").read()

# 1. кнопка экспорта после результатов деплоя — вставляем перед предупреждением об agent.exe
anchor = "        if !crate::setup::has_embedded_agent() && crate::setup::agent_binary_bytes().is_none() {"
assert src.count(anchor) == 1
block = '''        ui.separator();
        ui.heading("Установка вручную (флешка)");
        ui.label("Если сетевой вход не работает — выгрузите папку установщика, скопируйте на флешку и запустите install.bat на каждом ПК (правой кнопкой — «от имени администратора»). Пароли не нужны.");
        if ui.button("Экспортировать установщик в папку...").clicked() {
            self.export_installer();
        }
'''
src = src.replace(anchor, block + "\n" + anchor, 1)

# 2. метод export_installer перед start_deploy
anchor2 = "    fn start_deploy(&mut self) {"
assert src.count(anchor2) == 1
method = '''    /// Выгружает самодостаточную папку установки агента: agent.exe, готовый конфиг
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
        let cert_pem = self
            .config_path
            .parent()
            .map(|d| d.join("server-cert.pem"))
            .and_then(|p| std::fs::read(&p).ok())
            .or_else(|| {
                std::fs::read(std::path::Path::new(crate::setup::DATA_DIR).join("server-cert.pem"))
                    .ok()
            })
            .unwrap_or_default();

        let config_text = crate::deploy::render_agent_config_public(&server_address, &install_key);
        let writes = [
            ("agent.exe", agent_binary.as_slice()),
            ("agent.toml", config_text.as_bytes()),
            ("server-cert.pem", cert_pem.as_slice()),
            ("install.bat", INSTALLER_BAT.as_bytes()),
        ];
        for (name, content) in writes {
            if content.is_empty() {
                continue;
            }
            if let Err(error) = std::fs::write(target.join(name), content) {
                self.status_message = format!("Не удалось записать {name}: {error}");
                return;
            }
        }
        self.status_message = format!(
            "Установщик выгружен в {}. Скопируйте папку на флешку; на каждом ПК запустите install.bat от имени администратора.",
            target.display()
        );
    }

'''
src = src.replace(anchor2, method + anchor2, 1)

# 3. константа INSTALLER_BAT в конец файла
src += '''
/// Установщик агента для ручного развёртывания: копирует файлы, создаёт и запускает службу.
/// Только ASCII: bat-файлы с кириллицей ломаются от кодировок. Самоповышение прав через PowerShell.
const INSTALLER_BAT: &str = r#"@echo off
rem FleetControl Agent installer - run as administrator (right click, Run as administrator)
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo Requesting administrator rights...
    powershell -Command "Start-Process '%~f0' -Verb RunAs"
    exit /b
)
echo Installing FleetControl Agent...
mkdir "C:\\Program Files\\FleetControl" 2>nul
mkdir "C:\\ProgramData\\FleetControl\\files" 2>nul
mkdir "C:\\ProgramData\\FleetControl\\logs" 2>nul
copy /y "%~dp0agent.exe" "C:\\Program Files\\FleetControl\\agent.exe" >nul
copy /y "%~dp0agent.toml" "C:\\ProgramData\\FleetControl\\agent.toml" >nul
copy /y "%~dp0server-cert.pem" "C:\\ProgramData\\FleetControl\\server-cert.pem" >nul
icacls "C:\\ProgramData\\FleetControl" /inheritance:r /grant "*S-1-5-32-544:F" "*S-1-5-18:F" >nul 2>&1
sc stop FleetControlAgent >nul 2>&1
timeout /t 1 /nobreak >nul
sc delete FleetControlAgent >nul 2>&1
sc create FleetControlAgent binPath= "\\"C:\\Program Files\\FleetControl\\agent.exe\\" --service --config \\"C:\\ProgramData\\FleetControl\\agent.toml\\"" start= auto obj= LocalSystem
sc failure FleetControlAgent reset= 86400 actions= restart/60000/restart/60000/restart/60000 >nul
sc start FleetControlAgent >nul
echo.
echo Done. The PC should appear in the server GUI within a few seconds.
echo If not, check C:\\ProgramData\\FleetControl\\logs\\agent.log
pause
"#;
'''
open(path, "w", encoding="utf-8", newline="\n").write(src)
print("export installer added")
