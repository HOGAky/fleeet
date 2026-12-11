use anyhow::{Context, Result};

pub const SHADOW_FIREWALL_RULE: &str = "FleetControl Shadowing";

pub async fn prepare(control: bool) -> Result<u32> {
    tokio::task::spawn_blocking(move || prepare_blocking(control))
        .await
        .context("shadow preparation task failed")?
}

#[cfg(windows)]
fn prepare_blocking(control: bool) -> Result<u32> {
    let os = os_info::get().to_string().to_lowercase();
    if os.contains("home") || os.contains("домаш") {
        anyhow::bail!("Windows Home does not support RDP shadowing");
    }
    run_hidden(
        "reg.exe",
        &[
            "add",
            r"HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server",
            "/v",
            "fDenyTSConnections",
            "/t",
            "REG_DWORD",
            "/d",
            "0",
            "/f",
        ],
    )?;
    run_hidden(
        "reg.exe",
        &[
            "add",
            r"HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services",
            "/v",
            "Shadow",
            "/t",
            "REG_DWORD",
            "/d",
            shadow_policy_value(control),
            "/f",
        ],
    )?;
    let firewall_name = format!("name={SHADOW_FIREWALL_RULE}");
    if run_hidden(
        "netsh.exe",
        &[
            "advfirewall",
            "firewall",
            "show",
            "rule",
            firewall_name.as_str(),
        ],
    )
    .is_err()
    {
        run_hidden(
            "netsh.exe",
            &[
                "advfirewall",
                "firewall",
                "add",
                "rule",
                firewall_name.as_str(),
                "dir=in",
                "action=allow",
                "protocol=TCP",
                "localport=3389",
                "remoteip=localsubnet",
                // Профиль не ограничиваем: в классах сеть нередко помечена как
                // «общественная», и правило с domain,private просто не сработает.
                // Экспозиция уже ограничена remoteip=localsubnet.
                "profile=any",
                "enable=yes",
            ],
        )?;
    }
    active_console_session_id().context("no active console session")
}

#[cfg(not(windows))]
fn prepare_blocking(_control: bool) -> Result<u32> {
    anyhow::bail!("RDP shadowing is supported only on Windows")
}

#[cfg(windows)]
fn active_console_session_id() -> Option<u32> {
    let session_id =
        unsafe { windows_sys::Win32::System::RemoteDesktop::WTSGetActiveConsoleSessionId() };
    (session_id != u32::MAX).then_some(session_id)
}

fn shadow_policy_value(control: bool) -> &'static str {
    if control {
        "2"
    } else {
        "4"
    }
}

#[cfg(windows)]
fn run_hidden(program: &str, args: &[&str]) -> Result<()> {
    let mut command = std::process::Command::new(program);
    command
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    use std::os::windows::process::CommandExt;
    command.creation_flags(CREATE_NO_WINDOW);
    let output = command
        .args(args.iter().copied())
        .output()
        .with_context(|| format!("run {program}"))?;
    if output.status.success() {
        return Ok(());
    }
    let stderr = crate::encoding::decode_cp866(&output.stderr);
    let stdout = crate::encoding::decode_cp866(&output.stdout);
    anyhow::bail!(
        "{program} failed with status {}: {}",
        output.status,
        if stderr.trim().is_empty() {
            stdout.trim()
        } else {
            stderr.trim()
        }
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shadow_policy_values_match_mode() {
        assert_eq!(shadow_policy_value(true), "2");
        assert_eq!(shadow_policy_value(false), "4");
    }

    #[test]
    fn firewall_rule_is_fleetcontrol_owned() {
        assert_eq!(SHADOW_FIREWALL_RULE, "FleetControl Shadowing");
    }
}
