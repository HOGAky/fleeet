use anyhow::{Context, Result};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::ServerConfig;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// DNS-имя самоподписанного сертификата сервера. Агенты проверяют именно его
/// (вместе с pinning самого сертификата), поэтому реальное имя хоста роли не играет.
pub const SERVER_CERT_NAME: &str = "fleetcontrol-server";

pub struct ServerTls {
    pub config: Arc<ServerConfig>,
    /// SHA-256 сертификата сервера в hex — отпечаток для выдачи администратором.
    pub cert_pin: String,
    pub cert_pem_path: PathBuf,
}

/// Загружает пару сертификат/ключ сервера или генерирует самоподписанную при первом запуске.
/// Самоподписанный сертификат осознанное решение: агенты аутентифицируют сервер через
/// pinning этого сертификата, а не через публичную инфраструктуру CA.
pub fn load_or_generate(cert_path: &Path, key_path: &Path) -> Result<ServerTls> {
    if cert_path.exists() && key_path.exists() {
        load_existing(cert_path, key_path)
    } else {
        generate(cert_path, key_path)
    }
}

fn load_existing(cert_path: &Path, key_path: &Path) -> Result<ServerTls> {
    let cert_pem = std::fs::read_to_string(cert_path)
        .with_context(|| format!("read {}", cert_path.display()))?;
    let key_pem = std::fs::read_to_string(key_path)
        .with_context(|| format!("read {}", key_path.display()))?;
    build_config(cert_pem, key_pem, cert_path, key_path)
}

fn generate(cert_path: &Path, key_path: &Path) -> Result<ServerTls> {
    if let Some(parent) = cert_path.parent() {
        std::fs::create_dir_all(parent).ok();
    }
    let mut params = rcgen::CertificateParams::new(vec![SERVER_CERT_NAME.to_string()])
        .context("create certificate params")?;
    // Срок ~10 лет: fleet-инфраструктура не должна массово отваливаться через год.
    params.not_before = rcgen::date_time_ymd(2024, 1, 1);
    params.not_after = rcgen::date_time_ymd(2035, 1, 1);
    let key_pair = rcgen::KeyPair::generate().context("generate key pair")?;
    let cert = params
        .self_signed(&key_pair)
        .context("self-sign certificate")?;
    let cert_pem = cert.pem();
    let key_pem = key_pair.serialize_pem();
    std::fs::write(cert_path, &cert_pem)
        .with_context(|| format!("write {}", cert_path.display()))?;
    std::fs::write(key_path, &key_pem).with_context(|| format!("write {}", key_path.display()))?;
    tracing::info!(path = %cert_path.display(), "generated self-signed server certificate");
    build_config(cert_pem, key_pem, cert_path, key_path)
}

fn build_config(
    cert_pem: String,
    key_pem: String,
    cert_path: &Path,
    key_path: &Path,
) -> Result<ServerTls> {
    // Приватный ключ сервера — самый ценный секрет на машине сервера: его компрометация
    // позволяет выдать себя за сервер перед агентами. Ограничиваем ACL до SYSTEM/Administrators.
    restrict_file_acl(key_path);
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_pem.as_bytes())
        .collect::<Result<_, _>>()
        .context("parse server certificate PEM")?;
    if certs.is_empty() {
        anyhow::bail!("no certificates in {}", cert_path.display());
    }
    let key: PrivateKeyDer = rustls_pemfile::private_key(&mut key_pem.as_bytes())
        .context("parse server key PEM")?
        .context("no private key in server key file")?;
    let cert_pin = hex::encode(Sha256::digest(certs[0].as_ref()));
    let config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .context("build TLS server config")?;
    Ok(ServerTls {
        config: Arc::new(config),
        cert_pin,
        cert_pem_path: cert_path.to_path_buf(),
    })
}

/// Ограничивает ACL файла до SYSTEM и Administrators (best-effort, только Windows).
pub(crate) fn restrict_file_acl(path: &Path) {
    if !cfg!(windows) || !path.exists() {
        return;
    }
    let result = crate::setup::hidden_command("icacls")
        .arg(path)
        .args([
            "/inheritance:r",
            "/grant:r",
            "*S-1-5-18:F",
            "*S-1-5-32-544:F",
        ])
        .output();
    match result {
        Ok(output) if output.status.success() => {
            tracing::info!(path = %path.display(), "key file ACL restricted to SYSTEM/Administrators");
        }
        Ok(output) => {
            tracing::warn!(
                path = %path.display(),
                stderr = %String::from_utf8_lossy(&output.stderr),
                "icacls failed"
            );
        }
        Err(error) => {
            tracing::warn!(%error, path = %path.display(), "failed to run icacls");
        }
    }
}

/// Рекурсивно ограничивает ACL каталога данных (ProgramData\FleetControl):
/// журналы, реестр, консольные логи и backup-файлы могут содержать чувствительные
/// данные, поэтому весь каталог закрывается для всех, кроме SYSTEM/Administrators.
pub(crate) fn restrict_dir_acl(path: &Path) {
    if !cfg!(windows) || !path.exists() {
        return;
    }
    let result = crate::setup::hidden_command("icacls")
        .arg(path)
        .args([
            "/inheritance:r",
            "/grant:r",
            "*S-1-5-18:F",
            "*S-1-5-32-544:F",
            "/t",
        ])
        .output();
    match result {
        Ok(output) if output.status.success() => {
            tracing::info!(path = %path.display(), "data dir ACL restricted recursively");
        }
        Ok(output) => {
            tracing::warn!(
                path = %path.display(),
                stderr = %String::from_utf8_lossy(&output.stderr),
                "icacls on data dir failed"
            );
        }
        Err(error) => {
            tracing::warn!(%error, path = %path.display(), "failed to run icacls on data dir");
        }
    }
}
