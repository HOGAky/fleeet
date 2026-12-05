use anyhow::{Context, Result};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use sha2::{Digest, Sha256};
use std::fmt;
use std::path::Path;
use std::sync::Arc;

/// DNS-имя самоподписанного сертификата сервера (должно совпадать с серверной стороной).
const SERVER_CERT_NAME: &str = "fleetcontrol-server";

pub fn server_name() -> ServerName<'static> {
    ServerName::try_from(SERVER_CERT_NAME)
        .expect("hardcoded DNS name is valid")
        .to_owned()
}

/// Строит TLS-конфигурацию клиента.
///
/// Два режима:
/// - strict: файл `server-cert.pem` существует — сервер аутентифицируется стандартной
///   webpki-проверкой, где единственный trust anchor — закреплённый сертификат сервера.
///   Это pinning: MITM с любым другим сертификатом будет отклонён.
/// - trust-on-first-use: файла нет — первое подключение принимает любой сертификат
///   (подписи рукопожатия проверяются корректно), после чего сертификат сохраняется,
///   и все следующие подключения работают уже в strict-режиме.
///   Для строгих сред сертификат нужно скопировать с сервера заранее.
pub fn build_client_config(cert_path: &Path) -> Result<(Arc<ClientConfig>, bool)> {
    if cert_path.exists() {
        let pem = std::fs::read_to_string(cert_path)
            .with_context(|| format!("read {}", cert_path.display()))?;
        let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut pem.as_bytes())
            .collect::<Result<_, _>>()
            .context("parse pinned server certificate")?;
        if certs.is_empty() {
            anyhow::bail!("no certificates in {}", cert_path.display());
        }
        let mut roots = RootCertStore::empty();
        for cert in certs {
            roots.add(cert).context("add pinned certificate to roots")?;
        }
        let config = ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        tracing::info!(
            path = %cert_path.display(),
            "TLS strict mode: server certificate pinned"
        );
        Ok((Arc::new(config), true))
    } else {
        let config = ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(TofuVerifier))
            .with_no_client_auth();
        tracing::warn!(
            "TLS trust-on-first-use: first server certificate will be accepted and pinned; \
             for strict environments pre-deploy server-cert.pem"
        );
        Ok((Arc::new(config), false))
    }
}

/// Сохраняет сертификат сервера после первого (TOFU) подключения.
pub fn save_pinned_cert(cert_path: &Path, cert_der: &CertificateDer<'_>) -> Result<()> {
    if let Some(parent) = cert_path.parent() {
        std::fs::create_dir_all(parent).ok();
    }
    let pem = format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        base64_encode_wrapped(cert_der.as_ref())
    );
    std::fs::write(cert_path, pem).with_context(|| format!("write {}", cert_path.display()))?;
    tracing::info!(
        path = %cert_path.display(),
        pin = %hex::encode(Sha256::digest(cert_der.as_ref())),
        "server certificate pinned for future connections"
    );
    Ok(())
}

fn base64_encode_wrapped(data: &[u8]) -> String {
    use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
    let encoded = BASE64.encode(data);
    encoded
        .as_bytes()
        .chunks(64)
        .map(|chunk| std::str::from_utf8(chunk).unwrap_or_default().to_string())
        .collect::<Vec<_>>()
        .join("\n")
}

/// Verifier для trust-on-first-use: любой сертификат принимается, но подписи
/// рукопожатия проверяются честно — иначе MITM мог бы предъявить чужой сертификат
/// без закрытого ключа. Данные внутри первого подключения защищены от пассивного
/// прослушивания, но не от активного MITM: это осознанный компромисс первого контакта.
struct TofuVerifier;

impl fmt::Debug for TofuVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TofuVerifier")
    }
}

impl ServerCertVerifier for TofuVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::ED25519,
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
        ]
    }
}

fn verify_signature(
    message: &[u8],
    cert: &CertificateDer<'_>,
    dss: &DigitallySignedStruct,
) -> Result<HandshakeSignatureValid, rustls::Error> {
    use ::webpki as wp;
    use ::webpki::aws_lc_rs as algs;
    use rustls::pki_types::SignatureVerificationAlgorithm;
    let algs: &[&dyn SignatureVerificationAlgorithm] = match dss.scheme {
        SignatureScheme::ECDSA_NISTP256_SHA256 => &[algs::ECDSA_P256_SHA256],
        SignatureScheme::ECDSA_NISTP384_SHA384 => &[algs::ECDSA_P384_SHA384],
        SignatureScheme::ED25519 => &[algs::ED25519],
        SignatureScheme::RSA_PKCS1_SHA256 => &[algs::RSA_PKCS1_2048_8192_SHA256],
        SignatureScheme::RSA_PKCS1_SHA384 => &[algs::RSA_PKCS1_2048_8192_SHA384],
        SignatureScheme::RSA_PKCS1_SHA512 => &[algs::RSA_PKCS1_2048_8192_SHA512],
        SignatureScheme::RSA_PSS_SHA256 => &[algs::RSA_PSS_2048_8192_SHA256_LEGACY_KEY],
        SignatureScheme::RSA_PSS_SHA384 => &[algs::RSA_PSS_2048_8192_SHA384_LEGACY_KEY],
        SignatureScheme::RSA_PSS_SHA512 => &[algs::RSA_PSS_2048_8192_SHA512_LEGACY_KEY],
        other => {
            return Err(rustls::Error::General(format!(
                "unsupported signature scheme {other:?}"
            )))
        }
    };
    let end_entity = wp::EndEntityCert::try_from(cert)
        .map_err(|error| rustls::Error::General(format!("bad server certificate: {error}")))?;
    let mut last_error = None;
    for alg in algs {
        match end_entity.verify_signature(*alg, message, dss.signature()) {
            Ok(()) => return Ok(HandshakeSignatureValid::assertion()),
            Err(error) => last_error = Some(error),
        }
    }
    Err(rustls::Error::General(format!(
        "handshake signature verification failed: {last_error:?}"
    )))
}
