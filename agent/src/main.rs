mod config;
mod console;
mod encoding;
mod exec;
mod net;
mod security;
mod service;
mod tls;

use std::path::PathBuf;
use std::sync::Arc;

use anyhow::Result;
use clap::Parser;
use tokio::sync::watch;
use tracing_subscriber::EnvFilter;

use crate::config::{default_config_path, load_or_create, AgentConfig};
use crate::net::run_agent;

#[derive(Debug, Parser)]
#[command(
    name = "fleetcontrol-agent",
    version,
    about = "FleetControl remote management agent"
)]
struct Args {
    #[arg(long)]
    config: Option<PathBuf>,
    #[arg(long)]
    service: bool,
    #[arg(long)]
    install: bool,
    #[arg(long)]
    uninstall: bool,
}

fn main() -> Result<()> {
    let args = Args::parse();
    if args.install {
        let exe = std::env::current_exe()?;
        return service::install_service(&exe);
    }
    if args.uninstall {
        return service::uninstall_service();
    }

    let config_path = args.config.clone().unwrap_or_else(default_config_path);
    let config = Arc::new(load_or_create(&config_path)?);
    let _log_guard = init_logging(&config);
    // rustls 0.23: явно устанавливаем криптопровайдер aws-lc-rs как процессный по умолчанию.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    if args.service {
        return service::run_as_service(config_path);
    }

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_name("fleetcontrol-agent")
        .build()?;
    runtime.block_on(async move {
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        tokio::spawn(async move {
            if tokio::signal::ctrl_c().await.is_ok() {
                let _ = shutdown_tx.send(true);
            }
        });
        tracing::info!(agent_id = %config.agent.id, server = %config.agent.server, "starting FleetControl agent");
        let token_path = crate::config::token_file_path(&config_path);
        run_agent(config, token_path, shutdown_rx).await
    })
}

fn init_logging(config: &AgentConfig) -> Option<tracing_appender::non_blocking::WorkerGuard> {
    let path = PathBuf::from(&config.logging.file);
    let directory = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("fleetcontrol-agent.log");
    std::fs::create_dir_all(directory).ok();
    let appender = tracing_appender::rolling::never(directory, file_name);
    let (writer, guard) = tracing_appender::non_blocking(appender);
    let filter =
        EnvFilter::try_new(&config.logging.level).unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(writer)
        .with_ansi(false)
        .init();
    Some(guard)
}
