#![cfg_attr(not(test), windows_subsystem = "windows")]

mod client;
mod config;
mod ui;

use std::path::PathBuf;

use anyhow::Result;
use clap::Parser;
use tracing_subscriber::EnvFilter;

use crate::config::{default_config_path, default_log_dir, load_or_create};
use crate::ui::OperatorApp;

#[derive(Debug, Parser)]
#[command(
    name = "fleetcontrol-operator",
    version,
    about = "FleetControl remote operator console"
)]
struct Args {
    #[arg(long)]
    config: Option<PathBuf>,
}

fn main() -> Result<()> {
    let args = Args::parse();
    let config_path = args.config.unwrap_or_else(default_config_path);
    let _log_guard = init_logging(&config_path);
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let config = load_or_create(&config_path)?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_name("fleetcontrol-operator")
        .build()?;

    let app = OperatorApp::new(config, config_path, runtime);
    let options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_inner_size([1380.0, 880.0])
            .with_min_inner_size([980.0, 640.0]),
        ..Default::default()
    };
    eframe::run_native(
        "FleetControl Operator",
        options,
        Box::new(move |_cc| Ok(Box::new(app))),
    )
    .map_err(|error| anyhow::anyhow!("GUI error: {error}"))?;
    Ok(())
}

fn init_logging(
    config_path: &std::path::Path,
) -> Option<tracing_appender::non_blocking::WorkerGuard> {
    let directory = default_log_dir(config_path);
    std::fs::create_dir_all(&directory).ok();
    let appender = tracing_appender::rolling::daily(&directory, "operator.log");
    let (writer, guard) = tracing_appender::non_blocking(appender);
    let filter = EnvFilter::try_new("info").unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(writer)
        .with_ansi(false)
        .init();
    Some(guard)
}
