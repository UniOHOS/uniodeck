//! Top-level CLI argument tree and command router for `uniodeck`.

pub mod baseline;
pub mod capture;
pub mod daemon;
pub mod devices;
pub mod flash_check;
pub mod forensic;
pub mod hil;
pub mod logs;
pub mod recovery;
pub mod shell;
pub mod stage1;
pub mod takeover;
pub mod ui;

use std::path::PathBuf;

use anyhow::Result;
use clap::{Parser, Subcommand};
use uniodeck_core::resolve_state_dir;

use crate::client::{CliContext, CliRole};

#[derive(Debug, Parser)]
#[command(
    name = "uniodeck",
    version,
    about = "UnioDeck headless control-plane CLI"
)]
pub struct Cli {
    /// Emit structured JSON output instead of human-readable text.
    #[arg(long, global = true)]
    pub json: bool,

    /// Override UnioDeck persistent state directory (defaults to $UNIODECK_STATE_DIR).
    #[arg(long, global = true)]
    pub state_dir: Option<PathBuf>,

    /// Token role to use when calling uniodeckd (`human` or `agent`).
    #[arg(long = "auth-role", global = true, value_enum, default_value_t = CliRole::Human)]
    pub auth_role: CliRole,

    /// Full current namespace:session. Required for ui, single-device status and takeover status in both roles.
    #[arg(
        long,
        global = true,
        hide_default_value = true,
        default_value = "uniodeck-cli"
    )]
    pub caller_session_id: String,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Manage or inspect the local uniodeckd daemon.
    Daemon(daemon::DaemonArgs),
    /// Discover and inspect managed devices.
    Devices(devices::DevicesArgs),
    /// Execute a sentinel-wrapped shell command on a device.
    Shell(shell::ShellArgs),
    /// Capture a display screenshot (and optional UI hierarchy) to disk.
    Capture(capture::CaptureArgs),
    /// Query multi-source monotonic device logs.
    Logs(logs::LogsArgs),
    /// Create a dual-directory forensic bundle with dual SHA256SUMS.
    Forensic(forensic::ForensicArgs),
    /// Validate a declarative Fastboot flash plan before execution.
    FlashCheck(flash_check::FlashCheckArgs),
    /// Inspect or invoke Stage-1 early rescue serial operations.
    Stage1(stage1::Stage1Args),
    /// Inspect Recovery UI bridge capabilities and device substate.
    Recovery(recovery::RecoveryArgs),
    /// Manage human takeover, handback, and force-unlock via LeaseGate.
    Takeover(takeover::TakeoverArgs),
    /// Run regressions and compare SQLite WAL build baselines.
    Baseline(baseline::BaselineArgs),
    /// Inspect and control Hardware-in-the-Loop USB mux and PD analyzer.
    Hil(hil::HilArgs),
    /// Print standalone browser workbench bootstrap URL (`/#token=...&caller=...`).
    Ui(ui::UiArgs),
}

/// Dispatches a parsed [`Cli`] command and returns its formatted output string.
pub async fn execute(cli: Cli) -> Result<String> {
    let state_dir = cli.state_dir.unwrap_or_else(resolve_state_dir);
    let ctx = CliContext::new(state_dir, cli.json, cli.auth_role, cli.caller_session_id)?;

    match cli.command {
        Commands::Daemon(args) => daemon::run(&ctx, args).await,
        Commands::Devices(args) => devices::run(&ctx, args).await,
        Commands::Shell(args) => shell::run(&ctx, args).await,
        Commands::Capture(args) => capture::run(&ctx, args).await,
        Commands::Logs(args) => logs::run(&ctx, args).await,
        Commands::Forensic(args) => forensic::run(&ctx, args).await,
        Commands::FlashCheck(args) => flash_check::run(&ctx, args).await,
        Commands::Stage1(args) => stage1::run(&ctx, args).await,
        Commands::Recovery(args) => recovery::run(&ctx, args).await,
        Commands::Takeover(args) => takeover::run(&ctx, args).await,
        Commands::Baseline(args) => baseline::run(&ctx, args).await,
        Commands::Hil(args) => hil::run(&ctx, args).await,
        Commands::Ui(args) => ui::run(&ctx, args).await,
    }
}
