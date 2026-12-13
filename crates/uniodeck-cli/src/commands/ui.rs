//! `uniodeck ui` subcommand printing the standalone browser bootstrap link
//! (`http://127.0.0.1:<port>/#token=<human_token>&caller=<encoded_session>`).

use anyhow::Result;
use clap::{Args, ValueEnum};
use serde_json::json;

use crate::client::CliContext;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub enum UiRole {
    #[default]
    Control,
    Spectator,
}

#[derive(Debug, Args)]
pub struct UiArgs {
    /// Browser session role (`control` or read-only `spectator`).
    #[arg(long, value_enum, default_value_t = UiRole::Control)]
    pub role: UiRole,
}

pub async fn run(ctx: &CliContext, args: UiArgs) -> Result<String> {
    anyhow::ensure!(
        uniodeck_daemon::DaemonRuntimeInfo::valid_ui_session(&ctx.caller_session_id),
        "ui requires an explicit --caller-session-id namespace:session"
    );
    let info = ctx.load_daemon()?;
    let profile = ctx
        .get_health(&info)
        .await
        .ok()
        .and_then(|h| h.get("profile").and_then(|v| v.as_str()).map(str::to_owned));
    let mut url = info.ui_bootstrap_for(&ctx.caller_session_id)?;
    if args.role == UiRole::Spectator {
        url.push_str("&role=spectator")
    }
    let role_str = match args.role {
        UiRole::Control => "control",
        UiRole::Spectator => "spectator",
    };
    let payload = json!({
        "url": url,
        "bind_addr": info.bind_addr,
        "role": role_str,
        "version": info.version,
        "profile": profile,
    });
    ctx.render_output(&payload, &url)
}
