//! `uniodeck logs` subcommand (multi-source log query with automatic spill support).

use anyhow::Result;
use clap::Args;

use crate::client::{CliContext, encode_segment};

#[derive(Debug, Args)]
pub struct LogsArgs {
    /// Target device identifier.
    pub device_id: String,
    /// Comma-separated sources (`hilog,kmsg,avc,pstore,uefilog,recovery,agent,adapter_diag`).
    #[arg(long)]
    pub sources: Option<String>,
    /// Minimum epoch timestamp in milliseconds.
    #[arg(long)]
    pub since_ms: Option<u64>,
    /// Maximum epoch timestamp in milliseconds.
    #[arg(long)]
    pub until_ms: Option<u64>,
    /// Minimum severity (`DEBUG|INFO|WARN|ERROR|FATAL`).
    #[arg(long)]
    pub min_level: Option<String>,
    /// Case-insensitive substring filter.
    #[arg(long)]
    pub keyword: Option<String>,
    /// Maximum number of recent matched entries to inspect.
    #[arg(long)]
    pub limit: Option<usize>,
}

pub async fn run(ctx: &CliContext, args: LogsArgs) -> Result<String> {
    let mut query = Vec::new();
    if let Some(s) = args.sources {
        query.push(("sources".to_owned(), s));
    }
    if let Some(v) = args.since_ms {
        query.push(("since_ms".to_owned(), v.to_string()));
    }
    if let Some(v) = args.until_ms {
        query.push(("until_ms".to_owned(), v.to_string()));
    }
    if let Some(v) = args.min_level {
        query.push(("min_level".to_owned(), v));
    }
    if let Some(v) = args.keyword {
        query.push(("keyword".to_owned(), v));
    }
    if let Some(v) = args.limit {
        query.push(("limit".to_owned(), v.to_string()));
    }

    let val = ctx
        .get_json(
            &format!("/api/v1/devices/{}/logs", encode_segment(&args.device_id)),
            &query,
        )
        .await?;

    let mut lines = Vec::new();
    if let Some(entries) = val.get("entries").and_then(|v| v.as_array()) {
        for e in entries {
            lines.push(format!(
                "[{} {}] {}",
                e["source"].as_str().unwrap_or("AGENT"),
                e["level"].as_str().unwrap_or("INFO"),
                e["line"].as_str().unwrap_or(""),
            ));
        }
    }
    if let Some(spill) = val.get("spill_path").and_then(|v| v.as_str()) {
        lines.push(format!("(truncated; full log spilled to {spill})"));
    }
    if lines.is_empty() {
        lines.push("No matching log entries.".to_owned());
    }
    ctx.render_output(&val, &lines.join("\n"))
}
