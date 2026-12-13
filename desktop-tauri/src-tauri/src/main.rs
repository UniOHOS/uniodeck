#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::env;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    if args.iter().any(|arg| arg == "--selftest") {
        return match uniodeck_desktop_lib::run_selftest() {
            Ok(report) => match serde_json::to_string_pretty(&report) {
                Ok(json) => {
                    println!("{json}");
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("selftest serialization error: {err}");
                    ExitCode::FAILURE
                }
            },
            Err(err) => {
                eprintln!("uniodeck-desktop --selftest FAILED: {err}");
                ExitCode::FAILURE
            }
        };
    }

    let mode = if args.iter().any(|arg| arg == "--offline") {
        uniodeck_desktop_lib::DaemonMode::OfflineSimulation
    } else {
        uniodeck_desktop_lib::DaemonMode::LiveDev
    };
    uniodeck_desktop_lib::run_gui_with_mode(mode);
    ExitCode::SUCCESS
}
