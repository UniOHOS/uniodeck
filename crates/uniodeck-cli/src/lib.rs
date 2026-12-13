//! UnioDeck headless control-plane CLI (`uniodeck`) library.

pub mod client;
pub mod commands;

pub use client::{CliContext, CliRole};
pub use commands::{Cli, Commands, execute};
