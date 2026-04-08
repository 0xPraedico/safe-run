mod app;
mod cli;
mod commands;
mod core;
mod ecosystem;
mod inspect;
mod monitor;
mod report;
mod rules;
mod sandbox;

use anyhow::Result;
use clap::Parser;

fn main() -> Result<()> {
    let cli = cli::Cli::parse();
    app::run(cli)
}
