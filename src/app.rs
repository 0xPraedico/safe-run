use anyhow::{Context, Result, bail};

use crate::cli::{BackendArg, Cli, Command};
use crate::commands::{doctor::run_doctor, inspect::run_inspect, run::run_guarded};
use crate::core::types::{MonitorBackendKind, RuntimeConfig};
use crate::ecosystem::detect::{infer_install_command, infer_start_command};

pub fn run(cli: Cli) -> Result<()> {
    let cfg = RuntimeConfig {
        verbose: cli.verbose,
        json: cli.json,
        quiet: cli.quiet,
        timeout_secs: cli.timeout,
        monitor_backend: match cli.backend {
            BackendArg::Auto => MonitorBackendKind::Auto,
            BackendArg::Strace => MonitorBackendKind::Strace,
            BackendArg::Ebpf => MonitorBackendKind::Ebpf,
        },
    };

    if cli.install && cli.start {
        bail!("Use either --install or --start, not both");
    }

    if cli.install {
        let cmd = infer_install_command(".")
            .context("No obvious install command could be inferred for this project")?;
        return run_guarded(cmd, cfg);
    }

    if cli.start {
        let cmd = infer_start_command(".")
            .context("No clear start command could be inferred for this project")?;
        return run_guarded(cmd, cfg);
    }

    match cli.command {
        Some(Command::Run(args)) => run_guarded(args.command, cfg),
        Some(Command::Inspect(_)) => run_inspect(cfg),
        Some(Command::Doctor(_)) => run_doctor(cfg),
        None => {
            if cli.default_command.is_empty() {
                bail!("No command provided. Example: safe-run npm install or safe-run inspect");
            }
            run_guarded(cli.default_command, cfg)
        }
    }
}
