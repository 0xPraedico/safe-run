use std::env;

use anyhow::{Context, Result};
use tempfile::TempDir;

use crate::core::types::{RunReport, RuntimeConfig};
use crate::ecosystem::detect::detect_ecosystem;
use crate::monitor::backend::{backend_note, execute_monitored};
use crate::report::{json::print_json, terminal::print_run_report};
use crate::rules::engine::evaluate;
use crate::sandbox::env::sanitized_env;
use crate::sandbox::honeyfiles::create_honeyfiles;

pub fn run_guarded(command: Vec<String>, cfg: RuntimeConfig) -> Result<()> {
    let cwd = env::current_dir().context("Failed to read current directory")?;
    let ecosystem = detect_ecosystem(&cwd);
    let tmp = TempDir::new().context("Failed to create temporary workspace")?;
    let fake_home = tmp.path().join("home");
    std::fs::create_dir_all(&fake_home).context("Failed to create fake HOME")?;
    create_honeyfiles(&fake_home)?;
    let envs = sanitized_env(&fake_home, &cwd);
    let trace_dir = tmp.path().join("trace");

    let outcome = execute_monitored(
        cfg.monitor_backend,
        &command,
        &envs,
        &cwd,
        cfg.timeout_secs,
        &trace_dir,
    )?;
    let rules = evaluate(&outcome.events);

    let report = RunReport {
        command,
        ecosystem,
        score: rules.score,
        verdict: rules.verdict,
        events: outcome.events,
        findings: rules.findings,
        summary: format!(
            "{} {} {} {}",
            rules.summary,
            "The repository was executed with a fake HOME and honeyfiles.",
            backend_note(outcome.backend_used),
            outcome.backend_detail,
        ),
        process_exit_code: outcome.exit_code,
        timed_out: outcome.timed_out,
    };

    if cfg.json {
        print_json(&report)?;
    } else {
        print_run_report(&report, cfg.verbose, cfg.quiet);
    }

    Ok(())
}
