use anyhow::Result;

use crate::core::types::RuntimeConfig;
use crate::inspect::scanner::inspect_project;
use crate::report::{json::print_json, terminal::print_inspect_report};

pub fn run_inspect(cfg: RuntimeConfig) -> Result<()> {
    let report = inspect_project(".")?;
    if cfg.json {
        print_json(&report)?;
    } else {
        print_inspect_report(&report, cfg.json);
    }
    Ok(())
}
