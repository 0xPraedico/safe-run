use std::path::Path;

use anyhow::{Result, bail};

use crate::core::types::{Event, MonitorBackendKind};
use crate::monitor::{ebpf, strace};

#[derive(Debug, Clone)]
pub struct TraceOutcome {
    pub events: Vec<Event>,
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub backend_used: MonitorBackendKind,
    pub backend_detail: String,
}

pub fn execute_monitored(
    backend: MonitorBackendKind,
    command: &[String],
    envs: &[(String, String)],
    work_dir: &Path,
    timeout_secs: u64,
    trace_dir: &Path,
) -> Result<TraceOutcome> {
    match backend {
        MonitorBackendKind::Strace => {
            strace::ensure_strace_exists()?;
            let mut out =
                strace::run_with_strace(command, envs, work_dir, timeout_secs, trace_dir)?;
            out.backend_used = MonitorBackendKind::Strace;
            out.backend_detail = "Using strace backend".to_string();
            Ok(out)
        }
        MonitorBackendKind::Ebpf => {
            let mut out = ebpf::run_with_ebpf(command, envs, work_dir, timeout_secs)?;
            out.backend_used = MonitorBackendKind::Ebpf;
            out.backend_detail = "Using eBPF backend (aya)".to_string();
            Ok(out)
        }
        MonitorBackendKind::Auto => {
            match ebpf::run_with_ebpf(command, envs, work_dir, timeout_secs) {
                Ok(mut out) => {
                    out.backend_used = MonitorBackendKind::Ebpf;
                    out.backend_detail = "AUTO -> eBPF (aya)".to_string();
                    Ok(out)
                }
                Err(err) => {
                    strace::ensure_strace_exists()?;
                    let mut out =
                        strace::run_with_strace(command, envs, work_dir, timeout_secs, trace_dir)?;
                    out.backend_used = MonitorBackendKind::Strace;
                    out.backend_detail = format!("AUTO -> fallback to strace (reason: {err})");
                    Ok(out)
                }
            }
        }
    }
}

pub fn backend_note(backend: MonitorBackendKind) -> &'static str {
    match backend {
        MonitorBackendKind::Auto => "Backend selection: AUTO",
        MonitorBackendKind::Strace => "Backend selection: STRACE",
        MonitorBackendKind::Ebpf => "Backend selection: EBPF",
    }
}

pub fn ensure_non_empty_command(command: &[String]) -> Result<()> {
    if command.is_empty() {
        bail!("Empty command");
    }
    Ok(())
}
