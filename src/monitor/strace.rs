use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow};

use crate::core::errors::SafeRunError;
use crate::core::types::{Event, MonitorBackendKind};
use crate::monitor::backend::TraceOutcome;
use crate::monitor::parser::parse_strace_line_with_fallback_pid;
use crate::sandbox::process::{kill_process_tree, spawn_strace_guarded};

pub fn run_with_strace(
    command: &[String],
    envs: &[(String, String)],
    work_dir: &Path,
    timeout_secs: u64,
    trace_dir: &Path,
) -> Result<TraceOutcome> {
    if command.is_empty() {
        return Err(anyhow!(SafeRunError::InvalidCommand));
    }

    fs::create_dir_all(trace_dir).context("Failed to create trace directory")?;
    let trace_base = trace_dir.join("strace.log");
    let mut child = spawn_strace_guarded(command, envs, work_dir, &trace_base)?;

    let started = Instant::now();
    let timeout = Duration::from_secs(timeout_secs);
    let mut timed_out = false;

    loop {
        if let Some(status) = child.try_wait().context("Process supervision error")? {
            let events = read_trace_events(trace_dir)?;
            return Ok(TraceOutcome {
                events,
                exit_code: status.code(),
                timed_out,
                backend_used: MonitorBackendKind::Strace,
                backend_detail: "Using strace backend".to_string(),
            });
        }

        if started.elapsed() >= timeout {
            timed_out = true;
            let _ = kill_process_tree(child.id());
            let _ = child.kill();
            let _ = child.wait();
            let events = read_trace_events(trace_dir)?;
            return Ok(TraceOutcome {
                events,
                exit_code: None,
                timed_out,
                backend_used: MonitorBackendKind::Strace,
                backend_detail: "Using strace backend (timeout)".to_string(),
            });
        }
        std::thread::sleep(Duration::from_millis(120));
    }
}

fn read_trace_events(trace_dir: &Path) -> Result<Vec<Event>> {
    let mut events = Vec::new();
    let mut files = trace_files(trace_dir)?;
    files.sort();

    for file in files {
        let fallback_pid = extract_pid_from_trace_name(&file);
        let Ok(content) = fs::read_to_string(&file) else {
            continue;
        };
        for line in content.lines() {
            if let Some(e) = parse_strace_line_with_fallback_pid(line, fallback_pid) {
                events.push(e);
            }
        }
    }
    Ok(events)
}

fn extract_pid_from_trace_name(path: &Path) -> Option<i32> {
    let name = path.file_name()?.to_string_lossy();
    let suffix = name.rsplit('.').next()?;
    suffix.parse::<i32>().ok()
}

fn trace_files(trace_dir: &Path) -> Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    for entry in fs::read_dir(trace_dir).context("Failed to read trace directory")? {
        let entry = entry?;
        let p = entry.path();
        if p.file_name()
            .and_then(|n| n.to_str())
            .map(|n| n.starts_with("strace.log"))
            .unwrap_or(false)
        {
            out.push(p);
        }
    }
    Ok(out)
}

pub fn ensure_strace_exists() -> Result<()> {
    let status = Command::new("sh")
        .arg("-c")
        .arg("command -v strace >/dev/null 2>&1")
        .status()
        .context("Failed to verify strace presence")?;
    if !status.success() {
        return Err(anyhow!(
            "strace is required. Install it and run safe-run again."
        ));
    }
    Ok(())
}
