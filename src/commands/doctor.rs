use std::env;
use std::path::Path;
use std::process::Command;

use anyhow::{Context, Result};
use serde::Serialize;

use crate::core::types::RuntimeConfig;
use crate::report::json::print_json;

const EBPF_CANDIDATES: &[&str] = &[
    "./ebpf/safe-run-ebpf.o",
    "/usr/local/lib/safe-run/safe-run-ebpf.o",
    "/usr/lib/safe-run/safe-run-ebpf.o",
];

#[derive(Debug, Serialize)]
struct DoctorItem {
    name: String,
    ok: bool,
    detail: String,
}

#[derive(Debug, Serialize)]
struct DoctorReport {
    ok: bool,
    recommended_backend: String,
    checks: Vec<DoctorItem>,
    notes: Vec<String>,
}

pub fn run_doctor(cfg: RuntimeConfig) -> Result<()> {
    let mut checks = Vec::new();
    let mut notes = Vec::new();

    let is_linux = cfg!(target_os = "linux");
    checks.push(DoctorItem {
        name: "os_linux".to_string(),
        ok: is_linux,
        detail: if is_linux {
            "Linux detected".to_string()
        } else {
            "safe-run is Linux-first. Non-Linux behavior is not supported.".to_string()
        },
    });

    let strace_ok = command_exists("strace")?;
    checks.push(DoctorItem {
        name: "strace".to_string(),
        ok: strace_ok,
        detail: if strace_ok {
            "strace found in PATH".to_string()
        } else {
            "strace not found. Install it: apt install strace (Debian/Ubuntu).".to_string()
        },
    });

    let env_ebpf_path = env::var("SAFE_RUN_EBPF_OBJECT").ok();
    let ebpf_path = resolve_ebpf_path(env_ebpf_path.as_deref());
    let ebpf_obj_exists = ebpf_path.is_some();
    checks.push(DoctorItem {
        name: "ebpf_object".to_string(),
        ok: ebpf_obj_exists,
        detail: if let Some(path) = &ebpf_path {
            format!("eBPF object found: {path}")
        } else {
            "eBPF object missing in known locations (expected when using strace)".to_string()
        },
    });

    let clang_ok = command_exists("clang")?;
    checks.push(DoctorItem {
        name: "clang".to_string(),
        ok: clang_ok,
        detail: if clang_ok {
            "clang found (can compile eBPF object)".to_string()
        } else {
            "clang missing (needed for scripts/build-ebpf.sh)".to_string()
        },
    });

    let bpftool_exists = command_exists("bpftool")?;
    let bpftool_works = if bpftool_exists {
        command_works("bpftool version")?
    } else {
        false
    };
    let bpftool_ok = bpftool_exists && bpftool_works;
    checks.push(DoctorItem {
        name: "bpftool".to_string(),
        ok: bpftool_ok,
        detail: if bpftool_ok {
            "bpftool found (can generate vmlinux.h)".to_string()
        } else if bpftool_exists {
            "bpftool is installed but not usable for the running kernel".to_string()
        } else {
            "bpftool missing (needed for scripts/build-ebpf.sh)".to_string()
        },
    });

    let is_root = current_uid_is_root();
    checks.push(DoctorItem {
        name: "privileges".to_string(),
        ok: true,
        detail: if is_root {
            "Running as root (useful for some eBPF scenarios)".to_string()
        } else {
            "Running as non-root (recommended for daily use; eBPF may require capabilities)."
                .to_string()
        },
    });

    let recommended_backend = if ebpf_obj_exists && is_root {
        "ebpf"
    } else if strace_ok {
        "strace"
    } else {
        "none"
    };

    if !strace_ok {
        notes.push("Install strace for immediate usability.".to_string());
    }
    if !ebpf_obj_exists {
        notes.push(
            "The eBPF backend is optional. `--backend auto` falls back to strace.".to_string(),
        );
    }
    if !ebpf_obj_exists && clang_ok && bpftool_ok {
        notes.push("You can generate it now: ./scripts/build-ebpf.sh".to_string());
    }
    if bpftool_exists && !bpftool_works {
        notes.push(
            "bpftool is not usable for the running kernel. Install matching linux-tools packages."
                .to_string(),
        );
    }
    if !is_root {
        notes.push(
            "For eBPF, run as root or configure required capabilities for your distro.".to_string(),
        );
    }

    let ok = is_linux && strace_ok;
    let report = DoctorReport {
        ok,
        recommended_backend: recommended_backend.to_string(),
        checks,
        notes,
    };

    if cfg.json {
        print_json(&report)?;
        return Ok(());
    }

    println!("[SAFE-RUN] Doctor");
    println!(
        "Overall status: {}",
        if report.ok { "OK" } else { "ACTION REQUIRED" }
    );
    println!("Recommended backend: {}", report.recommended_backend);
    println!();
    println!("Checks:");
    for c in &report.checks {
        let status = if c.ok { "OK" } else { "KO" };
        println!("- [{status}] {} -> {}", c.name, c.detail);
    }
    if !report.notes.is_empty() {
        println!();
        println!("Notes:");
        for n in &report.notes {
            println!("- {n}");
        }
    }

    Ok(())
}

fn resolve_ebpf_path(env_value: Option<&str>) -> Option<String> {
    if let Some(value) = env_value {
        if Path::new(value).exists() {
            return Some(value.to_string());
        }
    }
    for c in EBPF_CANDIDATES {
        if Path::new(c).exists() {
            return Some((*c).to_string());
        }
    }
    if let Ok(exe) = env::current_exe() {
        let sibling = exe
            .parent()
            .map(|p| p.join("safe-run-ebpf.o"))
            .unwrap_or_else(|| Path::new("safe-run-ebpf.o").to_path_buf());
        if sibling.exists() {
            return Some(sibling.to_string_lossy().to_string());
        }
    }
    None
}

fn command_exists(name: &str) -> Result<bool> {
    let status = Command::new("sh")
        .arg("-c")
        .arg(format!("command -v {name} >/dev/null 2>&1"))
        .status()
        .with_context(|| format!("Failed to verify presence of {name}"))?;
    Ok(status.success())
}

fn command_works(shell_command: &str) -> Result<bool> {
    let status = Command::new("sh").arg("-c").arg(shell_command).status()?;
    Ok(status.success())
}

fn current_uid_is_root() -> bool {
    Command::new("id")
        .arg("-u")
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim() == "0")
        .unwrap_or(false)
}
