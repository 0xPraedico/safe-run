use std::env;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use aya::maps::RingBuf;
use aya::{Ebpf, programs::TracePoint};
use chrono::Utc;

use crate::core::types::{Event, EventKind, MonitorBackendKind};
use crate::monitor::backend::{TraceOutcome, ensure_non_empty_command};
use crate::monitor::ebpf_wire::{EbpfKind, cstr_bytes_to_string, parse_raw_event};
use crate::sandbox::process::{kill_process_tree, spawn_guarded_command};

const DEFAULT_EBPF_OBJECT_PATH: &str = "./ebpf/safe-run-ebpf.o";
const ALT_EBPF_OBJECT_PATH: &str = "/usr/local/lib/safe-run/safe-run-ebpf.o";
const ALT_EBPF_OBJECT_PATH_2: &str = "/usr/lib/safe-run/safe-run-ebpf.o";

pub fn run_with_ebpf(
    command: &[String],
    envs: &[(String, String)],
    work_dir: &Path,
    timeout_secs: u64,
) -> Result<TraceOutcome> {
    ensure_non_empty_command(command)?;

    let object_path = resolve_ebpf_object_path()?;
    let mut ebpf = Ebpf::load_file(&object_path)
        .with_context(|| format!("Failed to load eBPF object {}", object_path.display()))?;

    attach_tracepoint_if_present(
        &mut ebpf,
        "sys_enter_execve",
        "syscalls",
        "sys_enter_execve",
    )?;
    attach_tracepoint_if_present(
        &mut ebpf,
        "sys_enter_execveat",
        "syscalls",
        "sys_enter_execveat",
    )?;
    attach_tracepoint_if_present(
        &mut ebpf,
        "sys_enter_connect",
        "syscalls",
        "sys_enter_connect",
    )?;
    attach_tracepoint_if_present(
        &mut ebpf,
        "sys_enter_sendto",
        "syscalls",
        "sys_enter_sendto",
    )?;
    attach_tracepoint_if_present(&mut ebpf, "sys_enter_open", "syscalls", "sys_enter_open")?;
    attach_tracepoint_if_present(
        &mut ebpf,
        "sys_enter_openat",
        "syscalls",
        "sys_enter_openat",
    )?;
    attach_tracepoint_if_present(
        &mut ebpf,
        "sys_enter_openat2",
        "syscalls",
        "sys_enter_openat2",
    )?;
    attach_tracepoint_if_present(&mut ebpf, "sys_enter_chmod", "syscalls", "sys_enter_chmod")?;
    attach_tracepoint_if_present(
        &mut ebpf,
        "sys_enter_rename",
        "syscalls",
        "sys_enter_rename",
    )?;
    attach_tracepoint_if_present(
        &mut ebpf,
        "sys_enter_unlink",
        "syscalls",
        "sys_enter_unlink",
    )?;
    attach_tracepoint_if_present(&mut ebpf, "sys_enter_mkdir", "syscalls", "sys_enter_mkdir")?;

    let map = ebpf
        .take_map("EVENTS")
        .ok_or_else(|| anyhow!("eBPF object has no EVENTS ring buffer map"))?;
    let mut ring =
        RingBuf::try_from(map).context("Failed to create ring buffer from EVENTS map")?;

    let mut child = spawn_guarded_command(command, envs, work_dir)?;
    let root_pid = child.id();
    let started = Instant::now();
    let timeout = Duration::from_secs(timeout_secs);
    let mut timed_out = false;
    let mut events = Vec::new();

    loop {
        while let Some(item) = ring.next() {
            if let Ok(raw) = parse_raw_event(&item) {
                if let Some(ev) = to_event(raw, root_pid) {
                    events.push(ev);
                }
            }
        }

        if let Some(status) = child.try_wait().context("eBPF process supervision error")? {
            if events.is_empty() {
                events.push(Event {
                    timestamp: Utc::now(),
                    pid: root_pid as i32,
                    ppid: None,
                    uid: None,
                    comm: None,
                    source: Some("ebpf".to_string()),
                    kind: EventKind::ProcessExec {
                        argv: command.to_vec(),
                    },
                    raw: "ebpf_fallback_root_exec".to_string(),
                });
            }
            return Ok(TraceOutcome {
                events,
                exit_code: status.code(),
                timed_out,
                backend_used: MonitorBackendKind::Ebpf,
                backend_detail: "Using eBPF backend (aya)".to_string(),
            });
        }
        if started.elapsed() >= timeout {
            timed_out = true;
            let _ = kill_process_tree(child.id());
            let _ = child.kill();
            let _ = child.wait();
            return Ok(TraceOutcome {
                events,
                exit_code: None,
                timed_out,
                backend_used: MonitorBackendKind::Ebpf,
                backend_detail: "Using eBPF backend (aya) (timeout)".to_string(),
            });
        }
        std::thread::sleep(Duration::from_millis(120));
    }
}

fn resolve_ebpf_object_path() -> Result<PathBuf> {
    if let Ok(p) = env::var("SAFE_RUN_EBPF_OBJECT") {
        let pb = PathBuf::from(p);
        if pb.exists() {
            return Ok(pb);
        }
    }

    let local = PathBuf::from(DEFAULT_EBPF_OBJECT_PATH);
    if local.exists() {
        return Ok(local);
    }
    let alt = PathBuf::from(ALT_EBPF_OBJECT_PATH);
    if alt.exists() {
        return Ok(alt);
    }
    let alt2 = PathBuf::from(ALT_EBPF_OBJECT_PATH_2);
    if alt2.exists() {
        return Ok(alt2);
    }
    if let Ok(exe) = env::current_exe() {
        let sibling = exe
            .parent()
            .map(|p| p.join("safe-run-ebpf.o"))
            .unwrap_or_else(|| PathBuf::from("safe-run-ebpf.o"));
        if sibling.exists() {
            return Ok(sibling);
        }
    }

    bail!(
        "eBPF backend unavailable: no object found. Set SAFE_RUN_EBPF_OBJECT or install safe-run-ebpf.o under ./ebpf, /usr/local/lib/safe-run, /usr/lib/safe-run, or next to the executable."
    )
}

fn to_event(raw: crate::monitor::ebpf_wire::EbpfEventRaw, root_pid: u32) -> Option<Event> {
    // Keep events in the launched process subtree best-effort.
    if raw.pid <= 0 {
        return None;
    }
    if raw.pid as u32 != root_pid && raw.ppid as u32 != root_pid {
        return None;
    }

    let kind = match EbpfKind::from(raw.kind) {
        EbpfKind::FileRead => EventKind::FileRead {
            path: cstr_bytes_to_string(&raw.path),
        },
        EbpfKind::FileWrite => EventKind::FileWrite {
            path: cstr_bytes_to_string(&raw.path),
        },
        EbpfKind::ProcessExec => EventKind::ProcessExec {
            argv: split_argv(&cstr_bytes_to_string(&raw.argv)),
        },
        EbpfKind::NetworkConnect => EventKind::NetworkConnect {
            address: cstr_bytes_to_string(&raw.address),
            port: Some(raw.port),
        },
        EbpfKind::PermissionChange => EventKind::PermissionChange {
            path: cstr_bytes_to_string(&raw.path),
            mode: cstr_bytes_to_string(&raw.mode),
        },
        EbpfKind::Unknown => return None,
    };

    Some(Event {
        timestamp: Utc::now(),
        pid: raw.pid,
        ppid: Some(raw.ppid),
        uid: Some(raw.uid),
        comm: Some(cstr_bytes_to_string(&raw.comm)),
        source: Some("ebpf".to_string()),
        kind,
        raw: format!("uid={} ts_ns={}", raw.uid, raw.ts_ns),
    })
}

fn split_argv(value: &str) -> Vec<String> {
    if value.is_empty() {
        return Vec::new();
    }
    value
        .split('\x1f')
        .filter(|s| !s.trim().is_empty())
        .map(|s| s.trim().to_string())
        .collect()
}

fn attach_tracepoint_if_present(
    ebpf: &mut Ebpf,
    program_name: &str,
    category: &str,
    tracepoint: &str,
) -> Result<()> {
    let Some(program) = ebpf.program_mut(program_name) else {
        return Ok(());
    };
    let tp: &mut TracePoint = program
        .try_into()
        .map_err(|_| anyhow!("eBPF program {program_name} is not a TracePoint"))?;
    tp.load()
        .with_context(|| format!("Failed to load eBPF program {program_name}"))?;
    tp.attach(category, tracepoint)
        .with_context(|| format!("Failed to attach tracepoint {category}:{tracepoint}"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::core::types::EventKind;
    use crate::monitor::ebpf::{split_argv, to_event};
    use crate::monitor::ebpf_wire::{
        ADDR_LEN, ARGV_LEN, EbpfEventRaw, MODE_LEN, PATH_LEN, TASK_COMM_LEN,
    };

    #[test]
    fn split_argv_sep() {
        let v = split_argv("curl\x1fhttps://x");
        assert_eq!(v, vec!["curl".to_string(), "https://x".to_string()]);
    }

    #[test]
    fn maps_network_event() {
        let mut raw = EbpfEventRaw {
            kind: 4,
            _pad1: [0; 3],
            pid: 1337,
            ppid: 4242,
            uid: 1000,
            ts_ns: 0,
            port: 443,
            _pad2: [0; 6],
            comm: [0; TASK_COMM_LEN],
            path: [0; PATH_LEN],
            argv: [0; ARGV_LEN],
            address: [0; ADDR_LEN],
            mode: [0; MODE_LEN],
        };
        raw.address[0] = b'1';
        raw.address[1] = b'.';
        raw.address[2] = b'1';
        raw.address[3] = b'.';
        raw.address[4] = b'1';
        raw.address[5] = b'.';
        raw.address[6] = b'1';

        let event = to_event(raw, 4242).expect("event");
        match event.kind {
            EventKind::NetworkConnect { address, port } => {
                assert_eq!(address, "1.1.1.1");
                assert_eq!(port, Some(443));
            }
            _ => panic!("unexpected kind"),
        }
    }

    #[test]
    fn filters_out_unrelated_pids() {
        let raw = EbpfEventRaw {
            kind: 1,
            _pad1: [0; 3],
            pid: 9999,
            ppid: 8888,
            uid: 1000,
            ts_ns: 0,
            port: 0,
            _pad2: [0; 6],
            comm: [0; TASK_COMM_LEN],
            path: [0; PATH_LEN],
            argv: [0; ARGV_LEN],
            address: [0; ADDR_LEN],
            mode: [0; MODE_LEN],
        };
        assert!(to_event(raw, 42).is_none());
    }
}
