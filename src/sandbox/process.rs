use std::path::Path;
use std::process::{Child, Command, Stdio};

use anyhow::{Context, Result};

pub fn spawn_strace_guarded(
    command: &[String],
    envs: &[(String, String)],
    work_dir: &Path,
    trace_base: &Path,
) -> Result<Child> {
    let cmd = &command[0];
    let args = &command[1..];
    let trace_selector = "open,openat,execve,connect,sendto,rename,unlink,mkdir,chmod";

    let mut c = Command::new("strace");
    c.arg("-ff")
        .arg("-s")
        .arg("4096")
        .arg("-e")
        .arg(format!("trace={trace_selector}"))
        .arg("-o")
        .arg(trace_base)
        .arg(cmd)
        .args(args)
        .current_dir(work_dir)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .env_clear();

    for (k, v) in envs {
        c.env(k, v);
    }

    c.spawn()
        .with_context(|| format!("Failed to launch {cmd} via strace"))
}

pub fn spawn_guarded_command(
    command: &[String],
    envs: &[(String, String)],
    work_dir: &Path,
) -> Result<Child> {
    let cmd = &command[0];
    let args = &command[1..];
    let mut c = Command::new(cmd);
    c.args(args)
        .current_dir(work_dir)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .env_clear();
    for (k, v) in envs {
        c.env(k, v);
    }
    c.spawn()
        .with_context(|| format!("Failed to launch {cmd} in protected mode"))
}

pub fn kill_process_tree(root_pid: u32) -> Result<()> {
    // Kill descendants first, then root process.
    let _ = Command::new("pkill")
        .arg("-TERM")
        .arg("-P")
        .arg(root_pid.to_string())
        .status();
    let _ = Command::new("kill")
        .arg("-TERM")
        .arg(root_pid.to_string())
        .status();
    Ok(())
}
