use chrono::Utc;
use once_cell::sync::Lazy;
use regex::Regex;

use crate::core::types::{Event, EventKind};

static RE_PID_CALL: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r#"^\s*(\d+)\s+([a-zA-Z_][a-zA-Z0-9_]*)\((.*)\)\s+=\s+(-?\d+|0x[0-9a-fA-F]+|[A-Z]+).*"#,
    )
    .expect("regex")
});
static RE_CALL: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r#"^\s*([a-zA-Z_][a-zA-Z0-9_]*)\((.*)\)\s+=\s+(-?\d+|0x[0-9a-fA-F]+|[A-Z]+).*"#)
        .expect("regex")
});
static RE_QUOTED: Lazy<Regex> = Lazy::new(|| Regex::new(r#""([^"]+)""#).expect("regex"));
static RE_PORT: Lazy<Regex> = Lazy::new(|| Regex::new(r"sin_port=htons\((\d+)\)").expect("regex"));
static RE_ADDR: Lazy<Regex> =
    Lazy::new(|| Regex::new(r#"sin_addr=inet_addr\("([^"]+)"\)"#).expect("regex"));
static RE_MODE: Lazy<Regex> = Lazy::new(|| Regex::new(r",\s*([0-7]{3,4})\)\s*$").expect("regex"));

pub fn parse_strace_line_with_fallback_pid(line: &str, fallback_pid: Option<i32>) -> Option<Event> {
    let (pid, syscall, args) = extract_call_parts(line, fallback_pid)?;

    let kind = match syscall {
        "open" | "openat" => parse_open(args)?,
        "execve" => parse_execve(args)?,
        "connect" | "sendto" => parse_connect(args)?,
        "rename" | "unlink" | "mkdir" => parse_write_like(args)?,
        "chmod" => parse_chmod(args)?,
        _ => return None,
    };

    Some(Event {
        timestamp: Utc::now(),
        pid,
        ppid: None,
        uid: None,
        comm: None,
        source: Some("strace".to_string()),
        kind,
        raw: line.to_string(),
    })
}

fn extract_call_parts<'a>(
    line: &'a str,
    fallback_pid: Option<i32>,
) -> Option<(i32, &'a str, &'a str)> {
    if let Some(caps) = RE_PID_CALL.captures(line) {
        let pid: i32 = caps.get(1)?.as_str().parse().ok()?;
        let syscall = caps.get(2)?.as_str();
        let args = caps.get(3)?.as_str();
        return Some((pid, syscall, args));
    }
    if let Some(caps) = RE_CALL.captures(line) {
        let pid = fallback_pid.unwrap_or(-1);
        let syscall = caps.get(1)?.as_str();
        let args = caps.get(2)?.as_str();
        return Some((pid, syscall, args));
    }
    None
}

fn parse_open(args: &str) -> Option<EventKind> {
    let path = RE_QUOTED.captures(args)?.get(1)?.as_str().to_string();
    if args.contains("O_WRONLY") || args.contains("O_RDWR") || args.contains("O_CREAT") {
        Some(EventKind::FileWrite { path })
    } else {
        Some(EventKind::FileRead { path })
    }
}

fn parse_execve(args: &str) -> Option<EventKind> {
    let argv_start = args.find('[')?;
    let argv_end = args[argv_start..].find(']')? + argv_start;
    let argv_blob = &args[argv_start..=argv_end];
    let argv = RE_QUOTED
        .captures_iter(argv_blob)
        .filter_map(|c| c.get(1).map(|m| m.as_str().to_string()))
        .collect::<Vec<_>>();
    Some(EventKind::ProcessExec { argv })
}

fn parse_connect(args: &str) -> Option<EventKind> {
    let port = RE_PORT
        .captures(args)
        .and_then(|c| c.get(1).map(|m| m.as_str().parse::<u16>().ok()))
        .flatten();
    let address = RE_ADDR
        .captures(args)
        .and_then(|c| c.get(1).map(|m| m.as_str().to_string()))
        .unwrap_or_else(|| "unknown".to_string());
    Some(EventKind::NetworkConnect { address, port })
}

fn parse_write_like(args: &str) -> Option<EventKind> {
    let path = RE_QUOTED.captures(args)?.get(1)?.as_str().to_string();
    Some(EventKind::FileWrite { path })
}

fn parse_chmod(args: &str) -> Option<EventKind> {
    let path = RE_QUOTED.captures(args)?.get(1)?.as_str().to_string();
    let mode = RE_MODE
        .captures(args)
        .and_then(|c| c.get(1).map(|m| m.as_str().to_string()))
        .unwrap_or_else(|| "unknown".to_string());
    Some(EventKind::PermissionChange { path, mode })
}

#[cfg(test)]
mod tests {
    use super::parse_strace_line_with_fallback_pid;
    use crate::core::types::EventKind;

    #[test]
    fn parses_execve() {
        let line = r#"12345 execve("/usr/bin/curl", ["curl", "https://x"], 0x7ffc) = 0"#;
        let event = parse_strace_line_with_fallback_pid(line, None).expect("event");
        match event.kind {
            EventKind::ProcessExec { argv } => assert_eq!(argv[0], "curl"),
            _ => panic!("wrong event kind"),
        }
    }

    #[test]
    fn parses_connect() {
        let line = r#"12345 connect(5, {sa_family=AF_INET, sin_port=htons(443), sin_addr=inet_addr("1.2.3.4")}, 16) = 0"#;
        let event = parse_strace_line_with_fallback_pid(line, None).expect("event");
        match event.kind {
            EventKind::NetworkConnect { address, port } => {
                assert_eq!(address, "1.2.3.4");
                assert_eq!(port, Some(443));
            }
            _ => panic!("wrong event kind"),
        }
    }

    #[test]
    fn parses_line_without_pid_using_fallback() {
        let line = r#"execve("/usr/bin/wget", ["wget", "https://x"], 0x7ffc) = 0"#;
        let event = parse_strace_line_with_fallback_pid(line, Some(4321)).expect("event");
        assert_eq!(event.pid, 4321);
    }
}
