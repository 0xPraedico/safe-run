use std::collections::HashSet;

use chrono::Duration;

use crate::core::types::{Event, EventKind, Finding, Severity, Verdict};

pub struct RuleOutput {
    pub score: i32,
    pub verdict: Verdict,
    pub findings: Vec<Finding>,
    pub summary: String,
}

const SECRET_SCORE_HIGH: i32 = 80;
const SECRET_SCORE_MEDIUM: i32 = 55;
const SUSPICIOUS_EXEC_SCORE: i32 = 30;
const NETWORK_SCORE: i32 = 20;
const PERSISTENCE_SCORE: i32 = 50;
const CHMOD_SCORE: i32 = 20;
const OBFUSCATION_SCORE: i32 = 40;
const CORRELATION_SECRET_NET: i32 = 50;
const CORRELATION_TRIAD: i32 = 80;

pub fn evaluate(events: &[Event]) -> RuleOutput {
    let mut findings = Vec::new();
    let mut score = 0;

    for e in events {
        if let Some(f) = sensitive_file_access_rule(e) {
            score += f.score;
            findings.push(f);
        }
        if let Some(f) = suspicious_exec_rule(e) {
            score += f.score;
            findings.push(f);
        }
        if let Some(f) = outbound_network_rule(e) {
            score += f.score;
            findings.push(f);
        }
        if let Some(f) = persistence_rule(e) {
            score += f.score;
            findings.push(f);
        }
        if let Some(f) = chmod_rule(e) {
            score += f.score;
            findings.push(f);
        }
        if let Some(f) = obfuscation_rule(e) {
            score += f.score;
            findings.push(f);
        }
    }

    if let Some(f) = secret_then_network_rule(events) {
        score += f.score;
        findings.push(f);
    }
    if let Some(f) = suspicious_triad_rule(events) {
        score += f.score;
        findings.push(f);
    }

    dedup_findings(&mut findings);
    let verdict = Verdict::from_score(score);
    let summary = summary_for(verdict.clone(), &findings);

    RuleOutput {
        score,
        verdict,
        findings,
        summary,
    }
}

fn sensitive_file_access_rule(e: &Event) -> Option<Finding> {
    let EventKind::FileRead { path } = &e.kind else {
        return None;
    };
    let lower = path.to_lowercase();
    let secret = [
        ".ssh/id_rsa",
        ".aws/credentials",
        ".git-credentials",
        "application_default_credentials.json",
        "wallet.json",
        ".env",
        ".npmrc",
        "id_rsa",
        "private_key",
        "mnemonic",
    ];
    let matched = secret.iter().find(|s| lower.contains(*s))?;
    let high = [".ssh/id_rsa", ".aws/credentials", ".git-credentials"];
    let (severity, score) = if high.iter().any(|s| lower.contains(s)) {
        (Severity::Critical, SECRET_SCORE_HIGH)
    } else {
        (Severity::High, SECRET_SCORE_MEDIUM)
    };
    Some(Finding {
        title: format!("Sensitive file access: {matched}"),
        severity,
        score,
        explanation: "The process read a credential/honeyfile that could be exfiltrated."
            .to_string(),
        evidence: vec![e.clone()],
    })
}

fn suspicious_exec_rule(e: &Event) -> Option<Finding> {
    let EventKind::ProcessExec { argv } = &e.kind else {
        return None;
    };
    if argv.is_empty() {
        return None;
    }
    let cmdline = argv.join(" ").to_lowercase();
    let suspicious_bins = [
        "curl",
        "wget",
        "nc",
        "netcat",
        "nohup",
        "crontab",
        "systemctl",
    ];
    let shell_inline = ["bash -c", "sh -c", "python -c", "node -e", "perl -e"];

    if suspicious_bins.iter().any(|b| cmdline.contains(b))
        || shell_inline.iter().any(|p| cmdline.contains(p))
    {
        return Some(Finding {
            title: format!("Suspicious process execution: {}", argv.join(" ")),
            severity: Severity::High,
            score: SUSPICIOUS_EXEC_SCORE,
            explanation:
                "Command often used for downloads, inline shell execution, or persistence."
                    .to_string(),
            evidence: vec![e.clone()],
        });
    }
    None
}

fn outbound_network_rule(e: &Event) -> Option<Finding> {
    let EventKind::NetworkConnect { address, port } = &e.kind else {
        return None;
    };
    Some(Finding {
        title: format!(
            "Outbound network connection: {address}:{}",
            port.unwrap_or(0)
        ),
        severity: Severity::Medium,
        score: NETWORK_SCORE,
        explanation: "The process initiated an outbound connection.".to_string(),
        evidence: vec![e.clone()],
    })
}

fn persistence_rule(e: &Event) -> Option<Finding> {
    let EventKind::FileWrite { path } = &e.kind else {
        return None;
    };
    let p = path.to_lowercase();
    let targets = [
        ".bashrc",
        ".zshrc",
        ".profile",
        "/etc/cron",
        "crontab",
        "/etc/systemd",
    ];
    if targets.iter().any(|t| p.contains(t)) {
        return Some(Finding {
            title: format!("Potential persistence write: {path}"),
            severity: Severity::Critical,
            score: PERSISTENCE_SCORE,
            explanation: "Modified a location commonly associated with persistence.".to_string(),
            evidence: vec![e.clone()],
        });
    }
    None
}

fn chmod_rule(e: &Event) -> Option<Finding> {
    let EventKind::PermissionChange { path, mode } = &e.kind else {
        return None;
    };
    if mode.starts_with('7') {
        return Some(Finding {
            title: format!("Executable permission change: {path} ({mode})"),
            severity: Severity::Medium,
            score: CHMOD_SCORE,
            explanation: "Assigned elevated permissions that could activate a payload.".to_string(),
            evidence: vec![e.clone()],
        });
    }
    None
}

fn obfuscation_rule(e: &Event) -> Option<Finding> {
    let EventKind::ProcessExec { argv } = &e.kind else {
        return None;
    };
    let cmdline = argv.join(" ").to_lowercase();
    let patterns = ["base64 -d", "curl ", "| bash", "| sh", "eval(", "python -c"];
    let long_inline = cmdline.len() > 240;
    if patterns.iter().any(|p| cmdline.contains(p)) && (cmdline.contains('|') || long_inline) {
        return Some(Finding {
            title: "Command obfuscation indicator".to_string(),
            severity: Severity::High,
            score: OBFUSCATION_SCORE,
            explanation: "Detected obfuscated execution pattern (pipe shell/base64/eval)."
                .to_string(),
            evidence: vec![e.clone()],
        });
    }
    None
}

fn secret_then_network_rule(events: &[Event]) -> Option<Finding> {
    let mut secret_event: Option<Event> = None;
    for e in events {
        if sensitive_file_access_rule(e).is_some() {
            secret_event = Some(e.clone());
        }
        if matches!(e.kind, EventKind::NetworkConnect { .. }) {
            if let Some(secret) = &secret_event {
                let dt = e.timestamp - secret.timestamp;
                if dt <= Duration::seconds(20) {
                    return Some(Finding {
                        title: "Correlation: secret access followed by network".to_string(),
                        severity: Severity::Critical,
                        score: CORRELATION_SECRET_NET,
                        explanation:
                            "Secret access quickly followed by an outbound network connection."
                                .to_string(),
                        evidence: vec![secret.clone(), e.clone()],
                    });
                }
            }
        }
    }
    None
}

fn suspicious_triad_rule(events: &[Event]) -> Option<Finding> {
    let has_secret = events
        .iter()
        .any(|e| sensitive_file_access_rule(e).is_some());
    let has_net = events
        .iter()
        .any(|e| matches!(e.kind, EventKind::NetworkConnect { .. }));
    let has_exec = events.iter().any(|e| suspicious_exec_rule(e).is_some());
    if has_secret && has_net && has_exec {
        return Some(Finding {
            title: "Multi-signal escalation".to_string(),
            severity: Severity::Critical,
            score: CORRELATION_TRIAD,
            explanation: "Combination of secret access + suspicious command + outbound network."
                .to_string(),
            evidence: events.iter().take(3).cloned().collect(),
        });
    }
    None
}

fn dedup_findings(findings: &mut Vec<Finding>) {
    let mut seen = HashSet::new();
    findings.retain(|f| seen.insert((f.title.clone(), f.score)));
}

fn summary_for(verdict: Verdict, findings: &[Finding]) -> String {
    match verdict {
        Verdict::Ok => "No strongly suspicious behavior observed.".to_string(),
        Verdict::Warning => "Low-to-moderate suspicious signals were observed.".to_string(),
        Verdict::HighRisk => {
            if findings.iter().any(|f| f.title.contains("secret")) {
                "Behavior is consistent with secret discovery and risky activity.".to_string()
            } else {
                "Multiple risk indicators were observed.".to_string()
            }
        }
        Verdict::Dangerous => {
            "Dangerous behavior: signal combination is consistent with exfiltration/persistence."
                .to_string()
        }
    }
}

#[cfg(test)]
mod tests {
    use chrono::Utc;

    use super::evaluate;
    use crate::core::types::{Event, EventKind, Verdict};
    use crate::monitor::parser::parse_strace_line_with_fallback_pid;

    #[test]
    fn secret_plus_network_escalates_score() {
        let events = vec![
            Event {
                timestamp: Utc::now(),
                pid: 1,
                ppid: None,
                uid: None,
                comm: None,
                source: None,
                kind: EventKind::FileRead {
                    path: "/tmp/home/.ssh/id_rsa".to_string(),
                },
                raw: String::new(),
            },
            Event {
                timestamp: Utc::now(),
                pid: 1,
                ppid: None,
                uid: None,
                comm: None,
                source: None,
                kind: EventKind::NetworkConnect {
                    address: "8.8.8.8".to_string(),
                    port: Some(443),
                },
                raw: String::new(),
            },
        ];
        let out = evaluate(&events);
        assert!(out.score >= 100);
        assert!(matches!(
            out.verdict,
            Verdict::Dangerous | Verdict::HighRisk
        ));
    }

    #[test]
    fn parity_like_with_strace_events() {
        let mut events = Vec::new();
        let e1 = parse_strace_line_with_fallback_pid(
            r#"3333 openat(AT_FDCWD, "/tmp/home/.ssh/id_rsa", O_RDONLY) = 3"#,
            None,
        )
        .expect("secret read");
        let e2 = parse_strace_line_with_fallback_pid(
            r#"3333 execve("/usr/bin/curl", ["curl", "http://x"], 0x7ffc) = 0"#,
            None,
        )
        .expect("exec");
        let e3 = parse_strace_line_with_fallback_pid(
            r#"3333 connect(5, {sa_family=AF_INET, sin_port=htons(443), sin_addr=inet_addr("8.8.8.8")}, 16) = 0"#,
            None,
        )
        .expect("connect");
        events.push(e1);
        events.push(e2);
        events.push(e3);

        let out = evaluate(&events);
        assert!(out.score >= 100);
        assert!(matches!(out.verdict, Verdict::Dangerous));
    }
}
