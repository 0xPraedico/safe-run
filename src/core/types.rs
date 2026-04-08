use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone)]
pub struct RuntimeConfig {
    pub verbose: bool,
    pub json: bool,
    pub quiet: bool,
    pub timeout_secs: u64,
    pub monitor_backend: MonitorBackendKind,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum MonitorBackendKind {
    Auto,
    Strace,
    Ebpf,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum Ecosystem {
    Node,
    Python,
    Rust,
    Go,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum EventKind {
    FileRead { path: String },
    FileWrite { path: String },
    ProcessExec { argv: Vec<String> },
    NetworkConnect { address: String, port: Option<u16> },
    PermissionChange { path: String, mode: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Event {
    pub timestamp: DateTime<Utc>,
    pub pid: i32,
    pub ppid: Option<i32>,
    pub uid: Option<u32>,
    pub comm: Option<String>,
    pub source: Option<String>,
    pub kind: EventKind,
    pub raw: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub title: String,
    pub severity: Severity,
    pub score: i32,
    pub explanation: String,
    pub evidence: Vec<Event>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum Verdict {
    Ok,
    Warning,
    HighRisk,
    Dangerous,
}

impl Verdict {
    pub fn from_score(score: i32) -> Self {
        match score {
            0..=24 => Verdict::Ok,
            25..=59 => Verdict::Warning,
            60..=99 => Verdict::HighRisk,
            _ => Verdict::Dangerous,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Verdict::Ok => "OK",
            Verdict::Warning => "WARNING",
            Verdict::HighRisk => "HIGH RISK",
            Verdict::Dangerous => "DANGEROUS",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StaticHit {
    pub file: String,
    pub pattern: String,
    pub excerpt: String,
    pub severity: Severity,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InspectReport {
    pub ecosystem: Ecosystem,
    pub risky_scripts: Vec<String>,
    pub suspicious_hits: Vec<StaticHit>,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunReport {
    pub command: Vec<String>,
    pub ecosystem: Ecosystem,
    pub score: i32,
    pub verdict: Verdict,
    pub events: Vec<Event>,
    pub findings: Vec<Finding>,
    pub summary: String,
    pub process_exit_code: Option<i32>,
    pub timed_out: bool,
}
