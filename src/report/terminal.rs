use owo_colors::OwoColorize;

use crate::core::types::{InspectReport, RunReport, Severity, Verdict};

pub fn print_run_report(report: &RunReport, verbose: bool, quiet: bool) {
    if !quiet {
        println!("{}", "[SAFE-RUN] Protected execution started".bold());
        println!("[SAFE-RUN] Ecosystem: {:?}", report.ecosystem);
        println!("[SAFE-RUN] Command: {}", report.command.join(" "));
        println!();
    }

    let verdict = match report.verdict {
        Verdict::Ok => report.verdict.as_str().green().to_string(),
        Verdict::Warning => report.verdict.as_str().yellow().to_string(),
        Verdict::HighRisk => report.verdict.as_str().bright_yellow().to_string(),
        Verdict::Dangerous => report.verdict.as_str().red().to_string(),
    };
    println!("Verdict: {}", verdict.bold());
    println!("Score: {}", report.score);
    if report.timed_out {
        println!("{}", "Process interrupted: timeout reached".yellow());
    }
    println!();

    if report.findings.is_empty() {
        println!("Top findings: none");
    } else {
        println!("Top findings:");
        for f in report.findings.iter().take(5) {
            let sev = severity_str(&f.severity);
            println!("- [{sev}] {}", f.title);
        }
    }
    println!();
    println!("Summary: {}", report.summary);
    println!(
        "Tip: dependency installation often needs network access, but secret file access is unusual."
    );

    if verbose {
        println!("\nEvent details (max 40):");
        for e in report.events.iter().take(40) {
            println!(
                "- src={} pid={} uid={:?} comm={:?} {:?}",
                e.source.as_deref().unwrap_or("unknown"),
                e.pid,
                e.uid,
                e.comm,
                e.kind
            );
        }
    }
}

pub fn print_inspect_report(report: &InspectReport, json_mode: bool) {
    if json_mode {
        return;
    }
    println!("{}", "[SAFE-RUN] Static inspection".bold());
    println!("Detected ecosystem: {:?}", report.ecosystem);
    println!();

    if report.risky_scripts.is_empty() {
        println!("Risky hooks/scripts: none detected");
    } else {
        println!("Risky hooks/scripts:");
        for s in &report.risky_scripts {
            println!("- {s}");
        }
    }

    println!();
    if report.suspicious_hits.is_empty() {
        println!("Suspicious patterns: no hits");
    } else {
        println!("Suspicious patterns:");
        for hit in report.suspicious_hits.iter().take(20) {
            println!(
                "- [{}] {} -> {} ({})",
                severity_str(&hit.severity),
                hit.pattern,
                hit.file,
                hit.excerpt
            );
        }
    }

    println!("\nSummary: {}", report.summary);
}

fn severity_str(sev: &Severity) -> &'static str {
    match sev {
        Severity::Info => "INFO",
        Severity::Low => "LOW",
        Severity::Medium => "MEDIUM",
        Severity::High => "HIGH",
        Severity::Critical => "CRITICAL",
    }
}
