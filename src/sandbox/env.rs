use std::env;
use std::path::Path;

const SUSPICIOUS_ENV_KEYS: &[&str] = &[
    "_TOKEN",
    "_KEY",
    "_SECRET",
    "AWS_",
    "GITHUB_",
    "OPENAI_",
    "DATABASE_URL",
    "MNEMONIC",
    "PRIVATE_KEY",
];

pub fn sanitized_env(fake_home: &Path, pwd: &Path) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for (k, v) in env::vars() {
        if should_keep_env(&k) && !is_sensitive_key(&k) {
            out.push((k, v));
        }
    }
    upsert(&mut out, "HOME", fake_home.to_string_lossy().to_string());
    upsert(&mut out, "PWD", pwd.to_string_lossy().to_string());
    upsert(&mut out, "SAFE_RUN", "1".to_string());
    out
}

fn upsert(out: &mut Vec<(String, String)>, key: &str, value: String) {
    if let Some(existing) = out.iter_mut().find(|(k, _)| k == key) {
        existing.1 = value;
    } else {
        out.push((key.to_string(), value));
    }
}

fn should_keep_env(key: &str) -> bool {
    key == "PATH"
        || key == "TERM"
        || key == "LANG"
        || key == "HOME"
        || key == "PWD"
        || key.starts_with("LC_")
}

fn is_sensitive_key(key: &str) -> bool {
    SUSPICIOUS_ENV_KEYS
        .iter()
        .any(|needle| key.contains(needle))
}
