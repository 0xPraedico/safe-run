use std::fs;
use std::path::Path;

use anyhow::{Result, bail};
use serde_json::Value;

use crate::core::types::Ecosystem;

pub fn detect_ecosystem<P: AsRef<Path>>(root: P) -> Ecosystem {
    let root = root.as_ref();
    if root.join("package.json").exists() {
        return Ecosystem::Node;
    }
    if root.join("requirements.txt").exists()
        || root.join("pyproject.toml").exists()
        || root.join("setup.py").exists()
    {
        return Ecosystem::Python;
    }
    if root.join("Cargo.toml").exists() {
        return Ecosystem::Rust;
    }
    if root.join("go.mod").exists() {
        return Ecosystem::Go;
    }
    Ecosystem::Unknown
}

pub fn infer_install_command<P: AsRef<Path>>(root: P) -> Result<Vec<String>> {
    let root = root.as_ref();
    match detect_ecosystem(root) {
        Ecosystem::Node => {
            if root.join("pnpm-lock.yaml").exists() {
                Ok(vec!["pnpm".into(), "install".into()])
            } else if root.join("yarn.lock").exists() {
                Ok(vec!["yarn".into(), "install".into()])
            } else {
                Ok(vec!["npm".into(), "install".into()])
            }
        }
        Ecosystem::Python => {
            if root.join("requirements.txt").exists() {
                Ok(vec![
                    "pip".into(),
                    "install".into(),
                    "-r".into(),
                    "requirements.txt".into(),
                ])
            } else if root.join("poetry.lock").exists() {
                Ok(vec!["poetry".into(), "install".into()])
            } else if root.join("pyproject.toml").exists() {
                Ok(vec!["pip".into(), "install".into(), ".".into()])
            } else {
                bail!("Python project detected but install command is ambiguous")
            }
        }
        Ecosystem::Rust => Ok(vec!["cargo".into(), "build".into()]),
        Ecosystem::Go => Ok(vec!["go".into(), "build".into(), "./...".into()]),
        Ecosystem::Unknown => bail!("Unable to infer an install command"),
    }
}

pub fn infer_start_command<P: AsRef<Path>>(root: P) -> Result<Vec<String>> {
    let root = root.as_ref();
    match detect_ecosystem(root) {
        Ecosystem::Node => {
            let scripts = read_node_scripts(root.join("package.json"));
            if scripts.contains_key("dev") {
                Ok(vec!["npm".into(), "run".into(), "dev".into()])
            } else if scripts.contains_key("start") {
                Ok(vec!["npm".into(), "start".into()])
            } else {
                bail!("Node project detected but dev/start script was not found")
            }
        }
        Ecosystem::Python => {
            if root.join("main.py").exists() {
                Ok(vec!["python".into(), "main.py".into()])
            } else if root.join("app.py").exists() {
                Ok(vec!["python".into(), "app.py".into()])
            } else {
                bail!("Python project detected but no obvious main.py/app.py entrypoint")
            }
        }
        Ecosystem::Rust => Ok(vec!["cargo".into(), "run".into()]),
        Ecosystem::Go => Ok(vec!["go".into(), "run".into(), ".".into()]),
        Ecosystem::Unknown => bail!("Unable to infer a start command"),
    }
}

pub fn read_node_scripts<P: AsRef<Path>>(
    package_json: P,
) -> std::collections::HashMap<String, String> {
    let mut out = std::collections::HashMap::new();
    let Ok(raw) = fs::read_to_string(package_json) else {
        return out;
    };
    let Ok(v) = serde_json::from_str::<Value>(&raw) else {
        return out;
    };
    if let Some(scripts) = v.get("scripts").and_then(|s| s.as_object()) {
        for (k, v) in scripts {
            if let Some(s) = v.as_str() {
                out.insert(k.to_string(), s.to_string());
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use std::fs;

    use tempfile::TempDir;

    use super::{detect_ecosystem, infer_install_command};
    use crate::core::types::Ecosystem;

    #[test]
    fn detects_node() {
        let d = TempDir::new().expect("tmp dir");
        fs::write(d.path().join("package.json"), "{}").expect("write package");
        assert_eq!(detect_ecosystem(d.path()), Ecosystem::Node);
    }

    #[test]
    fn rust_install_command_is_cargo_build() {
        let d = TempDir::new().expect("tmp dir");
        fs::write(
            d.path().join("Cargo.toml"),
            "[package]\nname='x'\nversion='0.1.0'\n",
        )
        .expect("write cargo");
        let cmd = infer_install_command(d.path()).expect("install command");
        assert_eq!(cmd, vec!["cargo", "build"]);
    }
}
