// Workspace dev tool: malformed workspace layout fails via expect/unwrap exit paths.
#![allow(clippy::unwrap_used, clippy::expect_used)]
//! Workspace automation: `cargo xtask licenses`, `cargo xtask doctor`.

use std::path::Path;
use std::path::PathBuf;

const EXPECTED_LICENSE: &str = "BSD-3-Clause";

/// Codec crates pinned to contract layers.
const CODEC_CRATES: [&str; 1] = ["ledger-adapters"];

/// Journal persistence internals codec crates must not touch.
const JOURNAL_INTERNALS: [&str; 4] = [
    "ledger_journal::segment::",
    "ledger_journal::persistent",
    "ledger_journal::snapshot_store",
    "ledger_journal::archive::",
];

/// Role dependencies codec crates must not grow.
const ROLE_DEPENDENCIES: [&str; 1] = ["tokio"];

fn workspace_license(root: &Path) -> String {
    let text = std::fs::read_to_string(root.join("Cargo.toml")).expect("read workspace Cargo.toml");
    let mut in_package = false;
    for line in text.lines() {
        if line.trim() == "[workspace.package]" {
            in_package = true;
            continue;
        }
        if in_package && line.trim().starts_with('[') {
            break;
        }
        if in_package
            && let Some(value) = line.split_once('=')
            && value.0.trim() == "license"
        {
            return value.1.trim().trim_matches('"').to_string();
        }
    }
    panic!("[workspace.package] license not found");
}

fn license_from_line(line: &str) -> Option<String> {
    let trimmed = line.trim();
    if trimmed == "license.workspace = true" {
        return Some("workspace".to_string());
    }
    if let Some((key, value)) = trimmed.split_once('=')
        && key.trim() == "license"
    {
        return Some(value.trim().trim_matches('"').to_string());
    }
    None
}

fn package_name(manifest_text: &str) -> Option<String> {
    let mut in_package = false;
    for line in manifest_text.lines() {
        if line.trim() == "[package]" {
            in_package = true;
            continue;
        }
        if in_package && line.trim().starts_with('[') {
            break;
        }
        if in_package
            && let Some((key, value)) = line.split_once('=')
            && key.trim() == "name"
        {
            return Some(value.trim().trim_matches('"').to_string());
        }
    }
    None
}

fn internal_dependencies(manifest_text: &str, workspace_names: &[String]) -> Vec<String> {
    let mut in_deps = false;
    let mut found = Vec::new();
    for line in manifest_text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') {
            in_deps = trimmed == "[dependencies]";
            continue;
        }
        if in_deps
            && let Some((key, _)) = trimmed.split_once('=')
            && workspace_names.iter().any(|n| n == key.trim())
        {
            found.push(key.trim().to_string());
        }
    }
    found.sort();
    found.dedup();
    found
}

fn rust_sources(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(current) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&current) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().is_some_and(|ext| ext == "rs") {
                out.push(path);
            }
        }
    }
    out.sort();
    out
}

fn cmd_licenses(root: &Path) {
    let crates_dir = root.join("crates");
    let ws_license = workspace_license(root);
    let mut failures = 0usize;

    if ws_license != EXPECTED_LICENSE {
        eprintln!("workspace license mismatch: expected {EXPECTED_LICENSE}, got {ws_license:?}");
        failures += 1;
    }

    let mut manifests: Vec<(String, PathBuf, String)> = Vec::new();
    let mut collect = |dir: &Path| {
        if let Ok(entries) = std::fs::read_dir(dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                let manifest = path.join("Cargo.toml");
                if path.is_dir() && manifest.exists() {
                    let text = std::fs::read_to_string(&manifest).unwrap_or_default();
                    let name = package_name(&text).unwrap_or_else(|| {
                        path.file_name()
                            .map(|n| n.to_string_lossy().to_string())
                            .unwrap_or_default()
                    });
                    manifests.push((name, path, text));
                }
            }
        }
    };
    collect(&crates_dir);
    let xtask_manifest = root.join("xtask").join("Cargo.toml");
    if xtask_manifest.exists() {
        let text = std::fs::read_to_string(&xtask_manifest).unwrap_or_default();
        let name = package_name(&text).unwrap_or_else(|| "xtask".to_string());
        manifests.push((name, root.join("xtask"), text));
    }

    for (name, _, text) in &manifests {
        let license_line = text
            .lines()
            .find(|line| {
                let t = line.trim_start();
                t.starts_with("license") || t.starts_with("license.workspace")
            })
            .and_then(license_from_line)
            .unwrap_or_default();
        let actual = if license_line == "workspace" {
            ws_license.clone()
        } else {
            license_line
        };
        if actual != EXPECTED_LICENSE {
            eprintln!("license mismatch: {name}: expected {EXPECTED_LICENSE}, got {actual:?}");
            failures += 1;
        } else {
            println!("ok: {name} ({actual})");
        }
    }

    let names: Vec<String> = manifests.iter().map(|(n, _, _)| n.clone()).collect();
    for codec in CODEC_CRATES {
        let Some((_, dir, text)) = manifests.iter().find(|(n, _, _)| n == codec) else {
            continue;
        };
        let allowed_engines = ["ledger-format", "ledger-journal"];
        let adapter_deps = internal_dependencies(text, &names);
        let engine_deps: Vec<&String> = adapter_deps
            .iter()
            .filter(|d| d.starts_with("ledger-") || d.starts_with("ldgr-"))
            .collect();
        let mut codec_failures = 0usize;
        for dep in engine_deps {
            if !allowed_engines.contains(&dep.as_str()) {
                eprintln!(
                    "codec boundary violation: {codec} depends on {dep}; codec crates may \
                     depend only on contract layers {allowed_engines:?}"
                );
                failures += 1;
                codec_failures += 1;
            }
        }
        for pattern in JOURNAL_INTERNALS {
            let hits: Vec<PathBuf> = rust_sources(dir)
                .into_iter()
                .filter(|path| {
                    std::fs::read_to_string(path)
                        .map(|source| source.contains(pattern))
                        .unwrap_or(false)
                })
                .collect();
            if !hits.is_empty() {
                eprintln!(
                    "codec boundary violation: {codec} references journal internal {pattern} in {} file(s); \
                     codecs speak envelopes and entry kinds only",
                    hits.len()
                );
                failures += 1;
                codec_failures += 1;
            }
        }
        for role_dep in ROLE_DEPENDENCIES {
            if text
                .lines()
                .any(|line| line.trim().starts_with(role_dep) && line.contains('='))
            {
                eprintln!(
                    "codec boundary violation: {codec} declares role dependency {role_dep}; \
                     codecs must not pull in async runtimes"
                );
                failures += 1;
                codec_failures += 1;
            }
        }
        if codec_failures == 0 {
            println!("ok: {codec} stays a contract-layer codec");
        }
    }

    if failures > 0 {
        eprintln!("{failures} total violation(s)");
        std::process::exit(1);
    }
    println!("licenses: all crates use {EXPECTED_LICENSE}");
}

fn check(name: &str, ok: bool, failures: &mut usize) {
    if ok {
        println!("ok: {name}");
    } else {
        eprintln!("fail: {name}");
        *failures += 1;
    }
}

fn git_tracks(root: &Path, path: &str) -> bool {
    let output = std::process::Command::new("git")
        .args(["ls-files", "--error-unmatch", path])
        .current_dir(root)
        .output();
    output.map(|out| out.status.success()).unwrap_or(false)
}

fn cmd_doctor(root: &Path) {
    let mut failures = 0usize;

    let toolchain_text = std::fs::read_to_string(root.join("rust-toolchain.toml"));
    let toolchain_ok = toolchain_text
        .as_deref()
        .ok()
        .is_some_and(|text| text.contains("1.97"));
    check(
        "rust-toolchain.toml exists and pins channel 1.97",
        toolchain_ok,
        &mut failures,
    );

    let wasm_ok = toolchain_text
        .as_deref()
        .ok()
        .is_some_and(|text| text.contains("wasm32-wasip1"));
    check(
        "wasm32-wasip1 target declared in rust-toolchain.toml",
        wasm_ok,
        &mut failures,
    );

    let lockfile_ok = root.join("Cargo.lock").exists() && git_tracks(root, "Cargo.lock");
    check(
        "Cargo.lock exists at the repo root and is tracked by git",
        lockfile_ok,
        &mut failures,
    );

    let workflows_dir = root.join(".github").join("workflows");
    let workflows_ok = workflows_dir.is_dir();
    check(
        ".github/workflows directory exists",
        workflows_ok,
        &mut failures,
    );
    if workflows_ok {
        let mut files: Vec<_> = std::fs::read_dir(&workflows_dir)
            .expect("read workflows dir")
            .map(|entry| entry.expect("workflows dir entry").path())
            .filter(|path| {
                path.extension()
                    .and_then(|ext| ext.to_str())
                    .is_some_and(|ext| ext == "yml" || ext == "yaml")
            })
            .collect();
        files.sort();
        if files.is_empty() {
            check("at least one workflow file present", false, &mut failures);
        }
        for file in files {
            let name = file
                .file_name()
                .expect("workflow file name")
                .to_string_lossy()
                .to_string();
            let ok = std::fs::read_to_string(&file)
                .map(|text| !text.trim().is_empty() && text.contains("jobs:"))
                .unwrap_or(false);
            let label = format!("workflow {name} is non-empty and declares jobs");
            check(&label, ok, &mut failures);
        }
        println!(
            "note: workflow YAML gets a structural check only; full parsing needs a yaml dependency and is skipped"
        );
    }

    if failures > 0 {
        eprintln!("{failures} doctor check(s) failed");
        std::process::exit(1);
    }
    println!("doctor: environment is ready (toolchain, lockfile, wasm target, workflows)");
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        eprintln!("usage: cargo xtask <licenses|doctor>");
        std::process::exit(2);
    }

    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("xtask must live one level below the workspace root");

    match args[1].as_str() {
        "licenses" => cmd_licenses(root),
        "doctor" => cmd_doctor(root),
        other => {
            eprintln!("unknown subcommand: {other}");
            eprintln!("usage: cargo xtask <licenses|doctor>");
            std::process::exit(2);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn internal_dependencies_skip_dev_and_external() {
        let manifest = "\
[dependencies]\n\nledger-journal = { path = ../ledger-journal }\nserde_json = 1\ntokio.workspace = true\n\n[dev-dependencies]\nledger-explorer = { path = ../ledger-explorer }\n";
        let ws = vec!["ledger-journal".to_string(), "ledger-explorer".to_string()];
        let deps = internal_dependencies(manifest, &ws);
        assert_eq!(deps, vec!["ledger-journal".to_string()]);
    }

    #[test]
    fn license_from_line_parses_workspace_and_explicit() {
        assert_eq!(
            license_from_line("license.workspace = true"),
            Some("workspace".to_string())
        );
        assert_eq!(
            license_from_line("license = \"BSD-3-Clause\""),
            Some("BSD-3-Clause".to_string())
        );
    }

    #[test]
    fn package_and_internals_parsing() {
        assert_eq!(
            package_name("[package]\nname = \"x\"\n"),
            Some("x".to_string())
        );
        assert_eq!(package_name("[dependencies]\nname = \"y\"\n"), None);
    }
}
