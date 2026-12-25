use serde_json::Value;
use std::{
    fs,
    process::{Command, Output},
};

fn cli(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sepcheck50"))
        .args(args)
        .output()
        .expect("execute CLI")
}

#[test]
fn help_and_version_are_available() {
    let output = cli(&["--help"]);
    assert!(output.status.success());
    let help = String::from_utf8(output.stdout).unwrap();
    assert!(help.contains("inspect"));
    assert!(help.contains("spec"));
    let output = cli(&["inspect", "--help"]);
    assert!(output.status.success());
    let help = String::from_utf8(output.stdout).unwrap();
    assert!(help.contains("Exit status"));
    assert!(help.contains("--wasm"));
    let output = cli(&["--version"]);
    assert!(output.status.success());
    assert!(String::from_utf8(output.stdout)
        .unwrap()
        .contains(env!("CARGO_PKG_VERSION")));
}

#[test]
fn spec_filters_the_catalog_and_renders_each_format() {
    let output = cli(&["spec", "--profile", "royalties", "--format", "json"]);
    assert!(output.status.success());
    assert!(output.stderr.is_empty());
    let catalog: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(catalog["protocol"], 30);
    assert_eq!(catalog["profile_filter"], "royalties");
    let functions = catalog["functions"].as_array().unwrap();
    assert!(!functions.is_empty());
    assert!(functions
        .iter()
        .all(|function| function["profile"] == "royalties"));

    let output = cli(&["spec"]);
    assert!(output.status.success());
    assert!(String::from_utf8(output.stdout)
        .unwrap()
        .contains("SEP-50 Canonical Specification (all profiles)"));

    let output = cli(&["spec", "--profile", "core", "--format", "markdown"]);
    assert!(output.status.success());
    assert!(String::from_utf8(output.stdout)
        .unwrap()
        .starts_with("# SEP-50 Canonical Specification (`core`)"));
}

#[test]
fn inspect_reports_invalid_artifacts_with_a_failure_status() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("contract with spaces.wasm");
    let filename = path.to_str().unwrap();

    for (bytes, wasm_valid) in [
        (b"invalid".as_slice(), false),
        (b"\0asm\x01\0\0\0".as_slice(), true),
    ] {
        fs::write(&path, bytes).unwrap();
        let output = cli(&["inspect", "--wasm", filename, "--format", "json"]);
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stderr.is_empty());
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["wasm_valid"], wasm_valid);
        assert_eq!(report["has_contract_spec"], false);
        assert_eq!(report["byte_size"], bytes.len());
        assert_eq!(report["sha256"], sepcheck50::sha256_hex(bytes));
    }

    let output = cli(&["inspect", "--wasm", filename]);
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8(output.stdout)
        .unwrap()
        .contains("INTERFACE_INVALID"));
}

#[test]
fn invalid_arguments_and_missing_files_are_usage_errors() {
    for args in [
        vec!["inspect"],
        vec!["spec", "--format", "xml"],
        vec!["spec", "--profile", "unknown"],
    ] {
        let output = cli(&args);
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        assert!(!output.stderr.is_empty());
    }

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("missing.wasm");
    let output = cli(&[
        "inspect",
        "--wasm",
        path.to_str().unwrap(),
        "--format",
        "json",
    ]);
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8(output.stderr)
        .unwrap()
        .contains("missing.wasm"));
}
