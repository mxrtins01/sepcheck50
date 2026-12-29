use serde_json::Value;
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
};

fn cli(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sepcheck50"))
        .args(args)
        .output()
        .expect("execute CLI")
}

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .find(|dir| dir.join("contracts/ref-sep50/Cargo.toml").is_file())
        .expect("locate workspace root")
        .to_path_buf()
}

fn ensure_ref_sep50_wasm_path() -> PathBuf {
    let root = workspace_root();
    let target_dir = root.join("target/test-wasm");
    let wasm_path = target_dir.join("wasm32v1-none/release/ref_sep50.wasm");
    if !wasm_path.is_file() {
        let status = Command::new(env!("CARGO"))
            .current_dir(&root)
            .env("STELLAR_CLI_VERSION", "30.0.0")
            .args([
                "build",
                "--package",
                "ref-sep50",
                "--target",
                "wasm32v1-none",
                "--release",
                "--target-dir",
            ])
            .arg(&target_dir)
            .status()
            .expect("build ref-sep50 wasm32v1-none");
        assert!(status.success());
    }
    wasm_path
}

#[test]
fn help_and_version_are_available() {
    let output = cli(&["--help"]);
    assert!(output.status.success());
    let help = String::from_utf8(output.stdout).unwrap();
    assert!(help.contains("run"));
    assert!(help.contains("inspect"));
    assert!(help.contains("spec"));

    let output = cli(&["run", "--help"]);
    assert!(output.status.success());
    let run_help = String::from_utf8(output.stdout).unwrap();
    assert!(run_help.contains("--wasm"));
    assert!(run_help.contains("Exit status"));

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
fn inspect_and_run_validate_compiled_ref_sep50_wasm_across_formats() {
    let wasm_path = ensure_ref_sep50_wasm_path();
    let wasm_arg = wasm_path.to_str().unwrap();

    let inspect_out = cli(&["inspect", "--wasm", wasm_arg, "--format", "json"]);
    assert!(inspect_out.status.success());
    let inspect_json: Value = serde_json::from_slice(&inspect_out.stdout).unwrap();
    assert_eq!(inspect_json["wasm_valid"], true);
    assert_eq!(inspect_json["footprint"]["protocol"]["protocol"], 30);
    assert!(
        inspect_json["footprint"]["defined_functions"]
            .as_u64()
            .unwrap()
            > 0
    );
    assert!(!inspect_json["footprint"]["imports"]
        .as_array()
        .unwrap()
        .is_empty());

    assert_eq!(inspect_json["has_contract_spec"], true);

    let run_out = cli(&[
        "run",
        "--wasm",
        wasm_arg,
        "--format",
        "json",
        "--name",
        "CLI Ref Collection",
        "--symbol",
        "CLIR",
    ]);
    assert!(
        run_out.status.success(),
        "expected exit 0, stderr: {}",
        String::from_utf8_lossy(&run_out.stderr)
    );
    let report: Value = serde_json::from_slice(&run_out.stdout).unwrap();
    assert_eq!(report["verdict"], "COMPLIANT");
    assert_eq!(report["summary"]["total_checks"], 28);
    assert_eq!(report["summary"]["passed_checks"], 28);
    assert_eq!(report["summary"]["failed_checks"], 0);

    let run_text = cli(&["run", "--wasm", wasm_arg, "--format", "text"]);
    assert!(run_text.status.success());
    let text = String::from_utf8(run_text.stdout).unwrap();
    assert!(text.contains("[COMPLIANT]"));
    assert!(text.contains("28/28 passed"));
}

#[test]
fn inspect_and_run_report_invalid_artifacts_with_exit_code_one() {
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

        let run_output = cli(&["run", "--wasm", filename, "--format", "json"]);
        assert_eq!(run_output.status.code(), Some(1));
        let run_report: Value = serde_json::from_slice(&run_output.stdout).unwrap();
        assert_eq!(run_report["verdict"], "INVALID_ARTIFACT");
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
        vec!["run"],
        vec!["spec", "--format", "xml"],
        vec!["spec", "--profile", "unknown"],
    ] {
        let output = cli(&args);
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        assert!(!output.stderr.is_empty());
    }

    let dir = tempfile::tempdir().unwrap();
    let empty_dir_out = cli(&["run", "--wasm", dir.path().to_str().unwrap()]);
    assert_eq!(empty_dir_out.status.code(), Some(2));

    let path = dir.path().join("missing.wasm");
    for subcmd in ["inspect", "run"] {
        let output = cli(&[subcmd, "--wasm", path.to_str().unwrap(), "--format", "json"]);
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        assert!(String::from_utf8(output.stderr)
            .unwrap()
            .contains("missing.wasm"));
    }
}
