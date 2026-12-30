use std::{
    env, fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Command,
};
use yaml_rust2::{Yaml, YamlLoader};

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .find(|dir| dir.join("action.yml").is_file())
        .expect("locate workspace root")
        .to_path_buf()
}

fn read(rel: &str) -> String {
    fs::read_to_string(root().join(rel)).unwrap_or_else(|e| panic!("{rel}: {e}"))
}

fn load_yaml(rel: &str) -> Yaml {
    let text = read(rel);
    assert!(!text.contains('\t'), "{rel} must be indented with spaces");
    let mut docs = YamlLoader::load_from_str(&text).unwrap_or_else(|e| panic!("{rel} YAML: {e}"));
    assert_eq!(docs.len(), 1, "{rel} must contain a single YAML document");
    docs.remove(0)
}

fn map_str<'a>(node: &'a Yaml, key: &str) -> &'a str {
    node[key]
        .as_str()
        .unwrap_or_else(|| panic!("expected string at `{key}`, got {:?}", node[key]))
}

fn composite_steps(action: &Yaml) -> &[Yaml] {
    assert_eq!(map_str(&action["runs"], "using"), "composite");
    action["runs"]["steps"]
        .as_vec()
        .expect("runs.steps must be a YAML sequence")
}

fn find_step_by_id<'a>(action: &'a Yaml, id: &str) -> &'a Yaml {
    composite_steps(action)
        .iter()
        .find(|step| step["id"].as_str() == Some(id))
        .unwrap_or_else(|| panic!("missing composite step with id `{id}`"))
}

fn ensure_ref_sep50_wasm_path() -> PathBuf {
    let root = root();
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
fn action_yaml_parses_with_required_composite_schema_and_cli_parity() {
    let action = load_yaml("action.yml");
    let mapping = action.as_hash().expect("action.yml root must be a mapping");
    for key in ["name", "description", "inputs", "outputs", "runs"] {
        assert!(
            mapping.contains_key(&Yaml::String(key.to_string())),
            "action.yml missing `{key}`"
        );
    }

    let inputs = &action["inputs"];
    assert_eq!(inputs["wasm"]["required"].as_bool(), Some(true));
    assert_eq!(inputs["format"]["default"].as_str(), Some("text"));
    assert_eq!(inputs["version"]["default"].as_str(), Some(""));
    assert!(inputs["base-uri"]["default"]
        .as_str()
        .unwrap()
        .starts_with("https://"));
    assert_eq!(
        map_str(&action["outputs"]["report"], "value"),
        "${{ steps.run.outputs.report }}"
    );

    let help_out = Command::new(env!("CARGO_BIN_EXE_sepcheck50"))
        .args(["run", "--help"])
        .output()
        .expect("run sepcheck50 run --help");
    assert!(help_out.status.success());
    let help = String::from_utf8(help_out.stdout).unwrap();
    for flag in ["--wasm", "--format", "--base-uri"] {
        assert!(help.contains(flag), "CLI `run --help` missing {flag}");
    }
}

#[test]
fn every_parsed_composite_step_declares_bash_and_isolates_inputs_in_env() {
    let action = load_yaml("action.yml");
    let steps = composite_steps(&action);
    assert!(steps.len() >= 3);

    for (idx, step) in steps.iter().enumerate() {
        assert_eq!(
            step["shell"].as_str(),
            Some("bash"),
            "step #{idx} must explicitly set `shell: bash`"
        );
        let script = map_str(step, "run");
        assert!(
            !script.contains("${{ inputs."),
            "step #{idx} interpolates `${{{{ inputs.* }}}}` directly inside `run`"
        );
    }
}

#[test]
fn toolchain_in_parsed_action_steps_matches_repository_pin() {
    let pin = read("rust-toolchain.toml");
    let version = pin
        .lines()
        .find_map(|l| l.strip_prefix("channel = "))
        .expect("channel in rust-toolchain.toml")
        .trim_matches('"');

    let action = load_yaml("action.yml");
    let install_step = find_step_by_id(&action, "install");
    let script = map_str(install_step, "run");
    assert!(
        script.contains(&format!("cargo +{version}")),
        "install step must pin +{version}"
    );
}

#[test]
fn ci_workflow_parses_and_covers_tests_clippy_testnet_oz_and_action() {
    let ci = load_yaml(".github/workflows/ci.yml");
    assert_eq!(map_str(&ci["permissions"], "contents"), "read");

    let push_branches: Vec<&str> = ci["on"]["push"]["branches"]
        .as_vec()
        .expect("on.push.branches sequence")
        .iter()
        .map(|b| b.as_str().expect("branch name"))
        .collect();
    assert!(push_branches.contains(&"main") && push_branches.contains(&"dev"));

    let jobs = ci["jobs"].as_hash().expect("jobs mapping");
    for required_job in ["test", "clippy", "action"] {
        assert!(
            jobs.contains_key(&Yaml::String(required_job.to_string())),
            "ci.yml missing `{required_job}` job"
        );
    }

    let mut all_runs = Vec::new();
    let mut local_action_invocations = 0usize;
    for (_, job) in jobs {
        let steps = job["steps"].as_vec().expect("job steps sequence");
        for step in steps {
            if let Some(uses) = step["uses"].as_str() {
                if uses == "./" {
                    local_action_invocations += 1;
                } else {
                    let (_, ver) = uses
                        .split_once('@')
                        .unwrap_or_else(|| panic!("unversioned action: {uses}"));
                    assert!(
                        ver.starts_with('v'),
                        "external action must pin @v<major>: {uses}"
                    );
                }
            }
            if let Some(run_cmd) = step["run"].as_str() {
                all_runs.push(run_cmd);
            }
        }
    }

    assert!(
        local_action_invocations >= 2,
        "CI should exercise local composite action on reference and OpenZeppelin artifacts"
    );
    for expected_cmd in [
        "cargo test --locked",
        "cargo fmt --all -- --check",
        "cargo clippy --locked --workspace --all-targets -- -D warnings",
        "bash scripts/verify_testnet.sh --fixture tests/data/testnet_rpc_sample.json",
        "bash scripts/verify_oz_examples.sh",
    ] {
        assert!(
            all_runs.iter().any(|cmd| cmd.contains(expected_cmd)),
            "ci.yml steps do not execute `{expected_cmd}`"
        );
    }
}

#[test]
fn executing_composite_run_step_writes_outputs_and_propagates_exit_codes() {
    let action = load_yaml("action.yml");
    let run_script = map_str(find_step_by_id(&action, "run"), "run");
    let bin_exe = PathBuf::from(env!("CARGO_BIN_EXE_sepcheck50"));
    let bin_dir = bin_exe.parent().expect("sepcheck50 binary directory");
    let path_env = format!(
        "{}:{}",
        bin_dir.display(),
        env::var("PATH").unwrap_or_default()
    );

    // 1. Compliant reference WASM produces exit 0, report output path, and Markdown summary.
    let temp = tempfile::tempdir().unwrap();
    let gh_output = temp.path().join("github_output");
    let gh_summary = temp.path().join("github_summary");
    fs::write(&gh_output, "").unwrap();
    fs::write(&gh_summary, "").unwrap();

    let wasm = ensure_ref_sep50_wasm_path();
    let ok_out = Command::new("bash")
        .arg("-c")
        .arg(run_script)
        .env("PATH", &path_env)
        .env("RUNNER_TEMP", temp.path())
        .env("GITHUB_OUTPUT", &gh_output)
        .env("GITHUB_STEP_SUMMARY", &gh_summary)
        .env("WASM", &wasm)
        .env("FORMAT", "markdown")
        .env("BASE_URI", "https://sep50.stellar.example/meta/")
        .output()
        .expect("execute composite run step on compliant WASM");
    assert!(
        ok_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&ok_out.stderr)
    );

    let output_kv = fs::read_to_string(&gh_output).unwrap();
    let report_path = output_kv
        .lines()
        .find_map(|line| line.strip_prefix("report="))
        .expect("report=<path> in GITHUB_OUTPUT");
    let report_body = fs::read_to_string(report_path).expect("read generated report file");
    let summary_body = fs::read_to_string(&gh_summary).unwrap();
    assert!(report_body.contains("COMPLIANT"));
    assert!(report_body.contains("28/28"));
    assert_eq!(report_body, summary_body);

    // 2. Non-compliant / invalid WASM propagates exit 1 even after writing GITHUB_STEP_SUMMARY.
    let bad_wasm = temp.path().join("broken.wasm");
    fs::write(&bad_wasm, b"\0asm\x01\0\0\0").unwrap();
    let gh_summary_fail = temp.path().join("github_summary_fail");
    fs::write(&gh_summary_fail, "").unwrap();

    let fail_out = Command::new("bash")
        .arg("-c")
        .arg(run_script)
        .env("PATH", &path_env)
        .env("RUNNER_TEMP", temp.path())
        .env("GITHUB_OUTPUT", &gh_output)
        .env("GITHUB_STEP_SUMMARY", &gh_summary_fail)
        .env("WASM", &bad_wasm)
        .env("FORMAT", "markdown")
        .env("BASE_URI", "https://sep50.stellar.example/meta/")
        .output()
        .expect("execute composite run step on defective WASM");
    assert_eq!(fail_out.status.code(), Some(1));
    assert!(fs::read_to_string(&gh_summary_fail)
        .unwrap()
        .contains("INVALID_ARTIFACT"));
}

#[test]
fn executing_composite_install_step_resolves_local_crates_io_and_git_fallback() {
    let action = load_yaml("action.yml");
    let install_script = map_str(find_step_by_id(&action, "install"), "run");

    let temp = tempfile::tempdir().unwrap();
    let fake_bin = temp.path().join("fake-bin");
    fs::create_dir_all(&fake_bin).unwrap();
    let log_file = temp.path().join("cargo-calls.log");

    // Stub `cargo` so we can verify exact resolution order without network installs.
    let cargo_stub = fake_bin.join("cargo");
    fs::write(
        &cargo_stub,
        format!(
            "#!/usr/bin/env bash\n\
             echo \"$*\" >> \"{}\"\n\
             if [[ \"$*\" == *\"--version 9.9.9\"* ]]; then exit 1; fi\n\
             exit 0\n",
            log_file.display()
        ),
    )
    .unwrap();
    let mut perms = fs::metadata(&cargo_stub).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&cargo_stub, perms).unwrap();

    let path_env = format!(
        "{}:{}",
        fake_bin.display(),
        env::var("PATH").unwrap_or_default()
    );
    let gh_path = temp.path().join("github_path");

    // Empty version and matching v0.1.0 both build directly from local ACTION_PATH.
    for ver in ["", "0.1.0", "v0.1.0"] {
        fs::write(&log_file, "").unwrap();
        fs::write(&gh_path, "").unwrap();
        let out = Command::new("bash")
            .arg("-c")
            .arg(install_script)
            .env("PATH", &path_env)
            .env("ACTION_PATH", root())
            .env("RUNNER_TEMP", temp.path())
            .env("GITHUB_PATH", &gh_path)
            .env("SEPCHECK50_VERSION", ver)
            .output()
            .expect("run install step");
        assert!(out.status.success(), "{ver}: {:?}", out);
        let calls = fs::read_to_string(&log_file).unwrap();
        assert_eq!(calls.lines().count(), 1);
        assert!(
            calls.contains("--path"),
            "expected local --path for `{ver}`, got: {calls}"
        );
    }

    // Unreleased/other version tries crates.io first, then falls back to git tag v9.9.9.
    fs::write(&log_file, "").unwrap();
    let fallback_out = Command::new("bash")
        .arg("-c")
        .arg(install_script)
        .env("PATH", &path_env)
        .env("ACTION_PATH", root())
        .env("RUNNER_TEMP", temp.path())
        .env("GITHUB_PATH", &gh_path)
        .env("SEPCHECK50_VERSION", "9.9.9")
        .output()
        .expect("run install fallback");
    assert!(fallback_out.status.success());
    let calls = fs::read_to_string(&log_file).unwrap();
    let lines: Vec<&str> = calls.lines().collect();
    assert_eq!(
        lines.len(),
        2,
        "expected crates.io then git fallback: {calls}"
    );
    assert!(lines[0].contains("--version 9.9.9"));
    assert!(lines[1].contains("--git https://github.com/mxrtins01/sepcheck50.git --tag v9.9.9"));

    // Malformed version string is rejected before invoking cargo.
    let bad_out = Command::new("bash")
        .arg("-c")
        .arg(install_script)
        .env("PATH", &path_env)
        .env("ACTION_PATH", root())
        .env("RUNNER_TEMP", temp.path())
        .env("GITHUB_PATH", &gh_path)
        .env("SEPCHECK50_VERSION", "0.1.0; uname")
        .output()
        .expect("run malformed version check");
    assert_eq!(bad_out.status.code(), Some(2));
}

#[test]
fn release_docs_and_licenses_match_manifest_and_recorded_testnet_sample() {
    let readme = read("README.md");
    let changelog = read("CHANGELOG.md");
    let apache = read("LICENSE-APACHE");
    let mit = read("LICENSE-MIT");

    assert!(apache.contains("Apache License") && apache.contains("Version 2.0"));
    assert!(mit.contains("MIT License") && mit.contains("Permission is hereby granted"));

    let version = env!("CARGO_PKG_VERSION");
    assert!(
        changelog.contains(&format!("## [{version}]")),
        "CHANGELOG.md missing section for {version}"
    );
    for doc_link in [
        "LICENSE-APACHE",
        "LICENSE-MIT",
        "contracts/mutants/README.md",
        "docs/extension-probes.md",
    ] {
        assert!(
            readme.contains(doc_link),
            "README.md missing link to {doc_link}"
        );
        assert!(
            root().join(doc_link).is_file(),
            "broken link target {doc_link}"
        );
    }

    let sample: serde_json::Value =
        serde_json::from_str(&read("tests/data/testnet_rpc_sample.json")).unwrap();
    let contract_id = sample["contract_id"]
        .as_str()
        .expect("recorded contract_id");
    assert!(
        readme.contains(contract_id),
        "README.md Testnet contract ID drifted from recorded sample ({contract_id})"
    );
    assert!(
        changelog.contains(contract_id),
        "CHANGELOG.md Testnet contract ID drifted from recorded sample ({contract_id})"
    );
}
