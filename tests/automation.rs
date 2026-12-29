use std::{
    fs,
    path::{Path, PathBuf},
};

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

/// Top-level keys of a simple block-style YAML file (indent 0, `key:`).
fn top_level_keys(text: &str) -> Vec<&str> {
    text.lines()
        .filter(|l| !l.starts_with([' ', '#', '-']) && l.contains(':'))
        .map(|l| l.split(':').next().unwrap())
        .collect()
}

fn no_tabs(text: &str, name: &str) {
    assert!(!text.contains('\t'), "{name} must be indented with spaces");
}

#[test]
fn action_declares_required_metadata_and_composite_runtime() {
    let text = read("action.yml");
    no_tabs(&text, "action.yml");
    let keys = top_level_keys(&text);
    for key in ["name", "description", "inputs", "outputs", "runs"] {
        assert!(keys.contains(&key), "action.yml lacks `{key}`");
    }
    assert!(text.contains("using: composite"));
}

#[test]
fn action_inputs_match_cli_flags() {
    let text = read("action.yml");
    assert!(text.contains("wasm:\n    description"));
    assert!(text.contains("required: true"));
    for flag in ["--wasm", "--format", "--base-uri"] {
        assert!(text.contains(flag), "action does not pass {flag}");
    }
    let cli = read("src/main.rs");
    for name in ["wasm", "format", "base_uri"] {
        assert!(cli.contains(&format!("{name}:")), "CLI lost `{name}`");
    }
}

#[test]
fn action_passes_inputs_through_env_not_inline_expressions() {
    // Interpolating `${{ inputs.* }}` inside a run script allows shell injection.
    let text = read("action.yml");
    for block in text.split("run: |").skip(1) {
        let script = block.split("\n    - ").next().unwrap();
        let script = script.split("env:").next().unwrap();
        assert!(
            !script.contains("${{ inputs."),
            "inline input in run script:\n{script}"
        );
    }
}

#[test]
fn every_composite_shell_step_declares_a_shell() {
    let text = read("action.yml");
    let steps = text.matches("\n    - name:").count();
    assert!(steps >= 3);
    assert_eq!(text.matches("shell: bash").count(), steps);
}

#[test]
fn ci_runs_tests_and_clippy_with_warnings_denied() {
    let text = read(".github/workflows/ci.yml");
    no_tabs(&text, "ci.yml");
    assert!(text.contains("cargo test --locked"));
    assert!(text.contains("cargo clippy --locked --workspace --all-targets -- -D warnings"));
    assert!(text.contains("wasm32v1-none"));
    assert!(
        text.contains("permissions:\n  contents: read"),
        "CI must use read-only token"
    );
}

#[test]
fn ci_checks_out_pinned_major_versions_only() {
    let text = read(".github/workflows/ci.yml");
    for line in text
        .lines()
        .filter(|l| l.contains("uses:") && !l.contains("uses: ./"))
    {
        let (_, version) = line
            .split_once('@')
            .expect("action reference lacks a version");
        assert!(version.trim().starts_with('v'), "unpinned action: {line}");
    }
}

#[test]
fn ci_exercises_the_local_action_and_offline_testnet_check() {
    let text = read(".github/workflows/ci.yml");
    assert!(text.contains("uses: ./"));
    assert!(text.contains("scripts/verify_testnet.sh --fixture tests/data/testnet_rpc_sample.json"));
}

#[test]
fn toolchain_in_action_matches_repository_pin() {
    let pin = read("rust-toolchain.toml");
    let version = pin
        .lines()
        .find_map(|l| l.strip_prefix("channel = "))
        .unwrap()
        .trim_matches('"');
    assert!(read("action.yml").contains(&format!("+{version}")));
}
