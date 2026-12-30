use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
};

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .find(|dir| dir.join("scripts/verify_testnet.sh").is_file())
        .expect("locate workspace root")
        .to_path_buf()
}

fn script(args: &[&str]) -> Output {
    Command::new("bash")
        .arg(root().join("scripts/verify_testnet.sh"))
        .args(args)
        .output()
        .expect("run verify_testnet.sh")
}

fn sample() -> serde_json::Value {
    let text = fs::read_to_string(root().join("tests/data/testnet_rpc_sample.json")).unwrap();
    serde_json::from_str(&text).unwrap()
}

/// Writes a mutated copy of the sample and runs the script's offline check on it.
fn check_mutated(mutate: impl FnOnce(&mut serde_json::Value)) -> (bool, String) {
    let mut value = sample();
    mutate(&mut value);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("sample.json");
    fs::write(&path, serde_json::to_vec_pretty(&value).unwrap()).unwrap();
    let out = script(&["--fixture", path.to_str().unwrap()]);
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn committed_sample_passes_the_offline_check() {
    let out = script(&[
        "--fixture",
        root()
            .join("tests/data/testnet_rpc_sample.json")
            .to_str()
            .unwrap(),
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("fixture OK"));

    let value = sample();
    assert_eq!(value["network"]["result"]["protocolVersion"], 30);
    assert_eq!(value["latest_ledger"]["result"]["protocolVersion"], 30);
    let contract_id = value["contract_id"].as_str().expect("recorded contract_id");
    assert_eq!(contract_id.len(), 56);
    assert!(contract_id.starts_with('C'));
}

#[test]
fn committed_sample_stays_small_and_sanitized() {
    let path = root().join("tests/data/testnet_rpc_sample.json");
    let text = fs::read_to_string(&path).unwrap();
    assert!(
        text.len() < 4096,
        "sample should stay a few lines of RPC output"
    );
    assert!(!text.contains("secret"));
    let strkey_secret = text
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|w| w.len() == 56 && w.starts_with('S'));
    assert!(!strkey_secret, "sample must not embed secret seeds");
}

#[test]
fn unhealthy_node_is_rejected() {
    let (ok, err) = check_mutated(|v| v["health"]["result"]["status"] = "unhealthy".into());
    assert!(!ok);
    assert!(err.contains("not healthy"), "{err}");
}

#[test]
fn inverted_ledger_window_is_rejected() {
    let (ok, _) = check_mutated(|v| v["health"]["result"]["oldestLedger"] = 99_999_999.into());
    assert!(!ok);
}

#[test]
fn public_network_passphrase_is_rejected() {
    let (ok, err) = check_mutated(|v| {
        v["network"]["result"]["passphrase"] =
            "Public Global Stellar Network ; September 2015".into()
    });
    assert!(!ok);
    assert!(err.contains("unexpected network passphrase"), "{err}");
}

#[test]
fn pre_protocol_30_responses_are_rejected() {
    let (ok, err) = check_mutated(|v| v["network"]["result"]["protocolVersion"] = 25.into());
    assert!(!ok);
    assert!(err.contains("protocolVersion must be >= 30"), "{err}");

    let (ok, err) = check_mutated(|v| v["latest_ledger"]["result"]["protocolVersion"] = 29.into());
    assert!(!ok);
    assert!(err.contains("protocolVersion must be >= 30"), "{err}");
}

#[test]
fn zero_ledger_sequence_and_synthetic_ledger_hash_are_rejected() {
    let (ok, err) = check_mutated(|v| v["latest_ledger"]["result"]["sequence"] = 0.into());
    assert!(!ok);
    assert!(err.contains("positive sequence"), "{err}");

    let (ok, err) = check_mutated(|v| {
        v["latest_ledger"]["result"]["id"] =
            "0000000000000000000000000000000000000000000000000000000000000000".into()
    });
    assert!(!ok);
    assert!(err.contains("ledger id is missing or synthetic"), "{err}");
}

#[test]
fn missing_or_placeholder_contract_and_owner_addresses_are_rejected() {
    let (ok, err) = check_mutated(|v| {
        v.as_object_mut().unwrap().remove("contract_id");
    });
    assert!(!ok);
    assert!(err.contains("contract_id"), "{err}");

    let placeholder_contract = format!("C{}", "A".repeat(55));
    let (ok, err) = check_mutated(|v| v["contract_id"] = placeholder_contract.into());
    assert!(!ok);
    assert!(err.contains("contract_id"), "{err}");

    let placeholder_owner = format!("\"G{}\"", "A".repeat(55));
    let (ok, err) = check_mutated(|v| v["reads"]["owner_of"] = placeholder_owner.into());
    assert!(!ok);
    assert!(
        err.contains("owner_of is not a real Stellar account"),
        "{err}"
    );
}

#[test]
fn every_required_read_must_be_present() {
    for key in ["name", "symbol", "balance", "owner_of", "royalty_info"] {
        let (ok, err) = check_mutated(|v| {
            v["reads"].as_object_mut().unwrap().remove(key);
        });
        assert!(!ok, "{key} removal was accepted");
        assert!(
            err.contains(&format!("missing read result: {key}")),
            "{err}"
        );
    }
}

#[test]
fn secret_seed_in_a_sample_is_rejected() {
    let seed = format!("S{}", "A".repeat(55));
    let (ok, err) = check_mutated(|v| v["reads"]["name"] = seed.into());
    assert!(!ok);
    assert!(err.contains("secret-looking"), "{err}");
}

#[test]
fn missing_and_malformed_files_fail_cleanly() {
    let out = script(&["--fixture", "/nonexistent/sample.json"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("fixture not found"));

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("bad.json");
    fs::write(&path, "{not json").unwrap();
    let out = script(&["--fixture", path.to_str().unwrap()]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("not valid JSON"));
}

#[test]
fn unknown_arguments_print_usage() {
    let out = script(&["--bogus"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("usage:"));

    let out = script(&["--record"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("usage:"));
}
