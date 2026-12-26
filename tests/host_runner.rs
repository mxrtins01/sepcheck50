use sepcheck50::{
    inspect_wasm_interface, sep50_core_functions, sep50_requirements, CheckStatus,
    ConformanceReport, ConformanceVerdict, OutputFormat, RunOutcome, RunnerConfig, RunnerError,
    Sep50HostRunner, Sep50Profile,
};
use soroban_sdk::xdr::{
    Limits, ScSpecEntry, ScSpecFunctionInputV0, ScSpecFunctionV0, ScSymbol, StringM, VecM, WriteXdr,
};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

fn workspace_root() -> PathBuf {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    manifest_dir
        .ancestors()
        .find(|dir| dir.join("contracts/ref-sep50/Cargo.toml").is_file())
        .expect("locate workspace root containing contracts/ref-sep50")
        .to_path_buf()
}

/// Compile `contracts/ref-sep50` for `wasm32v1-none` into an isolated target directory
/// so `cargo test` always exercises the live compiled WebAssembly artifact cleanly.
fn compiled_ref_sep50_wasm() -> &'static [u8] {
    static WASM: OnceLock<Vec<u8>> = OnceLock::new();
    WASM.get_or_init(|| {
        let root = workspace_root();
        let target_dir = root.join("target/test-wasm");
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
            .expect("invoke cargo build for ref-sep50 wasm32v1-none");
        assert!(
            status.success(),
            "compiling contracts/ref-sep50 for wasm32v1-none failed"
        );
        let wasm_path = target_dir.join("wasm32v1-none/release/ref_sep50.wasm");
        fs::read(&wasm_path)
            .unwrap_or_else(|e| panic!("failed to read compiled {}: {e}", wasm_path.display()))
    })
}

fn compiled_mutant_wasm(feature: &str) -> Vec<u8> {
    let root = workspace_root();
    let target_dir = root.join("target/test-wasm");
    let status = Command::new(env!("CARGO"))
        .current_dir(&root)
        .args([
            "build",
            "--locked",
            "--package",
            "mutant-sep50",
            "--target",
            "wasm32v1-none",
            "--release",
            "--no-default-features",
            "--features",
            feature,
            "--target-dir",
        ])
        .arg(&target_dir)
        .status()
        .expect("compile mutant contract");
    assert!(status.success(), "building {feature} failed");
    fs::read(target_dir.join("wasm32v1-none/release/mutant_sep50.wasm"))
        .expect("read compiled mutant WASM")
}

#[test]
fn compiled_mutants_fail_only_the_expected_behavioral_rules() {
    let reference = compiled_ref_sep50_wasm();
    let config = RunnerConfig::default();
    let cases: &[(&str, &[&str])] = &[
        ("auth-bypass", &["SEP50-TRANSFER-01"]),
        (
            "missing-event",
            &["SEP50-TRANSFER-01", "SEP50-TRANSFER-FROM-01"],
        ),
        ("royalty-overflow", &["SEP50-ROYALTY-02"]),
        (
            "burn-bug",
            &["SEP50-BURN-01", "SEP50-BURN-02", "SEP50-ENUM-01"],
        ),
    ];
    let fixtures = tempfile::tempdir().unwrap();
    fs::write(fixtures.path().join("reference.wasm"), reference).unwrap();

    for &(feature, expected) in cases {
        let wasm = compiled_mutant_wasm(feature);
        assert_ne!(wasm, reference, "{feature} must differ from reference");
        assert!(
            inspect_wasm_interface(&wasm).is_core_compliant(),
            "{feature} must preserve its interface"
        );
        let report = Sep50HostRunner::run_wasm_bytes(&wasm, feature, None, &config);
        assert_eq!(
            report.verdict,
            ConformanceVerdict::NonCompliant,
            "{}",
            report.to_text()
        );
        assert_eq!(report.failed_rule_ids(), expected, "{}", report.to_text());
        assert_eq!(report.summary.total_checks, sep50_requirements().len());
        assert_eq!(
            report.summary.passed_checks + expected.len(),
            report.summary.total_checks
        );
        fs::write(fixtures.path().join(format!("{feature}.wasm")), wasm).unwrap();
    }

    let output = Command::new(env!("CARGO_BIN_EXE_sepcheck50"))
        .args(["run", "--wasm"])
        .arg(fixtures.path())
        .args(["--format", "json"])
        .output()
        .expect("run conformance CLI over compiled fixtures");
    assert_eq!(
        output.status.code(),
        Some(1),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let batch: sepcheck50::BatchConformanceReport = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(batch.total_targets, cases.len() + 1);
    assert_eq!(batch.compliant_targets, 1);
    assert_eq!(batch.non_compliant_targets, cases.len());
    for &(feature, expected) in cases {
        let report = batch
            .reports
            .iter()
            .find(|report| report.artifact.target_name == feature)
            .unwrap();
        assert_eq!(report.failed_rule_ids(), expected);
    }
}

/// Replace every exact ASCII byte slice occurrence of `needle` with same-length `replacement`.
fn patch_same_len_bytes(source: &[u8], needle: &[u8], replacement: &[u8]) -> Vec<u8> {
    assert_eq!(needle.len(), replacement.len());
    let mut patched = source.to_vec();
    let mut idx = 0;
    let mut count = 0usize;
    while idx + needle.len() <= patched.len() {
        if &patched[idx..idx + needle.len()] == needle {
            patched[idx..idx + needle.len()].copy_from_slice(replacement);
            idx += needle.len();
            count += 1;
        } else {
            idx += 1;
        }
    }
    assert!(count > 0, "expected at least one occurrence in WASM bytes");
    patched
}

/// Build a valid WebAssembly module carrying all 11 core SEP-50 `contractspecv0` signatures and
/// matching `(i64...) -> i64` WASM exports whose bodies return dummy `0` (`Val` void/invalid),
/// plus a dummy `mint(to: Address) -> u32` function, to verify the Soroban host runner catches
/// runtime behavioral failures even when static `SEP50-SPEC-01` interface validation passes.
fn build_stub_core_wasm_module() -> Vec<u8> {
    fn push_leb_u32(buf: &mut Vec<u8>, mut value: u32) {
        loop {
            let mut byte = (value & 0x7f) as u8;
            value >>= 7;
            if value != 0 {
                byte |= 0x80;
            }
            buf.push(byte);
            if value == 0 {
                break;
            }
        }
    }

    fn push_section(module: &mut Vec<u8>, id: u8, payload: &[u8]) {
        module.push(id);
        push_leb_u32(module, payload.len() as u32);
        module.extend_from_slice(payload);
    }

    let mut fn_entries: Vec<(String, usize, ScSpecEntry)> = sep50_core_functions()
        .into_iter()
        .map(|spec| {
            let inputs: Vec<ScSpecFunctionInputV0> = spec
                .inputs
                .iter()
                .map(|p| ScSpecFunctionInputV0 {
                    doc: StringM::default(),
                    name: p.name.try_into().unwrap(),
                    type_: p.ty.to_xdr().unwrap(),
                })
                .collect();
            let outputs: Vec<_> = spec.outputs.iter().map(|o| o.to_xdr().unwrap()).collect();
            let arity = inputs.len();
            let entry = ScSpecEntry::FunctionV0(ScSpecFunctionV0 {
                doc: StringM::default(),
                name: ScSymbol(spec.name.try_into().unwrap()),
                inputs: VecM::try_from(inputs).unwrap(),
                outputs: VecM::try_from(outputs).unwrap(),
            });
            (spec.name.to_string(), arity, entry)
        })
        .collect();

    // Add `mint(to: Address) -> u32` so provisioning invokes the contract in the Soroban VM.
    let mint_entry = ScSpecEntry::FunctionV0(ScSpecFunctionV0 {
        doc: StringM::default(),
        name: ScSymbol("mint".try_into().unwrap()),
        inputs: VecM::try_from(vec![ScSpecFunctionInputV0 {
            doc: StringM::default(),
            name: "to".try_into().unwrap(),
            type_: soroban_sdk::xdr::ScSpecTypeDef::Address,
        }])
        .unwrap(),
        outputs: VecM::try_from(vec![soroban_sdk::xdr::ScSpecTypeDef::U32]).unwrap(),
    });
    fn_entries.push(("mint".to_string(), 1, mint_entry));

    let mut module = b"\0asm\x01\0\0\0".to_vec();

    // Type section (id = 1): 5 function types for arities 0..=4: `(i64^arity) -> i64`
    let mut type_sec = Vec::new();
    push_leb_u32(&mut type_sec, 5);
    for arity in 0..=4u32 {
        type_sec.push(0x60);
        push_leb_u32(&mut type_sec, arity);
        type_sec.extend(std::iter::repeat_n(0x7e, arity as usize));
        push_leb_u32(&mut type_sec, 1);
        type_sec.push(0x7e);
    }
    push_section(&mut module, 1, &type_sec);

    // Function section (id = 3): map each function to its arity type index
    let mut func_sec = Vec::new();
    push_leb_u32(&mut func_sec, fn_entries.len() as u32);
    for (_, arity, _) in &fn_entries {
        push_leb_u32(&mut func_sec, *arity as u32);
    }
    push_section(&mut module, 3, &func_sec);

    // Export section (id = 7)
    let mut export_sec = Vec::new();
    push_leb_u32(&mut export_sec, fn_entries.len() as u32);
    for (idx, (name, _, _)) in fn_entries.iter().enumerate() {
        push_leb_u32(&mut export_sec, name.len() as u32);
        export_sec.extend_from_slice(name.as_bytes());
        export_sec.push(0x00); // func export
        push_leb_u32(&mut export_sec, idx as u32);
    }
    push_section(&mut module, 7, &export_sec);

    // Code section (id = 10): each function returns `i64.const 2` (Soroban `Val::VOID` tag = 2,
    // which fails conversion when `u32`, `String`, or `Address` is expected!)
    let mut code_sec = Vec::new();
    push_leb_u32(&mut code_sec, fn_entries.len() as u32);
    for _ in &fn_entries {
        let body = [0x00, 0x42, 0x02, 0x0b]; // 0 locals, i64.const 2, end
        push_leb_u32(&mut code_sec, body.len() as u32);
        code_sec.extend_from_slice(&body);
    }
    push_section(&mut module, 10, &code_sec);

    // Custom section `contractenvmetav0` (id = 0): protocol 30 ScEnvMetaEntry::ScEnvMetaKindInterfaceVersion
    let env_meta_entry = soroban_sdk::xdr::ScEnvMetaEntry::ScEnvMetaKindInterfaceVersion(
        soroban_sdk::xdr::ScEnvMetaEntryInterfaceVersion {
            protocol: 30,
            pre_release: 0,
        },
    );
    let mut env_custom = Vec::new();
    let env_name = b"contractenvmetav0";
    push_leb_u32(&mut env_custom, env_name.len() as u32);
    env_custom.extend_from_slice(env_name);
    env_custom.extend_from_slice(&env_meta_entry.to_xdr(Limits::none()).unwrap());
    push_section(&mut module, 0, &env_custom);

    // Custom section `contractspecv0` (id = 0)
    let mut spec_custom = Vec::new();
    let spec_name = b"contractspecv0";
    push_leb_u32(&mut spec_custom, spec_name.len() as u32);
    spec_custom.extend_from_slice(spec_name);
    for (_, _, entry) in &fn_entries {
        spec_custom.extend_from_slice(&entry.to_xdr(Limits::none()).unwrap());
    }
    push_section(&mut module, 0, &spec_custom);

    module
}

#[test]
fn compiled_ref_sep50_wasm_passes_static_inspection_and_all_28_host_checks() {
    let wasm = compiled_ref_sep50_wasm();
    assert!(
        wasm.len() > 4_096 && wasm.len() < 100_000,
        "unexpected ref_sep50.wasm size: {} bytes",
        wasm.len()
    );

    let inspection = inspect_wasm_interface(wasm);
    assert!(inspection.is_core_compliant(), "{inspection:?}");
    assert!(inspection.has_env_meta);
    assert!(inspection.has_contract_spec);

    let config = RunnerConfig {
        base_uri: "https://nft.sep50.example/tokens/".to_string(),
        collection_name: "Protocol 30 Reference NFT".to_string(),
        collection_symbol: "P30NFT".to_string(),
        initial_ledger: 2_000,
    };

    let report = Sep50HostRunner::run_wasm_bytes(
        wasm,
        "ref_sep50",
        Some("target/wasm32v1-none/release/ref_sep50.wasm".to_string()),
        &config,
    );

    assert!(
        report.is_compliant(),
        "expected compiled ref_sep50.wasm to pass all checks, report:\n{}",
        report.to_text()
    );
    assert_eq!(report.verdict, ConformanceVerdict::Compliant);
    assert_eq!(
        report.summary.active_profiles,
        vec![
            Sep50Profile::Core,
            Sep50Profile::Burnable,
            Sep50Profile::Enumerable,
            Sep50Profile::Royalties,
        ]
    );

    let all_rule_ids: BTreeSet<&str> = sep50_requirements().iter().map(|r| r.id).collect();
    let executed_rule_ids: BTreeSet<&str> =
        report.checks.iter().map(|c| c.rule_id.as_str()).collect();
    assert_eq!(
        executed_rule_ids, all_rule_ids,
        "compiled ref_sep50.wasm should execute every canonical SEP-50 requirement"
    );
    let expected_total = sep50_requirements().len();
    assert_eq!(expected_total, 28);
    assert_eq!(report.summary.total_checks, expected_total);
    assert_eq!(report.summary.passed_checks, expected_total);
    assert_eq!(report.summary.failed_checks, 0);
    assert!(report.summary.emitted_events >= 15);
    assert!(report
        .checks
        .iter()
        .all(|c| c.status == CheckStatus::Pass && c.passed));

    let json = report.render(OutputFormat::Json).unwrap();
    let roundtrip: ConformanceReport = serde_json::from_str(&json).unwrap();
    assert_eq!(roundtrip, report);
}

#[test]
fn tampered_wasm_exports_and_invalid_binaries_fail_deterministically() {
    let config = RunnerConfig::default();

    // 1. Corrupt non-WASM payload -> InvalidArtifact
    let invalid_rep = Sep50HostRunner::run_wasm_bytes(b"corrupted-wasm", "corrupt", None, &config);
    assert_eq!(invalid_rep.verdict, ConformanceVerdict::InvalidArtifact);
    assert!(!invalid_rep.is_compliant());
    assert_eq!(invalid_rep.checks[0].rule_id, "SEP50-SPEC-01");
    assert_eq!(invalid_rep.checks[0].status, CheckStatus::Fail);

    // 2. Valid WASM module missing `owner_of` export/spec -> NonCompliant on SEP50-SPEC-01
    let ref_wasm = compiled_ref_sep50_wasm();
    let missing_owner_of = patch_same_len_bytes(ref_wasm, b"owner_of", b"owner_ox");
    let missing_rep = Sep50HostRunner::run_wasm_bytes(
        &missing_owner_of,
        "mutant_missing_owner_of",
        None,
        &config,
    );
    assert!(missing_rep.artifact.wasm_valid);
    assert!(missing_rep.artifact.has_contract_spec);
    assert_eq!(missing_rep.verdict, ConformanceVerdict::NonCompliant);
    assert_eq!(missing_rep.failed_rule_ids(), vec!["SEP50-SPEC-01"]);

    // 3. Valid core WASM interface whose Soroban VM implementation returns Void instead of u32/String
    let stub_wasm = build_stub_core_wasm_module();
    let stub_inspection = inspect_wasm_interface(&stub_wasm);
    assert!(
        stub_inspection.is_core_compliant(),
        "stub module must pass static interface inspection: {stub_inspection:?}"
    );
    let stub_rep = Sep50HostRunner::run_wasm_bytes(&stub_wasm, "stub_void_contract", None, &config);
    assert!(!stub_rep.is_compliant());
    assert_eq!(stub_rep.checks[0].rule_id, "SEP50-SPEC-01");
    assert_eq!(stub_rep.checks[0].status, CheckStatus::Pass);
    assert!(
        matches!(
            stub_rep.verdict,
            ConformanceVerdict::ExecutionError | ConformanceVerdict::NonCompliant
        ),
        "unexpected verdict for stub contract: {:?}",
        stub_rep.verdict
    );
}

/// Patch `needle` -> `replacement` strictly inside the WebAssembly Data section (id = 11),
/// leaving exports and `contractspecv0` untouched to inject a pure runtime behavioral fault.
fn patch_wasm_data_section(wasm: &[u8], needle: &[u8], replacement: &[u8]) -> Vec<u8> {
    use wasmparser::{Parser, Payload};
    assert_eq!(needle.len(), replacement.len());
    let mut out = wasm.to_vec();
    let mut patched_count = 0usize;

    for payload in Parser::new(0).parse_all(wasm) {
        if let Payload::DataSection(reader) = payload.expect("valid wasm section") {
            let range = reader.range();
            let slice = &mut out[range.start..range.end];
            let mut i = 0;
            while i + needle.len() <= slice.len() {
                if &slice[i..i + needle.len()] == needle {
                    slice[i..i + needle.len()].copy_from_slice(replacement);
                    i += needle.len();
                    patched_count += 1;
                } else {
                    i += 1;
                }
            }
        }
    }
    assert!(
        patched_count > 0,
        "expected runtime constant in WASM data section"
    );
    out
}

#[test]
fn runtime_event_fault_in_wasm_data_section_is_isolated_to_exact_failing_rule() {
    let ref_wasm = compiled_ref_sep50_wasm();
    // Corrupt the 15-byte runtime `Symbol` string `"approve_for_all"` in linear memory (Data section)
    // while keeping the Export section and `contractspecv0` section completely intact.
    let faulty_wasm = patch_wasm_data_section(ref_wasm, b"approve_for_all", b"approve_for_alx");

    let inspection = inspect_wasm_interface(&faulty_wasm);
    assert!(
        inspection.is_core_compliant(),
        "data-section fault must still pass static SEP-50 interface check"
    );

    let report = Sep50HostRunner::run_wasm_bytes(
        &faulty_wasm,
        "mutant_bad_operator_event",
        None,
        &RunnerConfig::default(),
    );

    assert_eq!(report.verdict, ConformanceVerdict::NonCompliant);
    assert_eq!(report.summary.total_checks, 28);
    assert_eq!(report.summary.passed_checks, 27);
    assert_eq!(report.summary.failed_checks, 1);
    assert_eq!(report.failed_rule_ids(), vec!["SEP50-OPERATOR-01"]);
}

#[test]
fn directory_batch_runner_aggregates_single_and_multi_wasm_targets() {
    let dir = tempfile::tempdir().unwrap();
    let empty_err = Sep50HostRunner::run_wasm_path(dir.path(), &RunnerConfig::default());
    assert!(matches!(empty_err, Err(RunnerError::EmptyWasmDirectory(_))));

    let missing_err =
        Sep50HostRunner::run_wasm_file(&dir.path().join("nope.wasm"), &RunnerConfig::default());
    assert!(matches!(missing_err, Err(RunnerError::Io { .. })));

    let ref_wasm = compiled_ref_sep50_wasm();
    let ok_path = dir.path().join("01_ref_sep50.wasm");
    let bad_path = dir.path().join("02_broken_export.wasm");
    fs::write(&ok_path, ref_wasm).unwrap();
    fs::write(
        &bad_path,
        patch_same_len_bytes(ref_wasm, b"royalty_info", b"royalty_infx"),
    )
    .unwrap();
    // Non-.wasm files in the directory must be ignored cleanly.
    fs::write(dir.path().join("README.txt"), b"ignored").unwrap();

    // Single-file mode on `01_ref_sep50.wasm`
    let single = Sep50HostRunner::run_wasm_path(&ok_path, &RunnerConfig::default()).unwrap();
    assert!(single.is_compliant());
    assert!(matches!(single, RunOutcome::Single(_)));

    // Directory batch mode over both `.wasm` files
    let batch_outcome =
        Sep50HostRunner::run_wasm_path(dir.path(), &RunnerConfig::default()).unwrap();
    assert!(!batch_outcome.is_compliant());
    let RunOutcome::Batch(batch) = batch_outcome else {
        panic!("expected batch outcome for directory");
    };
    assert_eq!(batch.total_targets, 2);
    assert_eq!(batch.compliant_targets, 1);
    assert_eq!(batch.non_compliant_targets, 1);
    assert_eq!(batch.reports[0].artifact.target_name, "01_ref_sep50");
    assert_eq!(batch.reports[1].artifact.target_name, "02_broken_export");
}
