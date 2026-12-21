use sepcheck50::{
    classify_verdict, render_spec_catalog, ArtifactMetadata, BatchConformanceReport, CheckResult,
    CheckStatus, ConformanceReport, ConformanceVerdict, DetectedExtensions, OutputFormat,
    Sep50Profile,
};
use std::str::FromStr;

fn sample_artifact(name: &str, wasm_valid: bool, has_contract_spec: bool) -> ArtifactMetadata {
    ArtifactMetadata {
        target_name: name.to_string(),
        path: Some(format!("fixtures/{name}.wasm")),
        byte_size: 14_336,
        sha256: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_string(),
        wasm_valid,
        has_contract_spec,
        detected_extensions: DetectedExtensions {
            burnable: true,
            enumerable: true,
            royalties: true,
            royalty_mutators: true,
            has_constructor: true,
        },
        constructor_signature: Some(
            "__constructor(uri: String, name: String, symbol: String, admin: Address)".to_string(),
        ),
    }
}

#[test]
fn output_format_parses_aliases_and_rejects_unknown_formats() {
    assert_eq!(OutputFormat::from_str("json").unwrap(), OutputFormat::Json);
    assert_eq!(OutputFormat::from_str("JSON").unwrap(), OutputFormat::Json);
    assert_eq!(OutputFormat::from_str("text").unwrap(), OutputFormat::Text);
    assert_eq!(OutputFormat::from_str("plain").unwrap(), OutputFormat::Text);
    assert_eq!(
        OutputFormat::from_str("markdown").unwrap(),
        OutputFormat::Markdown
    );
    assert_eq!(
        OutputFormat::from_str("md").unwrap(),
        OutputFormat::Markdown
    );
    assert!(OutputFormat::from_str("xml").is_err());
}

#[test]
fn classify_verdict_enforces_precedence_and_boolean_consistency() {
    let pass_spec = CheckResult::pass("SEP50-SPEC-01", "11/11 core methods verified");
    let pass_meta = CheckResult::pass("SEP50-META-01", "name='Ref', symbol='REF'");
    let fail_owner = CheckResult::fail_mismatch(
        "SEP50-OWNER-01",
        "owner_of returned wrong address",
        "G_ALICE",
        "G_BOB",
    );
    let skip_royalty = CheckResult::skipped("SEP50-ROYALTY-01", "extension not implemented");
    let err_exec = CheckResult::execution_error("SEP50-TRANSFER-01", "unexpected VM trap");

    assert_eq!(
        classify_verdict(false, true, std::slice::from_ref(&pass_spec)),
        ConformanceVerdict::InvalidArtifact
    );
    assert_eq!(
        classify_verdict(true, false, std::slice::from_ref(&pass_spec)),
        ConformanceVerdict::InvalidArtifact
    );
    assert_eq!(
        classify_verdict(true, true, &[]),
        ConformanceVerdict::PartiallyVerified
    );
    assert_eq!(
        classify_verdict(true, true, &[pass_spec.clone(), pass_meta.clone()]),
        ConformanceVerdict::Compliant
    );
    assert_eq!(
        classify_verdict(true, true, &[pass_spec.clone(), skip_royalty.clone()]),
        ConformanceVerdict::PartiallyVerified
    );
    assert_eq!(
        classify_verdict(
            true,
            true,
            &[pass_spec.clone(), err_exec.clone(), fail_owner.clone()]
        ),
        ConformanceVerdict::NonCompliant
    );
    assert_eq!(
        classify_verdict(true, true, &[pass_spec.clone(), err_exec]),
        ConformanceVerdict::ExecutionError
    );

    // Tampering with `passed` while keeping `CheckStatus::Fail` must trigger `ExecutionError`.
    let mut inconsistent = fail_owner;
    inconsistent.passed = true;
    assert_eq!(
        classify_verdict(true, true, &[pass_spec, inconsistent]),
        ConformanceVerdict::ExecutionError
    );
}

#[test]
fn conformance_report_renders_json_text_and_markdown_cleanly() {
    let checks = vec![
        CheckResult::pass(
            "SEP50-SPEC-01",
            "All 11 core functions and 3 extensions match XDR",
        ),
        CheckResult::pass("SEP50-META-01", "name='Reference SEP-50', symbol='RSEP50'"),
        CheckResult::pass(
            "SEP50-ROYALTY-01",
            "500 bps yielded 500 on 10_000 sale_price",
        ),
    ];
    let report = ConformanceReport::new(
        "sep50_behavioral",
        sample_artifact("ref_sep50", true, true),
        vec![],
        checks,
        14,
    );

    assert!(report.is_compliant());
    assert!(report.failed_rule_ids().is_empty());
    assert_eq!(report.summary.total_checks, 3);
    assert_eq!(report.summary.passed_checks, 3);
    assert_eq!(report.summary.emitted_events, 14);

    let json_str = report.render(OutputFormat::Json).expect("json output");
    let decoded: ConformanceReport =
        serde_json::from_str(&json_str).expect("round-trip JSON deserialize");
    assert_eq!(decoded, report);

    let text_str = report.render(OutputFormat::Text).expect("text output");
    assert!(text_str.contains("COMPLIANT"));
    assert!(text_str.contains("SEP50-ROYALTY-01"));
    assert!(text_str.contains("3/3 passed"));

    let md_str = report
        .render(OutputFormat::Markdown)
        .expect("markdown output");
    assert!(md_str.contains("# SEP-50 Conformance Report: `ref_sep50`"));
    assert!(md_str.contains("| `SEP50-SPEC-01` | `core` | `PASS` |"));
}

#[test]
fn batch_conformance_report_aggregates_compliant_and_defective_targets() {
    let compliant = ConformanceReport::new(
        "sep50_behavioral",
        sample_artifact("ref_sep50", true, true),
        vec![],
        vec![CheckResult::pass("SEP50-SPEC-01", "valid")],
        4,
    );
    let defective = ConformanceReport::new(
        "sep50_behavioral",
        sample_artifact("mutant_royalty_overflow", true, true),
        vec![],
        vec![
            CheckResult::pass("SEP50-SPEC-01", "valid"),
            CheckResult::fail_mismatch(
                "SEP50-ROYALTY-04",
                "accepted 25_000 bps > 10_000 ceiling",
                "Error(Contract, #212)",
                "Ok(())",
            ),
        ],
        2,
    );
    assert_eq!(defective.failed_rule_ids(), vec!["SEP50-ROYALTY-04"]);
    assert_eq!(defective.checks[1].status, CheckStatus::Fail);

    let batch = BatchConformanceReport::from_reports(vec![compliant, defective]);
    assert_eq!(batch.total_targets, 2);
    assert_eq!(batch.compliant_targets, 1);
    assert_eq!(batch.non_compliant_targets, 1);
    assert!(!batch.all_compliant);

    let batch_text = batch.render(OutputFormat::Text).expect("batch text");
    assert!(batch_text.contains("1/2 compliant"));
    assert!(batch_text.contains("expected: Error(Contract, #212)"));

    let batch_md = batch.render(OutputFormat::Markdown).expect("batch md");
    assert!(batch_md.contains("| `mutant_royalty_overflow` | `NON_COMPLIANT` |"));
}

#[test]
fn spec_catalog_renderer_filters_by_profile_across_formats() {
    let royalties_txt =
        render_spec_catalog(Some(Sep50Profile::Royalties), OutputFormat::Text).unwrap();
    assert!(royalties_txt.contains("royalty_info"));
    assert!(royalties_txt.contains("SEP50-ROYALTY-01"));
    assert!(!royalties_txt.contains("SEP50-BURN-01"));

    let all_json = render_spec_catalog(None, OutputFormat::Json).unwrap();
    let parsed: serde_json::Value = serde_json::from_str(&all_json).unwrap();
    assert_eq!(parsed["standard"], "SEP-50");
    assert_eq!(parsed["functions"].as_array().unwrap().len(), 20);
}
