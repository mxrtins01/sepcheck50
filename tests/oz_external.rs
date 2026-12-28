use sepcheck50::{
    inspect_wasm_interface, sep50_requirements, CheckStatus, ConformanceVerdict, RunnerConfig,
    Sep50HostRunner, Sep50Profile,
};
use std::{collections::BTreeSet, env, fs, path::PathBuf};
use Sep50Profile::{Burnable, Core, Enumerable, Royalties};

#[test]
#[ignore = "build pinned upstream examples with scripts/verify_oz_examples.sh"]
fn unmodified_openzeppelin_examples_execute_deterministically() {
    let dir = PathBuf::from(env::var_os("SEP50_OZ_WASM_DIR").expect("run verification script"));
    let cases: &[(&str, &[Sep50Profile], &[&str])] = &[
        // The v0.8.0 royalty implementation traps on i128::MAX sale prices.
        ("nft_royalties", &[Core, Royalties], &["SEP50-ROYALTY-02"]),
        ("nft_enumerable", &[Core, Burnable, Enumerable], &[]),
        ("nft_sequential_minting", &[Core, Burnable], &[]),
        ("nft_access_control", &[Core, Burnable], &[]),
        ("nft_consecutive", &[Core, Burnable], &[]),
    ];
    for &(name, profiles, failed_rules) in cases {
        let wasm = fs::read(dir.join(format!("{name}_example.wasm"))).unwrap();
        let inspection = inspect_wasm_interface(&wasm);
        assert!(inspection.is_core_compliant(), "{name}: {inspection:?}");
        let config = RunnerConfig::default();
        let report = Sep50HostRunner::run_wasm_bytes(&wasm, name, None, &config);
        println!("{}", report.to_text());
        assert_eq!(
            report,
            Sep50HostRunner::run_wasm_bytes(&wasm, name, None, &config)
        );
        assert!(!report
            .checks
            .iter()
            .any(|c| c.status == CheckStatus::ExecutionError));
        assert!(report.summary.emitted_events > 0);
        assert_eq!(report.summary.active_profiles, profiles);
        assert_eq!(report.failed_rule_ids(), failed_rules, "{name}");
        let expected_verdict = if failed_rules.is_empty() {
            ConformanceVerdict::Compliant
        } else {
            ConformanceVerdict::NonCompliant
        };
        assert_eq!(report.verdict, expected_verdict, "{name}");
        let expected: BTreeSet<_> = sep50_requirements()
            .iter()
            .filter(|rule| profiles.contains(&rule.profile))
            .map(|rule| rule.id)
            .collect();
        let executed: BTreeSet<_> = report
            .checks
            .iter()
            .map(|check| check.rule_id.as_str())
            .collect();
        assert_eq!(executed, expected, "{name}");
        assert_eq!(report.summary.total_checks, expected.len());
        assert_eq!(
            report.summary.passed_checks + report.summary.failed_checks,
            expected.len()
        );
    }
}
