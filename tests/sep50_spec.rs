use sepcheck50::{
    all_sep50_functions, inspect_wasm_interface, lookup_error_code, lookup_requirement,
    parse_contractspec_bytes, sep50_burnable_functions, sep50_core_functions,
    sep50_enumerable_functions, sep50_error_codes, sep50_event_schemas, sep50_requirements,
    sep50_royalties_functions, validate_spec_entries, FunctionSignatureSpec, Sep50Profile,
    SignatureIssueKind, SpecType,
};
use soroban_sdk::xdr::{
    Limits, ScSpecEntry, ScSpecFunctionInputV0, ScSpecFunctionV0, ScSymbol, StringM, VecM, WriteXdr,
};
use std::collections::BTreeSet;

fn fn_spec_to_xdr(spec: &FunctionSignatureSpec) -> ScSpecEntry {
    let inputs: Vec<ScSpecFunctionInputV0> = spec
        .inputs
        .iter()
        .map(|param| ScSpecFunctionInputV0 {
            doc: StringM::default(),
            name: param.name.try_into().expect("valid input name"),
            type_: param.ty.to_xdr().expect("convertible input type"),
        })
        .collect();
    let outputs = spec
        .outputs
        .iter()
        .map(|ty| ty.to_xdr().expect("convertible output type"))
        .collect::<Vec<_>>();

    ScSpecEntry::FunctionV0(ScSpecFunctionV0 {
        doc: StringM::default(),
        name: ScSymbol(spec.name.try_into().expect("valid symbol")),
        inputs: VecM::try_from(inputs).expect("valid inputs VecM"),
        outputs: VecM::try_from(outputs).expect("valid outputs VecM"),
    })
}

fn custom_fn_xdr(name: &str, inputs: &[(&str, SpecType)], outputs: &[SpecType]) -> ScSpecEntry {
    let xdr_inputs: Vec<ScSpecFunctionInputV0> = inputs
        .iter()
        .map(|(n, ty)| ScSpecFunctionInputV0 {
            doc: StringM::default(),
            name: (*n).try_into().expect("valid param name"),
            type_: ty.to_xdr().expect("valid input type"),
        })
        .collect();
    let xdr_outputs = outputs
        .iter()
        .map(|ty| ty.to_xdr().expect("valid output type"))
        .collect::<Vec<_>>();
    ScSpecEntry::FunctionV0(ScSpecFunctionV0 {
        doc: StringM::default(),
        name: ScSymbol(name.try_into().expect("valid fn symbol")),
        inputs: VecM::try_from(xdr_inputs).expect("inputs VecM"),
        outputs: VecM::try_from(xdr_outputs).expect("outputs VecM"),
    })
}

#[test]
fn canonical_catalogs_have_unique_identifiers_and_complete_coverage() {
    let core = sep50_core_functions();
    assert_eq!(core.len(), 11);

    let all_fns = all_sep50_functions();
    assert_eq!(all_fns.len(), 20);
    let unique_fn_names: BTreeSet<&str> = all_fns.iter().map(|f| f.name).collect();
    assert_eq!(unique_fn_names.len(), 20);

    let rules = sep50_requirements();
    assert!(rules.len() >= 25);
    let mut rule_ids = BTreeSet::new();
    for rule in rules {
        assert!(
            rule.id.starts_with("SEP50-"),
            "unexpected rule prefix: {}",
            rule.id
        );
        assert!(
            rule_ids.insert(rule.id),
            "duplicate requirement id: {}",
            rule.id
        );
        assert_eq!(lookup_requirement(rule.id), Some(rule));
    }
    assert!(lookup_requirement("SEP50-NONEXISTENT-99").is_none());

    let errors = sep50_error_codes();
    assert_eq!(errors.len(), 15);
    assert_eq!(
        lookup_error_code(200).map(|e| e.name),
        Some("NonExistentToken")
    );
    assert_eq!(
        lookup_error_code(212).map(|e| e.name),
        Some("InvalidRoyaltyAmount")
    );
    assert!(lookup_error_code(999).is_none());

    let events = sep50_event_schemas();
    assert_eq!(events.len(), 9);
}

#[test]
fn xdr_roundtrip_validates_compliant_core_and_all_extensions() {
    let mut entries: Vec<ScSpecEntry> = all_sep50_functions().iter().map(fn_spec_to_xdr).collect();
    entries.push(custom_fn_xdr(
        "__constructor",
        &[
            ("uri", SpecType::String),
            ("name", SpecType::String),
            ("symbol", SpecType::String),
            ("admin", SpecType::Address),
        ],
        &[],
    ));

    let mut raw_stream = Vec::new();
    for entry in &entries {
        let bytes = entry
            .to_xdr(Limits::none())
            .expect("serialize ScSpecEntry to XDR");
        raw_stream.extend_from_slice(&bytes);
    }

    let decoded = parse_contractspec_bytes(&raw_stream).expect("decode XDR stream");
    assert_eq!(decoded.len(), entries.len());

    let export_names: Vec<String> = all_sep50_functions()
        .into_iter()
        .map(|f| f.name.to_string())
        .collect();

    let summary = validate_spec_entries(&decoded, Some(&export_names));
    assert!(
        summary.is_fully_valid(),
        "expected compliant summary, got diagnostics: {:?}",
        summary.diagnostics
    );
    assert!(summary.detected_extensions.burnable);
    assert!(summary.detected_extensions.enumerable);
    assert!(summary.detected_extensions.royalties);
    assert!(summary.detected_extensions.royalty_mutators);
    assert!(summary.detected_extensions.has_constructor);
    assert_eq!(
        summary.detected_extensions.active_profiles(),
        vec![
            Sep50Profile::Core,
            Sep50Profile::Burnable,
            Sep50Profile::Enumerable,
            Sep50Profile::Royalties,
        ]
    );
}

#[test]
fn detects_missing_core_function_and_missing_wasm_export() {
    let entries: Vec<ScSpecEntry> = sep50_core_functions()
        .into_iter()
        .filter(|f| f.name != "owner_of")
        .map(|f| fn_spec_to_xdr(&f))
        .collect();

    let exports: Vec<String> = sep50_core_functions()
        .into_iter()
        .filter(|f| f.name != "owner_of" && f.name != "transfer")
        .map(|f| f.name.to_string())
        .collect();

    let summary = validate_spec_entries(&entries, Some(&exports));
    assert!(!summary.core_compliant);
    assert!(summary.diagnostics.iter().any(|d| {
        d.function == "owner_of" && d.kind == SignatureIssueKind::MissingCoreFunction
    }));
    assert!(summary
        .diagnostics
        .iter()
        .any(|d| { d.function == "transfer" && d.kind == SignatureIssueKind::MissingWasmExport }));
}

#[test]
fn detects_wrong_get_approved_return_type_and_royalty_tuple_mismatch() {
    let mut entries: Vec<ScSpecEntry> = sep50_core_functions()
        .into_iter()
        .filter(|f| f.name != "get_approved")
        .map(|f| fn_spec_to_xdr(&f))
        .collect();

    // Defective `get_approved`: returns raw `Address` instead of `Option<Address>`.
    entries.push(custom_fn_xdr(
        "get_approved",
        &[("token_id", SpecType::U32)],
        &[SpecType::Address],
    ));

    // Defective `royalty_info`: returns `(Address, u128)` instead of `(Address, i128)`.
    entries.push(custom_fn_xdr(
        "royalty_info",
        &[("token_id", SpecType::U32), ("sale_price", SpecType::I128)],
        &[SpecType::tuple(vec![SpecType::Address, SpecType::U128])],
    ));

    let summary = validate_spec_entries(&entries, None);
    assert!(!summary.core_compliant);
    assert!(!summary.extensions_valid);
    assert!(!summary.detected_extensions.royalties);

    assert!(summary.diagnostics.iter().any(|d| {
        d.function == "get_approved" && d.kind == SignatureIssueKind::OutputTypeMismatch
    }));
    assert!(summary.diagnostics.iter().any(|d| {
        d.function == "royalty_info" && d.kind == SignatureIssueKind::OutputTypeMismatch
    }));
}

#[test]
fn detects_incomplete_burnable_and_enumerable_extensions() {
    let mut entries: Vec<ScSpecEntry> = sep50_core_functions().iter().map(fn_spec_to_xdr).collect();

    // Export only `burn` without `burn_from`, and only `total_supply` without index getters.
    entries.push(fn_spec_to_xdr(&sep50_burnable_functions()[0]));
    entries.push(fn_spec_to_xdr(&sep50_enumerable_functions()[0]));

    // Meanwhile, `royalty_info` alone (without optional admin mutators) IS valid ERC-2981!
    entries.push(fn_spec_to_xdr(&sep50_royalties_functions()[0]));

    let summary = validate_spec_entries(&entries, None);
    assert!(summary.core_compliant);
    assert!(!summary.extensions_valid);
    assert!(!summary.detected_extensions.burnable);
    assert!(!summary.detected_extensions.enumerable);
    assert!(summary.detected_extensions.royalties);
    assert!(!summary.detected_extensions.royalty_mutators);

    assert!(summary.diagnostics.iter().any(|d| {
        d.function == "burn_from" && d.kind == SignatureIssueKind::IncompleteExtension
    }));
    assert!(summary.diagnostics.iter().any(|d| {
        d.function == "get_owner_token_id" && d.kind == SignatureIssueKind::IncompleteExtension
    }));
    assert!(summary.diagnostics.iter().any(|d| {
        d.function == "get_token_id" && d.kind == SignatureIssueKind::IncompleteExtension
    }));
}

#[test]
fn inspect_wasm_interface_handles_invalid_and_minimal_wasm_binaries() {
    let invalid = inspect_wasm_interface(b"not-a-wasm-module");
    assert!(!invalid.wasm_valid);
    assert!(!invalid.is_core_compliant());
    assert!(invalid.wasm_error.is_some());

    // Minimal valid empty WebAssembly module header (`\0asm\x01\0\0\0`) without contractspecv0.
    let empty_wasm = b"\x00asm\x01\x00\x00\x00";
    let empty_report = inspect_wasm_interface(empty_wasm);
    assert!(empty_report.wasm_valid);
    assert!(!empty_report.has_contract_spec);
    assert!(!empty_report.is_core_compliant());
}
