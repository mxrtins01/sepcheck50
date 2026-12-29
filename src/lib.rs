//! `sepcheck50` — SEP-50 Soroban Non-Fungible Token & Royalties Behavioral Conformance Suite.
//!
//! Validates compiled `wasm32v1-none` Soroban NFT contracts against the SEP-50 core standard
//! and optional Burnable, Enumerable, and ERC-2981 Royalties extensions on Protocol 30.

pub mod report;
pub mod runner;
pub mod spec;
pub mod wasm_probe;

pub use report::{
    classify_verdict, render_inspection, render_spec_catalog, ArtifactMetadata,
    BatchConformanceReport, CheckResult, CheckStatus, ConformanceReport, ConformanceVerdict,
    OutputFormat, ReportError, ReportSummary,
};
pub use runner::{royalty_amount, RunOutcome, RunnerConfig, RunnerError, Sep50HostRunner};
pub use spec::{
    all_sep50_functions, inspect_wasm_interface, lookup_error_code, lookup_requirement,
    parse_contractspec_bytes, sep50_burnable_functions, sep50_core_functions,
    sep50_enumerable_functions, sep50_error_codes, sep50_event_schemas, sep50_requirements,
    sep50_royalties_functions, sha256_hex, validate_spec_entries, DetectedExtensions,
    EventSchemaSpec, FunctionSignatureSpec, ParameterSpec, ParsedFunctionEntry,
    RequirementCategory, RequirementSpec, Sep50ErrorSpec, Sep50Profile, SignatureDiagnostic,
    SignatureIssueKind, SpecError, SpecType, SpecValidationSummary, WasmInterfaceInspection,
};

pub use wasm_probe::{analyze_wasm, WasmFootprint};
