//! Structured SEP-50 conformance report domain model and JSON/text/Markdown formatters.

use crate::spec::{
    all_sep50_functions, lookup_requirement, sep50_event_schemas, sep50_requirements,
    DetectedExtensions, RequirementCategory, Sep50Profile, SignatureDiagnostic,
    WasmInterfaceInspection,
};
use serde::{Deserialize, Serialize};
use std::fmt::{self, Write as _};
use std::str::FromStr;

/// Errors emitted during report formatting or option parsing.
#[derive(Debug, thiserror::Error)]
pub enum ReportError {
    #[error("unsupported output format '{0}' (expected json, text, or markdown)")]
    UnsupportedFormat(String),
    #[error("failed to serialize report to JSON: {0}")]
    JsonSerialize(#[from] serde_json::Error),
}

/// Supported CLI and programmatic report output formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutputFormat {
    Json,
    Text,
    Markdown,
}

impl OutputFormat {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::Text => "text",
            Self::Markdown => "markdown",
        }
    }
}

impl fmt::Display for OutputFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for OutputFormat {
    type Err = ReportError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "json" => Ok(Self::Json),
            "text" | "txt" | "plain" => Ok(Self::Text),
            "markdown" | "md" => Ok(Self::Markdown),
            other => Err(ReportError::UnsupportedFormat(other.to_string())),
        }
    }
}

/// Granular execution status for a single SEP-50 requirement check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CheckStatus {
    Pass,
    Fail,
    Skipped,
    Unsupported,
    ExecutionError,
}

impl CheckStatus {
    #[must_use]
    pub const fn badge(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::Fail => "FAIL",
            Self::Skipped => "SKIP",
            Self::Unsupported => "UNSUP",
            Self::ExecutionError => "ERROR",
        }
    }
}

/// Overall contract conformance verdict derived deterministically from artifact validity and check outcomes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ConformanceVerdict {
    Compliant,
    NonCompliant,
    PartiallyVerified,
    InvalidArtifact,
    ExecutionError,
}

impl ConformanceVerdict {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Compliant => "COMPLIANT",
            Self::NonCompliant => "NON_COMPLIANT",
            Self::PartiallyVerified => "PARTIALLY_VERIFIED",
            Self::InvalidArtifact => "INVALID_ARTIFACT",
            Self::ExecutionError => "EXECUTION_ERROR",
        }
    }
}

/// Outcome record for a single static or behavioral SEP-50 conformance rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckResult {
    pub rule_id: String,
    pub profile: Sep50Profile,
    pub category: RequirementCategory,
    pub section: String,
    pub title: String,
    pub status: CheckStatus,
    pub passed: bool,
    pub detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actual: Option<String>,
}

impl CheckResult {
    fn from_rule(rule_id: &str, status: CheckStatus, detail: impl Into<String>) -> Self {
        let (profile, category, section, title) = match lookup_requirement(rule_id) {
            Some(spec) => (
                spec.profile,
                spec.category,
                spec.section.to_string(),
                spec.title.to_string(),
            ),
            None => (
                Sep50Profile::Core,
                RequirementCategory::Interface,
                "SEP-50".to_string(),
                rule_id.to_string(),
            ),
        };
        Self {
            rule_id: rule_id.to_string(),
            profile,
            category,
            section,
            title,
            status,
            passed: status == CheckStatus::Pass,
            detail: detail.into(),
            expected: None,
            actual: None,
        }
    }

    #[must_use]
    pub fn pass(rule_id: &str, detail: impl Into<String>) -> Self {
        Self::from_rule(rule_id, CheckStatus::Pass, detail)
    }

    #[must_use]
    pub fn fail(rule_id: &str, detail: impl Into<String>) -> Self {
        Self::from_rule(rule_id, CheckStatus::Fail, detail)
    }

    #[must_use]
    pub fn fail_mismatch(
        rule_id: &str,
        detail: impl Into<String>,
        expected: impl Into<String>,
        actual: impl Into<String>,
    ) -> Self {
        let mut res = Self::from_rule(rule_id, CheckStatus::Fail, detail);
        res.expected = Some(expected.into());
        res.actual = Some(actual.into());
        res
    }

    #[must_use]
    pub fn skipped(rule_id: &str, detail: impl Into<String>) -> Self {
        Self::from_rule(rule_id, CheckStatus::Skipped, detail)
    }

    #[must_use]
    pub fn unsupported(rule_id: &str, detail: impl Into<String>) -> Self {
        Self::from_rule(rule_id, CheckStatus::Unsupported, detail)
    }

    #[must_use]
    pub fn execution_error(rule_id: &str, detail: impl Into<String>) -> Self {
        Self::from_rule(rule_id, CheckStatus::ExecutionError, detail)
    }

    #[must_use]
    pub const fn is_consistent(&self) -> bool {
        self.passed == matches!(self.status, CheckStatus::Pass)
    }
}

/// Deterministically classify overall conformance verdict from artifact status and check results.
#[must_use]
pub fn classify_verdict(
    wasm_valid: bool,
    has_contract_spec: bool,
    checks: &[CheckResult],
) -> ConformanceVerdict {
    if !wasm_valid || !has_contract_spec {
        return ConformanceVerdict::InvalidArtifact;
    }
    if checks.is_empty() {
        return ConformanceVerdict::PartiallyVerified;
    }
    if checks.iter().any(|c| !c.is_consistent()) {
        return ConformanceVerdict::ExecutionError;
    }
    if checks.iter().any(|c| c.status == CheckStatus::Fail) {
        return ConformanceVerdict::NonCompliant;
    }
    if checks
        .iter()
        .any(|c| c.status == CheckStatus::ExecutionError)
    {
        return ConformanceVerdict::ExecutionError;
    }
    let has_pass = checks.iter().any(|c| c.status == CheckStatus::Pass);
    let all_pass = checks.iter().all(|c| c.status == CheckStatus::Pass);
    if all_pass {
        ConformanceVerdict::Compliant
    } else if has_pass {
        ConformanceVerdict::PartiallyVerified
    } else {
        ConformanceVerdict::ExecutionError
    }
}

/// Digest and capability metadata for the evaluated `.wasm` contract artifact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactMetadata {
    pub target_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    pub byte_size: usize,
    pub sha256: String,
    pub wasm_valid: bool,
    pub has_contract_spec: bool,
    pub detected_extensions: DetectedExtensions,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub constructor_signature: Option<String>,
}

impl ArtifactMetadata {
    #[must_use]
    pub fn from_inspection(
        target_name: impl Into<String>,
        path: Option<String>,
        inspection: &WasmInterfaceInspection,
    ) -> Self {
        let detected_extensions = inspection
            .validation
            .as_ref()
            .map(|v| v.detected_extensions)
            .unwrap_or_default();
        let constructor_signature = inspection
            .validation
            .as_ref()
            .and_then(|v| v.constructor.as_ref())
            .map(|ctor| {
                let args: Vec<String> = ctor
                    .inputs
                    .iter()
                    .map(|(n, ty)| format!("{n}: {ty}"))
                    .collect();
                format!("__constructor({})", args.join(", "))
            });
        Self {
            target_name: target_name.into(),
            path,
            byte_size: inspection.byte_size,
            sha256: inspection.sha256.clone(),
            wasm_valid: inspection.wasm_valid,
            has_contract_spec: inspection.has_contract_spec
                && inspection.spec_decode_error.is_none(),
            detected_extensions,
            constructor_signature,
        }
    }
}

/// Aggregate check statistics for a single contract conformance run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportSummary {
    pub total_checks: usize,
    pub passed_checks: usize,
    pub failed_checks: usize,
    pub skipped_checks: usize,
    pub unsupported_checks: usize,
    pub error_checks: usize,
    pub emitted_events: usize,
    pub active_profiles: Vec<Sep50Profile>,
}

impl ReportSummary {
    #[must_use]
    pub fn compute(
        checks: &[CheckResult],
        emitted_events: usize,
        extensions: DetectedExtensions,
    ) -> Self {
        let mut passed_checks = 0;
        let mut failed_checks = 0;
        let mut skipped_checks = 0;
        let mut unsupported_checks = 0;
        let mut error_checks = 0;

        for check in checks {
            match check.status {
                CheckStatus::Pass => passed_checks += 1,
                CheckStatus::Fail => failed_checks += 1,
                CheckStatus::Skipped => skipped_checks += 1,
                CheckStatus::Unsupported => unsupported_checks += 1,
                CheckStatus::ExecutionError => error_checks += 1,
            }
        }

        Self {
            total_checks: checks.len(),
            passed_checks,
            failed_checks,
            skipped_checks,
            unsupported_checks,
            error_checks,
            emitted_events,
            active_profiles: extensions.active_profiles(),
        }
    }
}

/// Full static + stateful Soroban host conformance report for a single SEP-50 contract.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConformanceReport {
    pub tool: String,
    pub tool_version: String,
    pub suite: String,
    pub verdict: ConformanceVerdict,
    pub artifact: ArtifactMetadata,
    pub summary: ReportSummary,
    pub interface_diagnostics: Vec<SignatureDiagnostic>,
    pub checks: Vec<CheckResult>,
}

impl ConformanceReport {
    #[must_use]
    pub fn new(
        suite: impl Into<String>,
        artifact: ArtifactMetadata,
        interface_diagnostics: Vec<SignatureDiagnostic>,
        checks: Vec<CheckResult>,
        emitted_events: usize,
    ) -> Self {
        let verdict = classify_verdict(artifact.wasm_valid, artifact.has_contract_spec, &checks);
        let summary = ReportSummary::compute(&checks, emitted_events, artifact.detected_extensions);
        Self {
            tool: "sepcheck50".to_string(),
            tool_version: env!("CARGO_PKG_VERSION").to_string(),
            suite: suite.into(),
            verdict,
            artifact,
            summary,
            interface_diagnostics,
            checks,
        }
    }

    #[must_use]
    pub fn is_compliant(&self) -> bool {
        self.verdict == ConformanceVerdict::Compliant
            && classify_verdict(
                self.artifact.wasm_valid,
                self.artifact.has_contract_spec,
                &self.checks,
            ) == ConformanceVerdict::Compliant
    }

    #[must_use]
    pub fn failed_rule_ids(&self) -> Vec<&str> {
        self.checks
            .iter()
            .filter(|c| c.status == CheckStatus::Fail)
            .map(|c| c.rule_id.as_str())
            .collect()
    }

    pub fn to_json(&self) -> Result<String, ReportError> {
        Ok(serde_json::to_string_pretty(self)?)
    }

    #[must_use]
    pub fn to_text(&self) -> String {
        let mut out = String::new();
        let profiles: Vec<&str> = self
            .summary
            .active_profiles
            .iter()
            .map(|p| p.as_str())
            .collect();
        let _ = writeln!(
            out,
            "SEP-50 Conformance Report: {} [{}]",
            self.artifact.target_name,
            self.verdict.label()
        );
        let _ = writeln!(
            out,
            "  Artifact : {} bytes (sha256: {})",
            self.artifact.byte_size, self.artifact.sha256
        );
        if let Some(path) = &self.artifact.path {
            let _ = writeln!(out, "  Path     : {path}");
        }
        if let Some(ctor) = &self.artifact.constructor_signature {
            let _ = writeln!(out, "  Init     : {ctor}");
        }
        let _ = writeln!(out, "  Profiles : {}", profiles.join(", "));
        let _ = writeln!(
            out,
            "  Checks   : {}/{} passed ({} failed, {} skipped, {} errors) | {} host events",
            self.summary.passed_checks,
            self.summary.total_checks,
            self.summary.failed_checks,
            self.summary.skipped_checks + self.summary.unsupported_checks,
            self.summary.error_checks,
            self.summary.emitted_events
        );

        if !self.interface_diagnostics.is_empty() {
            let _ = writeln!(out, "\nInterface Diagnostics:");
            for diag in &self.interface_diagnostics {
                let _ = writeln!(
                    out,
                    "  - [{}] {}: {}",
                    diag.profile.as_str(),
                    diag.function,
                    diag.message
                );
            }
        }

        let _ = writeln!(out, "\nRule Outcomes:");
        for check in &self.checks {
            let _ = writeln!(
                out,
                "  [{:<5}] {:<24} {} — {}",
                check.status.badge(),
                check.rule_id,
                check.title,
                check.detail
            );
            if let (Some(exp), Some(act)) = (&check.expected, &check.actual) {
                let _ = writeln!(out, "          expected: {exp}");
                let _ = writeln!(out, "          actual  : {act}");
            }
        }
        out
    }

    #[must_use]
    pub fn to_markdown(&self) -> String {
        let mut out = String::new();
        let profiles: Vec<&str> = self
            .summary
            .active_profiles
            .iter()
            .map(|p| p.as_str())
            .collect();
        let _ = writeln!(
            out,
            "# SEP-50 Conformance Report: `{}`\n",
            self.artifact.target_name
        );
        let _ = writeln!(out, "- **Verdict:** `{}`", self.verdict.label());
        let _ = writeln!(out, "- **Suite:** `{}`", self.suite);
        let _ = writeln!(
            out,
            "- **Artifact:** `{}` bytes (`sha256:{}`)",
            self.artifact.byte_size, self.artifact.sha256
        );
        let _ = writeln!(out, "- **Profiles:** `{}`", profiles.join("`, `"));
        let _ = writeln!(
            out,
            "- **Summary:** {}/{} passed, {} failed, {} skipped, {} errors ({} host events)\n",
            self.summary.passed_checks,
            self.summary.total_checks,
            self.summary.failed_checks,
            self.summary.skipped_checks + self.summary.unsupported_checks,
            self.summary.error_checks,
            self.summary.emitted_events
        );

        let _ = writeln!(out, "| Rule ID | Profile | Status | Detail |");
        let _ = writeln!(out, "| :--- | :--- | :---: | :--- |");
        for check in &self.checks {
            let sanitized_detail = check.detail.replace('|', "\\|");
            let _ = writeln!(
                out,
                "| `{}` | `{}` | `{}` | {} |",
                check.rule_id,
                check.profile.as_str(),
                check.status.badge(),
                sanitized_detail
            );
        }
        out
    }

    pub fn render(&self, format: OutputFormat) -> Result<String, ReportError> {
        match format {
            OutputFormat::Json => self.to_json(),
            OutputFormat::Text => Ok(self.to_text()),
            OutputFormat::Markdown => Ok(self.to_markdown()),
        }
    }
}

/// Multi-contract batch report produced when evaluating a directory of `.wasm` fixtures.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchConformanceReport {
    pub tool: String,
    pub tool_version: String,
    pub total_targets: usize,
    pub compliant_targets: usize,
    pub non_compliant_targets: usize,
    pub other_targets: usize,
    pub all_compliant: bool,
    pub reports: Vec<ConformanceReport>,
}

impl BatchConformanceReport {
    #[must_use]
    pub fn from_reports(reports: Vec<ConformanceReport>) -> Self {
        let total_targets = reports.len();
        let mut compliant_targets = 0;
        let mut non_compliant_targets = 0;
        let mut other_targets = 0;

        for rep in &reports {
            match rep.verdict {
                ConformanceVerdict::Compliant if rep.is_compliant() => compliant_targets += 1,
                ConformanceVerdict::NonCompliant => non_compliant_targets += 1,
                _ => other_targets += 1,
            }
        }

        let all_compliant = total_targets > 0 && compliant_targets == total_targets;

        Self {
            tool: "sepcheck50".to_string(),
            tool_version: env!("CARGO_PKG_VERSION").to_string(),
            total_targets,
            compliant_targets,
            non_compliant_targets,
            other_targets,
            all_compliant,
            reports,
        }
    }

    pub fn to_json(&self) -> Result<String, ReportError> {
        Ok(serde_json::to_string_pretty(self)?)
    }

    #[must_use]
    pub fn to_text(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "SEP-50 Batch Conformance Summary: {}/{} compliant ({} non-compliant, {} other)\n",
            self.compliant_targets,
            self.total_targets,
            self.non_compliant_targets,
            self.other_targets
        );
        for (idx, report) in self.reports.iter().enumerate() {
            if idx > 0 {
                let _ = writeln!(out, "{}", "-".repeat(72));
            }
            out.push_str(&report.to_text());
        }
        out
    }

    #[must_use]
    pub fn to_markdown(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "# SEP-50 Batch Conformance Summary\n");
        let _ = writeln!(
            out,
            "- **Targets Evaluated:** {}\n- **Compliant:** {}\n- **Non-Compliant:** {}\n- **Other:** {}\n",
            self.total_targets, self.compliant_targets, self.non_compliant_targets, self.other_targets
        );
        let _ = writeln!(out, "| Target | Verdict | Passed | Failed | Profiles |");
        let _ = writeln!(out, "| :--- | :---: | :---: | :---: | :--- |");
        for rep in &self.reports {
            let profiles: Vec<&str> = rep
                .summary
                .active_profiles
                .iter()
                .map(|p| p.as_str())
                .collect();
            let _ = writeln!(
                out,
                "| `{}` | `{}` | {}/{} | {} | `{}` |",
                rep.artifact.target_name,
                rep.verdict.label(),
                rep.summary.passed_checks,
                rep.summary.total_checks,
                rep.summary.failed_checks,
                profiles.join(", ")
            );
        }
        out
    }

    pub fn render(&self, format: OutputFormat) -> Result<String, ReportError> {
        match format {
            OutputFormat::Json => self.to_json(),
            OutputFormat::Text => Ok(self.to_text()),
            OutputFormat::Markdown => Ok(self.to_markdown()),
        }
    }
}

/// Render a static `WasmInterfaceInspection` in JSON, plain text, or Markdown.
pub fn render_inspection(
    inspection: &WasmInterfaceInspection,
    label: Option<&str>,
    format: OutputFormat,
) -> Result<String, ReportError> {
    let name = label.unwrap_or("<memory>");
    match format {
        OutputFormat::Json => Ok(serde_json::to_string_pretty(inspection)?),
        OutputFormat::Text => {
            let mut out = String::new();
            let status = if inspection.is_core_compliant() {
                "INTERFACE_VALID"
            } else {
                "INTERFACE_INVALID"
            };
            let _ = writeln!(out, "SEP-50 Static WASM Inspection: {name} [{status}]");
            let _ = writeln!(
                out,
                "  Size     : {} bytes (sha256: {})",
                inspection.byte_size, inspection.sha256
            );
            let _ = writeln!(
                out,
                "  WASM     : valid={} | contractenvmetav0={} | contractspecv0={}",
                inspection.wasm_valid, inspection.has_env_meta, inspection.has_contract_spec
            );
            if let Some(footprint) = &inspection.footprint {
                let _ = writeln!(out, "  Footprint: {} imports, {} exports, {} defined functions, {} body bytes, {} data bytes, {} memories, {} tables",
                    footprint.imports.len(), footprint.exports.len(), footprint.defined_functions,
                    footprint.function_body_bytes, footprint.data_bytes, footprint.memories.len(), footprint.tables.len());
                if let Some(protocol) = footprint.protocol {
                    let _ = writeln!(
                        out,
                        "  Protocol : {} (pre-release {})",
                        protocol.protocol, protocol.pre_release
                    );
                }
                if let Some(error) = &footprint.protocol_error {
                    let _ = writeln!(out, "  Env Meta : {error}");
                }
                for memory in &footprint.memories {
                    let _ = writeln!(out, "  Memory   : initial={} pages, max={:?}, page size=2^{} bytes, imported={}", memory.initial_pages, memory.maximum_pages, memory.page_size_log2, memory.imported);
                }
            }
            if let Some(error) = &inspection.footprint_error {
                let _ = writeln!(out, "  Footprint error: {error}");
            }
            if let Some(err) = &inspection.wasm_error {
                let _ = writeln!(out, "  WASM Err : {err}");
            }
            if let Some(err) = &inspection.spec_decode_error {
                let _ = writeln!(out, "  Spec Err : {err}");
            }
            if let Some(val) = &inspection.validation {
                let profiles: Vec<&str> = val
                    .detected_extensions
                    .active_profiles()
                    .into_iter()
                    .map(|p| p.as_str())
                    .collect();
                let _ = writeln!(out, "  Profiles : {}", profiles.join(", "));
                let _ = writeln!(
                    out,
                    "  Exports  : {} WASM functions, {} contractspecv0 functions, {} events",
                    inspection.exported_functions.len(),
                    val.functions.len(),
                    val.event_names.len()
                );
                if !val.diagnostics.is_empty() {
                    let _ = writeln!(out, "  Issues   :");
                    for d in &val.diagnostics {
                        let _ =
                            writeln!(out, "    - [{}] {}: {}", d.profile, d.function, d.message);
                    }
                }
            }
            Ok(out)
        }
        OutputFormat::Markdown => {
            let mut out = String::new();
            let status = if inspection.is_core_compliant() {
                "INTERFACE_VALID"
            } else {
                "INTERFACE_INVALID"
            };
            let _ = writeln!(out, "# SEP-50 Static WASM Inspection: `{name}`\n");
            let _ = writeln!(out, "- **Status:** `{status}`");
            let _ = writeln!(out, "- **SHA-256:** `{}`", inspection.sha256);
            let _ = writeln!(out, "- **Size:** `{}` bytes", inspection.byte_size);
            let _ = writeln!(out, "- **WASM Valid:** `{}`", inspection.wasm_valid);
            let _ = writeln!(
                out,
                "- **Has `contractspecv0`:** `{}`",
                inspection.has_contract_spec
            );
            if let Some(footprint) = &inspection.footprint {
                let _ = writeln!(out, "- **Static footprint:** {} imports, {} exports, {} defined functions, {} body bytes, {} data bytes, {} memories, {} tables", footprint.imports.len(), footprint.exports.len(), footprint.defined_functions, footprint.function_body_bytes, footprint.data_bytes, footprint.memories.len(), footprint.tables.len());
                if let Some(protocol) = footprint.protocol {
                    let _ = writeln!(
                        out,
                        "- **Protocol:** {} (pre-release {})",
                        protocol.protocol, protocol.pre_release
                    );
                }
                if let Some(error) = &footprint.protocol_error {
                    let _ = writeln!(out, "- **Environment metadata error:** {error}");
                }
            }
            if let Some(error) = &inspection.footprint_error {
                let _ = writeln!(out, "- **Footprint error:** {error}");
            }
            if let Some(val) = &inspection.validation {
                let profiles: Vec<&str> = val
                    .detected_extensions
                    .active_profiles()
                    .into_iter()
                    .map(|p| p.as_str())
                    .collect();
                let _ = writeln!(out, "- **Detected Profiles:** `{}`", profiles.join("`, `"));
            }
            Ok(out)
        }
    }
}

/// Render the canonical SEP-50 specification catalog (optionally filtered by profile).
pub fn render_spec_catalog(
    filter_profile: Option<Sep50Profile>,
    format: OutputFormat,
) -> Result<String, ReportError> {
    let functions: Vec<_> = all_sep50_functions()
        .into_iter()
        .filter(|f| filter_profile.is_none_or(|p| f.profile == p))
        .collect();
    let events: Vec<_> = sep50_event_schemas()
        .into_iter()
        .filter(|e| filter_profile.is_none_or(|p| e.profile == p))
        .collect();
    let requirements: Vec<_> = sep50_requirements()
        .iter()
        .copied()
        .filter(|r| filter_profile.is_none_or(|p| r.profile == p))
        .collect();

    match format {
        OutputFormat::Json => {
            let payload = serde_json::json!({
                "standard": "SEP-50",
                "protocol": 30,
                "profile_filter": filter_profile.map(Sep50Profile::as_str),
                "functions": functions,
                "events": events,
                "requirements": requirements,
            });
            Ok(serde_json::to_string_pretty(&payload)?)
        }
        OutputFormat::Text => {
            let mut out = String::new();
            let scope = filter_profile.map_or("all profiles", Sep50Profile::as_str);
            let _ = writeln!(out, "SEP-50 Canonical Specification ({scope})\n");
            let _ = writeln!(out, "Functions ({}):", functions.len());
            for func in &functions {
                let req_tag = if func.required_in_profile {
                    "required"
                } else {
                    "optional"
                };
                let _ = writeln!(
                    out,
                    "  [{:<10} | {:<8}] {}",
                    func.profile.as_str(),
                    req_tag,
                    func.format_signature()
                );
            }
            let _ = writeln!(out, "\nConformance Rules ({}):", requirements.len());
            for rule in &requirements {
                let _ = writeln!(
                    out,
                    "  {:<24} [{}] {}",
                    rule.id,
                    rule.profile.as_str(),
                    rule.title
                );
            }
            Ok(out)
        }
        OutputFormat::Markdown => {
            let mut out = String::new();
            let scope = filter_profile.map_or("all profiles", Sep50Profile::as_str);
            let _ = writeln!(out, "# SEP-50 Canonical Specification (`{scope}`)\n");
            let _ = writeln!(out, "## Functions\n");
            let _ = writeln!(out, "| Profile | Signature | Required | Summary |");
            let _ = writeln!(out, "| :--- | :--- | :---: | :--- |");
            for func in &functions {
                let _ = writeln!(
                    out,
                    "| `{}` | `{}` | `{}` | {} |",
                    func.profile.as_str(),
                    func.format_signature(),
                    func.required_in_profile,
                    func.summary
                );
            }
            let _ = writeln!(out, "\n## Conformance Rules\n");
            let _ = writeln!(out, "| Rule ID | Profile | Title | Assertion |");
            let _ = writeln!(out, "| :--- | :--- | :--- | :--- |");
            for rule in &requirements {
                let _ = writeln!(
                    out,
                    "| `{}` | `{}` | {} | {} |",
                    rule.id,
                    rule.profile.as_str(),
                    rule.title,
                    rule.assertion
                );
            }
            Ok(out)
        }
    }
}
