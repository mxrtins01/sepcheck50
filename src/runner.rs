//! Soroban Protocol 30 WebAssembly host runner and SEP-50 behavioral conformance harness.
//!
//! Loads compiled `wasm32v1-none` SEP-50 contract artifacts into an isolated
//! [`soroban_sdk::Env`], synthesizes constructor and minting calls from decoded
//! `contractspecv0` metadata, and executes all applicable static, behavioral,
//! event, and authorization conformance checks.

use crate::report::{
    ArtifactMetadata, BatchConformanceReport, CheckResult, ConformanceReport, OutputFormat,
    ReportError,
};
use crate::spec::{
    inspect_wasm_interface, lookup_error_code, DetectedExtensions, ParsedFunctionEntry, SpecType,
    SpecValidationSummary, WasmInterfaceInspection,
};
use soroban_sdk::{
    testutils::{Address as _, AuthorizedFunction, Events as _, Ledger as _},
    xdr::{ContractEvent, ContractEventBody, ScErrorType, ScVal},
    Address, Bytes, Env, IntoVal, String as SorobanString, Symbol, TryFromVal, Val,
    Vec as SorobanVec,
};
use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};

/// Configuration parameters for a Soroban host conformance run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunnerConfig {
    pub base_uri: String,
    pub collection_name: String,
    pub collection_symbol: String,
    pub initial_ledger: u32,
}

impl Default for RunnerConfig {
    fn default() -> Self {
        Self {
            base_uri: "https://sep50.stellar.example/meta/".to_string(),
            collection_name: "SEP-50 Conformance Suite".to_string(),
            collection_symbol: "SEP50".to_string(),
            initial_ledger: 1_000,
        }
    }
}

/// Errors encountered before a conformance report can be produced (e.g. filesystem I/O).
#[derive(Debug, thiserror::Error)]
pub enum RunnerError {
    #[error("failed to read '{path}': {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("no '.wasm' contract artifacts found in directory '{0}'")]
    EmptyWasmDirectory(PathBuf),
}

/// Result of running `sepcheck50` against either a single `.wasm` file or a directory of `.wasm` files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunOutcome {
    Single(Box<ConformanceReport>),
    Batch(BatchConformanceReport),
}

impl RunOutcome {
    #[must_use]
    pub fn is_compliant(&self) -> bool {
        match self {
            Self::Single(rep) => rep.is_compliant(),
            Self::Batch(batch) => batch.all_compliant,
        }
    }

    pub fn render(&self, format: OutputFormat) -> Result<String, ReportError> {
        match self {
            Self::Single(rep) => rep.render(format),
            Self::Batch(batch) => batch.render(format),
        }
    }
}

/// Classification of a failed Soroban host contract invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
enum HostCallError {
    Contract(u32),
    Auth(String),
    Trap(String),
    Conversion(String),
}

impl std::fmt::Display for HostCallError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Contract(code) => {
                if let Some(spec) = lookup_error_code(*code) {
                    write!(f, "Error(Contract, #{code} {})", spec.name)
                } else {
                    write!(f, "Error(Contract, #{code})")
                }
            }
            Self::Auth(msg) => write!(f, "Error(Auth, {msg})"),
            Self::Trap(msg) => write!(f, "HostTrap({msg})"),
            Self::Conversion(msg) => write!(f, "ConversionError({msg})"),
        }
    }
}

/// Distinct Soroban host accounts used throughout a behavioral conformance run.
#[derive(Clone)]
struct ScenarioActors {
    admin: Address,
    manager: Address,
    alice: Address,
    bob: Address,
    spender: Address,
    operator: Address,
    stranger: Address,
    treasury: Address,
    artist: Address,
}

impl ScenarioActors {
    fn generate(env: &Env, distinct_manager: bool) -> Self {
        let admin = Address::generate(env);
        let manager = if distinct_manager {
            Address::generate(env)
        } else {
            admin.clone()
        };
        Self {
            admin,
            manager,
            alice: Address::generate(env),
            bob: Address::generate(env),
            spender: Address::generate(env),
            operator: Address::generate(env),
            stranger: Address::generate(env),
            treasury: Address::generate(env),
            artist: Address::generate(env),
        }
    }
}

/// Dynamic client for invoking SEP-50 methods on a registered Soroban contract address.
struct DynamicSep50Client<'a> {
    env: &'a Env,
    contract_id: &'a Address,
}

impl<'a> DynamicSep50Client<'a> {
    const fn new(env: &'a Env, contract_id: &'a Address) -> Self {
        Self { env, contract_id }
    }

    fn call<T>(&self, method: &str, args: SorobanVec<Val>) -> Result<T, HostCallError>
    where
        T: TryFromVal<Env, Val>,
        T::Error: std::fmt::Debug,
    {
        let sym = Symbol::new(self.env, method);
        match self
            .env
            .try_invoke_contract::<T, soroban_sdk::Error>(self.contract_id, &sym, args)
        {
            Ok(Ok(val)) => Ok(val),
            Ok(Err(conv)) => Err(HostCallError::Conversion(format!("{conv:?}"))),
            Err(Ok(err)) => {
                if err.is_type(ScErrorType::Contract) {
                    Err(HostCallError::Contract(err.get_code()))
                } else if err.is_type(ScErrorType::Auth) {
                    Err(HostCallError::Auth(format!("{err:?}")))
                } else {
                    Err(HostCallError::Trap(format!("{err:?}")))
                }
            }
            Err(Err(invoke_err)) => Err(HostCallError::Trap(format!("{invoke_err:?}"))),
        }
    }

    fn last_events(&self) -> Vec<ContractEvent> {
        self.env
            .events()
            .all()
            .filter_by_contract(self.contract_id)
            .events()
            .to_vec()
    }

    fn recorded_root_signer(&self, expected_signer: &Address, expected_method: &str) -> bool {
        let expected_sym = Symbol::new(self.env, expected_method);
        self.env.auths().iter().any(|(addr, inv)| {
            addr == expected_signer
                && matches!(
                    &inv.function,
                    AuthorizedFunction::Contract((cid, fn_sym, _))
                        if cid == self.contract_id && fn_sym == &expected_sym
                )
        })
    }

    // Core SEP-50 invocations
    fn name(&self) -> Result<String, HostCallError> {
        let s: SorobanString = self.call("name", SorobanVec::new(self.env))?;
        Ok(soroban_string_to_std(&s))
    }

    fn symbol(&self) -> Result<String, HostCallError> {
        let s: SorobanString = self.call("symbol", SorobanVec::new(self.env))?;
        Ok(soroban_string_to_std(&s))
    }

    fn token_uri(&self, token_id: u32) -> Result<String, HostCallError> {
        let mut args = SorobanVec::new(self.env);
        args.push_back(token_id.into_val(self.env));
        let s: SorobanString = self.call("token_uri", args)?;
        Ok(soroban_string_to_std(&s))
    }

    fn balance(&self, account: &Address) -> Result<u32, HostCallError> {
        let mut args = SorobanVec::new(self.env);
        args.push_back(account.into_val(self.env));
        self.call("balance", args)
    }

    fn owner_of(&self, token_id: u32) -> Result<Address, HostCallError> {
        let mut args = SorobanVec::new(self.env);
        args.push_back(token_id.into_val(self.env));
        self.call("owner_of", args)
    }

    fn transfer(&self, from: &Address, to: &Address, token_id: u32) -> Result<(), HostCallError> {
        let mut args = SorobanVec::new(self.env);
        args.push_back(from.into_val(self.env));
        args.push_back(to.into_val(self.env));
        args.push_back(token_id.into_val(self.env));
        self.call("transfer", args)
    }

    fn transfer_from(
        &self,
        spender: &Address,
        from: &Address,
        to: &Address,
        token_id: u32,
    ) -> Result<(), HostCallError> {
        let mut args = SorobanVec::new(self.env);
        args.push_back(spender.into_val(self.env));
        args.push_back(from.into_val(self.env));
        args.push_back(to.into_val(self.env));
        args.push_back(token_id.into_val(self.env));
        self.call("transfer_from", args)
    }

    fn approve(
        &self,
        approver: &Address,
        approved: &Address,
        token_id: u32,
        live_until_ledger: u32,
    ) -> Result<(), HostCallError> {
        let mut args = SorobanVec::new(self.env);
        args.push_back(approver.into_val(self.env));
        args.push_back(approved.into_val(self.env));
        args.push_back(token_id.into_val(self.env));
        args.push_back(live_until_ledger.into_val(self.env));
        self.call("approve", args)
    }

    fn approve_for_all(
        &self,
        owner: &Address,
        operator: &Address,
        live_until_ledger: u32,
    ) -> Result<(), HostCallError> {
        let mut args = SorobanVec::new(self.env);
        args.push_back(owner.into_val(self.env));
        args.push_back(operator.into_val(self.env));
        args.push_back(live_until_ledger.into_val(self.env));
        self.call("approve_for_all", args)
    }

    fn get_approved(&self, token_id: u32) -> Result<Option<Address>, HostCallError> {
        let mut args = SorobanVec::new(self.env);
        args.push_back(token_id.into_val(self.env));
        self.call("get_approved", args)
    }

    fn is_approved_for_all(
        &self,
        owner: &Address,
        operator: &Address,
    ) -> Result<bool, HostCallError> {
        let mut args = SorobanVec::new(self.env);
        args.push_back(owner.into_val(self.env));
        args.push_back(operator.into_val(self.env));
        self.call("is_approved_for_all", args)
    }

    // Royalties extension invocations
    fn royalty_info(
        &self,
        token_id: u32,
        sale_price: i128,
    ) -> Result<(Address, i128), HostCallError> {
        let mut args = SorobanVec::new(self.env);
        args.push_back(token_id.into_val(self.env));
        args.push_back(sale_price.into_val(self.env));
        self.call("royalty_info", args)
    }

    fn set_default_royalty(
        &self,
        receiver: &Address,
        basis_points: u32,
        operator: &Address,
    ) -> Result<(), HostCallError> {
        let mut args = SorobanVec::new(self.env);
        args.push_back(receiver.into_val(self.env));
        args.push_back(basis_points.into_val(self.env));
        args.push_back(operator.into_val(self.env));
        self.call("set_default_royalty", args)
    }

    fn set_token_royalty(
        &self,
        token_id: u32,
        receiver: &Address,
        basis_points: u32,
        operator: &Address,
    ) -> Result<(), HostCallError> {
        let mut args = SorobanVec::new(self.env);
        args.push_back(token_id.into_val(self.env));
        args.push_back(receiver.into_val(self.env));
        args.push_back(basis_points.into_val(self.env));
        args.push_back(operator.into_val(self.env));
        self.call("set_token_royalty", args)
    }

    fn remove_token_royalty(&self, token_id: u32, operator: &Address) -> Result<(), HostCallError> {
        let mut args = SorobanVec::new(self.env);
        args.push_back(token_id.into_val(self.env));
        args.push_back(operator.into_val(self.env));
        self.call("remove_token_royalty", args)
    }

    // Burnable extension invocations
    fn burn(&self, from: &Address, token_id: u32) -> Result<(), HostCallError> {
        let mut args = SorobanVec::new(self.env);
        args.push_back(from.into_val(self.env));
        args.push_back(token_id.into_val(self.env));
        self.call("burn", args)
    }

    fn burn_from(
        &self,
        spender: &Address,
        from: &Address,
        token_id: u32,
    ) -> Result<(), HostCallError> {
        let mut args = SorobanVec::new(self.env);
        args.push_back(spender.into_val(self.env));
        args.push_back(from.into_val(self.env));
        args.push_back(token_id.into_val(self.env));
        self.call("burn_from", args)
    }

    // Enumerable extension invocations
    fn total_supply(&self) -> Result<u32, HostCallError> {
        self.call("total_supply", SorobanVec::new(self.env))
    }

    fn get_owner_token_id(&self, owner: &Address, index: u32) -> Result<u32, HostCallError> {
        let mut args = SorobanVec::new(self.env);
        args.push_back(owner.into_val(self.env));
        args.push_back(index.into_val(self.env));
        self.call("get_owner_token_id", args)
    }

    fn get_token_id(&self, index: u32) -> Result<u32, HostCallError> {
        let mut args = SorobanVec::new(self.env);
        args.push_back(index.into_val(self.env));
        self.call("get_token_id", args)
    }
}

fn soroban_string_to_std(s: &SorobanString) -> String {
    let len = s.len() as usize;
    let mut buf = vec![0u8; len];
    s.copy_into_slice(&mut buf);
    String::from_utf8_lossy(&buf).into_owned()
}

/// Soroban Protocol 30 WebAssembly conformance runner for SEP-50 contracts.
pub struct Sep50HostRunner;

impl Sep50HostRunner {
    /// Evaluate a single `.wasm` file or a directory of `.wasm` files from disk.
    pub fn run_wasm_path(
        target_path: &Path,
        config: &RunnerConfig,
    ) -> Result<RunOutcome, RunnerError> {
        if target_path.is_dir() {
            let mut entries: Vec<PathBuf> = fs::read_dir(target_path)
                .map_err(|source| RunnerError::Io {
                    path: target_path.to_path_buf(),
                    source,
                })?
                .filter_map(Result::ok)
                .map(|e| e.path())
                .filter(|p| {
                    p.is_file()
                        && p.extension()
                            .and_then(|ext| ext.to_str())
                            .is_some_and(|ext| ext.eq_ignore_ascii_case("wasm"))
                })
                .collect();
            entries.sort();

            if entries.is_empty() {
                return Err(RunnerError::EmptyWasmDirectory(target_path.to_path_buf()));
            }

            let mut reports = Vec::with_capacity(entries.len());
            for path in entries {
                reports.push(Self::run_wasm_file(&path, config)?);
            }
            Ok(RunOutcome::Batch(BatchConformanceReport::from_reports(
                reports,
            )))
        } else {
            let report = Self::run_wasm_file(target_path, config)?;
            Ok(RunOutcome::Single(Box::new(report)))
        }
    }

    /// Evaluate a single compiled `.wasm` contract file from disk.
    pub fn run_wasm_file(
        wasm_path: &Path,
        config: &RunnerConfig,
    ) -> Result<ConformanceReport, RunnerError> {
        let bytes = fs::read(wasm_path).map_err(|source| RunnerError::Io {
            path: wasm_path.to_path_buf(),
            source,
        })?;
        let target_name = wasm_path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("contract")
            .to_string();
        Ok(Self::run_wasm_bytes(
            &bytes,
            target_name,
            Some(wasm_path.to_string_lossy().into_owned()),
            config,
        ))
    }

    /// Evaluate raw WebAssembly contract bytes inside an isolated Soroban Protocol 30 [`Env`].
    #[must_use]
    pub fn run_wasm_bytes(
        wasm_bytes: &[u8],
        target_name: impl Into<String>,
        path: Option<String>,
        config: &RunnerConfig,
    ) -> ConformanceReport {
        let target_name = target_name.into();
        let inspection = inspect_wasm_interface(wasm_bytes);
        let artifact = ArtifactMetadata::from_inspection(&target_name, path, &inspection);

        // Phase 1: Static WASM & contractspecv0 validation
        let Some(validation) = &inspection.validation else {
            let detail = inspection
                .wasm_error
                .clone()
                .or_else(|| inspection.spec_decode_error.clone())
                .unwrap_or_else(|| "missing contractspecv0 custom section in WASM binary".into());
            return ConformanceReport::new(
                "sep50_behavioral",
                artifact,
                vec![],
                vec![CheckResult::fail("SEP50-SPEC-01", detail)],
                0,
            );
        };

        if !inspection.wasm_valid || !validation.core_compliant || !validation.extensions_valid {
            let detail = if !inspection.wasm_valid {
                inspection
                    .wasm_error
                    .clone()
                    .unwrap_or_else(|| "WebAssembly validation failed".into())
            } else {
                let summary: Vec<String> = validation
                    .diagnostics
                    .iter()
                    .map(|d| format!("{}: {}", d.function, d.message))
                    .collect();
                format!(
                    "interface violated {} SEP-50 signature requirement(s): {}",
                    validation.diagnostics.len(),
                    summary.join("; ")
                )
            };
            return ConformanceReport::new(
                "sep50_behavioral",
                artifact,
                validation.diagnostics.clone(),
                vec![CheckResult::fail("SEP50-SPEC-01", detail)],
                0,
            );
        }

        let spec_pass = CheckResult::pass(
            "SEP50-SPEC-01",
            format!(
                "validated WASM exports and contractspecv0 signatures across profiles: {}",
                validation
                    .detected_extensions
                    .active_profiles()
                    .iter()
                    .map(|p| p.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        );

        // Phase 2 & 3: Deploy into Soroban Env, provision initial NFTs, and execute behavioral checks.
        let run_result = catch_unwind(AssertUnwindSafe(|| {
            execute_wasm_in_soroban_host(
                wasm_bytes,
                &inspection,
                validation,
                config,
                spec_pass.clone(),
            )
        }));

        match run_result {
            Ok((checks, emitted_events)) => ConformanceReport::new(
                "sep50_behavioral",
                artifact,
                validation.diagnostics.clone(),
                checks,
                emitted_events,
            ),
            Err(panic_payload) => {
                let msg = panic_message(&panic_payload);
                ConformanceReport::new(
                    "sep50_behavioral",
                    artifact,
                    validation.diagnostics.clone(),
                    vec![
                        spec_pass,
                        CheckResult::execution_error(
                            "SEP50-META-01",
                            format!("Soroban host panicked during contract registration or setup: {msg}"),
                        ),
                    ],
                    0,
                )
            }
        }
    }
}

fn panic_message(payload: &Box<dyn std::any::Any + Send>) -> String {
    if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_string()
    } else {
        "unclassified host panic".to_string()
    }
}

/// Synthesize constructor arguments from `contractspecv0` metadata.
fn synthesize_constructor_args(
    env: &Env,
    ctor: Option<&ParsedFunctionEntry>,
    actors: &ScenarioActors,
    config: &RunnerConfig,
) -> Result<(SorobanVec<Val>, bool), String> {
    let mut args = SorobanVec::new(env);
    let Some(ctor_spec) = ctor else {
        return Ok((args, false));
    };

    let mut used_known_metadata = false;
    let mut address_slot = 0usize;

    for (raw_name, param_ty) in &ctor_spec.inputs {
        let name = raw_name.to_ascii_lowercase();
        let val: Val = match param_ty {
            SpecType::String => {
                if name.contains("uri") {
                    used_known_metadata = true;
                    SorobanString::from_str(env, &config.base_uri).into_val(env)
                } else if name.contains("sym") {
                    used_known_metadata = true;
                    SorobanString::from_str(env, &config.collection_symbol).into_val(env)
                } else if name.contains("name") {
                    used_known_metadata = true;
                    SorobanString::from_str(env, &config.collection_name).into_val(env)
                } else {
                    SorobanString::from_str(env, "sep50").into_val(env)
                }
            }
            SpecType::Address => {
                let chosen =
                    if address_slot == 0 || name.contains("admin") || name.contains("owner") {
                        &actors.admin
                    } else {
                        &actors.manager
                    };
                address_slot += 1;
                chosen.into_val(env)
            }
            SpecType::U32 => {
                let default_u32: u32 = if name.contains("bps") || name.contains("royalty") {
                    500
                } else {
                    0
                };
                default_u32.into_val(env)
            }
            SpecType::U64 => 0u64.into_val(env),
            SpecType::I128 => 0i128.into_val(env),
            SpecType::U128 => 0u128.into_val(env),
            SpecType::Bool => false.into_val(env),
            SpecType::Symbol => Symbol::new(env, "sep50").into_val(env),
            SpecType::Bytes => Bytes::new(env).into_val(env),
            other => {
                return Err(format!(
                    "unsupported __constructor parameter '{raw_name}: {other}' for automated deployment"
                ));
            }
        };
        args.push_back(val);
    }

    Ok((args, used_known_metadata))
}

fn constructor_has_distinct_manager(ctor: Option<&ParsedFunctionEntry>) -> bool {
    let Some(c) = ctor else {
        return false;
    };
    c.inputs
        .iter()
        .filter(|(_, ty)| *ty == SpecType::Address)
        .count()
        >= 2
}

/// Assign standard OpenZeppelin `AccessControl` roles (`minter`, `burner`, `manager`) when `grant_role` is exported.
fn provision_optional_roles(
    client: &DynamicSep50Client<'_>,
    functions: &[ParsedFunctionEntry],
    actors: &ScenarioActors,
) {
    let has_role_mutator = functions.iter().any(|f| {
        f.name == "grant_role"
            && f.inputs.len() == 3
            && f.inputs[0].1 == SpecType::Address
            && f.inputs[1].1 == SpecType::Symbol
            && f.inputs[2].1 == SpecType::Address
    });
    if !has_role_mutator {
        return;
    }

    let assign_role = |account: &Address, role: &str| {
        let mut args = SorobanVec::new(client.env);
        args.push_back(account.into_val(client.env));
        args.push_back(Symbol::new(client.env, role).into_val(client.env));
        args.push_back(actors.admin.into_val(client.env));
        let _ = client.call::<()>("grant_role", args);
    };

    assign_role(&actors.admin, "minter");
    assign_role(&actors.manager, "manager");
    for burner in [
        &actors.alice,
        &actors.bob,
        &actors.spender,
        &actors.operator,
    ] {
        assign_role(burner, "burner");
    }
}

/// Discover and invoke the contract's minting entry point to mint `count` distinct NFTs to `recipient`.
fn provision_initial_tokens(
    client: &DynamicSep50Client<'_>,
    functions: &[ParsedFunctionEntry],
    actors: &ScenarioActors,
    recipient: &Address,
    count: u32,
) -> Result<(Vec<u32>, usize), String> {
    let find_fn = |name: &str, expected: &[SpecType]| -> Option<&ParsedFunctionEntry> {
        functions.iter().find(|f| {
            f.name == name
                && f.inputs.len() == expected.len()
                && f.inputs
                    .iter()
                    .zip(expected.iter())
                    .all(|((_, actual), exp)| actual == exp)
        })
    };

    let mut minted = Vec::with_capacity(count as usize);
    let mut events_count = 0usize;

    // Strategy 1: `mint(to: Address) -> u32` (or `-> ()`)
    if let Some(mint_fn) = find_fn("mint", &[SpecType::Address]) {
        let returns_u32 = mint_fn.outputs == vec![SpecType::U32];
        for idx in 0..count {
            let mut args = SorobanVec::new(client.env);
            args.push_back(recipient.into_val(client.env));
            let token_id = if returns_u32 {
                client
                    .call::<u32>("mint", args)
                    .map_err(|e| format!("mint({idx}) failed: {e}"))?
            } else {
                client
                    .call::<()>("mint", args)
                    .map_err(|e| format!("mint({idx}) failed: {e}"))?;
                idx
            };
            events_count += client.last_events().len();
            minted.push(token_id);
        }
        return Ok((minted, events_count));
    }

    // Strategy 2: `mint(to: Address, token_id: u32, caller: Address)` (e.g. OpenZeppelin `nft-access-control`)
    if find_fn(
        "mint",
        &[SpecType::Address, SpecType::U32, SpecType::Address],
    )
    .is_some()
    {
        for token_id in 0..count {
            let mut args = SorobanVec::new(client.env);
            args.push_back(recipient.into_val(client.env));
            args.push_back(token_id.into_val(client.env));
            args.push_back(actors.admin.into_val(client.env));
            client
                .call::<()>("mint", args)
                .map_err(|e| format!("mint(token_id={token_id}) failed: {e}"))?;
            events_count += client.last_events().len();
            minted.push(token_id);
        }
        return Ok((minted, events_count));
    }

    // Strategy 3: `mint(to: Address, token_id: u32)` or `mint_with_id(to: Address, token_id: u32)`
    for fn_name in ["mint", "mint_with_id"] {
        if find_fn(fn_name, &[SpecType::Address, SpecType::U32]).is_some() {
            for token_id in 0..count {
                let mut args = SorobanVec::new(client.env);
                args.push_back(recipient.into_val(client.env));
                args.push_back(token_id.into_val(client.env));
                client
                    .call::<()>(fn_name, args)
                    .map_err(|e| format!("{fn_name}(token_id={token_id}) failed: {e}"))?;
                events_count += client.last_events().len();
                minted.push(token_id);
            }
            return Ok((minted, events_count));
        }
    }

    // Strategy 4: `mint_range(to: Address, amount: u32) -> u32` (e.g. OpenZeppelin `nft-consecutive`)
    if let Some(range_fn) = find_fn("mint_range", &[SpecType::Address, SpecType::U32]) {
        let mut args = SorobanVec::new(client.env);
        args.push_back(recipient.into_val(client.env));
        args.push_back(count.into_val(client.env));
        if range_fn.outputs == vec![SpecType::U32] {
            let last_id = client
                .call::<u32>("mint_range", args)
                .map_err(|e| format!("mint_range({count}) failed: {e}"))?;
            events_count += client.last_events().len();
            let first_id = last_id + 1 - count;
            for tid in first_id..=last_id {
                minted.push(tid);
            }
        } else {
            client
                .call::<()>("mint_range", args)
                .map_err(|e| format!("mint_range({count}) failed: {e}"))?;
            events_count += client.last_events().len();
            for tid in 0..count {
                minted.push(tid);
            }
        }
        return Ok((minted, events_count));
    }

    Err(
        "could not auto-discover a supported mint entry point (`mint`, `mint_with_id`, or `mint_range`) in contractspecv0"
            .to_string(),
    )
}

/// Execute the full SEP-50 host behavioral conformance suite against a compiled WASM binary.
fn execute_wasm_in_soroban_host(
    wasm_bytes: &[u8],
    _inspection: &WasmInterfaceInspection,
    validation: &SpecValidationSummary,
    config: &RunnerConfig,
    spec_check: CheckResult,
) -> (Vec<CheckResult>, usize) {
    let env = Env::default();
    env.mock_all_auths();
    env.ledger()
        .with_mut(|l| l.sequence_number = config.initial_ledger.max(10));

    let distinct_manager = constructor_has_distinct_manager(validation.constructor.as_ref());
    let actors = ScenarioActors::generate(&env, distinct_manager);

    let mut checks = vec![spec_check];
    let mut total_events = 0usize;

    let (ctor_args, used_known_metadata) =
        match synthesize_constructor_args(&env, validation.constructor.as_ref(), &actors, config) {
            Ok(pair) => pair,
            Err(reason) => {
                checks.push(CheckResult::execution_error("SEP50-META-01", reason));
                return (checks, 0);
            }
        };

    let contract_id = env.register(wasm_bytes, ctor_args);
    total_events += env
        .events()
        .all()
        .filter_by_contract(&contract_id)
        .events()
        .len();

    let client = DynamicSep50Client::new(&env, &contract_id);
    provision_optional_roles(&client, &validation.functions, &actors);

    let (tokens, mint_events) =
        match provision_initial_tokens(&client, &validation.functions, &actors, &actors.alice, 4) {
            Ok(res) => res,
            Err(reason) => {
                checks.push(CheckResult::execution_error("SEP50-BALANCE-01", reason));
                return (checks, total_events);
            }
        };
    total_events += mint_events;

    let (t0, t1, t2, t3) = (tokens[0], tokens[1], tokens[2], tokens[3]);
    let unminted_id = tokens
        .iter()
        .copied()
        .max()
        .unwrap_or(100)
        .saturating_add(10_000);

    let extensions = validation.detected_extensions;
    let has_any_royalty_mutator = validation.functions.iter().any(|f| {
        matches!(
            f.name.as_str(),
            "set_default_royalty" | "set_token_royalty" | "remove_token_royalty"
        )
    });

    run_metadata_checks(
        &client,
        config,
        used_known_metadata,
        t0,
        t1,
        unminted_id,
        &mut checks,
    );
    run_balance_and_ownership_checks(&client, &actors, &tokens, unminted_id, &mut checks);
    run_transfer_checks(
        &client,
        &actors,
        t0,
        unminted_id,
        &mut checks,
        &mut total_events,
    );
    run_approval_checks(
        &client,
        &actors,
        t1,
        unminted_id,
        &mut checks,
        &mut total_events,
    );
    run_operator_checks(&client, &actors, t1, &mut checks, &mut total_events);
    run_transfer_from_checks(&client, &actors, t1, t2, &mut checks, &mut total_events);

    if extensions.royalties {
        run_royalty_checks(
            &client,
            &actors,
            t0,
            t2,
            unminted_id,
            extensions,
            has_any_royalty_mutator,
            &mut checks,
            &mut total_events,
        );
    }

    // Check enumeration bijection before burns (after transfers across alice & bob) if enumerable.
    let pre_burn_enum_err = if extensions.enumerable {
        verify_enumeration_bijection(&client, &actors, &tokens).err()
    } else {
        None
    };

    if extensions.burnable {
        run_burnable_checks(
            &client,
            &actors,
            t2,
            t3,
            unminted_id,
            &mut checks,
            &mut total_events,
        );
    }

    if extensions.enumerable {
        let post_burn_result = verify_enumeration_bijection(&client, &actors, &tokens);
        match (pre_burn_enum_err, post_burn_result) {
            (Some(err), _) => checks.push(CheckResult::fail("SEP50-ENUM-01", err)),
            (None, Err(err)) => checks.push(CheckResult::fail("SEP50-ENUM-01", err)),
            (None, Ok(live_count)) => checks.push(CheckResult::pass(
                "SEP50-ENUM-01",
                format!(
                    "total_supply()={live_count}, global indices, and per-owner token lists remained bijective across transfers and burns"
                ),
            )),
        }
    }

    (checks, total_events)
}

// ============================================================================
// Behavioral Rule Implementations
// ============================================================================

fn run_metadata_checks(
    client: &DynamicSep50Client<'_>,
    config: &RunnerConfig,
    used_known_metadata: bool,
    t0: u32,
    t1: u32,
    unminted_id: u32,
    checks: &mut Vec<CheckResult>,
) {
    // SEP50-META-01: name() and symbol()
    match (client.name(), client.symbol()) {
        (Ok(name), Ok(symbol)) => {
            if name.is_empty() || symbol.is_empty() {
                checks.push(CheckResult::fail(
                    "SEP50-META-01",
                    format!("empty metadata returned (name='{name}', symbol='{symbol}')"),
                ));
            } else if used_known_metadata
                && (name != config.collection_name || symbol != config.collection_symbol)
            {
                checks.push(CheckResult::fail_mismatch(
                    "SEP50-META-01",
                    "name() or symbol() did not match initialized constructor metadata",
                    format!(
                        "('{}', '{}')",
                        config.collection_name, config.collection_symbol
                    ),
                    format!("('{name}', '{symbol}')"),
                ));
            } else {
                checks.push(CheckResult::pass(
                    "SEP50-META-01",
                    format!("name='{name}', symbol='{symbol}'"),
                ));
            }
        }
        (name_res, sym_res) => {
            checks.push(CheckResult::fail(
                "SEP50-META-01",
                format!("metadata query failed (name={name_res:?}, symbol={sym_res:?})"),
            ));
        }
    }

    // SEP50-META-02: token_uri(existing_id)
    match (client.token_uri(t0), client.token_uri(t1)) {
        (Ok(u0), Ok(u1)) => {
            let expect_distinct = !used_known_metadata || !config.base_uri.is_empty();
            if expect_distinct && (u0.is_empty() || u1.is_empty() || u0 == u1) {
                checks.push(CheckResult::fail_mismatch(
                    "SEP50-META-02",
                    "token_uri failed to produce non-empty distinct URIs for distinct token IDs",
                    format!("distinct non-empty URIs for tokens {t0} and {t1}"),
                    format!("('{u0}', '{u1}')"),
                ));
            } else {
                checks.push(CheckResult::pass(
                    "SEP50-META-02",
                    format!("token_uri({t0})='{u0}', token_uri({t1})='{u1}'"),
                ));
            }
        }
        (r0, r1) => {
            checks.push(CheckResult::fail(
                "SEP50-META-02",
                format!("token_uri failed on minted tokens ({t0}={r0:?}, {t1}={r1:?})"),
            ));
        }
    }

    // SEP50-META-03: token_uri(unminted_id) rejects
    match client.token_uri(unminted_id) {
        Err(err) => checks.push(CheckResult::pass(
            "SEP50-META-03",
            format!("token_uri({unminted_id}) rejected non-existent token with {err}"),
        )),
        Ok(bogus) => checks.push(CheckResult::fail_mismatch(
            "SEP50-META-03",
            format!("token_uri({unminted_id}) fabricated URI for unminted token"),
            "ContractError(#200 NonExistentToken)",
            format!("Ok(\"{bogus}\")"),
        )),
    }
}

fn run_balance_and_ownership_checks(
    client: &DynamicSep50Client<'_>,
    actors: &ScenarioActors,
    tokens: &[u32],
    unminted_id: u32,
    checks: &mut Vec<CheckResult>,
) {
    // SEP50-BALANCE-01
    let fresh_bal = client.balance(&actors.stranger);
    let bob_bal = client.balance(&actors.bob);
    let alice_bal = client.balance(&actors.alice);
    let expected_alice = tokens.len() as u32;

    match (fresh_bal, bob_bal, alice_bal) {
        (Ok(0), Ok(0), Ok(a)) if a == expected_alice => {
            checks.push(CheckResult::pass(
                "SEP50-BALANCE-01",
                format!("balance(fresh)=0, balance(holder)={a}"),
            ));
        }
        (f, b, a) => {
            checks.push(CheckResult::fail_mismatch(
                "SEP50-BALANCE-01",
                "holder or fresh account balance mismatch",
                format!("(fresh=0, bob=0, alice={expected_alice})"),
                format!("(fresh={f:?}, bob={b:?}, alice={a:?})"),
            ));
        }
    }

    // SEP50-OWNER-01
    let mut wrong_owner = None;
    for &tid in tokens {
        match client.owner_of(tid) {
            Ok(ref owner) if owner == &actors.alice => {}
            other => {
                wrong_owner = Some((tid, other));
                break;
            }
        }
    }
    if let Some((tid, outcome)) = wrong_owner {
        checks.push(CheckResult::fail(
            "SEP50-OWNER-01",
            format!("owner_of({tid}) did not match minted holder: {outcome:?}"),
        ));
    } else {
        checks.push(CheckResult::pass(
            "SEP50-OWNER-01",
            format!("owner_of verified for {} minted tokens", tokens.len()),
        ));
    }

    // SEP50-OWNER-02
    match client.owner_of(unminted_id) {
        Err(err) => checks.push(CheckResult::pass(
            "SEP50-OWNER-02",
            format!("owner_of({unminted_id}) rejected non-existent token with {err}"),
        )),
        Ok(addr) => checks.push(CheckResult::fail_mismatch(
            "SEP50-OWNER-02",
            format!("owner_of({unminted_id}) returned an owner for unminted token"),
            "ContractError(#200 NonExistentToken)",
            format!("Ok({addr:?})"),
        )),
    }
}

fn run_transfer_checks(
    client: &DynamicSep50Client<'_>,
    actors: &ScenarioActors,
    t0: u32,
    unminted_id: u32,
    checks: &mut Vec<CheckResult>,
    total_events: &mut usize,
) {
    // SEP50-TRANSFER-01: Direct owner transfer + genuine auth enforcement + transfer event
    let pre_alice = client.balance(&actors.alice).unwrap_or(0);
    let pre_bob = client.balance(&actors.bob).unwrap_or(0);

    client.env.mock_auths(&[]);
    let unauth_res = client.transfer(&actors.alice, &actors.bob, t0);
    client.env.mock_all_auths();

    if unauth_res.is_ok() {
        // Restore t0 back to alice if the defective contract moved it without auth.
        if client.owner_of(t0).as_ref() == Ok(&actors.bob) {
            let _ = client.transfer(&actors.bob, &actors.alice, t0);
        }
        checks.push(CheckResult::fail(
            "SEP50-TRANSFER-01",
            "transfer succeeded without sender authorization (`from.require_auth()` missing)",
        ));
    } else {
        match client.transfer(&actors.alice, &actors.bob, t0) {
            Err(err) => checks.push(CheckResult::fail(
                "SEP50-TRANSFER-01",
                format!("authorized transfer({t0}) failed: {err}"),
            )),
            Ok(()) => {
                let auth_recorded = client.recorded_root_signer(&actors.alice, "transfer");
                let events = client.last_events();
                *total_events += events.len();
                let post_owner = client.owner_of(t0);
                let post_alice = client.balance(&actors.alice);
                let post_bob = client.balance(&actors.bob);
                let event_ok =
                    has_transfer_event(client.env, &events, &actors.alice, &actors.bob, t0);

                if !auth_recorded {
                    checks.push(CheckResult::fail(
                        "SEP50-TRANSFER-01",
                        "transfer did not record `from` as the root authorized signer",
                    ));
                } else if post_owner.as_ref() != Ok(&actors.bob)
                    || post_alice != Ok(pre_alice.saturating_sub(1))
                    || post_bob != Ok(pre_bob + 1)
                {
                    checks.push(CheckResult::fail(
                        "SEP50-TRANSFER-01",
                        format!(
                            "post-transfer state mismatch: owner={post_owner:?}, alice={post_alice:?}, bob={post_bob:?}"
                        ),
                    ));
                } else if !event_ok {
                    checks.push(CheckResult::fail(
                        "SEP50-TRANSFER-01",
                        "transfer succeeded but did not emit canonical SEP-50 `transfer` event",
                    ));
                } else {
                    checks.push(CheckResult::pass(
                        "SEP50-TRANSFER-01",
                        format!(
                            "transfer({t0}) enforced `from` auth, updated balances ({pre_alice}->{} / {pre_bob}->{}), and emitted transfer event",
                            pre_alice - 1,
                            pre_bob + 1
                        ),
                    ));
                }
            }
        }
    }

    // Determine who currently owns t0 so downstream checks stay isolated even if TRANSFER-01 failed.
    let holder = client.owner_of(t0).unwrap_or_else(|_| actors.alice.clone());

    // SEP50-TRANSFER-02: Self-transfer preserves ownership and balance invariance
    let pre_self_bal = client.balance(&holder).unwrap_or(0);
    match client.transfer(&holder, &holder, t0) {
        Err(err) => checks.push(CheckResult::fail(
            "SEP50-TRANSFER-02",
            format!("self-transfer failed: {err}"),
        )),
        Ok(()) => {
            *total_events += client.last_events().len();
            let post_owner = client.owner_of(t0);
            let post_bal = client.balance(&holder);
            if post_owner.as_ref() == Ok(&holder) && post_bal == Ok(pre_self_bal) {
                checks.push(CheckResult::pass(
                    "SEP50-TRANSFER-02",
                    format!("self-transfer preserved owner and balance={pre_self_bal}"),
                ));
            } else {
                checks.push(CheckResult::fail_mismatch(
                    "SEP50-TRANSFER-02",
                    "self-transfer corrupted ownership or holder balance",
                    format!("balance={pre_self_bal}"),
                    format!("owner={post_owner:?}, balance={post_bal:?}"),
                ));
            }
        }
    }

    // SEP50-TRANSFER-03: Wrong owner and unminted token rejection
    let pre_holder_bal = client.balance(&holder).unwrap_or(0);
    let pre_stranger_bal = client.balance(&actors.stranger).unwrap_or(0);
    let wrong_owner_res = client.transfer(&actors.stranger, &actors.alice, t0);
    let unminted_res = client.transfer(&holder, &actors.stranger, unminted_id);
    let state_intact = client.owner_of(t0).as_ref() == Ok(&holder)
        && client.balance(&holder) == Ok(pre_holder_bal)
        && client.balance(&actors.stranger) == Ok(pre_stranger_bal);

    if wrong_owner_res.is_err() && unminted_res.is_err() && state_intact {
        checks.push(CheckResult::pass(
            "SEP50-TRANSFER-03",
            "rejected non-owner transfer and unminted token transfer without mutating state",
        ));
    } else {
        checks.push(CheckResult::fail(
            "SEP50-TRANSFER-03",
            format!(
                "invalid transfer not cleanly rejected (wrong_owner={wrong_owner_res:?}, unminted={unminted_res:?}, state_intact={state_intact})"
            ),
        ));
    }

    // SEP50-TRANSFER-04: Transfer clears active single-token approval
    let future = client.env.ledger().sequence() + 50;
    let recipient = if holder == actors.alice {
        &actors.bob
    } else {
        &actors.alice
    };
    let app_setup = client.approve(&holder, &actors.spender, t0, future);
    *total_events += client.last_events().len();
    let xfer_res = client.transfer(&holder, recipient, t0);
    *total_events += client.last_events().len();
    let post_approved = client.get_approved(t0);

    // Return t0 to alice if recipient was bob so alice holds t0 cleanly.
    if recipient != &actors.alice && client.owner_of(t0).as_ref() == Ok(recipient) {
        let _ = client.transfer(recipient, &actors.alice, t0);
        *total_events += client.last_events().len();
    }

    if app_setup.is_ok() && xfer_res.is_ok() && post_approved == Ok(None) {
        checks.push(CheckResult::pass(
            "SEP50-TRANSFER-04",
            format!("transfer({t0}) cleared single-token approval to None"),
        ));
    } else {
        checks.push(CheckResult::fail(
            "SEP50-TRANSFER-04",
            format!(
                "approval not cleared after transfer (approve={app_setup:?}, transfer={xfer_res:?}, get_approved={post_approved:?})"
            ),
        ));
    }
}

fn run_approval_checks(
    client: &DynamicSep50Client<'_>,
    actors: &ScenarioActors,
    t1: u32,
    unminted_id: u32,
    checks: &mut Vec<CheckResult>,
    total_events: &mut usize,
) {
    // SEP50-APPROVE-01: Single-token approve, auth enforcement, event, and get_approved
    let exp = client.env.ledger().sequence() + 40;
    client.env.mock_auths(&[]);
    let unauth_approve = client.approve(&actors.alice, &actors.spender, t1, exp);
    client.env.mock_all_auths();

    if unauth_approve.is_ok() {
        let _ = client.approve(&actors.alice, &actors.spender, t1, 0);
        checks.push(CheckResult::fail(
            "SEP50-APPROVE-01",
            "approve succeeded without approver authorization (`approver.require_auth()` missing)",
        ));
    } else {
        let app_res = client.approve(&actors.alice, &actors.spender, t1, exp);
        let auth_ok = client.recorded_root_signer(&actors.alice, "approve");
        let events = client.last_events();
        *total_events += events.len();
        let event_ok =
            has_approve_event(client.env, &events, &actors.alice, &actors.spender, t1, exp);
        let queried = client.get_approved(t1);
        let unminted_query = client.get_approved(unminted_id);

        if app_res.is_ok()
            && auth_ok
            && event_ok
            && queried.as_ref() == Ok(&Some(actors.spender.clone()))
            && unminted_query.is_err()
        {
            checks.push(CheckResult::pass(
                "SEP50-APPROVE-01",
                format!(
                    "approve({t1}, live_until={exp}) enforced auth, emitted approve event, and get_approved returned Some(spender)"
                ),
            ));
        } else {
            checks.push(CheckResult::fail(
                "SEP50-APPROVE-01",
                format!(
                    "approve/get_approved mismatch (res={app_res:?}, auth_ok={auth_ok}, event_ok={event_ok}, get_approved={queried:?}, unminted={unminted_query:?})"
                ),
            ));
        }
    }

    // SEP50-APPROVE-02: Past non-zero live_until_ledger rejected
    let past_ledger = client.env.ledger().sequence().saturating_sub(1).max(1);
    let pre_approved = client.get_approved(t1).ok().flatten();
    let past_res = client.approve(&actors.alice, &actors.stranger, t1, past_ledger);
    let post_approved = client.get_approved(t1).ok().flatten();

    if past_res.is_err() && post_approved == pre_approved {
        checks.push(CheckResult::pass(
            "SEP50-APPROVE-02",
            format!("rejected past live_until_ledger={past_ledger} without mutating approval"),
        ));
    } else {
        if past_res.is_ok() {
            let _ = client.approve(&actors.alice, &actors.spender, t1, exp);
        }
        checks.push(CheckResult::fail(
            "SEP50-APPROVE-02",
            format!(
                "approve with past live_until_ledger={past_ledger} was not cleanly rejected (res={past_res:?})"
            ),
        ));
    }

    // SEP50-APPROVE-03: Exact ledger expiration boundary (inclusive at exp, None at exp + 1)
    let boundary_exp = client.env.ledger().sequence() + 25;
    let set_ok = client
        .approve(&actors.alice, &actors.spender, t1, boundary_exp)
        .is_ok();
    *total_events += client.last_events().len();

    client
        .env
        .ledger()
        .with_mut(|l| l.sequence_number = boundary_exp);
    let at_boundary = client.get_approved(t1);

    client
        .env
        .ledger()
        .with_mut(|l| l.sequence_number = boundary_exp + 1);
    let after_boundary = client.get_approved(t1);
    let expired_xfer = client.transfer_from(&actors.spender, &actors.alice, &actors.bob, t1);

    if expired_xfer.is_ok() && client.owner_of(t1).as_ref() == Ok(&actors.bob) {
        let _ = client.transfer(&actors.bob, &actors.alice, t1);
    }

    if set_ok
        && at_boundary.as_ref() == Ok(&Some(actors.spender.clone()))
        && after_boundary == Ok(None)
        && expired_xfer.is_err()
    {
        checks.push(CheckResult::pass(
            "SEP50-APPROVE-03",
            format!(
                "approval active at ledger {boundary_exp} and expired to None at ledger {} (transfer_from blocked)",
                boundary_exp + 1
            ),
        ));
    } else {
        checks.push(CheckResult::fail(
            "SEP50-APPROVE-03",
            format!(
                "approval expiry boundary failed (at_exp={at_boundary:?}, after_exp={after_boundary:?}, expired_transfer_from={expired_xfer:?})"
            ),
        ));
    }

    // SEP50-APPROVE-04: Zero live_until_ledger revokes single-token approval
    let fresh_exp = client.env.ledger().sequence() + 40;
    let setup_ok = client
        .approve(&actors.alice, &actors.spender, t1, fresh_exp)
        .is_ok();
    *total_events += client.last_events().len();
    let revoke_res = client.approve(&actors.alice, &actors.spender, t1, 0);
    *total_events += client.last_events().len();
    let after_revoke = client.get_approved(t1);
    let revoked_xfer = client.transfer_from(&actors.spender, &actors.alice, &actors.bob, t1);
    if revoked_xfer.is_ok() && client.owner_of(t1).as_ref() == Ok(&actors.bob) {
        let _ = client.transfer(&actors.bob, &actors.alice, t1);
    }

    if setup_ok && revoke_res.is_ok() && after_revoke == Ok(None) && revoked_xfer.is_err() {
        checks.push(CheckResult::pass(
            "SEP50-APPROVE-04",
            "live_until_ledger=0 immediately revoked token approval and blocked transfer_from",
        ));
    } else {
        checks.push(CheckResult::fail(
            "SEP50-APPROVE-04",
            format!(
                "zero-ledger revocation failed (setup={setup_ok}, revoke={revoke_res:?}, get_approved={after_revoke:?}, xfer={revoked_xfer:?})"
            ),
        ));
    }

    // SEP50-APPROVE-05: Unauthorized third-party approver rejected
    let unauthorized_res = client.approve(&actors.stranger, &actors.spender, t1, fresh_exp);
    let post_unauth = client.get_approved(t1);
    if unauthorized_res.is_err() && post_unauth == Ok(None) {
        checks.push(CheckResult::pass(
            "SEP50-APPROVE-05",
            "rejected unauthorized third-party approver without modifying approval state",
        ));
    } else {
        if unauthorized_res.is_ok() {
            let _ = client.approve(&actors.alice, &actors.spender, t1, 0);
        }
        checks.push(CheckResult::fail(
            "SEP50-APPROVE-05",
            format!(
                "stranger approve was not rejected (res={unauthorized_res:?}, get_approved={post_unauth:?})"
            ),
        ));
    }
}

fn run_operator_checks(
    client: &DynamicSep50Client<'_>,
    actors: &ScenarioActors,
    t1: u32,
    checks: &mut Vec<CheckResult>,
    total_events: &mut usize,
) {
    // SEP50-OPERATOR-01: approve_for_all auth, event, delegation to approve, and transfer_from
    let op_exp = client.env.ledger().sequence() + 50;
    let initially_false = client.is_approved_for_all(&actors.alice, &actors.operator) == Ok(false);

    client.env.mock_auths(&[]);
    let unauth_op = client.approve_for_all(&actors.alice, &actors.operator, op_exp);
    client.env.mock_all_auths();

    if unauth_op.is_ok() {
        let _ = client.approve_for_all(&actors.alice, &actors.operator, 0);
        checks.push(CheckResult::fail(
            "SEP50-OPERATOR-01",
            "approve_for_all succeeded without owner authorization (`owner.require_auth()` missing)",
        ));
    } else {
        let enable_res = client.approve_for_all(&actors.alice, &actors.operator, op_exp);
        let auth_ok = client.recorded_root_signer(&actors.alice, "approve_for_all");
        let events = client.last_events();
        *total_events += events.len();
        let event_ok =
            has_approve_for_all_event(client.env, &events, &actors.alice, &actors.operator, op_exp);
        let active = client.is_approved_for_all(&actors.alice, &actors.operator) == Ok(true);

        // Operator can delegate single-token approval and transfer_from on behalf of alice.
        let delegated_approve = client
            .approve(&actors.operator, &actors.spender, t1, op_exp)
            .is_ok()
            && client.get_approved(t1).as_ref() == Ok(&Some(actors.spender.clone()));
        *total_events += client.last_events().len();
        let _ = client.approve(&actors.operator, &actors.spender, t1, 0);
        *total_events += client.last_events().len();

        let op_xfer = client
            .transfer_from(&actors.operator, &actors.alice, &actors.bob, t1)
            .is_ok()
            && client.owner_of(t1).as_ref() == Ok(&actors.bob);
        *total_events += client.last_events().len();
        if client.owner_of(t1).as_ref() == Ok(&actors.bob) {
            let _ = client.transfer(&actors.bob, &actors.alice, t1);
            *total_events += client.last_events().len();
        }

        if initially_false
            && enable_res.is_ok()
            && auth_ok
            && event_ok
            && active
            && delegated_approve
            && op_xfer
        {
            checks.push(CheckResult::pass(
                "SEP50-OPERATOR-01",
                "approve_for_all enforced owner auth, emitted event, and enabled operator approve + transfer_from",
            ));
        } else {
            checks.push(CheckResult::fail(
                "SEP50-OPERATOR-01",
                format!(
                    "operator workflow failed (init_false={initially_false}, enable={enable_res:?}, auth={auth_ok}, event={event_ok}, active={active}, delegate={delegated_approve}, xfer={op_xfer})"
                ),
            ));
        }
    }

    // SEP50-OPERATOR-02: Revocation (`live_until_ledger == 0`) and ledger expiration
    let revoke_res = client.approve_for_all(&actors.alice, &actors.operator, 0);
    *total_events += client.last_events().len();
    let revoked_flag = client.is_approved_for_all(&actors.alice, &actors.operator) == Ok(false);
    let revoked_xfer = client.transfer_from(&actors.operator, &actors.alice, &actors.bob, t1);
    if revoked_xfer.is_ok() && client.owner_of(t1).as_ref() == Ok(&actors.bob) {
        let _ = client.transfer(&actors.bob, &actors.alice, t1);
    }

    let boundary = client.env.ledger().sequence() + 20;
    let regrant_ok = client
        .approve_for_all(&actors.alice, &actors.operator, boundary)
        .is_ok();
    *total_events += client.last_events().len();

    client
        .env
        .ledger()
        .with_mut(|l| l.sequence_number = boundary);
    let live_at_boundary = client.is_approved_for_all(&actors.alice, &actors.operator) == Ok(true);

    client
        .env
        .ledger()
        .with_mut(|l| l.sequence_number = boundary + 1);
    let expired_after = client.is_approved_for_all(&actors.alice, &actors.operator) == Ok(false);
    let expired_op_xfer = client.transfer_from(&actors.operator, &actors.alice, &actors.bob, t1);
    if expired_op_xfer.is_ok() && client.owner_of(t1).as_ref() == Ok(&actors.bob) {
        let _ = client.transfer(&actors.bob, &actors.alice, t1);
    }

    if revoke_res.is_ok()
        && revoked_flag
        && revoked_xfer.is_err()
        && regrant_ok
        && live_at_boundary
        && expired_after
        && expired_op_xfer.is_err()
    {
        checks.push(CheckResult::pass(
            "SEP50-OPERATOR-02",
            format!(
                "operator approval revoked at 0 and expired cleanly between ledgers {boundary} and {}",
                boundary + 1
            ),
        ));
    } else {
        checks.push(CheckResult::fail(
            "SEP50-OPERATOR-02",
            format!(
                "operator revocation/expiry mismatch (revoked_flag={revoked_flag}, revoked_xfer={revoked_xfer:?}, live_at={live_at_boundary}, expired_after={expired_after}, expired_xfer={expired_op_xfer:?})"
            ),
        ));
    }

    // SEP50-OPERATOR-03: Reject past non-zero live_until_ledger
    let past = client.env.ledger().sequence().saturating_sub(1).max(1);
    let past_op_res = client.approve_for_all(&actors.alice, &actors.operator, past);
    let still_inactive = client.is_approved_for_all(&actors.alice, &actors.operator) == Ok(false);
    if past_op_res.is_err() && still_inactive {
        checks.push(CheckResult::pass(
            "SEP50-OPERATOR-03",
            format!("approve_for_all rejected past live_until_ledger={past}"),
        ));
    } else {
        if past_op_res.is_ok() {
            let _ = client.approve_for_all(&actors.alice, &actors.operator, 0);
        }
        checks.push(CheckResult::fail(
            "SEP50-OPERATOR-03",
            format!(
                "approve_for_all did not reject past ledger {past} (res={past_op_res:?}, inactive={still_inactive})"
            ),
        ));
    }
}

fn run_transfer_from_checks(
    client: &DynamicSep50Client<'_>,
    actors: &ScenarioActors,
    t1: u32,
    t2: u32,
    checks: &mut Vec<CheckResult>,
    total_events: &mut usize,
) {
    // SEP50-TRANSFER-FROM-01: Approved spender transfer_from execution, auth, event, and approval reset
    let exp = client.env.ledger().sequence() + 40;
    let app_ok = client
        .approve(&actors.alice, &actors.spender, t1, exp)
        .is_ok();
    *total_events += client.last_events().len();

    let pre_alice = client.balance(&actors.alice).unwrap_or(0);
    let pre_bob = client.balance(&actors.bob).unwrap_or(0);

    client.env.mock_auths(&[]);
    let unauth_tf = client.transfer_from(&actors.spender, &actors.alice, &actors.bob, t1);
    client.env.mock_all_auths();

    if unauth_tf.is_ok() {
        if client.owner_of(t1).as_ref() == Ok(&actors.bob) {
            let _ = client.transfer(&actors.bob, &actors.alice, t1);
        }
        checks.push(CheckResult::fail(
            "SEP50-TRANSFER-FROM-01",
            "transfer_from succeeded without `spender.require_auth()`",
        ));
    } else {
        let tf_res = client.transfer_from(&actors.spender, &actors.alice, &actors.bob, t1);
        let auth_ok = client.recorded_root_signer(&actors.spender, "transfer_from");
        let events = client.last_events();
        *total_events += events.len();
        let event_ok = has_transfer_event(client.env, &events, &actors.alice, &actors.bob, t1);
        let owner_ok = client.owner_of(t1).as_ref() == Ok(&actors.bob);
        let bal_ok = client.balance(&actors.alice) == Ok(pre_alice.saturating_sub(1))
            && client.balance(&actors.bob) == Ok(pre_bob + 1);
        let approval_cleared = client.get_approved(t1) == Ok(None);

        if app_ok && tf_res.is_ok() && auth_ok && event_ok && owner_ok && bal_ok && approval_cleared
        {
            checks.push(CheckResult::pass(
                "SEP50-TRANSFER-FROM-01",
                format!(
                    "transfer_from({t1}) verified spender auth, moved token to recipient, emitted transfer event, and cleared approval"
                ),
            ));
        } else {
            checks.push(CheckResult::fail(
                "SEP50-TRANSFER-FROM-01",
                format!(
                    "transfer_from defect (app={app_ok}, res={tf_res:?}, auth={auth_ok}, event={event_ok}, owner_ok={owner_ok}, bal_ok={bal_ok}, cleared={approval_cleared})"
                ),
            ));
        }
    }

    // SEP50-TRANSFER-FROM-02: Unapproved spender transfer_from rejection
    let pre_t2_owner = client.owner_of(t2).unwrap_or_else(|_| actors.alice.clone());
    let pre_owner_bal = client.balance(&pre_t2_owner).unwrap_or(0);
    let unapproved_res = client.transfer_from(&actors.stranger, &pre_t2_owner, &actors.bob, t2);
    let replay_spent_res = if client.owner_of(t1).as_ref() == Ok(&actors.bob) {
        client.transfer_from(&actors.spender, &actors.bob, &actors.alice, t1)
    } else {
        Err(HostCallError::Contract(202))
    };
    let state_preserved = client.owner_of(t2).as_ref() == Ok(&pre_t2_owner)
        && client.balance(&pre_t2_owner) == Ok(pre_owner_bal);

    if unapproved_res.is_err() && replay_spent_res.is_err() && state_preserved {
        checks.push(CheckResult::pass(
            "SEP50-TRANSFER-FROM-02",
            "rejected unapproved stranger and spent-approval replay without altering state",
        ));
    } else {
        checks.push(CheckResult::fail(
            "SEP50-TRANSFER-FROM-02",
            format!(
                "unapproved transfer_from not rejected (stranger={unapproved_res:?}, replay={replay_spent_res:?}, preserved={state_preserved})"
            ),
        ));
    }
}

#[allow(clippy::too_many_arguments)]
fn run_royalty_checks(
    client: &DynamicSep50Client<'_>,
    actors: &ScenarioActors,
    t0: u32,
    t2: u32,
    unminted_id: u32,
    extensions: DetectedExtensions,
    has_any_royalty_mutator: bool,
    checks: &mut Vec<CheckResult>,
    total_events: &mut usize,
) {
    // If default royalty starts at 0 and mutators are available, configure a 500 bps baseline first.
    if extensions.royalty_mutators {
        if let Ok((_, 0)) = client.royalty_info(t0, 10_000) {
            if client
                .set_default_royalty(&actors.treasury, 500, &actors.manager)
                .is_ok()
            {
                *total_events += client.last_events().len();
            }
        }
    }

    // SEP50-ROYALTY-01: Zero-price returns 0 and sale_price bounds 0 <= amount <= sale_price
    match (client.royalty_info(t0, 0), client.royalty_info(t0, 10_000)) {
        (Ok((_r0, amt_zero)), Ok((recv, amt_10k))) => {
            if amt_zero == 0 && (0..=10_000).contains(&amt_10k) {
                checks.push(CheckResult::pass(
                    "SEP50-ROYALTY-01",
                    format!(
                        "royalty_info({t0}, 0)=0 and royalty_info({t0}, 10_000)={amt_10k} within [0, 10_000] for receiver {recv:?}"
                    ),
                ));
            } else {
                checks.push(CheckResult::fail_mismatch(
                    "SEP50-ROYALTY-01",
                    "royalty_info violated zero-price or sale-price ceiling invariant",
                    "amount(0)==0 and 0 <= amount(10_000) <= 10_000",
                    format!("amount(0)={amt_zero}, amount(10_000)={amt_10k}"),
                ));
            }
        }
        (r0, r1) => checks.push(CheckResult::fail(
            "SEP50-ROYALTY-01",
            format!("royalty_info failed on existing token {t0}: zero={r0:?}, 10k={r1:?}"),
        )),
    }

    // SEP50-ROYALTY-02: Proportional scaling and non-existent token rejection
    let r_10k = client.royalty_info(t0, 10_000);
    let r_25k = client.royalty_info(t0, 25_000);
    let large_price = i128::MAX;
    let r_large = client.royalty_info(t0, large_price);
    let r_missing = client.royalty_info(unminted_id, 10_000);

    match (r_10k, r_25k, r_large, r_missing) {
        (Ok((recv_a, amt_10k)), Ok((recv_b, amt_25k)), Ok((recv_large, amt_large)), Err(missing_err))
            if (0..=10_000).contains(&amt_10k) => {
            // Because sale_price=10_000 equals the basis-points denominator, amt_10k is the exact bps
            // and 25_000 * bps / 10_000 == (amt_10k * 25_000) / 10_000.
            let expected_25k = (amt_10k * 25_000) / 10_000;
            let expected_large = (large_price / 10_000) * amt_10k
                + ((large_price % 10_000) * amt_10k) / 10_000;
            if recv_a == recv_b && recv_a == recv_large
                && amt_25k.abs_diff(expected_25k) <= 1
                && amt_large == expected_large {
                checks.push(CheckResult::pass(
                    "SEP50-ROYALTY-02",
                    format!(
                        "royalty scaled linearly (10_000->{amt_10k}, 25_000->{amt_25k}, i128::MAX->{amt_large}) and rejected unminted token with {missing_err}"
                    ),
                ));
            } else {
                checks.push(CheckResult::fail_mismatch(
                    "SEP50-ROYALTY-02",
                    "royalty_info failed linear scaling or receiver consistency",
                    format!("receiver match, amount(25_000)~={expected_25k}, amount(i128::MAX)={expected_large}"),
                    format!("recv_match={}, amount(25_000)={amt_25k}, amount(i128::MAX)={amt_large}", recv_a == recv_b && recv_a == recv_large),
                ));
            }
        }
        (a, b, large, Ok(bogus)) => checks.push(CheckResult::fail(
            "SEP50-ROYALTY-02",
            format!(
                "royalty_info({unminted_id}) failed to reject unminted token (returned {bogus:?}; 10k={a:?}, 25k={b:?}, max={large:?})"
            ),
        )),
        (a, b, large, c) => checks.push(CheckResult::fail(
            "SEP50-ROYALTY-02",
            format!("royalty_info scaling check failed (10k={a:?}, 25k={b:?}, max={large:?}, missing={c:?})"),
        )),
    }

    if !extensions.royalty_mutators && !has_any_royalty_mutator {
        return;
    }

    // SEP50-ROYALTY-03: Per-token override and default fallback
    let set_def = client.set_default_royalty(&actors.treasury, 600, &actors.manager);
    *total_events += client.last_events().len();
    let set_tok = client.set_token_royalty(t0, &actors.artist, 1_250, &actors.manager);
    *total_events += client.last_events().len();
    let set_missing = client.set_token_royalty(unminted_id, &actors.artist, 500, &actors.manager);

    let overridden_t0 = client.royalty_info(t0, 10_000);
    let untouched_t2 = client.royalty_info(t2, 10_000);

    let rem_tok = client.remove_token_royalty(t0, &actors.manager);
    *total_events += client.last_events().len();
    let restored_t0 = client.royalty_info(t0, 10_000);

    if set_def.is_ok()
        && set_tok.is_ok()
        && set_missing.is_err()
        && overridden_t0 == Ok((actors.artist.clone(), 1_250))
        && untouched_t2 == Ok((actors.treasury.clone(), 600))
        && rem_tok.is_ok()
        && restored_t0 == Ok((actors.treasury.clone(), 600))
    {
        checks.push(CheckResult::pass(
            "SEP50-ROYALTY-03",
            "per-token royalty (1250 bps) overrode collection default (600 bps) and remove_token_royalty restored fallback",
        ));
    } else {
        checks.push(CheckResult::fail(
            "SEP50-ROYALTY-03",
            format!(
                "royalty override/fallback mismatch (set_def={set_def:?}, set_tok={set_tok:?}, set_missing={set_missing:?}, t0={overridden_t0:?}, t2={untouched_t2:?}, rem={rem_tok:?}, restored={restored_t0:?})"
            ),
        ));
    }

    // SEP50-ROYALTY-04: Basis-points ceiling (> 10_000 rejected, == 10_000 accepted)
    let over_default = client.set_default_royalty(&actors.treasury, 10_001, &actors.manager);
    let over_token = client.set_token_royalty(t0, &actors.artist, 25_000, &actors.manager);
    let unchanged = client.royalty_info(t0, 10_000) == Ok((actors.treasury.clone(), 600));

    let max_boundary_ok = client
        .set_token_royalty(t0, &actors.artist, 10_000, &actors.manager)
        .is_ok()
        && client.royalty_info(t0, 10_000) == Ok((actors.artist.clone(), 10_000));
    *total_events += client.last_events().len();
    let _ = client.remove_token_royalty(t0, &actors.manager);
    *total_events += client.last_events().len();

    if over_default.is_err() && over_token.is_err() && unchanged && max_boundary_ok {
        checks.push(CheckResult::pass(
            "SEP50-ROYALTY-04",
            "rejected >10_000 bps in set_default_royalty and set_token_royalty while accepting exact 10_000 bps ceiling",
        ));
    } else {
        checks.push(CheckResult::fail(
            "SEP50-ROYALTY-04",
            format!(
                "royalty ceiling enforcement failed (over_default={over_default:?}, over_token={over_token:?}, unchanged={unchanged}, max_10000_ok={max_boundary_ok})"
            ),
        ));
    }
}

fn run_burnable_checks(
    client: &DynamicSep50Client<'_>,
    actors: &ScenarioActors,
    t2: u32,
    t3: u32,
    unminted_id: u32,
    checks: &mut Vec<CheckResult>,
    total_events: &mut usize,
) {
    // SEP50-BURN-01: Owner burn auth, balance decrement, event, and post-burn non-existence
    let pre_bal = client.balance(&actors.alice).unwrap_or(0);

    client.env.mock_auths(&[]);
    let unauth_burn = client.burn(&actors.alice, t2);
    client.env.mock_all_auths();

    let wrong_owner_burn = client.burn(&actors.stranger, t2);
    let missing_burn = client.burn(&actors.alice, unminted_id);

    if unauth_burn.is_ok() {
        checks.push(CheckResult::fail(
            "SEP50-BURN-01",
            "burn succeeded without `from.require_auth()`",
        ));
    } else if wrong_owner_burn.is_ok() || missing_burn.is_ok() {
        checks.push(CheckResult::fail(
            "SEP50-BURN-01",
            format!(
                "burn accepted wrong owner or unminted token (wrong_owner={wrong_owner_burn:?}, missing={missing_burn:?})"
            ),
        ));
    } else {
        let burn_res = client.burn(&actors.alice, t2);
        let auth_ok = client.recorded_root_signer(&actors.alice, "burn");
        let events = client.last_events();
        *total_events += events.len();
        let event_ok = has_burn_event(client.env, &events, &actors.alice, t2);
        let bal_ok = client.balance(&actors.alice) == Ok(pre_bal.saturating_sub(1));
        let gone_ok = client.owner_of(t2).is_err() && client.token_uri(t2).is_err();

        if burn_res.is_ok() && auth_ok && event_ok && bal_ok && gone_ok {
            checks.push(CheckResult::pass(
                "SEP50-BURN-01",
                format!(
                    "burn({t2}) enforced owner auth, decremented balance to {}, emitted burn event, and invalidated owner_of/token_uri",
                    pre_bal.saturating_sub(1)
                ),
            ));
        } else {
            checks.push(CheckResult::fail(
                "SEP50-BURN-01",
                format!(
                    "burn defect (res={burn_res:?}, auth={auth_ok}, event={event_ok}, bal_ok={bal_ok}, gone_ok={gone_ok})"
                ),
            ));
        }
    }

    // SEP50-BURN-02: Approved burn_from and unauthorized burn_from rejection
    let pre_bf_bal = client.balance(&actors.alice).unwrap_or(0);
    let unapproved_bf = client.burn_from(&actors.stranger, &actors.alice, t3);

    let exp = client.env.ledger().sequence() + 40;
    let app_ok = client
        .approve(&actors.alice, &actors.spender, t3, exp)
        .is_ok();
    *total_events += client.last_events().len();

    client.env.mock_auths(&[]);
    let unauth_bf = client.burn_from(&actors.spender, &actors.alice, t3);
    client.env.mock_all_auths();

    if unapproved_bf.is_ok() || unauth_bf.is_ok() {
        checks.push(CheckResult::fail(
            "SEP50-BURN-02",
            format!(
                "burn_from allowed unapproved caller or missing spender auth (unapproved={unapproved_bf:?}, unauth={unauth_bf:?})"
            ),
        ));
    } else {
        let bf_res = client.burn_from(&actors.spender, &actors.alice, t3);
        let auth_ok = client.recorded_root_signer(&actors.spender, "burn_from");
        let events = client.last_events();
        *total_events += events.len();
        let event_ok = has_burn_event(client.env, &events, &actors.alice, t3);
        let bal_ok = client.balance(&actors.alice) == Ok(pre_bf_bal.saturating_sub(1));
        let gone_ok = client.owner_of(t3).is_err();

        if app_ok && bf_res.is_ok() && auth_ok && event_ok && bal_ok && gone_ok {
            checks.push(CheckResult::pass(
                "SEP50-BURN-02",
                format!(
                    "burn_from({t3}) rejected unapproved spender, enforced spender auth, emitted burn event, and destroyed token"
                ),
            ));
        } else {
            checks.push(CheckResult::fail(
                "SEP50-BURN-02",
                format!(
                    "burn_from defect (app={app_ok}, res={bf_res:?}, auth={auth_ok}, event={event_ok}, bal_ok={bal_ok}, gone={gone_ok})"
                ),
            ));
        }
    }
}

/// Verify global (`total_supply`, `get_token_id`) and owner (`get_owner_token_id`) bijection.
fn verify_enumeration_bijection(
    client: &DynamicSep50Client<'_>,
    actors: &ScenarioActors,
    candidate_tokens: &[u32],
) -> Result<u32, String> {
    let mut live_by_owner_of = BTreeSet::new();
    for &tid in candidate_tokens {
        if client.owner_of(tid).is_ok() {
            live_by_owner_of.insert(tid);
        }
    }

    let supply = client
        .total_supply()
        .map_err(|e| format!("total_supply() failed: {e}"))?;
    if supply as usize != live_by_owner_of.len() {
        return Err(format!(
            "total_supply() returned {supply}, expected {} live tokens",
            live_by_owner_of.len()
        ));
    }

    let mut global_set = BTreeSet::new();
    for idx in 0..supply {
        let tid = client
            .get_token_id(idx)
            .map_err(|e| format!("get_token_id({idx}) failed within 0..{supply}: {e}"))?;
        if !global_set.insert(tid) {
            return Err(format!(
                "duplicate token_id {tid} in global enumeration at index {idx}"
            ));
        }
    }
    if client.get_token_id(supply).is_ok() {
        return Err(format!(
            "out-of-bounds get_token_id({supply}) succeeded when total_supply={supply}"
        ));
    }
    if global_set != live_by_owner_of {
        return Err(format!(
            "global enumeration {global_set:?} diverged from live tokens {live_by_owner_of:?}"
        ));
    }

    let mut union_owner_sets = BTreeSet::new();
    for holder in [
        &actors.alice,
        &actors.bob,
        &actors.spender,
        &actors.operator,
        &actors.stranger,
    ] {
        let bal = client
            .balance(holder)
            .map_err(|e| format!("balance query failed during enumeration check: {e}"))?;
        let mut local_set = BTreeSet::new();
        for idx in 0..bal {
            let tid = client
                .get_owner_token_id(holder, idx)
                .map_err(|e| format!("get_owner_token_id(idx={idx}, bal={bal}) failed: {e}"))?;
            if client.owner_of(tid).as_ref() != Ok(holder) {
                return Err(format!(
                    "get_owner_token_id returned token {tid} whose owner_of does not match holder"
                ));
            }
            if !local_set.insert(tid) || !union_owner_sets.insert(tid) {
                return Err(format!(
                    "duplicate token_id {tid} encountered across owner enumeration lists"
                ));
            }
        }
        if client.get_owner_token_id(holder, bal).is_ok() {
            return Err(format!(
                "out-of-bounds get_owner_token_id(index={bal}) succeeded when balance={bal}"
            ));
        }
    }

    if union_owner_sets != global_set {
        return Err(format!(
            "owner enumeration union {union_owner_sets:?} did not match global enumeration {global_set:?}"
        ));
    }

    Ok(supply)
}

// ============================================================================
// XDR Contract Event Decoders (`#[contractevent]` Map & Tuple/Scalar formats)
// ============================================================================

fn to_scval(env: &Env, value: &Address) -> Option<ScVal> {
    let val: Val = value.into_val(env);
    ScVal::try_from_val(env, &val).ok()
}

fn topic_symbol_matches(topic: &ScVal, expected: &str) -> bool {
    match topic {
        ScVal::Symbol(sym) => sym.to_utf8_string_lossy() == expected,
        ScVal::String(s) => s.to_utf8_string_lossy() == expected,
        _ => false,
    }
}

fn map_lookup<'a>(data: &'a ScVal, field: &str) -> Option<&'a ScVal> {
    let ScVal::Map(Some(map)) = data else {
        return None;
    };
    map.iter().find_map(|entry| {
        if topic_symbol_matches(&entry.key, field) {
            Some(&entry.val)
        } else {
            None
        }
    })
}

fn data_matches_u32(data: &ScVal, field_name: &str, expected: u32) -> bool {
    if data == &ScVal::U32(expected) {
        return true;
    }
    if let Some(v) = map_lookup(data, field_name) {
        return v == &ScVal::U32(expected);
    }
    if let ScVal::Vec(Some(vec)) = data {
        return vec.as_slice() == [ScVal::U32(expected)];
    }
    false
}

fn data_matches_addr_and_u32(
    env: &Env,
    data: &ScVal,
    addr_field: &str,
    expected_addr: &Address,
    u32_field: &str,
    expected_u32: u32,
) -> bool {
    let Some(addr_sc) = to_scval(env, expected_addr) else {
        return false;
    };
    let u32_sc = ScVal::U32(expected_u32);

    if let (Some(a), Some(u)) = (map_lookup(data, addr_field), map_lookup(data, u32_field)) {
        return a == &addr_sc && u == &u32_sc;
    }
    if let ScVal::Vec(Some(vec)) = data {
        return vec.as_slice() == [addr_sc, u32_sc];
    }
    false
}

fn has_transfer_event(
    env: &Env,
    events: &[ContractEvent],
    from: &Address,
    to: &Address,
    token_id: u32,
) -> bool {
    let (Some(from_sc), Some(to_sc)) = (to_scval(env, from), to_scval(env, to)) else {
        return false;
    };
    events.iter().any(|ev| {
        let ContractEventBody::V0(body) = &ev.body;
        let topics = body.topics.as_slice();
        topics.len() == 3
            && topic_symbol_matches(&topics[0], "transfer")
            && topics[1] == from_sc
            && topics[2] == to_sc
            && data_matches_u32(&body.data, "token_id", token_id)
    })
}

fn has_approve_event(
    env: &Env,
    events: &[ContractEvent],
    approver: &Address,
    approved: &Address,
    token_id: u32,
    live_until_ledger: u32,
) -> bool {
    let Some(approver_sc) = to_scval(env, approver) else {
        return false;
    };
    events.iter().any(|ev| {
        let ContractEventBody::V0(body) = &ev.body;
        let topics = body.topics.as_slice();
        topics.len() == 3
            && topic_symbol_matches(&topics[0], "approve")
            && topics[1] == approver_sc
            && topics[2] == ScVal::U32(token_id)
            && data_matches_addr_and_u32(
                env,
                &body.data,
                "approved",
                approved,
                "live_until_ledger",
                live_until_ledger,
            )
    })
}

fn has_approve_for_all_event(
    env: &Env,
    events: &[ContractEvent],
    owner: &Address,
    operator: &Address,
    live_until_ledger: u32,
) -> bool {
    let Some(owner_sc) = to_scval(env, owner) else {
        return false;
    };
    events.iter().any(|ev| {
        let ContractEventBody::V0(body) = &ev.body;
        let topics = body.topics.as_slice();
        topics.len() == 2
            && topic_symbol_matches(&topics[0], "approve_for_all")
            && topics[1] == owner_sc
            && data_matches_addr_and_u32(
                env,
                &body.data,
                "operator",
                operator,
                "live_until_ledger",
                live_until_ledger,
            )
    })
}

fn has_burn_event(env: &Env, events: &[ContractEvent], from: &Address, token_id: u32) -> bool {
    let Some(from_sc) = to_scval(env, from) else {
        return false;
    };
    events.iter().any(|ev| {
        let ContractEventBody::V0(body) = &ev.body;
        let topics = body.topics.as_slice();
        topics.len() == 2
            && topic_symbol_matches(&topics[0], "burn")
            && topics[1] == from_sc
            && data_matches_u32(&body.data, "token_id", token_id)
    })
}
