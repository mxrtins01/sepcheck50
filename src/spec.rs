//! Canonical SEP-50 interface specification, requirement catalog, and `contractspecv0` validator.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use soroban_sdk::xdr::{
    Limited, Limits, ReadXdr, ScSpecEntry, ScSpecFunctionV0, ScSpecTypeDef, ScSpecTypeOption,
    ScSpecTypeTuple, ScSpecTypeVec, VecM,
};
use std::collections::BTreeSet;
use std::fmt;
use std::io::Cursor;
use wasmparser::{ExternalKind, Parser, Payload, Validator};

/// Errors produced while decoding or constructing Soroban contract specification entries.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum SpecError {
    #[error("failed to decode contractspecv0 XDR stream: {0}")]
    XdrDecode(String),
    #[error("failed to parse WebAssembly binary: {0}")]
    WasmParse(String),
    #[error("cannot convert abstract spec type '{0}' into concrete ScSpecTypeDef")]
    UnsupportedTypeConversion(String),
}

/// SEP-50 functional profile / extension grouping.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Sep50Profile {
    Core,
    Burnable,
    Enumerable,
    Royalties,
}

impl Sep50Profile {
    pub const ALL: &'static [Sep50Profile] = &[
        Sep50Profile::Core,
        Sep50Profile::Burnable,
        Sep50Profile::Enumerable,
        Sep50Profile::Royalties,
    ];

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Core => "core",
            Self::Burnable => "burnable",
            Self::Enumerable => "enumerable",
            Self::Royalties => "royalties",
        }
    }

    #[must_use]
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Core => "SEP-50 Core Non-Fungible Token",
            Self::Burnable => "SEP-50 Burnable Extension",
            Self::Enumerable => "SEP-50 Enumerable Extension",
            Self::Royalties => "SEP-50 Royalties Extension (ERC-2981)",
        }
    }
}

impl fmt::Display for Sep50Profile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Ergonomic, serializable representation of Soroban `ScSpecTypeDef` values used in SEP-50.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SpecType {
    Address,
    MuxedAddress,
    U32,
    U64,
    I128,
    U128,
    Bool,
    String,
    Symbol,
    Bytes,
    Val,
    Void,
    Option(Box<SpecType>),
    Tuple(Vec<SpecType>),
    Vec(Box<SpecType>),
    Udt(String),
    Other(String),
}

impl SpecType {
    #[must_use]
    pub fn option(inner: SpecType) -> Self {
        Self::Option(Box::new(inner))
    }

    #[must_use]
    pub fn tuple(items: Vec<SpecType>) -> Self {
        Self::Tuple(items)
    }

    #[must_use]
    pub fn from_xdr(def: &ScSpecTypeDef) -> Self {
        match def {
            ScSpecTypeDef::Address => Self::Address,
            ScSpecTypeDef::MuxedAddress => Self::MuxedAddress,
            ScSpecTypeDef::U32 => Self::U32,
            ScSpecTypeDef::U64 => Self::U64,
            ScSpecTypeDef::I128 => Self::I128,
            ScSpecTypeDef::U128 => Self::U128,
            ScSpecTypeDef::Bool => Self::Bool,
            ScSpecTypeDef::String => Self::String,
            ScSpecTypeDef::Symbol => Self::Symbol,
            ScSpecTypeDef::Bytes => Self::Bytes,
            ScSpecTypeDef::Val => Self::Val,
            ScSpecTypeDef::Void => Self::Void,
            ScSpecTypeDef::Option(opt) => Self::Option(Box::new(Self::from_xdr(&opt.value_type))),
            ScSpecTypeDef::Tuple(tup) => {
                Self::Tuple(tup.value_types.iter().map(Self::from_xdr).collect())
            }
            ScSpecTypeDef::Vec(vec_def) => {
                Self::Vec(Box::new(Self::from_xdr(&vec_def.element_type)))
            }
            ScSpecTypeDef::Udt(udt) => Self::Udt(udt.name.to_utf8_string_lossy()),
            other => Self::Other(format!("{other:?}")),
        }
    }

    /// Convert into a Soroban `ScSpecTypeDef` for synthetic test construction or XDR emission.
    pub fn to_xdr(&self) -> Result<ScSpecTypeDef, SpecError> {
        match self {
            Self::Address => Ok(ScSpecTypeDef::Address),
            Self::MuxedAddress => Ok(ScSpecTypeDef::MuxedAddress),
            Self::U32 => Ok(ScSpecTypeDef::U32),
            Self::U64 => Ok(ScSpecTypeDef::U64),
            Self::I128 => Ok(ScSpecTypeDef::I128),
            Self::U128 => Ok(ScSpecTypeDef::U128),
            Self::Bool => Ok(ScSpecTypeDef::Bool),
            Self::String => Ok(ScSpecTypeDef::String),
            Self::Symbol => Ok(ScSpecTypeDef::Symbol),
            Self::Bytes => Ok(ScSpecTypeDef::Bytes),
            Self::Val => Ok(ScSpecTypeDef::Val),
            Self::Void => Ok(ScSpecTypeDef::Void),
            Self::Option(inner) => Ok(ScSpecTypeDef::Option(Box::new(ScSpecTypeOption {
                value_type: Box::new(inner.to_xdr()?),
            }))),
            Self::Tuple(items) => {
                let mut xdr_items = Vec::with_capacity(items.len());
                for item in items {
                    xdr_items.push(item.to_xdr()?);
                }
                let vec_m: VecM<ScSpecTypeDef, 12> = xdr_items.try_into().map_err(|_| {
                    SpecError::UnsupportedTypeConversion("tuple arity > 12".to_string())
                })?;
                Ok(ScSpecTypeDef::Tuple(Box::new(ScSpecTypeTuple {
                    value_types: vec_m,
                })))
            }
            Self::Vec(inner) => Ok(ScSpecTypeDef::Vec(Box::new(ScSpecTypeVec {
                element_type: Box::new(inner.to_xdr()?),
            }))),
            Self::Udt(name) => Err(SpecError::UnsupportedTypeConversion(format!("Udt({name})"))),
            Self::Other(desc) => Err(SpecError::UnsupportedTypeConversion(desc.clone())),
        }
    }

    #[must_use]
    pub fn matches_xdr(&self, actual: &ScSpecTypeDef) -> bool {
        &Self::from_xdr(actual) == self
    }
}

impl fmt::Display for SpecType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Address => f.write_str("Address"),
            Self::MuxedAddress => f.write_str("MuxedAddress"),
            Self::U32 => f.write_str("u32"),
            Self::U64 => f.write_str("u64"),
            Self::I128 => f.write_str("i128"),
            Self::U128 => f.write_str("u128"),
            Self::Bool => f.write_str("bool"),
            Self::String => f.write_str("String"),
            Self::Symbol => f.write_str("Symbol"),
            Self::Bytes => f.write_str("Bytes"),
            Self::Val => f.write_str("Val"),
            Self::Void => f.write_str("()"),
            Self::Option(inner) => write!(f, "Option<{inner}>"),
            Self::Tuple(items) => {
                f.write_str("(")?;
                for (idx, item) in items.iter().enumerate() {
                    if idx > 0 {
                        f.write_str(", ")?;
                    }
                    write!(f, "{item}")?;
                }
                f.write_str(")")
            }
            Self::Vec(inner) => write!(f, "Vec<{inner}>"),
            Self::Udt(name) => write!(f, "{name}"),
            Self::Other(raw) => f.write_str(raw),
        }
    }
}

/// Named parameter specification for a SEP-50 contract method.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParameterSpec {
    pub name: &'static str,
    pub ty: SpecType,
}

/// Canonical SEP-50 function signature specification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FunctionSignatureSpec {
    pub name: &'static str,
    pub profile: Sep50Profile,
    /// True if every contract implementing `profile` MUST export this function.
    /// False for optional administrative mutators within an extension (e.g. `set_default_royalty`).
    pub required_in_profile: bool,
    pub mutates_state: bool,
    pub inputs: Vec<ParameterSpec>,
    pub outputs: Vec<SpecType>,
    pub summary: &'static str,
}

impl FunctionSignatureSpec {
    #[must_use]
    pub fn format_signature(&self) -> String {
        let params: Vec<String> = self
            .inputs
            .iter()
            .map(|p| format!("{}: {}", p.name, p.ty))
            .collect();
        let ret = match self.outputs.as_slice() {
            [] => "()".to_string(),
            [single] => single.to_string(),
            many => {
                let parts: Vec<String> = many.iter().map(ToString::to_string).collect();
                format!("({})", parts.join(", "))
            }
        };
        format!("fn {}({}) -> {}", self.name, params.join(", "), ret)
    }
}

fn param(name: &'static str, ty: SpecType) -> ParameterSpec {
    ParameterSpec { name, ty }
}

/// Returns the 11 mandatory core SEP-50 `NonFungibleToken` method specifications.
#[must_use]
pub fn sep50_core_functions() -> Vec<FunctionSignatureSpec> {
    vec![
        FunctionSignatureSpec {
            name: "balance",
            profile: Sep50Profile::Core,
            required_in_profile: true,
            mutates_state: false,
            inputs: vec![param("account", SpecType::Address)],
            outputs: vec![SpecType::U32],
            summary: "Returns the number of NFTs currently owned by account.",
        },
        FunctionSignatureSpec {
            name: "owner_of",
            profile: Sep50Profile::Core,
            required_in_profile: true,
            mutates_state: false,
            inputs: vec![param("token_id", SpecType::U32)],
            outputs: vec![SpecType::Address],
            summary: "Returns the owner Address of token_id, trapping if non-existent.",
        },
        FunctionSignatureSpec {
            name: "transfer",
            profile: Sep50Profile::Core,
            required_in_profile: true,
            mutates_state: true,
            inputs: vec![
                param("from", SpecType::Address),
                param("to", SpecType::Address),
                param("token_id", SpecType::U32),
            ],
            outputs: vec![],
            summary: "Transfers token_id directly from owner `from` to `to` with `from` auth.",
        },
        FunctionSignatureSpec {
            name: "transfer_from",
            profile: Sep50Profile::Core,
            required_in_profile: true,
            mutates_state: true,
            inputs: vec![
                param("spender", SpecType::Address),
                param("from", SpecType::Address),
                param("to", SpecType::Address),
                param("token_id", SpecType::U32),
            ],
            outputs: vec![],
            summary: "Transfers token_id from `from` to `to` authorized by approved `spender`.",
        },
        FunctionSignatureSpec {
            name: "approve",
            profile: Sep50Profile::Core,
            required_in_profile: true,
            mutates_state: true,
            inputs: vec![
                param("approver", SpecType::Address),
                param("approved", SpecType::Address),
                param("token_id", SpecType::U32),
                param("live_until_ledger", SpecType::U32),
            ],
            outputs: vec![],
            summary: "Approves or revokes (`live_until_ledger == 0`) single-token transfer rights.",
        },
        FunctionSignatureSpec {
            name: "approve_for_all",
            profile: Sep50Profile::Core,
            required_in_profile: true,
            mutates_state: true,
            inputs: vec![
                param("owner", SpecType::Address),
                param("operator", SpecType::Address),
                param("live_until_ledger", SpecType::U32),
            ],
            outputs: vec![],
            summary: "Sets or revokes collection-wide operator approval for `owner`'s tokens.",
        },
        FunctionSignatureSpec {
            name: "get_approved",
            profile: Sep50Profile::Core,
            required_in_profile: true,
            mutates_state: false,
            inputs: vec![param("token_id", SpecType::U32)],
            outputs: vec![SpecType::option(SpecType::Address)],
            summary: "Returns active approved Address for token_id, or None if unset/expired.",
        },
        FunctionSignatureSpec {
            name: "is_approved_for_all",
            profile: Sep50Profile::Core,
            required_in_profile: true,
            mutates_state: false,
            inputs: vec![
                param("owner", SpecType::Address),
                param("operator", SpecType::Address),
            ],
            outputs: vec![SpecType::Bool],
            summary: "Returns true if `operator` holds an unexpired operator approval for `owner`.",
        },
        FunctionSignatureSpec {
            name: "name",
            profile: Sep50Profile::Core,
            required_in_profile: true,
            mutates_state: false,
            inputs: vec![],
            outputs: vec![SpecType::String],
            summary: "Returns the NFT collection human-readable name.",
        },
        FunctionSignatureSpec {
            name: "symbol",
            profile: Sep50Profile::Core,
            required_in_profile: true,
            mutates_state: false,
            inputs: vec![],
            outputs: vec![SpecType::String],
            summary: "Returns the NFT collection ticker symbol.",
        },
        FunctionSignatureSpec {
            name: "token_uri",
            profile: Sep50Profile::Core,
            required_in_profile: true,
            mutates_state: false,
            inputs: vec![param("token_id", SpecType::U32)],
            outputs: vec![SpecType::String],
            summary: "Returns the metadata URI for token_id, trapping if non-existent.",
        },
    ]
}

/// Returns the 2 SEP-50 `NonFungibleBurnable` extension method specifications.
#[must_use]
pub fn sep50_burnable_functions() -> Vec<FunctionSignatureSpec> {
    vec![
        FunctionSignatureSpec {
            name: "burn",
            profile: Sep50Profile::Burnable,
            required_in_profile: true,
            mutates_state: true,
            inputs: vec![
                param("from", SpecType::Address),
                param("token_id", SpecType::U32),
            ],
            outputs: vec![],
            summary: "Destroys token_id owned by `from` with `from` authorization.",
        },
        FunctionSignatureSpec {
            name: "burn_from",
            profile: Sep50Profile::Burnable,
            required_in_profile: true,
            mutates_state: true,
            inputs: vec![
                param("spender", SpecType::Address),
                param("from", SpecType::Address),
                param("token_id", SpecType::U32),
            ],
            outputs: vec![],
            summary: "Destroys token_id owned by `from` using approved `spender` authorization.",
        },
    ]
}

/// Returns the 3 SEP-50 `NonFungibleEnumerable` extension method specifications.
#[must_use]
pub fn sep50_enumerable_functions() -> Vec<FunctionSignatureSpec> {
    vec![
        FunctionSignatureSpec {
            name: "total_supply",
            profile: Sep50Profile::Enumerable,
            required_in_profile: true,
            mutates_state: false,
            inputs: vec![],
            outputs: vec![SpecType::U32],
            summary: "Returns total count of live (minted and unburned) tokens in the collection.",
        },
        FunctionSignatureSpec {
            name: "get_owner_token_id",
            profile: Sep50Profile::Enumerable,
            required_in_profile: true,
            mutates_state: false,
            inputs: vec![
                param("owner", SpecType::Address),
                param("index", SpecType::U32),
            ],
            outputs: vec![SpecType::U32],
            summary: "Returns token_id at `index` (`0..balance(owner)`) in `owner`'s token list.",
        },
        FunctionSignatureSpec {
            name: "get_token_id",
            profile: Sep50Profile::Enumerable,
            required_in_profile: true,
            mutates_state: false,
            inputs: vec![param("index", SpecType::U32)],
            outputs: vec![SpecType::U32],
            summary: "Returns token_id at `index` (`0..total_supply()`) in global token list.",
        },
    ]
}

/// Returns the SEP-50 / ERC-2981 `NonFungibleRoyalties` method specifications.
///
/// `royalty_info` is the mandatory query interface; `set_default_royalty`,
/// `set_token_royalty`, and `remove_token_royalty` are optional privileged mutators
/// whose signatures are strictly verified whenever exported.
#[must_use]
pub fn sep50_royalties_functions() -> Vec<FunctionSignatureSpec> {
    vec![
        FunctionSignatureSpec {
            name: "royalty_info",
            profile: Sep50Profile::Royalties,
            required_in_profile: true,
            mutates_state: false,
            inputs: vec![
                param("token_id", SpecType::U32),
                param("sale_price", SpecType::I128),
            ],
            outputs: vec![SpecType::tuple(vec![SpecType::Address, SpecType::I128])],
            summary: "Returns `(receiver, royalty_amount)` for `token_id` at `sale_price`.",
        },
        FunctionSignatureSpec {
            name: "set_default_royalty",
            profile: Sep50Profile::Royalties,
            required_in_profile: false,
            mutates_state: true,
            inputs: vec![
                param("receiver", SpecType::Address),
                param("basis_points", SpecType::U32),
                param("operator", SpecType::Address),
            ],
            outputs: vec![],
            summary: "Sets collection-wide default royalty in basis points (`<= 10_000`).",
        },
        FunctionSignatureSpec {
            name: "set_token_royalty",
            profile: Sep50Profile::Royalties,
            required_in_profile: false,
            mutates_state: true,
            inputs: vec![
                param("token_id", SpecType::U32),
                param("receiver", SpecType::Address),
                param("basis_points", SpecType::U32),
                param("operator", SpecType::Address),
            ],
            outputs: vec![],
            summary: "Overrides royalty receiver and basis points (`<= 10_000`) for `token_id`.",
        },
        FunctionSignatureSpec {
            name: "remove_token_royalty",
            profile: Sep50Profile::Royalties,
            required_in_profile: false,
            mutates_state: true,
            inputs: vec![
                param("token_id", SpecType::U32),
                param("operator", SpecType::Address),
            ],
            outputs: vec![],
            summary: "Removes per-token royalty override so `token_id` falls back to default.",
        },
    ]
}

/// Returns all 20 canonical SEP-50 function signatures across Core, Burnable, Enumerable, and Royalties.
#[must_use]
pub fn all_sep50_functions() -> Vec<FunctionSignatureSpec> {
    let mut all = sep50_core_functions();
    all.extend(sep50_burnable_functions());
    all.extend(sep50_enumerable_functions());
    all.extend(sep50_royalties_functions());
    all
}

/// Standard SEP-50 contract event schema specification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventSchemaSpec {
    pub event_symbol: &'static str,
    pub profile: Sep50Profile,
    pub topic_fields: Vec<ParameterSpec>,
    pub data_fields: Vec<ParameterSpec>,
    pub summary: &'static str,
}

/// Returns all canonical SEP-50 event schemas.
#[must_use]
pub fn sep50_event_schemas() -> Vec<EventSchemaSpec> {
    vec![
        EventSchemaSpec {
            event_symbol: "transfer",
            profile: Sep50Profile::Core,
            topic_fields: vec![
                param("from", SpecType::Address),
                param("to", SpecType::Address),
            ],
            data_fields: vec![param("token_id", SpecType::U32)],
            summary: "Emitted on `transfer` and `transfer_from`.",
        },
        EventSchemaSpec {
            event_symbol: "approve",
            profile: Sep50Profile::Core,
            topic_fields: vec![
                param("approver", SpecType::Address),
                param("token_id", SpecType::U32),
            ],
            data_fields: vec![
                param("approved", SpecType::Address),
                param("live_until_ledger", SpecType::U32),
            ],
            summary: "Emitted when single-token approval is set or revoked.",
        },
        EventSchemaSpec {
            event_symbol: "approve_for_all",
            profile: Sep50Profile::Core,
            topic_fields: vec![param("owner", SpecType::Address)],
            data_fields: vec![
                param("operator", SpecType::Address),
                param("live_until_ledger", SpecType::U32),
            ],
            summary: "Emitted when operator-wide approval is set or revoked.",
        },
        EventSchemaSpec {
            event_symbol: "mint",
            profile: Sep50Profile::Core,
            topic_fields: vec![param("to", SpecType::Address)],
            data_fields: vec![param("token_id", SpecType::U32)],
            summary: "Emitted when a single token is minted to `to`.",
        },
        EventSchemaSpec {
            event_symbol: "consecutive_mint",
            profile: Sep50Profile::Core,
            topic_fields: vec![param("to", SpecType::Address)],
            data_fields: vec![
                param("from_token_id", SpecType::U32),
                param("to_token_id", SpecType::U32),
            ],
            summary: "Emitted when a consecutive batch of tokens is minted to `to`.",
        },
        EventSchemaSpec {
            event_symbol: "burn",
            profile: Sep50Profile::Burnable,
            topic_fields: vec![param("from", SpecType::Address)],
            data_fields: vec![param("token_id", SpecType::U32)],
            summary: "Emitted on `burn` and `burn_from`.",
        },
        EventSchemaSpec {
            event_symbol: "set_default_royalty",
            profile: Sep50Profile::Royalties,
            topic_fields: vec![param("receiver", SpecType::Address)],
            data_fields: vec![param("basis_points", SpecType::U32)],
            summary: "Emitted when collection-wide default royalty is updated.",
        },
        EventSchemaSpec {
            event_symbol: "set_token_royalty",
            profile: Sep50Profile::Royalties,
            topic_fields: vec![
                param("receiver", SpecType::Address),
                param("token_id", SpecType::U32),
            ],
            data_fields: vec![param("basis_points", SpecType::U32)],
            summary: "Emitted when per-token royalty override is configured.",
        },
        EventSchemaSpec {
            event_symbol: "remove_token_royalty",
            profile: Sep50Profile::Royalties,
            topic_fields: vec![param("token_id", SpecType::U32)],
            data_fields: vec![],
            summary: "Emitted when per-token royalty override is cleared.",
        },
    ]
}

/// Standard `NonFungibleTokenError` error code entry (`200..=214`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sep50ErrorSpec {
    pub code: u32,
    pub name: &'static str,
    pub description: &'static str,
}

/// Canonical error codes used by SEP-50 / OpenZeppelin Soroban non-fungible token contracts.
#[must_use]
pub fn sep50_error_codes() -> &'static [Sep50ErrorSpec] {
    const CODES: &[Sep50ErrorSpec] = &[
        Sep50ErrorSpec {
            code: 200,
            name: "NonExistentToken",
            description: "Token ID has not been minted or has already been burned.",
        },
        Sep50ErrorSpec {
            code: 201,
            name: "IncorrectOwner",
            description: "Provided `from` address does not match the token's current owner.",
        },
        Sep50ErrorSpec {
            code: 202,
            name: "InsufficientApproval",
            description: "Spender lacks active token approval and operator approval.",
        },
        Sep50ErrorSpec {
            code: 203,
            name: "InvalidApprover",
            description: "Approver is neither the token owner nor an authorized operator.",
        },
        Sep50ErrorSpec {
            code: 204,
            name: "InvalidLiveUntilLedger",
            description:
                "Non-zero `live_until_ledger` is earlier than current ledger or exceeds max TTL.",
        },
        Sep50ErrorSpec {
            code: 205,
            name: "MathOverflow",
            description: "Arithmetic overflow or underflow while updating token balances.",
        },
        Sep50ErrorSpec {
            code: 206,
            name: "TokenIDsAreDepleted",
            description: "Sequential `u32` token identifier space is exhausted.",
        },
        Sep50ErrorSpec {
            code: 207,
            name: "InvalidAmount",
            description: "Batch mint amount in consecutive extension is zero or exceeds limit.",
        },
        Sep50ErrorSpec {
            code: 208,
            name: "TokenNotFoundInOwnerList",
            description: "Owner enumeration index is out of bounds (`>= balance(owner)`).",
        },
        Sep50ErrorSpec {
            code: 209,
            name: "TokenNotFoundInGlobalList",
            description: "Global enumeration index is out of bounds (`>= total_supply()`).",
        },
        Sep50ErrorSpec {
            code: 210,
            name: "UnsetMetadata",
            description: "Collection metadata (`name`, `symbol`, `base_uri`) was not initialized.",
        },
        Sep50ErrorSpec {
            code: 211,
            name: "BaseUriMaxLenExceeded",
            description: "Base URI exceeds maximum permitted byte length (200 bytes).",
        },
        Sep50ErrorSpec {
            code: 212,
            name: "InvalidRoyaltyAmount",
            description: "Royalty basis points exceed 10_000 (100%).",
        },
        Sep50ErrorSpec {
            code: 213,
            name: "NameMaxLenExceeded",
            description: "Collection name exceeds maximum permitted byte length (40 bytes).",
        },
        Sep50ErrorSpec {
            code: 214,
            name: "SymbolMaxLenExceeded",
            description: "Collection symbol exceeds maximum permitted byte length (10 bytes).",
        },
    ];
    CODES
}

#[must_use]
pub fn lookup_error_code(code: u32) -> Option<&'static Sep50ErrorSpec> {
    sep50_error_codes().iter().find(|entry| entry.code == code)
}

/// Functional domain category for a SEP-50 conformance requirement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RequirementCategory {
    Interface,
    Metadata,
    Balance,
    Ownership,
    Transfer,
    Approval,
    Operator,
    Royalties,
    Burnable,
    Enumerable,
}

impl RequirementCategory {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Interface => "interface",
            Self::Metadata => "metadata",
            Self::Balance => "balance",
            Self::Ownership => "ownership",
            Self::Transfer => "transfer",
            Self::Approval => "approval",
            Self::Operator => "operator",
            Self::Royalties => "royalties",
            Self::Burnable => "burnable",
            Self::Enumerable => "enumerable",
        }
    }
}

/// Normative SEP-50 conformance rule definition.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequirementSpec {
    pub id: &'static str,
    pub profile: Sep50Profile,
    pub category: RequirementCategory,
    pub section: &'static str,
    pub title: &'static str,
    pub assertion: &'static str,
}

/// Canonical catalog of SEP-50 static and behavioral conformance rules.
#[must_use]
pub fn sep50_requirements() -> &'static [RequirementSpec] {
    const RULES: &[RequirementSpec] = &[
        RequirementSpec {
            id: "SEP50-SPEC-01",
            profile: Sep50Profile::Core,
            category: RequirementCategory::Interface,
            section: "SEP-50 §Interface",
            title: "Core contractspecv0 & WASM exports",
            assertion: "Compiled WASM validates structurally and exports all 11 core SEP-50 functions with exact XDR signatures.",
        },
        RequirementSpec {
            id: "SEP50-META-01",
            profile: Sep50Profile::Core,
            category: RequirementCategory::Metadata,
            section: "SEP-50 §Metadata",
            title: "Collection name and symbol",
            assertion: "`name()` and `symbol()` succeed without trapping and return non-empty collection strings.",
        },
        RequirementSpec {
            id: "SEP50-META-02",
            profile: Sep50Profile::Core,
            category: RequirementCategory::Metadata,
            section: "SEP-50 §Metadata",
            title: "Token URI resolution for existing token",
            assertion: "`token_uri(token_id)` succeeds for an existing token and distinguishes distinct token IDs when a base URI is configured.",
        },
        RequirementSpec {
            id: "SEP50-META-03",
            profile: Sep50Profile::Core,
            category: RequirementCategory::Metadata,
            section: "SEP-50 §Metadata",
            title: "Token URI rejects non-existent token",
            assertion: "`token_uri(unminted_id)` fails with a contract error rather than fabricating metadata for a missing token.",
        },
        RequirementSpec {
            id: "SEP50-BALANCE-01",
            profile: Sep50Profile::Core,
            category: RequirementCategory::Balance,
            section: "SEP-50 §Balance",
            title: "Zero and minted holder balances",
            assertion: "`balance(fresh)` returns `0` and `balance(holder)` equals the exact count of live tokens owned by `holder`.",
        },
        RequirementSpec {
            id: "SEP50-OWNER-01",
            profile: Sep50Profile::Core,
            category: RequirementCategory::Ownership,
            section: "SEP-50 §Ownership",
            title: "Owner resolution for minted token",
            assertion: "`owner_of(token_id)` returns the exact `Address` of the current token holder.",
        },
        RequirementSpec {
            id: "SEP50-OWNER-02",
            profile: Sep50Profile::Core,
            category: RequirementCategory::Ownership,
            section: "SEP-50 §Ownership",
            title: "Owner lookup traps on non-existent token",
            assertion: "`owner_of(unminted_id)` fails cleanly when queried for an unminted token ID.",
        },
        RequirementSpec {
            id: "SEP50-TRANSFER-01",
            profile: Sep50Profile::Core,
            category: RequirementCategory::Transfer,
            section: "SEP-50 §Transfer",
            title: "Direct owner transfer updates ownership and balances",
            assertion: "`transfer(from, to, token_id)` moves `owner_of` to `to`, decrements `balance(from)` by 1, and increments `balance(to)` by 1.",
        },
        RequirementSpec {
            id: "SEP50-TRANSFER-02",
            profile: Sep50Profile::Core,
            category: RequirementCategory::Transfer,
            section: "SEP-50 §Transfer",
            title: "Self-transfer preserves ownership and balance invariance",
            assertion: "`transfer(owner, owner, token_id)` leaves `owner_of(token_id) == owner` and `balance(owner)` unchanged.",
        },
        RequirementSpec {
            id: "SEP50-TRANSFER-03",
            profile: Sep50Profile::Core,
            category: RequirementCategory::Transfer,
            section: "SEP-50 §Transfer",
            title: "Transfer rejects wrong owner and missing token",
            assertion: "`transfer(non_owner, to, token_id)` and `transfer(owner, to, unminted_id)` both fail without mutating state.",
        },
        RequirementSpec {
            id: "SEP50-TRANSFER-04",
            profile: Sep50Profile::Core,
            category: RequirementCategory::Transfer,
            section: "SEP-50 §Transfer",
            title: "Transfer clears active single-token approval",
            assertion: "After `transfer(from, to, token_id)`, `get_approved(token_id)` resets to `None`.",
        },
        RequirementSpec {
            id: "SEP50-APPROVE-01",
            profile: Sep50Profile::Core,
            category: RequirementCategory::Approval,
            section: "SEP-50 §Approval",
            title: "Single-token approve and get_approved query",
            assertion: "`approve(owner, spender, token_id, future_ledger)` causes `get_approved(token_id)` to return `Some(spender)`.",
        },
        RequirementSpec {
            id: "SEP50-APPROVE-02",
            profile: Sep50Profile::Core,
            category: RequirementCategory::Approval,
            section: "SEP-50 §Approval",
            title: "Approve rejects past non-zero live_until_ledger",
            assertion: "`approve` with `0 < live_until_ledger < current_ledger` traps with `InvalidLiveUntilLedger`.",
        },
        RequirementSpec {
            id: "SEP50-APPROVE-03",
            profile: Sep50Profile::Core,
            category: RequirementCategory::Approval,
            section: "SEP-50 §Approval",
            title: "Single-token approval ledger expiration",
            assertion: "Advancing ledger sequence past `live_until_ledger` causes `get_approved(token_id)` to return `None` and blocks `transfer_from`.",
        },
        RequirementSpec {
            id: "SEP50-APPROVE-04",
            profile: Sep50Profile::Core,
            category: RequirementCategory::Approval,
            section: "SEP-50 §Approval",
            title: "Zero live_until_ledger revokes token approval",
            assertion: "`approve(owner, spender, token_id, 0)` immediately revokes approval so `get_approved(token_id)` returns `None`.",
        },
        RequirementSpec {
            id: "SEP50-APPROVE-05",
            profile: Sep50Profile::Core,
            category: RequirementCategory::Approval,
            section: "SEP-50 §Approval",
            title: "Approve rejects unauthorized third-party approver",
            assertion: "`approve(stranger, spender, token_id, future_ledger)` traps when `stranger` is neither owner nor approved operator.",
        },
        RequirementSpec {
            id: "SEP50-OPERATOR-01",
            profile: Sep50Profile::Core,
            category: RequirementCategory::Operator,
            section: "SEP-50 §OperatorApproval",
            title: "Operator approve_for_all authorization and delegation",
            assertion: "`approve_for_all(owner, operator, future_ledger)` sets `is_approved_for_all` true and permits operator `approve` and `transfer_from`.",
        },
        RequirementSpec {
            id: "SEP50-OPERATOR-02",
            profile: Sep50Profile::Core,
            category: RequirementCategory::Operator,
            section: "SEP-50 §OperatorApproval",
            title: "Operator approval revocation and ledger expiry",
            assertion: "`approve_for_all(owner, operator, 0)` and ledger advancement past `live_until_ledger` both yield `is_approved_for_all == false`.",
        },
        RequirementSpec {
            id: "SEP50-OPERATOR-03",
            profile: Sep50Profile::Core,
            category: RequirementCategory::Operator,
            section: "SEP-50 §OperatorApproval",
            title: "Operator approve_for_all rejects past ledger",
            assertion: "`approve_for_all(owner, operator, past_ledger)` with `past_ledger > 0` fails cleanly.",
        },
        RequirementSpec {
            id: "SEP50-TRANSFER-FROM-01",
            profile: Sep50Profile::Core,
            category: RequirementCategory::Transfer,
            section: "SEP-50 §TransferFrom",
            title: "Approved spender transfer_from execution and approval reset",
            assertion: "`transfer_from(spender, from, to, token_id)` transfers ownership to `to` and clears single-token approval.",
        },
        RequirementSpec {
            id: "SEP50-TRANSFER-FROM-02",
            profile: Sep50Profile::Core,
            category: RequirementCategory::Transfer,
            section: "SEP-50 §TransferFrom",
            title: "Unapproved spender transfer_from rejection",
            assertion: "`transfer_from(unapproved, from, to, token_id)` traps without transferring ownership or altering balances.",
        },
        RequirementSpec {
            id: "SEP50-ROYALTY-01",
            profile: Sep50Profile::Royalties,
            category: RequirementCategory::Royalties,
            section: "SEP-50 §Royalties (ERC-2981)",
            title: "Royalty calculation bounds and zero-price behavior",
            assertion: "`royalty_info(token_id, sale_price)` returns `(receiver, amount)` with `0 <= amount <= sale_price` and `0` at `sale_price == 0`.",
        },
        RequirementSpec {
            id: "SEP50-ROYALTY-02",
            profile: Sep50Profile::Royalties,
            category: RequirementCategory::Royalties,
            section: "SEP-50 §Royalties (ERC-2981)",
            title: "Royalty proportional scaling and non-existent token check",
            assertion: "`royalty_info` scales linearly with `sale_price`, including `i128::MAX` without overflow, and traps when queried for an unminted token ID.",
        },
        RequirementSpec {
            id: "SEP50-ROYALTY-03",
            profile: Sep50Profile::Royalties,
            category: RequirementCategory::Royalties,
            section: "SEP-50 §Royalties (ERC-2981)",
            title: "Per-token royalty override and default fallback",
            assertion: "`set_token_royalty` overrides collection default for `token_id`, and `remove_token_royalty` restores default royalty.",
        },
        RequirementSpec {
            id: "SEP50-ROYALTY-04",
            profile: Sep50Profile::Royalties,
            category: RequirementCategory::Royalties,
            section: "SEP-50 §Royalties (ERC-2981)",
            title: "Royalty basis-points ceiling enforcement",
            assertion: "`set_default_royalty` and `set_token_royalty` reject `basis_points > 10_000` (100%).",
        },
        RequirementSpec {
            id: "SEP50-BURN-01",
            profile: Sep50Profile::Burnable,
            category: RequirementCategory::Burnable,
            section: "SEP-50 §Burnable",
            title: "Owner burn destroys token and updates balance",
            assertion: "`burn(owner, token_id)` decrements `balance(owner)` by 1 and makes subsequent `owner_of(token_id)` fail.",
        },
        RequirementSpec {
            id: "SEP50-BURN-02",
            profile: Sep50Profile::Burnable,
            category: RequirementCategory::Burnable,
            section: "SEP-50 §Burnable",
            title: "Approved burn_from and unauthorized burn rejection",
            assertion: "`burn_from` rejects unapproved callers and destroys the token when invoked by an approved spender.",
        },
        RequirementSpec {
            id: "SEP50-ENUM-01",
            profile: Sep50Profile::Enumerable,
            category: RequirementCategory::Enumerable,
            section: "SEP-50 §Enumerable",
            title: "Global and owner enumeration bijection",
            assertion: "`total_supply()`, `get_token_id`, and `get_owner_token_id` remain consistent with balances and `owner_of` across transfers and burns.",
        },
    ];
    RULES
}

#[must_use]
pub fn lookup_requirement(id: &str) -> Option<&'static RequirementSpec> {
    sep50_requirements().iter().find(|rule| rule.id == id)
}

/// Decoded function signature extracted from a contract's `contractspecv0` section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedFunctionEntry {
    pub name: String,
    pub inputs: Vec<(String, SpecType)>,
    pub outputs: Vec<SpecType>,
}

impl ParsedFunctionEntry {
    #[must_use]
    pub fn from_xdr_fn(func: &ScSpecFunctionV0) -> Self {
        let inputs = func
            .inputs
            .iter()
            .map(|inp| {
                (
                    inp.name.to_utf8_string_lossy(),
                    SpecType::from_xdr(&inp.type_),
                )
            })
            .collect();
        let outputs = func.outputs.iter().map(SpecType::from_xdr).collect();
        Self {
            name: func.name.to_utf8_string_lossy(),
            inputs,
            outputs,
        }
    }
}

/// Extension capabilities discovered in a contract's `contractspecv0` metadata.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectedExtensions {
    pub burnable: bool,
    pub enumerable: bool,
    pub royalties: bool,
    pub royalty_mutators: bool,
    pub has_constructor: bool,
}

impl DetectedExtensions {
    #[must_use]
    pub fn active_profiles(&self) -> Vec<Sep50Profile> {
        let mut profiles = vec![Sep50Profile::Core];
        if self.burnable {
            profiles.push(Sep50Profile::Burnable);
        }
        if self.enumerable {
            profiles.push(Sep50Profile::Enumerable);
        }
        if self.royalties {
            profiles.push(Sep50Profile::Royalties);
        }
        profiles
    }
}

/// Specific class of interface signature violation detected against SEP-50.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignatureIssueKind {
    MissingCoreFunction,
    MissingWasmExport,
    DuplicateSpecFunction,
    IncompleteExtension,
    InputArityMismatch,
    InputTypeMismatch,
    OutputTypeMismatch,
}

/// Pinpoint diagnostic for an interface mismatch in `contractspecv0` or WASM exports.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignatureDiagnostic {
    pub profile: Sep50Profile,
    pub function: String,
    pub kind: SignatureIssueKind,
    pub message: String,
}

/// Result of validating a set of `ScSpecEntry` definitions (and optional WASM exports) against SEP-50.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpecValidationSummary {
    pub core_compliant: bool,
    pub extensions_valid: bool,
    pub detected_extensions: DetectedExtensions,
    pub functions: Vec<ParsedFunctionEntry>,
    pub constructor: Option<ParsedFunctionEntry>,
    pub event_names: Vec<String>,
    pub error_enum_cases: Vec<(String, u32)>,
    pub diagnostics: Vec<SignatureDiagnostic>,
}

impl SpecValidationSummary {
    #[must_use]
    pub fn is_fully_valid(&self) -> bool {
        self.core_compliant && self.extensions_valid && self.diagnostics.is_empty()
    }
}

/// Decode all XDR `ScSpecEntry` items from raw `contractspecv0` custom section bytes.
pub fn parse_contractspec_bytes(payload: &[u8]) -> Result<Vec<ScSpecEntry>, SpecError> {
    let mut cursor = Cursor::new(payload);
    let mut entries = Vec::new();
    while (cursor.position() as usize) < payload.len() {
        let mut limited = Limited::new(
            &mut cursor,
            Limits {
                depth: 64,
                len: payload.len(),
            },
        );
        let entry = ScSpecEntry::read_xdr(&mut limited)
            .map_err(|err| SpecError::XdrDecode(err.to_string()))?;
        entries.push(entry);
    }
    Ok(entries)
}

fn check_function_against_spec(
    spec: &FunctionSignatureSpec,
    matches: &[&ParsedFunctionEntry],
    export_set: Option<&BTreeSet<&str>>,
    diagnostics: &mut Vec<SignatureDiagnostic>,
) -> bool {
    let mut ok = true;

    if let Some(exports) = export_set {
        if !exports.contains(spec.name) {
            diagnostics.push(SignatureDiagnostic {
                profile: spec.profile,
                function: spec.name.to_string(),
                kind: SignatureIssueKind::MissingWasmExport,
                message: format!(
                    "function '{}' is missing from WebAssembly module exports",
                    spec.name
                ),
            });
            ok = false;
        }
    }

    let Some(actual) = matches.first() else {
        let kind = if spec.profile == Sep50Profile::Core {
            SignatureIssueKind::MissingCoreFunction
        } else {
            SignatureIssueKind::IncompleteExtension
        };
        diagnostics.push(SignatureDiagnostic {
            profile: spec.profile,
            function: spec.name.to_string(),
            kind,
            message: format!(
                "missing required {} function `{}`",
                spec.profile.display_name(),
                spec.format_signature()
            ),
        });
        return false;
    };

    if matches.len() > 1 {
        diagnostics.push(SignatureDiagnostic {
            profile: spec.profile,
            function: spec.name.to_string(),
            kind: SignatureIssueKind::DuplicateSpecFunction,
            message: format!(
                "duplicate '{}' definitions ({}) in contractspecv0",
                spec.name,
                matches.len()
            ),
        });
        ok = false;
    }

    if actual.inputs.len() != spec.inputs.len() {
        diagnostics.push(SignatureDiagnostic {
            profile: spec.profile,
            function: spec.name.to_string(),
            kind: SignatureIssueKind::InputArityMismatch,
            message: format!(
                "'{}' accepts {} parameter(s), expected {} ({})",
                spec.name,
                actual.inputs.len(),
                spec.inputs.len(),
                spec.format_signature()
            ),
        });
        ok = false;
    } else {
        for (idx, (expected_param, (actual_name, actual_ty))) in
            spec.inputs.iter().zip(actual.inputs.iter()).enumerate()
        {
            if actual_ty != &expected_param.ty {
                diagnostics.push(SignatureDiagnostic {
                    profile: spec.profile,
                    function: spec.name.to_string(),
                    kind: SignatureIssueKind::InputTypeMismatch,
                    message: format!(
                        "'{}' parameter #{} ('{}') has type `{}`, expected `{}`",
                        spec.name,
                        idx + 1,
                        actual_name,
                        actual_ty,
                        expected_param.ty
                    ),
                });
                ok = false;
            }
        }
    }

    if actual.outputs != spec.outputs {
        let actual_ret = format_outputs(&actual.outputs);
        let expected_ret = format_outputs(&spec.outputs);
        diagnostics.push(SignatureDiagnostic {
            profile: spec.profile,
            function: spec.name.to_string(),
            kind: SignatureIssueKind::OutputTypeMismatch,
            message: format!(
                "'{}' returns `{}`, expected `{}`",
                spec.name, actual_ret, expected_ret
            ),
        });
        ok = false;
    }

    ok
}

fn format_outputs(outputs: &[SpecType]) -> String {
    match outputs {
        [] => "()".to_string(),
        [single] => single.to_string(),
        many => {
            let items: Vec<String> = many.iter().map(ToString::to_string).collect();
            format!("({})", items.join(", "))
        }
    }
}

/// Validate decoded `ScSpecEntry` items (and optional WASM exported function names) against SEP-50.
#[must_use]
pub fn validate_spec_entries(
    entries: &[ScSpecEntry],
    wasm_exports: Option<&[String]>,
) -> SpecValidationSummary {
    let mut functions = Vec::new();
    let mut constructor = None;
    let mut event_names = Vec::new();
    let mut error_enum_cases = Vec::new();

    for entry in entries {
        match entry {
            ScSpecEntry::FunctionV0(func) => {
                let parsed = ParsedFunctionEntry::from_xdr_fn(func);
                if parsed.name == "__constructor" {
                    constructor = Some(parsed);
                } else {
                    functions.push(parsed);
                }
            }
            ScSpecEntry::EventV0(ev) => {
                event_names.push(ev.name.to_utf8_string_lossy());
            }
            ScSpecEntry::UdtErrorEnumV0(err_enum) => {
                for case in err_enum.cases.iter() {
                    error_enum_cases.push((case.name.to_utf8_string_lossy(), case.value));
                }
            }
            _ => {}
        }
    }

    let export_set: Option<BTreeSet<&str>> =
        wasm_exports.map(|list| list.iter().map(String::as_str).collect());
    let export_ref = export_set.as_ref();

    let find_matches = |name: &str| -> Vec<&ParsedFunctionEntry> {
        functions.iter().filter(|f| f.name == name).collect()
    };

    let mut diagnostics = Vec::new();
    let mut core_compliant = true;

    for core_fn in sep50_core_functions() {
        let matches = find_matches(core_fn.name);
        if !check_function_against_spec(&core_fn, &matches, export_ref, &mut diagnostics) {
            core_compliant = false;
        }
    }

    let mut extensions_valid = true;

    // Burnable extension: active if either `burn` or `burn_from` is present.
    let burn_fns = sep50_burnable_functions();
    let has_any_burn = burn_fns
        .iter()
        .any(|spec| !find_matches(spec.name).is_empty());
    let mut burnable_ok = has_any_burn;
    if has_any_burn {
        for burn_fn in &burn_fns {
            let matches = find_matches(burn_fn.name);
            if !check_function_against_spec(burn_fn, &matches, export_ref, &mut diagnostics) {
                burnable_ok = false;
                extensions_valid = false;
            }
        }
    }

    // Enumerable extension: active if any of `total_supply`, `get_owner_token_id`, `get_token_id` is present.
    let enum_fns = sep50_enumerable_functions();
    let has_any_enum = enum_fns
        .iter()
        .any(|spec| !find_matches(spec.name).is_empty());
    let mut enumerable_ok = has_any_enum;
    if has_any_enum {
        for enum_fn in &enum_fns {
            let matches = find_matches(enum_fn.name);
            if !check_function_against_spec(enum_fn, &matches, export_ref, &mut diagnostics) {
                enumerable_ok = false;
                extensions_valid = false;
            }
        }
    }

    // Royalties extension: active if `royalty_info` or any royalty mutator is present.
    let royalty_fns = sep50_royalties_functions();
    let has_any_royalty = royalty_fns
        .iter()
        .any(|spec| !find_matches(spec.name).is_empty());
    let mut royalties_ok = false;
    let mut has_all_royalty_mutators = false;
    if has_any_royalty {
        royalties_ok = true;
        let mut mutator_count = 0usize;
        for roy_fn in &royalty_fns {
            let matches = find_matches(roy_fn.name);
            if roy_fn.required_in_profile || !matches.is_empty() {
                if !roy_fn.required_in_profile {
                    mutator_count += 1;
                }
                if !check_function_against_spec(roy_fn, &matches, export_ref, &mut diagnostics) {
                    royalties_ok = false;
                    extensions_valid = false;
                }
            }
        }
        has_all_royalty_mutators = mutator_count == 3 && royalties_ok;
    }

    let detected_extensions = DetectedExtensions {
        burnable: burnable_ok,
        enumerable: enumerable_ok,
        royalties: royalties_ok,
        royalty_mutators: has_all_royalty_mutators,
        has_constructor: constructor.is_some(),
    };

    SpecValidationSummary {
        core_compliant,
        extensions_valid,
        detected_extensions,
        functions,
        constructor,
        event_names,
        error_enum_cases,
        diagnostics,
    }
}

/// Complete static inspection summary of a compiled Soroban `.wasm` artifact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmInterfaceInspection {
    pub byte_size: usize,
    pub sha256: String,
    pub wasm_valid: bool,
    pub wasm_error: Option<String>,
    pub has_env_meta: bool,
    pub has_contract_spec: bool,
    pub spec_decode_error: Option<String>,
    pub exported_functions: Vec<String>,
    pub validation: Option<SpecValidationSummary>,
    #[serde(default)]
    pub footprint: Option<crate::wasm_probe::WasmFootprint>,
    #[serde(default)]
    pub footprint_error: Option<String>,
}

impl WasmInterfaceInspection {
    #[must_use]
    pub fn is_core_compliant(&self) -> bool {
        self.wasm_valid
            && self.has_contract_spec
            && self.spec_decode_error.is_none()
            && self
                .validation
                .as_ref()
                .is_some_and(|v| v.core_compliant && v.extensions_valid)
    }
}

#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Parse and validate a raw WebAssembly binary for SEP-50 `contractspecv0` conformance.
#[must_use]
pub fn inspect_wasm_interface(wasm_bytes: &[u8]) -> WasmInterfaceInspection {
    let sha256 = sha256_hex(wasm_bytes);
    let byte_size = wasm_bytes.len();

    let wasm_error = Validator::new()
        .validate_all(wasm_bytes)
        .err()
        .map(|e| e.to_string());
    let wasm_valid = wasm_error.is_none();

    let mut has_env_meta = false;
    let mut spec_bytes: Vec<u8> = Vec::new();
    let mut exported_functions = Vec::new();
    let mut parse_err: Option<String> = None;

    for payload in Parser::new(0).parse_all(wasm_bytes) {
        match payload {
            Ok(Payload::CustomSection(reader)) => match reader.name() {
                "contractenvmetav0" => has_env_meta = true,
                "contractspecv0" => spec_bytes.extend_from_slice(reader.data()),
                _ => {}
            },
            Ok(Payload::ExportSection(reader)) => {
                for exp in reader {
                    match exp {
                        Ok(export) => {
                            if export.kind == ExternalKind::Func {
                                exported_functions.push(export.name.to_string());
                            }
                        }
                        Err(e) => {
                            parse_err.get_or_insert_with(|| e.to_string());
                        }
                    }
                }
            }
            Ok(_) => {}
            Err(e) => {
                parse_err.get_or_insert_with(|| e.to_string());
                break;
            }
        }
    }

    let has_contract_spec = !spec_bytes.is_empty();
    let mut spec_decode_error = None;
    let validation = if has_contract_spec {
        match parse_contractspec_bytes(&spec_bytes) {
            Ok(entries) => Some(validate_spec_entries(&entries, Some(&exported_functions))),
            Err(err) => {
                spec_decode_error = Some(err.to_string());
                None
            }
        }
    } else {
        None
    };

    let (footprint, footprint_error) = if wasm_valid && parse_err.is_none() {
        match crate::wasm_probe::analyze_validated_wasm(wasm_bytes) {
            Ok(value) => (Some(value), None),
            Err(error) => (None, Some(error)),
        }
    } else {
        (None, None)
    };
    WasmInterfaceInspection {
        byte_size,
        sha256,
        wasm_valid: wasm_valid && parse_err.is_none() && footprint_error.is_none(),
        wasm_error: wasm_error.or(parse_err).or_else(|| footprint_error.clone()),
        has_env_meta,
        has_contract_spec,
        spec_decode_error,
        exported_functions,
        validation,
        footprint,
        footprint_error,
    }
}
