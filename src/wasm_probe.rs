//! Static WebAssembly module footprint and import/export inventory.
//!
//! The measurements describe declared binary resources and section payloads.
//! Ledger storage keys, dynamic fees and execution costs require an invocation.

use serde::{Deserialize, Serialize};
use soroban_sdk::xdr::{Limits, ReadXdr, ScEnvMetaEntry};
use wasmparser::{
    Encoding, ExternalKind, MemoryType, Parser, Payload, TableType, TypeRef, Validator,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WasmExternalKind {
    Function,
    Table,
    Memory,
    Global,
    Tag,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmImport {
    pub module: String,
    pub name: String,
    pub kind: WasmExternalKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmExport {
    pub name: String,
    pub kind: WasmExternalKind,
    pub index: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmSection {
    pub id: u8,
    pub payload_bytes: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmCustomSection {
    pub name: String,
    pub data_bytes: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmMemory {
    pub imported: bool,
    pub initial_pages: u64,
    pub maximum_pages: Option<u64>,
    pub page_size_log2: u32,
    pub memory64: bool,
    pub shared: bool,
}

impl WasmMemory {
    fn new(ty: MemoryType, imported: bool) -> Self {
        Self {
            imported,
            initial_pages: ty.initial,
            maximum_pages: ty.maximum,
            page_size_log2: ty.page_size_log2.unwrap_or(16),
            memory64: ty.memory64,
            shared: ty.shared,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmTable {
    pub imported: bool,
    pub initial_elements: u64,
    pub maximum_elements: Option<u64>,
    pub table64: bool,
    pub shared: bool,
}

impl WasmTable {
    fn new(ty: TableType, imported: bool) -> Self {
        Self {
            imported,
            initial_elements: ty.initial,
            maximum_elements: ty.maximum,
            table64: ty.table64,
            shared: ty.shared,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmProtocol {
    pub protocol: u32,
    pub pre_release: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmFootprint {
    pub imports: Vec<WasmImport>,
    pub exports: Vec<WasmExport>,
    pub sections: Vec<WasmSection>,
    pub custom_sections: Vec<WasmCustomSection>,
    pub memories: Vec<WasmMemory>,
    pub tables: Vec<WasmTable>,
    pub defined_functions: u32,
    pub function_body_bytes: usize,
    pub data_segments: u32,
    pub data_bytes: usize,
    pub protocol: Option<WasmProtocol>,
    pub protocol_error: Option<String>,
}

/// Validate and inventory a core WebAssembly module.
pub fn analyze_wasm(bytes: &[u8]) -> Result<WasmFootprint, String> {
    Validator::new()
        .validate_all(bytes)
        .map_err(|e| e.to_string())?;
    analyze_validated_wasm(bytes)
}

pub(crate) fn analyze_validated_wasm(bytes: &[u8]) -> Result<WasmFootprint, String> {
    let mut result = WasmFootprint::default();
    let mut env_meta_seen = false;
    for item in Parser::new(0).parse_all(bytes) {
        let payload = item.map_err(|e| e.to_string())?;
        if let Some((id, range)) = payload.as_section() {
            result.sections.push(WasmSection {
                id,
                payload_bytes: range.len(),
            });
        }
        match payload {
            Payload::Version {
                encoding: Encoding::Component,
                ..
            } => return Err("expected a core WebAssembly module".into()),
            Payload::ImportSection(reader) => {
                for item in reader {
                    let import = item.map_err(|e| e.to_string())?;
                    let kind = match import.ty {
                        TypeRef::Func(_) => WasmExternalKind::Function,
                        TypeRef::Table(ty) => {
                            result.tables.push(WasmTable::new(ty, true));
                            WasmExternalKind::Table
                        }
                        TypeRef::Memory(ty) => {
                            result.memories.push(WasmMemory::new(ty, true));
                            WasmExternalKind::Memory
                        }
                        TypeRef::Global(_) => WasmExternalKind::Global,
                        TypeRef::Tag(_) => WasmExternalKind::Tag,
                    };
                    result.imports.push(WasmImport {
                        module: import.module.into(),
                        name: import.name.into(),
                        kind,
                    });
                }
            }
            Payload::ExportSection(reader) => {
                for item in reader {
                    let export = item.map_err(|e| e.to_string())?;
                    let kind = match export.kind {
                        ExternalKind::Func => WasmExternalKind::Function,
                        ExternalKind::Table => WasmExternalKind::Table,
                        ExternalKind::Memory => WasmExternalKind::Memory,
                        ExternalKind::Global => WasmExternalKind::Global,
                        ExternalKind::Tag => WasmExternalKind::Tag,
                    };
                    result.exports.push(WasmExport {
                        name: export.name.into(),
                        kind,
                        index: export.index,
                    });
                }
            }
            Payload::MemorySection(reader) => {
                for memory in reader {
                    result
                        .memories
                        .push(WasmMemory::new(memory.map_err(|e| e.to_string())?, false));
                }
            }
            Payload::TableSection(reader) => {
                for table in reader {
                    result
                        .tables
                        .push(WasmTable::new(table.map_err(|e| e.to_string())?.ty, false));
                }
            }
            Payload::CodeSectionStart { count, .. } => result.defined_functions = count,
            Payload::CodeSectionEntry(body) => result.function_body_bytes += body.range().len(),
            Payload::DataSection(reader) => {
                result.data_segments = reader.count();
                for data in reader {
                    result.data_bytes += data.map_err(|e| e.to_string())?.data.len();
                }
            }
            Payload::CustomSection(reader) => {
                result.custom_sections.push(WasmCustomSection {
                    name: reader.name().into(),
                    data_bytes: reader.data().len(),
                });
                if reader.name() == "contractenvmetav0" {
                    if env_meta_seen {
                        result.protocol = None;
                        result.protocol_error = Some("duplicate contractenvmetav0 section".into());
                        continue;
                    }
                    env_meta_seen = true;
                    match ScEnvMetaEntry::from_xdr(reader.data(), Limits { depth: 8, len: 12 }) {
                        Ok(ScEnvMetaEntry::ScEnvMetaKindInterfaceVersion(version)) => {
                            result.protocol = Some(WasmProtocol {
                                protocol: version.protocol,
                                pre_release: version.pre_release,
                            })
                        }
                        Err(e) => {
                            result.protocol_error = Some(format!("invalid contractenvmetav0: {e}"))
                        }
                    }
                }
            }
            _ => {}
        }
    }
    Ok(result)
}
