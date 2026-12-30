# Changelog

All notable changes to `sepcheck50` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-30

### Added

- SEP-50 catalog (`sepcheck50::spec`) for Soroban Protocol 30 (`soroban-sdk 30.0.0`), defining 20 function signatures, 28 conformance rules, 9 event schemas, and 15 error codes (`200..=214`) across `core`, `burnable`, `enumerable`, and `royalties`.
- Static WebAssembly inspector (`inspect_wasm_interface` and `analyze_wasm`) checking `wasm32v1-none` exports alongside `contractspecv0` XDR entries, `contractenvmetav0` protocol tags, section sizes, and declared memory limits.
- Soroban host runner (`Sep50HostRunner`) executing single `.wasm` files and batch directories across ownership, approvals, ledger expiry, operator delegation, events, burns, enumeration bijection, and `i128::MAX` royalty bounds.
- CLI binary `sepcheck50` (`run`, `inspect`, `spec`) with `text`, `json`, and `markdown` formatters.
- Reference contract (`contracts/ref-sep50`) passing all 28 checks, paired with four fault-injected mutant builds (`contracts/mutants`) and wide-integer property tests.
- OpenZeppelin `stellar-contracts` `v0.8.0` verification script (`scripts/verify_oz_examples.sh`) testing five unmodified examples and catching the `i128::MAX` overflow trap in `nft_royalties` (`SEP50-ROYALTY-02`).
- Stellar Testnet verification script (`scripts/verify_testnet.sh`) with isolated keystores and recorded Protocol 30 sample (`tests/data/testnet_rpc_sample.json`) for contract `CBLH6WBSMGS4QTTTZBTI3VM5NLFSWALR3ABE4QU3MAHVH2TBVQYL5LBI`.
- Composite GitHub Action (`action.yml`) and CI workflow (`.github/workflows/ci.yml`).

[0.1.0]: https://github.com/mxrtins01/sepcheck50/releases/tag/v0.1.0
