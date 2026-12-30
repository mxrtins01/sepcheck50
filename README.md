# sepcheck50

`sepcheck50` tests compiled Soroban non-fungible token (NFT) contracts (`wasm32v1-none`) against Stellar Ecosystem Proposal 50 ([SEP-50](https://github.com/stellar/stellar-protocol/blob/master/ecosystem/sep-0050.md)) on Protocol 30 (`soroban-sdk 30.0.0`).

It decodes each binary's `contractspecv0` External Data Representation (XDR) entries and detects optional `burnable`, `enumerable`, and `royalties` extensions. Then it runs the contract in an isolated Soroban host across up to 28 rules covering state changes, authorization, ledger expiry, events, and royalty math.

## Quickstart

Install Rust `1.95.0` with the `wasm32v1-none` target (`rustup target add wasm32v1-none`). Live Testnet and OpenZeppelin builds also need Stellar CLI `30.0.0` or newer (`30.1.0` tested).

Run the test suite, build the reference contract, and execute the conformance runner:

```bash
cargo test --locked
cargo build --locked --release --target wasm32v1-none -p ref-sep50
cargo run --locked -- run --wasm target/wasm32v1-none/release/ref_sep50.wasm
```

`ref_sep50.wasm` implements all four SEP-50 profiles and passes all 28 checks with exit code `0`.

## CLI usage

Install the binary from the workspace root with `cargo install --locked --path .`. Every subcommand supports `--format text` (default), `--format json`, or `--format markdown`.

```bash
# Run static and stateful host checks on a .wasm file or directory
sepcheck50 run --wasm path/to/contract.wasm --format markdown

# Check WASM exports, contractspecv0 signatures, and binary footprint without execution
sepcheck50 inspect --wasm path/to/contract.wasm --format json

# Print the SEP-50 function, event, error, and rule catalog
sepcheck50 spec --profile royalties --format text
```

The CLI exits `0` when all targets pass, `1` when any target fails an interface or behavioral check, and `2` on usage or file errors.

## Rust library usage

Call `Sep50HostRunner` or `inspect_wasm_interface` directly inside Cargo integration tests.

```rust
use sepcheck50::{inspect_wasm_interface, ConformanceVerdict, RunnerConfig, Sep50HostRunner};

let wasm = std::fs::read("target/wasm32v1-none/release/ref_sep50.wasm")?;
assert!(inspect_wasm_interface(&wasm).is_core_compliant());

let report = Sep50HostRunner::run_wasm_bytes(&wasm, "my-nft", None, &RunnerConfig::default());
assert_eq!(report.verdict, ConformanceVerdict::Compliant, "{}", report.to_text());
```

## Reference contract and fault fixtures

`contracts/ref-sep50` implements all 20 SEP-50 functions. `contracts/mutants` compiles the same source with one fault enabled per feature flag. Each mutant passes static interface inspection and fails only its targeted behavioral rules.

| Target | Verdict | Failing rules |
| --- | --- | --- |
| `ref-sep50` | `COMPLIANT` (28/28) | None |
| `mutant-sep50` (`auth-bypass`) | `NON_COMPLIANT` (27/28) | `SEP50-TRANSFER-01` |
| `mutant-sep50` (`missing-event`) | `NON_COMPLIANT` (26/28) | `SEP50-TRANSFER-01`, `SEP50-TRANSFER-FROM-01` |
| `mutant-sep50` (`royalty-overflow`) | `NON_COMPLIANT` (27/28) | `SEP50-ROYALTY-02` |
| `mutant-sep50` (`burn-bug`) | `NON_COMPLIANT` (25/28) | `SEP50-BURN-01`, `SEP50-BURN-02`, `SEP50-ENUM-01` |

See [contracts/mutants/README.md](contracts/mutants/README.md) and [docs/extension-probes.md](docs/extension-probes.md) for batch commands and probe details.

## External and Testnet verification

`scripts/verify_oz_examples.sh` clones `OpenZeppelin/stellar-contracts` at `v0.8.0` (`ddc327eb92d63709436da3a8455f641c2d5476c5`) and builds five unmodified NFT examples. Four examples (`nft_enumerable`, `nft_sequential_minting`, `nft_access_control`, `nft_consecutive`) pass every applicable check. The fifth (`nft_royalties`) fails `SEP50-ROYALTY-02` because `royalty_info` traps on `sale_price = i128::MAX`.

```bash
# Build and test the five pinned OpenZeppelin v0.8.0 NFT examples
bash scripts/verify_oz_examples.sh

# Validate the recorded Protocol 30 Testnet sample offline
bash scripts/verify_testnet.sh --fixture tests/data/testnet_rpc_sample.json

# Re-verify the deployed reference contract live on Stellar Testnet
SEP50_TESTNET_CONTRACT=CBLH6WBSMGS4QTTTZBTI3VM5NLFSWALR3ABE4QU3MAHVH2TBVQYL5LBI \
  bash scripts/verify_testnet.sh
```

`scripts/verify_testnet.sh` checks RPC health and Protocol 30 ledger responses, verifies five read calls against contract `CBLH6WBSMGS4QTTTZBTI3VM5NLFSWALR3ABE4QU3MAHVH2TBVQYL5LBI`, and confirms that an unrelated account in a separate keystore cannot transfer token `0`. The recorded output lives in [tests/data/testnet_rpc_sample.json](tests/data/testnet_rpc_sample.json).

## GitHub Action and scope

Gate pull requests on compiled `.wasm` files or directories with the composite action. When `format` is `markdown`, the report is written to `$GITHUB_STEP_SUMMARY` and exposed at `steps.<id>.outputs.report`.

```yaml
- uses: mxrtins01/sepcheck50@v0.1.0
  with:
    wasm: target/wasm32v1-none/release/my_nft.wasm
    format: markdown
```

`sepcheck50` drives constructors and mint functions that follow standard `contractspecv0` parameter names (`uri`, `name`, `symbol`, `admin` or `owner`, plus sequential, explicit-ID, or batch mint methods). Contracts that need multi-contract setup or external signers before minting require a custom Rust test wrapper around `Sep50HostRunner`.

Dual-licensed under [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT).
