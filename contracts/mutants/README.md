# SEP-50 fault fixtures

This private workspace package compiles the reference contract source with one
fault enabled at a time. Its features are separate from the reference package,
so the normal reference build has no enabled faults.

| Feature | Injected fault | Expected failing rules |
| --- | --- | --- |
| `auth-bypass` | Direct transfer omits sender authorization | `SEP50-TRANSFER-01` |
| `missing-event` | Both transfer paths omit the transfer event | `SEP50-TRANSFER-01`, `SEP50-TRANSFER-FROM-01` |
| `royalty-overflow` | Multiplication wraps before division | `SEP50-ROYALTY-02` |
| `burn-bug` | Burn leaves the token's owner in storage | `SEP50-BURN-01`, `SEP50-BURN-02`, `SEP50-ENUM-01` |

Run the compiled fixture and batch CLI checks from the workspace root:

```sh
cargo test --test host_runner compiled_mutants_fail_only_the_expected_behavioral_rules
```

To retain the artifacts for manual inspection, build each variant separately:

```sh
mkdir -p target/fixtures
cargo build --locked -p ref-sep50 --target wasm32v1-none --release
cp target/wasm32v1-none/release/ref_sep50.wasm target/fixtures/reference.wasm
for fault in auth-bypass missing-event royalty-overflow burn-bug; do
    cargo build --locked -p mutant-sep50 --target wasm32v1-none --release --features "$fault" || exit 1
    cp target/wasm32v1-none/release/mutant_sep50.wasm "target/fixtures/$fault.wasm" || exit 1
done
cargo run -p sepcheck50 -- run --wasm target/fixtures --format json
```

The batch exits with status 1 and reports one compliant contract and four
non-compliant contracts. Each mutant must pass static interface inspection and
fail only its listed behavioral rules.
