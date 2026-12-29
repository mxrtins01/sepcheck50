# Extension probes and WASM footprint

`sepcheck50 run --wasm CONTRACT.wasm` executes the applicable SEP-50 profiles in
an isolated Soroban host. Royalty probes compare exact basis-point floor rounding
at small prices, denominator boundaries and `i128::MAX`; mutator probes check
fallback, zero and full-rate overrides and rejected out-of-range rates. Enumerable
probes compare supply, global indices, owner indices and balances at mint,
transfer and burn checkpoints, including maximum invalid indices. Burn probes
check failed-call state preservation, destruction, balances and repeated burns.

`sepcheck50 inspect --wasm CONTRACT.wasm --format json` includes a `footprint`
object for valid core WebAssembly modules. It lists imports, exports and indices,
section payload sizes, function body bytes, initialized data bytes, declared
memory and table limits, and decoded Soroban environment metadata. The protocol
field identifies the declared interface version. Missing or malformed metadata
is separately visible. These static measurements describe the binary and its
declared resources. Transaction storage footprints and resource costs require
execution with actual arguments and ledger state.

`cargo test` compiles the reference and fault fixtures and exercises the host
runner. Generated royalty inputs are checked against a wide-integer oracle;
generated transfers and owner/delegated burns are checked against an independent
ownership model using the compiled reference WASM. The pinned external examples
can also be rechecked with `bash scripts/verify_oz_examples.sh`.
