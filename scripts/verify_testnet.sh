#!/usr/bin/env bash
# Verifies SEP-50 behaviour on Stellar Testnet.
#
#   verify_testnet.sh                 deploy the reference contract and verify it live
#   verify_testnet.sh --fixture FILE  validate a recorded, sanitized RPC sample offline
#
# Environment (live mode):
#   SEP50_TESTNET_RPC       RPC endpoint (default https://soroban-testnet.stellar.org)
#   SEP50_TESTNET_CONTRACT  verify an existing contract instead of deploying one
#   SEP50_TESTNET_SOURCE    funded stellar-cli identity (default: a generated, friendbot-funded one)
#   STELLAR_BIN             stellar executable (default: stellar)
set -euo pipefail

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
passphrase="Test SDF Network ; September 2015"
rpc_url="${SEP50_TESTNET_RPC:-https://soroban-testnet.stellar.org}"
stellar_bin="${STELLAR_BIN:-stellar}"
required_reads=(name symbol balance owner_of royalty_info)

fail() { echo "verify_testnet: $*" >&2; exit 1; }
need() { command -v "$1" >/dev/null 2>&1 || fail "missing required tool: $1"; }

rpc_call() {
    local method=$1 params=${2:-null}
    curl --silent --show-error --fail --max-time 30 \
        -H 'Content-Type: application/json' \
        -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$method\",\"params\":$params}" \
        "$rpc_url"
}

# check_health JSON: node must report healthy with a sane ledger window.
check_health() {
    jq -e '.result.status == "healthy"
           and (.result.latestLedger | type == "number")
           and .result.latestLedger >= .result.oldestLedger' <<<"$1" >/dev/null \
        || fail "RPC node is not healthy"
}

# check_network JSON: must be Testnet, never a public-network endpoint.
check_network() {
    local seen
    seen=$(jq -r '.result.passphrase // empty' <<<"$1")
    [[ $seen == "$passphrase" ]] || fail "unexpected network passphrase: '$seen'"
}

check_ledger() {
    jq -e '(.result.sequence | type == "number") and .result.sequence > 0' <<<"$1" >/dev/null \
        || fail "latest ledger response has no positive sequence"
}

# check_reads JSON: every required read-only call must have a recorded result.
check_reads() {
    local key
    for key in "${required_reads[@]}"; do
        jq -e --arg k "$key" '.[$k] | type == "string" and length > 0' <<<"$1" >/dev/null \
            || fail "missing read result: $key"
    done
}

# Recorded samples are committed to the repository, so refuse anything that looks like a secret.
reject_secrets() {
    if grep -Eq '\bS[A-Z2-7]{55}\b|secret|seed phrase|mnemonic' "$1"; then
        fail "fixture contains secret-looking material: $1"
    fi
}

verify_fixture() {
    local file=$1
    [[ -f $file ]] || fail "fixture not found: $file"
    reject_secrets "$file"
    jq -e . "$file" >/dev/null || fail "fixture is not valid JSON"
    check_health "$(jq -c .health "$file")"
    check_network "$(jq -c .network "$file")"
    check_ledger "$(jq -c .latest_ledger "$file")"
    check_reads "$(jq -c .reads "$file")"
    echo "fixture OK: $file"
}

invoke_read() {
    "$stellar_bin" contract invoke --id "$contract" --source-account "$source" \
        --network testnet --send=no -- "$@"
}

# Protocol 30 contracts embed metadata that older stellar-cli releases cannot parse.
require_cli_30() {
    local major
    major=$("$stellar_bin" --version | sed -n '1s/^stellar \([0-9]*\)\..*/\1/p')
    [[ -n $major && $major -ge 30 ]] || fail "stellar-cli >= 30 is required (found: $("$stellar_bin" --version | head -n1))"
}

verify_live() {
    need curl; need jq; need "$stellar_bin"
    check_health "$(rpc_call getHealth)"
    check_network "$(rpc_call getNetwork)"
    check_ledger "$(rpc_call getLatestLedger)"

    require_cli_30
    source="${SEP50_TESTNET_SOURCE:-}"
    if [[ -z $source ]]; then
        source="sepcheck50-verify-$$"
        "$stellar_bin" keys generate "$source" --network testnet --fund >/dev/null
    fi
    owner=$("$stellar_bin" keys address "$source")

    contract="${SEP50_TESTNET_CONTRACT:-}"
    if [[ -z $contract ]]; then
        local build="$root/target/testnet-build"
        (cd "$root" && CARGO_TARGET_DIR="$build" "$stellar_bin" contract build \
            --package ref-sep50 --optimize=false >&2)
        contract=$("$stellar_bin" contract deploy \
            --wasm "$build/wasm32v1-none/release/ref_sep50.wasm" \
            --source-account "$source" --network testnet -- \
            --uri "https://sep50.stellar.example/meta/" --name "SEP-50 Conformance Suite" \
            --symbol SEP50 --admin "$owner")
        "$stellar_bin" contract invoke --id "$contract" --source-account "$source" \
            --network testnet -- mint --to "$owner" >/dev/null
    fi
    echo "contract: $contract"

    local reads
    reads=$(jq -n \
        --arg name "$(invoke_read name)" --arg symbol "$(invoke_read symbol)" \
        --arg balance "$(invoke_read balance --account "$owner")" \
        --arg owner_of "$(invoke_read owner_of --token_id 0)" \
        --arg royalty_info "$(invoke_read royalty_info --token_id 0 --sale_price 10000)" \
        '$ARGS.named')
    check_reads "$reads"
    [[ $(jq -r .owner_of <<<"$reads") == "\"$owner\"" ]] || fail "owner_of(0) is not the minter"

    # Authorization: a transfer signed by an unrelated identity must be rejected.
    local intruder="sepcheck50-intruder-$$"
    "$stellar_bin" keys generate "$intruder" --network testnet --fund >/dev/null
    if "$stellar_bin" contract invoke --id "$contract" --source-account "$intruder" \
        --network testnet -- transfer --from "$owner" \
        --to "$("$stellar_bin" keys address "$intruder")" --token_id 0 >/dev/null 2>&1; then
        fail "unauthorized transfer unexpectedly succeeded"
    fi
    echo "testnet verification OK"
}

case "${1:-}" in
    --fixture) verify_fixture "${2:?usage: $0 --fixture FILE}" ;;
    "") verify_live ;;
    *) fail "usage: $0 [--fixture FILE]" ;;
esac
