#!/usr/bin/env bash
# Verifies SEP-50 behaviour on Stellar Testnet.
#
#   verify_testnet.sh                 deploy the reference contract and verify it live
#   verify_testnet.sh --record FILE   run live verification and write a sanitized RPC sample
#   verify_testnet.sh --fixture FILE  validate a recorded, sanitized RPC sample offline
#
# Environment (live mode):
#   SEP50_TESTNET_RPC       RPC endpoint (default https://soroban-testnet.stellar.org)
#   SEP50_TESTNET_CONTRACT  verify an existing contract instead of deploying one
#   SEP50_TESTNET_SOURCE    funded stellar-cli identity (default: an ephemeral friendbot-funded one)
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
    local method=$1 id=${2:-1} params=${3:-null}
    curl --silent --show-error --fail --max-time 30 \
        -H 'Content-Type: application/json' \
        -d "{\"jsonrpc\":\"2.0\",\"id\":$id,\"method\":\"$method\",\"params\":$params}" \
        "$rpc_url"
}

# check_health JSON: node must report healthy with a sane ledger window.
check_health() {
    jq -e '.result.status == "healthy"
           and (.result.latestLedger | type == "number")
           and .result.latestLedger >= .result.oldestLedger' <<<"$1" >/dev/null \
        || fail "RPC node is not healthy"
}

# check_network JSON: must be Testnet on Soroban Protocol 30+.
check_network() {
    local seen
    seen=$(jq -r '.result.passphrase // empty' <<<"$1")
    [[ $seen == "$passphrase" ]] || fail "unexpected network passphrase: '$seen'"
    jq -e '(.result.protocolVersion | type == "number") and .result.protocolVersion >= 30' <<<"$1" >/dev/null \
        || fail "network protocolVersion must be >= 30"
}

# check_ledger JSON: positive sequence, Protocol 30+, and non-zero 64-hex ledger hash.
check_ledger() {
    jq -e '(.result.sequence | type == "number") and .result.sequence > 0' <<<"$1" >/dev/null \
        || fail "latest ledger response has no positive sequence"
    jq -e '(.result.protocolVersion | type == "number") and .result.protocolVersion >= 30' <<<"$1" >/dev/null \
        || fail "latest ledger protocolVersion must be >= 30"
    jq -e '(.result.id | type == "string")
           and (.result.id | test("^[0-9a-f]{64}$"))
           and (.result.id | test("^0+$") | not)' <<<"$1" >/dev/null \
        || fail "latest ledger id is missing or synthetic"
}

# check_contract_id STRING: valid non-placeholder Stellar contract strkey.
check_contract_id() {
    [[ $1 =~ ^C[A-Z2-7]{55}$ && ! $1 =~ ^CA+$ ]] \
        || fail "invalid or placeholder contract_id: '$1'"
}

# check_reads JSON: every required read-only call must have a non-synthetic result.
check_reads() {
    local key
    for key in "${required_reads[@]}"; do
        jq -e --arg k "$key" '.[$k] | type == "string" and length > 0' <<<"$1" >/dev/null \
            || fail "missing read result: $key"
    done
    jq -e '(.owner_of | test("^\"G[A-Z2-7]{55}\"$"))
           and (.owner_of | test("^\"GA+\"$") | not)' <<<"$1" >/dev/null \
        || fail "owner_of is not a real Stellar account address"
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
    check_contract_id "$(jq -r '.contract_id // empty' "$file")"
    check_health "$(jq -c .health "$file")"
    check_network "$(jq -c .network "$file")"
    check_ledger "$(jq -c .latest_ledger "$file")"
    check_reads "$(jq -c .reads "$file")"
    echo "fixture OK: $file"
}

invoke_read() {
    "$stellar_bin" contract invoke --id "$contract" --source-account "$source" \
        --network testnet --rpc-url "$rpc_url" --network-passphrase "$passphrase" \
        --send=no -- "$@"
}

# Protocol 30 contracts embed metadata that older stellar-cli releases cannot parse.
require_cli_30() {
    local major
    major=$("$stellar_bin" --version | sed -n '1s/^stellar \([0-9]*\)\..*/\1/p')
    [[ -n $major && $major -ge 30 ]] || fail "stellar-cli >= 30 is required (found: $("$stellar_bin" --version | head -n1))"
}

ephemeral_xdg=""
intruder_xdg=""
cleanup_ephemeral() {
    rm -rf -- ${ephemeral_xdg:+"$ephemeral_xdg"} ${intruder_xdg:+"$intruder_xdg"}
}

verify_live() {
    local record_file="${1:-}"
    need curl; need jq; need "$stellar_bin"

    local health_json network_json ledger_raw ledger_json
    health_json=$(rpc_call getHealth 1)
    network_json=$(rpc_call getNetwork 2)
    ledger_raw=$(rpc_call getLatestLedger 3)
    check_health "$health_json"
    check_network "$network_json"
    check_ledger "$ledger_raw"

    # Strip multi-hundred-KB XDR blobs while keeping the real ledger id, protocol, sequence, and closeTime.
    ledger_json=$(jq -c '{
        jsonrpc: .jsonrpc,
        id: .id,
        result: {
            id: .result.id,
            protocolVersion: .result.protocolVersion,
            sequence: .result.sequence,
            closeTime: .result.closeTime
        }
    }' <<<"$ledger_raw")

    export STELLAR_NO_CACHE=true
    mkdir -p "$root/target"
    ephemeral_xdg=$(mktemp -d "$root/target/testnet-xdg.XXXXXX")
    intruder_xdg=$(mktemp -d "$root/target/testnet-intruder.XXXXXX")
    trap cleanup_ephemeral EXIT
    for cfg_root in "$ephemeral_xdg" "$intruder_xdg"; do
        mkdir -p "$cfg_root/stellar"
        printf '[settings]\ndotenv_parent_resolution = false\n' >"$cfg_root/stellar/config.toml"
    done

    source="${SEP50_TESTNET_SOURCE:-}"
    if [[ -z $source ]]; then
        export XDG_CONFIG_HOME="$ephemeral_xdg"
    fi

    require_cli_30
    if [[ -z $source ]]; then
        source="sepcheck50-verify-$$"
        "$stellar_bin" keys generate "$source" --network testnet \
            --rpc-url "$rpc_url" --network-passphrase "$passphrase" --fund >/dev/null
    fi
    owner=$("$stellar_bin" keys address "$source")

    local deployed_fresh=0
    contract="${SEP50_TESTNET_CONTRACT:-}"
    if [[ -z $contract ]]; then
        deployed_fresh=1
        local build="$root/target/testnet-build"
        (cd "$root" && CARGO_TARGET_DIR="$build" "$stellar_bin" contract build \
            --package ref-sep50 --optimize=false >&2)
        contract=$("$stellar_bin" contract deploy \
            --wasm "$build/wasm32v1-none/release/ref_sep50.wasm" \
            --source-account "$source" --network testnet \
            --rpc-url "$rpc_url" --network-passphrase "$passphrase" -- \
            --uri "https://sep50.stellar.example/meta/" --name "SEP-50 Conformance Suite" \
            --symbol SEP50 --admin "$owner")
        "$stellar_bin" contract invoke --id "$contract" --source-account "$source" \
            --network testnet --rpc-url "$rpc_url" --network-passphrase "$passphrase" \
            -- mint --to "$owner" >/dev/null
    fi
    check_contract_id "$contract"
    echo "contract: $contract"

    local token_owner_raw token_owner
    token_owner_raw=$(invoke_read owner_of --token_id 0)
    if [[ $deployed_fresh -eq 1 ]]; then
        [[ $token_owner_raw == "\"$owner\"" ]] || fail "owner_of(0) is not the minter"
    fi
    token_owner=${token_owner_raw//\"/}

    local reads
    reads=$(jq -n \
        --arg name "$(invoke_read name)" --arg symbol "$(invoke_read symbol)" \
        --arg balance "$(invoke_read balance --account "$token_owner")" \
        --arg owner_of "$token_owner_raw" \
        --arg royalty_info "$(invoke_read royalty_info --token_id 0 --sale_price 10000)" \
        '$ARGS.named')
    check_reads "$reads"

    # Authorization: stellar-cli auto-signs auth entries for any key present in XDG_CONFIG_HOME,
    # so the intruder runs in a separate keystore that does not possess the owner's secret key.
    local intruder="sepcheck50-intruder-$$"
    XDG_CONFIG_HOME="$intruder_xdg" "$stellar_bin" keys generate "$intruder" --network testnet \
        --rpc-url "$rpc_url" --network-passphrase "$passphrase" --fund >/dev/null
    local intruder_addr
    intruder_addr=$(XDG_CONFIG_HOME="$intruder_xdg" "$stellar_bin" keys address "$intruder")
    if XDG_CONFIG_HOME="$intruder_xdg" "$stellar_bin" contract invoke --id "$contract" \
        --source-account "$intruder" --network testnet \
        --rpc-url "$rpc_url" --network-passphrase "$passphrase" \
        -- transfer --from "$token_owner" --to "$intruder_addr" --token_id 0 >/dev/null 2>&1; then
        fail "unauthorized transfer unexpectedly succeeded"
    fi
    [[ $(invoke_read owner_of --token_id 0) == "$token_owner_raw" ]] \
        || fail "owner_of(0) changed after rejected transfer"

    if [[ -n $record_file ]]; then
        jq -n \
            --arg contract_id "$contract" \
            --argjson health "$health_json" \
            --argjson network "$network_json" \
            --argjson latest_ledger "$ledger_json" \
            --argjson reads "$reads" \
            '{
                contract_id: $contract_id,
                health: $health,
                network: $network,
                latest_ledger: $latest_ledger,
                reads: $reads
            }' >"$record_file"
        verify_fixture "$record_file"
    fi
    echo "testnet verification OK"
}

case "${1:-}" in
    --fixture) [[ $# -eq 2 ]] || fail "usage: $0 [--fixture FILE | --record FILE]"; verify_fixture "$2" ;;
    --record)  [[ $# -eq 2 ]] || fail "usage: $0 [--fixture FILE | --record FILE]"; verify_live "$2" ;;
    "")        verify_live ;;
    *)         fail "usage: $0 [--fixture FILE | --record FILE]" ;;
esac
