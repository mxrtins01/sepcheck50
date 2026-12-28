#!/usr/bin/env bash
set -euo pipefail

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
revision=ddc327eb92d63709436da3a8455f641c2d5476c5
work="$root/target/oz-external"
mkdir -p "$work"
source_dir=$(mktemp -d "$work/source.XXXXXX")
trap 'rm -rf -- "$source_dir"' EXIT

git clone --quiet --depth 1 --branch v0.8.0 \
    https://github.com/OpenZeppelin/stellar-contracts.git "$source_dir"
[[ $(git -C "$source_dir" rev-parse HEAD) == "$revision" ]]

export RUSTUP_TOOLCHAIN="${RUSTUP_TOOLCHAIN:-1.95.0}"
export CARGO_TARGET_DIR="$work/build"
for example in nft-royalties nft-enumerable nft-sequential-minting nft-access-control nft-consecutive; do
    (cd "$source_dir" && "${STELLAR_BIN:-stellar}" contract build \
        --locked --package "$example-example" --optimize=false)
done
[[ -z $(git -C "$source_dir" status --porcelain) ]]

export SEP50_OZ_WASM_DIR="$CARGO_TARGET_DIR/wasm32v1-none/release"
unset CARGO_TARGET_DIR
cd "$root"
cargo test --locked --test oz_external -- --ignored --nocapture
