#!/usr/bin/env bash
# Build libvelvet_wasmhost.a and put it where the Blood package links it from.
# A Blood manifest only takes library directories inside its own package.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
dest="$here/../../blood/velvet_native/wasm/vendor/lib"
cargo build --release --locked --manifest-path "$here/Cargo.toml" -p velvet-wasmhost
mkdir -p "$dest"
install -m 0644 "$here/target/release/libvelvet_wasmhost.a" "$dest/libvelvet_wasmhost.a"
