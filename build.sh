#!/usr/bin/env bash
# Build the WASM engine and stage it (plus rules) into worker/
set -euo pipefail
cd "$(dirname "$0")"

export PATH="$HOME/.cargo/bin:$PATH"
cargo build --release --target wasm32-unknown-unknown --manifest-path engine/Cargo.toml
cp engine/target/wasm32-unknown-unknown/release/policy_engine.wasm worker/engine.wasm
cp benchmark/rules.txt worker/rules.txt
echo "staged: worker/engine.wasm ($(stat -c%s worker/engine.wasm) bytes), worker/rules.txt"
