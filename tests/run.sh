#!/bin/sh
# Everything that must pass before a change is done. Runs in the dev container.
set -e
cargo fmt --all --check
cargo clippy --workspace --all-targets --quiet -- -D warnings
cargo test --workspace --quiet
cargo deny check --hide-inclusion-graph
cargo build --release --workspace --quiet
python3 tests/attack.py
OUTWEIR_LSM=off python3 tests/attack.py
