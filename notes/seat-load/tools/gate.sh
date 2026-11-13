#!/bin/bash
# seat/load gate: each leg's rc in runs/gate/<leg>.rc, log in runs/gate/<leg>.log
R=/tmp/claude-1000/-home-emoore-CIRISEdge/5aada876-b698-4ddb-b67b-6f4aba443cf2/scratchpad/seat-load/runs/gate
mkdir -p $R; cd /home/emoore/CIRISEdge-611 || exit 9
G="/home/emoore/.local/bin/cargo_guard.sh nice -n 19 ionice -c3"
export CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=2
leg() { local n=$1; shift; avail=$(df --output=avail -BG / | tail -1 | tr -dc 0-9); if [ "$avail" -lt 15 ]; then echo LOWDISK > $R/$n.rc; return; fi; timeout 10800 "$@" > $R/$n.log 2>&1; echo $? > $R/$n.rc; }
git rev-parse HEAD > $R/head
leg fmt cargo fmt --all -- --check
leg tests $G cargo test --lib --features transport-reticulum -- seat_load a_duplicate_is_counted_apart_from_a_refusal a_fresh_nodes_first_round_applies_each_pushed_row_once replication::session:: replication::holdings_ replication::stale_route replication::cosign_1252 replication::coordinator:: replication::park_fresh_858 replication::typed_refusal_858 replication::gate_order_971 replication::scheduler:: replication::reply_lane observability:: telemetry::
RUSTFLAGS="-D warnings" leg clippy_mobile $G cargo clippy --lib --features "transport-reticulum pyo3-sqlite extension-module" -- -D warnings
RUSTFLAGS="-D warnings" leg clippy_wide $G cargo clippy --all-targets --features "transport-http transport-reticulum pyo3 ffi-uniffi" -- -D warnings
leg pyo3_snapshot $G cargo test --lib --features "transport-http transport-reticulum pyo3 ffi-uniffi" -- metrics_snapshot_projects_every_bundle_field metrics_snapshot_carries
leg guard $G cargo test --features "transport-http transport-reticulum pyo3 ffi-uniffi" --test kept_directory_current
echo done > $R/DONE
