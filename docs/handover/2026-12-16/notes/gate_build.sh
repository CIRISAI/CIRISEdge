#!/bin/sh
# Edge 47 release gate, part 1: everything that compiles. Declare peak 8.
# Run from the integration worktree. Leaves this tree's own test binary at $1/edge_test_bin
# for part 2 (gate_loops.sh), which only runs that binary and is declared at peak 1.
F='transport-reticulum mesh-harness test-anchor'
t(){ grep -E 'Compiling ciris-edge|Checking ciris-edge|Finished|test result|FAILED|panicked|never true|^error|warning: unused' | tail -12; }
echo '=== TEST run2'; touch src/lib.rs; timeout 1800 cargo test --lib --features "$F" 2>&1 | t
echo '=== TEST rooms-mls'; touch src/lib.rs; timeout 1800 cargo test --lib --features "$F rooms-mls" 2>&1 | t
echo '=== CLIPPY default'; touch src/lib.rs; cargo clippy --all-targets -- -D warnings 2>&1 | t
echo '=== CLIPPY reticulum'; touch src/lib.rs; cargo clippy --all-targets --features transport-reticulum -- -D warnings 2>&1 | t
echo '=== CLIPPY three+mls'; touch src/lib.rs; cargo clippy --all-targets --features "$F rooms-mls" -- -D warnings 2>&1 | t
echo '=== DOC'; RUSTDOCFLAGS='-D warnings' cargo doc --no-deps --features "$F" 2>&1 | t
echo '=== DOC rooms-mls'; RUSTDOCFLAGS='-D warnings' cargo doc --no-deps --features "$F rooms-mls" 2>&1 | t
echo '=== CITATIONS'; python3 -I tools/log_citations.py check; echo cit_exit=$?; python3 -I tools/token_list.py check; echo tok_exit=$?
echo '=== ANDROID'; cargo ndk -t arm64-v8a -t x86_64 --platform 24 build --lib --features transport-reticulum 2>&1 | t
echo '=== TEST BINARY'; touch src/lib.rs
BIN=$(timeout 1500 cargo test --lib --features "$F" --no-run --message-format=json 2>/dev/null | python3 -I -c '
import sys, json
for line in sys.stdin:
    try: m = json.loads(line)
    except Exception: continue
    if m.get("reason") == "compiler-artifact" and m.get("executable") and m.get("target", {}).get("name") == "ciris_edge":
        print(m["executable"])
' | tail -1)
cp "$BIN" "$1/edge_test_bin" && echo "BIN=$(basename "$BIN") head=$(git rev-parse --short HEAD)" | tee "$1/edge_test_bin.from"
echo '=== BUILD PART DONE'
