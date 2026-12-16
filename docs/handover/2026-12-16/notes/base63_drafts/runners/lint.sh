#!/bin/bash
# lint.sh <log>: the clippy and doc lanes of gate_build.sh, then the source checks.
cd ~/edge-wt-1131
G=<scratch>/takeover/gn.sh; L=<scratch>/base63/$1
F='transport-reticulum mesh-harness test-anchor'; : > $L
lane(){ n="$1"; shift; echo "=== $n" >> $L; "$@" >> $L 2>&1; echo "$n exit=$?" | tee -a $L; }
lane fmt cargo fmt --all --check
lane citations python3 -I tools/log_citations.py check
lane tokens python3 -I tools/token_list.py check
lane clippy-default $G clippy 8 clippy --all-targets -- -D warnings
[ "${ONE:-0}" = 1 ] && exit 0; lane clippy-reticulum $G clippy 8 clippy --all-targets --features transport-reticulum -- -D warnings
grep -q '^rooms-mls' Cargo.toml && M=' rooms-mls' || M=''
lane "clippy-three$M" $G clippy 8 clippy --all-targets --features "$F$M" -- -D warnings
export RUSTDOCFLAGS='-D warnings'
[ "${DOC:-1}" = 1 ] && lane doc $G doc 8 doc --no-deps --features "$F"
[ "${DOC:-1}" = 1 ] && [ -n "$M" ] && lane doc-mls $G doc 8 doc --no-deps --features "$F$M"
grep -E "^error|^warning: unused|never true" $L | head -20
