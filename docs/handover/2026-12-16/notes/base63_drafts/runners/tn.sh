#!/bin/bash
# t.sh <log> <features> <filters...>
G=<scratch>/takeover/gn.sh
L=<scratch>/base63/$1; F="$2"; shift 2
touch ~/edge-wt-1131/src/lib.rs
$G test 8 test --lib --features "$F" -- --nocapture "$@" > "$L" 2>&1; echo "exit=$?" >> "$L"
grep -E "^error|^warning|^test |test result|panicked|exit=" "$L" | tail -80
