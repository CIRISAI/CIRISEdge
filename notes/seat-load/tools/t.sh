#!/bin/bash
# usage: t.sh NAME FEATURES -- cargo test args...
# runs a filtered cargo test under the box lock; exit code to runs/NAME.rc
R=/tmp/claude-1000/-home-emoore-CIRISEdge/5aada876-b698-4ddb-b67b-6f4aba443cf2/scratchpad/seat-load/runs
name=$1; shift
cd /home/emoore/CIRISEdge-611 || exit 9
df -h / | tail -1 > $R/$name.df
CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=2 timeout 10800 /home/emoore/.local/bin/cargo_guard.sh nice -n 19 ionice -c3 cargo "$@" > $R/$name.log 2>&1
echo $? > $R/$name.rc
