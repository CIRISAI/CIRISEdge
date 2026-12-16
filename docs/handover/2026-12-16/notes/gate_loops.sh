#!/bin/sh
# Edge 47 release gate, part 2: repeat runs of the test binary part 1 left. No compiling: declare peak 1.
# usage: gate_loops.sh <dir> [name:count[:core] ...]; core "0" pins to one core.
D=$1; shift
cat "$D/edge_test_bin.from"
[ $# -eq 0 ] && set -- node_a_store_whose_contact_code_verbs_are_unavailable:20 persist_adapter:10
for spec in "$@"; do
  name=${spec%%:*}; rest=${spec#*:}; count=${rest%%:*}; core=''
  case "$rest" in *:*) core=${rest#*:};; esac
  pass=0; fail=0
  for i in $(seq 1 "$count"); do
    if [ -n "$core" ]; then taskset -c "$core" timeout 600 "$D/edge_test_bin" "$name" --test-threads=1 > "$D/loop_run.out" 2>&1
    else timeout 600 "$D/edge_test_bin" "$name" > "$D/loop_run.out" 2>&1; fi
    if grep -Eq 'test result: ok\. [1-9][0-9]* passed' "$D/loop_run.out"; then pass=$((pass+1)); else fail=$((fail+1)); cp "$D/loop_run.out" "$D/loop_fail_${name}_$i.out"; fi
  done
  echo "=== LOOP $name x$count${core:+ core $core}: pass=$pass fail=$fail ($(grep -Eo '[0-9]+ passed' "$D/loop_run.out" | tail -1) per run)"
done
echo '=== LOOPS DONE'
