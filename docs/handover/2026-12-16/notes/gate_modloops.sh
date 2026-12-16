#!/bin/sh
# Repeat runs by module path (the gate's loop script splits its specs on ':').
G=$1; shift
while [ $# -ge 2 ]; do
  name=$1; count=$2; core=$3; shift 3
  pass=0; fail=0
  for i in $(seq 1 "$count"); do
    if [ "$core" != "-" ]; then taskset -c "$core" timeout 600 "$G/edge_test_bin" "$name" --test-threads=1 > "$G/loop_run.out" 2>&1
    else timeout 600 "$G/edge_test_bin" "$name" > "$G/loop_run.out" 2>&1; fi
    if grep -Eq 'test result: ok\. [1-9][0-9]* passed' "$G/loop_run.out"; then pass=$((pass+1)); else fail=$((fail+1)); cp "$G/loop_run.out" "$G/loop_fail_mod_$i.out"; fi
  done
  echo "=== MODLOOP $name x$count core $core: pass=$pass fail=$fail ($(grep -Eo '[0-9]+ passed' "$G/loop_run.out" | tail -1) per run)"
done
echo '=== MODLOOPS DONE'
