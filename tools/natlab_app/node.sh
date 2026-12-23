#!/bin/bash
# The harness starts this in place of ciris-server: the same program inside the
# node's own network namespace, with the canonical at its public address.
REAL=${LAB_REAL:-/lab/ciris-server}
if [ "$1" != "--home" ]; then exec $REAL "$@"; fi
case "$2" in */canonical/*) NS=inet; [ -n "$LAB_REAL_CANON" ] && REAL=$LAB_REAL_CANON;; */alice/*) NS=hA; [ -n "$LAB_REAL_A" ] && REAL=$LAB_REAL_A;; */bob/*) NS=hB; [ -n "$LAB_REAL_B" ] && REAL=$LAB_REAL_B;; *) exec $REAL "$@";; esac
A=(); prev=
for x in "$@"; do
  case "$prev" in
    --listen) P=${x##*:}; x="0.0.0.0:$P";;
    --bootstrap) x=${x//127.0.0.1:/203.0.113.10:};;
  esac
  A+=("$x"); prev=$x; [ "$x" = "--listen" ] && prev=--listen; [ "$x" = "--bootstrap" ] && prev=--bootstrap
done
python3 /lab/proxy.py $NS $((P+1)) >/dev/null 2>&1 &
[ "$NS" = "$LAB_FD_NS" ] && ulimit -S -n $LAB_FD
exec ip netns exec $NS $REAL "${A[@]}"
