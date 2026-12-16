#!/bin/bash
# Run the base test binary under gdb (a traced child is allowed under yama 1);
# if the chunked test has no result after LIMIT seconds, interrupt the
# inferior so gdb dumps every thread's stack.
S=<scratch>
LOG=$S/c1125_gdb_out.log
LIMIT=900
: > $LOG
taskset -c 0-7 gdb -q -batch \
  -ex "set pagination off" -ex "set print thread-events off" \
  -ex "handle SIGPIPE nostop noprint pass" -ex "handle SIGUSR1 nostop noprint pass" \
  -ex run -ex "thread apply all bt 40" -ex kill \
  --args ~/edge-wt-1131/edge_test_bin --test-threads=32 store_port::persist mesh::wire::blob blob:: >> $LOG 2>&1 &
G=$!
T0=$(date +%s)
while kill -0 $G 2>/dev/null; do
  sleep 10
  if grep -q "a_chunked_file_of_several_mib_moves_between_two_real_stores_from_a_restarted_holder \.\.\. " $LOG; then
    echo "chunked test reported a result; letting the run finish"; wait $G; exit 0
  fi
  if [ $(( $(date +%s) - T0 )) -ge $LIMIT ]; then
    I=$(pgrep -P $G -x edge_test_bin | head -1)
    echo "no result after ${LIMIT}s; interrupting inferior $I"
    [ -n "$I" ] && kill -INT $I
    wait $G; exit 0
  fi
done
