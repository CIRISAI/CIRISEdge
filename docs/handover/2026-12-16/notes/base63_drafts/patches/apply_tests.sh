# apply_tests.sh: the test files and module lines, for a tree with or without the fix
set -e
S=<scratch>/base63/s4; W=~/edge-wt-1131
python3 $S/holders_patch.py $W/src/store_port/persist/live_holders.rs
cp $S/live_two_devices.rs $W/src/store_port/persist/live_two_devices.rs
cp $S/receipt_tests.rs $W/src/mesh/wire/blob/receipt_tests.rs
python3 $S/tests_patch.py $W/src/mesh/wire/blob/tests.rs
python3 - <<'P'
W='~/edge-wt-1131/'
p=W+'src/store_port/persist.rs';s=open(p).read()
a='mod live_holders;\n'; assert s.count(a)==1
s=s.replace(a,'mod live_holders;\n#[cfg(test)]\npub(crate) mod live_two_devices;\n')
open(p,'w').write(s)
p=W+'src/mesh/wire/blob/tests.rs';s=open(p).read()
i=s.index('\nuse '); s=s[:i]+'\nmod receipt_tests;\n'+s[i:]
open(p,'w').write(s)
P
