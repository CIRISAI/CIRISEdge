cd <scratch>/base63
F="transport-reticulum mesh-harness test-anchor rooms-mls"
./tn.sh b4a.log "$F" voice_key_ blob::tests::receipt_tests --skip unopened_
grep -q "^error\[" b4a.log && exit 1
grep -q "error: could not compile" b4a.log && exit 1
./tn.sh b4b.log "$F" --test-threads=2 unopened_
