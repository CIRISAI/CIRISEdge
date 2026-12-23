#!/bin/bash
# lab.sh <ciris-server> <harness src> <nat_type.py> <out dir> <kind A> <kind B> [scenario]
# The whole app behind simulated NATs, on one computer: a throwaway container
# with no network of its own, the host's tools read-only. Needs docker, and
# iproute2, iptables and python3 with PyYAML on the host. Settings, by environment:
#   LAB_REAL_A, LAB_REAL_B  another program for one person (a path under /lab)
#   LAB_FD_NS=hB LAB_FD=256 open files the hard side may have
#   LAB_RATION=64           UDP mappings the hard side's carrier allows at once
#   LAB_CPUS=2 LAB_MEMORY=2g  what the whole lab may use
set -eu
here=$(cd "$(dirname "$0")" && pwd); lab=$(mktemp -d); trap 'rm -rf "$lab"' EXIT
cp "$here"/{app.py,proxy.py,node.sh,run.sh} "$lab"/; cp "$1" "$lab/ciris-server"; cp -r "$2" "$lab/hsrc"; cp "$3" "$lab/nat_type.py"
mkdir -p "$4"; out=$(cd "$4" && pwd)
docker run --rm --name "natlab-app-$$" -e LAB_FD_NS -e LAB_FD -e LAB_RATION -e LAB_REAL_A -e LAB_REAL_B --network none \
  --cap-add NET_ADMIN --cap-add SYS_ADMIN --security-opt apparmor=unconfined --cpus "${LAB_CPUS:-2}" --memory "${LAB_MEMORY:-2g}" \
  -v /usr:/usr:ro -v /etc/alternatives:/etc/alternatives:ro -v "$lab":/lab:ro -v "$out":/out \
  python:3.13-slim-trixie /lab/run.sh python3 /lab/app.py "$5" "$6" "${7:-direct_after_accept}"
