"""app.py <kind A> <kind B> <scenario>: the whole app, each person behind their
own NAT (`cone`: easy, `sym`: a fresh random port per destination, `near`: the
same within a few hundred ports). Runs inside
the container `lab.sh` starts; the NATs are leviculum's scripts/natlab/nat_type.py,
the scenario is CIRISHarness's."""
import os, subprocess, sys
sys.path.insert(0, "/lab"); import nat_type
a, b, scen = sys.argv[1:4]
nat_type.setup(a, b)
if os.environ.get("LAB_RATION"):  # a carrier that lets one customer hold this many UDP mappings
    n = os.environ["LAB_RATION"]
    nat_type.nsx("rB", f"iptables -I FORWARD -o wanB -p udp -m conntrack --ctstate NEW -m connlimit --connlimit-above {n} --connlimit-mask 32 --connlimit-saddr -j DROP")
env = {**os.environ, "PYTHONPATH": "/lab/hsrc", "HOME": "/out", "CIRIS_HARNESS_TIMES": "1"}
r = subprocess.run([sys.executable, "-m", "ciris_harness", "server", scen, "--binary", "/lab/node.sh", "--work", "/out/run", "--rust-log", "info,direct_link_diag=info,ciris_edge::mesh::direct=debug,ciris_edge::mesh::wire::direct=debug"], env=env)
nat_type.teardown(); sys.exit(r.returncode)
