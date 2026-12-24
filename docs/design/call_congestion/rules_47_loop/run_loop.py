#!/usr/bin/env python3
"""Runs SessionLoop.tla: each order of the loop against each property.
Usage: python3 -I run_loop.py <tla2tools.jar>"""
import os, shutil, subprocess, sys, tempfile
here = os.path.dirname(os.path.abspath(__file__))
want = {}
for v in ("frames", "sends", "turns"):
    for flood in ("FALSE", "TRUE"):
        for p in ("AnswersLeave", "FramesRun", "TimersRun", "PagesRun"):
            # "sends": once the answer is there the peer stops asking, so the
            # timers run unless the peer has frames of its own without end.
            want[(v, flood, p)] = (v == "turns" or p == "FramesRun" or (v == "sends" and
                (p == "AnswersLeave" or (p == "TimersRun" and flood == "FALSE"))))
bad = 0
for (v, flood, p), holds in want.items():
    with tempfile.TemporaryDirectory() as d:
        shutil.copy(os.path.join(here, "SessionLoop.tla"), d)
        open(os.path.join(d, "SessionLoop.cfg"), "w").write(
            f'SPECIFICATION Spec\nCONSTANTS Variant="{v}" Flood={flood} CAP=3 OUT=3 RUN=2 PAGE=4\n'
            f"INVARIANT TypeOK\nPROPERTY {p}\nCHECK_DEADLOCK FALSE\n")
        r = subprocess.run(["java", "-Xmx1g", "-cp", sys.argv[1], "tlc2.TLC", "-workers", "1", "SessionLoop"], capture_output=True, text=True, cwd=d)
        ok = "No error has been found" in r.stdout
        broke = "Temporal properties were violated" in r.stdout
        if not ok and not broke:
            print(r.stdout[-1500:], r.stderr[-500:])
        same = ok == holds and (ok or broke)
        bad += not same
        print(f"{v:7} flood={flood:5} {p:13} {'holds' if ok else 'BROKEN' if broke else 'ERROR':7} {'' if same else 'NOT AS EXPECTED'}")
sys.exit(1 if bad else 0)
