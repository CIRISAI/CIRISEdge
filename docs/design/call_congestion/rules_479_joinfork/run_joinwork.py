"""TLC over JoinWork.tla: one Commit for a joiner where making it takes time
(CIRISEdge#1245).

Run: python3 -I run_joinwork.py <tla2tools.jar> [rule ...]
"""

import pathlib
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
JAR = sys.argv[1]
RULES = sys.argv[2:] or ("turn4", "look", "claim")
INV = ("NoFork", "LetInInTime")


def run(rule, work, hello, late, go, inv):
    cfg = f"""SPECIFICATION Spec
CONSTANTS
  Rule = "{rule}"
  WorkMax = {work}
  HelloMax = {hello}
  LateMax = {late}
  MayGo = {"TRUE" if go else "FALSE"}
INVARIANT {inv}
"""
    with tempfile.TemporaryDirectory() as d:
        d = pathlib.Path(d)
        (d / "JoinWork.tla").write_text((HERE / "JoinWork.tla").read_text())
        (d / "JoinWork.cfg").write_text(cfg)
        r = subprocess.run(
            ["java", "-Xmx2g", "-cp", JAR, "tlc2.TLC", "-workers", "2", "-deadlock", "JoinWork"],
            cwd=d,
            capture_output=True,
            text=True,
            check=False,
        )
    ok = "No error has been found" in r.stdout
    broken = f"Invariant {inv} is violated" in r.stdout
    if ok == broken:
        sys.exit(r.stdout + r.stderr)
    return ok


print(f"{'rule':7}{'work':>5}{'hello':>6}{'late':>5}  {'1 goes':8}" + "".join(f"{i:13}" for i in INV))
for rule in RULES:
    for work, hello, late, go in (
        (3, 1, 1, False),
        (6, 1, 1, False),
        (6, 1, 3, False),
        (6, 1, 5, False),
        (6, 1, 1, True),
        (6, 2, 1, False),
    ):
        got = ["holds" if run(rule, work, hello, late, go, i) else "BROKEN" for i in INV]
        print(
            f"{rule:7}{work:>5}{hello:>6}{late:>5}  {'yes' if go else 'no':8}"
            + "".join(f"{g:13}" for g in got),
            flush=True,
        )
