"""TLC over JoinFork.tla: which rule lets one member, and only one, make the
Commit that adds a joiner (CIRISEdge#1245).

Run: python3 -I run_joinfork.py <tla2tools.jar>
"""

import pathlib
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
JAR = sys.argv[1]
ALL = ("NoFork", "LetInInTime", "AtOnce")
RULES = sys.argv[2:] or ("step2", "back3", "back8", "hear", "hear4", "turn4")

# (rule, the longest way of a Commit, of a hello, every pair linked, member 1 may go)
CASES = [
    (rule, row, hello, full, go)
    for rule in RULES
    for row, hello, full, go in (
        (6, 1, True, False),
        (11, 1, True, False),
        (6, 1, True, True),
        (6, 1, False, False),
        (6, 1, False, True),
        (11, 1, False, False),
        (6, 3, True, True),
        (6, 4, True, False),
    )
]


def run(rule, row, hello, full, go, inv):
    b = {True: "TRUE", False: "FALSE"}
    cfg = f"""SPECIFICATION Spec
CONSTANTS
  Rule = "{rule}"
  RowMax = {row}
  HelloMax = {hello}
  Full = {b[full]}
  MayGo = {b[go]}
INVARIANT {inv}
"""
    with tempfile.TemporaryDirectory() as d:
        d = pathlib.Path(d)
        (d / "JoinFork.tla").write_text((HERE / "JoinFork.tla").read_text())
        (d / "JoinFork.cfg").write_text(cfg)
        r = subprocess.run(
            ["java", "-Xmx2g", "-cp", JAR, "tlc2.TLC", "-workers", "2", "-deadlock", "JoinFork"],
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


print(f"{'rule':7}{'row':>4}{'hello':>6}  {'links':8}{'1 may go':10}" + "".join(f"{i:13}" for i in ALL))
for c in CASES:
    rule, row, hello, full, go = c
    got = ["holds" if run(*c, i) else "BROKEN" for i in ALL]
    print(
        f"{rule:7}{row:>4}{hello:>6}  {'all' if full else 'some':8}{'yes' if go else 'no':10}"
        + "".join(f"{g:13}" for g in got),
        flush=True,
    )
