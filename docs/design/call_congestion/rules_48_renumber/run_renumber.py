"""TLC over Renumber.tla: which of the two rules of #1235 is needed for what.

Run: python3 -I run_renumber.py <tla2tools.jar>
"""

import pathlib
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
JAR = sys.argv[1]

# (carry, ask again, other losses) -> is whoever talks heard?
WANT = {
    (False, False, 0): False,  # up to 47.7.1: one change is enough
    (True, False, 0): True,  # renaming cures the change of the room
    (True, False, 1): False,  # and nothing else that loses a subscription
    (False, True, 1): True,  # asking again cures both, after a silence
    (True, True, 1): True,  # what 47.8.0 does
}


def run(carry, resay, forget):
    names = {True: "TRUE", False: "FALSE"}
    cfg = f"""SPECIFICATION Spec
CONSTANTS
  Carry = {names[carry]}
  Resay = {names[resay]}
  MaxChange = 2
  MaxForget = {forget}
  MaxLoss = 1
PROPERTY Heard
"""
    if carry:
        cfg += "PROPERTY Unbroken\n"
    with tempfile.TemporaryDirectory() as d:
        d = pathlib.Path(d)
        (d / "Renumber.tla").write_text((HERE / "Renumber.tla").read_text())
        (d / "Renumber.cfg").write_text(cfg)
        r = subprocess.run(
            ["java", "-Xmx2g", "-cp", JAR, "tlc2.TLC", "-workers", "2", "-deadlock", "Renumber"],
            cwd=d,
            capture_output=True,
            text=True,
            check=False,
        )
    ok = "No error has been found" in r.stdout
    broken = "Temporal properties were violated" in r.stdout
    if ok == broken:
        sys.exit(r.stdout + r.stderr)
    states = [ln for ln in r.stdout.splitlines() if "distinct states found" in ln]
    return ok, states[-1] if states else ""


bad = 0
for key, want in WANT.items():
    got, states = run(*key)
    mark = "as expected" if got == want else "NOT AS EXPECTED"
    bad += got != want
    print(f"carry={key[0]!s:5} ask_again={key[1]!s:5} other_losses={key[2]}: heard={got!s:5} {mark}  {states}")
sys.exit(1 if bad else 0)
