"""TLC over SoundAlone.tla: who has no room for the picture keeps the sound
(CIRISEdge#1256).

Run: python3 -I run_soundalone.py <tla2tools.jar> [rule ...]
"""

import pathlib
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
JAR = sys.argv[1]
RULES = sys.argv[2:] or ("old", "late", "stall", "ask", "room")
PROPS = ("SoundForAll", "PictureWhereRoom", "Fits")
INVS = ("TypeOK", "NobodyForgotten")


def run(rule, changes, wait, name, kind):
    cfg = f"""SPECIFICATION Spec
CONSTANTS
  Rule = "{rule}"
  Changes = {changes}
  WaitMax = {wait}
{kind} {name}
"""
    with tempfile.TemporaryDirectory() as d:
        d = pathlib.Path(d)
        (d / "SoundAlone.tla").write_text((HERE / "SoundAlone.tla").read_text())
        (d / "SoundAlone.cfg").write_text(cfg)
        r = subprocess.run(
            ["java", "-Xmx2g", "-XX:+UseSerialGC", "-cp", JAR, "tlc2.TLC", "-workers", "2", "-deadlock", "SoundAlone"],
            cwd=d,
            capture_output=True,
            text=True,
            check=False,
        )
    ok = "No error has been found" in r.stdout
    broken = "violated" in r.stdout
    if ok == broken:
        sys.exit(r.stdout + r.stderr)
    return ok


names = [(i, "INVARIANT") for i in INVS] + [(p, "PROPERTY") for p in PROPS]
print(f"{'rule':7}{'changes':>8}{'wait':>5}  " + "".join(f"{n:18}" for n, _ in names))
for rule in RULES:
    for changes, wait in ((1, 1), (2, 2)):
        got = ["holds" if run(rule, changes, wait, n, k) else "BROKEN" for n, k in names]
        print(f"{rule:7}{changes:>8}{wait:>5}  " + "".join(f"{g:18}" for g in got), flush=True)
