#!/usr/bin/env python3
"""Run AgeFloorFollow.tla: each rule against each property, and what must fail.

usage: run_agefloor.py <tla2tools.jar>
"""
import pathlib
import re
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
BASE = dict(Budget=4, Jitter=1, Lone=8, Step=20, Slow=6, W=3, R=2, Cap=3)
# rule, property -> whether it holds
WANT = {
    ("least", "NoFalseDrop"): True,
    ("least", "AheadHarmless"): False,
    ("least", "HeardAgain"): False,
    ("least", "LoneDropped"): True,
    ("alone", "NoFalseDrop"): True,
    ("alone", "AheadHarmless"): False,
    ("alone", "HeardAgain"): False,
    ("alone", "LoneDropped"): True,
    ("follow", "NoFalseDrop"): True,
    ("follow", "AheadHarmless"): False,
    ("follow", "AheadHarmlessLater"): True,
    ("follow", "HeardAgain"): True,
    ("follow", "LoneDropped"): True,
}


def run(jar, rule, prop):
    with tempfile.TemporaryDirectory() as d:
        cfg = pathlib.Path(d) / "m.cfg"
        lines = ["SPECIFICATION Spec", "CHECK_DEADLOCK FALSE", f"INVARIANT {prop}", "CONSTANTS"]
        lines += [f'  Rule = "{rule}"'] + [f"  {k} = {v}" for k, v in BASE.items()]
        cfg.write_text("\n".join(lines) + "\n")
        p = subprocess.run(
            ["nice", "-n", "19", "java", "-XX:+UseSerialGC", "-Xmx1g", "-cp", jar, "tlc2.TLC",
             "-workers", "1", "-metadir", d, "-config", str(cfg), "AgeFloorFollow.tla"],
            cwd=HERE, capture_output=True, text=True, check=False)
    out = p.stdout
    states = re.findall(r"(\d+) distinct states found", out)
    if "No error has been found" in out:
        return True, states[-1], out
    if f"Invariant {prop} is violated" in out:
        return False, len(re.findall(r"^State \d+:", out, re.M)), out
    return None, "?", out


def main():
    bad = 0
    for (rule, prop), want in WANT.items():
        got, n, out = run(sys.argv[1], rule, prop)
        ok = got == want
        bad += not ok
        what = f"holds, {n} states" if got else f"fails after {n} steps" if got is False else "ERROR"
        print(f"{'ok ' if ok else 'BAD'} {rule:7} {prop:20} {what}")
        if got is None:
            print(out[-1500:])
    return bad


if __name__ == "__main__":
    sys.exit(main())
