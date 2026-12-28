#!/usr/bin/env python3
"""Run AgeFloorMost.tla: each rule against each property, and what must fail.

usage: run_agefloor.py <tla2tools.jar>
"""
import pathlib
import re
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
BASE = dict(Share=5, Budget=4, Jitter=1, Lone=8, Step=20, Slow=6, W=6, R=5, Q=3, Apart=3, Cap=3)
# rule, property, constants of its own -> whether it holds
SINGLE = (("Apart", 4),)  # late ones among others are single
TWO_WAYS = (("Apart", 1), ("R", 6))  # every second chunk comes the quick way: just half are late
HALF = (("Share", 2),)  # the rule of before: more than half
WANT = {
    ("row", "NoFalseDrop", ()): True,
    ("row", "LoneDropped", ()): True,
    ("row", "HeardAgain", ()): False,
    ("pair", "NoFalseDrop", ()): True,
    ("pair", "HeardAgain", ()): False,
    ("most", "NoFalseDrop", ()): True,
    ("most", "LoneDropped", SINGLE): True,
    ("most", "HeardAgain", ()): True,
    ("most", "QuickHeard", ()): True,
    ("most", "HeardAgain", TWO_WAYS + HALF): False,
    ("most", "HeardAgain", TWO_WAYS): True,
    ("most", "QuickHeard", TWO_WAYS): True,
}


def run(jar, rule, prop, own):
    with tempfile.TemporaryDirectory() as d:
        cfg = pathlib.Path(d) / "m.cfg"
        lines = ["SPECIFICATION Spec", "CHECK_DEADLOCK FALSE", f"INVARIANT {prop}", "CONSTANTS"]
        lines += [f'  Rule = "{rule}"'] + [f"  {k} = {v}" for k, v in {**BASE, **dict(own)}.items()]
        cfg.write_text("\n".join(lines) + "\n")
        p = subprocess.run(
            ["nice", "-n", "19", "java", "-XX:+UseSerialGC", "-Xmx1g", "-cp", jar, "tlc2.TLC",
             "-workers", "1", "-metadir", d, "-config", str(cfg), "AgeFloorMost.tla"],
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
    for (rule, prop, own), want in WANT.items():
        got, n, out = run(sys.argv[1], rule, prop, own)
        ok = got == want
        bad += not ok
        what = f"holds, {n} states" if got else f"fails after {n} steps" if got is False else "ERROR"
        print(f"{'ok ' if ok else 'BAD'} {rule:7} {prop:14} {dict(own) or ''} {what}")
        if got is None:
            print(out[-1500:])
    return bad


if __name__ == "__main__":
    sys.exit(main())
