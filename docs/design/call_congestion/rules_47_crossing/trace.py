#!/usr/bin/env python3
"""Print a TLC counterexample as action names plus the variables that changed."""
import re, sys
txt = open(sys.argv[1]).read()
states = re.split(r"\n(?=State \d+: )", txt)
prev = {}
for s in states:
    m = re.match(r"State (\d+): <(\w+)", s)
    if not m:
        m2 = re.match(r"State (\d+): <Initial", s)
        if not m2: continue
        name, num = "Init", m2.group(1)
    else:
        num, name = m.group(1), m.group(2)
    body = s.split("\n", 1)[1] if "\n" in s else ""
    body = body.split("\n\n")[0]
    vs = {}
    for part in re.split(r"\n/\\ ", "\n" + body):
        part = part.strip()
        if " = " in part:
            k, v = part.split(" = ", 1)
            vs[k.strip("/\\ ").strip()] = " ".join(v.split())
    ch = {k: v for k, v in vs.items() if prev.get(k) != v}
    if name == "Init":
        print(f"{num} Init")
    else:
        print(f"{num} {name}: " + "; ".join(f"{k}={v}" for k, v in ch.items() if k not in ("ctlOn",)))
    prev = vs
    if "Back to state" in s or "Stuttering" in s:
        print(s.splitlines()[-1])
