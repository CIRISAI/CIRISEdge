#!/usr/bin/env python3
"""Run TLC on AccordCrossing variants, one (variant, property) at a time.

    python3 run.py OUTDIR [--only REGEX]

Every run goes through the host scheduler (cargo_guard.sh), nice 19, ionice
idle, declared peak 4 GB, with a hard cap (default 300 s); a run that hits
the cap is reported TIMED OUT.
"""
import os, re, subprocess, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
JAR = os.path.expanduser("~/.cache/ciris-kernel/tla2tools-1.7.4.jar")
GUARD = os.path.expanduser("~/CIRISGrace/bin/cargo_guard.sh")
CAP = int(os.environ.get("CROSSING_CAP", 300))

FLAGS = ["Mutual", "Paced", "Fix", "IdleClear", "FeedHoldsAccord", "HasObject",
         "SessionMayStop", "LoserMayKeep", "RuleS1", "RuleS2", "WithBWant"]
MEM = dict(Mutual=1, Paced=1, Fix=1, IdleClear=1, FeedHoldsAccord=0, HasObject=0,
           SessionMayStop=0, LoserMayKeep=1, RuleS1=0, RuleS2=0, WithBWant=1)
REAL = dict(MEM, Mutual=0, FeedHoldsAccord=1, HasObject=1, WithBWant=0, LoserMayKeep=0)

def v(base, **kw):
    d = dict(base); d.update(kw); return d

VARIANTS = {
    # the code as on disk (lead's bulk_pending edit, with its idle clear)
    "mem_disk": v(MEM),
    "real_disk": v(REAL),
    # isolate mechanisms
    "mem_committed_nofix": v(MEM, Fix=0, IdleClear=0),
    "mem_fix_noidle": v(MEM, IdleClear=0),
    "mem_unpaced": v(MEM, Paced=0, Fix=0, IdleClear=0),
    "mem_unpaced_loserclose_only": v(MEM, Paced=0, Fix=0, IdleClear=0, LoserMayKeep=0),
    "mem_unpaced_accord_is_feed": v(MEM, Paced=0, Fix=0, IdleClear=0, FeedHoldsAccord=1),
    "real_committed_nofix": v(REAL, Fix=0, IdleClear=0),
    "real_unpaced": v(REAL, Paced=0, Fix=0, IdleClear=0),
    "real_session_may_stop": v(REAL, Paced=0, Fix=0, IdleClear=0, SessionMayStop=1),
    # candidate rules
    "S1_mem_nofix": v(MEM, Fix=0, IdleClear=0, RuleS1=1),
    "S1_real_nofix": v(REAL, Fix=0, IdleClear=0, RuleS1=1),
    "S2_mem_nofix": v(MEM, Fix=0, IdleClear=0, RuleS2=1),
    "S2_mem_fix_noidle": v(MEM, IdleClear=0, RuleS2=1),
    "S3_mem": v(MEM, IdleClear=0),
    "S3_real": v(REAL, IdleClear=0),
    "S3_mem_unattributed_mix": v(MEM, Mutual=0, IdleClear=0),
}
PROPS = [("inv", "NoAccordRowDroppedUncounted"), ("inv", "NothingBeforeAccord"),
         ("inv", "NoRealStoreSymptom"), ("inv", "GoalAtEnd")]

def main():
    out = sys.argv[1]; os.makedirs(out, exist_ok=True)
    only = None
    if "--only" in sys.argv:
        only = re.compile(sys.argv[sys.argv.index("--only") + 1])
    summary = []
    for name, flags in VARIANTS.items():
        for kind, prop in PROPS:
            run = f"{name}__{prop}"
            if only and not only.search(run):
                continue
            cfg = os.path.join(out, run + ".cfg")
            with open(cfg, "w") as f:
                f.write("SPECIFICATION Spec\nCONSTANTS\n")
                for k in FLAGS:
                    f.write(f"    {k} = {'TRUE' if flags[k] else 'FALSE'}\n")
                f.write(("INVARIANT " if kind == "inv" else "PROPERTY ") + prop + "\n")
                f.write("INVARIANT TypeOK\nCHECK_DEADLOCK FALSE\n")
            env = dict(os.environ, GRACE_SCHED_OWNER="edge", GRACE_SCHED_PRIORITY="critical",
                       GRACE_SCHED_KIND="edge 47 model: accord crossing", GRACE_SCHED_PEAK_GB="2")
            # The outer timeout bounds the scheduler wait too; the cap is on TLC itself.
            cmd = ["timeout", "-k", "10", "3600", "nice", "-n", "19", "ionice", "-c3", GUARD,
                   "timeout", "-k", "10", str(CAP), "java", "-Xmx1500m", "-Xss64m", "-XX:+UseParallelGC", "-cp", JAR, "tlc2.TLC",
                   "-workers", "4", "-config", cfg, "-metadir", os.path.join(out, run + ".states"),
                   os.path.join(HERE, "AccordCrossing.tla")]
            t0 = time.time()
            p = subprocess.run(cmd, capture_output=True, text=True, env=env, cwd=HERE)
            dt = time.time() - t0
            log = p.stdout + p.stderr
            with open(os.path.join(out, run + ".log"), "w") as f:
                f.write(log)
            if p.returncode == 124 or "rc 124" in log:
                verdict = "TIMED OUT"
            elif "No error has been found" in log:
                verdict = "HOLDS"
            elif "is violated" in log or "Temporal properties were violated" in log:
                verdict = "VIOLATED"
            else:
                verdict = f"ERROR rc={p.returncode}"
            ms = re.findall(r"([\d,]+) distinct states found", log)
            m = re.match(r"(.*)", ms[-1]) if ms else None
            st = m.group(1) if m else "?"
            line = f"{run:70s} {verdict:10s} states={st} {dt:.0f}s"
            print(line, flush=True)
            summary.append(line)
    with open(os.path.join(out, "summary.txt"), "a") as f:
        f.write("\n".join(summary) + "\n")

main()
