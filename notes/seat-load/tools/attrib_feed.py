"""Attribution witness (persist ask 4, CIRISPersist#1270), one process, two wheels.

edge's holdings-index warm-up reads persist's serve cursor through
`catch_up_attestation_feed` (edge src/replication/bridge.rs, about line 8489):
    crate::read_caller::scoped(Site::Feed, self.directory.list_attestations_since(cursor, PROBE_PAGE))
so every one of those reads is made inside edge's `caller_scope("edge.feed")`.
`start_replication(peers=[])` spawns that warm-up with no peer. This script
counts persist's per-caller reads of the `list_attestations_since` door
(Engine.telemetry_snapshot()["callers"], persist's own .so) over a quiet
baseline window and over the same window after start_replication, and a
control read under a label set in persist's own .so.
"""
import json, os, secrets, sys, tempfile, time

def callers(engine):
    out = {}
    for c in engine.telemetry_snapshot()["callers"]:
        out[(c["door"], c["caller"])] = out.get((c["door"], c["caller"]), 0) + c["reads"]
    return out

def delta(a, b):
    keys = set(a) | set(b)
    return {f"{d}|{c}": b.get((d, c), 0) - a.get((d, c), 0) for d, c in keys if b.get((d, c), 0) != a.get((d, c), 0)}

def main():
    import ciris_persist as cp
    from ciris_edge.ciris_edge import init_edge_runtime
    d = tempfile.mkdtemp()
    seed, pqc, ident = (os.path.join(d, n) for n in ("s", "p", "t.id"))
    for p in (seed, pqc):
        open(p, "wb").write(secrets.token_bytes(32))
    open(ident, "wb").write(b"\x00" * 64)
    cp.reset_engine()
    k = "node-attrib-" + secrets.token_hex(6)
    engine = cp.Engine("sqlite::memory:", k, local_key_id=k, local_key_path=seed,
                       local_pqc_key_id=k + "-pqc", local_pqc_key_path=pqc)
    engine.register_self_federation_key("agent", "attrib-ref", None, None, None)
    edge = init_edge_runtime(engine, ident, disable_reticulum=True,
                             https_listen_addr="127.0.0.1:0", https_dev_self_signed=True)
    wait = float(os.environ.get("WAIT_SECS", "6"))
    s0 = callers(engine); time.sleep(wait); s1 = callers(engine)
    handle = edge.start_replication([], cadence_seconds=3600, bundle_bootstrap_peers=False)
    time.sleep(wait); s2 = callers(engine)
    prev = cp.set_caller_scope("witness.control")
    for _ in range(3):
        engine.list_attestations_since(None, None, 10)
    cp.set_caller_scope(prev)
    s3 = callers(engine)
    print(json.dumps({
        "baseline_window": delta(s0, s1),
        "after_start_replication": delta(s1, s2),
        "control_persist_scope": delta(s2, s3),
    }, indent=1)); sys.stdout.flush()
    try:
        handle.shutdown()
    except Exception:
        pass
    os._exit(0)

if __name__ == "__main__":
    main()
