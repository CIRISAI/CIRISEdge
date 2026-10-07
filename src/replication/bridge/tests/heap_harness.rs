//! **Heap harness (perf/heap-v40)** — peak and retained heap of the
//! replication advertise/serve path, phase by phase, over a directory seeded at
//! the canonical node's shape. Not a correctness test: it prints numbers.
//!
//! A counting `#[global_allocator]` (live bytes, high-water mark, allocation
//! count) wraps `System`; the high-water mark is reset at each phase start.
//!
//! Every count is an env knob (`HEAP_*`, defaults below) so the same binary
//! runs at full and 1/4 scale (`HEAP_DIV=4`). Results append to `HEAP_OUT`.
//!
//! `cargo test --release --lib heap_harness -- --nocapture --ignored`
#![allow(clippy::too_many_lines, clippy::cast_precision_loss, unsafe_code)]

use super::heap_dyn_seed::*;
use super::*;
use ciris_persist::store::Backend as _;
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::Relaxed};

// ── The counting allocator ──────────────────────────────────────────────────

struct Counting;
pub(crate) static CUR: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);
static ALLOCS: AtomicU64 = AtomicU64::new(0);
static BYTES: AtomicU64 = AtomicU64::new(0);

#[inline]
fn grew(n: usize) {
    let c = CUR.fetch_add(n, Relaxed) + n;
    PEAK.fetch_max(c, Relaxed);
}

// SAFETY: every call forwards to `System` unchanged; the counters are side
// effects only.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let p = System.alloc(l);
        if !p.is_null() {
            probe(l.size());
            grew(l.size());
            ALLOCS.fetch_add(1, Relaxed);
            BYTES.fetch_add(l.size() as u64, Relaxed);
        }
        p
    }
    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        let p = System.alloc_zeroed(l);
        if !p.is_null() {
            probe(l.size());
            grew(l.size());
            ALLOCS.fetch_add(1, Relaxed);
            BYTES.fetch_add(l.size() as u64, Relaxed);
        }
        p
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        if l.size() >= PROBE_MIN {
            probe_free(l.size());
        }
        System.dealloc(p, l);
        CUR.fetch_sub(l.size(), Relaxed);
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, new: usize) -> *mut u8 {
        let q = System.realloc(p, l, new);
        if !q.is_null() {
            probe(new);
            if new >= l.size() {
                grew(new - l.size());
            } else {
                CUR.fetch_sub(l.size() - new, Relaxed);
            }
            ALLOCS.fetch_add(1, Relaxed);
            BYTES.fetch_add(new as u64, Relaxed);
        }
        q
    }
}

#[global_allocator]
static GA: Counting = Counting;

// ── Large-allocation site probe ─────────────────────────────────────────────
// While `PROBE` is on, every allocation/realloc of >= `PROBE_MIN` bytes
// records its call stack (function names), counted by stack.
pub(crate) static PROBE: AtomicBool = AtomicBool::new(false);
const PROBE_MIN: usize = 1 << 20;
thread_local! {
    static IN_PROBE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}
static SITES: std::sync::Mutex<Option<HashMap<String, (u64, usize)>>> = std::sync::Mutex::new(None);

/// High-water sampler: while live bytes exceed this, every 64th allocation of
/// >= 4 KiB records its stack too (what is being allocated near the peak).
static PROBE_HIGH: AtomicUsize = AtomicUsize::new(usize::MAX);
static PROBE_TICK: AtomicU64 = AtomicU64::new(0);

fn probe(size: usize) {
    if !PROBE.load(Relaxed) {
        return;
    }
    let large = size >= PROBE_MIN;
    let high = size >= 4096
        && CUR.load(Relaxed) > PROBE_HIGH.load(Relaxed)
        && PROBE_TICK.fetch_add(1, Relaxed) % 64 == 0;
    if !large && !high {
        return;
    }
    let reentrant = IN_PROBE.with(|g| g.replace(true));
    if reentrant {
        return;
    }
    let bt = std::backtrace::Backtrace::force_capture().to_string();
    let frames: Vec<&str> = bt
        .lines()
        .filter(|l| !l.trim_start().starts_with("at "))
        .map(|l| l.split_once(": ").map_or(l, |(_, f)| f).trim())
        .filter(|f| {
            (f.contains("ciris_persist") || f.contains("ciris_edge")) && !f.contains("heap_harness")
        })
        .take(14)
        .collect();
    let key = format!(
        "{}{}",
        if large { "[large] " } else { "[near-peak] " },
        frames.join("\n    <- ")
    );
    if let Ok(mut g) = SITES.lock() {
        let e = g
            .get_or_insert_with(HashMap::new)
            .entry(key)
            .or_insert((0, 0));
        e.0 += 1;
        e.1 = e.1.max(size);
    }
    IN_PROBE.with(|g| g.set(false));
}

/// The CALLER of a sqlite read is not on the blocking thread's stack, but it
/// frees the result on its own: record the stack of every large free.
fn probe_free(size: usize) {
    if !PROBE.load(Relaxed) {
        return;
    }
    let reentrant = IN_PROBE.with(|g| g.replace(true));
    if reentrant {
        return;
    }
    let bt = std::backtrace::Backtrace::force_capture().to_string();
    let frames: Vec<&str> = bt
        .lines()
        .filter(|l| !l.trim_start().starts_with("at "))
        .map(|l| l.split_once(": ").map_or(l, |(_, f)| f).trim())
        .filter(|f| {
            !f.contains("heap_harness")
                && !f.starts_with("std::")
                && !f.starts_with("core::")
                && !f.starts_with("alloc::")
                && !f.starts_with("<alloc::")
                && !f.starts_with("<core::")
                && !f.contains("backtrace")
        })
        .take(16)
        .collect();
    let key = format!("[free] {}", frames.join("\n    <- "));
    if let Ok(mut g) = SITES.lock() {
        let e = g
            .get_or_insert_with(HashMap::new)
            .entry(key)
            .or_insert((0, 0));
        e.0 += 1;
        e.1 = e.1.max(size);
    }
    IN_PROBE.with(|g| g.set(false));
}

pub(crate) fn dump_sites(label: &str) {
    let Ok(mut g) = SITES.lock() else { return };
    let Some(map) = g.take() else { return };
    let mut v: Vec<_> = map.into_iter().collect();
    v.sort_by(|a, b| b.1 .0.cmp(&a.1 .0));
    let mut out = format!("HEAPSITES {label}: {} distinct stacks\n", v.len());
    for (stack, (n, max)) in v.iter().take(20) {
        out.push_str(&format!(
            "  count={n} max_mb={:.1}\n    {stack}\n",
            mb(*max)
        ));
    }
    eprintln!("{out}");
    if let Ok(path) = std::env::var("HEAP_OUT") {
        use std::io::Write as _;
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
        {
            let _ = writeln!(f, "{out}");
        }
    }
}

fn mb(b: usize) -> f64 {
    b as f64 / 1_048_576.0
}

fn rss_mb() -> f64 {
    std::fs::read_to_string("/proc/self/statm")
        .ok()
        .and_then(|s| {
            s.split_whitespace()
                .nth(1)
                .and_then(|v| v.parse::<f64>().ok())
        })
        .map_or(0.0, |pages| pages * 4096.0 / 1_048_576.0)
}

pub(crate) struct Phase {
    name: String,
    start: usize,
    allocs: u64,
    bytes: u64,
    t: std::time::Instant,
}

pub(crate) fn begin(name: &str) -> Phase {
    let start = CUR.load(Relaxed);
    PEAK.store(start, Relaxed);
    Phase {
        name: name.to_owned(),
        start,
        allocs: ALLOCS.load(Relaxed),
        bytes: BYTES.load(Relaxed),
        t: std::time::Instant::now(),
    }
}

pub(crate) fn finish(p: Phase, base: usize, extra: &str) {
    let (cur, peak) = (CUR.load(Relaxed), PEAK.load(Relaxed));
    let line = format!(
        "HEAP tag={} div={} phase={:<22} start={:>8.1} peak={:>8.1} end={:>8.1} \
         peak_over_base={:>8.1} retained_over_base={:>8.1} allocs={:>10} alloc_mb={:>9.1} \
         rss={:>7.1} secs={:>6.1} {extra}",
        knob_s("HEAP_TAG", "?"),
        knob("HEAP_DIV", 1),
        p.name,
        mb(p.start),
        mb(peak),
        mb(cur),
        mb(peak.saturating_sub(base)),
        mb(cur.saturating_sub(base)),
        ALLOCS.load(Relaxed) - p.allocs,
        (BYTES.load(Relaxed) - p.bytes) as f64 / 1_048_576.0,
        rss_mb(),
        p.t.elapsed().as_secs_f64(),
    );
    eprintln!("{line}");
    if let Ok(path) = std::env::var("HEAP_OUT") {
        use std::io::Write as _;
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
        {
            let _ = writeln!(f, "{line}");
        }
    }
}

pub(crate) fn knob(name: &str, default: usize) -> usize {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}
fn knob_s(name: &str, default: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| default.to_owned())
}

/// Throwaway A/B switch read by the instrumented `may_receive_cached`
/// (perf/heap-v40 only): when set, persist's resolver is not called.
pub(crate) static SKIP_MAY_RECEIVE: AtomicBool = AtomicBool::new(false);
/// Throwaway A/B: skip persist's `may_receive_group_plane` in `group_plane_admits`.
/// Throwaway A/B: skip persist's `send_set_for` (self/family) in the consent memo refresh.
pub(crate) static SKIP_SELF_COLLECTIVE: AtomicBool = AtomicBool::new(false);
/// Throwaway A/B: single-flight the consent memo refresh.
pub(crate) static SINGLE_FLIGHT: AtomicBool = AtomicBool::new(false);
pub(crate) static SKIP_GROUP_PLANE: AtomicBool = AtomicBool::new(false);
pub(crate) static MAY_RECEIVE_CALLS: AtomicU64 = AtomicU64::new(0);
pub(crate) static MAY_RECEIVE_MISSES: AtomicU64 = AtomicU64::new(0);

// ── The seed ────────────────────────────────────────────────────────────────

struct Shape {
    users: usize,
    nodes: usize,
    agents: usize,
    agent_owners: usize,
    rooms: usize,
    room_members: usize,
    msgs_per_room: usize,
    agent_rows: usize,
    user_rows: usize,
    op_rows: usize,
    peers: usize,
}

impl Shape {
    fn from_env() -> Self {
        let div = knob("HEAP_DIV", 1).max(1);
        let d = |name: &str, full: usize| (knob(name, full) / div).max(1);
        let peers = knob("HEAP_PEERS", 8);
        Self {
            users: d("HEAP_USERS", 300),
            nodes: d("HEAP_NODES", 38).max(peers + 2),
            agents: d("HEAP_AGENTS", 912),
            agent_owners: knob("HEAP_AGENT_OWNERS", 10).max(1),
            rooms: d("HEAP_ROOMS", 60),
            room_members: knob("HEAP_ROOM_MEMBERS", 6),
            msgs_per_room: d("HEAP_MSGS_PER_ROOM", 100),
            agent_rows: knob("HEAP_AGENT_ROWS", 16),
            user_rows: knob("HEAP_USER_ROWS", 8),
            op_rows: d("HEAP_OP_ROWS", 0),
            peers,
        }
    }
}

fn user(i: usize) -> String {
    format!("person-{i:05}")
}
fn node(i: usize) -> String {
    format!("node-{i:05}")
}
fn agent(i: usize) -> String {
    format!("agent-{i:05}")
}
fn room(i: usize) -> String {
    format!("room-{i:05}")
}
const CANON: &str = "node-canon";

async fn occurrence(backend: &dyn FederationDirectory, owner: &str, node: &str, class: &str) {
    dyn_seed_device_occurrence(backend, owner, node, class).await;
}

fn body(n: usize) -> String {
    "x".repeat(n)
}

/// `seed_scoped_attestation`, waiting out persist's node-wide write quota
/// (6000 rows / 60 s) instead of panicking on `RateLimited`.
async fn seed_row(
    backend: &dyn FederationDirectory,
    attester: &str,
    subject: &str,
    scope: &str,
    envelope: serde_json::Value,
) {
    loop {
        let id = uuid::Uuid::new_v4().to_string();
        match dyn_try_seed_scoped_attestation(
            backend,
            &id,
            attester,
            subject,
            "scores",
            scope,
            envelope.clone(),
        )
        .await
        {
            Ok(()) => return,
            Err(e) if e.contains("RateLimited") => {
                tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            }
            Err(e) => panic!("seed row: {e}"),
        }
    }
}

async fn seed(backend: &dyn FederationDirectory, s: &Shape) {
    let mut keys: Vec<(String, &str)> = Vec::new();
    keys.extend((0..s.users).map(|i| (user(i), identity_type::USER)));
    keys.extend((0..s.nodes).map(|i| (node(i), identity_type::NODE)));
    keys.extend((0..s.agents).map(|i| (agent(i), identity_type::AGENT)));
    keys.extend((0..s.rooms).map(|i| (room(i), identity_type::AGENT)));
    keys.push((CANON.to_owned(), identity_type::NODE));
    keys.push(("room-authority".to_owned(), identity_type::USER));
    let refs: Vec<(&str, &str)> = keys.iter().map(|(k, t)| (k.as_str(), *t)).collect();
    dyn_register_fixture_keys(backend, &refs).await;

    // The canonical node is user 0's server.
    dyn_seed_owner_binding(backend, &user(0), CANON).await;
    occurrence(backend, &user(0), CANON, device_class::SERVER).await;
    for j in 0..s.nodes {
        let owner = user(j % s.users);
        dyn_seed_owner_binding(backend, &owner, &node(j)).await;
        let class = if j % 2 == 0 {
            device_class::PHONE
        } else {
            device_class::LAPTOP
        };
        occurrence(backend, &owner, &node(j), class).await;
    }
    // Agents: each owned by one of the first `agent_owners` users, bound and
    // claimed as a server-class occurrence of that owner.
    let mut agent_fail = 0usize;
    for k in 0..s.agents {
        let owner = user(k % s.agent_owners.min(s.users));
        let id = uuid::Uuid::new_v4().to_string();
        let envelope = owner_binding_envelope(&id, &owner, &agent(k));
        if dyn_try_seed_scoped_attestation(
            backend,
            &id,
            &owner,
            &agent(k),
            "delegates_to",
            "federation",
            envelope,
        )
        .await
        .is_err()
        {
            agent_fail += 1;
        }
        occurrence(backend, &owner, &agent(k), device_class::SERVER).await;
    }
    // Everyone is Rooted with the canonical (one charter, one acceptance each).
    let mut rooted: Vec<String> = (0..s.users).map(user).collect();
    rooted.push(CANON.to_owned());
    let rr: Vec<&str> = rooted.iter().map(String::as_str).collect();
    dyn_seed_common_root(backend, &rr).await;
    // The canonical's consent includes every peer node.
    for j in 0..s.nodes {
        dyn_seed_consent_membership_unrooted(backend, CANON, &node(j)).await;
    }
    // Rooms: founder + members (users), all co-founding.
    for r in 0..s.rooms {
        let mut members: Vec<String> = Vec::new();
        for m in 0..s.room_members {
            let u = user((r * 7 + m * 13) % s.users);
            if !members.contains(&u) {
                members.push(u);
            }
        }
        let mut c = fixture_community(&room(r), &members[0]);
        c.members[0].role =
            Some(ciris_persist::federation::admission::MEMBER_ROLE_FOUNDER.to_string());
        for m in &members[1..] {
            c.members.push(CommunityMember {
                key_id: m.clone(),
                joined_at: c.founded_at,
                role: Some(ciris_persist::federation::admission::MEMBER_ROLE_FOUNDER.to_string()),
            });
        }
        backend
            .put_community(sign_community_fixture(&members[0], c))
            .await
            .expect("seed room");
        for i in 0..s.msgs_per_room {
            let author = &members[i % members.len()];
            seed_row(
                backend,
                author,
                author,
                "community",
                serde_json::json!({
                    "dimension": "chat:message:v1",
                    "community_key_id": room(r),
                    "body": body(200),
                }),
            )
            .await;
        }
    }
    // Self rows: agents' and users' own.
    for k in 0..s.agents {
        for _ in 0..s.agent_rows {
            seed_row(
                backend,
                &agent(k),
                &agent(k),
                "self",
                serde_json::json!({ "dimension": "agent:metric:v1", "body": body(200) }),
            )
            .await;
        }
    }
    for u in 0..s.users {
        for _ in 0..s.user_rows {
            seed_row(
                backend,
                &user(u),
                &user(u),
                "self",
                serde_json::json!({ "dimension": "user:note:v1", "body": body(200) }),
            )
            .await;
        }
    }
    // The operator (user 0, the canonical's owner) authors `op_rows` more:
    // federation-scope rows about its agents (vouches, scores, …). They are
    // cheap to serve themselves, but every per-owner walk of user 0 lists them.
    for i in 0..s.op_rows {
        let subject = agent(i % s.agents);
        seed_row(
            backend,
            &user(0),
            &subject,
            "federation",
            serde_json::json!({ "dimension": "agent:vouch:v1", "body": body(200) }),
        )
        .await;
    }
    eprintln!("HEAP seed: agent owner-bindings refused = {agent_fail}");
}

fn canon_bridge(
    dir: &Arc<dyn FederationDirectory>,
    s: &Shape,
) -> Arc<FederationDirectoryReplicationBridge> {
    let cohort: Vec<String> = (0..s.nodes).map(node).collect();
    let cohort_cb: CohortProvider = Arc::new(move || cohort.clone());
    let publish: Vec<String> = vec![CANON.into(), user(0)];
    Arc::new(
        FederationDirectoryReplicationBridge::with_config(
            dir.clone(),
            cohort_cb,
            BridgeConfig {
                advertise_sweep_permits: knob(
                    "HEAP_PERMITS",
                    BridgeConfig::DEFAULT_ADVERTISE_SWEEP_PERMITS,
                ),
                ..BridgeConfig::default()
            },
        )
        .with_local_key_id(Some(CANON.into()))
        .with_self_provider(Some(Arc::new(move || publish.clone()))),
    )
}

/// One peer's drain: sweep every kind `rounds` times (each sweep is the
/// production per-round advertise: head page + backfill page), and fetch
/// every advertised Attestation (the serve twin). Returns (refs, fetched).
async fn drain(
    bridge: &FederationDirectoryReplicationBridge,
    peer: &str,
    rounds: usize,
    fetch: bool,
) -> (usize, usize) {
    let (mut refs, mut fetched) = (0, 0);
    for _ in 0..rounds {
        let mut round = 0;
        for kind in EnvelopeKind::ALL {
            let got = bridge.list_envelope_refs_for_peer(kind, Some(peer)).await;
            round += got.len();
            if fetch && kind == EnvelopeKind::Attestation {
                for r in &got {
                    if bridge
                        .fetch_envelope_bytes_for_peer(kind, &r.envelope_hash, Some(peer))
                        .await
                        .is_some()
                    {
                        fetched += 1;
                    }
                }
            }
        }
        refs += round;
        if round == 0 {
            break;
        }
    }
    (refs, fetched)
}

fn counts(backend: Option<&MemoryBackend>) -> String {
    let (by, for_) = backend.map_or((0, 0), MemoryBackend::attestation_read_counts);
    if let Some(b) = backend {
        b.reset_attestation_read_counts();
    }
    let calls = MAY_RECEIVE_CALLS.swap(0, Relaxed);
    let misses = MAY_RECEIVE_MISSES.swap(0, Relaxed);
    format!("list_by={by} list_for={for_} may_receive_calls={calls} misses={misses}")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "heap measurement harness; run explicitly"]
async fn heap_harness() {
    let s = Shape::from_env();
    SKIP_MAY_RECEIVE.store(knob("HEAP_SKIP_MAY_RECEIVE", 0) == 1, Relaxed);
    SKIP_GROUP_PLANE.store(knob("HEAP_SKIP_GROUP_PLANE", 0) == 1, Relaxed);
    SKIP_SELF_COLLECTIVE.store(knob("HEAP_SKIP_SELF_COLLECTIVE", 0) == 1, Relaxed);
    SINGLE_FLIGHT.store(knob("HEAP_SINGLE_FLIGHT", 0) == 1, Relaxed);
    let fetch = knob("HEAP_FETCH", 1) == 1;
    eprintln!(
        "HEAP shape users={} nodes={} agents={} agent_owners={} rooms={} members={} \
         msgs/room={} agent_rows={} user_rows={} op_rows={} peers={} skip_may_receive={} fetch={fetch}",
        s.users,
        s.nodes,
        s.agents,
        s.agent_owners,
        s.rooms,
        s.room_members,
        s.msgs_per_room,
        s.agent_rows,
        s.user_rows,
        s.op_rows,
        s.peers,
        SKIP_MAY_RECEIVE.load(Relaxed)
    );

    let p = begin("seed");
    let sqlite = knob_s("HEAP_BACKEND", "memory") == "sqlite";
    let mut db_path = None;
    let (dir, mem): (Arc<dyn FederationDirectory>, Option<Arc<MemoryBackend>>) = if sqlite {
        let path = format!(
            "{}/heap-v40-db-{}.sqlite",
            knob_s("HEAP_DB_DIR", "/tmp"),
            std::process::id()
        );
        let _ = std::fs::remove_file(&path);
        let d = ciris_persist::prelude::FederationDirectorySqlite::open(&path)
            .await
            .expect("open sqlite directory");
        d.run_migrations().await.expect("migrate");
        db_path = Some(path);
        (d, None)
    } else {
        let m = Arc::new(MemoryBackend::new());
        (m.clone(), Some(m))
    };
    eprintln!("HEAP backend={}", if sqlite { "sqlite" } else { "memory" });
    seed(&*dir, &s).await;
    let atts = s.nodes * 2
        + 1
        + s.agents * (1 + s.agent_rows)
        + s.users * (1 + s.user_rows)
        + s.rooms * s.msgs_per_room
        + s.op_rows;
    finish(p, 0, &format!("attestations={atts}"));
    let _ = counts(mem.as_deref());

    // (a) boot: the bridge over the seeded directory, idle.
    let p = begin("a_boot");
    let base = CUR.load(Relaxed);
    let bridge = canon_bridge(&dir, &s);
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    let base_after_boot = CUR.load(Relaxed);
    finish(p, base, &counts(mem.as_deref()));
    let base = base_after_boot;

    let rounds = knob("HEAP_ROUNDS", atts / 1024 + 3);

    // (b1) ONE sweep (one round, every kind) to one peer.
    let p = begin("b1_one_sweep_1peer");
    let (r, f) = drain(&bridge, &node(0), 1, fetch).await;
    finish(
        p,
        base,
        &format!("refs={r} fetched={f} {}", counts(mem.as_deref())),
    );

    // (b2) that peer's full drain.
    let p = begin("b2_drain_1peer");
    let (r, f) = drain(&bridge, &node(0), rounds, fetch).await;
    finish(
        p,
        base,
        &format!("refs={r} fetched={f} {}", counts(mem.as_deref())),
    );

    // (b3) N peers concurrently, each from its first sweep to drained.
    let p = begin(&format!("b3_drain_{}peers", s.peers));
    PROBE_HIGH.store(
        CUR.load(Relaxed) + knob("HEAP_PROBE_HIGH_MB", 1_000_000) * 1_048_576,
        Relaxed,
    );
    PROBE.store(knob("HEAP_PROBE", 0) == 1, Relaxed);
    let mut tasks = Vec::new();
    for j in 1..=s.peers {
        let b = bridge.clone();
        tasks.push(tokio::spawn(async move {
            drain(&b, &node(j), rounds, fetch).await
        }));
    }
    let (mut r, mut f) = (0, 0);
    for t in tasks {
        let (a, b) = t.await.expect("peer drain");
        r += a;
        f += b;
    }
    finish(
        p,
        base,
        &format!("refs={r} fetched={f} {}", counts(mem.as_deref())),
    );

    PROBE.store(false, Relaxed);
    dump_sites("b3");

    // (e) attribution: ONE `list_attestations_by(operator)`, the read persist's
    // `owner_allow_list` makes per member node per row-shape miss.
    let p = begin("e_one_list_by_op");
    let rows = dir.list_attestations_by(&user(0)).await.expect("list");
    let n = rows.len();
    drop(rows);
    finish(p, base, &format!("rows_authored_by_op={n}"));

    // (d) idle again: what the sweeps left behind.
    let p = begin("d_idle_after");
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    finish(
        p,
        base,
        &format!(
            "known_hashes={} refusal_memory={}",
            bridge.known_hash_count_for_test(),
            bridge.refusal_memory_len()
        ),
    );
    if let Some(p) = db_path {
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{p}{suffix}"));
        }
    }
}

// ── Round harness (canonical shape, real envelope sizes) ────────────────────
//
// The canonical's measured shape (team lead, 2026-10-06): ~2,554 keys (1,613
// agent / 567 user / 369 node), 18.4k federation `scores` (agent-authored
// average ~15 KB, tail to 128 KB; the canonical's own 5,840 at ~0.6 KB),
// ~1,037 `supersedes`-sized rows at ~23 KB, ~1,385 `delegates_to`, ~1,100
// consent grants, 366 small `self` scores, one 4-member community. Two CLIENT
// peers (no accord-conferred `infra:serve`, so the `trace:*` plane is
// withheld, leg A) start from an EMPTY `since` and run repeated Attestation
// rounds through the REAL `Session` state machine on the canonical's side:
// Summary (+ proactive push) → the client's Summary_R + Diff_R (it wants
// everything offered) → `pack_bounded_deliver` → Deliver, every frame
// `wire_frame::wrap`ped. The client is scripted: it "admits" what it receives
// by content hash so its want shrinks round over round (`HEAP_DROP_DELIVER=1`
// drops every Deliver instead: a failed send, retried next round).

struct RealShape {
    agents: usize,
    users: usize,
    nodes: usize,
    agent_scores: usize,
    canon_rows: usize,
    big_rows: usize,
    consent_rows: usize,
    agent_bindings: usize,
    self_rows: usize,
    trace_pct: usize,
    peers: usize,
    rounds: usize,
}

impl RealShape {
    fn from_env() -> Self {
        let div = knob("HEAP_DIV", 1).max(1);
        let d = |name: &str, full: usize| (knob(name, full) / div).max(1);
        Self {
            agents: d("HEAP_AGENTS", 1613),
            users: d("HEAP_USERS", 567),
            nodes: d("HEAP_NODES", 369).max(4),
            agent_scores: d("HEAP_AGENT_SCORES", 12_560),
            canon_rows: d("HEAP_CANON_ROWS", 5_840),
            big_rows: d("HEAP_BIG_ROWS", 1_037),
            consent_rows: d("HEAP_CONSENT_ROWS", 1_100),
            agent_bindings: d("HEAP_AGENT_BINDINGS", 450),
            self_rows: d("HEAP_SELF_ROWS", 366),
            trace_pct: knob("HEAP_TRACE_PCT", 100),
            peers: knob("HEAP_PEERS", 2),
            rounds: knob("HEAP_ROUNDS", 6),
        }
    }
}

/// An agent-authored score's body size: ~15.5 KB mean, 1 % at 128 KB, 4 % at 48 KB.
fn score_size(j: usize) -> usize {
    if j % 100 == 0 {
        128 * 1024
    } else if j % 20 == 0 {
        48 * 1024
    } else {
        7 * 1024 + (j * 7919) % (12 * 1024)
    }
}

/// A `trace:*` row the way persist admits it: `trace_id`, `agent_id_hash` and an
/// inline `trace` object, here a list of ~256-byte components so the parsed
/// `serde_json::Value` has the per-node overhead of a real nested trace.
fn trace_envelope(author: &str, j: usize, size: usize) -> serde_json::Value {
    let components: Vec<serde_json::Value> = (0..(size / 256).max(1))
        .map(|i| serde_json::json!({ "step": i, "kind": "thought", "text": "x".repeat(200) }))
        .collect();
    serde_json::json!({
        "dimension": "trace:summary:v1",
        "trace_id": format!("trace-{j}"),
        "agent_id_hash": format!("hash-{author}"),
        "trace": { "components": components },
    })
}

async fn seed_real(dir: &dyn FederationDirectory, s: &RealShape) -> (usize, usize) {
    let mut keys: Vec<(String, &str)> = Vec::new();
    keys.extend((0..s.users).map(|i| (user(i), identity_type::USER)));
    keys.extend((0..s.nodes).map(|i| (node(i), identity_type::NODE)));
    keys.extend((0..s.agents).map(|i| (agent(i), identity_type::AGENT)));
    keys.push((CANON.to_owned(), identity_type::NODE));
    keys.push((room(0), identity_type::AGENT));
    let refs: Vec<(&str, &str)> = keys.iter().map(|(k, t)| (k.as_str(), *t)).collect();
    dyn_register_fixture_keys(dir, &refs).await;
    let (mut rows, mut bytes) = (0usize, 0usize);
    // delegates_to: the canonical + every node owned by a user, agent bindings,
    // and (below) one root acceptance per user.
    dyn_seed_owner_binding(dir, &user(0), CANON).await;
    occurrence(dir, &user(0), CANON, device_class::SERVER).await;
    for j in 0..s.nodes {
        let owner = user(j % s.users);
        dyn_seed_owner_binding(dir, &owner, &node(j)).await;
        let class = if j % 2 == 0 {
            device_class::PHONE
        } else {
            device_class::LAPTOP
        };
        occurrence(dir, &owner, &node(j), class).await;
        rows += 1;
    }
    for k in 0..s.agent_bindings.min(s.agents) {
        let owner = user(k % s.users);
        let id = uuid::Uuid::new_v4().to_string();
        let envelope = owner_binding_envelope(&id, &owner, &agent(k));
        let _ = dyn_try_seed_scoped_attestation(
            dir,
            &id,
            &owner,
            &agent(k),
            "delegates_to",
            "federation",
            envelope,
        )
        .await;
        rows += 1;
    }
    let mut rooted: Vec<String> = (0..s.users).map(user).collect();
    rooted.push(CANON.to_owned());
    let rr: Vec<&str> = rooted.iter().map(String::as_str).collect();
    dyn_seed_common_root(dir, &rr).await;
    rows += rr.len();
    for c in 0..s.consent_rows {
        let granter = if c < s.nodes {
            CANON.to_owned()
        } else {
            user(c % s.users)
        };
        dyn_seed_consent_membership_unrooted(dir, &granter, &node(c % s.nodes)).await;
        rows += 1;
    }
    // One 4-member community (the post-upgrade `ciris-canonical`).
    let mut c = fixture_community(&room(0), &user(0));
    c.members[0].role = Some(ciris_persist::federation::admission::MEMBER_ROLE_FOUNDER.to_string());
    for m in 1..4.min(s.users) {
        c.members.push(CommunityMember {
            key_id: user(m),
            joined_at: c.founded_at,
            role: Some(ciris_persist::federation::admission::MEMBER_ROLE_FOUNDER.to_string()),
        });
    }
    dir.put_community(sign_community_fixture(&user(0), c))
        .await
        .expect("seed community");
    // The bulk: agent scores (trace plane), the canonical's small rows
    // interleaved (its per-author burst quota would serialize them otherwise),
    // and the ~23 KB supersedes-sized rows.
    let total = s.agent_scores.max(s.canon_rows);
    for j in 0..total {
        if j < s.agent_scores {
            let size = score_size(j);
            let author = agent(j % s.agents);
            let envelope = if j % 100 < s.trace_pct {
                trace_envelope(&author, j, size)
            } else {
                serde_json::json!({ "dimension": "agent:metric:v1", "body": body(size) })
            };
            seed_row(dir, &author, &author, "federation", envelope).await;
            rows += 1;
            bytes += size;
        }
        if j < s.canon_rows {
            seed_row(
                dir,
                CANON,
                &agent(j % s.agents),
                "federation",
                serde_json::json!({ "dimension": "agent:metric:v1", "body": body(600) }),
            )
            .await;
            rows += 1;
            bytes += 600;
        }
        if j < s.big_rows {
            let author = agent((j * 13) % s.agents);
            seed_row(
                dir,
                &author,
                &author,
                "federation",
                serde_json::json!({ "dimension": "agent:profile:v1", "body": body(23 * 1024) }),
            )
            .await;
            rows += 1;
            bytes += 23 * 1024;
        }
        if j % 2000 == 0 {
            eprintln!("HEAP seed_real progress j={j}/{total} rows={rows}");
        }
    }
    for i in 0..s.self_rows {
        seed_row(
            dir,
            &user(i % s.users),
            &user(i % s.users),
            "self",
            serde_json::json!({ "dimension": "user:note:v1", "body": body(400) }),
        )
        .await;
        rows += 1;
    }
    (rows, bytes)
}

fn msgs_of(
    out: crate::replication::session::ReplicationOutcome,
) -> Vec<crate::replication::protocol::ReplicationMessage> {
    use crate::replication::session::ReplicationOutcome as O;
    match out {
        O::Send(m) | O::SendAndComplete { msgs: m, .. } | O::SendThenApplied { msgs: m, .. } => m,
        _ => Vec::new(),
    }
}

#[derive(Default)]
struct RoundStats {
    frames: usize,
    frame_bytes: usize,
    max_frame: usize,
    offered: usize,
    wanted: usize,
    delivered: usize,
    delivered_bytes: usize,
    pushed: usize,
    pushed_bytes: usize,
}

/// One scripted client peer's side of a round, against the canonical's real
/// initiator `Session`. Returns what crossed the wire.
async fn one_round(
    sess: &mut crate::replication::session::Session,
    provider: &crate::replication::DirectoryStateAdapter,
    applier: &crate::replication::MutableDirectoryStateAdapter,
    peer: &str,
    held: &mut HashSet<[u8; 32]>,
    drop_deliver: bool,
    // The client's own new rows this round (content hash, wire bytes), which it
    // advertises in Summary_R and delivers against the canonical's Diff.
    own: &[([u8; 32], Vec<u8>)],
) -> RoundStats {
    use crate::replication::protocol::{DiffMessage, ReplicationMessage as M, SummaryMessage};
    use sha2::{Digest as _, Sha256};
    let mut st = RoundStats::default();
    let kind = sess.kind();
    sess.reset();
    let mut to_client = msgs_of(sess.start_round(provider).await);
    let mut replies: Vec<M> = Vec::new();
    let mut guard = 0;
    while !to_client.is_empty() && guard < 16 {
        guard += 1;
        for m in std::mem::take(&mut to_client) {
            let frame = crate::replication::wire_frame::wrap(&m);
            st.frames += 1;
            st.frame_bytes += frame.len();
            st.max_frame = st.max_frame.max(frame.len());
            drop(frame);
            match m {
                M::Summary(s) => {
                    st.offered += s.refs.len();
                    let want: Vec<[u8; 32]> = s
                        .refs
                        .iter()
                        .map(|r| r.envelope_hash)
                        .filter(|h| !held.contains(h))
                        .collect();
                    st.wanted += want.len();
                    replies.push(M::Summary(SummaryMessage {
                        kind: kind,
                        refs: own
                            .iter()
                            .enumerate()
                            .map(|(i, (h, _))| crate::replication::protocol::EnvelopeRef {
                                envelope_hash: *h,
                                seq: i as u64 + 1,
                            })
                            .collect(),
                    }));
                    replies.push(M::Diff(DiffMessage { kind: kind, want }));
                }
                M::Diff(d) => {
                    // The canonical wants the client's rows: one bounded Deliver,
                    // packed the way `pack_bounded_deliver` packs it.
                    let mut envelopes = Vec::new();
                    let mut bytes = 0usize;
                    for h in &d.want {
                        if let Some((_, w)) = own.iter().find(|(oh, _)| oh == h) {
                            if !envelopes.is_empty()
                                && bytes + w.len()
                                    > crate::replication::session::MAX_DELIVER_ENVELOPE_BYTES
                            {
                                break;
                            }
                            bytes += w.len();
                            envelopes.push(w.clone());
                        }
                    }
                    st.pushed += envelopes.len();
                    st.pushed_bytes += bytes;
                    replies.push(M::Deliver(crate::replication::protocol::DeliverMessage {
                        kind: kind,
                        envelopes,
                    }));
                }
                M::Deliver(d) => {
                    st.delivered += d.envelopes.len();
                    for e in &d.envelopes {
                        st.delivered_bytes += e.len();
                        if !drop_deliver {
                            held.insert(Sha256::digest(e).into());
                        }
                    }
                }
                _ => {}
            }
        }
        for r in std::mem::take(&mut replies) {
            to_client.extend(msgs_of(
                sess.on_message(r, provider, applier, Some(peer)).await,
            ));
        }
    }
    st
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "heap measurement harness; run explicitly"]
async fn round_harness() {
    let s = RealShape::from_env();
    let drop_deliver = knob("HEAP_DROP_DELIVER", 0) == 1;
    let proactive = knob("HEAP_PROACTIVE", 1) == 1;
    let client_new = knob("HEAP_CLIENT_NEW", 0);
    // Round kind per peer, cycled: HEAP_KINDS=revocation,community_membership_listing,...
    let kinds: Vec<EnvelopeKind> = knob_s("HEAP_KINDS", "attestation")
        .split(',')
        .map(|w| {
            EnvelopeKind::ALL
                .into_iter()
                .find(|k| k.as_wire_str() == w.trim())
                .unwrap_or_else(|| panic!("unknown kind {w}"))
        })
        .collect();
    eprintln!("HEAP kinds={:?}", kinds);
    eprintln!(
        "HEAP real-shape agents={} users={} nodes={} agent_scores={} canon_rows={} big_rows={} \
         consent={} peers={} rounds={} trace_pct={} drop_deliver={drop_deliver} proactive={proactive}",
        s.agents, s.users, s.nodes, s.agent_scores, s.canon_rows, s.big_rows, s.consent_rows,
        s.peers, s.rounds, s.trace_pct
    );
    let path = format!(
        "{}/heap-v40-db-{}.sqlite",
        knob_s("HEAP_DB_DIR", "/tmp"),
        std::process::id()
    );
    let _ = std::fs::remove_file(&path);
    let d = ciris_persist::prelude::FederationDirectorySqlite::open(&path)
        .await
        .expect("open sqlite directory");
    d.run_migrations().await.expect("migrate");
    let dir: Arc<dyn FederationDirectory> = d;

    let p = begin("seed_real");
    let (rows, bytes) = seed_real(&*dir, &s).await;
    finish(p, 0, &format!("rows={rows} body_mb={:.1}", mb(bytes)));

    let p = begin("a_boot");
    let base = CUR.load(Relaxed);
    let peers: Vec<String> = (0..s.peers).map(node).collect();
    let cohort = peers.clone();
    let cohort_cb: CohortProvider = Arc::new(move || cohort.clone());
    let publish: Vec<String> = vec![CANON.into(), user(0)];
    let bridge = Arc::new(
        FederationDirectoryReplicationBridge::with_config(
            dir.clone(),
            cohort_cb,
            BridgeConfig {
                advertise_sweep_permits: knob(
                    "HEAP_PERMITS",
                    BridgeConfig::DEFAULT_ADVERTISE_SWEEP_PERMITS,
                ),
                ..BridgeConfig::default()
            },
        )
        .with_local_key_id(Some(CANON.into()))
        .with_self_provider(Some(Arc::new(move || publish.clone())))
        // Production wiring (replication/runtime.rs): the serve-tier resolver
        // on the local identity, refreshed at the top of every
        // `list_envelope_refs_for_peer` (60 s TTL, single-flight).
        .with_serve_tier_resolver(Some(Arc::new(
            crate::replication::serve_tier::DirectoryServeTierResolver::new(
                dir.clone(),
                CANON.into(),
            ),
        )
            as Arc<dyn crate::replication::serve_tier::ServeTierResolver>)),
    );
    finish(p, base, "");
    {
        use crate::replication::serve_tier::ServeTierResolver as _;
        let resolver = crate::replication::serve_tier::DirectoryServeTierResolver::new(
            dir.clone(),
            CANON.into(),
        );
        let p = begin("st_resolve_x1");
        let t = resolver.resolve(CANON).await;
        finish(p, base, &format!("tier={t:?}"));
        let p = begin("st_resolve_x4_concurrent");
        let r = &resolver;
        let out =
            futures::future::join_all((0..4).map(|_| async move { r.resolve(CANON).await })).await;
        finish(p, base, &format!("tiers={out:?}"));
    }

    let mut lanes: Vec<_> = peers
        .iter()
        .enumerate()
        .map(|(pi, peer)| {
            let rd: Arc<dyn crate::replication::ReplicationDirectory> = bridge.clone();
            let kind = kinds[pi % kinds.len()];
            (
                peer.clone(),
                crate::replication::session::Session::new(
                    crate::replication::session::SessionRole::Initiator,
                    kind,
                )
                .with_proactive_publish(proactive),
                crate::replication::DirectoryStateAdapter::new(rd.clone()).with_peer(peer.clone()),
                crate::replication::MutableDirectoryStateAdapter::new(rd),
                HashSet::<[u8; 32]>::new(),
            )
        })
        .collect();
    PROBE_HIGH.store(
        CUR.load(Relaxed) + knob("HEAP_PROBE_HIGH_MB", 1_000_000) * 1_048_576,
        Relaxed,
    );
    PROBE.store(knob("HEAP_PROBE", 0) == 1, Relaxed);
    for round in 1..=s.rounds {
        let p = begin(&format!("r{round}_{}peers", s.peers));
        let mut tasks = Vec::new();
        for (li, (peer, mut sess, prov, app, mut held)) in lanes.drain(..).enumerate() {
            let own: Vec<([u8; 32], Vec<u8>)> = (0..client_new)
                .map(|i| {
                    use sha2::{Digest as _, Sha256};
                    let j = 100_000 + (li * 1000 + round) * 100 + i;
                    let author = agent(j % s.agents);
                    let row = build_scoped_federation_attestation(
                        &uuid::Uuid::new_v4().to_string(),
                        &author,
                        &author,
                        "scores",
                        trace_envelope(&author, j, score_size(j)),
                        "federation",
                    );
                    let wire = serde_json::to_vec(&row).expect("wire");
                    (Sha256::digest(&wire).into(), wire)
                })
                .collect();
            tasks.push(tokio::spawn(async move {
                let st =
                    one_round(&mut sess, &prov, &app, &peer, &mut held, drop_deliver, &own).await;
                ((peer, sess, prov, app, held), st)
            }));
        }
        let mut agg = RoundStats::default();
        for t in tasks {
            let (lane, st) = t.await.expect("round task");
            agg.frames += st.frames;
            agg.frame_bytes += st.frame_bytes;
            agg.max_frame = agg.max_frame.max(st.max_frame);
            agg.offered += st.offered;
            agg.wanted += st.wanted;
            agg.delivered += st.delivered;
            agg.delivered_bytes += st.delivered_bytes;
            agg.pushed += st.pushed;
            agg.pushed_bytes += st.pushed_bytes;
            lanes.push(lane);
        }
        let held: usize = lanes.iter().map(|l| l.4.len()).sum();
        finish(
            p,
            base,
            &format!(
                "offered={} wanted={} delivered={} deliver_mb={:.2} frames={} frame_mb={:.2} \
                 max_frame_kb={:.0} client_held={held} client_pushed={} push_mb={:.2} {}",
                agg.offered,
                agg.wanted,
                agg.delivered,
                mb(agg.delivered_bytes),
                agg.frames,
                mb(agg.frame_bytes),
                agg.max_frame as f64 / 1024.0,
                agg.pushed,
                mb(agg.pushed_bytes),
                counts(None)
            ),
        );
    }
    PROBE.store(false, Relaxed);
    dump_sites("rounds");
    let p = begin("d_idle_after");
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    finish(
        p,
        base,
        &format!(
            "known_hashes={} refusal_memory={}",
            bridge.known_hash_count_for_test(),
            bridge.refusal_memory_len()
        ),
    );
    drop(lanes);
    drop(bridge);
    for suffix in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{path}{suffix}"));
    }
}
