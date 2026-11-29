import sys
p = sys.argv[1]
s = open(p).read()

def rep(old, new, count=1):
    global s
    n = s.count(old)
    assert n == count, (n, old[:120])
    s = s.replace(old, new)

# ── the binding cache: stale-while-revalidate, an Arc so a refresh can outlive the turn
rep('''/// CIRISEdge#482 item 2 — the memo backing [`binding_exists_cached`]. Keyed by
/// the COMPLETE input to `hybrid_transport_binding_exists` — `(key_id, dest)` —
/// mapping to `(verdict, fetched_at)`. A plain `std::sync::Mutex` (guard never
/// held across an `.await`, keeping the inbound path #217-safe).
type BindingCache = std::sync::Mutex<HashMap<(String, [u8; 16]), (bool, std::time::Instant)>>;''',
'''/// 45.4 — a cached binding verdict younger than this is served with no
/// refresh; past it (and inside [`BINDING_CACHE_TTL`]) it is still served while
/// ONE refresh reads the directory off the event loop. A read of up to
/// `BINDING_CACHE_TTL - BINDING_CACHE_REFRESH_AFTER` (2 s) then lands before
/// the verdict expires, so a peer that keeps sending never waits on it.
const BINDING_CACHE_REFRESH_AFTER: Duration = Duration::from_secs(1);

/// CIRISEdge#482 item 2 — the memo backing [`binding_exists_cached`]. Keyed by
/// the COMPLETE input to `hybrid_transport_binding_exists` — `(key_id, dest)`.
/// A plain `std::sync::Mutex` (guard never held across an `.await`, keeping the
/// inbound path #217-safe); an `Arc` so a refresh spawned off the event loop
/// can write it back.
type BindingCache = std::sync::Mutex<HashMap<(String, [u8; 16]), BindingMemo>>;

/// One cached binding verdict ([`BindingCache`]).
#[derive(Debug, Clone, Copy)]
struct BindingMemo {
    verdict: bool,
    /// When the read that produced it BEGAN: the verdict's age, and so the
    /// revocation bound, runs from here, whatever the read took.
    read_at: std::time::Instant,
    /// A refresh is reading the directory off the loop.
    refreshing: bool,
}''')

rep('''    binding_cache: BindingCache,
    /// CIRISEdge#33 (v0.15.0) — process-wall-clock instant the''',
'''    binding_cache: Arc<BindingCache>,
    /// CIRISEdge#33 (v0.15.0) — process-wall-clock instant the''')
rep('''            binding_cache: std::sync::Mutex::new(HashMap::new()),
            started_at: std::time::Instant::now(),''',
'''            binding_cache: Arc::new(std::sync::Mutex::new(HashMap::new())),
            started_at: std::time::Instant::now(),''')

rep('''/// CIRISEdge#482 item 2 — consult a per-`(peer, dest)` TTL memo before querying
/// the rooting directory for a hybrid transport binding. The inbound attribution
/// path calls `hybrid_transport_binding_exists` once PER FRAME; a peer that is
/// actively sending re-proves the SAME `(key_id, dest)` binding on every frame,
/// so a short-TTL memo collapses that to one directory query per
/// [`BINDING_CACHE_TTL`] window (the hot receive path this optimizes).
///
/// `(key_id, dest)` is the COMPLETE input to `hybrid_transport_binding_exists`,
/// so the cache key is exact: a re-key (new `key_id`) or re-home (new `dest`)
/// changes the key and misses, re-querying live. **Staleness bound**: a binding
/// *revocation* (persist supports subject-revoked bindings) propagates to this
/// gate within one TTL window — bounded, and additive to the rooting
/// directory's own federation-propagation latency, not the sole delay. The
/// window is deliberately tight (seconds) because a stale `true` is the
/// security-relevant direction on this load-bearing E3 attribution gate; a
/// stale `false` is fail-closed (a just-rooted peer is briefly not attributed,
/// then self-heals on the next window).
async fn binding_exists_cached(
    cache: &BindingCache,
    rooting: &dyn RootingDirectory,
    key_id: &str,
    dest: [u8; 16],
) -> bool {
    {
        let guard = cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some((verdict, at)) = guard.get(&(key_id.to_string(), dest)) {
            if at.elapsed() < BINDING_CACHE_TTL {
                return *verdict;
            }
        }
    }
    let verdict = rooting.hybrid_transport_binding_exists(key_id, dest).await;
    {
        let mut guard = cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // Bound memory: prune expired entries before inserting. The live set is
        // naturally bounded by the rooted-peer population (item 1 gates entry to
        // this check), but departed peers must not accumulate.
        guard.retain(|_, (_, at)| at.elapsed() < BINDING_CACHE_TTL);
        guard.insert(
            (key_id.to_string(), dest),
            (verdict, std::time::Instant::now()),
        );
    }
    verdict
}''',
'''/// CIRISEdge#482 item 2 — consult a per-`(peer, dest)` TTL memo before querying
/// the rooting directory for a hybrid transport binding. The inbound attribution
/// path calls `hybrid_transport_binding_exists` once PER FRAME; a peer that is
/// actively sending re-proves the SAME `(key_id, dest)` binding on every frame,
/// so a short-TTL memo collapses that to one directory query per
/// [`BINDING_CACHE_TTL`] window (the hot receive path this optimizes).
///
/// 45.4 — **stale-while-revalidate.** A verdict past
/// [`BINDING_CACHE_REFRESH_AFTER`] is still served while one refresh reads the
/// directory in a spawned task, so a peer that keeps sending never waits on a
/// slow read inside the event loop's turn (the iOS receiver's 0.3–2 s reads
/// stood the whole loop still once per window). Only a miss or an EXPIRED
/// verdict reads inline. `fresh` reads the directory now whatever the memo
/// holds: the A/V plane's off-loop check ([`spawn_av_check`]), whose verdict
/// must be as new as its read.
///
/// `(key_id, dest)` is the COMPLETE input to `hybrid_transport_binding_exists`,
/// so the cache key is exact: a re-key (new `key_id`) or re-home (new `dest`)
/// changes the key and misses, re-querying live. **Staleness bound**: a verdict
/// is served at most [`BINDING_CACHE_TTL`] after the START of the read that
/// produced it, so a binding *revocation* (persist supports subject-revoked
/// bindings) that lands in this node's store at `R` stops attribution here by
/// `R + BINDING_CACHE_TTL` — bounded, and additive to the rooting directory's
/// own federation-propagation latency, not the sole delay. The window is
/// deliberately tight (seconds) because a stale `true` is the
/// security-relevant direction on this load-bearing E3 attribution gate; a
/// stale `false` is fail-closed (a just-rooted peer is briefly not attributed,
/// then self-heals on the next window).
async fn binding_exists_cached(
    cache: &Arc<BindingCache>,
    rooting: &Arc<dyn RootingDirectory>,
    key_id: &str,
    dest: [u8; 16],
    fresh: bool,
) -> bool {
    if !fresh {
        let now = std::time::Instant::now();
        let mut guard = cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(memo) = guard.get_mut(&(key_id.to_string(), dest)) {
            let age = now.saturating_duration_since(memo.read_at);
            if age < BINDING_CACHE_REFRESH_AFTER {
                return memo.verdict;
            }
            if age < BINDING_CACHE_TTL {
                if !memo.refreshing {
                    memo.refreshing = true;
                    let (cache, rooting, key_id) =
                        (Arc::clone(cache), Arc::clone(rooting), key_id.to_owned());
                    tokio::spawn(crate::read_caller::scoped(
                        crate::read_caller::Site::TransportAttribution,
                        async move {
                            read_binding(&cache, &*rooting, &key_id, dest).await;
                        },
                    ));
                }
                return memo.verdict;
            }
        }
    }
    read_binding(cache, &**rooting, key_id, dest).await
}

/// Read `(key_id, dest)`'s binding from the directory and memo it, stamped
/// with the read's START. A slower read that lands after a newer one leaves
/// the newer verdict.
async fn read_binding(
    cache: &BindingCache,
    rooting: &dyn RootingDirectory,
    key_id: &str,
    dest: [u8; 16],
) -> bool {
    let read_at = std::time::Instant::now();
    let verdict = rooting.hybrid_transport_binding_exists(key_id, dest).await;
    let mut guard = cache
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    // Bound memory: prune expired entries before inserting. The live set is
    // naturally bounded by the rooted-peer population (item 1 gates entry to
    // this check), but departed peers must not accumulate.
    guard.retain(|_, m| m.read_at.elapsed() < BINDING_CACHE_TTL);
    let key = (key_id.to_string(), dest);
    if !guard.get(&key).is_some_and(|m| m.read_at > read_at) {
        guard.insert(
            key,
            BindingMemo {
                verdict,
                read_at,
                refreshing: false,
            },
        );
    }
    verdict
}''')

# ── EventCtx: what the gate needs, ownable
rep('''    peers: &'a Mutex<HashMap<String, RootedPeer>>,
    established_links: &'a Mutex<HashSet<LinkId>>,
    /// CIRISEdge#353b/v13.6.1''',
'''    peers: &'a Arc<Mutex<HashMap<String, RootedPeer>>>,
    established_links: &'a Mutex<HashSet<LinkId>>,
    /// CIRISEdge#353b/v13.6.1''')
rep('''    rooting: Option<&'a dyn RootingDirectory>,
    /// v19.0.0 — the transport's hybrid policy, so the durable-store heal can''',
'''    rooting: Option<&'a dyn RootingDirectory>,
    /// 45.4 — the same directory as an `Arc`, so the A/V plane's attribution
    /// check can run off the event loop ([`spawn_av_check`]).
    rooting_arc: Option<&'a Arc<dyn RootingDirectory>>,
    /// v19.0.0 — the transport's hybrid policy, so the durable-store heal can''')
rep('''    binding_cache: &'a BindingCache,
    /// CIRISEdge#482 item 3 — hand-off channel to the announce cold-start''',
'''    binding_cache: &'a Arc<BindingCache>,
    /// CIRISEdge#482 item 3 — hand-off channel to the announce cold-start''')
rep('''            rooting: self.rooting.as_deref(),
            hybrid_policy: self.hybrid_policy,
            binding_cache: &self.binding_cache,''',
'''            rooting: self.rooting.as_deref(),
            rooting_arc: self.rooting.as_ref(),
            hybrid_policy: self.hybrid_policy,
            binding_cache: &self.binding_cache,''')

rep('''impl EventCtx<'_> {
    /// CIRISEdge#853 — the per-link maps a close clears.''',
'''/// 45.4 — what THE attribution gate ([`gate_attribution`]) reads: the peers
/// map, the rooting directory and its binding memo, the hybrid policy. One
/// borrowed shape, so the envelope path (on the loop) and the A/V plane's
/// check (off it) run the same function.
#[derive(Clone, Copy)]
struct GateDeps<'a> {
    peers: &'a Mutex<HashMap<String, RootedPeer>>,
    rooting: Option<&'a Arc<dyn RootingDirectory>>,
    binding_cache: &'a Arc<BindingCache>,
    hybrid_policy: HybridPolicy,
}

/// 45.4 — [`GateDeps`], owned, for a task off the event loop.
struct OwnedGateDeps {
    peers: Arc<Mutex<HashMap<String, RootedPeer>>>,
    rooting: Option<Arc<dyn RootingDirectory>>,
    binding_cache: Arc<BindingCache>,
    hybrid_policy: HybridPolicy,
}

impl OwnedGateDeps {
    fn deps(&self) -> GateDeps<'_> {
        GateDeps {
            peers: &self.peers,
            rooting: self.rooting.as_ref(),
            binding_cache: &self.binding_cache,
            hybrid_policy: self.hybrid_policy,
        }
    }
}

impl EventCtx<'_> {
    /// 45.4 — the attribution gate's inputs, borrowed.
    fn gate_deps(&self) -> GateDeps<'_> {
        GateDeps {
            peers: self.peers,
            rooting: self.rooting_arc,
            binding_cache: self.binding_cache,
            hybrid_policy: self.hybrid_policy,
        }
    }

    /// 45.4 — the attribution gate's inputs, owned (a task off the loop).
    fn owned_gate_deps(&self) -> OwnedGateDeps {
        OwnedGateDeps {
            peers: Arc::clone(self.peers),
            rooting: self.rooting_arc.cloned(),
            binding_cache: Arc::clone(self.binding_cache),
            hybrid_policy: self.hybrid_policy,
        }
    }

    /// CIRISEdge#853 — the per-link maps a close clears.''')

# ── the gate takes GateDeps
rep('''                gate_attribution(ctx, link_id, key_id),
            )
            .await
        }
        // NO candidate key_id at all''',
'''                gate_attribution(ctx.gate_deps(), link_id, key_id, false),
            )
            .await
        }
        // NO candidate key_id at all''')
rep('''async fn gate_attribution(
    ctx: &EventCtx<'_>,
    link_id: LinkId,
    key_id: String,
) -> Option<crate::transport::SourceKeyId> {''',
'''async fn gate_attribution(
    ctx: GateDeps<'_>,
    link_id: LinkId,
    key_id: String,
    fresh: bool,
) -> Option<crate::transport::SourceKeyId> {''')
rep('''    let gated = match (item1, dest, ctx.rooting) {
        (Some(sid), Some(d), Some(rooting)) => {
            if binding_exists_cached(ctx.binding_cache, rooting, &key_id, d).await {''',
'''    let gated = match (item1, dest, ctx.rooting) {
        (Some(sid), Some(d), Some(rooting)) => {
            if binding_exists_cached(ctx.binding_cache, rooting, &key_id, d, fresh).await {''')
rep('''                let held_signed_route = describe_held_route(rooting, &key_id).await;''',
'''                let held_signed_route = describe_held_route(&**rooting, &key_id).await;''')
rep('''        heal_or_report_attribution_miss(ctx, &key_id, resolved, link_id, suppressed_prev).await''',
'''        heal_or_report_attribution_miss(ctx, &key_id, resolved, link_id, suppressed_prev, fresh)
            .await''')
rep('''async fn heal_or_report_attribution_miss(
    ctx: &EventCtx<'_>,
    key_id: &str,
    resolved: Option<(
        ciris_persist::federation::self_at_login::BindingProvenance,
        bool,
        u64,
    )>,
    link_id: LinkId,
    suppressed_prev: u64,
) -> Option<crate::transport::SourceKeyId> {''',
'''async fn heal_or_report_attribution_miss(
    ctx: GateDeps<'_>,
    key_id: &str,
    resolved: Option<(
        ciris_persist::federation::self_at_login::BindingProvenance,
        bool,
        u64,
    )>,
    link_id: LinkId,
    suppressed_prev: u64,
    fresh: bool,
) -> Option<crate::transport::SourceKeyId> {''')
rep('''                Some(rooting) => store_claim_roots_here(rooting, key_id, ctx.hybrid_policy).await,''',
'''                Some(rooting) => {
                    store_claim_roots_here(&**rooting, key_id, ctx.hybrid_policy).await
                }''')
rep('''                    if binding_exists_cached(ctx.binding_cache, rooting, key_id, d).await {''',
'''                    if binding_exists_cached(ctx.binding_cache, rooting, key_id, d, fresh).await {''')

open(p, 'w').write(s)
print("ok")
