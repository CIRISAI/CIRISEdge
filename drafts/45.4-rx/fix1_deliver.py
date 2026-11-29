import sys
p = sys.argv[1]
s = open(p).read()

def rep(old, new, count=1):
    global s
    n = s.count(old)
    assert n == count, (n, old[:160])
    s = s.replace(old, new)

start = s.index('''/// CIRISEdge#805 item 4 — **one inbound frame on an A/V link.**''')
end = s.index('''/// CIRISEdge#353 — choose which of a peer's live links a reply rides.''')

NEW = r'''/// 45.4 — the lane an A/V frame arrived on: the link's Channel (ordered,
/// proofed: a hello, a binding part, C3 control, media on a Channel leg) or an
/// unordered datagram (live media only). A Channel frame may wait for its
/// link's attribution; a datagram never does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AvLane {
    Channel,
    Datagram,
}

/// CIRISEdge#805 item 4 — **one inbound frame on an A/V link.**
///
/// Reached only from the `InboundPlaneRoute::Av` arm, i.e. only for a link
/// whose plane is `Av` (fixed at establishment). The frame is attributed
/// through the SAME [`gate_attribution`] a replication frame passes —
/// responder side by the link's `LinkIdentified` peer, initiator side by the
/// peer this node dialled ([`ReticulumTransport::open_av_link`]) — and an
/// unattributed frame is dropped by name. An attributed one goes to the
/// [`crate::transport::av_sink::AvSink`]: never awaited on, never blocking
/// the loop replication shares.
///
/// 45.4 — **the gate never runs in the loop's turn.** The link's verdict is
/// kept per link ([`crate::transport::av_attribution`]): served while fresh,
/// served and refreshed off the loop while stale, and not served at all past
/// its bound or before the link's first check has landed. Such a frame waits
/// (Channel) or is dropped and counted on the hop (datagram); the check's
/// result comes back to the loop ([`apply_av_verdict`]), which replays what
/// waited. A link whose identity is proven but which no binding names yet
/// holds its Channel frames for attribution, as the envelope path does
/// (`LinkSeals::hold_for_attribution`), so a dialler's hello is not lost to
/// the order its binding and its keying landed in.
///
/// There is no reassembly and no envelope parse here: an A/V chunk is one
/// Channel message by construction (CIRISEdge#720 refuses a larger one at
/// send), and the frame is opaque until the consumer opens it.
///
/// CC 5.3.3.5 E1 — `data` is `None` when a peer-dialled A/V link has just been
/// KEYED (`link_keyed`): the link is handed to the consumer then, with an empty
/// queue, so a subscriber that sends nothing after its handshake still
/// arrives. The link's claimed initiator is held to the attributed peer here
/// too: a frame from a link whose claim contradicts it is refused and the link
/// closed.
// The claim check, the keyed-link hand-off (CC 5.3.3.5 E1) and the two holds
// took it past clippy's cap; the body is one resolve-then-judge sequence and
// splitting it would separate the gate from the delivery it guards.
#[allow(clippy::too_many_lines)]
async fn deliver_av_frame(
    ctx: &EventCtx<'_>,
    link_id: LinkId,
    dest: Option<DestinationHash>,
    data: Option<Vec<u8>>,
    lane: AvLane,
) {
    use crate::transport::av_attribution::Lookup;
    let count = |label: &'static str| {
        if let Some(m) = ctx.metrics {
            m.inc_av_plane(label);
        }
    };
    let verdicts = ctx.av_sink.verdicts();
    // The key this link's verdict is for: resolved once, at the link's first
    // frame, so later frames take no lock and read no directory to find it.
    let candidate = match verdicts.key_of(link_id).filter(|k| !k.is_empty()) {
        Some(key_id) => Some(key_id),
        None => {
            // The same identified fact the envelope path reads (CC 5.3.3.5
            // E1): a binding that landed after the identify attributes the
            // link now.
            let identified = link_attribution_now(ctx, link_id).await;
            let candidate = match identified {
                Some(k) => Some(k),
                None => ctx
                    .av_dialed_peer
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .get(&link_id)
                    .cloned(),
            };
            if claim_contradicted(ctx, link_id, candidate.as_deref()).await {
                // choke-ok: `claim_contradicted` names the refusal through
                // `drop_inbound` and closes the link.
                return;
            }
            candidate
        }
    };
    // Frames already wait for this link's attribution: this one queues behind
    // them, so the link's Channel frames are delivered in order.
    let behind_held = lane == AvLane::Channel
        && data.is_some()
        && ctx.seals.awaits_attribution(link_id.into_bytes());
    let key_id = match candidate {
        // CIRISEdge#621's rule holds on this plane too: a link's source is
        // never this node.
        Some(key_id) if key_id == ctx.local_key_id => None,
        Some(key_id) if !behind_held => Some(key_id),
        _ => {
            if data.is_none() {
                // choke-ok: no frame was dropped — a keyed link whose peer is
                // not attributable YET is handed over once its identify lands
                // (the `LinkIdentified` arm) or its first frame passes the gate.
                return;
            }
            // FIX4-BEGIN
            let identified_unattributed = lane == AvLane::Channel
                && (behind_held
                    || (candidate.is_none() && ctx.node.get_remote_identity(&link_id).is_some()));
            if let (true, Some(frame)) = (identified_unattributed, data.as_ref()) {
                // The link's identity is proven but no binding names it yet
                // (the dialler's binding landing after its keying): the frame
                // waits for the attribution, bounded in frames, bytes and time
                // (`release_held` replays it, or refuses the link at the
                // budget).
                match ctx.seals.hold_for_attribution(
                    link_id.into_bytes(),
                    frame.clone(),
                    crate::transport::link_seal::SealRefusal::FirstContactOnly,
                ) {
                    Ok(()) => {
                        count(crate::observability::AV_INBOUND_HELD_FOR_ATTRIBUTION);
                        tracing::debug!(
                            link = ?link_id,
                            "A/V frame held: the link's identity is proven but no binding \
                             names it yet; replayed when it attributes"
                        );
                    }
                    Err(refusal) => {
                        count(crate::observability::AV_INBOUND_HOLD_REFUSED);
                        drop_inbound(Some(link_id), refusal.label(), &refusal.to_string());
                        seal_teardown(ctx, link_id, &refusal).await;
                    }
                }
                // choke-ok: held for attribution (replayed through this path,
                // or refused by name at the budget), or refused by name here.
                return;
            }
            // FIX4-END
            drop_av_unattributed(ctx, link_id, dest, data.as_ref().map_or(0, Vec::len), 1);
            // choke-ok: counted and named by `drop_av_unattributed`.
            return;
        }
    };
    let Some(key_id) = key_id else {
        if data.is_some() {
            drop_av_unattributed(ctx, link_id, dest, data.as_ref().map_or(0, Vec::len), 1);
        }
        // choke-ok: an own-key link is refused by name above, or there was no
        // frame to drop.
        return;
    };
    match verdicts.lookup(link_id, &key_id, std::time::Instant::now()) {
        Lookup::Serve { peer, stale, check } => {
            if let Some(ticket) = check {
                spawn_av_check(ctx, link_id, ticket);
            }
            if stale {
                count(crate::observability::AV_VERDICT_SERVED_STALE);
            }
            deliver_attributed_av(ctx, link_id, dest, data, peer).await;
        }
        Lookup::Refused { check } => {
            if let Some(ticket) = check {
                spawn_av_check(ctx, link_id, ticket);
            }
            if data.is_some() {
                drop_av_unattributed(ctx, link_id, dest, data.as_ref().map_or(0, Vec::len), 1);
            }
        }
        Lookup::Wait { check } => {
            if let Some(ticket) = check {
                spawn_av_check(ctx, link_id, ticket);
            }
            let had_frame = data.is_some();
            if lane == AvLane::Datagram {
                count(crate::observability::AV_INBOUND_DROPPED_VERDICT_PENDING);
                datagram_drop_debug(
                    link_id,
                    crate::observability::AV_INBOUND_DROPPED_VERDICT_PENDING,
                    "an A/V datagram on a link whose attribution check is running; live \
                     media is not held, dropped and counted on the hop",
                );
                ctx.av_sink.note_dropped_before_sink(link_id);
                return;
            }
            if verdicts.hold(link_id, data) {
                if had_frame {
                    count(crate::observability::AV_INBOUND_HELD_VERDICT_PENDING);
                }
                // choke-ok: held for the link's check, replayed in order by
                // `apply_av_verdict` when it lands (or dropped by name there).
                return;
            }
            if had_frame {
                count(crate::observability::AV_INBOUND_DROPPED_VERDICT_PENDING);
                drop_inbound(
                    Some(link_id),
                    crate::observability::AV_INBOUND_DROPPED_VERDICT_PENDING,
                    "an A/V frame on a link whose attribution check is running did not fit \
                     the link's bounded wait; dropped and counted on the hop",
                );
                ctx.av_sink.note_dropped_before_sink(link_id);
            }
        }
    }
}

/// `n` A/V frames (the last `bytes` long) on `link_id` whose peer did not pass
/// the #393 gate: counted, named, and counted on the link's hop counter.
fn drop_av_unattributed(
    ctx: &EventCtx<'_>,
    link_id: LinkId,
    dest: Option<DestinationHash>,
    bytes: usize,
    n: u64,
) {
    if n == 0 {
        return;
    }
    if let Some(m) = ctx.metrics {
        m.add_av_plane(DROP_AV_FRAME_UNATTRIBUTED, n);
    }
    let detail = format!(
        "{n} A/V frame(s) (the last {bytes} bytes) on link={link_id:?} dest={} whose peer did \
         not pass the #393 gate (no LinkIdentified peer and no own dial, or not Rooted∧owns_key \
         with a hybrid-bound route); not delivered to the A/V sink",
        dest.map_or_else(|| "-".to_owned(), |d| hex::encode(d.into_bytes())),
    );
    drop_inbound(Some(link_id), DROP_AV_FRAME_UNATTRIBUTED, &detail);
    // Each frame consumed a counter on the sender's side: count it, so the
    // next ADMITTED frame on this link reports the gap and the consumer's hop
    // counter skips past it once the binding recovers (Codex on #813).
    for _ in 0..n {
        ctx.av_sink.note_dropped_before_sink(link_id);
    }
}

/// 45.4 — run THE attribution gate for `link_id`'s `ticket` in a task of its
/// own, off the event loop, and send the verdict back to it
/// ([`apply_av_verdict`]). The read is fresh: the verdict's age is its read's.
fn spawn_av_check(
    ctx: &EventCtx<'_>,
    link_id: LinkId,
    ticket: crate::transport::av_attribution::CheckTicket,
) {
    let deps = ctx.owned_gate_deps();
    let landed = ctx.av_sink.verdicts().sender();
    tokio::spawn(async move {
        let read_at = std::time::Instant::now();
        let verdict = crate::read_caller::scoped(
            crate::read_caller::Site::TransportAttribution,
            gate_attribution(deps.deps(), link_id, ticket.key_id.clone(), true),
        )
        .await;
        let _ = landed.send(crate::transport::av_attribution::AvVerdictLanded {
            link_id,
            key_id: ticket.key_id,
            generation: ticket.generation,
            read_at,
            verdict,
        });
    });
}

static AV_REVOKED_LOG: std::sync::OnceLock<crate::log_throttle::LogThrottle> =
    std::sync::OnceLock::new();

/// 45.4 — apply one A/V attribution check on the event loop: record the
/// verdict, replay in order what waited for it, drop what waited by name on a
/// refusal, and close a link whose peer no longer passes.
async fn apply_av_verdict(
    ctx: &EventCtx<'_>,
    landed: crate::transport::av_attribution::AvVerdictLanded,
) {
    use crate::transport::av_attribution::Landed;
    let crate::transport::av_attribution::AvVerdictLanded {
        link_id,
        key_id,
        generation,
        read_at,
        verdict,
    } = landed;
    if let Some(m) = ctx.metrics {
        m.inc_av_plane(crate::observability::AV_VERDICT_CHECKED);
    }
    match ctx
        .av_sink
        .verdicts()
        .land(link_id, &key_id, generation, read_at, verdict)
    {
        Landed::Ignored => {}
        Landed::Attributed(held) => {
            if held.is_empty() {
                return;
            }
            let (dest, _) = resolve_inbound_link(ctx, &link_id).await;
            for frame in held {
                deliver_av_frame(ctx, link_id, dest, frame, AvLane::Channel).await;
            }
        }
        Landed::Refused { held, revoked } => {
            let (dest, _) = resolve_inbound_link(ctx, &link_id).await;
            drop_av_unattributed(ctx, link_id, dest, 0, u64::try_from(held).unwrap_or(u64::MAX));
            if revoked {
                if let Some(m) = ctx.metrics {
                    m.inc_av_plane(crate::observability::AV_ATTRIBUTION_REVOKED);
                }
                if let crate::log_throttle::ThrottleDecision::Emit { suppressed_prev } =
                    AV_REVOKED_LOG
                        .get_or_init(|| {
                            crate::log_throttle::LogThrottle::new(5, Duration::from_mins(1), 256)
                        })
                        .check(&key_id)
                {
                    tracing::warn!(
                        link = ?link_id,
                        peer = %key_id,
                        suppressed_prev,
                        "A/V link closed: a refreshed attribution check refused the peer it \
                         was delivering for (its binding no longer holds)"
                    );
                }
                let _ = ctx.node.close_link(&link_id).await;
            }
        }
    }
}

/// One A/V frame (or the keyed-link hand-off) whose link passed the gate as
/// `peer`: stamp the link live, end its link-up, and hand it to the sink.
async fn deliver_attributed_av(
    ctx: &EventCtx<'_>,
    link_id: LinkId,
    dest: Option<DestinationHash>,
    data: Option<Vec<u8>>,
    peer: crate::transport::SourceKeyId,
) {
    use crate::transport::av_sink::AvDelivery;
    let count = |label: &'static str| {
        if let Some(m) = ctx.metrics {
            m.inc_av_plane(label);
        }
    };
'''

old_fn = s[start:end]
# Keep the tail of the old function: from the liveness stamp to the end.
tail_marker = '''    // CIRISEdge#353 / #853 — an attributed A/V frame is proof the peer is alive'''
ti = old_fn.index(tail_marker)
tail = old_fn[ti:]
s = s[:start] + NEW + tail + s[end:]

# FIX 2 lands in the next commit; FIX 1 only moves the tail.
# Call sites: the lane.
rep('''        InboundPlaneRoute::Av if !is_resource => {
            deliver_av_frame(ctx, link_id, dest, Some(data)).await;
        }''',
'''        InboundPlaneRoute::Av if !is_resource => {
            deliver_av_frame(ctx, link_id, dest, Some(data), AvLane::Channel).await;
        }''')
rep('''    deliver_av_frame(ctx, link_id, dest, Some(plain)).await;
}''',
'''    deliver_av_frame(ctx, link_id, dest, Some(plain), AvLane::Datagram).await;
}''')
rep('''        LinkPlane::Av => deliver_av_frame(ctx, link_id, dest, None).await,''',
'''        LinkPlane::Av => deliver_av_frame(ctx, link_id, dest, None, AvLane::Channel).await,''')
rep('''                    if plane == LinkPlane::Av {
                        deliver_av_frame(ctx, link_id, dest, None).await;
                    }''',
'''                    if plane == LinkPlane::Av {
                        deliver_av_frame(ctx, link_id, dest, None, AvLane::Channel).await;
                    }''')

# A re-attribution changes the key an A/V verdict was for.
rep('''    ctx.seals.bind_peer(link_id.into_bytes(), &key_id);
    ctx.link_to_peer_key_id.lock().await.insert(link_id, key_id);
    true
}''',
'''    ctx.seals.bind_peer(link_id.into_bytes(), &key_id);
    ctx.link_to_peer_key_id.lock().await.insert(link_id, key_id);
    // 45.4 — an A/V verdict was for the key the link had: judge it again.
    ctx.av_sink.verdicts().reset(link_id);
    true
}''')

# The event loop: a landed check is applied on the loop, timed like any arm.
rep('''        let mut keying_done = self.keying_done.lock().await;''',
'''        let mut keying_done = self.keying_done.lock().await;
        // 45.4 — the A/V plane's attribution checks, landing from off the loop.
        let mut av_verdicts = self.av_sink.verdicts().receiver().await;''')
rep('''                    while let Ok(done) = keying_done.try_recv() {
                        apply_keying(done, &ctx).await;
                    }
                    while let Ok(event) = events.try_recv() {''',
'''                    while let Ok(done) = keying_done.try_recv() {
                        apply_keying(done, &ctx).await;
                    }
                    while let Ok(landed) = av_verdicts.try_recv() {
                        apply_av_verdict(&ctx, landed).await;
                    }
                    while let Ok(event) = events.try_recv() {''')
rep('''                Some(done) = keying_done.recv() => {
                    let began = std::time::Instant::now();
                    apply_keying(done, &ctx).await;
                    observe(EventLabel::KeyingApplied, began);
                }''',
'''                Some(done) = keying_done.recv() => {
                    let began = std::time::Instant::now();
                    apply_keying(done, &ctx).await;
                    observe(EventLabel::KeyingApplied, began);
                }
                Some(landed) = av_verdicts.recv() => {
                    let began = std::time::Instant::now();
                    apply_av_verdict(&ctx, landed).await;
                    observe(EventLabel::AvVerdict, began);
                }''')

if len(sys.argv) > 2 and sys.argv[2] == "no-hold":
    a = s.index("            // FIX4-BEGIN\n")
    b = s.index("            // FIX4-END\n") + len("            // FIX4-END\n")
    s = s[:a] + s[b:]
    rep('''    let behind_held = lane == AvLane::Channel
        && data.is_some()
        && ctx.seals.awaits_attribution(link_id.into_bytes());''', '''    let behind_held = false;''')
else:
    s = s.replace("            // FIX4-BEGIN\n", "").replace("            // FIX4-END\n", "")
open(p, 'w').write(s)
print("ok")
