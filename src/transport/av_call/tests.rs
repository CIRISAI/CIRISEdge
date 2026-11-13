use std::sync::Arc;

use ciris_persist::encrypted_kv::XChaChaKvStore;

use super::*;
use crate::mls::cohort_group::mint_cohort_key_material;
use crate::mls::ScopeStateProvider;
use crate::transport::av_keep::UnwiredRegistrar;
use crate::transport::realtime_av::{open_av_inner as open_inner, CODEC_OPAQUE};

const S1: StreamId = StreamId([0x51; 32]);
const S2: StreamId = StreamId([0x52; 32]);

fn frame(stream: StreamId, epoch: u64, seq: u64) -> ReceivedFrame {
    ReceivedFrame {
        publisher: "pub".to_owned(),
        stream,
        epoch: Epoch(epoch),
        chunk_seq: ChunkSeq(seq),
        codec_id: CODEC_OPAQUE,
        layer: ChunkLayer::BASE,
        bytes: format!("{epoch}:{seq}").into_bytes(),
        frame_seq: None,
        source_ts_ms: 0,
        audio_mark: None,
    }
}

fn keys(out: &[ReceivedFrame]) -> Vec<(u64, u64)> {
    out.iter().map(|f| (f.epoch.0, f.chunk_seq.0)).collect()
}

/// In order on one leg: released at once, nothing buffered.
#[test]
fn in_order_frames_release_at_once() {
    let mut w = ReorderWindow::new();
    let t = Instant::now();
    for s in 0..5 {
        assert_eq!(keys(&w.push(frame(S1, 1, s), t)), vec![(1, s)]);
    }
    assert_eq!(w.counts().released, 5);
    assert_eq!(w.next_deadline(), None);
}

/// **The delayed-relay-leg witness (A8).** The direct leg loses every third
/// chunk; the relay leg carries every chunk, 60 ms late. The window holds the
/// direct copies past each gap until the relay copy fills it, so the stream
/// comes out strictly increasing with nothing skipped, and every relay copy
/// of a chunk already held is a counted duplicate.
#[test]
fn a_delayed_relay_leg_is_reordered_not_skipped() {
    let mut w = ReorderWindow::new();
    let t0 = Instant::now();
    let mut arrivals: Vec<(Instant, ReceivedFrame)> = Vec::new();
    for s in 0..30u64 {
        let sent = t0 + Duration::from_millis(33 * s);
        if s % 3 != 1 {
            arrivals.push((sent + Duration::from_millis(5), frame(S1, 4, s)));
        }
        arrivals.push((sent + Duration::from_millis(65), frame(S1, 4, s)));
    }
    arrivals.sort_by_key(|(at, _)| *at);
    let mut out = Vec::new();
    for (at, f) in arrivals {
        out.extend(w.tick(at));
        out.extend(w.push(f, at));
    }
    out.extend(w.tick(t0 + Duration::from_secs(5)));
    let got = keys(&out);
    let want: Vec<(u64, u64)> = (0..30).map(|s| (4, s)).collect();
    assert_eq!(got, want, "strictly increasing, every chunk once");
    let c = w.counts();
    assert_eq!(c.skipped, 0, "the window waited out the relay leg's lag");
    assert_eq!(
        c.duplicates, 20,
        "every relay copy of a direct chunk is a duplicate"
    );
    let win = w.window_for(S1);
    assert!(
        win >= Duration::from_millis(60) && win <= REORDER_WINDOW_MAX,
        "{win:?}"
    );
}

/// The window never waits out loss: a chunk missing on every leg is skipped
/// at its deadline and counted, and the stream moves on.
#[test]
fn a_chunk_lost_on_every_leg_is_skipped_at_its_deadline() {
    let mut w = ReorderWindow::new();
    let t = Instant::now();
    assert_eq!(keys(&w.push(frame(S1, 1, 0), t)), vec![(1, 0)]);
    assert!(w.push(frame(S1, 1, 2), t).is_empty(), "held behind the gap");
    assert!(w.push(frame(S1, 1, 3), t).is_empty());
    let deadline = w.next_deadline().expect("a gap is pending");
    assert!(deadline <= t + REORDER_WINDOW_MAX);
    assert!(w
        .tick(deadline.checked_sub(Duration::from_millis(1)).unwrap())
        .is_empty());
    assert_eq!(keys(&w.tick(deadline)), vec![(1, 2), (1, 3)]);
    assert_eq!(w.counts().skipped, 1);
    // The lost chunk turning up after its slot is late, not released.
    assert!(w.push(frame(S1, 1, 1), deadline).is_empty());
    assert_eq!(w.counts().late, 1);
}

/// The window is clamped: a huge measured gap caps at 400 ms, a tiny one
/// floors at 40 ms.
#[test]
fn the_window_is_clamped() {
    let mut w = ReorderWindow::new();
    let t = Instant::now();
    for s in 0..40 {
        let _ = w.push(frame(S1, 1, s), t);
        let _ = w.push(frame(S1, 1, s), t + Duration::from_secs(3));
    }
    assert_eq!(w.window_for(S1), REORDER_WINDOW_MAX);
    for s in 0..40 {
        let _ = w.push(frame(S2, 1, s), t);
        let _ = w.push(frame(S2, 1, s), t);
    }
    assert_eq!(w.window_for(S2), REORDER_WINDOW_MIN);
}

/// Streams are independent; an epoch roll (chunk_seq back to 0) releases in
/// `(epoch, chunk_seq)` order after the old epoch's tail.
#[test]
fn streams_are_independent_and_an_epoch_roll_orders_after_the_old_tail() {
    let mut w = ReorderWindow::new();
    let t = Instant::now();
    let _ = w.push(frame(S1, 1, 0), t);
    let _ = w.push(frame(S2, 7, 0), t);
    assert!(
        w.push(frame(S1, 2, 0), t).is_empty(),
        "the new epoch waits for the old tail"
    );
    assert_eq!(keys(&w.push(frame(S1, 1, 1), t)), vec![(1, 1)]);
    let out = w.tick(t + REORDER_WINDOW_MAX);
    assert_eq!(keys(&out), vec![(2, 0)]);
    assert_eq!(keys(&w.push(frame(S2, 7, 1), t)), vec![(7, 1)]);
}

#[test]
fn the_stream_hello_round_trips_and_nothing_else_parses() {
    let id = StreamId([9; 32]);
    assert_eq!(decode_hello(&encode_hello(id)), Some(id));
    assert_eq!(decode_hello(&[0u8; STREAM_HELLO_LEN]), None);
    assert_eq!(
        decode_hello(&encode_hello(id)[..STREAM_HELLO_LEN - 1]),
        None
    );
}

/// A call never reuses a stream id: a fresh join nonce is a fresh stream.
#[test]
fn every_join_is_a_new_stream() {
    let a = call_stream_id("room", "node-a", &[1; 32]);
    let b = call_stream_id("room", "node-a", &[2; 32]);
    assert_ne!(a, b);
    assert_ne!(call_stream_id("room", "node-b", &[1; 32]), a);
    assert_eq!(call_id_for_room("room"), call_id_for_room("room"));
    assert!(crate::av_addressing::is_av_stream_group(&call_group_id(
        call_id_for_room("room")
    )));
}

// ─── A3: the room's commits roll every stream ───────────────────────

fn store(tag: &[u8]) -> ScopeStateProvider {
    ScopeStateProvider::new(Arc::new(XChaChaKvStore::open_in_memory(tag).unwrap()))
}

fn ring(group: &CohortGroup) -> KeyRing {
    KeyRing {
        room_group: group.clone(),
        held: StdMutex::new(HashMap::new()),
    }
}

/// **A3.** A room of A and B; A publishes. C joins (an Add commit): A's
/// stream rolls (new DEK, chunk_seq 0), and C cannot open the last pre-Add
/// chunk. Then B is removed: A rolls again, and B cannot open the first
/// post-Remove chunk, while C can.
#[tokio::test]
async fn every_add_and_every_remove_rolls_the_stream() {
    let room = "room-a3";
    let a = CohortGroup::create(store(b"a3-a"), room, "node-a", 16)
        .await
        .unwrap();
    let (mb, kpb) = mint_cohort_key_material("node-b").unwrap();
    let add_b = a.add_member("node-b", kpb).await.unwrap();
    let b = CohortGroup::join(store(b"a3-b"), room, mb, add_b.welcome().unwrap(), 16)
        .await
        .unwrap();

    let stream = call_stream_id(room, "node-a", &[7; 32]);
    let e1 = Epoch(a.epoch().await);
    let (mut publisher, outcome) = KeptAvPublisher::create_room_keyed(
        stream,
        room,
        e1,
        stream_epoch_dek(&a, stream, e1).await.unwrap(),
        AvKeep::Unkept,
        AvKeepTarget {
            cohort_scope: "community".to_owned(),
            group_key_id: room.to_owned(),
        },
        Arc::new(UnwiredRegistrar) as Arc<dyn StreamDekRegistrar>,
        None,
    )
    .await
    .unwrap();
    assert_eq!(outcome, KeepOutcome::NotKept);
    let (_, pre_add_0) = publisher
        .seal_next(b"pre-0", CODEC_OPAQUE, ChunkLayer::BASE)
        .unwrap();
    let (seq, pre_add) = publisher
        .seal_next(b"pre-1", CODEC_OPAQUE, ChunkLayer::BASE)
        .unwrap();
    assert_eq!(seq, ChunkSeq(1));
    let ring_b = ring(&b);
    let dek = ring_b.dek(stream, e1).await.expect("B holds epoch 1");
    assert_eq!(open_inner(&pre_add_0, &dek).unwrap(), b"pre-0");

    // C joins: A commits the Add, B applies it, C joins from the Welcome.
    let (mc, kpc) = mint_cohort_key_material("node-c").unwrap();
    let add_c = a.add_member("node-c", kpc).await.unwrap();
    let _ = b.apply_remote_commit(add_c.commit()).await.unwrap();
    let c = CohortGroup::join(store(b"a3-c"), room, mc, add_c.welcome().unwrap(), 16)
        .await
        .unwrap();
    let e2 = Epoch(a.epoch().await);
    assert!(e2.0 > e1.0, "the Add moved the room's epoch");
    publisher
        .roll_room_epoch(e2, stream_epoch_dek(&a, stream, e2).await.unwrap())
        .await
        .unwrap();
    let (seq, post_add) = publisher
        .seal_next(b"post-add", CODEC_OPAQUE, ChunkLayer::BASE)
        .unwrap();
    assert_eq!(seq, ChunkSeq(0), "chunk_seq restarts at the roll (#846)");
    let ring_c = ring(&c);
    assert!(
        ring_c.dek(stream, e1).await.is_none(),
        "the joiner holds no key for any pre-Add epoch"
    );
    let c_e2 = ring_c.dek(stream, e2).await.expect("C holds the new epoch");
    assert!(
        open_inner(&pre_add, &c_e2).is_err(),
        "the joiner cannot open pre-Add chunks"
    );
    assert_eq!(open_inner(&post_add, &c_e2).unwrap(), b"post-add");
    let b_e2 = ring_b.dek(stream, e2).await.expect("B followed the Add");
    assert_eq!(open_inner(&post_add, &b_e2).unwrap(), b"post-add");

    // B is removed: A commits, C applies; B never sees the new epoch.
    let rm_b = a.remove_member("node-b").await.unwrap();
    let _ = c.apply_remote_commit(rm_b.commit()).await.unwrap();
    let e3 = Epoch(a.epoch().await);
    publisher
        .roll_room_epoch(e3, stream_epoch_dek(&a, stream, e3).await.unwrap())
        .await
        .unwrap();
    let (_, post_rm) = publisher
        .seal_next(b"post-rm", CODEC_OPAQUE, ChunkLayer::BASE)
        .unwrap();
    assert!(
        ring_b.dek(stream, e3).await.is_none(),
        "the departed member cannot derive the post-Remove key"
    );
    assert!(
        open_inner(&post_rm, &b_e2).is_err(),
        "nor open with its last key"
    );
    let c_e3 = ring_c.dek(stream, e3).await.expect("C follows the Remove");
    assert_eq!(open_inner(&post_rm, &c_e3).unwrap(), b"post-rm");
    // The publisher refuses to roll backward or sideways.
    assert!(publisher
        .roll_room_epoch(e3, stream_epoch_dek(&a, stream, e3).await.unwrap())
        .await
        .is_err());
}

/// A room-keyed publisher never commits: the per-stream MLS verbs are the
/// room's, refused by name.
#[tokio::test]
async fn a_room_keyed_publisher_never_commits() {
    let a = CohortGroup::create(store(b"rk-a"), "room-rk", "node-a", 16)
        .await
        .unwrap();
    let e = Epoch(a.epoch().await);
    let stream = call_stream_id("room-rk", "node-a", &[3; 32]);
    let mut p = crate::transport::realtime_av_runtime::AvPublisher::from_room_key(
        stream,
        "room-rk",
        e,
        stream_epoch_dek(&a, stream, e).await.unwrap(),
        Vec::new(),
    )
    .unwrap();
    assert!(p.session().is_none());
    assert!(matches!(
        p.advance_epoch(crate::transport::realtime_av_session::RosterDelta::Leave(
            "x".to_owned()
        )),
        Err(crate::transport::realtime_av_runtime::AvRuntimeError::RoomKeyed { .. })
    ));
}

// ─── 44.1: a room whose leaves are persons ────────────────────────────

/// An owner-binding door over a fixed `(node, owner)` table (persist's
/// `owner_of` / `nodes_owned_by`, which agree by construction).
struct Bound(Vec<(&'static str, &'static str)>);

#[async_trait::async_trait]
impl CallOwners for Bound {
    async fn owner_of(&self, node: &str) -> Option<String> {
        self.0
            .iter()
            .find(|(n, _)| *n == node)
            .map(|(_, o)| (*o).to_owned())
    }
    async fn nodes_owned_by(&self, person: &str) -> Result<Vec<String>, String> {
        Ok(self
            .0
            .iter()
            .filter(|(_, o)| *o == person)
            .map(|(n, _)| (*n).to_owned())
            .collect())
    }
}

/// A roster holding exactly these keys active.
struct Active(Vec<&'static str>);

#[async_trait::async_trait]
impl RoomRoster for Active {
    async fn is_active_member(&self, _room: &str, key_id: &str) -> Result<bool, String> {
        Ok(self.0.contains(&key_id))
    }
}

/// A group whose leaves are `leaves`, founded by the first.
async fn group_of(tag: &[u8], room: &str, leaves: &[&str]) -> CohortGroup {
    let g = CohortGroup::create(store(tag), room, leaves[0], 16)
        .await
        .unwrap();
    for leaf in &leaves[1..] {
        let (_material, kp) = mint_cohort_key_material(leaf).unwrap();
        // Only the leaf set is read: the commit has no one to fan out to.
        let _ = g.add_member(leaf, kp).await.unwrap();
    }
    g
}

/// The call's members: each person leaf becomes the nodes it owns, a leaf
/// that owns none stands as itself, in leaf order, once each.
#[tokio::test]
async fn call_members_are_the_leaves_nodes() {
    let owners = Bound(vec![
        ("node-a1", "person-a"),
        ("node-a2", "person-a"),
        ("node-b", "person-b"),
    ]);
    let leaves: Vec<String> = ["person-a", "node-x", "person-b", "person-c"]
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    let people = call_members(&leaves, &owners).await.unwrap();
    assert_eq!(
        member_ids(&people),
        vec!["node-a1", "node-a2", "node-x", "node-b", "person-c"]
    );
    // §h D: each member's person is the leaf its owner row names, or itself.
    assert_eq!(
        people,
        [
            ("node-a1", "person-a"),
            ("node-a2", "person-a"),
            ("node-x", "node-x"),
            ("node-b", "person-b"),
            ("person-c", "person-c"),
        ]
        .map(|(m, p)| (m.to_owned(), p.to_owned()))
    );
}

/// The join's admission over both leaf models.
#[tokio::test]
async fn admit_takes_a_node_for_its_verified_owner_only() {
    let room = "room-pl";
    let owners = Bound(vec![
        ("node-a", "person-a"),
        ("node-b", "person-b"),
        ("node-z", "person-z"),
    ]);
    let persons = group_of(b"pl-p", room, &["person-a", "person-b"]).await;
    let roster = Active(vec!["person-a", "person-b"]);
    // A node attending as itself is in the room as its owner: the roster is
    // asked about the person.
    let (leaves, members) = admit(room, "node-a", "node-a", &persons, &roster, &owners)
        .await
        .expect("node-a for person-a");
    assert_eq!(leaves, vec!["person-a", "person-b"]);
    assert_eq!(member_ids(&members), vec!["node-a", "node-b"]);
    // Attending as its owner.
    admit(room, "node-b", "person-b", &persons, &roster, &owners)
        .await
        .expect("node-b as person-b");
    // Its owner is no leaf.
    assert!(matches!(
        admit(room, "node-z", "node-z", &persons, &roster, &owners).await,
        Err(CallError::NotARoomMember { key_id, .. }) if key_id == "node-z"
    ));
    // It acts for a leaf it is not bound to.
    assert!(matches!(
        admit(room, "node-z", "person-a", &persons, &roster, &owners).await,
        Err(CallError::NotARoomMember { key_id, .. }) if key_id == "node-z" || key_id == "person-a"
    ));
    assert!(matches!(
        admit(room, "node-a", "person-b", &persons, &roster, &owners).await,
        Err(CallError::NotARoomMember { key_id, .. }) if key_id == "person-b"
    ));
    // The owner is a leaf but not on the active roster.
    assert!(matches!(
        admit(room, "node-a", "node-a", &persons, &Active(vec!["person-b"]), &owners).await,
        Err(CallError::ConsentMissing { key_id, .. }) if key_id == "person-a"
    ));
    // Node leaves: unchanged.
    let nodes = group_of(b"pl-n", room, &["node-a", "node-b"]).await;
    let (_, members) = admit(
        room,
        "node-a",
        "node-a",
        &nodes,
        &Active(vec!["node-a"]),
        &owners,
    )
    .await
    .expect("a node leaf");
    assert_eq!(member_ids(&members), vec!["node-a", "node-b"]);
    admit(room, "node-b", "person-b", &nodes, &roster, &owners)
        .await
        .expect("a node leaf attending as its owner");
}

/// **44.1** — a room and its call, installed for the same members at the
/// same epoch in one table, never collide: the call's addresses are derived
/// from the call's own secret, not the room's (the field refusal was
/// `address collision on member … (epoch 1) — reused exporter_secret?`).
#[tokio::test]
async fn a_call_s_addresses_are_never_its_room_s() {
    use crate::scope_addressing::{ScopeAddressTable, ScopePrivacyDeriver};
    let room = "room-addr";
    let g = group_of(b"addr", room, &["node-a", "node-b"]).await;
    let table = ScopeAddressTable::new(Arc::new(ScopePrivacyDeriver));
    // The room, as `ensure_room_addresses` installs it.
    let room_snap = crate::cohort_addressing::snapshot(&g).await.unwrap();
    let room_scope = crate::cohort_addressing::scope_for(room);
    table
        .install_group(
            &room_scope,
            &room_snap.group_id,
            room_snap.epoch,
            &room_snap.destination_secret,
            &room_snap.members,
        )
        .expect("the room's addresses");
    // Its call, for the same members at the same epoch.
    let call_group = call_group_id(call_id_for_room(room));
    let call_snap = room_snapshot(&g, &call_group, &room_snap.members)
        .await
        .unwrap();
    assert_eq!(call_snap.epoch, room_snap.epoch);
    assert_ne!(call_snap.destination_secret, room_snap.destination_secret);
    let call_scope = CohortScope::Cohort {
        cohort_id: room.to_owned(),
    };
    table
        .install_group(
            &call_scope,
            &call_group,
            call_snap.epoch,
            &call_snap.destination_secret,
            &call_snap.members,
        )
        .expect("the call installs beside its room");
    for m in ["node-a", "node-b"] {
        let at_room = table
            .send_address(&room_scope, &room_snap.group_id, m)
            .unwrap();
        let at_call = table.send_address(&call_scope, &call_group, m).unwrap();
        assert_ne!(at_room, at_call, "{m}'s call address is its room address");
    }
    // Deterministic, and bound to the call's group id.
    let again = room_snapshot(&g, &call_group, &room_snap.members)
        .await
        .unwrap();
    assert_eq!(again.destination_secret, call_snap.destination_secret);
    assert_ne!(
        crate::transport::av_call_key::call_destination_secret(
            &room_snap.destination_secret,
            &call_group_id(call_id_for_room("room-other")),
        )
        .unwrap(),
        call_snap.destination_secret
    );
}

/// CC 5.3.3.2.1 (rc17) — for `0x04` (temporal-layered) `t = 0` is the base:
/// what a standby child, a shed leg and a tier-2 own call carry, as `(0, 0,
/// 0)` is for every layered class and every chunk is for codec-opaque.
#[test]
fn temporal_layer_zero_is_the_base_for_standby_and_shed() {
    use crate::transport::realtime_av::{ChunkLayer, CODEC_TEMPORAL_LAYERED};
    let t = |temporal| ChunkLayer {
        spatial: 0,
        temporal,
        quality: 0,
    };
    assert!(is_base_or_audio(CODEC_TEMPORAL_LAYERED, t(0)));
    for e in 1..=3 {
        assert!(!is_base_or_audio(CODEC_TEMPORAL_LAYERED, t(e)), "t={e}");
    }
    assert!(is_base_or_audio(CODEC_OPAQUE, ChunkLayer::BASE));
}

/// A binding as `Attendance` reads it: only its verified fields matter
/// (`publisher`, `stream`, `replaces`, `end`).
fn attendance_binding(
    publisher: &str,
    stream: u8,
    replaces: Option<u8>,
    end: Option<crate::transport::av_chunk_auth::SignedEnd>,
) -> StreamKeyBinding {
    StreamKeyBinding {
        room: "room".to_owned(),
        publisher: publisher.to_owned(),
        join_nonce: [stream; 32],
        stream: StreamId([stream; 32]),
        epoch: Epoch(1),
        chunk_key: [0; 32],
        sig_ed25519: Vec::new(),
        sig_ml_dsa_65: Vec::new(),
        codecs: None,
        replaces: replaces.map(|r| StreamId([r; 32])),
        end,
        final_seq: end.map(|_| 0),
        kind: 0,
        framing: 0,
        explicit_v2: false,
        v3: None,
    }
}

/// The `StreamAdded` a first binding of `publisher`'s stream `[s; 32]` is.
fn added(publisher: &str, s: u8) -> Vec<CallEvent> {
    vec![CallEvent::StreamAdded {
        publisher: publisher.to_owned(),
        stream: StreamId([s; 32]),
        kind: 0,
    }]
}

/// v45 — a signed end's verdict waits [`END_VERDICT_AFTER`] (the longest
/// reorder window) after it lands: not due a moment before, due at it, once.
#[test]
fn a_signed_end_waits_the_reorder_window_for_its_verdict() {
    use crate::transport::av_chunk_auth::SignedEnd;
    assert_eq!(END_VERDICT_AFTER, REORDER_WINDOW_MAX);
    let mut a = Attendance::default();
    let t = Instant::now();
    let end = attendance_binding("bob", 1, None, Some(SignedEnd::Left));
    a.defer_end(&end, t);
    assert!(
        a.due_ends(t + END_VERDICT_AFTER.saturating_sub(Duration::from_millis(1)))
            .is_empty(),
        "a tail chunk may still be in the window"
    );
    let due = a.due_ends(t + END_VERDICT_AFTER);
    assert_eq!(due.len(), 1);
    assert_eq!(due[0].stream, end.stream);
    assert!(a.due_ends(t + END_VERDICT_AFTER * 4).is_empty(), "once");
}

/// v45 — a signed end is `AttendeeLeft` with its cause (and whether its tail
/// arrived), once per (attendee, stream); `Removed` and `Lost` fire once too,
/// and never after a signed end.
#[test]
fn a_signed_end_is_attendee_left_with_its_cause_once() {
    use crate::transport::av_chunk_auth::SignedEnd;
    let mut a = Attendance::default();
    let s1 = StreamId([1; 32]);
    assert_eq!(
        a.on_bound(
            "me",
            &attendance_binding("bob", 1, None, None),
            None,
            true,
            false
        ),
        added("bob", 1),
        "a first binding is StreamAdded, never presence"
    );
    assert_eq!(a.streams.get("bob"), Some(&vec![s1]));
    let ev = a.on_bound(
        "me",
        &attendance_binding("bob", 1, None, Some(SignedEnd::Backgrounded)),
        None,
        true,
        true,
    );
    assert_eq!(
        ev,
        [CallEvent::AttendeeLeft {
            key_id: "bob".into(),
            stream: s1,
            cause: LeaveCause::Backgrounded,
            truncated: true,
        }]
    );
    assert!(!a.streams.contains_key("bob"));
    assert!(
        a.left("bob", s1, LeaveCause::Lost, true, false).is_none(),
        "once"
    );
    // Removed, once.
    let s2 = StreamId([2; 32]);
    let _ = a.on_bound(
        "me",
        &attendance_binding("carol", 2, None, None),
        None,
        true,
        false,
    );
    assert_eq!(
        a.left("carol", s2, LeaveCause::Removed, true, false),
        Some(CallEvent::AttendeeLeft {
            key_id: "carol".into(),
            stream: s2,
            cause: LeaveCause::Removed,
            truncated: false,
        })
    );
    assert!(a
        .left("carol", s2, LeaveCause::Removed, true, false)
        .is_none());
    // Own bindings say nothing.
    assert!(a
        .on_bound(
            "me",
            &attendance_binding("me", 3, None, Some(SignedEnd::Left)),
            None,
            true,
            false
        )
        .is_empty());
}

/// CC: `end = 0` is not proof of presence. A stream this node never heard a
/// chunk of (a late joiner handed an old binding of a stream since gone) is
/// no attendee: neither its end nor its loss nor its removal is an
/// `AttendeeLeft`, and it stays ended (it never fires later).
#[test]
fn a_binding_alone_is_no_presence() {
    use crate::transport::av_chunk_auth::SignedEnd;
    let mut a = Attendance::default();
    let s = StreamId([4; 32]);
    let _ = a.on_bound(
        "me",
        &attendance_binding("dave", 4, None, None),
        None,
        false,
        false,
    );
    assert!(a.left("dave", s, LeaveCause::Lost, false, false).is_none());
    assert!(
        a.left("dave", s, LeaveCause::Removed, true, false)
            .is_none(),
        "ended"
    );
    let ev = a.on_bound(
        "me",
        &attendance_binding("erin", 5, None, Some(SignedEnd::Left)),
        None,
        false,
        false,
    );
    assert!(ev.is_empty(), "a signed end of a stream never heard");
}

/// v45 — a share is a second stream with no `replaces`: binding it ends
/// nothing and replaces nothing. Its signed end is `StreamEnded` (the camera
/// stays live, no leave); the camera's end, now the last stream, is
/// `AttendeeLeft`. Lost or removed with both live: one `AttendeeLeft`,
/// naming the oldest (the camera).
#[test]
#[allow(clippy::too_many_lines)] // one story, told in order
fn a_share_is_a_second_stream_and_its_end_is_no_leave() {
    use crate::transport::av_chunk_auth::SignedEnd;
    let mut a = Attendance::default();
    let (cam, share) = (StreamId([1; 32]), StreamId([7; 32]));
    for s in [1, 7] {
        let ev = a.on_bound(
            "me",
            &attendance_binding("bob", s, None, None),
            None,
            true,
            false,
        );
        assert_eq!(
            ev,
            added("bob", s),
            "a share is no replacement and no leave"
        );
    }
    assert_eq!(a.streams.get("bob"), Some(&vec![cam, share]));
    let ev = a.on_bound(
        "me",
        &attendance_binding("bob", 7, None, Some(SignedEnd::Ended)),
        None,
        true,
        false,
    );
    assert_eq!(
        ev,
        [CallEvent::StreamEnded {
            publisher: "bob".into(),
            stream: share,
            cause: LeaveCause::Ended,
            truncated: false,
        }]
    );
    assert_eq!(
        a.streams.get("bob"),
        Some(&vec![cam]),
        "the camera is untouched"
    );
    let ev = a.on_bound(
        "me",
        &attendance_binding("bob", 1, None, Some(SignedEnd::Backgrounded)),
        None,
        true,
        false,
    );
    assert_eq!(
        ev,
        [CallEvent::AttendeeLeft {
            key_id: "bob".into(),
            stream: cam,
            cause: LeaveCause::Backgrounded,
            truncated: false,
        }]
    );
    // Carol: camera heard, share never heard; lost with both live.
    let (c_cam, c_share) = (StreamId([2; 32]), StreamId([8; 32]));
    for s in [2, 8] {
        let _ = a.on_bound(
            "me",
            &attendance_binding("carol", s, None, None),
            None,
            true,
            false,
        );
    }
    let ev = a.leave_all("carol", LeaveCause::Lost, |s| s == c_cam);
    assert_eq!(
        ev,
        Some(CallEvent::AttendeeLeft {
            key_id: "carol".into(),
            stream: c_cam,
            cause: LeaveCause::Lost,
            truncated: false,
        })
    );
    assert!(a
        .leave_all("carol", LeaveCause::Removed, |_| true)
        .is_none());
    assert!(
        a.left("carol", c_share, LeaveCause::Left, true, false)
            .is_none(),
        "once"
    );
    // A share never heard ends with no event; the attendee stays.
    let _ = a.on_bound(
        "me",
        &attendance_binding("dan", 3, None, None),
        None,
        true,
        false,
    );
    let _ = a.on_bound(
        "me",
        &attendance_binding("dan", 9, None, None),
        None,
        false,
        false,
    );
    assert!(a
        .left("dan", StreamId([9; 32]), LeaveCause::Left, false, false)
        .is_none());
    assert_eq!(a.streams.get("dan"), Some(&vec![StreamId([3; 32])]));
    // CC (rc18): `end = 3` on the LAST stream is still no leave (presence is
    // reachability): StreamEnded, and erin still attends until lost.
    let _ = a.on_bound(
        "me",
        &attendance_binding("erin", 4, None, None),
        None,
        true,
        false,
    );
    let ev = a.on_bound(
        "me",
        &attendance_binding("erin", 4, None, Some(SignedEnd::Ended)),
        None,
        true,
        false,
    );
    assert_eq!(
        ev,
        [CallEvent::StreamEnded {
            publisher: "erin".into(),
            stream: StreamId([4; 32]),
            cause: LeaveCause::Ended,
            truncated: false,
        }]
    );
    assert_eq!(a.streams.get("erin"), Some(&Vec::new()), "still attending");
    assert_eq!(
        a.leave_all("erin", LeaveCause::Lost, |_| false),
        Some(CallEvent::AttendeeLeft {
            key_id: "erin".into(),
            stream: StreamId([4; 32]),
            cause: LeaveCause::Lost,
            truncated: false,
        }),
        "lost later: one AttendeeLeft naming its last stream"
    );
    // A leave value on a non-final stream is that stream's end only.
    for s in [10, 11] {
        let _ = a.on_bound(
            "me",
            &attendance_binding("finn", s, None, None),
            None,
            true,
            false,
        );
    }
    let ev = a.on_bound(
        "me",
        &attendance_binding("finn", 11, None, Some(SignedEnd::Left)),
        None,
        true,
        false,
    );
    assert!(matches!(
        ev.as_slice(),
        [CallEvent::StreamEnded {
            cause: LeaveCause::Left,
            ..
        }]
    ));
    assert!(matches!(
        a.on_bound(
            "me",
            &attendance_binding("finn", 10, None, Some(SignedEnd::Left)),
            None,
            true,
            false
        )
        .as_slice(),
        [CallEvent::AttendeeLeft {
            cause: LeaveCause::Left,
            ..
        }]
    ));
}

/// v45 (CC review of desktop sharing) — a phone sharing its screen
/// backgrounds its camera: `end = 2` on the camera while the same member's
/// share is live is `StreamEnded { camera, backgrounded }`, never
/// `AttendeeLeft`; the share stays live. When the share then ends with the
/// leave (the member hangs up), that last stream's end is `AttendeeLeft`.
#[test]
fn a_backgrounded_camera_beside_a_live_share_is_no_leave() {
    use crate::transport::av_chunk_auth::SignedEnd;
    let mut a = Attendance::default();
    let (cam, share) = (StreamId([20; 32]), StreamId([21; 32]));
    for s in [20, 21] {
        let _ = a.on_bound(
            "me",
            &attendance_binding("pat", s, None, None),
            None,
            true,
            false,
        );
    }
    let ev = a.on_bound(
        "me",
        &attendance_binding("pat", 20, None, Some(SignedEnd::Backgrounded)),
        None,
        true,
        false,
    );
    assert_eq!(
        ev,
        [CallEvent::StreamEnded {
            publisher: "pat".into(),
            stream: cam,
            cause: LeaveCause::Backgrounded,
            truncated: false,
        }]
    );
    assert_eq!(
        a.streams.get("pat"),
        Some(&vec![share]),
        "the share plays on"
    );
    let ev = a.on_bound(
        "me",
        &attendance_binding("pat", 21, None, Some(SignedEnd::Backgrounded)),
        None,
        true,
        false,
    );
    assert!(matches!(
        ev.as_slice(),
        [CallEvent::AttendeeLeft {
            cause: LeaveCause::Backgrounded,
            ..
        }]
    ));
}

/// v45 — a signed `replaces` of the same publisher's stream is
/// `StreamReplaced` and no leave; the old stream can then never leave. A
/// `replaces` naming a stream another publisher's binding named is no
/// replacement; a second stream with no `replaces` ends nothing.
#[test]
fn a_replacement_is_not_a_leave() {
    let mut a = Attendance::default();
    let _ = a.on_bound(
        "me",
        &attendance_binding("bob", 1, None, None),
        None,
        true,
        false,
    );
    let ev = a.on_bound(
        "me",
        &attendance_binding("bob", 2, Some(1), None),
        Some("bob"),
        true,
        false,
    );
    assert_eq!(
        ev,
        [CallEvent::StreamReplaced {
            publisher: "bob".into(),
            old: StreamId([1; 32]),
            new: StreamId([2; 32]),
        }]
    );
    assert_eq!(a.streams.get("bob"), Some(&vec![StreamId([2; 32])]));
    assert!(
        a.left("bob", StreamId([1; 32]), LeaveCause::Lost, true, false)
            .is_none(),
        "the replaced stream never leaves"
    );
    let _ = a.on_bound(
        "me",
        &attendance_binding("carol", 5, None, None),
        None,
        true,
        false,
    );
    let ev = a.on_bound(
        "me",
        &attendance_binding("mallory", 6, Some(5), None),
        Some("carol"),
        true,
        false,
    );
    assert_eq!(
        ev,
        added("mallory", 6),
        "no replacement of another's stream"
    );
    assert!(!a.ended.contains(&("carol".to_owned(), StreamId([5; 32]))));
    let ev = a.on_bound(
        "me",
        &attendance_binding("carol", 7, None, None),
        None,
        true,
        false,
    );
    assert_eq!(ev, added("carol", 7));
    assert!(!a.ended.contains(&("carol".to_owned(), StreamId([5; 32]))));
}

/// **45.1 design §a I1 (the twin's inference, held).** One path, a parent
/// that filters the temporal layer `t1` (a layer cap, a standby, a shed
/// leg): every `t1` chunk is a `chunk_seq` gap that will never be filled,
/// and the audio chunk behind it waits out the whole window, which on one
/// path never learns (no duplicate ever feeds the gap) and so stays at
/// twice the 50 ms prior. Each filtered chunk is also booked a skip.
#[test]
fn a_filtered_layer_gap_delays_the_next_audio_chunk_by_the_window() {
    /// The t0 chunk of a cycle: released at once (it is `next`).
    fn out_of(w: &mut ReorderWindow, at: Instant, seq: u64) {
        assert_eq!(keys(&w.push(frame(S1, 1, seq), at)), vec![(1, seq)]);
    }
    let mut w = ReorderWindow::new();
    let t0 = Instant::now();
    let prior_window = REORDER_GAP_PRIOR * 2;
    assert_eq!(w.window_for(S1), prior_window, "the prior on a new stream");
    // One cycle every 150 ms (longer than the window, so the clock only moves
    // forward): t0 video at seq 3k (sent), t1 video at 3k+1 (filtered
    // upstream, never sent on this path), audio at 3k+2 (sent).
    for k in 0..20u64 {
        let at = t0 + Duration::from_millis(150 * k);
        out_of(&mut w, at, 3 * k);
        assert!(
            w.push(frame(S1, 1, 3 * k + 2), at).is_empty(),
            "cycle {k}: the audio chunk is held behind the filtered t1"
        );
        let due = w.next_deadline().expect("the filtered chunk is a gap");
        assert_eq!(due, at + prior_window, "cycle {k}: held the whole window");
        let before = due.checked_sub(Duration::from_millis(1)).expect("after t0");
        assert!(w.tick(before).is_empty());
        assert_eq!(keys(&w.tick(due)), vec![(1, 3 * k + 2)]);
        assert_eq!(w.window_for(S1), prior_window, "one path never learns");
    }
    assert_eq!(w.counts().skipped, 20, "every filtered chunk booked a skip");
}

/// 45.1 design §d: connecting until first reached, up while reached, lost
/// once it was up and no longer is, up again when it comes back.
#[test]
fn leg_state_transitions() {
    use LegState::{Connecting, Lost, Up};
    // Outside a handover (args: prev, ever_up, up, handover).
    assert_eq!(next_leg_state(None, false, false, false), Connecting);
    assert_eq!(
        next_leg_state(Some(Connecting), false, false, false),
        Connecting
    );
    assert_eq!(next_leg_state(Some(Connecting), false, true, false), Up);
    assert_eq!(next_leg_state(Some(Up), true, true, false), Up);
    assert_eq!(next_leg_state(Some(Up), true, false, false), Lost);
    assert_eq!(next_leg_state(Some(Lost), true, false, false), Lost);
    assert_eq!(next_leg_state(Some(Lost), true, true, false), Up);
    assert_eq!(next_leg_state(None, false, true, false), Up);
    // Inside a handover a member being re-dialled reads Connecting, never
    // Lost; once it closes, one that was up and is still unreachable is Lost.
    assert_eq!(next_leg_state(Some(Up), true, false, true), Connecting);
    assert_eq!(next_leg_state(Some(Lost), true, false, true), Connecting);
    assert_eq!(next_leg_state(Some(Connecting), true, true, true), Up);
    assert_eq!(next_leg_state(Some(Connecting), true, false, false), Lost);
    assert_eq!(
        next_leg_state(Some(Connecting), false, false, false),
        Connecting
    );
    assert_eq!(
        [Connecting, Up, Lost].map(LegState::token),
        ["connecting", "up", "lost"]
    );
}

const LEG1: [u8; 16] = [1; 16];
const LEG2: [u8; 16] = [2; 16];

/// 45.1 design §g (Q6): the same filtered-layer cycle as
/// `a_filtered_layer_gap_delays_the_next_audio_chunk_by_the_window`, but the
/// leg proves each gap: its hop counter ran unbroken from the cycle's t0
/// chunk to its audio chunk, so t1 was never sent on it. The audio chunk is
/// released at once, and the filtered chunk counts `declined`, not
/// `skipped`.
#[test]
fn a_gap_the_only_leg_proves_never_sent_is_passed_at_once() {
    let mut w = ReorderWindow::new();
    let t0 = Instant::now();
    let mut prev = None;
    for k in 0..20u64 {
        let at = t0 + Duration::from_millis(150 * k);
        assert_eq!(
            keys(&w.push_on(frame(S1, 1, 3 * k), at, LEG1, prev)),
            vec![(1, 3 * k)]
        );
        assert_eq!(
            keys(&w.push_on(frame(S1, 1, 3 * k + 2), at, LEG1, Some((1, 3 * k)))),
            vec![(1, 3 * k + 2)],
            "cycle {k}: the audio chunk is not held"
        );
        assert_eq!(w.next_deadline(), None, "nothing waits");
        prev = Some((1, 3 * k + 2));
    }
    assert_eq!(w.counts().declined, 20);
    assert_eq!(w.counts().skipped, 0);
    assert_eq!(w.counts().released, 40);
}

/// R13 — a roll on a clean leg: the new epoch's chunk 0 continues the
/// leg's account from the old epoch's last released chunk, so nothing of
/// the old epoch is waited for. Mutation (a leg that lost something, or a
/// proof that does not join what was released): the window waits, as for
/// any gap.
#[test]
fn a_roll_on_a_clean_leg_is_not_a_gap() {
    let mut w = ReorderWindow::new();
    let t = Instant::now();
    assert_eq!(
        keys(&w.push_on(frame(S1, 1, 0), t, LEG1, None)),
        vec![(1, 0)]
    );
    assert_eq!(
        keys(&w.push_on(frame(S1, 1, 1), t, LEG1, Some((1, 0)))),
        vec![(1, 1)]
    );
    assert_eq!(
        keys(&w.push_on(frame(S1, 2, 0), t, LEG1, Some((1, 1)))),
        vec![(2, 0)],
        "the new epoch is released at once"
    );
    assert_eq!(w.next_deadline(), None, "nothing waits");
    assert_eq!(w.counts().skipped, 0);
    // A proof that skips a chunk of the old epoch the leg never delivered.
    let mut w = ReorderWindow::new();
    assert_eq!(
        keys(&w.push_on(frame(S1, 1, 0), t, LEG1, None)),
        vec![(1, 0)]
    );
    assert!(
        w.push_on(frame(S1, 2, 0), t, LEG1, Some((1, 1))).is_empty(),
        "(1, 1) may still be in flight"
    );
    // A leg that lost something.
    let mut w = ReorderWindow::new();
    assert_eq!(
        keys(&w.push_on(frame(S1, 1, 0), t, LEG1, None)),
        vec![(1, 0)]
    );
    assert!(w.push_on(frame(S1, 2, 0), t, LEG1, None).is_empty(), "held");
}

/// Mutation of the above: the leg's hop counter skipped between the two
/// chunks (`clean_since` `None`: the link lost or refused something), so it
/// cannot say the gap was never sent. The gap is waited for and counted a
/// skip, as before 45.1.
#[test]
fn a_leg_that_lost_a_chunk_cannot_pass_the_gap() {
    let mut w = ReorderWindow::new();
    let t = Instant::now();
    assert_eq!(
        keys(&w.push_on(frame(S1, 1, 0), t, LEG1, None)),
        vec![(1, 0)]
    );
    assert!(w.push_on(frame(S1, 1, 2), t, LEG1, None).is_empty(), "held");
    let due = w.next_deadline().expect("a gap");
    assert_eq!(keys(&w.tick(due)), vec![(1, 2)]);
    assert_eq!((w.counts().declined, w.counts().skipped), (0, 1));
}

/// Mutation: a "never sent" that does not join what the leg accounted for
/// is refused. The leg claims its previous chunk was 1, which it never
/// delivered (0 was its last): chunk 1 may be in flight on it still.
#[test]
fn a_proof_from_a_chunk_the_leg_never_delivered_is_refused() {
    let mut w = ReorderWindow::new();
    let t = Instant::now();
    assert_eq!(
        keys(&w.push_on(frame(S1, 1, 0), t, LEG1, None)),
        vec![(1, 0)]
    );
    assert!(
        w.push_on(frame(S1, 1, 3), t, LEG1, Some((1, 2))).is_empty(),
        "1 and 2 still waited for"
    );
    assert_eq!(w.counts().declined, 0);
    // An honest proof from 0 passes it.
    let mut w = ReorderWindow::new();
    assert_eq!(
        keys(&w.push_on(frame(S1, 1, 0), t, LEG1, None)),
        vec![(1, 0)]
    );
    assert_eq!(
        keys(&w.push_on(frame(S1, 1, 3), t, LEG1, Some((1, 0)))),
        vec![(1, 3)]
    );
    assert_eq!(w.counts().declined, 2);
}

/// Mutation: one leg's "never sent" does not pass a gap another leg still
/// delivering the stream has not accounted for: a lying relay cannot make
/// the receiver skip media a second path carries. When the second leg's
/// copy of 2 arrives (it did carry 1), 1 is released, not skipped.
#[test]
fn one_legs_proof_does_not_pass_a_gap_another_leg_may_fill() {
    let mut w = ReorderWindow::new();
    let t = Instant::now();
    assert_eq!(
        keys(&w.push_on(frame(S1, 1, 0), t, LEG1, None)),
        vec![(1, 0)]
    );
    assert!(
        w.push_on(frame(S1, 1, 0), t, LEG2, None).is_empty(),
        "a copy"
    );
    let t1 = t + Duration::from_millis(10);
    assert!(
        w.push_on(frame(S1, 1, 2), t1, LEG1, Some((1, 0)))
            .is_empty(),
        "LEG1 proves 1 was not sent on it; LEG2 has not accounted for 1"
    );
    assert_eq!(w.counts().declined, 0);
    let t2 = t + Duration::from_millis(20);
    assert_eq!(
        keys(&w.push_on(frame(S1, 1, 1), t2, LEG2, Some((1, 0)))),
        vec![(1, 1), (1, 2)]
    );
    assert_eq!((w.counts().declined, w.counts().skipped), (0, 0));
    // Silent for less than the horizon, LEG2 still holds the vote even
    // though it is past the window (a lagging path is the one that fills
    // gaps): the next gap waits its deadline, as before 45.1.
    let t3 = t2 + REORDER_WINDOW_MAX;
    assert!(w
        .push_on(frame(S1, 1, 4), t3, LEG1, Some((1, 2)))
        .is_empty());
    let due = w.next_deadline().expect("held");
    assert_eq!(keys(&w.tick(due)), vec![(1, 4)]);
    assert_eq!((w.counts().declined, w.counts().skipped), (0, 1));
    // The A8 shape: the publisher pauses past the horizon (a re-announce),
    // so every leg is silent in wall time, but LEG2 is a few chunks behind:
    // it still votes, and the gap waits its deadline.
    let t4 = t2 + LEG_ACCOUNT_HORIZON;
    assert!(w
        .push_on(frame(S1, 1, 6), t4, LEG1, Some((1, 4)))
        .is_empty());
    let due = w.next_deadline().expect("held");
    assert_eq!(keys(&w.tick(due)), vec![(1, 6)]);
    assert_eq!((w.counts().declined, w.counts().skipped), (0, 2));
    // Long silent AND the stream far past it: LEG2 has stopped, and LEG1's
    // proof alone passes the gap.
    let far = 7 + LEG_VOTE_SPAN + 30;
    assert_eq!(
        keys(&w.push_on(frame(S1, 1, far), due, LEG1, Some((1, 6)))),
        vec![(1, far)]
    );
    assert_eq!(w.counts().declined, far - 7);
}

/// §h C: a new budget is raised once it held `BUDGET_SETTLE_TICKS` ticks; a
/// flap shorter than that raises nothing; the same value is never raised
/// twice in a row.
#[test]
fn the_budget_event_waits_for_a_settled_value() {
    let mut w = BudgetWatch::default();
    let ticks = |w: &mut BudgetWatch, v: Option<u32>, n: u32| -> Vec<Option<u32>> {
        (0..n).filter_map(|_| w.tick(v).map(|s| s.0)).collect()
    };
    // No leg at start: nothing to raise.
    assert!(ticks(&mut w, None, 10).is_empty());
    // The first leg: raised once, on the settling tick.
    assert!(ticks(&mut w, Some(1142), BUDGET_SETTLE_TICKS - 1).is_empty());
    assert_eq!(w.tick(Some(1142)), Some(Settled(Some(1142))));
    assert!(ticks(&mut w, Some(1142), 20).is_empty(), "never twice");
    // A smaller leg that comes and goes inside the settle time: nothing.
    assert!(ticks(&mut w, Some(246), BUDGET_SETTLE_TICKS - 1).is_empty());
    assert!(ticks(&mut w, Some(1142), 20).is_empty());
    // One that stays: raised once.
    assert_eq!(
        ticks(&mut w, Some(246), BUDGET_SETTLE_TICKS + 5),
        vec![Some(246)]
    );
    // Every leg gone and staying gone: `None`, once.
    assert_eq!(ticks(&mut w, None, BUDGET_SETTLE_TICKS + 5), vec![None]);
}

/// §h B: the JSON of every `CallEvent` variant, pinned. These names are a
/// host's socket surface: a renamed field or variant must fail here. The
/// match below has no wildcard, so a new variant does not compile until it
/// has its line.
#[test]
#[allow(clippy::too_many_lines)] // one line per variant
fn call_event_json_is_pinned() {
    use CallEvent as V;
    let s = StreamId([0xab; 32]);
    let t = StreamId([0x01; 32]);
    let hs = format!("av-{}", "ab".repeat(32));
    let ht = format!("av-{}", "01".repeat(32));
    let cases: Vec<(CallEvent, String)> = vec![
        (
            V::KeepRefused {
                epoch: 3,
                reason: "keep_refused",
            },
            r#"{"type":"keep_refused","epoch":3,"reason":"keep_refused"}"#.to_owned(),
        ),
        (
            V::EpochRolled { from: 1, to: 2 },
            r#"{"type":"epoch_rolled","from":1,"to":2}"#.to_owned(),
        ),
        (
            V::MemberJoined {
                key_id: "k".to_owned(),
            },
            r#"{"type":"member_joined","key_id":"k"}"#.to_owned(),
        ),
        (
            V::MemberLeft {
                key_id: "k".to_owned(),
            },
            r#"{"type":"member_left","key_id":"k"}"#.to_owned(),
        ),
        (
            V::Stranded {
                epoch: 4,
                reason: "r".to_owned(),
            },
            r#"{"type":"stranded","epoch":4,"reason":"r"}"#.to_owned(),
        ),
        (
            V::AttendeeJoined {
                key_id: "k".to_owned(),
            },
            r#"{"type":"attendee_joined","key_id":"k"}"#.to_owned(),
        ),
        (
            V::RecordRefused {
                reason: "r".to_owned(),
            },
            r#"{"type":"record_refused","reason":"r"}"#.to_owned(),
        ),
        (
            V::VideoUnavailable {
                publisher: "p".to_owned(),
                reason: "relay_canonical_audio_only",
            },
            r#"{"type":"video_unavailable","publisher":"p","reason":"relay_canonical_audio_only"}"#
                .to_owned(),
        ),
        (
            V::VideoRestored {
                publisher: "p".to_owned(),
            },
            r#"{"type":"video_restored","publisher":"p"}"#.to_owned(),
        ),
        (
            V::LoadTier { tier: 1 },
            r#"{"type":"load_tier","tier":1}"#.to_owned(),
        ),
        (
            V::AttendeeLeft {
                key_id: "k".to_owned(),
                stream: s,
                cause: LeaveCause::Backgrounded,
                truncated: false,
            },
            format!(
                r#"{{"type":"attendee_left","key_id":"k","stream":"{hs}","cause":"backgrounded","truncated":false}}"#
            ),
        ),
        (
            V::StreamAdded {
                publisher: "p".to_owned(),
                stream: s,
                kind: 1,
            },
            format!(r#"{{"type":"stream_added","publisher":"p","stream":"{hs}","kind":1}}"#),
        ),
        (
            V::StreamEnded {
                publisher: "p".to_owned(),
                stream: s,
                cause: LeaveCause::Ended,
                truncated: true,
            },
            format!(
                r#"{{"type":"stream_ended","publisher":"p","stream":"{hs}","cause":"ended","truncated":true}}"#
            ),
        ),
        (
            V::StreamReplaced {
                publisher: "p".to_owned(),
                old: s,
                new: t,
            },
            format!(r#"{{"type":"stream_replaced","publisher":"p","old":"{hs}","new":"{ht}"}}"#),
        ),
        (
            V::KeyframeRequested {
                stream: s,
                codec_id: 4,
                layer: ChunkLayer {
                    spatial: 1,
                    temporal: 2,
                    quality: 0,
                },
                cold: true,
            },
            format!(
                r#"{{"type":"keyframe_requested","stream":"{hs}","codec_id":4,"layer":[1,2,0],"cold":true}}"#
            ),
        ),
        (
            V::LegState {
                member: "m".to_owned(),
                state: LegState::Connecting,
            },
            r#"{"type":"leg_state","member":"m","state":"connecting"}"#.to_owned(),
        ),
        (
            V::BudgetChanged {
                frame_budget_bytes: Some(246),
            },
            r#"{"type":"budget_changed","frame_budget_bytes":246}"#.to_owned(),
        ),
        (
            V::BudgetChanged {
                frame_budget_bytes: None,
            },
            r#"{"type":"budget_changed","frame_budget_bytes":null}"#.to_owned(),
        ),
    ];
    for (ev, want) in &cases {
        // Every variant is listed (no wildcard: a new one fails to compile).
        match ev {
            V::KeepRefused { .. }
            | V::EpochRolled { .. }
            | V::MemberJoined { .. }
            | V::MemberLeft { .. }
            | V::Stranded { .. }
            | V::AttendeeJoined { .. }
            | V::RecordRefused { .. }
            | V::VideoUnavailable { .. }
            | V::VideoRestored { .. }
            | V::LoadTier { .. }
            | V::AttendeeLeft { .. }
            | V::StreamAdded { .. }
            | V::StreamEnded { .. }
            | V::StreamReplaced { .. }
            | V::KeyframeRequested { .. }
            | V::LegState { .. }
            | V::BudgetChanged { .. } => {}
        }
        assert_eq!(&serde_json::to_string(ev).expect("serialize"), want);
    }
}

/// §h B: each id has one spelling, both ways; any other is refused.
#[test]
fn ids_have_one_spelling() {
    use crate::transport::av_call_key::CallId;
    use std::str::FromStr as _;
    let s = StreamId([0xab; 32]);
    let label = format!("av-{}", "ab".repeat(32));
    assert_eq!(s.to_string(), label);
    assert_eq!(StreamId::from_str(&label), Ok(s));
    for bad in [
        "ab".repeat(32),
        format!("av-{}", "AB".repeat(32)),
        format!("av-{}", "ab".repeat(31)),
        format!("AV-{}", "ab".repeat(32)),
        String::new(),
    ] {
        assert!(StreamId::from_str(&bad).is_err(), "{bad}");
    }
    let c = CallId([0x0f; 32]);
    let hex = "0f".repeat(32);
    assert_eq!(c.to_string(), hex);
    assert_eq!(c.to_string(), call_id_hex(c));
    assert_eq!(CallId::from_str(&hex), Ok(c));
    for bad in [format!("av-{hex}"), "0F".repeat(32), "0f".repeat(33)] {
        assert!(CallId::from_str(&bad).is_err(), "{bad}");
    }
}

fn video_frame(stream: StreamId, epoch: u64, seq: u64) -> ReceivedFrame {
    ReceivedFrame {
        codec_id: crate::transport::realtime_av::CODEC_TEMPORAL_LAYERED,
        ..frame(stream, epoch, seq)
    }
}

/// 45.1 design §e.1: a gap this node NACKed is held up to the recovering
/// hold (here 300 ms, past the 100 ms window), the audio buffered behind it
/// goes out at once, and the resend that lands inside the hold is released
/// in order with the video behind it: nothing skipped, nothing given up.
#[test]
fn a_recovering_gap_holds_video_and_lets_audio_through() {
    let mut w = ReorderWindow::new();
    let t = Instant::now();
    assert_eq!(keys(&w.push(video_frame(S1, 1, 0), t)), vec![(1, 0)]);
    w.recovering(S1, Duration::from_millis(300), t);
    assert!(w.push(video_frame(S1, 1, 2), t).is_empty(), "video waits");
    assert_eq!(
        keys(&w.push(frame(S1, 1, 3), t)),
        vec![(1, 3)],
        "audio is not held behind a video repair"
    );
    assert_eq!(
        w.next_deadline(),
        Some(t + Duration::from_millis(300)),
        "held for the hold, not the window"
    );
    assert!(w.tick(t + Duration::from_millis(299)).is_empty());
    // The resend lands inside the hold.
    let at = t + Duration::from_millis(150);
    assert_eq!(
        keys(&w.push(video_frame(S1, 1, 1), at)),
        vec![(1, 1), (1, 2)],
        "repaired, in order; the audio slot already out is passed"
    );
    assert_eq!(keys(&w.push(video_frame(S1, 1, 4), at)), vec![(1, 4)]);
    // A second copy of the audio sent ahead is a duplicate, not a release.
    assert!(w.push(frame(S1, 1, 3), at).is_empty());
    let c = w.counts();
    assert_eq!(
        (
            c.released,
            c.skipped,
            c.nack_gave_up,
            c.audio_ahead,
            c.duplicates
        ),
        (5, 0, 0, 1, 1)
    );
}

/// Mutation: no resend comes. The gap is given up at the hold's end
/// (skipped, and counted given up); a gap with no hold set waits only the
/// window; a hold is never longer than the window's maximum.
#[test]
fn an_unrepaired_recovering_gap_is_given_up_at_the_hold() {
    let mut w = ReorderWindow::new();
    let t = Instant::now();
    assert_eq!(keys(&w.push(video_frame(S1, 1, 0), t)), vec![(1, 0)]);
    w.recovering(S1, Duration::from_millis(300), t);
    assert!(w.push(video_frame(S1, 1, 2), t).is_empty());
    assert!(w.tick(t + Duration::from_millis(299)).is_empty());
    assert_eq!(keys(&w.tick(t + Duration::from_millis(300))), vec![(1, 2)]);
    assert_eq!((w.counts().skipped, w.counts().nack_gave_up), (1, 1));

    let mut w = ReorderWindow::new();
    assert_eq!(keys(&w.push(video_frame(S2, 1, 0), t)), vec![(1, 0)]);
    assert!(w.push(video_frame(S2, 1, 2), t).is_empty());
    assert_eq!(w.next_deadline(), Some(t + REORDER_GAP_PRIOR * 2));

    let mut w = ReorderWindow::new();
    assert_eq!(keys(&w.push(video_frame(S1, 1, 0), t)), vec![(1, 0)]);
    w.recovering(S1, Duration::from_secs(5), t);
    assert!(w.push(video_frame(S1, 1, 2), t).is_empty());
    assert_eq!(w.next_deadline(), Some(t + REORDER_WINDOW_MAX), "capped");
}

/// An audio chunk that arrives behind audio already sent ahead of a held
/// gap is late: voice is never handed out of order.
#[test]
fn audio_behind_audio_sent_ahead_is_late() {
    let mut w = ReorderWindow::new();
    let t = Instant::now();
    assert_eq!(keys(&w.push(video_frame(S1, 1, 0), t)), vec![(1, 0)]);
    w.recovering(S1, Duration::from_millis(300), t);
    assert_eq!(keys(&w.push(video_frame(S1, 1, 1), t)), vec![(1, 1)]);
    assert!(w.push(video_frame(S1, 1, 3), t).is_empty());
    assert_eq!(keys(&w.push(frame(S1, 1, 5), t)), vec![(1, 5)]);
    assert!(w.push(frame(S1, 1, 4), t).is_empty(), "behind 5: late");
    assert_eq!(w.counts().late, 1);
    assert_eq!(
        keys(&w.tick(t + Duration::from_millis(300))),
        vec![(1, 3)],
        "the video gap at 2 is given up; 5 was already out"
    );
    // The slots of 4 (late) and 5 (ahead) are passed, never counted missing.
    assert_eq!(keys(&w.push(video_frame(S1, 1, 6), t)), vec![(1, 6)]);
    assert_eq!(w.counts().skipped, 1);
}

/// v45.1 (frame-auth §6.1) — a verified continuation's slot is passed: the
/// fragment behind it is released at once, nothing is handed out for it,
/// and nothing is counted skipped.
#[test]
fn a_continuation_slot_is_passed_not_waited_for() {
    let mut w = ReorderWindow::new();
    let t = Instant::now();
    assert_eq!(keys(&w.push(video_frame(S1, 1, 0), t)), vec![(1, 0)]);
    assert!(w.pass(S1, (1, 1), t).is_empty(), "nothing handed out");
    assert_eq!(keys(&w.push(video_frame(S1, 1, 2), t)), vec![(1, 2)]);
    // Passed before its predecessor arrives: still in order.
    assert!(w.pass(S1, (1, 4), t).is_empty());
    assert_eq!(keys(&w.push(video_frame(S1, 1, 3), t)), vec![(1, 3)]);
    assert_eq!(keys(&w.push(video_frame(S1, 1, 5), t)), vec![(1, 5)]);
    assert_eq!((w.counts().skipped, w.counts().released), (0, 4));
}

/// v45.1 (lead's R3) — a stream first heard mid-epoch hands its audio out at
/// once: the window still waits for the prefix's video, and a prefix audio
/// copy that comes after the audio handed out is late. Mutation: the first
/// gap holds audio too, so a joiner hears nothing for a window (the R3
/// witness measured ~110 ms after admission).
#[test]
fn a_new_stream_s_audio_is_not_held_for_its_prefix() {
    let mut w = ReorderWindow::new();
    let t = Instant::now();
    assert_eq!(keys(&w.push(frame(S1, 1, 7), t)), vec![(1, 7)], "at once");
    assert!(w.push(video_frame(S1, 1, 9), t).is_empty(), "video waits");
    assert_eq!(keys(&w.push(frame(S1, 1, 10), t)), vec![(1, 10)]);
    assert!(w.push(frame(S1, 1, 3), t).is_empty(), "prefix audio: late");
    assert_eq!(w.counts().late, 1);
}

/// R9 (a) — a kept previous-epoch DEK lives to its bound and not past it:
/// held at the bound's last instant, dropped one tick after, and a current
/// epoch's DEK (no bound) is never dropped.
#[test]
fn a_kept_previous_epoch_dek_is_dropped_at_its_bound() {
    let s = StreamId([7; 32]);
    let moved = Instant::now();
    let until = moved + PREVIOUS_EPOCH_KEPT;
    let mut held = HashMap::new();
    held.insert(
        (s, 4),
        (Arc::new(EpochDek::from_bytes([4; 32])), Some(until)),
    );
    held.insert((s, 5), (Arc::new(EpochDek::from_bytes([5; 32])), None));
    prune_held(&mut held, until);
    assert!(held.contains_key(&(s, 4)), "held up to its bound");
    prune_held(&mut held, until + Duration::from_millis(1));
    assert!(!held.contains_key(&(s, 4)), "dropped past its bound");
    prune_held(&mut held, until + Duration::from_secs(3600));
    assert!(held.contains_key(&(s, 5)), "the current epoch has no bound");
    assert_eq!(
        PREVIOUS_EPOCH_KEPT,
        ROLL_SWITCH_BOUND + MEDIA_STALE_BUDGET,
        "the bound is the switch bound plus a chunk's life (2800 ms)"
    );
    assert_eq!(PREVIOUS_EPOCH_KEPT, Duration::from_millis(2800));
}
