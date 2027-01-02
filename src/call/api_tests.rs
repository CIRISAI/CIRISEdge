//! Witnesses for the host-facing handle: two calls in one process, joined by
//! queues, on a paused tokio clock.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::too_many_lines
)]

use std::sync::atomic::{AtomicU32, Ordering};

use super::*;
use crate::call::auth::{BindingSigner, CodecToken};
use crate::call::core::RosterMember;
use crate::call::keys::FixedKeys;
use crate::call::testkit::{composite, keys_for, room};
use crate::call::types::{CallId, Class, CodecClass, Layer};

const BASE_MS: u64 = 1_000_000_000;

fn seed_of(name: &str) -> u8 {
    name.bytes()
        .fold(7u8, |a, b| a.wrapping_mul(31).wrapping_add(b))
        | 1
}

fn roster() -> Roster {
    Roster {
        version: 1,
        members: [("alice", 1u8), ("bob", 2)]
            .iter()
            .map(|(n, t)| RosterMember {
                peer: PeerRef::new(n),
                thumbprint: [*t; 32],
                key: Box::new(composite(seed_of(n)).public_key().clone()),
                device: Arc::from(*n),
                member: Arc::from(*n),
            })
            .collect(),
    }
}

fn ix_of(name: &str) -> MemberIx {
    u32::from(name != "alice")
}

/// A pacer that lets every unit go at once, through a channel the test drains.
struct Pace(mpsc::UnboundedSender<PaceUnit>);

impl PaceIntake for Pace {
    fn offer(&self, _now: u64, unit: PaceUnit) -> Offered {
        let _ = self.0.send(unit);
        Offered::Queued
    }
}

/// A link's media way out: it hands the datagram straight to the other call.
struct Pipe {
    to: Call,
    link: LinkId,
    seq: AtomicU32,
}

impl MediaOut for Pipe {
    fn try_send(&self, d: &[u8]) -> Result<u32, crate::call::port::MediaSendError> {
        let s = self.seq.fetch_add(1, Ordering::SeqCst);
        self.to.on_datagram(self.link, s, d);
        Ok(s)
    }
    fn mtu(&self) -> Option<usize> {
        Some(401)
    }
}

/// Reliable control: the message goes to the other call, attributed to the
/// sender's index.
struct Ctl {
    routes: Mutex<HashMap<LinkId, (Call, MemberIx)>>,
}

impl CallControlOut for Ctl {
    fn send(&self, link: LinkId, message: &[u8]) -> Result<(), ControlSendError> {
        let routes = self.routes.lock().unwrap();
        let (to, from) = routes.get(&link).ok_or(ControlSendError::Closed)?;
        to.on_control(*from, message);
        Ok(())
    }
}

/// The store: everyone on the roster is a member.
struct Store;

impl MemberAsker for Store {
    fn ask(&self, publisher: PeerRef, reply: MemberReply) {
        let name = publisher.0.to_string();
        reply.answer(MemberAnswer::Member {
            ix: ix_of(&name),
            key: Box::new(composite(seed_of(&name)).public_key().clone()),
            roster_version: 1,
        });
    }
}

struct Side {
    call: Call,
    ctl: Arc<Ctl>,
    pace_rx: Option<mpsc::UnboundedReceiver<PaceUnit>>,
}

fn side(name: &str, keys: FixedKeys) -> (Side, CallDriver) {
    side_keeping(name, keys, None)
}

fn side_keeping(name: &str, keys: FixedKeys, keeper: Option<Arc<dyn Keep>>) -> (Side, CallDriver) {
    let (ptx, prx) = mpsc::unbounded_channel();
    let ctl = Arc::new(Ctl {
        routes: Mutex::new(HashMap::new()),
    });
    let start = CallStart {
        room: room(),
        call_id: CallId([5; 32]),
        me: PeerRef::new(name),
        signer: Arc::new(composite(seed_of(name))) as Arc<dyn BindingSigner + Send + Sync>,
        epoch: Some(1),
        roster: roster(),
        attendees: vec![PeerRef::new("alice"), PeerRef::new("bob")],
        relay: true,
        layers: LayerPolicy::UNCAPPED,
        pictures: false,
    };
    let ports = Ports {
        pace: Arc::new(Pace(ptx)),
        control: ctl.clone(),
        members: Arc::new(Store),
        keys: Arc::new(keys),
        clock: Arc::new(TokioClock::new(BASE_MS)),
        keeper,
        links: None,
    };
    let (call, driver) = Call::join(start, ports, u64::from(seed_of(name))).unwrap();
    (
        Side {
            call,
            ctl,
            pace_rx: Some(prx),
        },
        driver,
    )
}

/// Every unit a call gave its pacer, as it was given.
type Paced = Arc<Mutex<Vec<Arc<[u8]>>>>;

/// A pacer task: units the call offers are let go at once.
fn spawn_pacer(call: &Call, mut rx: mpsc::UnboundedReceiver<PaceUnit>) -> Paced {
    let call = call.clone();
    let paced = Paced::default();
    let seen = paced.clone();
    tokio::spawn(async move {
        while let Some(u) = rx.recv().await {
            seen.lock().unwrap().push(Arc::clone(&u.bytes));
            call.released(u);
        }
    });
    paced
}

/// Alice and bob, joined and linked.
async fn pair() -> (Side, Side) {
    let (a, b, _) = pair_keeping(None).await;
    (a, b)
}

/// Alice and bob, joined and linked; alice with `keeper`. Also what alice
/// gave her pacer.
async fn pair_keeping(keeper: Option<Arc<dyn Keep>>) -> (Side, Side, Paced) {
    let keys = keys_for(&[1]);
    let (mut a, da) = side_keeping("alice", keys.clone(), keeper);
    let (mut b, db) = side("bob", keys);
    tokio::spawn(da.run());
    tokio::spawn(db.run());
    let paced = spawn_pacer(&a.call, a.pace_rx.take().unwrap());
    spawn_pacer(&b.call, b.pace_rx.take().unwrap());
    // Link ids: each side names the link to the other by the other's index.
    let (la, lb) = (LinkId(1), LinkId(0));
    a.ctl.routes.lock().unwrap().insert(la, (b.call.clone(), 0));
    b.ctl.routes.lock().unwrap().insert(lb, (a.call.clone(), 1));
    for (me, peer, link, key, out_to) in [
        (&a, "bob", la, 1u8, b.call.clone()),
        (&b, "alice", lb, 2u8, a.call.clone()),
    ] {
        let m = ix_of(peer);
        // Direction keys: byte 1 is alice to bob, byte 2 is bob to alice.
        let (tx_byte, rx_byte) = if key == 1 { (1u8, 2u8) } else { (2u8, 1u8) };
        me.call
            .link_event(LinkEvent::Up {
                m,
                link,
                rx: LinkRx::new(m, HopKey::from_bytes([rx_byte; 32]), [rx_byte; 16]),
                tx_key: HopKey::from_bytes([tx_byte; 32]),
                link_id: [tx_byte; 16],
                tx_counter: HopCounter::default(),
                out: Arc::new(Pipe {
                    to: out_to,
                    // The datagram arrives on the link the other side names for us.
                    link: if key == 1 { LinkId(0) } else { LinkId(1) },
                    seq: AtomicU32::new(0),
                }),
                pictures: None,
                path: LegPath::Direct,
                opened_ms: None,
            })
            .unwrap();
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    (a, b, paced)
}

fn opus() -> CodecMap {
    CodecMap::new([CodecToken::Opus]).unwrap()
}

fn say(text: &str) -> MediaFrame {
    MediaFrame {
        codec: CodecClass::Opaque,
        layer: Layer::BASE,
        bytes: text.as_bytes().to_vec(),
        capture_ms: 0,
    }
}

/// The whole path through the host handle: publish, send media, hear it.
#[tokio::test(start_paused = true)]
async fn a_published_track_is_heard_through_the_handle() {
    let (a, b) = pair().await;
    assert_eq!(a.call.reach().await.unwrap(), vec![PeerRef::new("bob")]);
    let stream = a
        .call
        .publish(opus(), Framing::None, StreamKind::Media)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    for i in 0..10 {
        let mut f = say(&format!("hello-{i}"));
        f.capture_ms = BASE_MS + 300 + i * 40;
        a.call.media(stream, f).unwrap();
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    for i in 0..10 {
        let f = tokio::time::timeout(Duration::from_secs(2), b.call.next_frame())
            .await
            .expect("a frame")
            .unwrap();
        assert_eq!(f.bytes, format!("hello-{i}").into_bytes());
        assert_eq!(f.publisher, PeerRef::new("alice"));
    }
    let mut got_bound = false;
    while let Some(e) = b.call.try_event().await {
        got_bound |= matches!(e, CallEvent::TrackBound { stream: s, .. } if s == stream);
    }
    assert!(got_bound, "bob was told the track is bound");
    assert_eq!(b.call.count("av_chunk_trailer_invalid"), 0);
}

/// A host that never reads cannot stall the call: the publisher never waits and
/// the queue keeps its newest 512 frames, counting what it dropped.
/// `Receive.LoopNeverBlocks`.
#[tokio::test(start_paused = true)]
async fn a_host_that_never_reads_stalls_nothing() {
    let (a, b) = pair().await;
    let stream = a
        .call
        .publish(opus(), Framing::None, StreamKind::Media)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    for i in 0..700u64 {
        let mut f = say(&format!("f-{i}"));
        f.capture_ms = BASE_MS + 300 + i;
        a.call.media(stream, f).unwrap();
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    tokio::time::sleep(Duration::from_secs(2)).await;
    let (waiting, dropped) = b.call.frames_waiting();
    assert_eq!(waiting, 512);
    assert!(dropped > 0);
    assert_eq!(b.call.count("call_frames_dropped_host_behind"), dropped);
    // It still works: the next read is the oldest kept.
    assert!(b.call.next_frame().await.is_some());
}

/// A refused publish says why, and ending the call ends the driver.
#[tokio::test(start_paused = true)]
async fn a_publish_without_the_key_is_refused_by_name_and_end_stops_the_driver() {
    let keys = keys_for(&[2]);
    let (mut a, da) = side("alice", keys);
    let handle = tokio::spawn(da.run());
    spawn_pacer(&a.call, a.pace_rx.take().unwrap());
    let e = a
        .call
        .publish(opus(), Framing::None, StreamKind::Media)
        .await
        .unwrap_err();
    assert_eq!(e, CallError::PublishRefused("call_key_not_held"));
    a.call.end().unwrap();
    tokio::time::timeout(Duration::from_secs(2), handle)
        .await
        .expect("the driver stops")
        .unwrap();
    assert_eq!(a.call.end().unwrap_err(), CallError::Ended);
    assert!(a.call.next_frame().await.is_none());
}

/// Would catch a host task left parked on a call that ended: it waits for a
/// frame before the end, and is told the call is over (None) once the driver
/// stops, not left waiting for ever (the end wakes waiters before its
/// receiver goes, so a woken waiter must read the end, not park again).
#[tokio::test(start_paused = true)]
async fn a_host_waiting_for_a_frame_is_told_when_the_call_ends() {
    let keys = keys_for(&[2]);
    let (mut a, da) = side("alice", keys);
    let handle = tokio::spawn(da.run());
    spawn_pacer(&a.call, a.pace_rx.take().unwrap());
    let call = a.call.clone();
    let waiter = tokio::spawn(async move { call.next_frame().await });
    // Let the waiter park.
    tokio::time::sleep(Duration::from_millis(50)).await;
    a.call.end().unwrap();
    tokio::time::timeout(Duration::from_secs(2), handle)
        .await
        .expect("the driver stops")
        .unwrap();
    let got = tokio::time::timeout(Duration::from_secs(2), waiter)
        .await
        .expect("the waiter is told the call ended")
        .unwrap();
    assert!(got.is_none(), "no frame from an ended call");
}

// ====================================================== drops, stats, summary

/// A control way out whose answer the test sets: 0 sends, 1 busy, 2 closed.
struct SetCtl(std::sync::atomic::AtomicU8);

impl CallControlOut for SetCtl {
    fn send(&self, _link: LinkId, _message: &[u8]) -> Result<(), ControlSendError> {
        match self.0.load(Ordering::SeqCst) {
            0 => Ok(()),
            1 => Err(ControlSendError::Busy),
            _ => Err(ControlSendError::Closed),
        }
    }
}

fn ports_with(
    ctl: Arc<dyn CallControlOut>,
    keys: FixedKeys,
) -> (Ports, mpsc::UnboundedReceiver<PaceUnit>) {
    let (ptx, prx) = mpsc::unbounded_channel();
    (
        Ports {
            pace: Arc::new(Pace(ptx)),
            control: ctl,
            members: Arc::new(Store),
            keys: Arc::new(keys),
            clock: Arc::new(TokioClock::new(BASE_MS)),
            keeper: None,
            links: None,
        },
        prx,
    )
}

fn start_of(name: &str) -> CallStart {
    CallStart {
        room: room(),
        call_id: CallId([5; 32]),
        me: PeerRef::new(name),
        signer: Arc::new(composite(seed_of(name))) as Arc<dyn BindingSigner + Send + Sync>,
        epoch: Some(1),
        roster: roster(),
        attendees: vec![PeerRef::new("alice"), PeerRef::new("bob")],
        relay: true,
        layers: LayerPolicy::UNCAPPED,
        pictures: false,
    }
}

/// A control send the link would not take now is `call_control_busy`, and one
/// to a closed link is `call_control_closed`: they are different faults.
#[tokio::test(start_paused = true)]
async fn control_send_to_a_full_link_queue_counts_busy_not_closed() {
    let ctl = Arc::new(SetCtl(std::sync::atomic::AtomicU8::new(1)));
    let (ports, _prx) = ports_with(ctl.clone(), keys_for(&[1]));
    let (call, driver) = Call::join(start_of("alice"), ports, 1).unwrap();
    tokio::spawn(driver.run());
    call.link_event(LinkEvent::Up {
        m: ix_of("bob"),
        link: LinkId(1),
        rx: LinkRx::new(ix_of("bob"), HopKey::from_bytes([2; 32]), [2; 16]),
        tx_key: HopKey::from_bytes([1; 32]),
        link_id: [1; 16],
        tx_counter: HopCounter::default(),
        out: Arc::new(Pipe {
            to: call.clone(),
            link: LinkId(0),
            seq: AtomicU32::new(0),
        }),
        pictures: None,
        path: LegPath::Direct,
        opened_ms: None,
    })
    .unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    // The link up sends the held bindings and each publish sends its own.
    call.publish(opus(), Framing::None, StreamKind::Media)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(call.count("call_control_busy") >= 1, "{:?}", call.counts());
    assert_eq!(call.count("call_control_closed"), 0);
    assert_eq!(
        call.count("call_control_refused"),
        0,
        "the old token is gone"
    );
    ctl.0.store(2, Ordering::SeqCst);
    let busy = call.count("call_control_busy");
    call.publish(opus(), Framing::None, StreamKind::Media)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        call.count("call_control_closed") >= 1,
        "{:?}",
        call.counts()
    );
    assert_eq!(call.count("call_control_busy"), busy, "busy did not move");
    // Each refusal is on the timestamped list, in order.
    let r = call.drain_refusals();
    assert!(r
        .iter()
        .any(|(at, t)| *t == "call_control_busy" && *at >= BASE_MS));
    assert!(r.iter().any(|(_, t)| *t == "call_control_closed"));
    assert!(r.windows(2).all(|w| w[0].0 <= w[1].0));
    assert!(call.drain_refusals().is_empty(), "drained once");
}

/// A driver queue that is full sheds an input, and the counter says which.
#[tokio::test(start_paused = true)]
async fn a_full_driver_queue_names_which_input_was_shed() {
    let ctl = Arc::new(SetCtl(std::sync::atomic::AtomicU8::new(0)));
    let (ports, _prx) = ports_with(ctl, keys_for(&[1]));
    // The driver is held and never run: nothing takes from the queue.
    let (call, _driver) = Call::join(start_of("alice"), ports, 1).unwrap();
    for _ in 0..COMMAND_QUEUE {
        call.on_datagram(LinkId(1), 0, b"x");
    }
    for t in ["datagram", "control", "released"] {
        assert_eq!(call.count(&format!("call_input_shed_{t}")), 0, "{t}");
    }
    call.on_datagram(LinkId(1), 1, b"x");
    call.on_datagram(LinkId(1), 2, b"x");
    call.on_control(1, b"x");
    call.released(PaceUnit {
        class: Class::Audio,
        link: LinkId(1),
        bytes: Arc::from(vec![0u8; 8]),
        wire_bytes: 24,
        deadline_ms: None,
        lane: crate::call::port::Lane::Datagram,
        picture: None,
    });
    assert_eq!(call.count("call_input_shed_datagram"), 2);
    assert_eq!(call.count("call_input_shed_control"), 1);
    assert_eq!(call.count("call_input_shed_released"), 1);
    assert_eq!(call.count("call_input_shed"), 0, "the old token is gone");
}

/// A stream that ended long ago is not in the live rows, but it is in the
/// summary the call ends with.
#[tokio::test(start_paused = true)]
async fn a_short_session_is_in_the_summary_even_after_its_stream_ended() {
    let (a, b) = pair().await;
    let stream = a
        .call
        .publish(opus(), Framing::None, StreamKind::Media)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    for i in 0..5 {
        let mut f = say(&format!("short-{i:03}"));
        f.capture_ms = BASE_MS + 300 + i * 40;
        a.call.media(stream, f).unwrap();
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    a.call.unpublish(stream).unwrap();
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(a.call.stream_stats().len(), 1, "live, just ended");
    // A minute on, the live rows have let it go.
    tokio::time::sleep(Duration::from_mins(1)).await;
    assert!(
        a.call.stream_stats().is_empty(),
        "{:?}",
        a.call.stream_stats()
    );
    assert!(b.call.stream_stats().is_empty());
    a.call.end().unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(a.call.is_finished());
    let s = a.call.summary().unwrap();
    assert_eq!(s.own.len(), 1);
    assert_eq!(
        (s.own[0].chunks, s.own[0].frames, s.own[0].bytes),
        (5, 5, 5 * 9)
    );
    assert_eq!(s.own[0].codec_class, CodecClass::Opaque);
    assert!(s.received.is_empty());
}

/// Leg time is split by the path kind the leg was on, and the moves counted.
#[tokio::test(start_paused = true)]
async fn summary_leg_time_is_split_by_path_kind() {
    let (a, _b) = pair().await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    a.call
        .path_changed(LinkId(1), LegPath::Forwarded { hops: 2 });
    tokio::time::sleep(Duration::from_secs(2)).await;
    a.call.path_changed(LinkId(1), LegPath::Direct);
    tokio::time::sleep(Duration::from_secs(1)).await;
    a.call.end().unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    let s = a.call.summary().unwrap();
    assert_eq!(s.path_changes, 2);
    let ms = s.leg_ms_by_path;
    assert_eq!((ms.neighbour, ms.unknown), (0, 0));
    assert!(
        (2_000..2_300).contains(&ms.forwarded),
        "two seconds forwarded: {ms:?}"
    );
    assert!(
        (4_000..4_700).contains(&ms.direct),
        "the rest direct, to the end: {ms:?}"
    );
    assert_eq!((s.legs_up, s.legs_down, s.members_seen), (1, 1, 1));
    assert_eq!(s.cause, "call_end_host");
    assert_eq!(s.call_id, CallId([5; 32]));
}

/// Would catch: one member nobody hears of for a while, as in a tunnel, for whom the
/// picture is made small for all.
#[test]
fn a_silent_link_speaks_for_itself_alone() {
    let heard = LineReading {
        queue_ms: 3,
        now_ms: 5,
        lost: 0,
        through_bps: Some(4e6),
        silent: false,
        limited: false,
    };
    let silent = LineReading {
        queue_ms: 4_000,
        now_ms: 4_000,
        silent: true,
        ..LineReading::default()
    };
    assert_eq!(whole_line(heard, silent), heard);
    assert_eq!(whole_line(silent, heard), heard);
    assert!(whole_line(silent, silent).silent);
    let both = whole_line(
        heard,
        LineReading {
            queue_ms: 70,
            ..heard
        },
    );
    assert_eq!((both.queue_ms, both.through_bps), (70, Some(8e6)));
}

/// Would catch: pictures given up for want of room, one after the other, on a line whose
/// own queue is short because of the bound, and nobody told to send less
/// (CIRISServer#1130).
#[test]
fn what_was_given_up_for_want_of_room_says_the_line_is_full() {
    let line = LineReading {
        queue_ms: 90,
        now_ms: 90,
        ..LineReading::default()
    };
    let unit = || PaceUnit {
        class: Class::Video,
        link: LinkId(1),
        bytes: Arc::from(vec![0; 10]),
        wire_bytes: 10,
        deadline_ms: None,
        lane: crate::call::port::Lane::Datagram,
        picture: None,
    };
    let mut held = Held::default();
    held.push(1_000, unit());
    held.hears(1_050, Some(1_050));
    assert_eq!(held.with(1_100, line).queue_ms, 90, "for a moment");
    assert_eq!(held.with(1_400, line).queue_ms, 490, "in earnest");
    // Given up, and the next one comes a little later: no break.
    held.units.clear();
    held.last_ms = 1_400;
    held.gave_up = Some((1_400, 400));
    assert!(held.with(1_450, line).queue_ms > LINE_FULL_MS);
    held.push(1_480, unit());
    assert_eq!(held.with(1_750, line).queue_ms, 90 + 270);
    // After a real break it starts anew.
    held.units.clear();
    held.push(3_000, unit());
    assert_eq!(held.with(3_100, line).queue_ms, 90);
    // The line stands still: nothing is heard since it began to wait (#1273).
    held.hears(3_400, Some(2_990));
    assert_eq!(held.with(3_430, line).queue_ms, 90);
    // And goes on. What waited is let go now, and is no queue.
    held.hears(3_440, Some(3_440));
    assert_eq!(held.with(3_450, line).queue_ms, 90);
    assert_eq!(held.with(3_540, line).queue_ms, 90 + 540, "it waits on");
}

// ------------------------------------------------------------ kept streams

use crate::call::keeper::mem::pair as mem_pair;
use crate::call::keeper::{Keeper, KEEPING_STORE_FAILED, QUEUE_ITEMS};
use crate::call::kept::{KEEPING_FELL_BEHIND, KEEPING_NO_STORE};
use crate::call::replay::{read_kept, Reader};

async fn keeping_events(call: &Call) -> Vec<CallEvent> {
    let mut out = Vec::new();
    while let Some(e) = call.try_event().await {
        if matches!(
            e,
            CallEvent::Keeping { .. } | CallEvent::KeepingStopped { .. }
        ) {
            out.push(e);
        }
    }
    out
}

async fn say_ten(call: &Call, stream: StreamId) {
    for i in 0..10 {
        let mut f = say(&format!("hello-{i}"));
        f.capture_ms = BASE_MS + 300 + i * 40;
        call.media(stream, f).unwrap();
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
}

async fn heard_ten(call: &Call) {
    for i in 0..10 {
        let f = tokio::time::timeout(Duration::from_secs(2), call.next_frame())
            .await
            .expect("a frame")
            .unwrap();
        assert_eq!(f.bytes, format!("hello-{i}").into_bytes());
    }
}

/// Would catch a driver that hands the keeper other bytes than the pacer
/// gets, an epoch without its key or with another epoch's, and a stream kept
/// from later than its first unit when the host asked at publish.
#[tokio::test(start_paused = true)]
async fn a_track_published_kept_is_in_the_store_as_it_went_to_the_pacer() {
    let (store, signer) = mem_pair();
    let (keeper, _task) = Keeper::start(store.clone(), signer, QUEUE_ITEMS);
    let (a, b, paced) = pair_keeping(Some(Arc::new(keeper))).await;
    let stream = a
        .call
        .publish_kept(opus(), Framing::None, StreamKind::Media)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    say_ten(&a.call, stream).await;
    heard_ten(&b.call).await;
    a.call.unpublish(stream).unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;

    let held = store.stream(&stream).expect("the stream is in the store");
    let sent: Vec<Vec<u8>> = paced.lock().unwrap().iter().map(|b| b.to_vec()).collect();
    assert_eq!(sent.len(), 10);
    let stored: Vec<Vec<u8>> = held.units.values().map(|u| u.2.clone()).collect();
    assert!(stored == sent, "what is stored is what the pacer got");
    assert_eq!(
        held.spans,
        vec![(0, Vec::new())],
        "kept from its first unit"
    );
    // One epoch, from position 0. That its key is the one the call seals
    // with shows below: the units open under it.
    assert_eq!(held.epochs.len(), 1);
    assert_eq!(held.epochs[&1].0, 0);
    // Sealed where it ended.
    assert_eq!(
        held.heads
            .iter()
            .map(|(h, _, _)| (h.epoch, h.tree_size, h.sealed))
            .collect::<Vec<_>>(),
        vec![(1, 10, true)]
    );
    assert_eq!(
        keeping_events(&a.call).await,
        vec![CallEvent::Keeping { stream, on: true }]
    );
    // And it reads back.
    let reader = Reader::new(
        room(),
        stream,
        PeerRef::new("alice"),
        composite(seed_of("alice")).public_key(),
    );
    let mut texts = Vec::new();
    let sum = read_kept(&*store, reader, |f| texts.push(f.bytes))
        .await
        .unwrap();
    assert_eq!(sum.sealed, Some(10));
    let want: Vec<Vec<u8>> = (0..10).map(|i| format!("hello-{i}").into_bytes()).collect();
    assert_eq!(texts, want);
}

/// Would catch a store that gets something of a stream nobody asked to keep.
#[tokio::test(start_paused = true)]
async fn a_track_published_unkept_leaves_nothing_in_the_store() {
    let (store, signer) = mem_pair();
    let (keeper, _task) = Keeper::start(store.clone(), signer, QUEUE_ITEMS);
    let (a, b, _) = pair_keeping(Some(Arc::new(keeper))).await;
    let stream = a
        .call
        .publish(opus(), Framing::None, StreamKind::Media)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    say_ten(&a.call, stream).await;
    heard_ten(&b.call).await;
    a.call.unpublish(stream).unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(store.streams().is_empty());
    assert!(keeping_events(&a.call).await.is_empty());
}

/// A keeper that takes three items and then no more, and says of one stream
/// that it ended on its own.
struct Stubborn {
    left: AtomicU32,
    ended: Mutex<Vec<(StreamId, &'static str)>>,
}

impl Keep for Stubborn {
    fn offer(&self, _item: Kept, _key: Option<crate::call::inner::StreamDek>) -> bool {
        self.left
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1))
            .is_ok()
    }

    fn ended(&self) -> Vec<(StreamId, &'static str)> {
        std::mem::take(&mut *self.ended.lock().unwrap())
    }
}

/// Would catch a call that waits for its keeper, that goes on handing over a
/// stream whose item was not taken, and a host that is not told.
#[tokio::test(start_paused = true)]
async fn a_keeper_that_takes_no_more_ends_the_keeping_and_the_call_goes_on() {
    let keeper = Arc::new(Stubborn {
        left: AtomicU32::new(3),
        ended: Mutex::new(Vec::new()),
    });
    let (a, b, _) = pair_keeping(Some(keeper.clone())).await;
    let stream = a
        .call
        .publish_kept(opus(), Framing::None, StreamKind::Media)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    say_ten(&a.call, stream).await;
    heard_ten(&b.call).await;
    assert_eq!(
        keeping_events(&a.call).await,
        vec![
            CallEvent::Keeping { stream, on: true },
            CallEvent::KeepingStopped {
                stream,
                reason: KEEPING_FELL_BEHIND
            }
        ]
    );
    assert_eq!(a.call.count(KEEPING_FELL_BEHIND), 1);
    assert_eq!(keeper.left.load(Ordering::Relaxed), 0);
}

/// Would catch a driver that never asks its keeper what ended on its own.
#[tokio::test(start_paused = true)]
async fn a_keeping_the_keeper_ended_is_told_to_the_host() {
    let keeper = Arc::new(Stubborn {
        left: AtomicU32::new(u32::MAX),
        ended: Mutex::new(Vec::new()),
    });
    let (a, _b, _) = pair_keeping(Some(keeper.clone())).await;
    let stream = a
        .call
        .publish_kept(opus(), Framing::None, StreamKind::Media)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    keeper
        .ended
        .lock()
        .unwrap()
        .push((stream, KEEPING_STORE_FAILED));
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(
        keeping_events(&a.call).await,
        vec![
            CallEvent::Keeping { stream, on: true },
            CallEvent::KeepingStopped {
                stream,
                reason: KEEPING_STORE_FAILED
            }
        ]
    );
}

/// Would catch a node with nowhere to keep that says nothing, or refuses the
/// track.
#[tokio::test(start_paused = true)]
async fn a_node_with_no_keeper_publishes_unkept_and_says_why() {
    let (a, b) = pair().await;
    let stream = a
        .call
        .publish_kept(opus(), Framing::None, StreamKind::Media)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    say_ten(&a.call, stream).await;
    heard_ten(&b.call).await;
    assert_eq!(
        keeping_events(&a.call).await,
        vec![CallEvent::KeepingStopped {
            stream,
            reason: KEEPING_NO_STORE
        }]
    );
}
