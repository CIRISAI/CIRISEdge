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
use crate::call::keys::{stream_key_name, FixedKeys};
use crate::call::testkit::{composite, keys_for, room};
use crate::call::types::{CallId, CodecClass, Layer};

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
    fn try_send(&self, d: &[u8]) -> Result<(), crate::call::port::MediaSendError> {
        let s = self.seq.fetch_add(1, Ordering::SeqCst);
        self.to.on_datagram(self.link, s, d);
        Ok(())
    }
    fn mtu(&self) -> usize {
        401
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
    let (ptx, prx) = mpsc::unbounded_channel();
    let ctl = Arc::new(Ctl {
        routes: Mutex::new(HashMap::new()),
    });
    let start = CallStart {
        room: room(),
        call_id: CallId([5; 32]),
        me: PeerRef::new(name),
        signer: Arc::new(composite(seed_of(name))) as Arc<dyn BindingSigner + Send + Sync>,
        key: stream_key_name(&room(), &PeerRef::new(name), 1),
        roster: roster(),
        attendees: vec![PeerRef::new("alice"), PeerRef::new("bob")],
        relay: true,
        layers: LayerPolicy::UNCAPPED,
    };
    let ports = Ports {
        pace: Arc::new(Pace(ptx)),
        control: ctl.clone(),
        members: Arc::new(Store),
        keys: Arc::new(keys),
        clock: Arc::new(TokioClock::new(BASE_MS)),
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

/// A pacer task: units the call offers are let go at once.
fn spawn_pacer(call: &Call, mut rx: mpsc::UnboundedReceiver<PaceUnit>) {
    let call = call.clone();
    tokio::spawn(async move {
        while let Some(u) = rx.recv().await {
            call.released(u);
        }
    });
}

/// Alice and bob, joined and linked.
async fn pair() -> (Side, Side) {
    let keys = keys_for(&[("alice", 1), ("bob", 1)]);
    let (mut a, da) = side("alice", keys.clone());
    let (mut b, db) = side("bob", keys);
    tokio::spawn(da.run());
    tokio::spawn(db.run());
    spawn_pacer(&a.call, a.pace_rx.take().unwrap());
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
                out: Arc::new(Pipe {
                    to: out_to,
                    // The datagram arrives on the link the other side names for us.
                    link: if key == 1 { LinkId(0) } else { LinkId(1) },
                    seq: AtomicU32::new(0),
                }),
            })
            .unwrap();
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    (a, b)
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
    let keys = keys_for(&[("bob", 1)]);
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
