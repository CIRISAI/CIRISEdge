//! Witnesses for the call core, on an in-process harness of N cores wired by
//! queues that can drop and reorder. There are no real links: a link is a pair
//! of hop-sealed paths and a delivery queue.
//!
//! Each test names the model property it witnesses where the design gives one.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::many_single_char_names,
    clippy::too_many_lines
)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;

use crate::call::auth::{
    BindingSigner, ChunkSigner, CodecMap, CodecToken, Framing, MemberAnswer, StreamKeyBinding,
    StreamKind,
};
use crate::call::inner::HopKey;
use crate::call::keys::{stream_key_name, CallKeys, FixedKeys};
use crate::call::port::{HopLink, Lane, LinkId, PaceUnit};
use crate::call::recv::LinkRx;
use crate::call::send::{MediaFrame, OwnStream, Sender};
use crate::call::testkit::{composite, keys_for, room};
use crate::call::types::{
    CallId, Class, CodecClass, Layer, LayerPolicy, MemberIx, ReceivedFrame, StreamId,
};
use crate::store_port::PeerRef;

use super::{
    CallCore, CallEvent, CallStart, CoreError, CoreIn, CoreOut, HostCmd, Roster, RosterMember,
};

const T0: u64 = 1_000_000_000;

fn thumb(n: u8) -> [u8; 32] {
    [n; 32]
}

fn roster_of(names: &[(&str, u8)], version: u64) -> Roster {
    Roster {
        version,
        members: names
            .iter()
            .map(|(n, t)| RosterMember {
                peer: PeerRef::new(n),
                thumbprint: thumb(*t),
                key: Box::new(composite(seed_of(n)).public_key().clone()),
            })
            .collect(),
    }
}

/// A member's federation key seed, from its name.
fn seed_of(name: &str) -> u8 {
    name.bytes()
        .fold(7u8, |a, b| a.wrapping_mul(31).wrapping_add(b))
        | 1
}

fn signer_of(name: &str) -> Arc<dyn BindingSigner + Send + Sync> {
    Arc::new(composite(seed_of(name)))
}

fn audio_codecs() -> CodecMap {
    CodecMap::new([CodecToken::Opus]).unwrap()
}

fn video_codecs() -> CodecMap {
    CodecMap::new([CodecToken::H264, CodecToken::Opus]).unwrap()
}

/// What a node answers about a publisher's membership.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Policy {
    Yes,
    Never,
}

enum Msg {
    Media {
        link: LinkId,
        seq: u32,
        bytes: Vec<u8>,
    },
    Control {
        from: MemberIx,
        bytes: Vec<u8>,
    },
}

struct Packet {
    at: u64,
    to: usize,
    msg: Msg,
}

struct Node {
    name: String,
    core: CallCore,
    keys: FixedKeys,
    tx: BTreeMap<usize, (HopLink, u32)>,
    policy: Policy,
    asked: Vec<PeerRef>,
    frames: Vec<ReceivedFrame>,
    events: Vec<CallEvent>,
    counts: BTreeMap<&'static str, u64>,
    capped: bool,
    relay_only_streams: bool,
}

/// What the harness does with a media datagram.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Fate {
    Deliver,
    Drop,
    Delay(u64),
}

type Filter = Box<dyn FnMut(usize, usize, &[u8]) -> Fate>;

struct Net {
    nodes: Vec<Node>,
    now: u64,
    queue: VecDeque<Packet>,
    filter: Filter,
    linked: BTreeSet<(usize, usize)>,
    /// Every control message sent, `(from, to, bytes)`, in order.
    controls: Vec<(usize, usize, Vec<u8>)>,
    /// Every datagram sent, `(from, to, link_seq, bytes)`.
    datagrams: Vec<(usize, usize, u32, Vec<u8>)>,
}

impl Net {
    /// `names` with the thumbprint byte each member has; the first listed holds
    /// room key epoch `epoch` of every member in `holds`.
    fn new(names: &[(&str, u8)], relay: &[bool], epoch: u64) -> Self {
        let held: Vec<(&str, u64)> = names.iter().map(|(n, _)| (*n, epoch)).collect();
        let roster = roster_of(names, 1);
        let mut nodes = Vec::new();
        for (i, (name, _)) in names.iter().enumerate() {
            let keys = keys_for(&held);
            let start = CallStart {
                room: room(),
                call_id: CallId([9; 32]),
                me: PeerRef::new(name),
                signer: signer_of(name),
                key: stream_key_name(&room(), &PeerRef::new(name), epoch),
                roster: roster.clone(),
                attendees: names.iter().map(|(n, _)| PeerRef::new(n)).collect(),
                relay: relay.get(i).copied().unwrap_or(true),
                layers: LayerPolicy::UNCAPPED,
            };
            nodes.push(Node {
                name: (*name).to_owned(),
                core: CallCore::new(start, 0x1000 + i as u64).unwrap(),
                keys,
                tx: BTreeMap::new(),
                policy: Policy::Yes,
                asked: Vec::new(),
                frames: Vec::new(),
                events: Vec::new(),
                counts: BTreeMap::new(),
                capped: false,
                relay_only_streams: false,
            });
        }
        Self {
            nodes,
            now: T0,
            queue: VecDeque::new(),
            filter: Box::new(|_, _, _| Fate::Deliver),
            linked: BTreeSet::new(),
            controls: Vec::new(),
            datagrams: Vec::new(),
        }
    }

    fn ix_of(&self, node: usize) -> MemberIx {
        self.nodes[node].core.me_ix()
    }

    fn key_byte(a: usize, b: usize) -> u8 {
        (a * 16 + b + 1) as u8
    }

    /// A link between `a` and `b`, both ways.
    fn connect(&mut self, a: usize, b: usize) {
        for (x, y) in [(a, b), (b, a)] {
            let k = Self::key_byte(x, y);
            self.nodes[x].tx.insert(
                y,
                (HopLink::new(HopKey::from_bytes([k; 32]), [k; 16], 0), 0),
            );
        }
        self.linked.insert((a.min(b), a.max(b)));
        for (x, y) in [(a, b), (b, a)] {
            let rx = LinkRx::new(
                self.ix_of(x),
                HopKey::from_bytes([Self::key_byte(x, y); 32]),
                [Self::key_byte(x, y); 16],
            );
            // `y` receives from `x`.
            let m = self.ix_of(x);
            self.input(
                y,
                CoreIn::LinkUp {
                    m,
                    link: LinkId(x as u64),
                    rx,
                },
            );
        }
    }

    fn disconnect(&mut self, a: usize, b: usize) {
        self.linked.remove(&(a.min(b), a.max(b)));
        for (x, y) in [(a, b), (b, a)] {
            self.nodes[x].tx.remove(&y);
            let m = self.ix_of(y);
            self.input(
                x,
                CoreIn::LinkDown {
                    m,
                    link: LinkId(y as u64),
                },
            );
        }
    }

    fn input(&mut self, node: usize, input: CoreIn<'_>) {
        let mut out = Vec::new();
        let now = self.now;
        {
            let n = &mut self.nodes[node];
            n.core.handle(now, input, &n.keys, &mut out);
        }
        self.apply(node, out);
    }

    fn host(&mut self, node: usize, cmd: HostCmd) {
        self.input(node, CoreIn::Host(cmd));
    }

    fn apply(&mut self, node: usize, outs: Vec<CoreOut>) {
        for o in outs {
            match o {
                CoreOut::Pace(unit) => {
                    let Some(to) = self.dest_of(node, unit.link) else {
                        continue;
                    };
                    let sent = {
                        let n = &mut self.nodes[node];
                        let Some((hop, seq)) = n.tx.get_mut(&to) else {
                            continue;
                        };
                        let w = crate::call::port::doubles::Wire::new(401);
                        let r = hop.send(self.now, &unit, &w).unwrap();
                        let d = w.sent.borrow_mut().pop();
                        if matches!(r, crate::call::port::HopSent::Sent) {
                            let s = *seq;
                            *seq += 1;
                            d.map(|d| (s, d))
                        } else {
                            None
                        }
                    };
                    if let Some((s, d)) = sent {
                        let to_ix = self.ix_of(to);
                        self.datagrams.push((node, to, s, d.clone()));
                        let fate = (self.filter)(node, to, &d);
                        let bytes = u64::try_from(unit.wire_bytes).unwrap_or(0);
                        let (at, deliver) = match fate {
                            Fate::Deliver => (self.now, true),
                            Fate::Drop => (self.now, false),
                            Fate::Delay(ms) => (self.now + ms, true),
                        };
                        if deliver {
                            self.queue.push_back(Packet {
                                at,
                                to,
                                msg: Msg::Media {
                                    link: LinkId(node as u64),
                                    seq: s,
                                    bytes: d,
                                },
                            });
                        }
                        self.input(node, CoreIn::EgressSent { to: to_ix, bytes });
                        if deliver {
                            self.input(node, CoreIn::EgressDelivered { bytes });
                        } else {
                            self.input(node, CoreIn::EgressDropped { bytes });
                        }
                    }
                }
                CoreOut::Control { to, bytes } => {
                    let Some(dst) = self.node_of_ix(to) else {
                        continue;
                    };
                    if !self.linked.contains(&(node.min(dst), node.max(dst))) {
                        continue;
                    }
                    self.controls.push((node, dst, bytes.clone()));
                    let from = self.ix_of(node);
                    self.queue.push_back(Packet {
                        at: self.now,
                        to: dst,
                        msg: Msg::Control { from, bytes },
                    });
                }
                CoreOut::Frame(f) => self.nodes[node].frames.push(f),
                CoreOut::Event(e) => {
                    if let CallEvent::TrackBound { stream, .. } = &e {
                        if self.nodes[node].relay_only_streams {
                            let stream = *stream;
                            self.nodes[node].events.push(e);
                            self.host(node, HostCmd::Unsubscribe { stream });
                            continue;
                        }
                    }
                    self.nodes[node].events.push(e);
                }
                CoreOut::AskMember { publisher } => {
                    self.nodes[node].asked.push(publisher.clone());
                    if self.nodes[node].policy == Policy::Yes {
                        self.answer(node, &publisher);
                    }
                }
                CoreOut::NeedLink(_) => {}
                CoreOut::Count(t) => *self.nodes[node].counts.entry(t).or_insert(0) += 1,
            }
        }
    }

    /// The store answers `node` about `publisher`, from the roster.
    fn answer(&mut self, node: usize, publisher: &PeerRef) {
        let ix = self.nodes[node].core.member_ix(publisher);
        let answer = match ix {
            Some(ix) => MemberAnswer::Member {
                ix,
                key: Box::new(composite(seed_of(&publisher.0)).public_key().clone()),
                roster_version: 1,
            },
            None => MemberAnswer::NotMember,
        };
        self.input(
            node,
            CoreIn::Member {
                publisher: publisher.clone(),
                answer,
            },
        );
    }

    fn node_of_ix(&self, ix: MemberIx) -> Option<usize> {
        (0..self.nodes.len()).find(|i| self.nodes[*i].core.me_ix() == ix)
    }

    fn dest_of(&self, _node: usize, link: LinkId) -> Option<usize> {
        usize::try_from(link.0)
            .ok()
            .filter(|i| *i < self.nodes.len())
    }

    fn deliver_due(&mut self) {
        let mut rest = VecDeque::new();
        let mut due = Vec::new();
        while let Some(p) = self.queue.pop_front() {
            if p.at <= self.now {
                due.push(p);
            } else {
                rest.push_back(p);
            }
        }
        self.queue = rest;
        for p in due {
            match p.msg {
                Msg::Media { link, seq, bytes } => {
                    self.input(
                        p.to,
                        CoreIn::Media {
                            link,
                            link_seq: seq,
                            bytes: &bytes,
                        },
                    );
                }
                Msg::Control { from, bytes } => {
                    self.input(
                        p.to,
                        CoreIn::Control {
                            from,
                            bytes: &bytes,
                        },
                    );
                }
            }
        }
    }

    /// Advance `ms`, in 10 ms steps: deliver, tick, and every 250 ms read the
    /// budget and the legs.
    fn run(&mut self, ms: u64) {
        let end = self.now + ms;
        while self.now < end {
            self.now += 10;
            for _ in 0..4 {
                self.deliver_due();
            }
            if self.now.is_multiple_of(50) {
                for i in 0..self.nodes.len() {
                    self.input(i, CoreIn::Tick);
                }
            }
            if self.now.is_multiple_of(250) {
                for i in 0..self.nodes.len() {
                    let capped = self.nodes[i].capped;
                    self.input(
                        i,
                        CoreIn::Estimate {
                            rate_bps: capped.then_some(300_000.0),
                            media_bps: capped.then_some(250_000.0),
                            stall: capped,
                            backlog_ms: capped.then_some(900),
                            estimate_age_ms: 0,
                        },
                    );
                    let peers: Vec<usize> = self.nodes[i].tx.keys().copied().collect();
                    for p in peers {
                        let m = self.ix_of(p);
                        self.input(
                            i,
                            CoreIn::Leg {
                                m,
                                queue_ms: if capped { 400.0 } else { 0.0 },
                                busy: false,
                            },
                        );
                    }
                }
            }
        }
        for _ in 0..4 {
            self.deliver_due();
        }
    }

    fn publish_audio(&mut self, node: usize) -> StreamId {
        self.host(
            node,
            HostCmd::Publish {
                codecs: audio_codecs(),
                framing: Framing::None,
                kind: StreamKind::Media,
            },
        );
        self.nodes[node]
            .events
            .iter()
            .rev()
            .find_map(|e| match e {
                CallEvent::TrackPublished { stream } => Some(*stream),
                _ => None,
            })
            .expect("published")
    }

    fn say(&mut self, node: usize, stream: StreamId, text: &str) {
        let frame = MediaFrame {
            codec: CodecClass::Opaque,
            layer: Layer::BASE,
            bytes: text.as_bytes().to_vec(),
            capture_ms: self.now,
        };
        self.host(node, HostCmd::Media { stream, frame });
    }

    /// Frames `node` heard from `publisher`, as text.
    fn heard(&self, node: usize, publisher: &str) -> Vec<String> {
        self.nodes[node]
            .frames
            .iter()
            .filter(|f| f.publisher.0.as_ref() == publisher)
            .map(|f| String::from_utf8_lossy(&f.bytes).into_owned())
            .collect()
    }

    /// What every node counted and was told, for a failing assertion.
    fn dump(&self) -> String {
        use std::fmt::Write as _;
        let mut s = format!(
            "controls={} datagrams={} queue={}\n",
            self.controls.len(),
            self.datagrams.len(),
            self.queue.len()
        );
        for n in &self.nodes {
            let _ = writeln!(
                s,
                "{}: linked={:?} core={:?} recv={:?} events={:?} frames={}",
                n.name,
                n.core.linked(),
                n.counts,
                n.core.recv().counts(),
                n.events,
                n.frames.len()
            );
        }
        s
    }

    fn count(&self, node: usize, token: &str) -> u64 {
        self.nodes[node].core.count(token)
    }
}

/// A call of `names` fully linked, with `epoch` keys held by everyone.
fn full_mesh(names: &[(&str, u8)]) -> Net {
    let mut n = Net::new(names, &[], 1);
    for a in 0..names.len() {
        for b in (a + 1)..names.len() {
            n.connect(a, b);
        }
    }
    n.run(100);
    n
}

// ================================================================ the tests

/// Two members hear each other: each publishes, each is heard in order, each
/// binding was asked about once and answered by the store.
#[test]
fn two_members_hear_each_other() {
    let mut n = full_mesh(&[("alice", 1), ("bob", 2)]);
    let (sa, sb) = (n.publish_audio(0), n.publish_audio(1));
    n.run(200);
    for i in 0..20 {
        n.say(0, sa, &format!("a-{i}"));
        n.say(1, sb, &format!("b-{i}"));
        n.run(40);
    }
    n.run(600);
    let want_a: Vec<String> = (0..20).map(|i| format!("a-{i}")).collect();
    let want_b: Vec<String> = (0..20).map(|i| format!("b-{i}")).collect();
    assert_eq!(n.heard(1, "alice"), want_a, "{}", n.dump());
    assert_eq!(n.heard(0, "bob"), want_b);
    assert_eq!(
        n.nodes[1].asked,
        vec![PeerRef::new("alice")],
        "asked once, then cached"
    );
    assert!(n.nodes[1].events.iter().any(
        |e| matches!(e, CallEvent::TrackBound { publisher, .. } if publisher.0.as_ref() == "alice")
    ));
    // Every datagram carried a chunk and nothing was refused as forged.
    assert_eq!(n.count(0, "av_chunk_trailer_invalid"), 0);
    assert_eq!(n.count(1, "call_key_not_held"), 0);
}

/// The roster is indexed bytewise by thumbprint, whatever order the host gives
/// it in: every member indexes identically.
#[test]
fn the_roster_is_indexed_bytewise_by_thumbprint_and_every_member_agrees() {
    let a = [("zed", 9u8), ("amy", 3), ("bob", 200), ("cat", 17)];
    let b = [("bob", 200u8), ("cat", 17), ("zed", 9), ("amy", 3)];
    let mk = |me: &str, names: &[(&str, u8)]| {
        CallCore::new(
            CallStart {
                room: room(),
                call_id: CallId([1; 32]),
                me: PeerRef::new(me),
                signer: signer_of(me),
                key: stream_key_name(&room(), &PeerRef::new(me), 1),
                roster: roster_of(names, 1),
                attendees: vec![],
                relay: true,
                layers: LayerPolicy::UNCAPPED,
            },
            1,
        )
        .unwrap()
    };
    let c1 = mk("zed", &a);
    let c2 = mk("amy", &b);
    assert_eq!(c1.roster_order(), c2.roster_order());
    let order = c1.roster_order();
    assert!(order.windows(2).all(|w| w[0] < w[1]), "bytewise ascending");
    assert_eq!(order, vec![thumb(3), thumb(9), thumb(17), thumb(200)]);
    for (name, ix) in [("amy", 0), ("zed", 1), ("cat", 2), ("bob", 3)] {
        assert_eq!(c1.member_ix(&PeerRef::new(name)), Some(ix));
        assert_eq!(c2.member_ix(&PeerRef::new(name)), Some(ix));
    }
    assert_eq!((c1.me_ix(), c2.me_ix()), (1, 0));
    // A roster without this node, or naming a member twice, is refused.
    let mut bad = roster_of(&[("amy", 3), ("amy", 4)], 1);
    assert!(matches!(
        CallCore::new(
            CallStart {
                room: room(),
                call_id: CallId([1; 32]),
                me: PeerRef::new("amy"),
                signer: signer_of("amy"),
                key: stream_key_name(&room(), &PeerRef::new("amy"), 1),
                roster: bad.clone(),
                attendees: vec![],
                relay: true,
                layers: LayerPolicy::UNCAPPED,
            },
            1
        ),
        Err(CoreError::DuplicateMember)
    ));
    bad.members.truncate(1);
    assert_eq!(CoreError::NotAMember.token(), "call_not_a_member");
}

/// Three members, the publisher's uplink capped: it keeps one direct child, the
/// far member is relayed, and the relay holds NO stream key (it has no room keys
/// at all and asks for no frames) yet the far member opens the media.
/// `EnvelopeCost.NoUnverifiedForward`, `Tree` (a capped publisher is relayed).
#[test]
fn a_capped_publisher_is_relayed_and_the_relay_holds_no_stream_key() {
    let mut n = Net::new(
        &[("alice", 1), ("bob", 2), ("carol", 3)],
        &[true, true, false],
        1,
    );
    n.nodes[1].keys = FixedKeys::new();
    n.nodes[1].relay_only_streams = true;
    for (a, b) in [(0, 1), (0, 2), (1, 2)] {
        n.connect(a, b);
    }
    n.run(200);
    n.host(
        0,
        HostCmd::Publish {
            codecs: video_codecs(),
            framing: Framing::Fragments,
            kind: StreamKind::Media,
        },
    );
    let stream = n.nodes[0]
        .events
        .iter()
        .find_map(|e| match e {
            CallEvent::TrackPublished { stream } => Some(*stream),
            _ => None,
        })
        .unwrap();
    let mut sent = Vec::new();
    let frame = |n: &mut Net, i: u64, sent: &mut Vec<Vec<u8>>| {
        let bytes: Vec<u8> = (0..300u32).map(|b| ((b + i as u32) % 251) as u8).collect();
        sent.push(bytes.clone());
        n.host(
            0,
            HostCmd::Media {
                stream,
                frame: MediaFrame {
                    codec: CodecClass::TemporalLayered,
                    layer: Layer::BASE,
                    bytes,
                    capture_ms: n.now,
                },
            },
        );
    };
    for i in 0..400u64 {
        frame(&mut n, i, &mut sent);
        n.run(50);
    }
    n.nodes[0].capped = true;
    for i in 400..1000u64 {
        frame(&mut n, i, &mut sent);
        n.run(50);
    }
    n.run(1000);
    let parents = |node: usize| {
        n.nodes[node]
            .core
            .tree()
            .parents()
            .into_iter()
            .find(|p| p.stream == stream)
            .and_then(|p| p.primary)
    };
    let (pb, pc) = (parents(1), parents(2));
    assert_eq!(pb, Some(0), "the relay is the publisher's one direct child");
    assert_eq!(
        pc,
        Some(1),
        "the far member is served by the relay, not the publisher"
    );
    // The far member opens the media, whole.
    let got: Vec<&ReceivedFrame> = n.nodes[2].frames.iter().collect();
    assert!(got.len() > 300, "carol heard {} frames", got.len());
    for f in &got {
        assert!(
            sent.contains(&f.bytes),
            "a frame carol heard is one alice sent"
        );
    }
    let tail: Vec<_> = got.iter().rev().take(20).collect();
    assert!(
        tail.iter().all(|f| f.source_ms + 3000 > n.now),
        "and it is current: tail min={:?} last={:?} now={} total={}\n{}",
        tail.iter().map(|f| f.source_ms).min(),
        got.last().map(|f| (f.source_ms, f.chunk_seq, f.epoch)),
        n.now,
        got.len(),
        n.dump()
    );
    // The relay opened nothing and never looked for a key.
    assert!(n.nodes[1].frames.is_empty());
    assert_eq!(n.count(1, "call_key_not_held"), 0);
    assert!(!n.nodes[1]
        .keys
        .holds(&stream_key_name(&room(), &PeerRef::new("alice"), 1)));
}

/// A binding whose membership answer is "waiting" is held; chunks that arrive
/// meanwhile are counted unbound and never delivered (chunks never wait); when
/// the answer comes the binding installs and the chunks after it are heard, the
/// earlier ones never. `Receive.LoopNeverBlocks`.
#[test]
fn a_binding_waiting_for_its_membership_answer_is_held_then_accepted() {
    let mut n = full_mesh(&[("alice", 1), ("bob", 2)]);
    n.nodes[1].policy = Policy::Never;
    let sa = n.publish_audio(0);
    n.run(100);
    for i in 0..5 {
        n.say(0, sa, &format!("early-{i}"));
        n.run(40);
    }
    n.run(500);
    assert_eq!(
        n.nodes[1].asked,
        vec![PeerRef::new("alice")],
        "asked once while held"
    );
    assert!(n.heard(1, "alice").is_empty(), "nothing before the answer");
    assert!(
        n.count(1, "av_chunk_unbound") >= 5,
        "the chunks were counted, not queued"
    );
    // The store says: not yet. Still held, nothing refused.
    n.input(
        1,
        CoreIn::Member {
            publisher: PeerRef::new("alice"),
            answer: MemberAnswer::Waiting,
        },
    );
    assert_eq!(n.nodes[1].core.bindings().held_len(), 1);
    assert_eq!(n.count(1, "av_binding_publisher_not_member"), 0);
    // Now it answers.
    n.answer(1, &PeerRef::new("alice"));
    assert_eq!(n.nodes[1].core.bindings().held_len(), 0);
    assert!(n.nodes[1]
        .events
        .iter()
        .any(|e| matches!(e, CallEvent::TrackBound { .. })));
    for i in 0..5 {
        n.say(0, sa, &format!("late-{i}"));
        n.run(40);
    }
    n.run(600);
    let heard = n.heard(1, "alice");
    assert_eq!(
        heard,
        (0..5).map(|i| format!("late-{i}")).collect::<Vec<_>>(),
        "only what came after the answer"
    );
    // And a store that says no refuses by name.
    let mut m = full_mesh(&[("alice", 1), ("bob", 2)]);
    m.nodes[1].policy = Policy::Never;
    m.publish_audio(0);
    m.run(100);
    m.input(
        1,
        CoreIn::Member {
            publisher: PeerRef::new("alice"),
            answer: MemberAnswer::NotMember,
        },
    );
    assert_eq!(m.count(1, "av_binding_publisher_not_member"), 1);
}

/// `use_key` rolls every own stream: the new binding (the new epoch, a new chunk
/// key, the publisher's signature) goes out BEFORE the first chunk of the new
/// epoch, and that chunk is number 0.
#[test]
fn every_own_stream_re_sends_its_binding_after_use_key_before_its_first_chunk() {
    let mut n = full_mesh(&[("alice", 1), ("bob", 2)]);
    let sa = n.publish_audio(0);
    n.run(100);
    n.say(0, sa, "old key");
    n.run(100);
    let old_binding = n.nodes[0].core.own_binding(sa).unwrap().to_vec();
    let old = StreamKeyBinding::parse(&old_binding).unwrap().binding;
    // Everyone is granted alice's new mint.
    for i in 0..2 {
        n.nodes[i].keys = keys_for(&[("alice", 1), ("bob", 1), ("alice", 2), ("bob", 2)]);
    }
    let (ctl, dg) = (n.controls.len(), n.datagrams.len());
    n.host(
        0,
        HostCmd::UseKey(stream_key_name(&room(), &PeerRef::new("alice"), 2)),
    );
    n.say(0, sa, "new key");
    n.run(300);
    // The binding went out, once to the one peer, ahead of any chunk.
    let sent: Vec<&(usize, usize, Vec<u8>)> = n.controls[ctl..]
        .iter()
        .filter(|(f, _, b)| *f == 0 && b.get(1) == Some(&0x01))
        .collect();
    assert_eq!(sent.len(), 1);
    let parsed = StreamKeyBinding::parse(&sent[0].2[2..]).unwrap();
    let b = &parsed.binding;
    assert_eq!((b.stream, b.epoch), (sa, 2));
    assert_ne!(b.chunk_key, old.chunk_key, "a new chunk key");
    assert_eq!(b.publisher, PeerRef::new("alice"));
    assert!(composite(seed_of("alice"))
        .public_key()
        .verify(&parsed.signed, &parsed.signature)
        .is_ok());
    let first = n.datagrams[dg..]
        .iter()
        .find(|(f, _, _, _)| *f == 0)
        .unwrap();
    assert_eq!(
        u64::from_be_bytes(first.3[32..40].try_into().unwrap()),
        2,
        "the new epoch"
    );
    assert_eq!(
        u64::from_be_bytes(first.3[40..48].try_into().unwrap()),
        0,
        "numbered from 0"
    );
    assert_eq!(n.nodes[0].core.own_binding(sa).unwrap(), &sent[0].2[2..]);
    assert!(n.nodes[0]
        .events
        .iter()
        .any(|e| matches!(e, CallEvent::KeyRolled { epoch: 2 })));
    // Bob heard both: the old key's chunk and the new key's.
    assert_eq!(
        n.heard(1, "alice"),
        vec!["old key".to_owned(), "new key".to_owned()]
    );
    assert_eq!(n.count(1, "av_binding_stale_epoch"), 0);
}

/// A member removed mid-call. First without taking it off the roster: after the
/// publishers roll, the removed member cannot open the new chunks (it was never
/// granted the new mint) and still holds what it heard before. Then the roster
/// drops it and nothing more is sent to it at all.
/// `Receive.NoDeliveryPastRevocation`.
#[test]
fn a_member_removed_mid_call_hears_nothing_after_the_roll_and_keeps_what_it_had() {
    let mut n = full_mesh(&[("alice", 1), ("bob", 2), ("carol", 3)]);
    let sa = n.publish_audio(0);
    n.run(300);
    for i in 0..5 {
        n.say(0, sa, &format!("before-{i}"));
        n.run(40);
    }
    n.run(500);
    let before: Vec<String> = (0..5).map(|i| format!("before-{i}")).collect();
    assert_eq!(n.heard(2, "alice"), before);
    // The host mints on the removal and grants it to the two who stay.
    for i in 0..2 {
        n.nodes[i].keys = keys_for(&[
            ("alice", 1),
            ("bob", 1),
            ("carol", 1),
            ("alice", 2),
            ("bob", 2),
        ]);
    }
    for i in 0..2 {
        let me = n.nodes[i].name.clone();
        n.host(
            i,
            HostCmd::UseKey(stream_key_name(&room(), &PeerRef::new(&me), 2)),
        );
    }
    n.run(200);
    for i in 0..5 {
        n.say(0, sa, &format!("after-{i}"));
        n.run(40);
    }
    n.run(600);
    // The one who stayed hears it all; the removed member's links still carry
    // the chunks but it cannot open them.
    assert_eq!(n.heard(1, "alice").len(), 10);
    assert_eq!(n.heard(2, "alice"), before, "what it held, and nothing new");
    assert!(n.count(2, "call_key_not_held") >= 5);
    assert!(!n.nodes[2]
        .keys
        .holds(&stream_key_name(&room(), &PeerRef::new("alice"), 2)));
    // Now the roster drops it: nothing more goes its way.
    let stay = roster_of(&[("alice", 1), ("bob", 2)], 2);
    let sent_to_carol = |n: &Net| n.datagrams.iter().filter(|(_, to, _, _)| *to == 2).count();
    n.disconnect(0, 2);
    n.disconnect(1, 2);
    n.input(0, CoreIn::Roster(stay.clone()));
    n.input(1, CoreIn::Roster(stay));
    let was = sent_to_carol(&n);
    n.say(0, sa, "gone");
    n.run(400);
    assert_eq!(sent_to_carol(&n), was);
    assert_eq!(n.nodes[0].core.member_ix(&PeerRef::new("carol")), None);
    assert!(n.heard(1, "alice").contains(&"gone".to_owned()));
}

/// A late joiner is granted the CURRENT key only and hears from the next chunk
/// on: it holds no key of the epoch before, and every frame it hears is of the
/// new epoch.
#[test]
fn a_late_joiner_is_granted_the_current_key_only_and_hears_from_the_next_chunk() {
    let mut n = Net::new(&[("alice", 1), ("bob", 2), ("carol", 3)], &[], 1);
    n.nodes[2].keys = keys_for(&[("alice", 2), ("bob", 2), ("carol", 2)]);
    n.connect(0, 1);
    n.run(100);
    let sa = n.publish_audio(0);
    n.run(200);
    n.say(0, sa, "epoch one");
    n.run(100);
    let grant = keys_for(&[
        ("alice", 1),
        ("alice", 2),
        ("bob", 1),
        ("bob", 2),
        ("carol", 2),
    ]);
    n.nodes[0].keys = grant.clone();
    n.nodes[1].keys = grant;
    n.host(
        0,
        HostCmd::UseKey(stream_key_name(&room(), &PeerRef::new("alice"), 2)),
    );
    n.host(
        1,
        HostCmd::UseKey(stream_key_name(&room(), &PeerRef::new("bob"), 2)),
    );
    n.run(300);
    // Carol joins late.
    n.connect(0, 2);
    n.connect(1, 2);
    n.run(300);
    for i in 0..5 {
        n.say(0, sa, &format!("hello-{i}"));
        n.run(40);
    }
    n.run(600);
    let heard = n.heard(2, "alice");
    assert_eq!(
        heard,
        (0..5).map(|i| format!("hello-{i}")).collect::<Vec<_>>()
    );
    assert!(n.nodes[2].frames.iter().all(|f| f.epoch == 2));
    assert!(!n.nodes[2]
        .keys
        .holds(&stream_key_name(&room(), &PeerRef::new("alice"), 1)));
    assert!(!heard.contains(&"epoch one".to_owned()));
    // Alice's old stream is bound only at its current epoch.
    assert!(n.nodes[2].core.bindings().bound(sa, 2).is_some());
    assert!(n.nodes[2].core.bindings().bound(sa, 1).is_none());
}

/// A forged chunk from a member claiming another member's stream is dropped at
/// the first hop: the receiver's link is the forger's, and the forger is neither
/// the stream's publisher nor its chosen parent. A forged binding is refused by
/// name too. `EnvelopeCost.NoUnverifiedForward`.
#[test]
fn a_forged_chunk_claiming_another_members_stream_is_dropped_at_the_first_hop() {
    let mut n = full_mesh(&[("alice", 1), ("bob", 2), ("carol", 3)]);
    let sa = n.publish_audio(0);
    n.run(300);
    n.say(0, sa, "real");
    n.run(200);
    assert_eq!(n.heard(1, "alice"), vec!["real".to_owned()]);
    // Carol holds the room's keys and alice's stream id. She signs with a chunk
    // key of her own.
    let dek = n.nodes[2]
        .keys
        .stream_dek(&stream_key_name(&room(), &PeerRef::new("alice"), 1), &sa)
        .unwrap();
    let mut forger = Sender::new();
    forger
        .add_stream(OwnStream::new(
            sa,
            1,
            ChunkSigner::from_seed(sa, 1, &[0x66; 32]).unwrap(),
            dek,
            Framing::None,
        ))
        .unwrap();
    let units = forger
        .push(
            n.now,
            sa,
            &MediaFrame {
                codec: CodecClass::Opaque,
                layer: Layer::BASE,
                bytes: b"forged".to_vec(),
                capture_ms: n.now,
            },
            false,
        )
        .unwrap();
    let unit = PaceUnit {
        class: Class::Audio,
        link: LinkId(1),
        bytes: Arc::clone(&units[0].bytes),
        wire_bytes: units[0].wire_bytes(),
        deadline_ms: Some(units[0].deadline_ms),
        lane: Lane::Datagram,
    };
    n.apply(2, vec![CoreOut::Pace(unit)]);
    n.run(200);
    assert_eq!(
        n.count(1, "call_chunk_unsolicited"),
        1,
        "dropped at the first hop"
    );
    assert_eq!(n.heard(1, "alice"), vec!["real".to_owned()]);
    assert_eq!(n.count(1, "call_chunk_forwarded"), 0);
    // A binding of alice's stream signed by carol is refused.
    let mut bogus = StreamKeyBinding::parse(n.nodes[0].core.own_binding(sa).unwrap())
        .unwrap()
        .binding;
    bogus.epoch = 3;
    bogus.chunk_key = [9; 32];
    let signed = bogus.signed_bytes().unwrap();
    let mut wire = bogus.body().unwrap();
    wire.extend_from_slice(
        &u16::try_from(crate::call::auth::BINDING_SIG_LEN)
            .unwrap()
            .to_be_bytes(),
    );
    wire.extend_from_slice(&composite(seed_of("carol")).sign_composite(&signed).unwrap());
    let from = n.ix_of(2);
    let mut msg = vec![0x01, 0x01];
    msg.extend_from_slice(&wire);
    n.input(1, CoreIn::Control { from, bytes: &msg });
    assert_eq!(n.count(1, "av_binding_signature_unverified"), 1);
    assert!(n.nodes[1].core.bindings().bound(sa, 3).is_none());
}

/// Lost datagrams are never re-requested and reordering is absorbed: with a
/// third of the chunks dropped and some delayed, what arrives is heard in order,
/// each once.
#[test]
fn drops_and_reordering_are_absorbed_in_order_and_once() {
    let mut n = full_mesh(&[("alice", 1), ("bob", 2)]);
    let mut k = 0u32;
    n.filter = Box::new(move |_, _, d| {
        if d.len() < 90 {
            return Fate::Deliver;
        }
        k += 1;
        match k % 6 {
            0 | 3 => Fate::Drop,
            4 => Fate::Delay(80),
            _ => Fate::Deliver,
        }
    });
    let sa = n.publish_audio(0);
    n.run(300);
    for i in 0..60 {
        n.say(0, sa, &format!("m-{i:02}"));
        n.run(40);
    }
    n.run(1500);
    let heard = n.heard(1, "alice");
    let mut sorted = heard.clone();
    sorted.sort();
    sorted.dedup();
    assert_eq!(heard.len(), sorted.len(), "each at most once");
    assert!(heard.len() >= 20, "heard {}", heard.len());
    assert!(heard.len() < 60, "some were lost");
    // Delivery is in number order: a late one is skipped, never replayed.
    assert_eq!(heard, sorted);
}

/// The call reports what the host needs: who is linked, the encoder's target,
/// an attendee lost after five seconds, and being stranded.
#[test]
fn the_call_tells_the_host_who_is_linked_the_target_the_lost_and_the_stranded() {
    let mut n = full_mesh(&[("alice", 1), ("bob", 2)]);
    assert!(n.nodes[0].events.iter().any(|e| matches!(e,
        CallEvent::Reach { linked } if linked == &vec![PeerRef::new("bob")])));
    n.input(
        0,
        CoreIn::Estimate {
            rate_bps: Some(300_000.0),
            media_bps: Some(250_000.0),
            stall: false,
            backlog_ms: None,
            estimate_age_ms: 0,
        },
    );
    n.input(
        0,
        CoreIn::Estimate {
            rate_bps: Some(300_000.0),
            media_bps: Some(255_000.0),
            stall: false,
            backlog_ms: None,
            estimate_age_ms: 0,
        },
    );
    n.input(
        0,
        CoreIn::Estimate {
            rate_bps: Some(100_000.0),
            media_bps: Some(80_000.0),
            stall: false,
            backlog_ms: None,
            estimate_age_ms: 0,
        },
    );
    let targets: Vec<u64> = n.nodes[0]
        .events
        .iter()
        .filter_map(|e| match e {
            CallEvent::TargetBitrate { bps } => Some(*bps),
            _ => None,
        })
        .collect();
    assert_eq!(
        targets,
        vec![250_000, 80_000],
        "a 2% move is not a new target"
    );
    n.disconnect(0, 1);
    n.run(4000);
    assert!(!n.nodes[0]
        .events
        .iter()
        .any(|e| matches!(e, CallEvent::AttendeeLost { .. })));
    n.run(2500);
    assert!(n.nodes[0].events.iter().any(|e| matches!(e,
        CallEvent::AttendeeLost { peer } if peer.0.as_ref() == "bob")));
    assert!(n.nodes[0]
        .events
        .iter()
        .any(|e| matches!(e, CallEvent::Stranded)));
    assert!(n.nodes[0].core.linked().is_empty());
}

/// A roster change that moves a continuing member's index rebuilds the tables
/// keyed by index; the call carries on.
#[test]
fn a_roster_change_that_moves_indexes_rebuilds_and_the_call_carries_on() {
    let mut n = full_mesh(&[("amy", 3), ("bob", 5), ("cat", 7)]);
    let sb = n.publish_audio(1);
    n.run(300);
    n.say(1, sb, "before");
    n.run(300);
    assert_eq!(n.heard(2, "bob"), vec!["before".to_owned()]);
    assert_eq!(n.nodes[1].core.me_ix(), 1);
    // Amy leaves: bob and cat move down one place.
    let rest = roster_of(&[("bob", 5), ("cat", 7)], 2);
    n.disconnect(0, 1);
    n.disconnect(0, 2);
    n.input(1, CoreIn::Roster(rest.clone()));
    n.input(2, CoreIn::Roster(rest));
    assert_eq!(n.nodes[1].core.me_ix(), 0);
    assert_eq!(n.nodes[2].core.me_ix(), 1);
    assert_eq!(n.count(1, "call_roster_resync"), 1);
    // The links are asked for again; the old stream is bound again from the
    // re-announcements.
    n.disconnect(1, 2);
    n.connect(1, 2);
    n.run(300);
    n.say(1, sb, "after");
    n.run(500);
    assert_eq!(
        n.heard(2, "bob"),
        vec!["before".to_owned(), "after".to_owned()]
    );
}
