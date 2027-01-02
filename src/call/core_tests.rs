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
use crate::call::keys::{CallKeys, FixedKeys};
use crate::call::picture::{PictureKey, PictureMark};
use crate::call::port::{HopLink, Lane, LinkId, PaceUnit};
use crate::call::recv::LinkRx;
use crate::call::send::{MediaFrame, OwnStream, Sender};
use crate::call::testkit::{composite, keys_for, room};
use crate::call::types::{
    CallId, Class, CodecClass, Layer, LayerPolicy, MemberIx, ReceivedFrame, StreamId,
};
use crate::store_port::PeerRef;

use super::{
    capped, CallCore, CallEvent, CallStart, CoreError, CoreIn, CoreOut, HostCmd, LegPath, Roster,
    RosterMember, CALL_LEG_ROWS_MAX, STATS_ROLL_MS, STRANDED_AFTER_COMING_MS, STRANDED_AFTER_MS,
    STREAM_STATS_KEEP_MS,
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
                device: Arc::from(*n),
                member: Arc::from(*n),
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
        from: usize,
        bytes: Vec<u8>,
    },
    /// A chunk of a picture that goes as a stream of the link.
    Unit {
        link: LinkId,
        bytes: Vec<u8>,
        last: bool,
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
    /// What the core handed its keeper, in order.
    kept: Vec<crate::call::kept::Kept>,
    /// Every unit the core offered the pacer, as it went out.
    paced: Vec<Arc<[u8]>>,
    /// What this node's host shows. `None`: every stream, whole, as a host that
    /// says nothing.
    view: Option<View>,
    /// This node's uplink carries so many bits a second, and what is over waits in
    /// a queue of [`LINE_QUEUE_MS`] or is dropped. `None`: no limit.
    line_bps: Option<u64>,
    /// When the uplink has sent what it holds (microseconds).
    line_free_us: u64,
}

/// What a node's host shows: the streams of the members named, each at most at
/// `cap`. It unsubscribes from every other stream as soon as that is bound.
#[derive(Clone)]
struct View {
    shown: Option<BTreeSet<String>>,
    cap: Option<LayerPolicy>,
}

/// The longest an uplink with a limit holds a datagram back, in milliseconds.
const LINE_QUEUE_MS: u64 = 600;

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
    /// Nodes of 47.8.0: what the others say they take they drop unread, and they
    /// say nothing of the kind.
    older: BTreeSet<usize>,
    /// Every control message sent, `(from, to, bytes)`, in order.
    controls: Vec<(usize, usize, Vec<u8>)>,
    /// Every datagram sent, `(from, to, link_seq, bytes)`.
    datagrams: Vec<(usize, usize, u32, Vec<u8>)>,
    /// `(node, to)`: the far end of the node's link said it reads pictures as
    /// streams.
    picture_links: BTreeSet<(usize, usize)>,
    /// Every chunk that went as a stream, `(from, to, its picture, its mark)`.
    units: Vec<(usize, usize, PictureKey, PictureMark)>,
    /// A run too large to write everything down: `controls`, `datagrams`, `units`
    /// and what was paced stay empty, and the counts below are kept.
    quiet: bool,
    /// Control messages a node sent.
    controls_of: BTreeMap<usize, u64>,
    /// The same by the message's kind (its second byte).
    controls_kind: BTreeMap<(usize, u8), u64>,
    /// The bytes of the control messages a node sent.
    controls_bytes: BTreeMap<usize, u64>,
    /// `(from, to, kind)`: control messages of this kind never arrive, as from
    /// an end that does not answer.
    mute: BTreeSet<(usize, usize, u8)>,
    /// Media datagrams by `(from, to, stream)`: how many, their bytes, and the
    /// bytes of those above the base layer.
    media: BTreeMap<(usize, usize, StreamId), (u64, u64, u64)>,
    /// To whom a node sent a stream's datagrams in each second of the run.
    copies: BTreeMap<(usize, StreamId, u64), BTreeSet<usize>>,
    /// The links the nodes asked for because nobody offered them a stream:
    /// `(the node, the publisher)`.
    link_wants: BTreeSet<(usize, usize)>,
    /// Whether such a link comes up, 300 ms after it was first asked for.
    links_on_demand: bool,
    /// The links that are coming up: `(when, a, b)`.
    dialling: Vec<(u64, usize, usize)>,
}

impl Net {
    /// `names` with the thumbprint byte each member has; the first listed holds
    /// room key epoch `epoch` of every member in `holds`.
    fn new(names: &[(&str, u8)], relay: &[bool], epoch: u64) -> Self {
        Self::new_reading(names, relay, epoch, &[])
    }

    /// As [`Self::new`]; `reads[i]`: node `i` reads pictures as streams. A
    /// node not listed does not, as one of 47.10.0.
    fn new_reading(names: &[(&str, u8)], relay: &[bool], epoch: u64, reads: &[bool]) -> Self {
        let roster = roster_of(names, 1);
        let mut nodes = Vec::new();
        for (i, (name, _)) in names.iter().enumerate() {
            let keys = keys_for(&[epoch]);
            let start = CallStart {
                room: room(),
                call_id: CallId([9; 32]),
                me: PeerRef::new(name),
                signer: signer_of(name),
                epoch: Some(epoch),
                roster: roster.clone(),
                attendees: names.iter().map(|(n, _)| PeerRef::new(n)).collect(),
                relay: relay.get(i).copied().unwrap_or(true),
                layers: LayerPolicy::UNCAPPED,
                pictures: reads.get(i).copied().unwrap_or(false),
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
                kept: Vec::new(),
                paced: Vec::new(),
                view: None,
                line_bps: None,
                line_free_us: 0,
            });
        }
        Self {
            nodes,
            now: T0,
            queue: VecDeque::new(),
            filter: Box::new(|_, _, _| Fate::Deliver),
            linked: BTreeSet::new(),
            older: BTreeSet::new(),
            controls: Vec::new(),
            datagrams: Vec::new(),
            picture_links: BTreeSet::new(),
            units: Vec::new(),
            quiet: false,
            controls_of: BTreeMap::new(),
            controls_kind: BTreeMap::new(),
            controls_bytes: BTreeMap::new(),
            mute: BTreeSet::new(),
            media: BTreeMap::new(),
            copies: BTreeMap::new(),
            link_wants: BTreeSet::new(),
            links_on_demand: false,
            dialling: Vec::new(),
        }
    }

    fn ix_of(&self, node: usize) -> MemberIx {
        self.nodes[node].core.me_ix()
    }

    /// The index `node`'s roster gives `peer`. While a roster change is known
    /// to one of them only, it is not the index `peer` has at itself.
    fn ix_at(&self, node: usize, peer: usize) -> Option<MemberIx> {
        let name = PeerRef::new(&self.nodes[peer].name);
        self.nodes[node].core.member_ix(&name)
    }

    fn key_byte(a: usize, b: usize) -> u8 {
        (a * 16 + b + 1) as u8
    }

    /// A link between `a` and `b`, both ways.
    fn connect(&mut self, a: usize, b: usize) {
        self.connect_as(a, b, LegPath::Direct, None);
    }

    /// A link between `a` and `b`, both ways, on `path`, opened `opened_ms`
    /// after its dial.
    fn connect_as(&mut self, a: usize, b: usize, path: LegPath, opened_ms: Option<u64>) {
        for (x, y) in [(a, b), (b, a)] {
            let k = Self::key_byte(x, y);
            self.nodes[x].tx.insert(
                y,
                (HopLink::new(HopKey::from_bytes([k; 32]), [k; 16], 0), 0),
            );
        }
        self.linked.insert((a.min(b), a.max(b)));
        for (x, y) in [(a, b), (b, a)] {
            let m = self.ix_at(y, x).expect("on the roster");
            let rx = LinkRx::new(
                m,
                HopKey::from_bytes([Self::key_byte(x, y); 32]),
                [Self::key_byte(x, y); 16],
            );
            // `y` receives from `x`.
            self.input(
                y,
                CoreIn::LinkUp {
                    m,
                    link: LinkId(x as u64),
                    rx,
                    path,
                    opened_ms,
                },
            );
        }
    }

    fn disconnect(&mut self, a: usize, b: usize) {
        self.linked.remove(&(a.min(b), a.max(b)));
        for (x, y) in [(a, b), (b, a)] {
            self.nodes[x].tx.remove(&y);
            let Some(m) = self.ix_at(x, y) else {
                continue;
            };
            self.input(
                x,
                CoreIn::LinkDown {
                    m,
                    link: LinkId(y as u64),
                    cause: "link_closed",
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
                    if !self.quiet {
                        self.nodes[node].paced.push(Arc::clone(&unit.bytes));
                    }
                    let Some(to) = self.dest_of(node, unit.link) else {
                        continue;
                    };
                    // A stream of the link: every chunk arrives, in order.
                    if let Some(mark) = unit
                        .picture
                        .filter(|_| self.picture_links.contains(&(node, to)))
                    {
                        let key = PictureKey::of_unit(&unit.bytes).expect("a chunk");
                        if !self.quiet {
                            self.units.push((node, to, key, mark));
                        }
                        self.queue.push_back(Packet {
                            at: self.now,
                            to,
                            msg: Msg::Unit {
                                link: LinkId(node as u64),
                                bytes: unit.bytes.to_vec(),
                                last: mark.last,
                            },
                        });
                        let to_ix = self.ix_at(node, to).expect("on the roster");
                        let bytes = u64::try_from(unit.wire_bytes).unwrap_or(0);
                        self.input(
                            node,
                            CoreIn::EgressSent {
                                to: to_ix,
                                bytes,
                                plain: unit.bytes.len() as u64,
                            },
                        );
                        self.input(node, CoreIn::EgressDelivered { bytes });
                        continue;
                    }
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
                        let to_ix = self.ix_at(node, to).expect("on the roster");
                        if !self.quiet {
                            self.datagrams.push((node, to, s, d.clone()));
                        }
                        if let Ok(c) = crate::call::wire::parse_chunk(&d) {
                            let h = c.header;
                            let e = self.media.entry((node, to, h.stream)).or_default();
                            e.0 += 1;
                            e.1 += d.len() as u64;
                            if h.layer != Layer::BASE {
                                e.2 += d.len() as u64;
                            }
                            let second = (self.now - T0) / 1_000;
                            self.copies
                                .entry((node, h.stream, second))
                                .or_default()
                                .insert(to);
                        }
                        let fate = match self.nodes[node].line_bps {
                            Some(bps) => {
                                let now_us = self.now * 1_000;
                                let free = self.nodes[node].line_free_us.max(now_us);
                                if (free - now_us) / 1_000 > LINE_QUEUE_MS {
                                    Fate::Drop
                                } else {
                                    let done = free + d.len() as u64 * 8_000_000 / bps;
                                    self.nodes[node].line_free_us = done;
                                    Fate::Delay((done - now_us) / 1_000)
                                }
                            }
                            None => (self.filter)(node, to, &d),
                        };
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
                        self.input(
                            node,
                            CoreIn::EgressSent {
                                to: to_ix,
                                bytes,
                                plain: unit.bytes.len() as u64,
                            },
                        );
                        if deliver {
                            self.input(node, CoreIn::EgressDelivered { bytes });
                        } else {
                            self.input(node, CoreIn::EgressDropped { bytes });
                        }
                    }
                }
                CoreOut::Control { to, bytes } => {
                    let Some(dst) = self.node_of_ix(node, to) else {
                        continue;
                    };
                    if !self.linked.contains(&(node.min(dst), node.max(dst))) {
                        continue;
                    }
                    let old = self.older.contains(&node) || self.older.contains(&dst);
                    if old && crate::call::wire::Carries::decode(&bytes).is_some() {
                        continue;
                    }
                    let kind = bytes.get(1).copied().unwrap_or(0);
                    if self.mute.contains(&(node, dst, kind)) {
                        continue;
                    }
                    *self.controls_of.entry(node).or_default() += 1;
                    *self.controls_kind.entry((node, kind)).or_default() += 1;
                    *self.controls_bytes.entry(node).or_default() += bytes.len() as u64;
                    if !self.quiet {
                        self.controls.push((node, dst, bytes.clone()));
                    }
                    let from = node;
                    self.queue.push_back(Packet {
                        at: self.now,
                        to: dst,
                        msg: Msg::Control { from, bytes },
                    });
                }
                CoreOut::Frame(f) => self.nodes[node].frames.push(f),
                CoreOut::Event(e) => {
                    if let CallEvent::TrackBound {
                        stream, publisher, ..
                    } = &e
                    {
                        let stream = *stream;
                        if self.nodes[node].relay_only_streams {
                            self.nodes[node].events.push(e);
                            self.host(node, HostCmd::Unsubscribe { stream });
                            continue;
                        }
                        if let Some(view) = self.nodes[node].view.clone() {
                            let shown = view
                                .shown
                                .as_ref()
                                .is_none_or(|s| s.contains(publisher.0.as_ref()));
                            self.nodes[node].events.push(e);
                            if shown {
                                self.host(
                                    node,
                                    HostCmd::Subscribe {
                                        stream,
                                        cap: view.cap,
                                    },
                                );
                            } else {
                                self.host(node, HostCmd::Unsubscribe { stream });
                            }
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
                CoreOut::UsePictures { link } => {
                    if let Some(to) = self.dest_of(node, link) {
                        self.picture_links.insert((node, to));
                    }
                }
                CoreOut::WantLink(peer) => {
                    let to = (0..self.nodes.len()).find(|i| self.nodes[*i].name == *peer.0);
                    if let Some(to) = to {
                        let pair = (node.min(to), node.max(to));
                        if self.link_wants.insert((node, to))
                            && self.links_on_demand
                            && !self.linked.contains(&pair)
                            && !self.dialling.iter().any(|(_, a, b)| (*a, *b) == pair)
                        {
                            self.dialling.push((self.now + 300, pair.0, pair.1));
                        }
                    }
                }
                // This world's hop is of the older form: it asks for nothing.
                CoreOut::NeedLink(_)
                | CoreOut::UseParts { .. }
                | CoreOut::Ask { .. }
                | CoreOut::Report { .. }
                | CoreOut::Reported { .. }
                | CoreOut::Again { .. } => {}
                CoreOut::Count(t) => *self.nodes[node].counts.entry(t).or_insert(0) += 1,
                CoreOut::Keep(k) => self.nodes[node].kept.push(k),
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

    /// The node `ix` names on `node`'s roster.
    fn node_of_ix(&self, node: usize, ix: MemberIx) -> Option<usize> {
        (0..self.nodes.len()).find(|i| self.ix_at(node, *i) == Some(ix))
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
                Msg::Unit { link, bytes, last } => {
                    self.input(
                        p.to,
                        CoreIn::Unit {
                            link,
                            bytes: &bytes,
                            last,
                        },
                    );
                }
                Msg::Control { from, bytes } => {
                    // The link says who sent it.
                    let Some(from) = self.ix_at(p.to, from) else {
                        continue;
                    };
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
            let now = self.now;
            let (up, wait): (Vec<_>, Vec<_>) = std::mem::take(&mut self.dialling)
                .into_iter()
                .partition(|(at, _, _)| *at <= now);
            self.dialling = wait;
            for (_, a, b) in up {
                self.connect(a, b);
            }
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
                    // What stands in the queue of an uplink with a limit.
                    let stands = self.nodes[i]
                        .line_bps
                        .map(|_| (self.nodes[i].line_free_us / 1_000).saturating_sub(self.now));
                    let estimate = match (self.nodes[i].line_bps, stands) {
                        #[allow(clippy::cast_precision_loss)]
                        (Some(bps), Some(ms)) => CoreIn::Estimate {
                            rate_bps: Some(bps as f64),
                            media_bps: Some(bps as f64 * 0.85),
                            stall: ms >= 400,
                            backlog_ms: Some(ms),
                            estimate_age_ms: 0,
                        },
                        _ => CoreIn::Estimate {
                            rate_bps: capped.then_some(300_000.0),
                            media_bps: capped.then_some(250_000.0),
                            stall: capped,
                            backlog_ms: capped.then_some(300),
                            estimate_age_ms: 0,
                        },
                    };
                    self.input(i, estimate);
                    #[allow(clippy::cast_precision_loss)]
                    let queue_ms = match stands {
                        Some(ms) => ms as f64,
                        None if capped => 400.0,
                        None => 0.0,
                    };
                    let peers: Vec<usize> = self.nodes[i].tx.keys().copied().collect();
                    for p in peers {
                        let Some(m) = self.ix_at(i, p) else {
                            continue;
                        };
                        self.input(
                            i,
                            CoreIn::Leg {
                                m,
                                queue_ms,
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

/// The host hears the largest picture the call takes, also when that changes
/// because an older node came or went, and also where that node is somebody
/// else's neighbour. Would catch: a call that stays small after the last older
/// node has left it, or a large piece that a relay can't pass on.
#[test]
fn the_largest_picture_follows_who_is_in_the_call() {
    const LARGE: usize = 8 << 20;
    const SMALL: usize = 970_752;
    let limits = |n: &Net, node: usize| -> Vec<usize> {
        let limit = |e: &CallEvent| match e {
            CallEvent::FrameLimit { most_bytes } => Some(*most_bytes),
            _ => None,
        };
        n.nodes[node].events.iter().filter_map(limit).collect()
    };
    // Carol is the older one, and alice has no link to her, but bob has.
    let mut n = Net::new(&[("alice", 1), ("bob", 2), ("carol", 3)], &[], 1);
    n.older.insert(2);
    n.connect(0, 1);
    n.run(100);
    assert_eq!(limits(&n, 0).last(), Some(&LARGE));
    assert_eq!(limits(&n, 1).last(), Some(&LARGE));
    n.connect(1, 2);
    n.run(100);
    assert_eq!(limits(&n, 1).last(), Some(&SMALL));
    assert_eq!(limits(&n, 0).last(), Some(&SMALL), "bob would pass it on");
    n.disconnect(1, 2);
    n.run(100);
    for node in [0, 1] {
        assert_eq!(limits(&n, node), limits(&n, 0));
        assert_eq!(limits(&n, node)[..], [SMALL, LARGE, SMALL, LARGE]);
    }
}

/// The call tells its tree when the far end of a leg it sends on has fallen
/// silent, and the tree gives that member up. Alice speaks, bob hears her.
/// Told of a link nobody has, nothing happens. Told of the link to bob, the
/// tree counts it once and alice sends bob nothing more. Bob lives after all:
/// he asks again and hears her again.
///
/// Would catch: a core that does not hand the silence on, and a member given
/// up that is never taken back.
#[test]
fn a_silent_leg_is_told_to_the_tree() {
    let gave_up = |n: &Net| {
        let counts = &n.nodes[0].counts;
        counts.get("alm_child_silent").copied().unwrap_or(0)
    };
    let sent_to = |n: &Net| n.nodes[0].core.tree.own_children().len();
    let mut n = full_mesh(&[("alice", 1), ("bob", 2)]);
    let sa = n.publish_audio(0);
    n.run(200);
    let speak = |n: &mut Net, words: usize| {
        for _ in 0..words {
            n.say(0, sa, "a");
            n.run(40);
        }
    };
    speak(&mut n, 50);
    assert_eq!(n.heard(1, "alice").len(), 50);
    assert_eq!(sent_to(&n), 1);

    n.input(0, CoreIn::LegSilent { link: LinkId(7) });
    assert_eq!((gave_up(&n), sent_to(&n)), (0, 1), "a link nobody has");
    n.input(0, CoreIn::LegSilent { link: LinkId(1) });
    assert_eq!((gave_up(&n), sent_to(&n)), (1, 0));
    speak(&mut n, 25);
    assert_eq!(n.heard(1, "alice").len(), 50, "nothing more");

    speak(&mut n, 250);
    assert_eq!(sent_to(&n), 1, "he asked again");
    let before = n.heard(1, "alice").len();
    speak(&mut n, 50);
    assert_eq!(n.heard(1, "alice").len(), before + 50);
    assert_eq!(gave_up(&n), 1);
}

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
                epoch: Some(1),
                roster: roster_of(names, 1),
                attendees: vec![],
                relay: true,
                layers: LayerPolicy::UNCAPPED,
                pictures: false,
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
                epoch: Some(1),
                roster: bad.clone(),
                attendees: vec![],
                relay: true,
                layers: LayerPolicy::UNCAPPED,
                pictures: false,
            },
            1
        ),
        Err(CoreError::DuplicateMember)
    ));
    bad.members.truncate(1);
    assert_eq!(CoreError::NotAMember.token(), "call_not_a_member");
}

/// Three members, the publisher's uplink capped: it keeps one direct child, the
/// far member, which has no link to the publisher, is relayed, and the relay
/// holds NO stream key (it has no room keys at all and asks for no frames) yet
/// the far member opens the media.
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
    // Carol has no link to alice. With one she would be alice's one child
    // herself, and bob, whose host shows nothing, would not take the stream at
    // all: a stream nobody shows here is carried only for somebody who takes it
    // from here (CIRISEdge#1322).
    for (a, b) in [(0, 1), (1, 2)] {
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
    assert!(!n.nodes[1].keys.holds(1));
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
        n.nodes[i].keys = keys_for(&[1, 2]);
    }
    let (ctl, dg) = (n.controls.len(), n.datagrams.len());
    n.host(0, HostCmd::UseEpoch(2));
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
        n.nodes[i].keys = keys_for(&[1, 2]);
    }
    for i in 0..2 {
        n.host(i, HostCmd::UseEpoch(2));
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
    assert!(!n.nodes[2].keys.holds(2));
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
    n.nodes[2].keys = keys_for(&[2]);
    n.connect(0, 1);
    n.run(100);
    let sa = n.publish_audio(0);
    n.run(200);
    n.say(0, sa, "epoch one");
    n.run(100);
    let grant = keys_for(&[1, 2]);
    n.nodes[0].keys = grant.clone();
    n.nodes[1].keys = grant;
    n.host(0, HostCmd::UseEpoch(2));
    n.host(1, HostCmd::UseEpoch(2));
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
    assert!(!n.nodes[2].keys.holds(1));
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
    let dek = n.nodes[2].keys.stream_dek(1, &sa).unwrap();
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
        picture: None,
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
            rate_bps: Some(200_000.0),
            media_bps: Some(180_000.0),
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
        vec![250_000, 180_000],
        "a 2% move is not a new target"
    );
    // Down by a little at once, as an encoder over the line fills it; up not yet.
    let mut told = |media: f64| {
        let estimate = CoreIn::Estimate {
            rate_bps: Some(100_000.0),
            media_bps: Some(media),
            stall: false,
            backlog_ms: None,
            estimate_age_ms: 0,
        };
        n.input(0, estimate);
        n.nodes[0].core.last_target_bps()
    };
    assert_eq!(told(187_000.0), Some(180_000));
    assert_eq!(told(220_000.0), Some(180_000), "not before it held");
    assert_eq!(told(179_000.0), Some(180_000));
    assert_eq!(told(174_000.0), Some(174_000));
    assert_eq!(told(0.0), Some(100_000), "never nothing");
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

/// A line is shared by all that goes out on it. Would catch: a target for one encoder
/// that is the whole line's, sent twice, or beside what is passed on for others.
#[test]
fn the_target_is_for_one_encoder_less_what_is_passed_on() {
    let told = |n: &mut Net, node: usize| {
        let (rate_bps, media_bps) = (Some(1_000_000.0), Some(900_000.0));
        let estimate = CoreIn::Estimate {
            rate_bps,
            media_bps,
            stall: false,
            backlog_ms: None,
            estimate_age_ms: 0,
        };
        n.input(node, estimate);
        n.nodes[node].core.last_target_bps().unwrap()
    };
    // To two others, both linked.
    let mut n = full_mesh(&[("alice", 1), ("bob", 2), ("carol", 3)]);
    assert_eq!(told(&mut n, 0), 900_000, "no picture yet");
    n.host(
        0,
        HostCmd::Publish {
            codecs: video_codecs(),
            framing: Framing::Fragments,
            kind: StreamKind::Media,
        },
    );
    let video = n.nodes[0]
        .events
        .iter()
        .rev()
        .find_map(|e| match e {
            CallEvent::TrackPublished { stream } => Some(*stream),
            _ => None,
        })
        .unwrap();
    n.run(2_500);
    let frame = MediaFrame {
        codec: CodecClass::TemporalLayered,
        layer: Layer::BASE,
        bytes: vec![7; 500],
        capture_ms: n.now,
    };
    let stream = video;
    n.host(0, HostCmd::Media { stream, frame });
    // One part of two, and of that what is media: 500 bytes of some 750 on the wire.
    let bps = told(&mut n, 0);
    assert!((280_000..=320_000).contains(&bps), "{bps}; {}", n.dump());
    // Bob stands between alice and carol and passes on what alice says.
    let mut n = Net::new(&[("alice", 1), ("bob", 2), ("carol", 3)], &[], 1);
    n.connect(0, 1);
    n.connect(1, 2);
    n.run(100);
    let sound = n.publish_audio(0);
    n.run(3_000);
    told(&mut n, 1);
    for i in 0..50 {
        n.say(0, sound, &format!("a-{i}"));
        n.run(40);
    }
    assert!(n.heard(2, "alice").len() >= 45, "{}", n.dump());
    // Fifty times some 280 bytes in two seconds.
    let bps = told(&mut n, 1);
    assert!((830_000..=870_000).contains(&bps), "{bps}");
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

/// `speaker` says one word every 100 ms for `ms`, and `listener` hears how many
/// of them in each second.
fn heard_each_second(
    n: &mut Net,
    speaker: usize,
    stream: StreamId,
    listener: usize,
    ms: u64,
) -> Vec<usize> {
    let name = n.nodes[speaker].name.clone();
    let mut heard = Vec::new();
    for _ in 0..(ms / 1_000) {
        let before = n.heard(listener, &name).len();
        for _ in 0..10 {
            n.say(speaker, stream, "word");
            n.run(100);
        }
        heard.push(n.heard(listener, &name).len() - before);
    }
    heard
}

/// Would catch the silence of a call one of three left: everybody's index moves
/// down, and the two that stay learn of it 3 s apart. The first asked the second
/// for its stream again; the second then forgot whom it sends to, sent for the
/// ten seconds a new link gets unasked, and stopped. The first took it for a
/// member with nothing to say, for the rest of the call.
#[test]
fn a_member_that_leaves_does_not_silence_the_two_that_stay() {
    let mut n = full_mesh(&[("amy", 3), ("bob", 5), ("cat", 7)]);
    let (sb, sc) = (n.publish_audio(1), n.publish_audio(2));
    assert!(heard_each_second(&mut n, 1, sb, 2, 5_000)[2..]
        .iter()
        .all(|h| *h >= 9));
    let rest = roster_of(&[("bob", 5), ("cat", 7)], 2);
    n.disconnect(0, 1);
    n.disconnect(0, 2);
    n.input(2, CoreIn::Roster(rest.clone()));
    let between = heard_each_second(&mut n, 1, sb, 2, 3_000);
    n.input(1, CoreIn::Roster(rest));
    let after = heard_each_second(&mut n, 1, sb, 2, 40_000);
    let back = heard_each_second(&mut n, 2, sc, 1, 20_000);
    assert!(
        after.iter().all(|h| *h >= 9),
        "cat hears bob: {between:?}, then {after:?}\n{}",
        n.dump()
    );
    assert!(back.iter().all(|h| *h >= 9), "bob hears cat: {back:?}");
}

/// The same where somebody joins the room: the index of those after them moves
/// up.
#[test]
fn a_member_that_joins_does_not_silence_the_two_that_talk() {
    let mut n = Net::new(&[("amy", 3), ("bob", 5), ("cat", 7)], &[], 1);
    let two = roster_of(&[("bob", 5), ("cat", 7)], 2);
    n.input(1, CoreIn::Roster(two.clone()));
    n.input(2, CoreIn::Roster(two));
    n.connect(1, 2);
    n.run(100);
    let (sb, sc) = (n.publish_audio(1), n.publish_audio(2));
    assert!(heard_each_second(&mut n, 1, sb, 2, 5_000)[2..]
        .iter()
        .all(|h| *h >= 9));
    let three = roster_of(&[("amy", 3), ("bob", 5), ("cat", 7)], 3);
    n.input(2, CoreIn::Roster(three.clone()));
    let between = heard_each_second(&mut n, 1, sb, 2, 3_000);
    n.input(1, CoreIn::Roster(three));
    let after = heard_each_second(&mut n, 1, sb, 2, 40_000);
    let back = heard_each_second(&mut n, 2, sc, 1, 20_000);
    assert!(
        after.iter().all(|h| *h >= 9),
        "cat hears bob: {between:?}, then {after:?}\n{}",
        n.dump()
    );
    assert!(back.iter().all(|h| *h >= 9), "bob hears cat: {back:?}");
}

// ====================================================== legs, streams, stats

/// The legs of a call are its live links, one row each; a leg that went down
/// is not a row.
#[test]
fn leg_stats_names_each_live_leg_once_and_none_after_it_goes_down() {
    let mut n = full_mesh(&[("alice", 1), ("bob", 2), ("carol", 3)]);
    let rows = n.nodes[0].core.leg_stats(n.now);
    let mut who: Vec<&str> = rows.iter().map(|r| r.member.0.as_ref()).collect();
    who.sort_unstable();
    assert_eq!(who, ["bob", "carol"], "each live leg once, never itself");
    n.disconnect(0, 1);
    let rows = n.nodes[0].core.leg_stats(n.now);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].member.0.as_ref(), "carol");
    n.disconnect(0, 2);
    assert!(n.nodes[0].core.leg_stats(n.now).is_empty());
}

/// The round trip a leg reports is the last one the host gave, none before.
#[test]
fn leg_stats_rtt_is_the_last_smoothed_rtt_the_host_gave() {
    let mut n = full_mesh(&[("alice", 1), ("bob", 2)]);
    let bob = n.ix_of(1);
    assert_eq!(n.nodes[0].core.leg_stats(n.now)[0].rtt_ms, None);
    n.input(0, CoreIn::Rtt { m: bob, ms: 37.5 });
    n.input(0, CoreIn::Rtt { m: bob, ms: 41.0 });
    assert_eq!(n.nodes[0].core.leg_stats(n.now)[0].rtt_ms, Some(41.0));
    n.input(
        0,
        CoreIn::Leg {
            m: bob,
            queue_ms: 12.0,
            busy: true,
        },
    );
    assert_eq!(n.nodes[0].core.leg_stats(n.now)[0].queue_ms, Some(12.0));
}

/// Bitrate is the plaintext payload of the window, each way, and what one end
/// sends is what the other receives.
#[test]
fn leg_stats_bitrate_counts_plaintext_payload_each_way_per_second() {
    let mut n = full_mesh(&[("alice", 1), ("bob", 2)]);
    let sa = n.publish_audio(0);
    n.run(300);
    for node in 0..2 {
        let now = n.now;
        n.nodes[node].core.roll_stats(now);
    }
    let sent_before = n.datagrams.len();
    for i in 0..50 {
        n.say(0, sa, &format!("{i:040}"));
        n.run(20);
    }
    for node in 0..2 {
        let now = n.now;
        n.nodes[node].core.roll_stats(now);
    }
    let a = &n.nodes[0].core.leg_stats(n.now)[0];
    let b = &n.nodes[1].core.leg_stats(n.now)[0];
    assert!(a.send_bps > 0, "alice sent: {a:?}");
    assert_eq!(a.recv_bps, 0, "bob sent nothing");
    assert_eq!(b.send_bps, 0);
    assert_eq!(
        a.send_bps, b.recv_bps,
        "the plaintext one end sent is the plaintext the other opened"
    );
    // 50 chunks in about a second: header, 40 bytes sealed, trailer. The
    // payload is more than the 40 bytes of media and less than the datagram.
    let sent = (n.datagrams.len() - sent_before) as u64;
    assert_eq!(sent, 50);
    let wire_bits: u64 = n.datagrams[sent_before..]
        .iter()
        .map(|d| d.3.len() as u64 * 8)
        .sum();
    let window_ms = 50 * 20;
    let wire_bps = wire_bits * 1000 / window_ms;
    assert!(a.send_bps > 50 * 40 * 8, "more than the media alone");
    assert!(a.send_bps < wire_bps, "less than the hop-sealed datagrams");
}

/// Jitter reads the publisher's signed source time: a steady stream reads
/// none, one whose copies arrive in uneven spacing reads it.
#[test]
fn leg_stats_jitter_reads_the_publishers_signed_source_time() {
    let jitter_with = |delay: bool| -> Option<f64> {
        let mut n = Net::new(&[("alice", 1), ("bob", 2)], &[], 1);
        let mut k = 0u32;
        n.filter = Box::new(move |_, _, _| {
            k += 1;
            if delay && k.is_multiple_of(2) {
                Fate::Delay(20)
            } else {
                Fate::Deliver
            }
        });
        n.connect(0, 1);
        n.run(100);
        let sa = n.publish_audio(0);
        n.run(300);
        for i in 0..60 {
            n.say(0, sa, &format!("j{i}"));
            n.run(20);
        }
        n.run(200);
        n.nodes[1].core.leg_stats(n.now)[0].jitter_ms
    };
    let steady = jitter_with(false).expect("a jitter once two chunks arrived");
    assert!(steady < 0.5, "steady arrival reads {steady}");
    let uneven = jitter_with(true).expect("jitter");
    assert!(uneven > 8.0, "uneven arrival reads {uneven}");
}

/// More rows than a snapshot holds are cut and the cut is counted.
#[test]
fn leg_stats_is_capped_at_64_rows_and_counts_the_overflow() {
    let rows: Vec<u32> = (0..70).collect();
    let (kept, over) = capped(rows, CALL_LEG_ROWS_MAX);
    assert_eq!(kept.len(), 64);
    assert_eq!(over, 6);
    let (kept, over) = capped((0..64).collect::<Vec<u32>>(), CALL_LEG_ROWS_MAX);
    assert_eq!((kept.len(), over), (64, 0));
}

/// A leg that comes up says so: who, on what path, how long the dial took.
#[test]
fn leg_up_event_names_the_path_and_the_open_latency_from_the_media_dial() {
    let mut n = Net::new(&[("alice", 1), ("bob", 2)], &[], 1);
    let at = n.now;
    n.connect_as(0, 1, LegPath::Forwarded { hops: 2 }, Some(180));
    let up: Vec<&CallEvent> = n.nodes[0]
        .events
        .iter()
        .filter(|e| matches!(e, CallEvent::LegUp { .. }))
        .collect();
    assert_eq!(up.len(), 1);
    assert_eq!(
        *up[0],
        CallEvent::LegUp {
            peer: PeerRef::new("bob"),
            link: 1,
            path: LegPath::Forwarded { hops: 2 },
            opened_ms: Some(180),
            at_ms: at,
            call_id: n.nodes[0].core.call_id(),
            call_checked: true,
        }
    );
    let rows = n.nodes[0].core.leg_stats(n.now);
    assert_eq!(rows[0].path, LegPath::Forwarded { hops: 2 });
    assert_eq!(rows[0].opened_ms, Some(180));
}

/// A leg whose path moves says from where to where, once, and a leg that
/// hears the path it is already on says nothing.
#[test]
fn leg_path_changed_when_the_media_link_goes_direct_and_back() {
    let mut n = Net::new(&[("alice", 1), ("bob", 2)], &[], 1);
    n.connect_as(0, 1, LegPath::Forwarded { hops: 1 }, None);
    n.run(500);
    let link = LinkId(1);
    n.input(
        0,
        CoreIn::PathChanged {
            link,
            path: LegPath::Direct,
        },
    );
    n.input(
        0,
        CoreIn::PathChanged {
            link,
            path: LegPath::Direct,
        },
    );
    n.run(500);
    n.input(
        0,
        CoreIn::PathChanged {
            link,
            path: LegPath::Forwarded { hops: 1 },
        },
    );
    let moves: Vec<(LegPath, LegPath)> = n.nodes[0]
        .events
        .iter()
        .filter_map(|e| match e {
            CallEvent::LegPathChanged { from, to, .. } => Some((*from, *to)),
            _ => None,
        })
        .collect();
    assert_eq!(
        moves,
        [
            (LegPath::Forwarded { hops: 1 }, LegPath::Direct),
            (LegPath::Direct, LegPath::Forwarded { hops: 1 }),
        ]
    );
    // A link the call does not hold is no leg.
    let events = n.nodes[0].events.len();
    n.input(
        0,
        CoreIn::PathChanged {
            link: LinkId(9),
            path: LegPath::Direct,
        },
    );
    assert_eq!(n.nodes[0].events.len(), events);
}

/// A leg that goes down says how long it was up and why.
#[test]
fn leg_down_event_states_how_long_the_leg_was_up() {
    let mut n = Net::new(&[("alice", 1), ("bob", 2), ("carol", 3)], &[], 1);
    let up_at = n.now;
    n.connect(0, 1);
    n.connect(0, 2);
    n.run(4_000);
    let down_at = n.now;
    n.disconnect(0, 1);
    let down = n.nodes[0]
        .events
        .iter()
        .find_map(|e| match e {
            CallEvent::LegDown {
                peer,
                up_for_ms,
                cause,
                at_ms,
                ..
            } => Some((peer.clone(), *up_for_ms, *cause, *at_ms)),
            _ => None,
        })
        .expect("a leg went down");
    assert_eq!(
        down,
        (PeerRef::new("bob"), down_at - up_at, "link_closed", down_at)
    );
    // A second link to the same member replaces the first: the first goes down
    // as replaced, the second comes up.
    let before = n.nodes[0].events.len();
    n.connect(0, 2);
    let tail: Vec<&CallEvent> = n.nodes[0].events[before..]
        .iter()
        .filter(|e| matches!(e, CallEvent::LegDown { .. } | CallEvent::LegUp { .. }))
        .collect();
    assert!(
        matches!(
            tail[0],
            CallEvent::LegDown {
                cause: "replaced",
                ..
            }
        ),
        "{tail:?}"
    );
    assert!(matches!(tail[1], CallEvent::LegUp { .. }), "{tail:?}");
}

/// What an own stream sent and what the other end heard, per session: chunks,
/// payload bytes and frames, with the stream's publisher and kind.
#[test]
fn stream_stats_counts_own_chunks_bytes_and_frames_per_session() {
    let mut n = full_mesh(&[("alice", 1), ("bob", 2)]);
    let sa = n.publish_audio(0);
    n.run(300);
    for i in 0..10 {
        n.say(0, sa, &format!("{i:040}"));
        n.run(20);
    }
    n.run(600);
    let own = n.nodes[0].core.stream_stats();
    assert_eq!(own.len(), 1);
    let o = &own[0];
    assert!(o.own);
    assert_eq!(o.stream, sa);
    assert_eq!(o.publisher, PeerRef::new("alice"));
    assert_eq!(o.kind, StreamKind::Media);
    assert_eq!(o.codec_class, CodecClass::Opaque);
    assert_eq!((o.chunks, o.bytes, o.frames), (10, 400, 10));
    let got = n.nodes[1].core.stream_stats();
    assert_eq!(got.len(), 1, "{got:?}");
    let g = &got[0];
    assert!(!g.own);
    assert_eq!(g.publisher, PeerRef::new("alice"));
    assert_eq!((g.chunks, g.bytes, g.frames), (10, 400, 10));
    assert_eq!((g.skipped, g.late, g.duplicates), (0, 0, 0));
}

/// The reorder window's skips are counted for the stream that lost chunks and
/// not for the one beside it.
#[test]
fn stream_stats_reorder_skips_are_per_stream() {
    let mut n = Net::new(&[("alice", 1), ("bob", 2)], &[], 1);
    // Datagrams alternate stream one, stream two. Lose stream one's 4th and
    // 5th (indexes 6 and 8).
    let mut k = 0usize;
    n.filter = Box::new(move |_, _, _| {
        let i = k;
        k += 1;
        if i == 6 || i == 8 {
            Fate::Drop
        } else {
            Fate::Deliver
        }
    });
    n.connect(0, 1);
    n.run(100);
    let (s1, s2) = (n.publish_audio(0), n.publish_audio(0));
    n.run(300);
    for i in 0..12 {
        n.say(0, s1, &format!("one-{i}"));
        n.say(0, s2, &format!("two-{i}"));
        n.run(20);
    }
    n.run(800);
    let rows = n.nodes[1].core.stream_stats();
    let of = |s: StreamId| rows.iter().find(|r| r.stream == s).unwrap();
    assert_eq!(of(s1).skipped, 2, "{rows:?}");
    assert_eq!(of(s2).skipped, 0, "{rows:?}");
    assert_eq!(of(s1).frames, 10);
    assert_eq!(of(s2).frames, 12);
}

/// Frames per second is read off the publisher's capture time, never off
/// arrival: a burst that arrives at once is still the rate it was captured at.
#[test]
fn stream_stats_fps_reads_capture_time_not_arrival() {
    let mut n = full_mesh(&[("alice", 1), ("bob", 2)]);
    let sa = n.publish_audio(0);
    n.run(300);
    // Eleven frames captured 20 ms apart, all handed in at one instant.
    for i in 0..11u64 {
        n.host(
            0,
            HostCmd::Media {
                stream: sa,
                frame: MediaFrame {
                    codec: CodecClass::Opaque,
                    layer: Layer::BASE,
                    bytes: vec![i as u8; 20],
                    capture_ms: n.now - 200 + 20 * i,
                },
            },
        );
    }
    n.run(600);
    let own = n.nodes[0].core.stream_stats();
    assert_eq!(own[0].fps_x100, 5_000, "ten gaps of 20 ms is 50 fps");
    let got = n.nodes[1].core.stream_stats();
    assert_eq!(got[0].fps_x100, 5_000, "{got:?}");
}

/// A stream that ended stays readable for 30 s, then is gone.
#[test]
fn stream_stats_keep_an_ended_stream_for_thirty_seconds() {
    let mut n = full_mesh(&[("alice", 1), ("bob", 2)]);
    let sa = n.publish_audio(0);
    n.run(300);
    for i in 0..3 {
        n.say(0, sa, &format!("s{i}"));
        n.run(20);
    }
    n.host(0, HostCmd::Unpublish { stream: sa });
    n.run(1_000);
    let ended_at = n.now;
    for node in 0..2 {
        let now = n.now;
        n.nodes[node].core.roll_stats(now);
        let rows = n.nodes[node].core.stream_stats();
        assert_eq!(rows.len(), 1, "node {node}: {rows:?}");
        assert!(rows[0].ended_at_ms.is_some(), "node {node}: {rows:?}");
        assert_eq!(rows[0].frames, 3);
    }
    n.run(STREAM_STATS_KEEP_MS - 5_000);
    for node in 0..2 {
        let now = n.now;
        n.nodes[node].core.roll_stats(now);
        assert_eq!(
            n.nodes[node].core.stream_stats().len(),
            1,
            "node {node}: still there {} ms after it ended",
            n.now - ended_at
        );
    }
    n.run(STATS_ROLL_MS + 10_000);
    for node in 0..2 {
        let now = n.now;
        n.nodes[node].core.roll_stats(now);
        assert!(
            n.nodes[node].core.stream_stats().is_empty(),
            "node {node}: gone"
        );
    }
}

fn backlog(n: &mut Net, ms: Option<u64>) {
    n.input(
        0,
        CoreIn::Estimate {
            rate_bps: Some(300_000.0),
            media_bps: Some(250_000.0),
            stall: false,
            backlog_ms: ms,
            estimate_age_ms: 0,
        },
    );
}

fn withheld_events(n: &Net) -> (usize, Vec<u64>) {
    let started = n.nodes[0]
        .events
        .iter()
        .filter(|e| matches!(e, CallEvent::MediaWithheld { .. }))
        .count();
    let resumed = n.nodes[0]
        .events
        .iter()
        .filter_map(|e| match e {
            CallEvent::MediaResumed { withheld_ms } => Some(*withheld_ms),
            _ => None,
        })
        .collect();
    (started, resumed)
}

/// A node whose tree says it is draining does not publish: the frames are
/// dropped at the source and counted, one event opens the episode, and no
/// peer hears them.
#[test]
fn a_draining_tree_withholds_own_media_and_counts_it() {
    let mut n = full_mesh(&[("alice", 1), ("bob", 2)]);
    let sa = n.publish_audio(0);
    n.run(300);
    n.say(0, sa, "before");
    n.run(200);
    assert_eq!(n.heard(1, "alice"), vec!["before".to_string()]);
    assert_eq!(n.count(0, "call_own_media_withheld"), 0);
    // The uplink backs up past the drain's entry.
    for _ in 0..5 {
        backlog(&mut n, Some(600));
        n.run(100);
    }
    assert!(n.nodes[0].core.tree().withholds_own_publishing());
    for i in 0..5 {
        n.say(0, sa, &format!("held-{i}"));
        n.run(40);
    }
    n.run(300);
    assert_eq!(n.count(0, "call_own_media_withheld"), 5);
    assert_eq!(
        n.heard(1, "alice"),
        vec!["before".to_string()],
        "nothing published while draining"
    );
    let (started, resumed) = withheld_events(&n);
    assert_eq!(started, 1, "one event per episode");
    assert!(resumed.is_empty(), "still withheld");
}

/// Once the backlog clears, own media is published again and the host is told
/// how long it was held.
#[test]
fn own_media_resumes_when_the_uplink_clears_and_says_for_how_long() {
    let mut n = full_mesh(&[("alice", 1), ("bob", 2)]);
    let sa = n.publish_audio(0);
    n.run(300);
    for _ in 0..5 {
        backlog(&mut n, Some(600));
        n.run(100);
    }
    n.say(0, sa, "held");
    n.run(100);
    assert_eq!(n.count(0, "call_own_media_withheld"), 1);
    // Clear: no backlog for longer than the drain's clear time.
    for _ in 0..80 {
        backlog(&mut n, None);
        n.run(100);
    }
    assert!(!n.nodes[0].core.tree().withholds_own_publishing());
    let (started, resumed) = withheld_events(&n);
    assert_eq!((started, resumed.len()), (1, 1), "{:?}", n.nodes[0].events);
    assert!(resumed[0] > 0, "it names how long: {resumed:?}");
    n.say(0, sa, "after");
    n.run(300);
    assert_eq!(n.heard(1, "alice"), vec!["after".to_string()]);
    assert_eq!(n.count(0, "call_own_media_withheld"), 1, "no more held");
}

/// A signed leave is a leave, not a loss (FSD/AV_CALL_API.md section 12): after
/// alice signs `Backgrounded` and her link goes, bob hears the leave and is told
/// neither a lost attendee nor that he is stranded.
#[test]
fn a_signed_leave_is_never_reported_as_a_lost_attendee_or_a_stranding() {
    let mut n = full_mesh(&[("alice", 1), ("bob", 2)]);
    let sa = n.publish_audio(0);
    n.run(300);
    n.host(0, HostCmd::Leave { backgrounded: true });
    n.run(1_000);
    n.disconnect(0, 1);
    n.run(10_000);
    let bob = &n.nodes[1].events;
    assert!(
        bob.iter().any(|e| matches!(e,
            CallEvent::TrackEnded { stream, leave: true, .. } if *stream == sa)),
        "bob heard the leave: {bob:?}"
    );
    assert!(
        !bob.iter()
            .any(|e| matches!(e, CallEvent::AttendeeLost { .. })),
        "a leave is not a loss: {bob:?}"
    );
    assert!(
        !bob.iter().any(|e| matches!(e, CallEvent::Stranded)),
        "nobody is left to reach: {bob:?}"
    );
}

/// Alice opened the call and Bob's device is on its way into the group. Catches a call that
/// tells her after five seconds that she reaches nobody, so that she starts another one while
/// he is let into this one; and one that never says so, or not when he was there and is gone.
#[test]
fn while_the_other_is_let_in_nobody_is_stranded() {
    let told = |let_in_after: Option<u64>, look_for: u64| {
        let mut n = Net::new(&[("alice", 1), ("bob", 2)], &[], 1);
        n.input(0, CoreIn::Coming(true));
        if let Some(ms) = let_in_after {
            n.run(ms);
            n.input(0, CoreIn::Coming(false));
        }
        n.run(look_for);
        let is = |e: &CallEvent| matches!(e, CallEvent::Stranded);
        n.nodes[0].events.iter().any(is)
    };
    assert!(!told(None, STRANDED_AFTER_COMING_MS - 1_000));
    assert!(told(None, STRANDED_AFTER_COMING_MS + 1_000));
    assert!(!told(Some(25_000), STRANDED_AFTER_MS - 1_000));
    assert!(told(Some(25_000), STRANDED_AFTER_MS + 1_000));
}

/// The control: a stream that merely ended (not a leave) and a link that went
/// is still a lost attendee and a stranding, as before.
#[test]
fn an_unpublish_without_a_leave_is_still_a_lost_attendee_when_the_link_goes() {
    let mut n = full_mesh(&[("alice", 1), ("bob", 2)]);
    let sa = n.publish_audio(0);
    n.run(300);
    n.host(0, HostCmd::Unpublish { stream: sa });
    n.run(1_000);
    n.disconnect(0, 1);
    n.run(10_000);
    let bob = &n.nodes[1].events;
    assert!(bob
        .iter()
        .any(|e| matches!(e, CallEvent::AttendeeLost { peer } if peer.0.as_ref() == "alice")));
    assert!(bob.iter().any(|e| matches!(e, CallEvent::Stranded)));
}

// ------------------------------------------------------ pictures as streams

fn publish_video(n: &mut Net, node: usize) -> StreamId {
    n.host(
        node,
        HostCmd::Publish {
            codecs: video_codecs(),
            framing: Framing::Fragments,
            kind: StreamKind::Media,
        },
    );
    n.nodes[node]
        .events
        .iter()
        .rev()
        .find_map(|e| match e {
            CallEvent::TrackPublished { stream } => Some(*stream),
            _ => None,
        })
        .expect("published")
}

/// One picture of `len` bytes at `layer`, told apart by `i`.
fn picture(n: &mut Net, node: usize, stream: StreamId, layer: Layer, i: u32, len: u32) -> Vec<u8> {
    let bytes: Vec<u8> = (0..len).map(|b| ((b + i) % 251) as u8).collect();
    let frame = MediaFrame {
        codec: CodecClass::TemporalLayered,
        layer,
        bytes: bytes.clone(),
        capture_ms: n.now,
    };
    n.host(node, HostCmd::Media { stream, frame });
    bytes
}

/// Whether a datagram is a chunk of a picture, by its header.
fn is_picture(datagram: &[u8]) -> bool {
    crate::call::wire::parse_chunk(datagram).is_ok_and(|c| c.header.codec != CodecClass::Opaque)
}

const UPPER: Layer = Layer {
    spatial: 0,
    temporal: 1,
    quality: 0,
};

/// Would catch a picture sent as a stream to an end that never said it reads
/// them (a node of 47.10.0 takes the stream and reads nothing, without a
/// word), a picture still cut into datagrams for an end that did say it, and
/// sound moved off its datagrams. Alice sends pictures of several chunks to
/// bob, who reads streams, and to carol, who does not. Bob gets each picture as
/// one run of chunks that share its key, the last of them marked; carol gets
/// datagrams; both show every picture whole; and the sound to both is
/// datagrams.
#[test]
fn a_picture_goes_as_a_stream_only_to_an_end_that_said_it_reads_them() {
    let names = [("alice", 1), ("bob", 2), ("carol", 3)];
    let mut n = Net::new_reading(&names, &[true; 3], 1, &[true, true, false]);
    for (a, b) in [(0, 1), (0, 2), (1, 2)] {
        n.connect(a, b);
    }
    n.run(300);
    let video = publish_video(&mut n, 0);
    let sound = n.publish_audio(0);
    n.run(300);
    let mut sent = Vec::new();
    for i in 0..20 {
        sent.push(picture(&mut n, 0, video, Layer::BASE, i, 20_000));
        n.say(0, sound, "a sound");
        n.run(50);
    }
    n.run(1_000);
    // To bob: every picture as chunks of one key, in order, the last marked.
    let to_bob: Vec<&(usize, usize, PictureKey, PictureMark)> =
        n.units.iter().filter(|u| (u.0, u.1) == (0, 1)).collect();
    let mut keys: Vec<PictureKey> = to_bob.iter().map(|u| u.2).collect();
    keys.dedup();
    assert_eq!(keys.len(), 20, "one run of chunks for each picture");
    for key in &keys {
        let run: Vec<&PictureMark> = to_bob
            .iter()
            .filter(|u| u.2 == *key)
            .map(|u| &u.3)
            .collect();
        assert!(run.len() >= 3, "20 kB is several chunks: {}", run.len());
        let lasts: Vec<bool> = run.iter().map(|m| m.last).collect();
        assert_eq!(lasts.iter().filter(|l| **l).count(), 1);
        assert_eq!(lasts.last(), Some(&true), "the last chunk says it is");
        assert_eq!(key.stream, video);
    }
    assert!(
        !n.datagrams
            .iter()
            .any(|d| (d.0, d.1) == (0, 1) && is_picture(&d.3)),
        "no picture to bob is cut into datagrams"
    );
    // To carol: no stream at all.
    assert!(!n.units.iter().any(|u| u.1 == 2), "carol said nothing");
    assert!(n
        .datagrams
        .iter()
        .any(|d| (d.0, d.1) == (0, 2) && is_picture(&d.3)));
    // Sound stays in datagrams, to both.
    for to in [1, 2] {
        let sounds = n
            .datagrams
            .iter()
            .filter(|d| (d.0, d.1) == (0, to) && !is_picture(&d.3));
        assert!(sounds.count() >= 20, "sound to {to}");
    }
    // And both show every picture, whole.
    for node in [1, 2] {
        let got: Vec<&Vec<u8>> = n.nodes[node]
            .frames
            .iter()
            .filter(|f| f.stream == video)
            .map(|f| &f.bytes)
            .collect();
        assert_eq!(got.len(), 20, "node {node}\n{}", n.dump());
        assert!(got.iter().zip(&sent).all(|(g, s)| *g == s), "node {node}");
    }
    assert_eq!(n.count(1, "call_picture_not_read"), 0);
}

/// Would catch a look that is told to anybody but the end the stream comes
/// from, a rank that does not follow it, and an upper layer ranked before
/// somebody's base layer. Alice and bob both send carol pictures. Carol looks
/// at alice: alice alone is told, and her base layer goes to carol at rank 0,
/// bob's at rank 1, upper layers at rank 2. When carol looks at bob instead,
/// each of the two is told its own half and the ranks change places. To bob,
/// who looks at nobody, alice's base layer has rank 1 throughout.
#[test]
fn the_viewers_look_is_told_to_the_source_alone_and_ranks_its_base_layer_first() {
    use crate::call::wire::LooksAt;
    let names = [("alice", 1), ("bob", 2), ("carol", 3)];
    let mut n = Net::new_reading(&names, &[true; 3], 1, &[true; 3]);
    for (a, b) in [(0, 1), (0, 2), (1, 2)] {
        n.connect(a, b);
    }
    n.run(300);
    let (va, vb) = (publish_video(&mut n, 0), publish_video(&mut n, 1));
    n.run(300);
    let round = |n: &mut Net, i: u32| {
        for (node, v) in [(0, va), (1, vb)] {
            picture(n, node, v, Layer::BASE, i, 600);
            picture(n, node, v, UPPER, i, 600);
        }
        n.run(50);
    };
    let looks = |n: &Net| -> Vec<(usize, usize, StreamId, bool)> {
        n.controls
            .iter()
            .filter_map(|(from, to, bytes)| {
                let l = LooksAt::decode(bytes)?.ok()?;
                Some((*from, *to, l.stream, l.on))
            })
            .collect()
    };
    let ranks = |n: &Net, from: usize, to: usize, layer: Layer, since: usize| -> Vec<u8> {
        let mut r: Vec<u8> = n.units[since..]
            .iter()
            .filter(|u| (u.0, u.1) == (from, to) && u.2.layer == layer)
            .map(|u| u.3.rank)
            .collect();
        r.dedup();
        r
    };
    for i in 0..5 {
        round(&mut n, i);
    }
    assert!(looks(&n).is_empty(), "nobody looks yet");
    assert_eq!(ranks(&n, 0, 2, Layer::BASE, 0), vec![1]);
    assert_eq!(ranks(&n, 1, 2, Layer::BASE, 0), vec![1]);

    n.host(
        2,
        HostCmd::LookAt {
            stream: va,
            on: true,
        },
    );
    n.run(100);
    assert_eq!(looks(&n), vec![(2, 0, va, true)], "alice alone is told");
    let since = n.units.len();
    for i in 5..10 {
        round(&mut n, i);
    }
    assert_eq!(ranks(&n, 0, 2, Layer::BASE, since), vec![0]);
    assert_eq!(ranks(&n, 1, 2, Layer::BASE, since), vec![1]);
    assert_eq!(ranks(&n, 0, 2, UPPER, since), vec![2]);
    assert_eq!(ranks(&n, 1, 2, UPPER, since), vec![2]);
    assert_eq!(
        ranks(&n, 0, 1, Layer::BASE, since),
        vec![1],
        "bob looks at nobody"
    );

    n.host(
        2,
        HostCmd::LookAt {
            stream: va,
            on: false,
        },
    );
    n.host(
        2,
        HostCmd::LookAt {
            stream: vb,
            on: true,
        },
    );
    n.run(100);
    assert_eq!(
        looks(&n),
        vec![(2, 0, va, true), (2, 0, va, false), (2, 1, vb, true)],
        "each is told of its own stream, and of no other"
    );
    let since = n.units.len();
    for i in 10..15 {
        round(&mut n, i);
    }
    assert_eq!(ranks(&n, 0, 2, Layer::BASE, since), vec![1]);
    assert_eq!(ranks(&n, 1, 2, Layer::BASE, since), vec![0]);
    // Saying the same again says nothing.
    n.host(
        2,
        HostCmd::LookAt {
            stream: vb,
            on: true,
        },
    );
    n.run(100);
    assert_eq!(looks(&n).len(), 3);
}

/// A capped publisher whose pictures reach carol, who has no link to it,
/// through bob; `reads` says who reads pictures as streams. The net, the
/// stream, and what was sent.
fn relayed_pictures(reads: [bool; 3]) -> (Net, StreamId, Vec<Vec<u8>>) {
    let names = [("alice", 1), ("bob", 2), ("carol", 3)];
    let mut n = Net::new_reading(&names, &[true, true, false], 1, &reads);
    n.nodes[1].keys = FixedKeys::new();
    n.nodes[1].relay_only_streams = true;
    // Carol has no link to alice. With one she would be alice's one child
    // herself, and bob, whose host shows nothing, would not take the stream at
    // all: a stream nobody shows here is carried only for somebody who takes it
    // from here (CIRISEdge#1322).
    for (a, b) in [(0, 1), (1, 2)] {
        n.connect(a, b);
    }
    n.run(200);
    let stream = publish_video(&mut n, 0);
    let mut sent = Vec::new();
    for i in 0..400 {
        sent.push(picture(&mut n, 0, stream, Layer::BASE, i, 300));
        n.run(50);
    }
    n.nodes[0].capped = true;
    for i in 400..1000 {
        sent.push(picture(&mut n, 0, stream, Layer::BASE, i, 300));
        n.run(50);
    }
    n.run(1_000);
    let parent = |node: usize| {
        let p = n.nodes[node].core.tree().parents();
        p.into_iter()
            .find(|p| p.stream == stream)
            .and_then(|p| p.primary)
    };
    assert_eq!(
        (parent(1), parent(2)),
        (Some(0), Some(1)),
        "bob passes it on"
    );
    (n, stream, sent)
}

/// The pictures carol showed in the last stretch are ones alice sent, whole.
fn carol_shows_them(n: &Net, stream: StreamId, sent: &[Vec<u8>]) {
    let got: Vec<&ReceivedFrame> = n.nodes[2]
        .frames
        .iter()
        .filter(|f| f.stream == stream)
        .collect();
    assert!(got.len() > 300, "carol showed {}\n{}", got.len(), n.dump());
    assert!(got.iter().all(|f| sent.contains(&f.bytes)));
    let tail: Vec<_> = got.iter().rev().take(20).collect();
    assert!(
        tail.iter().all(|f| f.source_ms + 3_000 > n.now),
        "and they are current"
    );
}

/// Would catch a relay that waits for a picture to be whole, that drops the
/// mark of the last chunk, or that needs the stream's key to pass it on. Bob
/// holds no key and passes alice's pictures on to carol: each chunk that came
/// to him as a chunk of a stream goes on as one, under the picture's own key,
/// with the last one marked, and carol shows the pictures whole.
#[test]
fn a_relay_passes_the_chunks_of_a_stream_on_as_a_stream() {
    let (n, stream, sent) = relayed_pictures([true; 3]);
    let on: Vec<&(usize, usize, PictureKey, PictureMark)> =
        n.units.iter().filter(|u| (u.0, u.1) == (1, 2)).collect();
    assert!(
        on.len() > 300,
        "bob passed {} chunks on as stream chunks",
        on.len()
    );
    // Each chunk bob passed on is one alice sent him, mark and all.
    let from_alice: BTreeSet<(StreamId, u64, bool)> = n
        .units
        .iter()
        .filter(|u| (u.0, u.1) == (0, 1))
        .map(|u| (u.2.stream, u.2.source_ms, u.3.last))
        .collect();
    assert!(on
        .iter()
        .all(|u| from_alice.contains(&(u.2.stream, u.2.source_ms, u.3.last))));
    assert!(
        on.iter().filter(|u| u.3.last).count() > 300,
        "the ends are passed on"
    );
    assert!(
        !n.datagrams
            .iter()
            .any(|d| (d.0, d.1) == (1, 2) && is_picture(&d.3)),
        "and none of them as datagrams"
    );
    carol_shows_them(&n, stream, &sent);
    assert!(n.nodes[1].frames.is_empty(), "bob opened nothing");
    assert!(!n.nodes[1].keys.holds(1));
}

/// Would catch a tree that cannot hold both forms: a chunk that reached the
/// relay as a datagram, whose picture's end the relay cannot know, sent on as
/// a stream that never ends; or a stream opened to a child that reads none.
/// Where bob reads no streams, alice sends him datagrams and he passes
/// datagrams on to carol, who reads streams. Where carol reads none, bob gets
/// streams and passes datagrams on. Carol shows the pictures either way.
#[test]
fn a_tree_holds_streams_and_datagrams_together() {
    let (n, stream, sent) = relayed_pictures([true, false, true]);
    assert!(
        n.units.iter().all(|u| u.1 != 1 && u.0 != 1),
        "nothing to or from bob is a stream"
    );
    assert!(n
        .datagrams
        .iter()
        .any(|d| (d.0, d.1) == (1, 2) && is_picture(&d.3)));
    carol_shows_them(&n, stream, &sent);

    let (n, stream, sent) = relayed_pictures([true, true, false]);
    assert!(
        n.units.iter().any(|u| (u.0, u.1) == (0, 1)),
        "bob gets streams"
    );
    assert!(n.units.iter().all(|u| u.1 != 2), "carol gets none");
    assert!(n
        .datagrams
        .iter()
        .any(|d| (d.0, d.1) == (1, 2) && is_picture(&d.3)));
    carol_shows_them(&n, stream, &sent);
}

/// Would catch a node that takes a chunk from a stream although it said it
/// reads none, and a missing picture that is not asked for until the reorder
/// window says so. A chunk of a stream to a node that never said it reads
/// them is dropped by name. A picture of the base layer whose stream was given
/// up is told to its publisher at once; one of an upper layer is not, for
/// nothing is made from it.
#[test]
fn a_lost_picture_of_the_base_layer_is_told_at_once() {
    use crate::call::wire::PictureMissing;
    let names = [("alice", 1), ("bob", 2)];
    let mut n = Net::new_reading(&names, &[true; 2], 1, &[true, true]);
    n.connect(0, 1);
    n.run(300);
    let video = publish_video(&mut n, 0);
    n.run(300);
    picture(&mut n, 0, video, Layer::BASE, 0, 600);
    n.run(100);
    let said = |n: &Net| {
        let m = n.controls.iter().filter(|(from, to, bytes)| {
            (*from, *to) == (1, 0) && PictureMissing::decode(bytes).is_some()
        });
        m.count()
    };
    assert_eq!(said(&n), 0);
    n.input(
        1,
        CoreIn::PictureLost {
            stream: video,
            base: false,
        },
    );
    n.run(50);
    assert_eq!(said(&n), 0, "nothing is made from an upper layer");
    n.input(
        1,
        CoreIn::PictureLost {
            stream: video,
            base: true,
        },
    );
    n.run(50);
    assert_eq!(said(&n), 1, "the base layer is asked for at once");
    assert_eq!(n.count(1, "call_picture_lost"), 2);

    // A node that said nothing takes no chunk from a stream.
    let mut n = Net::new_reading(&names, &[true; 2], 1, &[true, false]);
    n.connect(0, 1);
    n.run(300);
    let unit = vec![0u8; 200];
    n.input(
        1,
        CoreIn::Unit {
            link: LinkId(0),
            bytes: &unit,
            last: true,
        },
    );
    assert_eq!(n.count(1, "call_picture_not_read"), 1);
    assert!(n.nodes[1].frames.is_empty());
}

#[path = "core_kept_tests.rs"]
mod kept;

#[path = "core_big_tests.rs"]
mod big;
