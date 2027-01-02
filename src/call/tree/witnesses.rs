//! The tree's half of the room witnesses, on the sans-I/O face.
//!
//! A [`Room`] is N [`RoomTree`]s joined by an in-memory router: every `Send`
//! the trees return is delivered to its member as a `Frame` event, every
//! chunk a publisher seals is delivered along the targets the trees name,
//! and time is the `now_ms` the harness passes. There are no links, no
//! seals and no media bytes: what remains for the room witnesses (K10) is
//! the half that needs them, named in each doc comment.
//!
//! The model-property tests are here too: each names its property in its
//! doc comment (`Tree.tla`, `ShedLiveness.tla`).

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use super::msg::{CallFrame, CallFrameOwned, Offer as WireOffer, Subscribe, OFFER_FORWARDING};
use super::*;
use crate::load_ladder::ServiceTier;

const WALL0: u64 = 1_000_000_000;
const CHUNK_BYTES: u64 = 300;
/// What [`Room::chunk`] seals: the codec and the cell of a chunk of sound.
const SOUND: (u8, Layer) = (0x04, Layer::BASE);
/// A picture in layers (AV1 SVC), and the layer above its base.
const CODEC_AV1_SVC: u8 = 0x01;
const UPPER: Layer = Layer {
    spatial: 1,
    temporal: 0,
    quality: 0,
};

fn sid(b: u8) -> StreamId {
    StreamId([b; 32])
}

fn ix(i: usize) -> MemberIx {
    u32::try_from(i).expect("small room")
}

/// Work the router has not done yet.
enum Work {
    /// An action of member `.0`; `.2` is the source time of the chunk it
    /// came out of (0: none).
    Out(usize, TreeOut, u64),
    Chunk {
        to: usize,
        from: usize,
        stream: StreamId,
        seq: u64,
        codec: u8,
        layer: Layer,
        src: u64,
    },
}

/// Chunks that arrived, by member, stream and layer cell.
pub(super) type Got = BTreeMap<(usize, StreamId, (u8, u8, u8)), u64>;

/// N trees and the router between them.
pub(super) struct Room {
    pub nodes: Vec<RoomTree>,
    pub now: u64,
    links: BTreeSet<(usize, usize)>,
    /// Members that receive nothing and tick never (killed).
    pub dead: BTreeSet<usize>,
    /// ADMIT frames the router fails (`(from, to)`: how many), as a link
    /// refusing them for good would.
    pub fail_admit: BTreeMap<(usize, usize), usize>,
    /// Members under a cap: their budget reads a stall every tick.
    pub capped: BTreeSet<usize>,
    /// Members whose uplink delays every chunk they seal by this much (ms):
    /// the lateness a capped queue adds.
    pub late: BTreeMap<usize, u64>,
    /// Members whose cap lifted: their budget stays in force, no stall.
    pub budget_only: BTreeSet<usize>,
    /// Members whose line has no room, as the far ends of their links say.
    pub full_lines: BTreeSet<usize>,
    /// Members whose budget is in force and leaves media so much (bits/s),
    /// with no stall and nothing standing in a queue: a pacer that holds
    /// what the node sends to what its line carries.
    pub line: BTreeMap<usize, f64>,
    /// Every frame sent, in order: `(at ms, from, to, frame)`.
    pub sent: Vec<(u64, usize, usize, CallFrameOwned)>,
    /// Every ask to take a stream, in order: `(at ms, from, to, stream, hops)`.
    pub wants: Vec<(u64, usize, usize, StreamId, u8)>,
    /// The non-frame, non-chunk actions each node returned.
    pub other: Vec<(usize, TreeOut)>,
    seq: BTreeMap<StreamId, u64>,
    /// The codec and layer of each chunk that is not sound, by stream and seq.
    kinds: BTreeMap<(StreamId, u64), (u8, Layer)>,
    /// How many chunks reached each member, by stream and layer
    /// `(spatial, temporal, quality)`.
    pub got: Got,
    /// How many chunks of no picture codec (`CODEC_OPAQUE`) reached each
    /// member, by stream. They are not counted in `got`.
    pub got_opaque: BTreeMap<(usize, StreamId), u64>,
}

impl Room {
    /// `n` members, `relays` of them offering relay, every pair linked.
    pub fn new(n: usize, relays: &[usize]) -> Self {
        let mut r = Self::unlinked(n, relays);
        for a in 0..n {
            for b in (a + 1)..n {
                r.link(a, b);
            }
        }
        r
    }

    /// `n` members with no link up.
    pub fn unlinked(n: usize, relays: &[usize]) -> Self {
        let view = RosterView {
            members: (0..n)
                .map(|i| RosterEntry {
                    ix: ix(i),
                    id_hash: [u8::try_from(i).expect("small room"); 16],
                })
                .collect(),
        };
        let mut nodes: Vec<RoomTree> = (0..n)
            .map(|i| {
                RoomTree::new(
                    TreeConfig {
                        relay: relays.contains(&i),
                        // What a call sets (`CallCore`).
                        enforce_layers: true,
                    },
                    ix(i),
                    100 + i as u64,
                )
            })
            .collect();
        let mut out = Vec::new();
        for t in &mut nodes {
            t.handle(0, TreeIn::Members(&view), &mut out);
        }
        Self {
            nodes,
            now: 0,
            links: BTreeSet::new(),
            dead: BTreeSet::new(),
            fail_admit: BTreeMap::new(),
            capped: BTreeSet::new(),
            late: BTreeMap::new(),
            budget_only: BTreeSet::new(),
            full_lines: BTreeSet::new(),
            line: BTreeMap::new(),
            sent: Vec::new(),
            wants: Vec::new(),
            other: Vec::new(),
            seq: BTreeMap::new(),
            kinds: BTreeMap::new(),
            got: BTreeMap::new(),
            got_opaque: BTreeMap::new(),
        }
    }

    /// A link between `a` and `b`, up.
    pub fn link(&mut self, a: usize, b: usize) {
        self.links.insert((a.min(b), a.max(b)));
        self.event(a, TreeIn::PeerUp(ix(b)));
        self.event(b, TreeIn::PeerUp(ix(a)));
    }

    /// The link between `a` and `b` closes: both trees are told.
    pub fn unlink(&mut self, a: usize, b: usize) {
        self.links.remove(&(a.min(b), a.max(b)));
        self.event(a, TreeIn::PeerDown(ix(b)));
        self.event(b, TreeIn::PeerDown(ix(a)));
    }

    /// Member `i` publishes the stream `s(i + 1)`; every member learns its
    /// binding. Returns the stream.
    pub fn publish(&mut self, i: usize) -> StreamId {
        let s = sid(u8::try_from(i + 1).expect("small room"));
        self.event(i, TreeIn::OwnStream { stream: s });
        for j in 0..self.nodes.len() {
            if j != i {
                self.event(
                    j,
                    TreeIn::Bound {
                        stream: s,
                        publisher: ix(i),
                    },
                );
            }
        }
        s
    }

    /// Feed `ev` to member `i` and route what comes out.
    pub fn event(&mut self, i: usize, ev: TreeIn<'_>) {
        let mut outs = Vec::new();
        self.nodes[i].handle(self.now, ev, &mut outs);
        let mut q: VecDeque<Work> = outs.into_iter().map(|o| Work::Out(i, o, 0)).collect();
        self.drain(&mut q);
    }

    fn up(&self, a: usize, b: usize) -> bool {
        !self.dead.contains(&a)
            && !self.dead.contains(&b)
            && self.links.contains(&(a.min(b), a.max(b)))
    }

    #[allow(clippy::too_many_lines)]
    fn drain(&mut self, q: &mut VecDeque<Work>) {
        while let Some(w) = q.pop_front() {
            match w {
                Work::Out(at, TreeOut::Send { to, frame }, _) => {
                    let to = to as usize;
                    self.sent.push((self.now, at, to, frame.clone()));
                    let stream = frame_stream(&frame);
                    if let Some(n) = self
                        .fail_admit
                        .get_mut(&(at, to))
                        .filter(|n| **n > 0 && matches!(frame, CallFrameOwned::Admit(..)))
                    {
                        *n -= 1;
                        let mut outs = Vec::new();
                        self.nodes[at].handle(
                            self.now,
                            TreeIn::SendFailed {
                                to: ix(to),
                                stream: stream.unwrap_or(sid(0)),
                                frame,
                            },
                            &mut outs,
                        );
                        q.extend(outs.into_iter().map(|o| Work::Out(at, o, 0)));
                    } else if self.up(at, to) {
                        let mut outs = Vec::new();
                        self.nodes[to].handle(
                            self.now,
                            TreeIn::Frame {
                                from: ix(at),
                                frame: frame.as_frame(),
                            },
                            &mut outs,
                        );
                        q.extend(outs.into_iter().map(|o| Work::Out(to, o, 0)));
                    }
                }
                Work::Out(at, TreeOut::OwnTargets { stream, to }, _) => {
                    let seq = self.seq.get(&stream).copied().unwrap_or(0);
                    let (codec, layer) = self.kind_of(stream, seq);
                    for t in to {
                        q.push_back(Work::Chunk {
                            to: t as usize,
                            from: at,
                            stream,
                            seq,
                            codec,
                            layer,
                            src: WALL0 + self.now - self.late.get(&at).copied().unwrap_or(0),
                        });
                    }
                }
                Work::Out(
                    at,
                    TreeOut::Forward {
                        stream,
                        seq,
                        to,
                        witness: false,
                        ..
                    },
                    src,
                ) => {
                    let (codec, layer) = self.kind_of(stream, seq);
                    for t in to {
                        q.push_back(Work::Chunk {
                            to: t as usize,
                            from: at,
                            stream,
                            seq,
                            codec,
                            layer,
                            src,
                        });
                    }
                }
                Work::Out(at, TreeOut::Want { to, stream, hops }, _) => {
                    let to = to as usize;
                    self.wants.push((self.now, at, to, stream, hops));
                    if self.up(at, to) {
                        let mut outs = Vec::new();
                        self.nodes[to].handle(
                            self.now,
                            TreeIn::Wants {
                                from: ix(at),
                                stream,
                                hops,
                            },
                            &mut outs,
                        );
                        q.extend(outs.into_iter().map(|o| Work::Out(to, o, 0)));
                    }
                }
                Work::Out(at, other, _) => self.other.push((at, other)),
                Work::Chunk {
                    to,
                    from,
                    stream,
                    seq,
                    codec,
                    layer,
                    src,
                } => {
                    if !self.up(from, to) {
                        continue;
                    }
                    if codec == CODEC_OPAQUE {
                        *self.got_opaque.entry((to, stream)).or_insert(0) += 1;
                    } else {
                        let cell = (layer.spatial, layer.temporal, layer.quality);
                        *self.got.entry((to, stream, cell)).or_insert(0) += 1;
                    }
                    // The sender's egress meter sees what it sent, and the
                    // link confirms it (a clean path).
                    let mut sink = Vec::new();
                    self.nodes[from].handle(
                        self.now,
                        TreeIn::EgressSent {
                            to: ix(to),
                            bytes: CHUNK_BYTES,
                        },
                        &mut sink,
                    );
                    self.nodes[from].handle(
                        self.now,
                        TreeIn::EgressDelivered { bytes: CHUNK_BYTES },
                        &mut sink,
                    );
                    let mut outs = Vec::new();
                    self.nodes[to].handle(
                        self.now,
                        TreeIn::Delivered {
                            stream,
                            from: ix(from),
                            epoch: 1,
                            seq,
                            bytes: CHUNK_BYTES,
                            source_ms: src,
                            codec_id: codec,
                            layer,
                            hop_lost: 0,
                        },
                        &mut outs,
                    );
                    q.extend(outs.into_iter().map(|o| Work::Out(to, o, src)));
                }
            }
        }
    }

    /// Member `i` seals one chunk of `stream` and the trees carry it on.
    pub fn chunk(&mut self, i: usize, stream: StreamId) {
        self.chunk_as(i, stream, SOUND.0, SOUND.1);
    }

    /// Member `i` seals one chunk of `stream`, of `codec` at `layer`, and the
    /// trees carry it on: each hop learns the codec and the layer with it.
    pub fn chunk_as(&mut self, i: usize, stream: StreamId, codec: u8, layer: Layer) {
        let seq = self.seq.entry(stream).or_insert(0);
        *seq += 1;
        if (codec, layer) != SOUND {
            self.kinds.insert((stream, *seq), (codec, layer));
        }
        self.event(
            i,
            TreeIn::OwnChunk {
                stream,
                bytes: CHUNK_BYTES,
                codec_id: codec,
                layer,
            },
        );
    }

    fn kind_of(&self, stream: StreamId, seq: u64) -> (u8, Layer) {
        self.kinds.get(&(stream, seq)).copied().unwrap_or(SOUND)
    }

    /// How many chunks of `stream` at `layer` have reached member `i`.
    pub fn got_at(&self, i: usize, stream: StreamId, layer: Layer) -> u64 {
        let cell = (layer.spatial, layer.temporal, layer.quality);
        self.got.get(&(i, stream, cell)).copied().unwrap_or(0)
    }

    /// One watch tick on every live member, at `now`.
    pub fn tick(&mut self) {
        for i in 0..self.nodes.len() {
            if self.dead.contains(&i) {
                continue;
            }
            // The budget's reading, every tick: a stall under a cap, a rate in
            // force with no stall once the cap lifts (until the budget
            // lifts), else nothing in force.
            let capped = self.capped.contains(&i);
            let budget = capped || self.budget_only.contains(&i);
            let line = self.line.get(&i).copied();
            self.event(
                i,
                TreeIn::Estimate {
                    rate_bps: line.map(|l| l * 1.1).or(budget.then_some(300_000.0)),
                    media_bps: line.or(budget.then_some(250_000.0)),
                    stall: capped,
                    backlog_ms: capped.then_some(900),
                    estimate_age_ms: 0,
                },
            );
            // The queue gauge of each leg: deep behind a cap, empty else.
            for p in 0..self.nodes.len() {
                if p != i && self.up(i, p) {
                    self.event(
                        i,
                        TreeIn::Leg {
                            m: ix(p),
                            queue_ms: if capped { 400.0 } else { 0.0 },
                            busy: false,
                        },
                    );
                }
            }
            if self.full_lines.contains(&i) {
                self.event(i, TreeIn::NoRoom);
            }
            self.event(i, TreeIn::Tick);
        }
    }

    /// Run `ms` of time: every 50 ms each publisher in `pubs` seals a
    /// chunk, every 250 ms the trees tick.
    pub fn run(&mut self, ms: u64, pubs: &[(usize, StreamId)]) {
        let end = self.now + ms;
        while self.now < end {
            for _ in 0..4 {
                self.now += 50;
                for &(p, s) in pubs {
                    if !self.dead.contains(&p) {
                        self.chunk(p, s);
                    }
                }
            }
            self.now += 50;
            self.tick();
        }
    }

    /// The primary parent of `stream` at member `i`.
    pub fn primary(&self, i: usize, stream: StreamId) -> Option<MemberIx> {
        self.nodes[i]
            .parents()
            .into_iter()
            .find(|p| p.stream == stream)
            .and_then(|p| p.primary)
    }

    /// The frames `from` sent `to`, `(at ms, frame)`.
    pub fn frames(&self, from: usize, to: usize) -> Vec<(u64, &CallFrameOwned)> {
        self.sent
            .iter()
            .filter(|(_, f, t, _)| *f == from && *t == to)
            .map(|(at, _, _, fr)| (*at, fr))
            .collect()
    }
}

fn frame_stream(f: &CallFrameOwned) -> Option<StreamId> {
    Some(match f {
        CallFrameOwned::Subscribe(s) => s.stream,
        CallFrameOwned::Unsubscribe(s) | CallFrameOwned::Admit(s, _) => *s,
        CallFrameOwned::Refuse(r) => r.stream,
        CallFrameOwned::Shed(s) => s.stream,
        CallFrameOwned::Offer(o) => o.stream,
        _ => return None,
    })
}

/// A frame carrying `o`, as member `from` sends it.
fn offer(stream: StreamId, depth: u8) -> CallFrameOwned {
    CallFrameOwned::Offer(WireOffer {
        stream,
        depth,
        flags: OFFER_FORWARDING,
        headroom_bps: 100_000_000,
        fwd_headroom_bps: 100_000_000,
        upstream_latency_ms: 0,
        estimate_age_ms: 0,
        ancestors: Vec::new(),
    })
}

fn is_offer_of(f: &CallFrameOwned, stream: StreamId) -> bool {
    matches!(f, CallFrameOwned::Offer(o) if o.stream == stream)
}

// ─── the named witnesses, tree half ──────────────────────────────────

/// **C3 admit / refuse**, the tree half: A's own stream admits B (C2 over
/// the control frames); C, a relay at service tier 1 (the host said
/// `Warning`), refuses B's subscription for A's stream by name,
/// `load_refuse:admit_closed`. Remaining for the room witnesses: the same
/// over real links and the ladder's own pressure input.
#[test]
fn c3_admits_and_a_closed_relay_refuses_by_name() {
    let mut r = Room::new(3, &[2]);
    // The host said `Warning` before the call: a closed relay offers no
    // room (v45), so no selector picks it and B is made to ask.
    r.event(2, TreeIn::Tier(ServiceTier::AudioAndFiles));
    let sa = r.publish(0);
    r.run(15_000, &[(0, sa)]);
    assert!(
        r.nodes[0]
            .own_children()
            .iter()
            .any(|(p, role)| *p == 1 && *role == Role::Primary),
        "A admits B: {:?}",
        r.nodes[0].own_children()
    );
    assert_eq!(r.primary(1, sa), Some(0), "B records A as its parent");
    assert!(r.primary(2, sa).is_some(), "C hears A and could forward it");
    let before = r.sent.len();
    r.event(
        2,
        TreeIn::Frame {
            from: 1,
            frame: CallFrame::Subscribe(Subscribe {
                stream: sa,
                role: Role::Primary,
                flags: 0,
                max_spatial: 255,
                max_temporal: 255,
                max_quality: 255,
            }),
        },
    );
    let refusal = r.sent[before..].iter().find_map(|(_, f, t, fr)| match fr {
        CallFrameOwned::Refuse(x) if *f == 2 && *t == 1 => Some(*x),
        _ => None,
    });
    let refusal = refusal.expect("C answers B");
    assert_eq!(refusal.reason, RefuseReason::AdmitClosed);
    assert_eq!(refusal.reason.token(), "load_refuse:admit_closed");
}

/// **A capped publisher sheds to one child, and the rest are relayed**: A's
/// whole uplink is capped; it keeps ONE direct child, and every other member
/// still hears it, through a relay. Remaining for the room witnesses: the
/// media itself (every member's delivered share) over a capped link.
#[test]
fn a_capped_publisher_sheds_to_one_child_and_the_rest_are_relayed() {
    let mut r = Room::new(4, &[1, 2, 3]);
    let sa = r.publish(0);
    r.run(20_000, &[(0, sa)]);
    r.capped.insert(0);
    r.run(30_000, &[(0, sa)]);
    let kids: Vec<_> = r.nodes[0]
        .own_children()
        .into_iter()
        .filter(|(_, role)| *role == Role::Primary)
        .collect();
    assert_eq!(kids.len(), 1, "one direct child is kept: {kids:?}");
    for m in 1..4 {
        let p = r
            .primary(m, sa)
            .unwrap_or_else(|| panic!("member {m} hears A"));
        if p != ix(m) && p != 0 {
            // Relayed: its parent is a member that itself has A as an
            // ancestor (a direct child, or a child of one).
            assert!(
                r.primary(p as usize, sa).is_some(),
                "member {m}'s relay {p} has a parent"
            );
        }
    }
    let direct = (1..4).filter(|m| r.primary(*m, sa) == Some(0)).count();
    assert!(direct <= 1, "at most the kept child is direct: {direct}");
}

/// **A closed primary link fails over on a live call**: B hears A directly;
/// its link to A closes; B's selector fails over to the relay C that
/// forwards A, and the gap is booked with its cause. Remaining for the room
/// witnesses: a real link close under real media.
#[test]
fn a_closed_primary_link_fails_over_on_a_live_call() {
    let mut r = Room::new(3, &[2]);
    let sa = r.publish(0);
    r.run(20_000, &[(0, sa)]);
    assert_eq!(r.primary(1, sa), Some(0), "B starts on A direct");
    assert!(r.primary(2, sa).is_some(), "C forwards A");
    r.unlink(0, 1);
    r.run(15_000, &[(0, sa)]);
    assert_eq!(r.primary(1, sa), Some(2), "B failed over to C");
    assert!(
        r.other
            .iter()
            .any(|(at, o)| *at == 1 && matches!(o, TreeOut::FailoverGap { .. })),
        "the failover's gap is booked"
    );
}

/// **A relay that turns off hands its children to another relay**: leaves
/// reach A only through the two relays; the relay they chose turns off
/// (`set_relay(false)`), sheds make-before-break, and they end on the other.
/// Remaining for the room witnesses: media continuity across the hand-off.
#[test]
fn a_relay_that_turns_off_hands_its_children_to_another_relay() {
    // 0 = A, 1 and 2 = relays, 3 and 4 = leaves with no path to A.
    let mut r = Room::unlinked(5, &[1, 2]);
    for (a, b) in [(0, 1), (0, 2), (1, 2), (1, 3), (1, 4), (2, 3), (2, 4)] {
        r.link(a, b);
    }
    let sa = r.publish(0);
    r.run(30_000, &[(0, sa)]);
    let off = r.primary(3, sa).expect("leaf 3 hears A") as usize;
    assert!(off == 1 || off == 2, "a leaf's parent is a relay: {off}");
    let other = 3 - off;
    r.event(off, TreeIn::Relay(false));
    r.run(30_000, &[(0, sa)]);
    for leaf in [3, 4] {
        assert_eq!(
            r.primary(leaf, sa),
            Some(ix(other)),
            "leaf {leaf} moved to the relay that stayed"
        );
    }
    assert!(
        r.nodes[off].relay_children(sa).is_empty(),
        "nothing is left on the relay that turned off"
    );
}

/// **A serve seat in the room never relays**: the seat is a member the host
/// runs with relay off. It never offers a stream it does not publish, nobody
/// takes it as a parent, and a SUBSCRIBE to it for a stream it does not
/// forward is refused by name. Remaining for the room witnesses: the real
/// seat's forwarding of links, which is the link layer's.
#[test]
fn a_serve_seat_in_the_room_never_relays() {
    // 0 = A (publisher), 1 = B, 2 = R (relay), 3 = the seat.
    let mut r = Room::new(4, &[2]);
    let sa = r.publish(0);
    r.run(20_000, &[(0, sa)]);
    assert!(
        r.sent
            .iter()
            .all(|(_, from, _, f)| !(*from == 3 && is_offer_of(f, sa))),
        "the seat never offers A's stream"
    );
    for m in 0..3 {
        assert_ne!(
            r.primary(m, sa),
            Some(3),
            "member {m} did not pick the seat"
        );
    }
    let before = r.sent.len();
    r.event(
        3,
        TreeIn::Frame {
            from: 1,
            frame: CallFrame::Subscribe(Subscribe {
                stream: sa,
                role: Role::Primary,
                flags: 0,
                max_spatial: 255,
                max_temporal: 255,
                max_quality: 255,
            }),
        },
    );
    let reply = r.sent[before..]
        .iter()
        .find_map(|(_, f, t, fr)| match fr {
            CallFrameOwned::Refuse(x) if *f == 3 && *t == 1 => Some(*x),
            _ => None,
        })
        .expect("the seat answers");
    assert_eq!(reply.reason, RefuseReason::UpstreamUnhealthy);
}

/// **A member claiming depth zero is not the publisher**: P publishes; C
/// cannot reach it and hears it through the relay R. F, a member with a link
/// to C and no way to P, sends C OFFERs claiming depth 0 on P's stream. Only
/// P may hold depth 0 and the binding names P: C stays on R and never asks F.
#[test]
fn a_member_claiming_depth_zero_is_not_the_publisher() {
    // 0 = R (relay), 1 = P, 2 = C, 3 = F.
    let mut r = Room::unlinked(4, &[0]);
    for (a, b) in [(0, 1), (0, 2), (2, 3)] {
        r.link(a, b);
    }
    let sp = r.publish(1);
    for _ in 0..120 {
        r.event(
            2,
            TreeIn::Frame {
                from: 3,
                frame: offer(sp, 0).as_frame(),
            },
        );
        r.run(250, &[(1, sp)]);
    }
    assert_eq!(r.primary(2, sp), Some(0), "C stays on R");
    assert!(
        r.frames(2, 3)
            .iter()
            .all(|(_, f)| !matches!(f, CallFrameOwned::Subscribe(_))),
        "C never asks F"
    );
    assert!(
        r.nodes[2].counts().offers_refused > 0,
        "the lie was counted"
    );
}

/// **A refused admit is resent, not withdrawn**, the tree half: an ADMIT
/// the link refuses for good releases the commitment it named, so no slot is
/// held for a child that never heard it; the child asks again and is
/// admitted. (The resend ladder itself is retired: the Channel carries the
/// ADMIT whole and reliably, which the room witnesses cover.)
#[test]
fn a_refused_admit_is_resent_not_withdrawn() {
    let mut r = Room::new(2, &[]);
    let sa = r.publish(0);
    r.fail_admit.insert((0, 1), 1);
    // The first ADMIT A sends B fails for good.
    r.run(4_000, &[(0, sa)]);
    let failed_admits = r
        .sent
        .iter()
        .filter(|(_, f, t, fr)| *f == 0 && *t == 1 && matches!(fr, CallFrameOwned::Admit(..)))
        .count();
    assert!(failed_admits >= 1, "A sent an ADMIT");
    r.run(30_000, &[(0, sa)]);
    assert_eq!(r.primary(1, sa), Some(0), "B is admitted in the end");
    assert!(
        r.nodes[0]
            .own_children()
            .iter()
            .any(|(p, role)| *p == 1 && *role == Role::Primary),
        "A holds B"
    );
}

// ─── Tree.tla: the relay hold ────────────────────────────────────────

/// A room where R relays A's stream to B and C (they have no link to A), at
/// rest.
fn relaying_room() -> Room {
    // 0 = A, 1 = R (relay), 2 = B, 3 = C.
    let mut r = Room::unlinked(4, &[1]);
    for (a, b) in [(0, 1), (1, 2), (1, 3)] {
        r.link(a, b);
    }
    let sa = r.publish(0);
    r.run(20_000, &[(0, sa)]);
    assert_eq!(
        r.nodes[1].relay_children(sa).len(),
        2,
        "R relays to B and C"
    );
    r
}

/// **Tree.tla `NoRelayUnderHeldCap`**: a member found constrained holds no
/// relay child for the rest of the cap. R reads a stall verdict, sheds both
/// children at once, and while its budget stays in force (the verdict itself
/// lapsing, as the queue drains) it relays nothing and admits nothing.
#[test]
fn no_relay_under_held_cap() {
    let mut r = relaying_room();
    let sa = sid(1);
    r.capped.insert(1);
    r.run(3_000, &[(0, sa)]);
    assert!(r.nodes[1].relay_children(sa).is_empty(), "shed at once");
    assert!(r.nodes[1].relay_held());
    // The verdict lapses; the budget is still in force: the hold stays.
    r.capped.remove(&1);
    r.budget_only.insert(1);
    for _ in 0..80 {
        r.run(250, &[(0, sa)]);
        assert!(
            r.nodes[1].relay_children(sa).is_empty(),
            "no relay child while the cap is held (t={})",
            r.now
        );
        assert!(r.nodes[1].relay_held(), "held at t={}", r.now);
    }
    assert!(
        r.nodes[1].counts().refused.values().sum::<u64>() > 0
            || r.nodes[1].relay_children(sa).is_empty(),
        "nothing was admitted"
    );
}

/// **Tree.tla `NoThrash`**: one shed episode per cap. R's two children are
/// shed once, together, however long the stall is read for: the shed count is
/// the number of children, not a count per tick.
#[test]
fn no_thrash() {
    let mut r = relaying_room();
    let sa = sid(1);
    let before = r.nodes[1].counts().shed;
    r.capped.insert(1);
    r.run(30_000, &[(0, sa)]);
    let shed = r.nodes[1].counts().shed - before;
    assert_eq!(shed, 2, "each child shed once, in one episode: {shed}");
}

/// **Tree.tla `ReleaseBounded`**: relay duty comes back after the cap and
/// the budget's lift. Once R reads no stall and no budget, the hold ends and
/// R admits the next ask, within the latch, an admission gap and a few
/// ticks. (The model leaves when a shed child asks again to its environment;
/// the code makes it wait out its own hold-down on the shedder, so the
/// children's return is checked against a looser bound below.)
#[test]
fn release_bounded() {
    let mut r = relaying_room();
    let sa = sid(1);
    r.capped.insert(1);
    r.run(6_000, &[(0, sa)]);
    assert!(r.nodes[1].relay_children(sa).is_empty());
    r.capped.remove(&1);
    // The budget reads the lift: no rate in force, no stall.
    r.event(
        1,
        TreeIn::Estimate {
            rate_bps: None,
            media_bps: None,
            stall: false,
            backlog_ms: None,
            estimate_age_ms: 0,
        },
    );
    let lift = r.now;
    let bound = super::room::UPLINK_STALL_LATCH_MS + 2 * super::room::OFFER_EVERY_MS + 4 * TICK_MS;
    r.run(bound, &[(0, sa)]);
    assert!(
        !r.nodes[1].relay_held(),
        "the hold ended within {bound} ms of the lift ({} ms on)",
        r.now - lift
    );
    // An ask now is admitted.
    let before = r.sent.len();
    r.event(
        1,
        TreeIn::Frame {
            from: 2,
            frame: CallFrame::Subscribe(Subscribe {
                stream: sa,
                role: Role::Primary,
                flags: 0,
                max_spatial: 255,
                max_temporal: 255,
                max_quality: 255,
            }),
        },
    );
    let reply: Vec<_> = r.sent[before..]
        .iter()
        .filter(|(_, f, t, _)| *f == 1 && *t == 2)
        .map(|(_, _, _, fr)| fr.clone())
        .collect();
    // The hold's own refusal is gone. (The model has no capacity: the code
    // keeps what the cap taught it, a ceiling that stands up to 60 s
    // (`CEILING_STALE_MS`) before it relearns, so the ask may still be
    // refused for room, never as a closed relay.)
    assert!(
        !reply.is_empty()
            && reply.iter().all(|fr| !matches!(
                fr,
                CallFrameOwned::Refuse(x) if x.reason == RefuseReason::AdmitClosed
            )),
        "R answers the ask without the hold: {reply:?}"
    );
    // The shed children come back on their own: the ceiling's life, their
    // hold-down on the shedder, and a join.
    r.run(100_000, &[(0, sa)]);
    assert_eq!(
        r.nodes[1].relay_children(sa).len(),
        2,
        "relay duty is back: {:?}",
        r.nodes[1].relay_children(sa)
    );
}

// ─── ShedLiveness.tla ────────────────────────────────────────────────

/// A room where S publishes its own stream to C and D and relays nothing, so
/// when S's uplink stalls and it keeps one child, the other is a non-child
/// that S offers to at the stalled cadence. 0 = S, 1 = C, 2 = D.
fn shedding_room() -> (Room, StreamId) {
    let mut r = Room::new(3, &[]);
    let ss = r.publish(0);
    r.run(15_000, &[(0, ss)]);
    (r, ss)
}

/// **ShedLiveness.tla `NoFalseDeathAfterShed`**: after S's relay hold sheds a
/// child, S's offers reach that child at the non-child cadence (2 s, up to
/// 3.5 s), so the child never reads S as gone while S lives: the gap between
/// S's offers to it stays under the 5 s `down_silence`, and its candidate
/// state for S is never `Down`.
#[test]
fn no_false_death_after_shed() {
    let (mut r, ss) = shedding_room();
    r.capped.insert(0);
    let start = r.now;
    for _ in 0..120 {
        r.run(250, &[]);
        for m in 1..3 {
            let down = r.nodes[m]
                .candidates(ss)
                .into_iter()
                .any(|(p, st)| p == 0 && st == PeerState::Down);
            assert!(!down, "member {m} read S as Down at t={}", r.now);
            assert!(
                r.nodes[m].offer_fresh(ss, 0),
                "member {m} read S as gone at t={}",
                r.now
            );
        }
    }
    for m in 1..3 {
        let ats: Vec<u64> = r
            .frames(0, m)
            .into_iter()
            .filter(|(at, f)| *at >= start && is_offer_of(f, ss))
            .map(|(at, _)| at)
            .collect();
        let worst = ats.windows(2).map(|w| w[1] - w[0]).max().unwrap_or(0);
        assert!(
            worst < 5_000,
            "S's offers to {m} are at most {worst} ms apart (down_silence 5000)"
        );
    }
}

/// **ShedLiveness.tla `DeadDetectedWithin`**: S's death is known within the
/// bound, and never earlier than the model's lower edge. S stops (no offers,
/// no media); its child C does not read it as gone within 4 s of its last
/// offer and does by 5 s plus a tick or two.
#[test]
fn dead_detected_within() {
    let (mut r, ss) = shedding_room();
    r.capped.insert(0);
    r.run(15_000, &[]);
    // The member S no longer carries: it holds no commitment at S and
    // hears S by its offers alone.
    let x = (1..3)
        .find(|m| r.primary(*m, ss) != Some(0))
        .expect("S shed a child");
    let last = r
        .sent
        .iter()
        .filter(|(_, f, t, fr)| *f == 0 && *t == x && is_offer_of(fr, ss))
        .map(|(at, ..)| *at)
        .max()
        .expect("S offered it");
    r.dead.insert(0);
    let gone = |r: &Room| !r.nodes[x].offer_fresh(ss, 0);
    while r.now < last + 3_900 {
        r.run(250, &[]);
        assert!(
            !gone(&r),
            "not gone within 4 s of its last offer (t={})",
            r.now - last
        );
    }
    while r.now < last + 6_500 {
        r.run(250, &[]);
    }
    assert!(gone(&r), "gone within the bound (t={})", r.now - last);
}

// ─── RelayAdvert.tla ─────────────────────────────────────────────────

/// `from`'s latest OFFER of `stream` to member `to`, as it was sent.
fn last_offer(r: &Room, from: usize, to: usize, stream: StreamId) -> Option<WireOffer> {
    r.sent.iter().rev().find_map(|(_, f, t, fr)| match fr {
        CallFrameOwned::Offer(o) if *f == from && *t == to && o.stream == stream => Some(o.clone()),
        _ => None,
    })
}

/// **RelayAdvert.tla `AdvOverParent`**: a relay's advertised upstream
/// latency is at least its parent's plus half the round trip to it. R's link
/// to A reads 100 ms; A's own offer says 0; R tells B 50 ms or more.
#[test]
fn adv_over_parent() {
    let mut r = relaying_room();
    let sa = sid(1);
    r.event(1, TreeIn::Rtt { m: 0, ms: 100.0 });
    r.run(6_000, &[(0, sa)]);
    let o = last_offer(&r, 1, 2, sa).expect("R offers B A's stream");
    assert!(
        o.upstream_latency_ms >= 50,
        "parent 0 + half of 100 ms: {}",
        o.upstream_latency_ms
    );
}

/// Three late chunks (1 s over their floor) reach R, which drops them as
/// stale; then a second of quiet, so one offer period passes.
fn drops_room() -> (Room, StreamId) {
    let mut r = relaying_room();
    let sa = sid(1);
    r.late.insert(0, 1_000);
    for _ in 0..3 {
        r.now += 50;
        r.chunk(0, sa);
    }
    r.late.remove(&0);
    r.run(1_250, &[]);
    (r, sa)
}

/// **RelayAdvert.tla `AdvOverDrops`**: a relay advertises at least the age of
/// every chunk it dropped as stale in the last offer-as-life window (2.5 s),
/// the most late of them, not the last.
#[test]
fn adv_over_drops() {
    let (r, sa) = drops_room();
    let o = last_offer(&r, 1, 2, sa).expect("R offers B A's stream");
    assert!(
        o.upstream_latency_ms >= 1_000,
        "the drop's 1 s lateness is advertised: {}",
        o.upstream_latency_ms
    );
}

/// **RelayAdvert.tla `AdvStillLate`**: while any drop in the window is past
/// the stale budget (800 ms) the advertisement is past it too, so a child
/// still reads its parent as late; and once the window passes it falls back.
#[test]
fn adv_still_late() {
    let (mut r, sa) = drops_room();
    let o = last_offer(&r, 1, 2, sa).expect("R offers B A's stream");
    assert!(o.upstream_latency_ms > 800, "{}", o.upstream_latency_ms);
    r.run(6_000, &[(0, sa)]);
    let o = last_offer(&r, 1, 2, sa).expect("R offers B A's stream");
    assert!(
        o.upstream_latency_ms <= 800,
        "the window passed: {}",
        o.upstream_latency_ms
    );
}

// ─── ReceiverMoves: a capped publisher's children ────────────────────

/// **A capped publisher's children move themselves, and come back once the
/// cap lifts** (RM2 to RM7), the tree half. P's uplink is capped and its
/// media runs late; of its three direct children (all relays) every one but
/// the lowest-ranked (RM4) ends on another member, within the bound; exactly
/// one stays direct while the cap holds; after the lift every child is direct
/// again within 85 s, with at most two primary changes each (out and back).
/// Remaining for the room witnesses: real queues behind a real cap.
#[test]
fn a_capped_publishers_children_move_themselves_and_come_back() {
    let mut r = Room::new(4, &[1, 2, 3]);
    let sp = r.publish(0);
    r.run(30_000, &[(0, sp)]);
    for m in 1..4 {
        assert!(r.primary(m, sp).is_some(), "member {m} hears P");
    }
    let kept = super::rxmove::lowest(sp, [1u32, 2, 3]).expect("three") as usize;
    let mark = r.other.len();
    r.capped.insert(0);
    r.late.insert(0, 600);
    r.run(25_000, &[(0, sp)]);
    let direct: Vec<usize> = (1..4).filter(|m| r.primary(*m, sp) == Some(0)).collect();
    assert_eq!(
        direct,
        vec![kept],
        "only the lowest-ranked child stays direct"
    );
    for m in (1..4).filter(|m| *m != kept) {
        assert!(r.primary(m, sp).is_some(), "member {m} has a parent");
    }
    // The lift.
    r.capped.remove(&0);
    r.late.remove(&0);
    r.event(
        0,
        TreeIn::Estimate {
            rate_bps: None,
            media_bps: None,
            stall: false,
            backlog_ms: None,
            estimate_age_ms: 0,
        },
    );
    r.run(85_000, &[(0, sp)]);
    for m in 1..4 {
        assert_eq!(r.primary(m, sp), Some(0), "member {m} is direct again");
        let changes = r.other[mark..]
            .iter()
            .filter(|(at, o)| {
                *at == m
                    && matches!(
                        o,
                        TreeOut::Subscribed {
                            parent: Some(_),
                            ..
                        }
                    )
            })
            .count();
        assert!(changes <= 2, "member {m} changed primary {changes} times");
    }
}

// ─── what a listener asks for (CC 5.3.3.9) ─────────────────────

/// `ms` of P's picture in two layers: every 50 ms member 0 seals a chunk of
/// the base layer and one of the layer above; every 250 ms the trees tick.
/// Returns how many of each it sealed.
fn run_layers(r: &mut Room, ms: u64, sp: StreamId) -> u64 {
    let (end, mut sealed) = (r.now + ms, 0);
    while r.now < end {
        for _ in 0..4 {
            r.now += 50;
            r.chunk_as(0, sp, CODEC_AV1_SVC, Layer::BASE);
            r.chunk_as(0, sp, CODEC_AV1_SVC, UPPER);
            sealed += 1;
        }
        r.now += 50;
        r.tick();
    }
    sealed
}

/// 0 = P publishes a picture in two layers, 1 = R relays it, 2 = L has no link
/// to P and takes it from R. `said` are the ends that told the other end of a
/// link that their asks are whole, `(who hears it, who said it)`, as the call
/// core hands it on from `Carries`.
fn layered_chain(said: &[(usize, usize)]) -> (Room, StreamId) {
    let mut r = Room::unlinked(3, &[1]);
    r.link(0, 1);
    r.link(1, 2);
    let sp = r.publish(0);
    for &(hears, says) in said {
        r.event(hears, TreeIn::AsksWhole(ix(says)));
    }
    run_layers(&mut r, 12_000, sp);
    assert_eq!(r.primary(1, sp), Some(0), "the premise: R takes it from P");
    assert_eq!(r.primary(2, sp), Some(1), "the premise: L takes it from R");
    (r, sp)
}

/// The cap of the last SUBSCRIBE `from` sent `to` for `stream` (`None`:
/// everything), and how many it sent.
fn asks(r: &Room, from: usize, to: usize, stream: StreamId) -> (Option<LayerPolicy>, usize) {
    let all: Vec<LayerPolicy> = r
        .frames(from, to)
        .into_iter()
        .filter_map(|(_, f)| match f {
            CallFrameOwned::Subscribe(s) if s.stream == stream => {
                Some(if s.flags & super::msg::SUBSCRIBE_NO_PICTURE != 0 {
                    LayerPolicy::SOUND_ONLY
                } else {
                    LayerPolicy::upto(s.max_spatial, s.max_temporal, s.max_quality)
                })
            }
            _ => None,
        })
        .collect();
    let last = all.last().copied().filter(|l| *l != LayerPolicy::UNCAPPED);
    (last, all.len())
}

/// **A relay asks for the most that it and its listeners need** (CC 5.3.3.9:
/// "a relay forwards only the streams and layers downstream asked for"). R's
/// viewer shows P small; L, behind R, shows P large. R keeps asking P for the
/// whole picture and L misses nothing. When L shows P small too, P sends R
/// nothing above the base layer; when L shows it large again, or leaves, what
/// R asks P for follows, one SUBSCRIBE a change.
///
/// Would catch: a relay that asks its parent for what its own viewer shows (a
/// parent that obeys starves the listener behind it); one that does not ask
/// again when a listener changes its mind or goes; one that asks again every
/// tick.
#[test]
fn a_relay_asks_for_the_most_that_it_and_its_listeners_need() {
    let (mut r, sp) = layered_chain(&[(0, 1), (1, 0), (1, 2), (2, 1)]);
    let dot = Some(LayerPolicy::BLINKING_DOT);
    let upper = |r: &Room| [r.got_at(1, sp, UPPER), r.got_at(2, sp, UPPER)];
    let base = |r: &Room| [r.got_at(1, sp, Layer::BASE), r.got_at(2, sp, Layer::BASE)];
    assert!(
        upper(&r).iter().all(|n| *n > 0),
        "the premise: both layers reach both"
    );

    // R's viewer shows P small. L never said a cap: it shows P large.
    let (u, b, (_, sent)) = (upper(&r), base(&r), asks(&r, 1, 0, sp));
    r.event(
        1,
        TreeIn::Layers {
            stream: sp,
            cap: dot,
        },
    );
    let n = run_layers(&mut r, 5_000, sp);
    assert_eq!(
        asks(&r, 1, 0, sp),
        (None, sent),
        "R asks P for nothing less"
    );
    assert_eq!(
        upper(&r),
        [u[0] + n, u[1] + n],
        "L misses nothing of the layer above"
    );
    assert_eq!(base(&r), [b[0] + n, b[1] + n]);

    // L shows P small too: nobody behind R shows more than the base layer.
    let (u, b) = (upper(&r), base(&r));
    r.event(
        2,
        TreeIn::Layers {
            stream: sp,
            cap: dot,
        },
    );
    let n = run_layers(&mut r, 5_000, sp);
    assert_eq!(
        asks(&r, 1, 0, sp),
        (dot, sent + 1),
        "R asked P once, for the base layer"
    );
    assert_eq!(
        upper(&r),
        u,
        "P sends R nothing above the base layer, and R sends L none"
    );
    assert_eq!(
        base(&r),
        [b[0] + n, b[1] + n],
        "the base layer is whole at both"
    );

    // L shows P large again: the ask climbs both hops before the next chunk.
    let u = upper(&r);
    r.event(
        2,
        TreeIn::Layers {
            stream: sp,
            cap: None,
        },
    );
    let n = run_layers(&mut r, 5_000, sp);
    assert_eq!(asks(&r, 1, 0, sp), (None, sent + 2));
    assert_eq!(
        upper(&r),
        [u[0] + n, u[1] + n],
        "L misses nothing from the first chunk on"
    );

    // L is gone: R's own viewer is all that is left, and it shows P small.
    let u = upper(&r);
    r.unlink(1, 2);
    run_layers(&mut r, 5_000, sp);
    assert_eq!(asks(&r, 1, 0, sp), (dot, sent + 3));
    assert_eq!(upper(&r), u, "P sends R nothing above the base layer");
}

/// As [`run_layers`], with a chunk of sound beside each picture.
fn run_sound(r: &mut Room, ms: u64, sp: StreamId) -> u64 {
    let (end, mut sealed) = (r.now + ms, 0);
    while r.now < end {
        for _ in 0..4 {
            r.now += 50;
            r.chunk_as(0, sp, CODEC_OPAQUE, Layer::BASE);
            r.chunk_as(0, sp, CODEC_AV1_SVC, Layer::BASE);
            r.chunk_as(0, sp, CODEC_AV1_SVC, UPPER);
            sealed += 1;
        }
        r.now += 50;
        r.tick();
    }
    sealed
}

/// The flags and the three layer bytes of the last SUBSCRIBE `from` sent `to`
/// for `stream`.
fn last_subscribe(r: &Room, from: usize, to: usize, stream: StreamId) -> Option<(u8, [u8; 3])> {
    r.frames(from, to)
        .into_iter()
        .filter_map(|(_, f)| match f {
            CallFrameOwned::Subscribe(s) if s.stream == stream => {
                Some((s.flags, [s.max_spatial, s.max_temporal, s.max_quality]))
            }
            _ => None,
        })
        .next_back()
}

/// **A listener that takes the sound alone is sent no picture, through a
/// relay too.** A person's sound and camera are one stream, so a listener
/// cannot leave the stream to be rid of the picture. L says "no picture" to
/// R; R, whose viewer shows nothing of P, asks P for no picture; P sends R the
/// sound, R sends it on, and not one chunk of the picture crosses either link,
/// the base layer neither. When L shows P small, the ask climbs to the base
/// layer; when it takes the sound alone again, it falls back.
///
/// Would catch: the least a listener can ask for being the base layer, which is
/// the whole picture of an app that sends one size (three students asked for
/// the sound of the others and were sent every picture); the sound held back
/// with the picture; a relay that asks its parent for more than the listener
/// behind it takes.
#[test]
fn a_listener_that_takes_the_sound_alone_is_sent_no_picture() {
    let (mut r, sp) = layered_chain(&[(0, 1), (1, 0), (1, 2), (2, 1)]);
    let none = Some(LayerPolicy::SOUND_ONLY);
    let dot = Some(LayerPolicy::BLINKING_DOT);
    let pictures = |r: &Room| {
        [
            r.got_at(1, sp, Layer::BASE),
            r.got_at(1, sp, UPPER),
            r.got_at(2, sp, Layer::BASE),
            r.got_at(2, sp, UPPER),
        ]
    };
    let sound = |r: &Room| {
        [
            r.got_opaque.get(&(1, sp)).copied().unwrap_or(0),
            r.got_opaque.get(&(2, sp)).copied().unwrap_or(0),
        ]
    };
    // R's viewer shows nothing of P; L takes the sound alone.
    r.event(
        1,
        TreeIn::Shown {
            stream: sp,
            on: false,
        },
    );
    r.event(
        2,
        TreeIn::Layers {
            stream: sp,
            cap: none,
        },
    );
    run_sound(&mut r, 1_000, sp);
    let (p, s) = (pictures(&r), sound(&r));
    let n = run_sound(&mut r, 5_000, sp);
    assert_eq!(asks(&r, 1, 0, sp).0, none, "R asks P for no picture");
    assert_eq!(pictures(&r), p, "no chunk of the picture crosses a link");
    assert_eq!(sound(&r), [s[0] + n, s[1] + n], "the sound is whole");

    // L shows P small: the base layer comes, and nothing above it.
    r.event(
        2,
        TreeIn::Layers {
            stream: sp,
            cap: dot,
        },
    );
    let p = pictures(&r);
    let n = run_sound(&mut r, 5_000, sp);
    assert_eq!(asks(&r, 1, 0, sp).0, dot);
    assert_eq!(pictures(&r), [p[0] + n, p[1], p[2] + n, p[3]]);

    // And the sound alone again.
    r.event(
        2,
        TreeIn::Layers {
            stream: sp,
            cap: none,
        },
    );
    run_sound(&mut r, 1_000, sp);
    let (p, s) = (pictures(&r), sound(&r));
    let n = run_sound(&mut r, 5_000, sp);
    assert_eq!(asks(&r, 1, 0, sp).0, none);
    assert_eq!(pictures(&r), p);
    assert_eq!(sound(&r), [s[0] + n, s[1] + n]);
}

/// **A parent of an older build is not told "no picture".** The word is a flag
/// of the SUBSCRIBE, and a node up to 47.11.2 refuses a SUBSCRIBE with a flag
/// it does not know. P never said that its asks are whole. R, which needs the
/// sound alone, asks P for the base layer, the least such a node knows, and
/// goes on taking the stream from it.
///
/// Would catch: a listener that loses a stream of an older publisher the
/// moment its app says "sound only".
#[test]
fn a_parent_of_an_older_build_is_asked_for_the_base_layer_not_for_no_picture() {
    let (mut r, sp) = layered_chain(&[(1, 2), (2, 1)]);
    r.event(
        1,
        TreeIn::Shown {
            stream: sp,
            on: false,
        },
    );
    r.event(
        2,
        TreeIn::Layers {
            stream: sp,
            cap: Some(LayerPolicy::SOUND_ONLY),
        },
    );
    run_sound(&mut r, 1_000, sp);
    let before = r.got_opaque.get(&(2, sp)).copied().unwrap_or(0);
    let pictures = [r.got_at(1, sp, Layer::BASE), r.got_at(2, sp, Layer::BASE)];
    let n = run_sound(&mut r, 5_000, sp);
    assert_eq!(
        last_subscribe(&r, 1, 0, sp),
        Some((super::msg::SUBSCRIBE_FORWARD_CAPABLE, [0, 0, 0])),
        "to P: the base layer, and no flag P does not know"
    );
    let (flags, _) = last_subscribe(&r, 2, 1, sp).expect("L asked R");
    assert_ne!(
        flags & super::msg::SUBSCRIBE_NO_PICTURE,
        0,
        "to R, which knows the word: no picture"
    );
    assert_eq!(r.primary(1, sp), Some(0), "R still takes the stream from P");
    assert_eq!(
        r.got_opaque.get(&(2, sp)).copied().unwrap_or(0),
        before + n,
        "L hears all of it"
    );
    assert_eq!(
        [r.got_at(1, sp, Layer::BASE), r.got_at(2, sp, Layer::BASE)],
        [pictures[0] + n, pictures[1]],
        "P sends R its pictures as before; R sends L none"
    );
}

/// **Only a whole ask is obeyed, and only a whole ask is passed up.** A node up
/// to 47.11.2 asks for what its own viewer shows and may have listeners who
/// show more, so its cap is neither applied nor taken for what it needs. Both
/// viewers show P small. While nobody said that its asks are whole, every
/// layer still goes everywhere, as before this build. Once L said so to R, R
/// sends L the base layer and asks P for the base layer; P, which R told
/// nothing, still sends R all of it. Once R said so to P, P sends R the base
/// layer.
///
/// Would catch: a cap applied to an end that never said its asks are whole; a
/// relay that takes such an end's cap for all that is needed behind it; a cap
/// dropped because it came before the word.
#[test]
fn only_a_whole_ask_is_obeyed_or_passed_up() {
    let (mut r, sp) = layered_chain(&[]);
    let dot = Some(LayerPolicy::BLINKING_DOT);
    let upper = |r: &Room| [r.got_at(1, sp, UPPER), r.got_at(2, sp, UPPER)];
    r.event(
        2,
        TreeIn::Layers {
            stream: sp,
            cap: dot,
        },
    );
    r.event(
        1,
        TreeIn::Layers {
            stream: sp,
            cap: dot,
        },
    );
    assert_eq!(
        asks(&r, 2, 1, sp).0,
        dot,
        "the premise: L's SUBSCRIBE carries its cap"
    );

    let u = upper(&r);
    let n = run_layers(&mut r, 5_000, sp);
    assert_eq!(asks(&r, 1, 0, sp).0, None, "R takes L to need everything");
    assert_eq!(upper(&r), [u[0] + n, u[1] + n], "nobody is capped");

    // L's end says its asks are whole: the cap R kept is applied and passed up.
    let u = upper(&r);
    r.event(1, TreeIn::AsksWhole(ix(2)));
    let n = run_layers(&mut r, 5_000, sp);
    assert_eq!(asks(&r, 1, 0, sp).0, dot, "R asks P for the base layer");
    assert_eq!(upper(&r), [u[0] + n, u[1]], "R caps L; P does not cap R");

    // R's end says it to P: the cap P kept is applied.
    let u = upper(&r);
    r.event(0, TreeIn::AsksWhole(ix(1)));
    run_layers(&mut r, 5_000, sp);
    assert_eq!(upper(&r), u, "P sends R nothing above the base layer");

    // A new link to R: what R said on the old one holds no longer.
    let u = upper(&r);
    r.event(0, TreeIn::PeerUp(ix(1)));
    let n = run_layers(&mut r, 5_000, sp);
    assert_eq!(
        upper(&r)[0],
        u[0] + n,
        "P sends R all of it until R says it again"
    );
}

/// How many chunks of `stream`, of either layer, have reached member `i`.
fn got_all(r: &Room, i: usize, stream: StreamId) -> u64 {
    r.got_at(i, stream, Layer::BASE) + r.got_at(i, stream, UPPER)
}

/// The UNSUBSCRIBEs and SUBSCRIBEs for `stream` that `from` sent `to` after `since`.
fn leaves_and_asks(
    r: &Room,
    from: usize,
    to: usize,
    stream: StreamId,
    since: u64,
) -> (usize, usize) {
    let after = |f: &dyn Fn(&CallFrameOwned) -> bool| {
        r.frames(from, to)
            .into_iter()
            .filter(|(at, fr)| *at > since && f(fr))
            .count()
    };
    (
        after(&|f| matches!(f, CallFrameOwned::Unsubscribe(s) if *s == stream)),
        after(&|f| matches!(f, CallFrameOwned::Subscribe(s) if s.stream == stream)),
    )
}

/// **A stream the viewer does not show is not sent.** X takes P's picture from
/// P. Its host unsubscribes: X tells P, once, P sends X nothing more of it, and
/// X asks nobody for it. Its host subscribes again: X takes it from P again.
///
/// Would catch: an unsubscribe that stops at this node, so the parent keeps
/// sending and the chunks are dropped here (as up to 47.11.2); a node that
/// leaves and asks again; one that cannot come back.
#[test]
fn a_stream_the_viewer_does_not_show_is_not_sent() {
    // 0 = P, 1 = X.
    let mut r = Room::new(2, &[]);
    let sp = r.publish(0);
    run_layers(&mut r, 8_000, sp);
    assert_eq!(r.primary(1, sp), Some(0), "the premise: X takes it from P");
    assert!(got_all(&r, 1, sp) > 0);

    let at = r.now;
    r.event(
        1,
        TreeIn::Shown {
            stream: sp,
            on: false,
        },
    );
    // The tree's next tick leaves the parent.
    run_layers(&mut r, 250, sp);
    let before = got_all(&r, 1, sp);
    run_layers(&mut r, 10_000, sp);
    assert_eq!(got_all(&r, 1, sp), before, "P sends X nothing of it");
    assert_eq!(r.primary(1, sp), None);
    assert_eq!(
        leaves_and_asks(&r, 1, 0, sp, at),
        (1, 0),
        "told once, asked never"
    );

    let at = r.now;
    r.event(
        1,
        TreeIn::Shown {
            stream: sp,
            on: true,
        },
    );
    let n = run_layers(&mut r, 5_000, sp);
    assert_eq!(r.primary(1, sp), Some(0), "X takes it from P again");
    assert!(
        got_all(&r, 1, sp) >= before + n,
        "more than half of what P sealed since reached X: {} of {}",
        got_all(&r, 1, sp) - before,
        2 * n
    );
    assert_eq!(leaves_and_asks(&r, 1, 0, sp, at).0, 0);
}

/// **A relay keeps a stream its own viewer does not show while somebody takes
/// it from there, and leaves it when nobody does.** R's viewer does not show
/// P; L, behind R, does. R goes on taking it from P, for what L shows and no
/// more, and L misses nothing. When L does not show it either, L leaves R, R
/// leaves P, and nothing of the stream goes anywhere.
///
/// Would catch: a relay that drops a stream under its listeners when its own
/// viewer stops showing it; one that keeps taking a stream nobody needs; one
/// that asks for all of it when its only listener shows it small.
#[test]
fn a_relay_keeps_a_stream_while_somebody_takes_it_from_there() {
    let (mut r, sp) = layered_chain(&[(0, 1), (1, 0), (1, 2), (2, 1)]);
    let dot = Some(LayerPolicy::BLINKING_DOT);
    let upper = |r: &Room| [r.got_at(1, sp, UPPER), r.got_at(2, sp, UPPER)];
    let base = |r: &Room| [r.got_at(1, sp, Layer::BASE), r.got_at(2, sp, Layer::BASE)];

    // R's viewer does not show P. L shows it large.
    let (u, b) = (upper(&r), base(&r));
    r.event(
        1,
        TreeIn::Shown {
            stream: sp,
            on: false,
        },
    );
    let n = run_layers(&mut r, 5_000, sp);
    assert_eq!(r.primary(1, sp), Some(0), "R still takes it, for L");
    assert_eq!(upper(&r), [u[0] + n, u[1] + n], "L misses nothing");
    assert_eq!(base(&r), [b[0] + n, b[1] + n]);
    assert_eq!(asks(&r, 1, 0, sp).0, None, "for all of it, which L shows");

    // L shows P small: R takes the base layer from P, for L alone.
    let (u, b) = (upper(&r), base(&r));
    r.event(
        2,
        TreeIn::Layers {
            stream: sp,
            cap: dot,
        },
    );
    let n = run_layers(&mut r, 5_000, sp);
    assert_eq!(asks(&r, 1, 0, sp).0, dot);
    assert_eq!(upper(&r), u, "nothing above the base layer leaves P");
    assert_eq!(base(&r), [b[0] + n, b[1] + n]);

    // L does not show P either: nobody needs the stream behind P.
    let at = r.now;
    r.event(
        2,
        TreeIn::Shown {
            stream: sp,
            on: false,
        },
    );
    // L's tick leaves R; R's next tick leaves P.
    run_layers(&mut r, 500, sp);
    let (u, b) = (upper(&r), base(&r));
    run_layers(&mut r, 10_000, sp);
    assert_eq!((upper(&r), base(&r)), (u, b), "nothing of it goes anywhere");
    assert_eq!((r.primary(1, sp), r.primary(2, sp)), (None, None));
    assert_eq!(leaves_and_asks(&r, 2, 1, sp, at), (1, 0), "L told R once");
    assert_eq!(leaves_and_asks(&r, 1, 0, sp, at), (1, 0), "R told P once");

    // R's viewer shows P again: R takes it from P; L, which does not, gets none.
    r.event(
        1,
        TreeIn::Shown {
            stream: sp,
            on: true,
        },
    );
    let n = run_layers(&mut r, 5_000, sp);
    assert_eq!(r.primary(1, sp), Some(0));
    assert!(
        r.got_at(1, sp, Layer::BASE) >= b[0] + n / 2,
        "R has it again"
    );
    assert_eq!(r.got_at(2, sp, Layer::BASE), b[1], "L gets none of it");
}

/// A chain `0 - 1 - ... - n-1` with member 0 publishing a picture in two
/// layers, every member between the ends a relay, and every end of a link told
/// that the other's asks are whole. The members in `hidden` do not show it.
fn asking_chain(n: usize, hidden: &[usize]) -> (Room, StreamId) {
    asking_chain_of(n, n, hidden)
}

/// [`asking_chain`] in a call of `call` members: the first `n` are the chain,
/// and the others attend and have no link to it.
fn asking_chain_of(call: usize, n: usize, hidden: &[usize]) -> (Room, StreamId) {
    let relays: Vec<usize> = (1..n - 1).collect();
    let mut r = Room::unlinked(call, &relays);
    for a in 0..n - 1 {
        r.link(a, a + 1);
        r.event(a, TreeIn::AsksWhole(ix(a + 1)));
        r.event(a + 1, TreeIn::AsksWhole(ix(a)));
    }
    let sp = r.publish(0);
    for &h in hidden {
        r.event(
            h,
            TreeIn::Shown {
                stream: sp,
                on: false,
            },
        );
    }
    (r, sp)
}

/// The asks for `stream` so far, as `(from, to, hops)`, each pair once and in
/// the order of its first ask.
fn asked(r: &Room, stream: StreamId) -> Vec<(usize, usize, u8)> {
    let mut seen = Vec::new();
    for &(_, from, to, s, hops) in &r.wants {
        if s == stream && !seen.contains(&(from, to, hops)) {
            seen.push((from, to, hops));
        }
    }
    seen
}

/// **A stream nobody near shows is asked for along the links.** P's picture is
/// shown by V alone, two members away from P, and neither member between them
/// shows it. V asks B, B asks A, A takes it from P, and it comes down to V.
/// When V shows it no longer, everybody leaves it.
///
/// Would catch: a viewer that waits for an offer nobody makes, because only a
/// member that takes a stream offers it (the four relay witnesses of the call
/// core that failed without the ask); an ask sent to the publisher, or back to
/// the member that asked; a relay that takes a stream for a neighbour and
/// keeps it when the neighbour is gone.
#[test]
fn a_stream_nobody_near_shows_is_asked_for_along_the_links() {
    // 0 = P, 1 = A, 2 = B, 3 = V.
    let (mut r, sp) = asking_chain(4, &[1, 2]);
    let start = r.now;
    let mut first = None;
    while r.now < start + 6_000 {
        run_layers(&mut r, 250, sp);
        if first.is_none() && got_all(&r, 3, sp) > 0 {
            first = Some(r.now - start);
        }
    }
    assert_eq!(
        (r.primary(1, sp), r.primary(2, sp), r.primary(3, sp)),
        (Some(0), Some(1), Some(2)),
        "the stream comes down the chain"
    );
    assert_eq!(
        asked(&r, sp),
        vec![(3, 2, 0), (2, 1, 1)],
        "V asked B, B asked A for V, and A, next to P, asked nobody"
    );
    let first = first.expect("V has the picture");
    assert!(
        first <= 2_500,
        "the picture is at V {first} ms after it was published"
    );
    // Once it comes, nobody asks any more.
    let asks = r.wants.len();
    let before = got_all(&r, 3, sp);
    let n = run_layers(&mut r, 10_000, sp);
    assert_eq!(r.wants.len(), asks, "a stream that comes is not asked for");
    assert_eq!(got_all(&r, 3, sp), before + 2 * n, "V misses nothing");

    // V shows it no longer: V leaves B, B leaves A, A leaves P.
    r.event(
        3,
        TreeIn::Shown {
            stream: sp,
            on: false,
        },
    );
    run_layers(&mut r, 1_000, sp);
    let gone = (1..4).map(|i| got_all(&r, i, sp)).collect::<Vec<_>>();
    run_layers(&mut r, 10_000, sp);
    assert_eq!(
        (1..4).map(|i| got_all(&r, i, sp)).collect::<Vec<_>>(),
        gone,
        "nothing of it leaves P"
    );
    assert_eq!(
        (r.primary(1, sp), r.primary(2, sp), r.primary(3, sp)),
        (None, None, None)
    );
    assert_eq!(r.wants.len(), asks, "and nobody asks for it");
}

/// **An ask goes no farther than a stream may be deep.** V is four members
/// from P, one more than a stream may be deep. Its ask is taken by the member
/// next to it and asked on once, and the member after that asks nobody: a
/// stream that came that way would reach V too deep to be taken.
///
/// Would catch: an ask passed on without a count, which in a ring of members
/// goes round for ever; a chain built deeper than a member accepts.
#[test]
fn an_ask_goes_no_farther_than_a_stream_may_be_deep() {
    // 0 = P, then 1, 2, 3, and 4 = V.
    let (mut r, sp) = asking_chain(5, &[1, 2, 3]);
    // Member 1, next to P, is sent the stream until P hears that it does not
    // show it (the join gap of a small call).
    run_layers(&mut r, 2_000, sp);
    let gap = got_all(&r, 1, sp);
    run_layers(&mut r, 18_000, sp);
    assert_eq!(
        asked(&r, sp),
        vec![(4, 3, 0), (3, 2, 1)],
        "two asks deep, and member 2 asks nobody"
    );
    assert_eq!(r.primary(4, sp), None);
    assert_eq!(r.primary(1, sp), None, "nobody takes it for nothing");
    assert_eq!(got_all(&r, 1, sp), gap, "and nothing of it leaves P");
}

/// **Asks in a ring end.** A, B and V are linked every pair, none of them to
/// P, and V alone shows P's picture. Nobody can give it. Each of them asks no
/// more often than once in [`super::room::WANT_EVERY_MS`], no ask has passed more than
/// one member, and when V shows the picture no longer the asks end: an ask
/// holds only while it is said again, and is said again only while somebody
/// who shows the stream stands behind it.
///
/// Would catch: two relays that keep each other's ask alive after the viewer
/// is gone; an ask said on every tick.
#[test]
fn asks_in_a_ring_end() {
    // 0 = P (no link), 1 = A, 2 = B, 3 = V.
    let mut r = Room::unlinked(4, &[1, 2, 3]);
    for (a, b) in [(1, 2), (2, 3), (1, 3)] {
        r.link(a, b);
        r.event(a, TreeIn::AsksWhole(ix(b)));
        r.event(b, TreeIn::AsksWhole(ix(a)));
    }
    let sp = r.publish(0);
    for h in [1, 2] {
        r.event(
            h,
            TreeIn::Shown {
                stream: sp,
                on: false,
            },
        );
    }
    run_layers(&mut r, 20_000, sp);
    assert!(!r.wants.is_empty(), "the premise: V asks");
    assert!(
        r.wants.iter().all(|w| w.4 <= 1),
        "no ask passed more than one member: {:?}",
        asked(&r, sp)
    );
    for from in 1..4 {
        let at: Vec<u64> = r
            .wants
            .iter()
            .filter(|w| w.1 == from)
            .map(|w| w.0)
            .collect();
        assert!(
            at.windows(2)
                .all(|p| p[1] - p[0] >= super::room::WANT_EVERY_MS),
            "member {from} asked at {at:?}"
        );
    }

    let stop = r.now;
    r.event(
        3,
        TreeIn::Shown {
            stream: sp,
            on: false,
        },
    );
    run_layers(&mut r, 30_000, sp);
    let last = r.wants.iter().map(|w| w.0).max().unwrap_or(0);
    assert!(
        last <= stop + 2 * super::room::WANT_HOLDS_MS + super::room::WANT_EVERY_MS,
        "the last ask came {} ms after V stopped showing it",
        last.saturating_sub(stop)
    );
}

/// **An end of an older build is not asked, and is not left without.** R
/// relays and does not show P's picture, and everybody it has a link to says
/// whole asks: R leaves the stream. Then L comes, of a build that neither says
/// so nor can ask. R takes the stream again and offers it, as a node of L's
/// build would, and L takes it from R. No ask is sent to L or by it.
///
/// Would catch: a listener of a build up to 47.11.2 that finds no stream
/// behind a relay of this build (it knows no ask, and was offered every
/// stream before); an ask sent to an end that counts it as a message of an
/// unknown kind.
#[test]
fn an_end_of_an_older_build_is_not_asked_and_not_left_without() {
    // 0 = P, 1 = R, 2 = L.
    let mut r = Room::unlinked(3, &[1]);
    r.link(0, 1);
    r.event(0, TreeIn::AsksWhole(ix(1)));
    r.event(1, TreeIn::AsksWhole(ix(0)));
    let sp = r.publish(0);
    r.event(
        1,
        TreeIn::Shown {
            stream: sp,
            on: false,
        },
    );
    run_layers(&mut r, 5_000, sp);
    assert_eq!(r.primary(1, sp), None, "the premise: R left the stream");

    r.link(1, 2);
    // L is given the time to say what it asks; it says nothing.
    run_layers(&mut r, super::room::OLDER_AFTER_MS / 2, sp);
    assert_eq!(r.primary(1, sp), None, "R waits for L's first word");
    let n = run_layers(&mut r, 12_000, sp);
    assert_eq!(r.primary(1, sp), Some(0), "R takes it again, for L");
    assert_eq!(r.primary(2, sp), Some(1));
    assert!(
        got_all(&r, 2, sp) >= n,
        "more than half of what P sealed since reached L: {} of {}",
        got_all(&r, 2, sp),
        2 * n
    );
    assert!(r.wants.is_empty(), "nobody asked: {:?}", r.wants);
}

/// **A stream is five deep in a call larger than one cell, and three in any
/// other.** V is five members from P. In a call of 17 its ask goes up the
/// chain, four asks deep, and the picture comes down to it, the last member
/// naming four above itself in its offer. The same chain in a call of 16 is
/// one cell, where every pair has a link and a node up to 47.11.2 may attend:
/// the ask ends after two, and V is not reached.
///
/// Would catch: the depth of a small call used in a large one, where two
/// members are up to three links apart and a viewer behind a relay would be
/// out of reach; the depth of a large call used in a small one, whose offers
/// a node up to 47.11.2 refuses; an offer of four ancestors sent to an end of
/// such a build.
#[test]
fn a_stream_is_five_deep_in_a_call_larger_than_one_cell() {
    // 0 = P, 1 to 4 between, 5 = V. Eleven more attend.
    let (mut r, sp) = asking_chain_of(17, 6, &[1, 2, 3, 4]);
    run_layers(&mut r, 8_000, sp);
    assert_eq!(
        (1..6).map(|i| r.primary(i, sp)).collect::<Vec<_>>(),
        vec![Some(0), Some(1), Some(2), Some(3), Some(4)],
        "the stream comes down the chain"
    );
    assert_eq!(
        asked(&r, sp),
        vec![(5, 4, 0), (4, 3, 1), (3, 2, 2), (2, 1, 3)]
    );
    assert!(got_all(&r, 5, sp) > 0, "V has the picture");
    let most = |r: &Room, from: usize, to: usize| {
        r.frames(from, to)
            .into_iter()
            .filter_map(|(_, f)| match f {
                CallFrameOwned::Offer(o) if o.stream == sp => Some(o.ancestors.len()),
                _ => None,
            })
            .max()
    };
    assert_eq!(
        most(&r, 4, 5),
        Some(4),
        "the last relay names four above it"
    );

    // A member of an older build gets a link to the last relay: it is sent no
    // offer that it would refuse.
    r.link(4, 6);
    run_layers(&mut r, 5_000, sp);
    assert_eq!(
        most(&r, 4, 6),
        None,
        "no offer of four ancestors goes to it"
    );
    assert_eq!(most(&r, 4, 5), Some(4));

    // The same chain in a call of one cell.
    let (mut r, sp) = asking_chain_of(16, 6, &[1, 2, 3, 4]);
    run_layers(&mut r, 8_000, sp);
    assert_eq!(asked(&r, sp), vec![(5, 4, 0), (4, 3, 1)]);
    assert_eq!(r.primary(5, sp), None, "V is too far");
}

/// **A viewer spreads its asks over the members next to it.** V shows six
/// streams whose publishers it has no link to. A, B and C each have a link to
/// V and to every publisher, and the call's cut says so. V asks each of them
/// for two of the streams. Without the cut's word it asks whichever neighbour
/// its links name first for all six.
///
/// Would catch: a teacher whose forty pictures all come through the one
/// student its links name first (the first run of a class of fifty: one
/// student passed on 1,338 of the 1,924 kbit/s the teacher took in).
#[test]
fn a_viewer_spreads_its_asks_over_the_members_next_to_it() {
    // 0 = V; 1, 2, 3 = A, B, C; 4 to 9 publish.
    let first_asks = |told: bool| {
        let mut r = Room::unlinked(10, &[1, 2, 3]);
        for n in 1..4 {
            r.link(0, n);
            r.event(0, TreeIn::AsksWhole(ix(n)));
            r.event(n, TreeIn::AsksWhole(ix(0)));
            for p in 4..10 {
                r.link(n, p);
                r.event(n, TreeIn::AsksWhole(ix(p)));
                r.event(p, TreeIn::AsksWhole(ix(n)));
            }
        }
        let streams: Vec<StreamId> = (4..10).map(|p| r.publish(p)).collect();
        for n in 1..4 {
            for s in &streams {
                r.event(
                    n,
                    TreeIn::Shown {
                        stream: *s,
                        on: false,
                    },
                );
            }
        }
        if told {
            let next: Vec<(u8, MemberIx)> = (1..4).map(|n| (1, ix(n))).collect();
            r.event(
                0,
                TreeIn::Toward((4..10).map(|p| (ix(p), next.clone())).collect()),
            );
        }
        for _ in 0..8 {
            r.now += 250;
            r.tick();
        }
        let mut to: BTreeMap<StreamId, usize> = BTreeMap::new();
        for &(_, from, at, s, _) in &r.wants {
            if from == 0 {
                to.entry(s).or_insert(at);
            }
        }
        assert_eq!(to.len(), 6, "V asked for every stream");
        (1..4)
            .map(|n| to.values().filter(|t| **t == n).count())
            .collect::<Vec<_>>()
    };
    assert_eq!(first_asks(true), vec![2, 2, 2]);
    assert_eq!(first_asks(false), vec![6, 0, 0], "the premise");
}

/// **In a call larger than one cell a member offers a neighbour a few of the
/// streams it shows each second, in turn.** V shows twelve streams and passes
/// them on. N has a link to V and takes none of them. In a call of 20, V
/// offers N four of them in each offer period and each of the twelve within
/// three periods. In a call of 16 it offers all twelve every period, as it
/// always did.
///
/// Would catch: a teacher that shows 49 pictures and offers each of them to
/// each of its links every second (the class of fifty: 725 offers a second
/// from the teacher, before this rule).
#[test]
fn a_member_that_shows_many_streams_offers_a_few_at_a_time() {
    use super::room::UNASKED_OFFERS;
    // 0 = V; 1 = N; 2 to 13 publish.
    let periods = |members: usize| {
        let mut r = Room::unlinked(members, &[0]);
        for n in 1..14 {
            r.link(0, n);
            r.event(0, TreeIn::AsksWhole(ix(n)));
            r.event(n, TreeIn::AsksWhole(ix(0)));
        }
        let pubs: Vec<(usize, StreamId)> = (2..14).map(|p| (p, r.publish(p))).collect();
        for (_, s) in &pubs {
            r.event(
                1,
                TreeIn::Shown {
                    stream: *s,
                    on: false,
                },
            );
        }
        r.run(3_000, &pubs);
        for (_, s) in &pubs {
            assert!(r.primary(0, *s).is_some(), "V takes every stream");
            assert_eq!(r.primary(1, *s), None, "N takes none");
        }
        let from = r.now;
        r.run(4_000, &pubs);
        let mut by_period: BTreeMap<u64, BTreeSet<StreamId>> = BTreeMap::new();
        for (at, f) in r.frames(0, 1) {
            if at <= from || !matches!(f, CallFrameOwned::Offer(_)) {
                continue;
            }
            if let Some(s) = frame_stream(f) {
                by_period.entry(at).or_default().insert(s);
            }
        }
        by_period.into_values().collect::<Vec<_>>()
    };
    let large = periods(20);
    assert!(large.len() >= 3, "{} offer periods", large.len());
    for p in &large {
        assert_eq!(p.len(), UNASKED_OFFERS, "offered in one period: {p:?}");
    }
    for three in large.windows(3) {
        let all: BTreeSet<StreamId> = three.iter().flatten().copied().collect();
        assert_eq!(
            all.len(),
            12,
            "every stream is offered within three periods"
        );
    }
    let small = periods(16);
    assert!(small.len() >= 3);
    for p in &small {
        assert_eq!(
            p.len(),
            12,
            "a call of one cell offers every stream every period"
        );
    }
}

/// P, A and V in a row, in a call of `call` members: A passes nothing on and
/// does not show P's picture, and V, which shows it, has no link to P.
fn unrelayed(call: usize) -> (Room, StreamId) {
    let mut r = Room::unlinked(call, &[]);
    for a in 0..2 {
        r.link(a, a + 1);
        r.event(a, TreeIn::AsksWhole(ix(a + 1)));
        r.event(a + 1, TreeIn::AsksWhole(ix(a)));
    }
    let sp = r.publish(0);
    r.event(
        1,
        TreeIn::Shown {
            stream: sp,
            on: false,
        },
    );
    (r, sp)
}

/// The publishers member `i` asked for a link to, in order.
fn links_wanted(r: &Room, i: usize) -> Vec<MemberIx> {
    r.other
        .iter()
        .filter_map(|(at, o)| match o {
            TreeOut::WantLink { to } if *at == i => Some(*to),
            _ => None,
        })
        .collect()
}

/// **A viewer whose neighbours pass nothing on asks for a link to the
/// publisher.** In a call of 20, V shows P's picture and has no link to P; A,
/// between them, does not relay. V asks A, which leaves the ask unanswered.
/// After five seconds V asks for a link to P, and again five seconds later;
/// once the link is up it takes the picture from P and asks no more. A, which
/// does not show the picture, asks for no link, and neither does B, next to V
/// and as far from P, which does not show it either.
///
/// Would catch: a class whose phones do not relay, where the teacher is handed
/// the pictures of the students it has a link to and of no other (18 of 49,
/// measured); a link asked for at once, before the asks along the links had
/// their time; and one asked for over and over after it came up.
#[test]
fn a_viewer_whose_neighbours_pass_nothing_on_asks_for_a_link_to_the_publisher() {
    // 0 = P, 1 = A, 2 = V, 3 = B.
    let (mut r, sp) = unrelayed(20);
    r.link(2, 3);
    r.event(2, TreeIn::AsksWhole(ix(3)));
    r.event(3, TreeIn::AsksWhole(ix(2)));
    r.event(
        3,
        TreeIn::Shown {
            stream: sp,
            on: false,
        },
    );
    run_layers(&mut r, 5_000, sp);
    assert!(
        asked(&r, sp).contains(&(2, 1, 0)),
        "V asked A to take the stream first: {:?}",
        asked(&r, sp)
    );
    assert_eq!(got_all(&r, 2, sp), 0, "and A passed nothing on");
    assert_eq!(
        links_wanted(&r, 2),
        Vec::<MemberIx>::new(),
        "no link is asked for in the first five seconds"
    );
    run_layers(&mut r, 500, sp);
    assert_eq!(links_wanted(&r, 2), vec![ix(0)], "then one, to P");
    run_layers(&mut r, 5_000, sp);
    assert_eq!(
        links_wanted(&r, 2),
        vec![ix(0), ix(0)],
        "and again while nobody offers the stream"
    );
    assert_eq!(
        links_wanted(&r, 1),
        Vec::<MemberIx>::new(),
        "A does not show it"
    );
    assert_eq!(
        links_wanted(&r, 3),
        Vec::<MemberIx>::new(),
        "B does not show it"
    );

    // The link comes up: V takes the picture from P, and asks no more.
    r.link(2, 0);
    r.event(2, TreeIn::AsksWhole(ix(0)));
    r.event(0, TreeIn::AsksWhole(ix(2)));
    run_layers(&mut r, 3_000, sp);
    assert_eq!(r.primary(2, sp), Some(ix(0)));
    let before = got_all(&r, 2, sp);
    let n = run_layers(&mut r, 12_000, sp);
    assert_eq!(got_all(&r, 2, sp), before + 2 * n, "V misses nothing");
    assert_eq!(
        links_wanted(&r, 2).len(),
        2,
        "a stream that comes asks for no link"
    );
}

/// **In a call of one cell no link is asked for.** The same three members in
/// a call of three: the node links to every member of such a call by its
/// plan, so there is nothing to ask for.
#[test]
fn a_call_of_one_cell_asks_for_no_link() {
    let (mut r, sp) = unrelayed(3);
    run_layers(&mut r, 15_000, sp);
    assert_eq!(links_wanted(&r, 2), Vec::<MemberIx>::new());
}

/// **A stream that comes over relays asks for no link.** The chain of
/// `a_stream_nobody_near_shows_is_asked_for_along_the_links` in a call of 20:
/// the members between P and V relay, the picture comes down to V, and
/// nobody asks for a link in fifteen seconds.
///
/// Would catch: a link to the publisher asked for by every viewer of a large
/// call, which is what the cut and the asks are there to spare the publisher.
#[test]
fn a_stream_that_comes_over_relays_asks_for_no_link() {
    let (mut r, sp) = asking_chain_of(20, 4, &[1, 2]);
    run_layers(&mut r, 15_000, sp);
    assert_eq!(r.primary(3, sp), Some(ix(2)));
    for i in 0..4 {
        assert_eq!(links_wanted(&r, i), Vec::<MemberIx>::new(), "member {i}");
    }
}

/// **A stream that a full relay offers asks for no link.** As the first
/// witness, but V hears an offer of the stream every second from A, with no
/// room in it. V cannot take the stream, and asks for no link: the stream is
/// offered, the one who offers it is full, and the publisher's line is no
/// wider for a link to it.
///
/// Would catch: every viewer a full relay turns away dialling the publisher,
/// a hundred links to the one device whose line is the narrowest.
#[test]
fn a_stream_that_a_full_relay_offers_asks_for_no_link() {
    let (mut r, sp) = unrelayed(20);
    let full = CallFrameOwned::Offer(WireOffer {
        stream: sp,
        depth: 1,
        flags: OFFER_FORWARDING,
        headroom_bps: 0,
        fwd_headroom_bps: 0,
        upstream_latency_ms: 0,
        estimate_age_ms: 0,
        ancestors: Vec::new(),
    });
    for _ in 0..15 {
        r.event(
            2,
            TreeIn::Frame {
                from: ix(1),
                frame: full.as_frame(),
            },
        );
        run_layers(&mut r, 1_000, sp);
    }
    assert_eq!(r.primary(2, sp), None, "V was not admitted");
    assert_eq!(links_wanted(&r, 2), Vec::<MemberIx>::new());
}

/// **A stream that ended is neither asked for nor linked for.** V asks A for
/// P's picture every second. P's stream ends; from then on V asks nobody to
/// take it and asks for no link on its account.
///
/// Would catch: every member of a large call asking its neighbours, once a
/// second and for the rest of the call, for the stream of each member that
/// has left.
#[test]
fn a_stream_that_ended_is_not_asked_for() {
    let (mut r, sp) = unrelayed(20);
    run_layers(&mut r, 3_000, sp);
    let asks = r.wants.len();
    assert!(asks >= 2, "V asked while the stream ran: {asks}");
    r.event(2, TreeIn::Ended { stream: sp });
    r.run(12_000, &[]);
    assert_eq!(
        r.wants.len(),
        asks,
        "nobody is asked for a stream that is over"
    );
    assert_eq!(links_wanted(&r, 2), Vec::<MemberIx>::new());
}

/// P and five members next to it, every pair of the six linked, in a call of
/// `call` members; all six pass streams on. P publishes.
fn six_around_a_publisher(call: usize) -> (Room, StreamId) {
    let all: Vec<usize> = (0..call).collect();
    let mut r = Room::unlinked(call, &all);
    for a in 0..6 {
        for b in (a + 1)..6 {
            r.link(a, b);
            r.event(a, TreeIn::AsksWhole(ix(b)));
            r.event(b, TreeIn::AsksWhole(ix(a)));
        }
    }
    let sp = r.publish(0);
    (r, sp)
}

/// How many times member `i` counted `label`.
fn counted(r: &Room, i: usize, label: &str) -> usize {
    let of = r.other.iter().filter(|(at, _)| *at == i);
    of.filter(|(_, o)| matches!(o, TreeOut::Count(l) if *l == label))
        .count()
}

/// The members P sends its own stream to, as a primary or as a standby: a
/// standby is sent the base layer, and this stream has no other.
fn copies(r: &Room) -> Vec<MemberIx> {
    let of = r.nodes[0].own_children().into_iter();
    of.map(|(m, _)| m).collect()
}

/// How many chunks of `stream` each of the five around P is handed in `ms`.
fn handed_in(r: &mut Room, ms: u64, stream: StreamId) -> Vec<u64> {
    let before: Vec<u64> = (1..6).map(|i| got_all(r, i, stream)).collect();
    r.run(ms, &[(0, stream)]);
    (1..6)
        .map(|i| got_all(r, i, stream) - before[i - 1])
        .collect()
}

/// **A publisher on a narrow line sends as many copies as the line carries,
/// and the rest take the stream from those.** A call of 20. P's stream is
/// 38 kbit/s, and all five members next to P take it from P. Then P's budget
/// comes into force and leaves media 60 kbit/s: one copy and not two. P
/// keeps one child and sheds four, and all five are handed every chunk as
/// before, four of them over the one P kept. Nothing stalls and no queue
/// stands anywhere in this run: the pacer holds the node to its line, and
/// the budget's rate is all the tree has to go by.
///
/// The budget then says 110 kbit/s, which is two copies. That is no proof
/// that the line carries two, and P does not try until a minute after the
/// line last carried less than P had promised: it sends one copy up to the
/// 75th second of the run. Then the ceiling is stale, P tries, and takes two
/// and not three.
///
/// A member with a standby parent is handed every chunk twice here: the
/// standby sends the base layer, and all of this run's chunks are that.
///
/// Would catch: a phone on 220 kbit/s that sent its stream to nine members,
/// each a part of every picture, so that none of a hundred viewers was
/// handed a whole one (measured with whole call nodes, before this).
#[test]
fn a_publisher_on_a_narrow_line_sends_as_many_copies_as_it_carries() {
    let (mut r, sp) = six_around_a_publisher(20);
    r.run(20_000, &[(0, sp)]);
    assert_eq!(copies(&r).len(), 5, "with no limit all five take it from P");
    let bound = |r: &Room| counted(r, 0, super::labels::ALM_LINE_BOUND);
    assert_eq!(bound(&r), 0);

    r.line.insert(0, 60_000.0);
    r.run(15_000, &[(0, sp)]);
    assert_eq!(
        copies(&r).len(),
        1,
        "one copy fits 60 kbit/s: {:?}",
        copies(&r)
    );
    assert_eq!(bound(&r), 1, "counted when it begins, and once");
    // 16 chunks a second: 80 in five seconds, to each of the five.
    let handed = handed_in(&mut r, 5_000, sp);
    assert!(
        handed.iter().all(|n| *n >= 80),
        "all five are handed it: {handed:?}"
    );
    let direct = (1..6).filter(|m| r.primary(*m, sp) == Some(0)).count();
    assert_eq!(direct, 1, "four take it from the one P kept");

    // The line bound in the 21st second; it is the 40th now.
    r.line.insert(0, 110_000.0);
    for _ in 0..7 {
        r.run(5_000, &[(0, sp)]);
        assert_eq!(copies(&r).len(), 1, "not tried at {} ms", r.now);
    }
    r.run(60_000, &[(0, sp)]);
    assert_eq!(
        copies(&r).len(),
        2,
        "two copies fit 110 kbit/s: {:?}",
        copies(&r)
    );
    let handed = handed_in(&mut r, 5_000, sp);
    assert!(
        handed.iter().all(|n| *n >= 80),
        "all five are handed it: {handed:?}"
    );
}

/// **In a call of one cell the line sheds nobody.** The same six, and the
/// call is those six. P's budget leaves media 60 kbit/s, and P goes on
/// sending to all five: there a member takes a stream from its publisher,
/// and the picture is made smaller for all instead.
///
/// Would catch: the rule for a large call applied to a call of 16 or fewer,
/// where a member that is shed loses the picture and the sound with it.
#[test]
fn a_narrow_line_sheds_nobody_in_a_call_of_one_cell() {
    let (mut r, sp) = six_around_a_publisher(6);
    r.run(20_000, &[(0, sp)]);
    assert_eq!(copies(&r).len(), 5);
    r.line.insert(0, 60_000.0);
    r.run(20_000, &[(0, sp)]);
    assert_eq!(copies(&r).len(), 5, "as before: {:?}", copies(&r));
    assert_eq!(counted(&r, 0, super::labels::ALM_LINE_BOUND), 0);
}

/// **A member on a narrow line passes on what its line carries.** A call of
/// 20. R takes P's stream and three members take it from R; they have no
/// link to P. R's budget leaves media 60 kbit/s, which is one copy. R keeps
/// one of the three and sheds two, which take the stream from that one.
///
/// Would catch: a relay that went on sending three copies into a line that
/// carries one, each a third of the stream.
#[test]
fn a_relay_on_a_narrow_line_passes_on_as_many_copies_as_it_carries() {
    let all: Vec<usize> = (0..20).collect();
    let mut r = Room::unlinked(20, &all);
    // 0 = P, 1 = R, 2..5 take it from R and are linked among themselves.
    let mut pairs = vec![(0, 1), (1, 2), (1, 3), (1, 4)];
    pairs.extend([(2, 3), (2, 4), (3, 4)]);
    for (a, b) in pairs {
        r.link(a, b);
        r.event(a, TreeIn::AsksWhole(ix(b)));
        r.event(b, TreeIn::AsksWhole(ix(a)));
    }
    let sp = r.publish(0);
    r.run(20_000, &[(0, sp)]);
    let from_r = |r: &Room| (2..5).filter(|m| r.primary(*m, sp) == Some(1)).count();
    assert_eq!(from_r(&r), 3, "with no limit all three take it from R");

    r.line.insert(1, 60_000.0);
    r.run(15_000, &[(0, sp)]);
    assert_eq!(from_r(&r), 1, "one copy fits R's line");
    let before: Vec<u64> = (2..5).map(|i| got_all(&r, i, sp)).collect();
    r.run(5_000, &[(0, sp)]);
    let handed: Vec<u64> = (2..5).map(|i| got_all(&r, i, sp) - before[i - 2]).collect();
    assert!(
        handed.iter().all(|n| *n >= 80),
        "all three are handed it: {handed:?}"
    );
}

/// **Nothing widens on a line without room.** A call of 20, and nothing has
/// measured P's line. P starts with two copies and its probe widens while
/// the windows are clean: with no word of the line it sends to all five from
/// the 13th second. Where the far ends say from the first second on that the
/// line has no room, P stays at two for as long as they say so, here to the
/// 20th second, and widens once they stop. No budget is in force in this run
/// and nothing is shed.
///
/// Would catch: a phone whose line carried one copy and that was at four in
/// its third second, a second before its budget knew the line (measured
/// with whole call nodes).
#[test]
fn nothing_widens_on_a_line_without_room() {
    // With no word of the line.
    let (mut r, sp) = six_around_a_publisher(20);
    r.run(13_000, &[(0, sp)]);
    assert_eq!(copies(&r).len(), 5, "with no word of the line");

    let (mut r, sp) = six_around_a_publisher(20);
    r.run(1_000, &[(0, sp)]);
    assert_eq!(copies(&r).len(), 2, "the start: {:?}", copies(&r));
    r.full_lines.insert(0);
    for _ in 0..19 {
        r.run(1_000, &[(0, sp)]);
        assert_eq!(copies(&r).len(), 2, "no wider at {} ms", r.now);
    }
    r.full_lines.remove(&0);
    r.run(20_000, &[(0, sp)]);
    assert_eq!(copies(&r).len(), 5, "with room again: {:?}", copies(&r));
}

/// **In a call of one cell the probe widens as it did.** The same six, and
/// the call is those six; the far ends say P's line has no room. P sends to
/// two in the first second, to three in the second and to all five from the
/// 13th, as with no word of the line.
///
/// Would catch: the rule for a large call applied to a call of 16 or fewer,
/// where P would send to one in the first second and to two until the 12th.
#[test]
fn a_line_without_room_holds_nothing_in_a_call_of_one_cell() {
    let (mut r, sp) = six_around_a_publisher(6);
    r.full_lines.insert(0);
    r.run(1_000, &[(0, sp)]);
    assert_eq!(copies(&r).len(), 2, "as before: {:?}", copies(&r));
    r.run(1_000, &[(0, sp)]);
    assert_eq!(copies(&r).len(), 3, "as before: {:?}", copies(&r));
    r.run(11_000, &[(0, sp)]);
    assert_eq!(copies(&r).len(), 5, "as before: {:?}", copies(&r));
}

/// **The line's verdict does not wait for the window.** A call of 20; all
/// five take P's stream from P. P's budget comes into force and leaves media
/// what one copy takes. Within half a second P sends to one, and the four it
/// gave up are told so. A window of the meter is a second.
///
/// Would catch: a verdict that is folded only when a window ends, so that a
/// phone sent a copy its line does not carry for most of a second after its
/// budget knew the line (measured with whole call nodes).
#[test]
fn the_lines_verdict_does_not_wait_for_the_window() {
    let (mut r, sp) = six_around_a_publisher(20);
    r.run(20_000, &[(0, sp)]);
    assert_eq!(copies(&r).len(), 5);
    let shed = |r: &Room| counted(r, 0, super::labels::ALM_SHED);
    assert_eq!(shed(&r), 0);
    r.line.insert(0, 60_000.0);
    r.run(500, &[(0, sp)]);
    assert_eq!(copies(&r).len(), 1, "at {} ms: {:?}", r.now, copies(&r));
    assert_eq!(shed(&r), 4);
    // And once: the windows that follow give nobody up.
    r.run(10_000, &[(0, sp)]);
    assert_eq!(copies(&r).len(), 1);
    assert_eq!(shed(&r), 4);
}

/// **The verdict that does not wait is folded once.** A call of 20, and P's
/// line carries less than one copy. P keeps the one member it has to keep, so
/// the line stays short of what is promised for as long as the call runs. The
/// verdict is folded at the tick the budget comes into force, and after it
/// once a window, as before: five times in the four seconds that follow, not
/// at each of their sixteen ticks.
///
/// Would catch: a verdict folded at every tick while the line is short, each
/// one a failed probe to the rule that waits twice as long after one.
#[test]
fn a_line_that_stays_short_is_folded_once_a_window() {
    let (mut r, sp) = six_around_a_publisher(20);
    r.run(20_000, &[(0, sp)]);
    let said = |r: &Room| {
        let tail = r.nodes[0].log_tail();
        tail.lines()
            .filter(|l| l.contains("Ceiling") && l.contains("congested"))
            .count()
    };
    assert_eq!(said(&r), 0);
    r.line.insert(0, 5_000.0);
    r.run(4_000, &[(0, sp)]);
    assert_eq!(copies(&r).len(), 1, "the one it has to keep");
    assert_eq!(said(&r), 5, "{}", r.nodes[0].log_tail());
}

/// **A member that stops is given up, and the stream comes back.** A call of
/// 20; P's line carries one copy, which goes to one member, and the other
/// four take the stream from that one. It stops: it receives nothing and
/// does nothing, and its links stay up. Nobody is handed a chunk. P's node
/// tells it that the member has fallen silent; P gives it up, lets in the
/// next that asks, and within ten seconds the four that live are handed the
/// stream again, all of it.
///
/// Would catch: a member that leaves a sender's books only when it
/// unsubscribes, its link closes or the uplink is short. Without the word of
/// the silence nobody was handed a chunk for the 60 seconds watched.
#[test]
fn a_member_that_stops_is_given_up_and_the_stream_comes_back() {
    let (mut r, sp) = six_around_a_publisher(20);
    r.line.insert(0, 60_000.0);
    r.run(40_000, &[(0, sp)]);
    let kept = copies(&r);
    assert_eq!(kept.len(), 1);
    let x = kept[0] as usize;
    let alive: Vec<usize> = (1..6).filter(|m| *m != x).collect();
    let got = |r: &Room| -> Vec<u64> { alive.iter().map(|m| got_all(r, *m, sp)).collect() };

    r.dead.insert(x);
    let before = got(&r);
    r.run(5_000, &[(0, sp)]);
    assert_eq!(got(&r), before, "nobody is handed a chunk");
    assert_eq!(copies(&r), kept, "P still sends to the one that stopped");

    r.event(0, TreeIn::Silent(ix(x)));
    assert_eq!(counted(&r, 0, super::labels::ALM_CHILD_SILENT), 1);
    assert!(!copies(&r).contains(&ix(x)), "given up");
    r.run(10_000, &[(0, sp)]);
    assert_eq!(copies(&r).len(), 1, "one copy, to one that lives");
    assert!(!copies(&r).contains(&ix(x)));
    // 16 chunks a second: all of five seconds.
    let before = got(&r);
    r.run(5_000, &[(0, sp)]);
    let handed: Vec<u64> = got(&r).iter().zip(&before).map(|(a, b)| a - b).collect();
    assert!(handed.iter().all(|n| *n >= 80), "all four: {handed:?}");
    // Said again of one that holds nothing here, it counts nothing.
    r.event(0, TreeIn::Silent(ix(x)));
    assert_eq!(counted(&r, 0, super::labels::ALM_CHILD_SILENT), 1);
}
