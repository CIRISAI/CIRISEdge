//! Tests of the pull core. Run with `-- blob::pull`.
//!
//! Most tests run the book against a small simulated world: a store that
//! answers the book's questions, holders that serve pieces (honestly, with a
//! corrupted byte, with a miss, or not at all) and a clock the test moves.

use std::collections::{BTreeMap, VecDeque};

use sha2::{Digest, Sha256};

use super::*;

/// The id of `bytes`, as the simulated store checks it.
fn sha(bytes: &[u8]) -> BlobId {
    BlobId(Sha256::digest(bytes).into())
}

fn peer(n: u8) -> PeerRef {
    PeerRef::new(&format!("urn:test:holder:{n}"))
}

fn row(n: u8) -> RowId {
    RowId([n; 32])
}

fn bid(n: u32) -> BlobId {
    let mut b = [0u8; 32];
    b[..4].copy_from_slice(&n.to_be_bytes());
    BlobId(b)
}

fn facts(rank: u8) -> LinkFacts {
    LinkFacts {
        path_rank: rank,
        piece_max: 300,
        shaped: false,
    }
}

fn chunk_bytes(seq: usize, len: usize) -> Arc<[u8]> {
    let mut v: Vec<u8> = (0..len)
        .map(|i| u8::try_from((i * 7 + seq * 13) % 251).unwrap_or(0))
        .collect();
    // Every chunk is distinct: its position is in its first bytes.
    for (i, b) in u32::try_from(seq)
        .unwrap_or(0)
        .to_be_bytes()
        .iter()
        .enumerate()
    {
        if let Some(x) = v.get_mut(i) {
            *x = *b;
        }
    }
    Arc::from(v)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Behavior {
    /// Serves every piece, `piece` bytes at a time.
    Honest,
    /// Serves bytes with the first byte of each chunk flipped.
    Corrupt,
    /// Answers every want with a miss.
    MissAll,
    /// Hears wants and answers nothing until released.
    Silent,
}

enum Net {
    Piece {
        from: PeerRef,
        tag: u32,
        offset: u32,
        total: u32,
        bytes: Vec<u8>,
    },
    Miss {
        from: PeerRef,
        tags: Vec<u32>,
    },
}

struct World {
    book: PullBook,
    now: u64,
    row: RowId,
    data: Vec<Arc<[u8]>>,
    head: PlanHead,
    behavior: BTreeMap<PeerRef, Behavior>,
    ranks: BTreeMap<PeerRef, u8>,
    holders: Holders,
    plan: Option<PlanStep>,
    held_ids: BTreeSet<BlobId>,
    outq: VecDeque<PullOut>,
    net: VecDeque<Net>,
    held_wants: Vec<(PeerRef, BlobWantEntry)>,
    live: BTreeMap<(PeerRef, u32), BlobId>,
    cancelled: BTreeSet<(PeerRef, u32)>,
    asks: Vec<(PeerRef, BlobId, u32)>,
    adopted: Vec<BlobId>,
    /// Every blob the store was given whole or had finished, with its bytes
    /// and its sender.
    adopt_items: Vec<AdoptItem>,
    adopt_script: VecDeque<AdoptOutcome>,
    /// The store's answers at a blob's begin, before a byte.
    begin_script: VecDeque<AdoptOutcome>,
    /// The blobs being written to the store: `(id, sender, bytes, total)`.
    receiving: BTreeMap<u32, (BlobId, PeerRef, Vec<u8>, u32)>,
    /// Receivers begun, written to (in bytes), finished and given up.
    begun: usize,
    written: u64,
    /// How often bytes were handed to the store.
    hand_ons: u64,
    finished: usize,
    aborted: Vec<u32>,
    /// The most bytes the book held of blobs on their way.
    most_buffered: usize,
    events: Vec<PullEvent>,
    counts: BTreeMap<&'static str, usize>,
    sends: Vec<(PeerRef, BlobFrame)>,
    store_asks: Vec<&'static str>,
    stuck: Vec<PullStuck>,
    piece_len: usize,
    /// The time from one piece to the next, in milliseconds, beside the one
    /// each step takes.
    piece_gap_ms: u64,
    auto_links: bool,
    /// Piece offsets the network sheds once (any tag).
    shed_offsets: BTreeSet<u32>,
    /// Shed every n-th piece the network carries.
    shed_every: Option<usize>,
    /// Pieces the network has carried or shed.
    carried: usize,
    /// Tell the book of each shed piece, as the wire's side table does.
    shed_notes: bool,
    /// Rows whose second chunk's wants the receive gate holds back: the
    /// holder's receipt for it is not here, as in the field (CIRISEdge#1153).
    second_lost: BTreeSet<RowId>,
    /// Those held wants, to open once the receipt comes.
    gated: Vec<(PeerRef, RowId, BlobWantEntry)>,
    /// The network hands pieces over as a stream does, not as frames.
    streams: bool,
    /// The most wants that were out at once.
    most_live: usize,
}

impl World {
    fn new(chunks: usize, len: usize, holders: &[(u8, Behavior, u8)]) -> Self {
        Self::with(PullConfig::default(), chunks, len, holders)
    }

    fn with(cfg: PullConfig, chunks: usize, len: usize, holders: &[(u8, Behavior, u8)]) -> Self {
        let data: Vec<Arc<[u8]>> = (0..chunks).map(|i| chunk_bytes(i, len)).collect();
        let head = PlanHead {
            root: bid(0xFFFF),
            chunks: u32::try_from(chunks).unwrap(),
            plain_len: (chunks * len) as u64,
            stored_len: (chunks * len) as u64,
        };
        let mut behavior = BTreeMap::new();
        let mut ranks = BTreeMap::new();
        for (n, b, r) in holders {
            behavior.insert(peer(*n), *b);
            ranks.insert(peer(*n), *r);
        }
        Self {
            book: PullBook::new(cfg, 42),
            now: 1_000,
            row: row(1),
            data,
            head,
            holders: Holders::Peers(holders.iter().map(|(n, _, _)| peer(*n)).collect()),
            behavior,
            ranks,
            plan: None,
            held_ids: BTreeSet::new(),
            outq: VecDeque::new(),
            net: VecDeque::new(),
            held_wants: Vec::new(),
            live: BTreeMap::new(),
            cancelled: BTreeSet::new(),
            asks: Vec::new(),
            adopted: Vec::new(),
            adopt_items: Vec::new(),
            adopt_script: VecDeque::new(),
            begin_script: VecDeque::new(),
            receiving: BTreeMap::new(),
            begun: 0,
            written: 0,
            hand_ons: 0,
            finished: 0,
            aborted: Vec::new(),
            most_buffered: 0,
            events: Vec::new(),
            counts: BTreeMap::new(),
            sends: Vec::new(),
            store_asks: Vec::new(),
            stuck: Vec::new(),
            piece_len: 300,
            piece_gap_ms: 0,
            auto_links: true,
            shed_offsets: BTreeSet::new(),
            shed_every: None,
            carried: 0,
            shed_notes: false,
            second_lost: BTreeSet::new(),
            gated: Vec::new(),
            streams: false,
            most_live: 0,
        }
    }

    fn id(&self, seq: usize) -> BlobId {
        sha(&self.data[seq])
    }

    fn feed(&mut self, input: PullIn<'_>) {
        let mut outs = Vec::new();
        self.book.handle(self.now, input, &mut outs);
        self.most_buffered = self.most_buffered.max(self.book.buffered_bytes());
        self.outq.extend(outs);
    }

    fn start(&mut self) {
        let r = self.row;
        self.feed(PullIn::Start {
            row: r,
            room: None,
            origin: Origin::Host,
        });
    }

    fn serve(&mut self, from: &PeerRef, w: &BlobWantEntry) {
        self.asks.push((from.clone(), w.blob_id, w.offset));
        self.live.insert((from.clone(), w.tag), w.blob_id);
        let Some(seq) = (0..self.data.len()).find(|s| self.id(*s) == w.blob_id) else {
            self.net.push_back(Net::Miss {
                from: from.clone(),
                tags: vec![w.tag],
            });
            return;
        };
        match self.behavior[from] {
            Behavior::MissAll => self.net.push_back(Net::Miss {
                from: from.clone(),
                tags: vec![w.tag],
            }),
            Behavior::Silent => self.held_wants.push((from.clone(), *w)),
            b => {
                let mut bytes = self.data[seq].to_vec();
                if b == Behavior::Corrupt {
                    bytes[0] ^= 0xFF;
                }
                let total = u32::try_from(bytes.len()).unwrap();
                let mut off = usize::try_from(w.offset).unwrap();
                while off < bytes.len() {
                    let end = (off + self.piece_len).min(bytes.len());
                    self.net.push_back(Net::Piece {
                        from: from.clone(),
                        tag: w.tag,
                        offset: u32::try_from(off).unwrap(),
                        total,
                        bytes: bytes[off..end].to_vec(),
                    });
                    off = end;
                }
            }
        }
    }

    /// Release what a silent holder was holding, as if it answered now.
    fn release(&mut self, who: &PeerRef) {
        let held: Vec<(PeerRef, BlobWantEntry)> = std::mem::take(&mut self.held_wants);
        let (mine, rest): (Vec<_>, Vec<_>) = held.into_iter().partition(|(p, _)| p == who);
        self.held_wants = rest;
        self.behavior.insert(who.clone(), Behavior::Honest);
        for (p, w) in mine {
            self.serve(&p, &w);
        }
    }

    fn dispatch(&mut self, o: PullOut) {
        match o {
            PullOut::AskPlan(r) => {
                self.store_asks.push("plan");
                let step = self.plan.clone().unwrap_or(PlanStep::Ready(self.head));
                self.feed(PullIn::Plan { row: r, step });
            }
            PullOut::AskChunks {
                row,
                from_seq,
                limit,
            } => {
                self.store_asks.push("chunks");
                let entries: Vec<ChunkEntry> = (from_seq as usize..self.data.len())
                    .take(limit as usize)
                    .map(|s| ChunkEntry {
                        seq: u32::try_from(s).unwrap(),
                        id: self.id(s),
                        stored_len: u32::try_from(self.data[s].len()).unwrap(),
                        plain_len: u32::try_from(self.data[s].len()).unwrap(),
                    })
                    .collect();
                self.feed(PullIn::Chunks {
                    row,
                    from_seq,
                    entries,
                });
            }
            PullOut::AskHolders(r) => {
                self.store_asks.push("holders");
                let answer = self.holders.clone();
                self.feed(PullIn::Holders { row: r, answer });
            }
            PullOut::AskHas { row, ids } => {
                self.store_asks.push("has");
                let held = ids
                    .iter()
                    .map(|i| (*i, self.held_ids.contains(i)))
                    .collect();
                self.feed(PullIn::Has { row, held });
            }
            PullOut::WantLink { peer, .. } => {
                if self.auto_links {
                    let rank = self.ranks.get(&peer).copied().unwrap_or(0);
                    self.feed(PullIn::Link {
                        peer,
                        up: Some(facts(rank)),
                    });
                }
            }
            PullOut::Send { to, frame } => {
                self.sends.push((to.clone(), frame.clone()));
                match frame {
                    BlobFrame::Want { row_id, wants } => {
                        self.wanted(&to, RowId(row_id.0), &wants);
                    }
                    BlobFrame::Cancel { tags } => {
                        for t in tags {
                            self.cancelled.insert((to.clone(), t));
                            self.net.retain(|n| {
                                !matches!(n, Net::Piece { from, tag, .. } if *from == to && *tag == t)
                            });
                        }
                    }
                    _ => {}
                }
            }
            PullOut::Adopt { batch, items, .. } => {
                let mut outcomes = Vec::new();
                for it in &items {
                    self.adopt_items.push(it.clone());
                    let o = self.adopt_script.pop_front().unwrap_or_else(|| {
                        if sha(&it.bytes) == it.id {
                            AdoptOutcome::Admitted
                        } else {
                            AdoptOutcome::Mismatch
                        }
                    });
                    if matches!(o, AdoptOutcome::Admitted) {
                        self.adopted.push(it.id);
                    }
                    outcomes.push(o);
                }
                self.feed(PullIn::Adopted { batch, outcomes });
            }
            o @ (PullOut::Begin { .. }
            | PullOut::Store { .. }
            | PullOut::Finish { .. }
            | PullOut::Abort { .. }) => self.store_receives(o),
            PullOut::Event { ev, .. } => self.events.push(ev),
            PullOut::Count(t) => *self.counts.entry(t).or_default() += 1,
            PullOut::Busy(_) => *self.counts.entry("busy").or_default() += 1,
            PullOut::WakeAt(_) => {}
            PullOut::Stuck(s) => self.stuck.push(s),
        }
    }

    /// The simulated store's receive doors: a blob is begun, written in
    /// order, and at its finish checked against its id and kept or not.
    fn store_receives(&mut self, o: PullOut) {
        match o {
            PullOut::Begin {
                recv,
                id,
                total,
                from,
                ..
            } => {
                self.begun += 1;
                assert!(
                    !self.receiving.contains_key(&recv),
                    "a receiver is begun once"
                );
                if let Some(outcome) = self.begin_script.pop_front() {
                    self.feed(PullIn::Stored { recv, outcome });
                } else {
                    self.receiving.insert(recv, (id, from, Vec::new(), total));
                }
            }
            PullOut::Store { recv, bytes } => {
                // Bytes for a receiver the store decided at its begin, or one
                // given up, go nowhere.
                if let Some(r) = self.receiving.get_mut(&recv) {
                    r.2.extend_from_slice(&bytes);
                    assert!(r.2.len() <= r.3 as usize, "never more than the total");
                    self.written += bytes.len() as u64;
                    self.hand_ons += 1;
                }
            }
            PullOut::Finish { recv } => {
                self.finished += 1;
                if let Some((id, from, bytes, total)) = self.receiving.remove(&recv) {
                    assert_eq!(bytes.len(), total as usize, "finished whole");
                    let item = AdoptItem {
                        id,
                        bytes: Arc::from(bytes),
                        from,
                    };
                    let outcome = self.adopt_script.pop_front().unwrap_or_else(|| {
                        if self.adopted.contains(&id) {
                            AdoptOutcome::AlreadyHeld
                        } else if sha(&item.bytes) == id {
                            AdoptOutcome::Admitted
                        } else {
                            AdoptOutcome::Mismatch
                        }
                    });
                    if matches!(outcome, AdoptOutcome::Admitted) {
                        self.adopted.push(id);
                    }
                    self.adopt_items.push(item);
                    self.feed(PullIn::Stored { recv, outcome });
                }
            }
            PullOut::Abort { recv } => {
                self.receiving.remove(&recv);
                self.aborted.push(recv);
            }
            _ => {}
        }
    }

    /// Run until nothing is queued, one step at a time, bounded.
    fn run(&mut self) {
        for step in 0..200_000 {
            self.most_live = self.most_live.max(self.book.live_tags());
            if let Some(o) = self.outq.pop_front() {
                self.dispatch(o);
                continue;
            }
            match self.net.pop_front() {
                Some(Net::Piece {
                    from,
                    tag,
                    offset,
                    total,
                    bytes,
                }) => {
                    self.carried += 1;
                    let shed = self.shed_offsets.remove(&offset)
                        || self
                            .shed_every
                            .is_some_and(|n| self.carried.is_multiple_of(n));
                    if shed {
                        if self.shed_notes {
                            let end = offset as usize + bytes.len() >= total as usize;
                            self.feed(PullIn::Shed {
                                from,
                                tag,
                                reached_end: end,
                            });
                        }
                        continue;
                    }
                    self.now += 1 + self.piece_gap_ms;
                    let stream = self.streams;
                    self.feed(PullIn::Piece {
                        from,
                        tag,
                        offset,
                        total,
                        bytes: &bytes,
                        stream,
                    });
                }
                Some(Net::Miss { from, tags }) => {
                    self.now += 1;
                    self.feed(PullIn::Miss {
                        from,
                        tags: &tags,
                        retry_after_ms: 2_000,
                    });
                }
                None => return,
            }
            assert!(step < 199_999, "the simulated world did not settle");
        }
    }

    fn advance(&mut self, ms: u64) {
        self.now += ms;
        self.feed(PullIn::Tick);
        self.run();
    }

    fn complete(&self) -> bool {
        self.events
            .iter()
            .any(|e| matches!(e, PullEvent::Complete { .. }))
    }

    fn ended(&self) -> Vec<RefusalName> {
        self.events
            .iter()
            .filter_map(|e| match e {
                PullEvent::Ended(n) => Some(n.clone()),
                _ => None,
            })
            .collect()
    }

    fn parked(&self) -> Option<ParkCause> {
        match self.book.state_of(&self.row) {
            Some(PullState::Parked(c)) => Some(c),
            _ => None,
        }
    }

    fn count(&self, t: &str) -> usize {
        self.counts.get(t).copied().unwrap_or(0)
    }

    fn asks_per_blob(&self) -> BTreeMap<BlobId, usize> {
        let mut m = BTreeMap::new();
        for (_, b, off) in &self.asks {
            if *off == 0 {
                *m.entry(*b).or_insert(0) += 1;
            }
        }
        m
    }

    fn assert_adopted_exactly_once(&self) {
        let mut seen = BTreeSet::new();
        for id in &self.adopted {
            assert!(seen.insert(*id), "a chunk was adopted twice");
        }
        assert_eq!(seen.len(), self.data.len(), "every chunk adopted");
        assert!(self.receiving.is_empty(), "no blob is left half written");
    }
}

fn honest3() -> [(u8, Behavior, u8); 3] {
    [
        (1, Behavior::Honest, 0),
        (2, Behavior::Honest, 0),
        (3, Behavior::Honest, 0),
    ]
}

/// B-T5. Catches a scheduler that asks a chunk twice outside the endgame, drops
/// a chunk, adopts one twice or hands the store bytes it has not verified
/// (`EveryVerifiedChunkAdoptedOnce`).
#[test]
fn three_holders_and_five_chunks_complete_with_every_chunk_asked_once_outside_endgame() {
    let mut w = World::new(5, 1000, &honest3());
    w.start();
    w.run();
    assert!(w.complete());
    w.assert_adopted_exactly_once();
    // Five chunks all went out in the first pass (K = 8), so the endgame, which
    // needs two or fewer open, could not double a chunk before it landed.
    let dups = w.count(PULL_ENDGAME_DUP);
    let per = w.asks_per_blob();
    let twice = per.values().filter(|n| **n == 2).count();
    assert!(per.values().all(|n| *n <= 2), "no chunk asked three times");
    assert_eq!(twice, dups, "a second ask of a chunk is an endgame ask");
    assert!(dups <= 2, "endgame is two chunks at most: {dups}");
    assert_eq!(w.book.pull_count(), 0, "a completed pull is gone");
    assert_eq!(w.book.live_tags(), 0, "no tag is left live");
}

/// B-T5, B.4 life 2. Catches a pull with no holder that reports failure, and
/// one that never wakes when a holder appears. `WaitNeverRefusal`.
#[test]
fn no_holders_parks_the_pull_and_a_new_holder_wakes_it() {
    let mut w = World::new(3, 500, &[(1, Behavior::Honest, 0)]);
    w.holders = Holders::Peers(vec![]);
    w.start();
    w.run();
    assert_eq!(w.parked(), Some(ParkCause::NoHolder));
    assert!(w.ended().is_empty());
    // Parked, a pull asks nothing between marks.
    let n = w.store_asks.len();
    w.advance(1_000);
    assert_eq!(w.store_asks.len(), n, "no ask between marks");
    // The store's mark moves and now lists a holder.
    w.holders = Holders::Peers(vec![peer(1)]);
    w.feed(PullIn::StoreChanged);
    w.run();
    assert!(w.complete());
    assert!(w.events.contains(&PullEvent::Resumed));
    w.assert_adopted_exactly_once();
}

/// B.4 life 5. Catches a holder that serves a chunk that does not hash being
/// adopted, and one that is not demoted at its first mismatch
/// (`dishonest_strike_limit = 1`).
#[test]
fn a_holder_whose_chunk_does_not_hash_is_demoted_and_the_chunk_lands_from_another() {
    let mut w = World::new(
        4,
        800,
        &[(1, Behavior::Corrupt, 0), (2, Behavior::Honest, 1)],
    );
    w.start();
    w.run();
    assert!(w.complete());
    assert_eq!(w.book.pull_count(), 0);
    assert!(w.count(PULL_STORE_MISMATCH) >= 1);
    w.assert_adopted_exactly_once();
    // The store was given the corrupted bytes and kept none of them: what
    // it kept came from the other holder.
    assert!(w.adopt_items.iter().any(|i| i.from == peer(1)));
    for i in &w.adopt_items {
        assert_eq!(sha(&i.bytes) == i.id, i.from == peer(2));
    }
    assert_eq!(w.book.receivers(), 0, "no receiver is left open");
}

/// B.8. THE rule, inverted from the old behaviour: a holder that misses every
/// chunk (the old "withdrawn") never ends the pull. The pull parks when it was
/// the only holder, and finishes when a holder answers. `OnlyOwnStoreEndsPull`,
/// wrong variant `holdergone`.
#[test]
fn a_holder_that_misses_every_chunk_never_ends_the_pull_and_the_pull_parks_when_it_is_the_only_holder(
) {
    let mut w = World::new(5, 500, &[(1, Behavior::MissAll, 0)]);
    w.start();
    w.run();
    assert!(w.ended().is_empty(), "a miss never ends a pull");
    assert_eq!(w.parked(), Some(ParkCause::NoHolder));
    assert!(
        w.book.demoted(&w.row, &peer(1)),
        "demoted after the miss limit"
    );
    assert_eq!(w.count(PULL_MISS_DEMOTED), 1);
    // The holder recovers; the store's mark moves; the pull finishes.
    w.behavior.insert(peer(1), Behavior::Honest);
    w.feed(PullIn::StoreChanged);
    w.run();
    assert!(w.complete());
    w.assert_adopted_exactly_once();
}

/// B.8. `OnlyOwnStoreEndsPull`, wrong variant `holdergone`. Catches any path by
/// which a peer's frame ends a pull: every kind of peer input, hostile and
/// stale, is thrown at a running pull, and it still runs. Only the store's own
/// `No` (at plan or at adopt) ends it.
#[test]
fn only_the_stores_answer_ends_a_pull() {
    let mut w = World::new(
        6,
        600,
        &[(1, Behavior::Silent, 0), (2, Behavior::Silent, 1)],
    );
    w.start();
    w.run();
    assert_eq!(w.book.live_tags(), 6, "wants are out and unanswered");
    // Every tag of every peer, a miss. Strangers, stale tags, wild totals.
    let tags: Vec<u32> = (0..64).collect();
    let strangers = [peer(1), peer(2), peer(9)];
    for p in &strangers {
        w.feed(PullIn::Miss {
            from: p.clone(),
            tags: &tags,
            retry_after_ms: 0,
        });
        for (tag, offset, total) in [(0u32, 0u32, 0u32), (1, 5, 99), (2, 0, u32::MAX), (7, 1, 1)] {
            w.feed(PullIn::Piece {
                from: p.clone(),
                tag,
                offset,
                total,
                bytes: &[1, 2, 3],
                stream: false,
            });
        }
        w.run();
    }
    assert!(
        w.ended().is_empty(),
        "no frame from any peer ended the pull"
    );
    assert!(
        w.book.state_of(&w.row).is_some(),
        "the pull still exists, parked or running"
    );
    // The node's own store says No: the pull ends, once.
    let r = w.row;
    w.feed(PullIn::Plan {
        row: r,
        step: PlanStep::No(RefusalName::new("withdrawn")),
    });
    w.run();
    assert_eq!(w.ended(), vec![RefusalName::new("withdrawn")]);
    assert_eq!(w.book.pull_count(), 0);
    assert_eq!(w.book.live_tags(), 0);
    // And a final refusal of an adopt ends it too, because it is the store's.
    let mut w = World::new(2, 400, &[(1, Behavior::Honest, 0)]);
    w.adopt_script.push_back(AdoptOutcome::Refused {
        name: RefusalName::new("over_cap"),
        retryable: false,
    });
    w.start();
    w.run();
    assert_eq!(w.ended(), vec![RefusalName::new("over_cap")]);
    assert_eq!(w.book.pull_count(), 0);
}

/// B.4 life 1. Catches a pull that moves a byte for a plan the store refused.
#[test]
fn a_plan_the_store_refuses_moves_no_byte() {
    let mut w = World::new(3, 500, &[(1, Behavior::Honest, 0)]);
    w.plan = Some(PlanStep::No(RefusalName::new("not_a_file")));
    w.start();
    w.run();
    assert_eq!(w.ended(), vec![RefusalName::new("not_a_file")]);
    assert!(w.asks.is_empty(), "no want was sent");
    assert!(w.adopt_items.is_empty());
    assert!(w
        .sends
        .iter()
        .all(|(_, f)| !matches!(f, BlobFrame::Want { .. })));
}

/// #887 shape. Catches every timeout counted as a strike (`timerstrike`): a
/// single holder that is silent for under three windows on every tag is kept,
/// is re-wanted once, and the pull completes when it answers.
/// `PullProgressesWhileAnyHonestHolderAnswers`.
#[test]
fn a_single_holder_silent_for_under_three_windows_on_every_tag_is_kept_and_the_pull_completes() {
    let mut w = World::new(4, 600, &[(1, Behavior::Silent, 0)]);
    w.start();
    w.run();
    assert_eq!(w.book.live_tags(), 4);
    w.advance(10_000);
    assert_eq!(
        w.count(PULL_REWANT_SILENCE),
        4,
        "each quiet tag re-wanted once"
    );
    w.advance(10_000);
    assert_eq!(w.count(PULL_REWANT_SILENCE), 4, "once, not every tick");
    assert!(
        !w.book.demoted(&w.row, &peer(1)),
        "silence at 20 s is not a strike"
    );
    w.advance(4_000); // 24 s since the wants: under three windows (30 s)
    assert!(!w.book.demoted(&w.row, &peer(1)));
    w.release(&peer(1));
    w.run();
    assert!(w.complete());
    w.assert_adopted_exactly_once();
}

/// CIRISEdge#1072. Catches a want that waits on a quiet holder while another
/// holder could serve it: at the first silence each quiet want is also asked
/// of the other holder under its own tag, the pull completes long before the
/// quiet holder would be retired, each chunk is adopted once, and the quiet
/// holder's tags are cancelled.
#[test]
fn a_silent_want_moves_to_another_holder_at_the_first_silence() {
    // The quiet holder is direct (rank 0), so every first want goes to it.
    let mut w = World::new(
        4,
        600,
        &[(1, Behavior::Silent, 0), (2, Behavior::Honest, 1)],
    );
    w.start();
    w.run();
    assert!(w.asks.iter().all(|(p, _, _)| *p == peer(1)), "{:?}", w.asks);
    assert!(!w.complete());
    w.advance(10_000);
    assert_eq!(w.count(PULL_SILENCE_SPILL), 4, "each quiet want moved");
    assert!(w.complete(), "the other holder served them");
    w.assert_adopted_exactly_once();
    assert!(
        !w.book.demoted(&w.row, &peer(1)),
        "one silence is not a retirement"
    );
    assert_eq!(
        w.book.live_tags(),
        0,
        "the quiet holder's tags are cancelled"
    );
}

/// Catches a repeat that makes a holder start a stream over while the first
/// is still coming, which sends the rest of the part twice (seen on starved
/// machines: every duplicate piece followed a repeat). Four wants are quiet
/// for a window while the holder's stream for each is open here: none is
/// asked again, once, and the pull completes with each part asked for once.
#[test]
fn a_quiet_want_whose_stream_is_open_is_not_asked_again_at_its_holder() {
    let mut w = World::new(4, 600, &[(1, Behavior::Silent, 0)]);
    w.start();
    w.run();
    assert_eq!(w.book.live_tags(), 4);
    let open: Vec<(PeerRef, u32)> = w.live.keys().cloned().collect();
    assert_eq!(open.len(), 4);
    w.feed(PullIn::InStream { open: &open });
    w.advance(10_000);
    assert_eq!(w.count(PULL_QUIET_IN_STREAM), 4, "each noted");
    assert_eq!(w.count(PULL_REWANT_SILENCE), 0);
    assert_eq!(w.asks.len(), 4, "the holder is asked for nothing again");
    w.advance(10_000);
    assert_eq!(w.count(PULL_QUIET_IN_STREAM), 4, "once, not every tick");
    w.release(&peer(1));
    w.run();
    assert!(w.complete());
    w.assert_adopted_exactly_once();
    let wanted: usize = w
        .sends
        .iter()
        .map(|(_, f)| match f {
            BlobFrame::Want { wants, .. } => wants.len(),
            _ => 0,
        })
        .sum();
    assert_eq!(wanted, 4, "each part was asked for once");
}

/// The rule is the want's, not the holder's: of four quiet wants the two
/// whose stream is open are left, the two with none are asked again.
#[test]
fn only_the_wants_whose_stream_is_open_are_left_alone() {
    let mut w = World::new(4, 600, &[(1, Behavior::Silent, 0)]);
    w.start();
    w.run();
    let mut open: Vec<(PeerRef, u32)> = w.live.keys().cloned().collect();
    open.sort();
    open.truncate(2);
    w.feed(PullIn::InStream { open: &open });
    w.advance(10_000);
    assert_eq!(w.count(PULL_QUIET_IN_STREAM), 2);
    assert_eq!(w.count(PULL_REWANT_SILENCE), 2);
    // What the wire says next replaces what it said: no stream is open.
    w.feed(PullIn::InStream { open: &[] });
    w.advance(30_000);
    assert_eq!(w.count(PULL_QUIET_IN_STREAM), 2);
}

/// An open stream does not hold a want at a holder that sends nothing: the
/// want still moves to another holder at the first silence, and the quiet
/// holder is not asked again.
#[test]
fn a_quiet_want_whose_stream_is_open_still_moves_to_another_holder() {
    let mut w = World::new(
        4,
        600,
        &[(1, Behavior::Silent, 0), (2, Behavior::Honest, 1)],
    );
    w.start();
    w.run();
    let open: Vec<(PeerRef, u32)> = w.live.keys().cloned().collect();
    w.feed(PullIn::InStream { open: &open });
    w.advance(10_000);
    assert_eq!(w.count(PULL_SILENCE_SPILL), 4, "each quiet want moved");
    assert_eq!(w.count(PULL_REWANT_SILENCE), 0);
    assert!(w.complete(), "the other holder served them");
    w.assert_adopted_exactly_once();
    let to_quiet = w.asks.iter().filter(|(p, _, _)| *p == peer(1)).count();
    assert_eq!(to_quiet, 4, "the quiet holder was asked once for each");
}

/// A stream held open with nothing on it does not hold a want for good:
/// after `stream_quiet_waits` quiet waits the holder is asked again, as a
/// want with no stream is. The holder answers another want meanwhile, so it
/// is not retired.
#[test]
fn a_stream_open_with_nothing_on_it_holds_a_want_for_two_waits_only() {
    let mut w = World::new(2, 600, &[(1, Behavior::Silent, 0)]);
    w.start();
    w.run();
    let (holder, quiet) = w.held_wants.remove(0);
    w.release(&peer(1));
    w.run();
    w.behavior.insert(peer(1), Behavior::Silent);
    let open = [(holder, quiet.tag)];
    w.feed(PullIn::InStream { open: &open });
    let mut noted = Vec::new();
    let mut asked = Vec::new();
    for s in (10..=220).step_by(10) {
        let before = (w.count(PULL_QUIET_IN_STREAM), w.count(PULL_REWANT_SILENCE));
        w.advance(10_000);
        if w.count(PULL_QUIET_IN_STREAM) > before.0 {
            noted.push(s);
        }
        if w.count(PULL_REWANT_SILENCE) > before.1 {
            asked.push(s);
        }
    }
    assert_eq!(noted, [10, 40], "left alone at the first two waits");
    assert_eq!(asked, [100, 220], "then asked as a want with no stream is");
    assert_eq!(w.count(PULL_SILENT_RETIRED), 0);
}

/// With no wait allowed the rule is off: a quiet want is asked again though
/// its stream is open.
#[test]
fn with_no_wait_allowed_a_quiet_want_in_a_stream_is_asked_again() {
    let cfg = PullConfig {
        stream_quiet_waits: 0,
        ..PullConfig::default()
    };
    let mut w = World::with(cfg, 4, 600, &[(1, Behavior::Silent, 0)]);
    w.start();
    w.run();
    let open: Vec<(PeerRef, u32)> = w.live.keys().cloned().collect();
    w.feed(PullIn::InStream { open: &open });
    w.advance(10_000);
    assert_eq!(w.count(PULL_REWANT_SILENCE), 4);
    assert_eq!(w.count(PULL_QUIET_IN_STREAM), 0);
}

/// The offsets each want for blob `id` asked from, in order.
fn want_offsets(w: &World, id: &BlobId) -> Vec<u32> {
    w.asks
        .iter()
        .filter(|(_, b, _)| b == id)
        .map(|(_, _, o)| *o)
        .collect()
}

/// Would catch a hole that restarts the holder's stream while it is still
/// flowing, and a piece past a hole that is thrown away: one piece is shed
/// mid-stream; the pieces after it are kept, the hole is asked for once, after
/// the stream's last piece, and the hole's piece completes the chunk.
#[test]
fn a_piece_past_a_hole_is_kept_and_the_hole_is_asked_once_the_stream_ends() {
    let mut w = World::new(1, 3_000, &[(1, Behavior::Honest, 0)]);
    w.shed_offsets.insert(600);
    w.start();
    w.run();
    assert!(w.complete());
    w.assert_adopted_exactly_once();
    assert_eq!(
        want_offsets(&w, &w.id(0)),
        vec![0, 600],
        "one re-want, from the hole"
    );
    assert_eq!(w.count(PULL_HOLE_REWANT), 1);
    // The hole's piece completes the chunk (the rest was kept); the re-sent
    // remainder (seven pieces) arrives for a finished want and is dropped as
    // stale, never taken again.
    assert_eq!(w.book.live_tags(), 0);
    assert_eq!(w.count(PULL_STALE), 7);
}

/// Would catch a stream whose last piece was shed waiting for silence: the
/// wire's note that the shed piece was the last asks for the hole at once.
#[test]
fn a_shed_last_piece_asks_for_the_hole_at_once() {
    let mut w = World::new(1, 3_000, &[(1, Behavior::Honest, 0)]);
    w.shed_notes = true;
    w.shed_offsets.insert(2_700);
    w.start();
    w.run();
    assert!(w.complete(), "no silence was waited for");
    assert_eq!(want_offsets(&w, &w.id(0)), vec![0, 2_700]);
    assert_eq!(w.count(PULL_REWANT_SILENCE), 0);
}

/// Would catch a livelock under shed (a receiver whose inbox drops pieces on
/// every round): with every third piece shed on every stream, the bytes kept
/// never shrink (each re-want asks from the same offset or a later one, and
/// pieces past a hole are kept), and the chunks complete, each adopted once.
#[test]
fn under_steady_shed_every_re_want_round_keeps_more_and_the_pull_completes() {
    let mut w = World::new(3, 30_000, &[(1, Behavior::Honest, 0)]);
    w.shed_notes = true;
    w.shed_every = Some(3);
    w.start();
    w.run();
    for _ in 0..20 {
        if w.complete() {
            break;
        }
        w.advance(10_000);
    }
    assert!(w.complete());
    w.assert_adopted_exactly_once();
    assert!(
        w.count(PULL_RESENT_DROPPED) > 0,
        "the re-sent pieces already kept are dropped and counted"
    );
    for seq in 0..3 {
        let offs = want_offsets(&w, &w.id(seq));
        assert!(offs.len() > 1, "chunk {seq} lost pieces");
        assert!(
            offs.windows(2).all(|p| p[0] <= p[1]),
            "chunk {seq}: no round asks from earlier on: {offs:?}"
        );
        assert!(
            offs.len() < 10_000 / 300,
            "chunk {seq}: far fewer rounds than pieces: {offs:?}"
        );
    }
}

/// Would catch a puller that wants more than the receiver can queue: with a
/// window of ten pieces and chunks of three pieces, at most three wants are
/// out at once; the window is counted when it holds a want back, and the
/// pull completes.
#[test]
fn the_window_holds_wants_to_the_pieces_the_receiver_can_queue() {
    let cfg = PullConfig {
        pieces_in_flight: 10,
        ..PullConfig::default()
    };
    let mut w = World::with(cfg, 8, 900, &[(1, Behavior::Silent, 0)]);
    w.start();
    w.run();
    assert_eq!(
        w.book.live_tags(),
        3,
        "3 × 3 pieces fit 10; a fourth does not"
    );
    assert!(w.count(PULL_WINDOW_FULL) >= 1);
    w.release(&peer(1));
    w.run();
    assert!(w.complete());
    w.assert_adopted_exactly_once();
    // One want is always allowed, however large its chunk.
    let tiny = PullConfig {
        pieces_in_flight: 1,
        ..PullConfig::default()
    };
    let mut w = World::with(tiny, 2, 900, &[(1, Behavior::Honest, 0)]);
    w.start();
    w.run();
    assert!(w.complete());
}

/// A holder whose pieces come on a stream is asked for every chunk the other
/// limits allow, not for what fits the window: a stream waits for room, so
/// nothing of it is shed. Would catch: the window counted for such a holder,
/// which holds a node to one chunk of a file at a time on a small-piece link.
#[test]
fn a_holder_whose_pieces_come_on_a_stream_is_outside_the_window() {
    let cfg = PullConfig {
        pieces_in_flight: 10,
        ..PullConfig::default()
    };
    // As frames, never more than fit: three, and a fourth once two pieces
    // of the first have come.
    let mut w = World::with(cfg.clone(), 8, 900, &[(1, Behavior::Honest, 0)]);
    w.start();
    w.run();
    assert!(w.complete());
    assert_eq!(w.most_live, 4, "frames: what fits the window");
    // On a stream: three until the first piece shows how they come, then
    // all eight.
    let mut w = World::with(cfg, 8, 900, &[(1, Behavior::Honest, 0)]);
    w.streams = true;
    w.start();
    w.run();
    assert!(w.complete());
    w.assert_adopted_exactly_once();
    assert_eq!(w.most_live, 8, "a stream: every chunk at once");
}

/// How a holder's pieces come is what its last piece shows, both ways. Would
/// catch: a holder that once sent on a stream and now sends frames (another
/// link of the peer, an older build behind the same key) kept outside the
/// window, so that its frames are wanted faster than the inbox takes them.
#[test]
fn a_holder_that_goes_back_to_frames_is_inside_the_window_again() {
    let cfg = PullConfig {
        pieces_in_flight: 10,
        // Each chunk goes to the store as it is whole.
        adopt_batch: 1,
        ..PullConfig::default()
    };
    let mut w = World::with(cfg, 12, 900, &[(1, Behavior::Silent, 0)]);
    w.start();
    w.run();
    assert_eq!(w.book.live_tags(), 3, "nothing came yet: the window");
    // One whole chunk of a live want, as a stream or as a frame.
    let whole = |w: &mut World, stream: bool| {
        let (tag, id) = w
            .live
            .iter()
            .find(|((p, t), id)| w.book.want_live(p, *t, &w.row, id))
            .map(|((_, t), id)| (*t, *id))
            .expect("a live want");
        let seq = (0..w.data.len()).find(|s| w.id(*s) == id).unwrap();
        let data = Arc::clone(&w.data[seq]);
        w.feed(PullIn::Piece {
            from: peer(1),
            tag,
            offset: 0,
            total: 900,
            bytes: &data,
            stream,
        });
        w.run();
    };
    whole(&mut w, true);
    assert_eq!(
        w.book.live_tags(),
        8,
        "a stream: as many as a pull may have"
    );
    whole(&mut w, true);
    assert_eq!(
        w.book.live_tags(),
        8,
        "and the next goes out as one is done"
    );
    let held_back = w.count(PULL_WINDOW_FULL);
    whole(&mut w, false);
    assert_eq!(
        w.book.live_tags(),
        7,
        "a frame: 21 pieces are owed, no more is asked"
    );
    assert!(w.count(PULL_WINDOW_FULL) > held_back);
    w.release(&peer(1));
    w.run();
    assert!(w.complete());
    w.assert_adopted_exactly_once();
}

/// The other half: a holder that answers nothing for the whole silence limit is
/// retired for the pull, and the pull parks (a wait), never fails.
#[test]
fn a_holder_silent_for_three_windows_is_retired_and_the_pull_parks() {
    let mut w = World::new(2, 600, &[(1, Behavior::Silent, 0)]);
    w.start();
    w.run();
    w.advance(10_000);
    w.advance(10_000);
    w.advance(10_000);
    assert!(w.book.demoted(&w.row, &peer(1)));
    assert_eq!(
        w.count(PULL_SILENT_RETIRED),
        1,
        "one retirement, not one per lane"
    );
    assert_eq!(w.parked(), Some(ParkCause::NoHolder));
    assert!(w.ended().is_empty());
    assert_eq!(w.book.live_tags(), 0);
}

/// B.4 life 4, #887 asker half. Catches a gap (a shed piece) that is not
/// re-wanted from the bytes held, one that re-wants on every later piece, and
/// a chunk fetched twice.
#[test]
fn a_piece_gap_is_re_wanted_from_the_bytes_held_and_nothing_is_fetched_twice() {
    let mut w = World::new(1, 400, &[(1, Behavior::Silent, 0)]);
    w.start();
    w.run();
    let (tag, id) = w
        .live
        .iter()
        .map(|((_, t), i)| (*t, *i))
        .next()
        .expect("a want is out");
    let data = w.data[0].clone();
    let p = peer(1);
    let feed = |w: &mut World, off: usize, len: usize| {
        w.now += 1;
        w.feed(PullIn::Piece {
            from: p.clone(),
            tag,
            offset: u32::try_from(off).unwrap(),
            total: 400,
            bytes: &data[off..off + len],
            stream: false,
        });
    };
    feed(&mut w, 0, 100);
    w.sends.clear();
    // 100..200 was shed; 200 arrives, then 300.
    feed(&mut w, 200, 100);
    feed(&mut w, 300, 100);
    w.run();
    let rewants: Vec<_> = w
        .sends
        .iter()
        .filter_map(|(_, f)| match f {
            BlobFrame::Want { wants, .. } => Some(wants.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(rewants.len(), 1, "one re-want for one gap");
    assert_eq!(
        rewants[0],
        vec![BlobWantEntry {
            tag,
            blob_id: id,
            offset: 100
        }]
    );
    // The server resumes at 100.
    feed(&mut w, 100, 100);
    feed(&mut w, 200, 100);
    feed(&mut w, 300, 100);
    w.run();
    assert!(w.complete());
    assert_eq!(w.adopt_items[0].bytes.as_ref(), data.as_ref());
    assert_eq!(
        w.asks_per_blob().values().sum::<usize>(),
        1,
        "asked from zero once"
    );
}

/// B.4 life 8. Catches an endgame that double-adopts, one that never cancels
/// the loser, and one that asks a holder it already asked (#616).
#[test]
fn in_endgame_the_second_holder_is_asked_for_the_last_chunk_the_first_to_verify_wins_and_the_other_is_cancelled(
) {
    let mut w = World::new(
        1,
        900,
        &[(1, Behavior::Honest, 0), (2, Behavior::Silent, 0)],
    );
    w.start();
    // Run only the store's answers: the first want goes out, then the dup.
    w.run();
    let per = w.asks_per_blob();
    let id = w.id(0);
    assert_eq!(
        per.get(&id),
        Some(&2),
        "the one chunk is asked of two holders"
    );
    let who: BTreeSet<PeerRef> = w.asks.iter().map(|(p, _, _)| p.clone()).collect();
    assert_eq!(who.len(), 2, "never the same holder twice");
    assert_eq!(w.count(PULL_ENDGAME_DUP), 1);
    assert!(w.complete(), "the honest holder won");
    assert_eq!(w.adopted.len(), 1, "adopted once");
    let cancelled_to: Vec<PeerRef> = w
        .sends
        .iter()
        .filter(|(_, f)| matches!(f, BlobFrame::Cancel { .. }))
        .map(|(p, _)| p.clone())
        .collect();
    assert_eq!(cancelled_to, vec![peer(2)], "the loser was cancelled");
    assert_eq!(w.book.live_tags(), 0);
    // A late piece from the loser is stale and harmless.
    let before = w.adopted.len();
    w.feed(PullIn::Piece {
        from: peer(2),
        tag: 0,
        offset: 0,
        total: 900,
        bytes: &[0; 10],
        stream: false,
    });
    w.run();
    assert_eq!(w.adopted.len(), before);
}

/// B.4 life 6, #779. Catches a held adopt (a grant not yet held) that is
/// counted a refusal or completes early: the completion parks on the mark and
/// the mark change finishes it.
#[test]
fn a_store_that_holds_the_adopt_waiting_on_a_grant_parks_the_completion_and_the_mark_change_completes_it(
) {
    let mut w = World::new(2, 500, &[(1, Behavior::Honest, 0)]);
    let grant = WaitKind::Other(Arc::from("grant"));
    w.adopt_script.push_back(AdoptOutcome::Held {
        waiting_on: grant.clone(),
    });
    w.start();
    w.run();
    assert!(!w.complete());
    assert_eq!(w.parked(), Some(ParkCause::Waiting(grant)));
    assert!(w.ended().is_empty());
    // The grant arrives; the store's plan answers Ready again.
    let n = w.store_asks.len();
    w.feed(PullIn::StoreChanged);
    w.run();
    assert!(
        w.store_asks.len() > n,
        "the mark re-asks the parking question"
    );
    assert!(w.complete());
}

/// `WaitNeverRefusal` (wrong variant `ladder`: a bounded retry ladder that
/// gives up). Waits at the plan, a deferral, a deferred adopt and a retryable
/// refusal never end the pull, however many times they repeat.
#[test]
fn waits_and_deferrals_never_end_a_pull_however_many_times_they_repeat() {
    let mut w = World::new(2, 500, &[(1, Behavior::Honest, 0)]);
    let wait = WaitKind::Other(Arc::from("key"));
    w.plan = Some(PlanStep::Waiting(wait.clone()));
    w.start();
    w.run();
    for _ in 0..50 {
        w.feed(PullIn::StoreChanged);
        w.run();
        assert_eq!(w.parked(), Some(ParkCause::Waiting(wait.clone())));
    }
    w.plan = Some(PlanStep::Defer {
        retry_after_ms: 3_000,
    });
    w.feed(PullIn::StoreChanged);
    w.run();
    assert_eq!(
        w.parked(),
        Some(ParkCause::Deferred {
            retry_after_ms: 3_000
        })
    );
    for _ in 0..50 {
        w.advance(400_000);
    }
    assert!(w.ended().is_empty());
    assert!(w.parked().is_some());
    // The store is ready; adopts defer and refuse retryably, then succeed.
    w.plan = None;
    w.adopt_script.push_back(AdoptOutcome::Defer {
        retry_after_ms: 2_000,
    });
    w.adopt_script.push_back(AdoptOutcome::Refused {
        name: RefusalName::new("busy"),
        retryable: true,
    });
    w.feed(PullIn::StoreChanged);
    w.run();
    for _ in 0..40 {
        if w.complete() {
            break;
        }
        w.advance(70_000);
    }
    assert!(w.complete(), "the pull finished after its waits");
    assert!(w.ended().is_empty());
    w.assert_adopted_exactly_once();
}

/// A store that cannot keep a blob now (a fault of its own, its disk full)
/// puts it off with the same short wait each time. The blob was then asked
/// for again every five seconds for as long as the fault stood, and each ask
/// has its bytes sent again. Now the wait doubles each time, up to the
/// longest a pull waits; the first wait is the store's own, and the pull
/// still finishes once the store keeps the blob.
#[test]
fn a_blob_the_store_keeps_putting_off_is_asked_for_less_and_less_often() {
    let mut w = World::new(1, 500, &[(1, Behavior::Honest, 0)]);
    for _ in 0..12 {
        w.adopt_script.push_back(AdoptOutcome::Defer {
            retry_after_ms: 5_000,
        });
    }
    w.start();
    w.run();
    // Ten minutes, a second at a time.
    let mut asked_at: Vec<u64> = Vec::new();
    let mut seen = w.asks.len();
    for second in 0..600u64 {
        w.advance(1_000);
        if w.asks.len() > seen {
            seen = w.asks.len();
            asked_at.push(second);
        }
    }
    assert!(!w.complete(), "still put off");
    assert!(w.ended().is_empty(), "a deferral never ends a pull");
    assert!(
        (4..=8).contains(&asked_at.len()),
        "asked again {} times in ten minutes, at {asked_at:?} s: \
         every five seconds would be about 120",
        asked_at.len()
    );
    // The first wait is the store's own, and each one after is longer.
    assert!(asked_at[0] <= 6, "{asked_at:?}");
    let gaps: Vec<u64> = asked_at.windows(2).map(|p| p[1] - p[0]).collect();
    assert!(gaps.windows(2).all(|g| g[1] >= g[0]), "{gaps:?}");
    // The store keeps it at last: the pull finishes.
    w.adopt_script.clear();
    for _ in 0..40 {
        if w.complete() {
            break;
        }
        w.advance(70_000);
    }
    assert!(
        w.complete(),
        "the pull finished once the store kept the blob"
    );
    w.assert_adopted_exactly_once();
}

/// B.4 life 3. Catches a reader's range that is not moved to the front.
#[test]
fn a_prioritized_range_is_wanted_before_the_rest() {
    let cfg = PullConfig {
        chunks_in_flight: 2,
        ..PullConfig::default()
    };
    let mut w = World::with(cfg, 10, 300, &[(1, Behavior::Silent, 0)]);
    let r = w.row;
    w.start();
    w.feed(PullIn::Prioritize { row: r, seqs: 7..9 });
    w.run();
    let first: Vec<BlobId> = w.asks.iter().map(|(_, b, _)| *b).collect();
    assert_eq!(first, vec![w.id(7), w.id(8)], "the prioritized range first");
}

/// The old ranking: only the best path rank is asked while it has capacity (a
/// busy direct holder is waited for, never spilled past), then untimed holders,
/// then the lowest round-trip average.
#[test]
fn holders_are_ranked_by_path_then_untimed_first_then_lowest_round_trip() {
    // Path first: with one want per holder, the rank-0 holder is the only one asked.
    let cfg = PullConfig {
        per_holder: 1,
        ..PullConfig::default()
    };
    let mut w = World::with(
        cfg,
        4,
        300,
        &[(1, Behavior::Silent, 0), (2, Behavior::Silent, 1)],
    );
    w.start();
    w.run();
    let who: BTreeSet<PeerRef> = w.asks.iter().map(|(p, _, _)| p.clone()).collect();
    assert_eq!(
        who,
        BTreeSet::from([peer(1)]),
        "no spill past a busy better path"
    );
    assert_eq!(w.asks.len(), 1);
    // Untimed first, then lowest average, at one rank, one chunk at a time.
    let cfg = PullConfig {
        chunks_in_flight: 1,
        endgame_threshold: 0,
        ..PullConfig::default()
    };
    let mut w = World::with(
        cfg,
        4,
        300,
        &[(1, Behavior::Silent, 0), (2, Behavior::Silent, 0)],
    );
    w.start();
    w.run();
    let first = w.asks[0].0.clone();
    let other = if first == peer(1) { peer(2) } else { peer(1) };
    // The first answers slowly (80 ms): now timed. The next chunk goes to the untimed one.
    let t = *w
        .live
        .iter()
        .find(|((p, _), _)| *p == first)
        .map_or(&0, |((_, t), _)| t);
    w.now += 80;
    let data = w.data[0].clone();
    w.feed(PullIn::Piece {
        from: first.clone(),
        tag: t,
        offset: 0,
        total: 300,
        bytes: &data,
        stream: false,
    });
    w.run();
    assert_eq!(w.asks[1].0, other, "the untimed holder is asked next");
    // The second answers fast (10 ms): both timed, the second lower. Next goes to it.
    let t2 = *w
        .live
        .iter()
        .find(|((p, _), _)| *p == other)
        .map_or(&0, |((_, t), _)| t);
    w.now += 10;
    let data = w.data[1].clone();
    w.feed(PullIn::Piece {
        from: other.clone(),
        tag: t2,
        offset: 0,
        total: 300,
        bytes: &data,
        stream: false,
    });
    w.run();
    assert_eq!(
        w.asks[2].0, other,
        "the lowest round-trip average is asked next"
    );
}

/// B.4 bounds. Pulls fetching at once, the queue, `max_parked`, live tags per
/// link, bytes in flight, the plan window, holders per pull.
#[test]
fn the_pulls_the_tags_the_bytes_the_plan_window_and_the_holders_are_bounded() {
    // max_pulls = 4 fetching; the rest queue and take slots as pulls finish.
    let mut w = World::new(1, 200, &[(1, Behavior::Honest, 0)]);
    for n in 1..=6u8 {
        w.row = row(n);
        w.feed(PullIn::Start {
            row: row(n),
            room: None,
            origin: Origin::Owed,
        });
    }
    let queued = (1..=6u8)
        .filter(|n| w.book.state_of(&row(*n)) == Some(PullState::Queued))
        .count();
    assert_eq!(queued, 2, "two of six wait for a slot");
    // max_parked: one slot and two waiting hold three; the fourth is Busy.
    let cfg = PullConfig {
        max_pulls: 1,
        max_parked: 2,
        ..PullConfig::default()
    };
    let mut book = PullBook::new(cfg, 1);
    let mut busy = 0;
    for n in 1..=4u8 {
        let mut out = Vec::new();
        book.handle(
            0,
            PullIn::Start {
                row: row(n),
                room: None,
                origin: Origin::Host,
            },
            &mut out,
        );
        busy += out.iter().filter(|o| matches!(o, PullOut::Busy(_))).count();
    }
    assert_eq!(busy, 1);
    assert_eq!(book.pull_count(), 3);
    // Joining an existing pull is not a new one.
    let mut out = Vec::new();
    book.handle(
        0,
        PullIn::Start {
            row: row(1),
            room: None,
            origin: Origin::Host,
        },
        &mut out,
    );
    assert!(out
        .iter()
        .any(|o| matches!(o, PullOut::Count(t) if *t == PULL_JOINED)));
    assert_eq!(book.pull_count(), 3);
}

/// Per-link tags, bytes in flight, the plan window and the holder list, driven
/// by hand so no chunk completes.
#[test]
fn live_tags_per_link_and_bytes_in_flight_and_the_plan_window_never_pass_their_bounds() {
    let cfg = PullConfig {
        chunks_in_flight: 100,
        per_holder: 100,
        bytes_in_flight: 5_000,
        ..PullConfig::default()
    };
    let mut w = World::with(cfg, 3_000, 100, &[(1, Behavior::Silent, 0)]);
    w.start();
    w.run();
    // 5,000 bytes of 100-byte chunks: at most 50 chunks wanted, and the link
    // holds at most 32 live tags.
    assert_eq!(w.book.live_tags_to(&peer(1)), 32);
    assert!(w.book.live_tags() <= 32);
    // The plan window: two pages at most are held for a 3,000-chunk file.
    assert!(w.book.table_len(&w.row) <= 2 * 1024);
    // Bytes: a large chunk size stops at the budget.
    let cfg = PullConfig {
        bytes_in_flight: 2_500,
        ..PullConfig::default()
    };
    let mut w = World::with(cfg, 10, 1_000, &[(1, Behavior::Silent, 0)]);
    w.start();
    w.run();
    assert_eq!(
        w.asks.len(),
        2,
        "1,000 + 1,000 fits 2,500; a third does not"
    );
    // Holders per pull.
    let many: Vec<(u8, Behavior, u8)> = (0..100u8).map(|n| (n, Behavior::Silent, 0)).collect();
    let mut w = World::new(3, 200, &many);
    w.start();
    w.run();
    assert_eq!(w.book.holders_len(&w.row), 64);
    assert_eq!(w.count(PULL_HOLDERS_FULL), 36);
}

/// The plan is paged: a file of 2,500 chunks lists, wants and adopts across
/// three pages and completes with the table never past two pages.
#[test]
fn a_file_of_many_chunks_is_planned_in_pages_and_completes() {
    let mut w = World::new(2_500, 64, &[(1, Behavior::Honest, 0)]);
    w.piece_len = 64;
    w.start();
    let mut max_table = 0;
    for _ in 0..400_000 {
        if let Some(o) = w.outq.pop_front() {
            w.dispatch(o);
        } else if let Some(n) = w.net.pop_front() {
            match n {
                Net::Piece {
                    from,
                    tag,
                    offset,
                    total,
                    bytes,
                } => {
                    w.now += 1;
                    w.feed(PullIn::Piece {
                        from,
                        tag,
                        offset,
                        total,
                        bytes: &bytes,
                        stream: false,
                    });
                }
                Net::Miss { .. } => {}
            }
        } else {
            break;
        }
        max_table = max_table.max(w.book.table_len(&w.row));
    }
    assert!(w.complete());
    assert!(max_table <= 2 * 1024, "table peaked at {max_table}");
    w.assert_adopted_exactly_once();
    assert_eq!(w.store_asks.iter().filter(|a| **a == "chunks").count(), 3);
}

/// Catches a link going down that leaves wants live, or a pull that does not
/// move again when the link returns.
#[test]
fn a_link_down_frees_its_wants_and_the_pull_resumes_when_the_link_returns() {
    let mut w = World::new(3, 600, &[(1, Behavior::Silent, 0)]);
    w.start();
    w.run();
    assert_eq!(w.book.live_tags(), 3);
    w.feed(PullIn::Link {
        peer: peer(1),
        up: None,
    });
    w.run();
    assert_eq!(w.book.live_tags(), 0);
    assert_eq!(w.parked(), Some(ParkCause::NoHolder));
    w.behavior.insert(peer(1), Behavior::Honest);
    w.feed(PullIn::Link {
        peer: peer(1),
        up: Some(facts(0)),
    });
    w.run();
    assert!(w.complete());
    w.assert_adopted_exactly_once();
}

/// Catches a receive path that asks the store: a piece is a memory append.
#[test]
fn a_piece_never_asks_the_store() {
    let mut w = World::new(1, 900, &[(1, Behavior::Silent, 0)]);
    w.start();
    w.run();
    let (tag, _) = w.live.iter().map(|((_, t), i)| (*t, *i)).next().unwrap();
    let data = w.data[0].clone();
    for off in [0usize, 300, 600] {
        let mut outs = Vec::new();
        w.now += 1;
        w.book.handle(
            w.now,
            PullIn::Piece {
                from: peer(1),
                tag,
                offset: u32::try_from(off).unwrap(),
                total: 900,
                bytes: &data[off..off + 300],
                stream: false,
            },
            &mut outs,
        );
        let asked_store = outs.iter().any(|o| {
            matches!(
                o,
                PullOut::AskPlan(_)
                    | PullOut::AskChunks { .. }
                    | PullOut::AskHolders(_)
                    | PullOut::AskHas { .. }
            )
        });
        assert!(!asked_store, "a piece asked the store");
        w.outq.extend(outs);
    }
}

/// After a restart the store says which chunks it holds; those are skipped.
#[test]
fn chunks_the_store_already_holds_are_skipped_after_a_restart() {
    let mut w = World::new(5, 500, &[(1, Behavior::Honest, 0)]);
    w.held_ids.insert(w.id(0));
    w.held_ids.insert(w.id(1));
    w.start();
    w.run();
    assert!(w.complete());
    assert_eq!(w.asks.len(), 3, "only the three missing chunks were asked");
    assert_eq!(w.adopted.len(), 3);
}

/// The store's own hash check strikes the sender and the chunk comes from
/// another holder; a retryable refusal is retried later.
#[test]
fn a_store_mismatch_strikes_the_sender_and_a_retryable_refusal_is_retried() {
    let mut w = World::new(
        2,
        400,
        &[(1, Behavior::Honest, 0), (2, Behavior::Honest, 1)],
    );
    w.adopt_script.push_back(AdoptOutcome::Mismatch);
    w.start();
    w.run();
    assert!(w.complete(), "the chunk landed from the other holder");
    assert!(
        w.asks.iter().any(|(p, _, _)| *p == peer(2)),
        "the struck sender was passed over for the other holder"
    );
    assert_eq!(w.count(PULL_STORE_MISMATCH), 1);
    // A retryable refusal: the chunk is adopted again after a wait.
    let mut w = World::new(1, 400, &[(1, Behavior::Honest, 0)]);
    w.adopt_script.push_back(AdoptOutcome::Refused {
        name: RefusalName::new("try_later"),
        retryable: true,
    });
    w.start();
    w.run();
    assert!(!w.complete());
    w.advance(1_999);
    assert!(!w.complete());
    w.advance(2_000);
    assert!(w.complete());
    assert_eq!(w.adopt_items.len(), 2, "offered twice");
}

/// Catches a parked pull that asks on every input, or one that never asks again
/// without a mark: one ask per mark, and between marks only its backoff.
#[test]
fn a_parked_pull_asks_once_per_mark_and_between_marks_only_on_its_backoff() {
    let mut w = World::new(2, 400, &[(1, Behavior::Honest, 0)]);
    let wait = WaitKind::Other(Arc::from("grant"));
    w.plan = Some(PlanStep::Waiting(wait));
    w.start();
    w.run();
    let base = w.store_asks.iter().filter(|a| **a == "plan").count();
    w.feed(PullIn::StoreChanged);
    w.run();
    assert_eq!(
        w.store_asks.iter().filter(|a| **a == "plan").count(),
        base + 1
    );
    w.feed(PullIn::StoreChanged);
    w.run();
    assert_eq!(
        w.store_asks.iter().filter(|a| **a == "plan").count(),
        base + 2
    );
    // Ticks before the backoff ask nothing.
    w.advance(1_000);
    assert_eq!(
        w.store_asks.iter().filter(|a| **a == "plan").count(),
        base + 2
    );
    // Past it, one ask, and the backoff doubles up to its ceiling.
    let mut asks = base + 2;
    let mut gaps = Vec::new();
    let mut last = w.now;
    for _ in 0..40 {
        w.advance(10_000);
        let n = w.store_asks.iter().filter(|a| **a == "plan").count();
        if n > asks {
            gaps.push(w.now - last);
            last = w.now;
            asks = n;
        }
    }
    assert!(gaps.len() >= 4, "backoff asks happen: {gaps:?}");
    assert!(
        gaps.windows(2).all(|g| g[1] + 10_000 >= g[0]),
        "backoff does not shrink: {gaps:?}"
    );
    assert!(
        *gaps.last().unwrap() <= 300_000 + 10_000,
        "capped: {gaps:?}"
    );
}

/// The host cancels: its wants are cancelled at the holders and the pull is gone.
#[test]
fn a_cancelled_pull_cancels_its_wants_and_is_gone() {
    let mut w = World::new(3, 500, &[(1, Behavior::Silent, 0)]);
    w.start();
    w.run();
    let r = w.row;
    w.feed(PullIn::Cancel { row: r });
    w.run();
    assert_eq!(w.book.pull_count(), 0);
    assert_eq!(w.book.live_tags(), 0);
    assert_eq!(w.cancelled.len(), 3);
    assert!(w.ended().is_empty());
}

/// A plan with a chunk the wire cannot carry ends the pull by name: the plan
/// is the node's own store's, and a parked pull would hold a slot and ask
/// the plan again for as long as the row is wanted (CIRISEdge#1068).
#[test]
fn a_chunk_over_the_wire_limit_ends_the_pull_by_name_and_is_not_asked() {
    let mut book = PullBook::new(PullConfig::default(), 1);
    let r = row(1);
    let mut out = Vec::new();
    book.handle(
        0,
        PullIn::Start {
            row: r,
            room: None,
            origin: Origin::Host,
        },
        &mut out,
    );
    book.handle(
        0,
        PullIn::Plan {
            row: r,
            step: PlanStep::Ready(PlanHead {
                root: bid(1),
                chunks: 1,
                plain_len: 10,
                stored_len: 10,
            }),
        },
        &mut out,
    );
    out.clear();
    book.handle(
        0,
        PullIn::Chunks {
            row: r,
            from_seq: 0,
            entries: vec![ChunkEntry {
                seq: 0,
                id: bid(2),
                stored_len: MAX_BLOB_LEN + 1,
                plain_len: 1,
            }],
        },
        &mut out,
    );
    assert!(out
        .iter()
        .any(|o| matches!(o, PullOut::Count(t) if *t == PULL_CHUNK_OVER_WIRE)));
    // It ends by name and holds no parked slot (CIRISEdge#1068).
    assert!(out.iter().any(|o| matches!(
        o,
        PullOut::Event { ev: PullEvent::Ended(n), .. } if &*n.0 == PULL_END_CHUNK_OVER_WIRE
    )));
    assert!(book.state_of(&r).is_none());
}

/// A pull can wait on the plan and the holders at once (a store that cannot
/// answer either). When the store answers, ONE mark resumes it: the re-ask
/// covers whatever is still missing. Catches a pull parked on two waits that
/// resumes on neither.
#[test]
fn a_pull_waiting_on_both_the_plan_and_the_holders_resumes_on_one_mark() {
    let mut w = World::new(3, 500, &[(1, Behavior::Honest, 0)]);
    let wait = WaitKind::Other(Arc::from("store_unavailable"));
    w.plan = Some(PlanStep::Waiting(wait.clone()));
    w.holders = Holders::Waiting(wait.clone());
    w.start();
    w.run();
    assert_eq!(w.parked(), Some(ParkCause::Waiting(wait)));
    assert!(w.ended().is_empty());
    w.plan = None;
    w.holders = Holders::Peers(vec![peer(1)]);
    w.feed(PullIn::StoreChanged);
    w.run();
    assert!(w.complete());
    w.assert_adopted_exactly_once();
}

/// A holder was sent one want and not the other, which the receive gate holds
/// back. Catches a held want, or the gate's word for a want asked again, that
/// keeps the holder's silence clock from running out, and a holder taken for
/// silent that was sent nothing.
#[test]
fn a_held_want_neither_hides_a_holders_silence_nor_counts_as_it() {
    for sent in [1, 0] {
        let mut w = World::new(2, 500, &[(1, Behavior::Silent, 0)]);
        w.start();
        w.run();
        let tags: Vec<u32> = w.held_wants.iter().map(|(_, e)| e.tag).collect();
        assert_eq!(tags.len(), 2, "both chunks were wanted");
        let (r, held) = (w.row, &tags[sent..]);
        w.feed(PullIn::Held {
            peer: peer(1),
            row: r,
            tags: held,
        });
        // As the wire does before every tick.
        for _ in 0..8 {
            w.now += 5_000;
            w.feed(PullIn::Touch {
                peer: peer(1),
                row: r,
                tags: held,
            });
            // The want it has is asked for again, and passes the gate again.
            w.feed(PullIn::GateOpen {
                peer: peer(1),
                row: r,
                tags: &tags[..sent],
            });
            w.advance(0);
        }
        assert_eq!(w.count(PULL_SILENT_RETIRED), sent, "{sent} sent");
    }
}

/// One chunk has arrived and the want for the other is held at the receive
/// gate, or its holder went quiet. Catches an arrived chunk that is not stored
/// until the other comes: no device could ask this one for it. It is stored
/// when its last byte is in, whatever the other want does.
#[test]
fn an_arrived_chunk_is_stored_while_another_want_is_held_or_quiet() {
    for held in [true, false] {
        let mut w = World::new(2, 500, &[(1, Behavior::Silent, 0)]);
        w.start();
        w.run();
        assert_eq!(w.held_wants.len(), 2, "both chunks were wanted");
        let (_, late) = w.held_wants.pop().unwrap();
        let came = w.held_wants[0].1.blob_id;
        w.release(&peer(1));
        w.run();
        w.behavior.insert(peer(1), Behavior::Silent);
        assert_eq!(w.adopted, vec![came], "stored when its last byte came");
        if held {
            let r = w.row;
            w.feed(PullIn::Held {
                peer: peer(1),
                row: r,
                tags: &[late.tag],
            });
            w.run();
        } else {
            w.advance(PullConfig::default().piece_silence_ms);
        }
        assert_eq!(w.adopted, vec![came], "held: {held}");
    }
}

/// A want is lost on its way and its repeat is lost too, while the holder
/// answers another want of the same pull: the field's phone, which had a
/// receipt for every chunk from two holders and never asked again. Catches a
/// want that is repeated once and then waited on for ever.
#[test]
fn a_want_lost_twice_is_asked_again_though_its_holder_answered_another() {
    let mut w = World::new(2, 600, &[(1, Behavior::Silent, 0)]);
    w.start();
    w.run();
    assert_eq!(w.held_wants.len(), 2, "both chunks were wanted");
    // The first is lost; the second is answered.
    let lost = w.held_wants.remove(0).1.blob_id;
    w.release(&peer(1));
    w.run();
    // The repeat is lost.
    w.behavior.insert(peer(1), Behavior::Silent);
    w.advance(10_000);
    let repeat: Vec<BlobId> = w.held_wants.drain(..).map(|(_, e)| e.blob_id).collect();
    assert_eq!(repeat, vec![lost]);
    w.behavior.insert(peer(1), Behavior::Honest);
    w.advance(20_000);
    assert!(!w.complete(), "not asked at every window");
    w.advance(10_000);
    assert!(w.complete());
    assert_eq!(w.count(PULL_REWANT_SILENCE), 2);
    assert_eq!(w.count(PULL_SILENT_RETIRED), 0);
    w.assert_adopted_exactly_once();
}

/// A holder answers one want and never the other, its link up all night.
/// Catches a repeat at a fixed short interval, which would cost a phone a
/// frame every 30 s for each such chunk and start a slow holder's answer anew
/// each time, and one that stops for good.
#[test]
fn a_want_never_answered_is_repeated_ever_more_rarely() {
    let mut w = World::new(2, 600, &[(1, Behavior::Silent, 0)]);
    w.start();
    w.run();
    w.held_wants.remove(0);
    w.release(&peer(1));
    w.run();
    w.behavior.insert(peer(1), Behavior::Silent);
    let mut at = Vec::new();
    for s in (10..=28_800).step_by(10) {
        let before = w.count(PULL_REWANT_SILENCE);
        w.advance(10_000);
        if w.count(PULL_REWANT_SILENCE) > before {
            at.push(s);
        }
    }
    assert_eq!(at[..7], [10, 40, 100, 220, 460, 760, 1_060]);
    assert_eq!(at.len(), 99, "in eight hours");
    assert_eq!(w.count(PULL_REWANT_SILENCE), 99, "one frame each time");
    w.behavior.insert(peer(1), Behavior::Honest);
    w.advance(300_000);
    assert!(w.complete());
}

/// Three chunks: one arrives, one is held for its holder's receipt, one is
/// asked for and not answered. Catches a pull that gets nothing and says
/// nothing, one told of too early or at every tick, and a wait told as another.
#[test]
fn a_pull_that_gets_nothing_says_what_it_waits_on() {
    let mut w = World::new(3, 500, &[(1, Behavior::Silent, 0)]);
    w.start();
    w.run();
    assert_eq!(w.held_wants.len(), 3, "every chunk was wanted");
    let held = w.held_wants.remove(2).1.tag;
    w.held_wants.remove(1);
    let r = w.row;
    w.feed(PullIn::Held {
        peer: peer(1),
        row: r,
        tags: &[held],
    });
    w.advance(5_000);
    w.release(&peer(1));
    w.run();
    w.behavior.insert(peer(1), Behavior::Silent);
    // The wire says again and again that the held want is held.
    let second = |w: &mut World| {
        w.feed(PullIn::Touch {
            peer: peer(1),
            row: r,
            tags: &[held],
        });
        w.advance(1_000);
    };
    for _ in 0..20 {
        if w.adopted.is_empty() {
            second(&mut w);
        }
    }
    assert_eq!(w.adopted.len(), 1, "the chunk that came is stored");
    for _ in 0..29 {
        second(&mut w);
    }
    assert!(w.stuck.is_empty(), "29 s is too early: {:?}", w.stuck);
    second(&mut w);
    assert_eq!(w.stuck.len(), 1);
    let s = w.stuck[0];
    assert_eq!(s.quiet_ms, 30_000);
    assert_eq!((s.stored, s.unstored, s.store_asks), (1, 0, 0), "{s:?}");
    assert_eq!((s.asked, s.held, s.unasked), (1, 1, 0), "{s:?}");
    assert_eq!((s.holders, s.linked, s.usable), (1, 1, 1), "{s:?}");
    assert_eq!(s.tokens(), vec![PULL_STUCK_ASKED, PULL_STUCK_HELD]);
    second(&mut w);
    assert_eq!(w.count(PULL_STUCK), 1, "told once per 30 s");
}

/// Start the pulls of `rows`, each of which gets its first chunk and waits on
/// the receive gate for the second: held wants retire no holder.
fn with_stuck(rows: std::ops::RangeInclusive<u8>) -> World {
    let mut w = World::new(2, 600, &[(1, Behavior::Honest, 0)]);
    for n in rows {
        w.second_lost.insert(row(n));
        start_owed(&mut w, n);
    }
    w
}

fn start_owed(w: &mut World, n: u8) {
    w.feed(PullIn::Start {
        row: row(n),
        room: None,
        origin: Origin::Owed,
    });
    w.run();
}

/// How long until the pull of `n` is done, a second at a time.
fn done_after(w: &mut World, n: u8, within_s: u64) -> Option<u64> {
    (0..=within_s).find(|s| {
        if *s > 0 {
            w.advance(1_000);
        }
        w.book.state_of(&row(n)).is_none()
    })
}

/// Catches four files nobody delivers that stop every other file
/// (CIRISEdge#1153): each gives its slot up after 30 s to one that waits. A new
/// file goes before all that had a turn for nothing, however many there are.
#[test]
fn files_that_get_nothing_do_not_stop_the_others() {
    for stuck in [4u8, 40] {
        let mut w = with_stuck(1..=stuck);
        for _ in 0..if stuck > 4 { 400 } else { 0 } {
            w.advance(1_000);
        }
        start_owed(&mut w, 100);
        let s = done_after(&mut w, 100, 60).expect("the new file is fetched");
        assert!(s <= 31, "{stuck} stuck: {s} s");
        assert!(w.count(PULL_SLOT_GIVEN_UP) >= 1);
        // They are not lost: once the receipts come, each is fetched.
        w.open_gates();
        for _ in 0..1_200 {
            w.advance(1_000);
        }
        assert_eq!(w.book.pull_count(), 0, "{stuck} stuck: all are fetched");
    }
}

/// Catches a file somebody opens that waits behind files nobody asked for: it
/// starts at once, and so does a second one. A file that waited already and is
/// opened goes at once too.
#[test]
fn a_file_the_host_asks_for_has_a_slot_of_its_own() {
    let mut w = with_stuck(1..=4);
    start_owed(&mut w, 5);
    assert_eq!(w.book.state_of(&row(5)), Some(PullState::Queued));
    for n in [5, 100] {
        w.feed(PullIn::Start {
            row: row(n),
            room: None,
            origin: Origin::Host,
        });
        w.run();
        assert_eq!(w.book.state_of(&row(n)), None, "{n} is fetched at once");
    }
    assert_eq!(w.count(PULL_SLOT_GIVEN_UP), 0);
}

/// Catches a slot given up for nothing: with nobody waiting a quiet pull keeps
/// what it has out, and files that are all stuck trade places at most once per
/// 30 s each.
#[test]
fn a_slot_is_given_up_only_to_a_pull_that_waits() {
    let mut w = with_stuck(1..=4);
    for _ in 0..120 {
        w.advance(1_000);
    }
    assert_eq!(w.count(PULL_SLOT_GIVEN_UP), 0);
    let mut w = with_stuck(1..=8);
    for _ in 0..300 {
        w.advance(1_000);
    }
    let n = w.count(PULL_SLOT_GIVEN_UP);
    assert!((8..=40).contains(&n), "{n} in 300 s of 4 slots");
}

impl World {
    /// Wants for `row` reach `to`: served, or held at the receive gate where
    /// the row's second chunk waits on a receipt.
    fn wanted(&mut self, to: &PeerRef, row: RowId, wants: &[BlobWantEntry]) {
        let lost = self.second_lost.contains(&row);
        for w in wants {
            if lost && w.blob_id == self.id(1) {
                self.gated.push((to.clone(), row, *w));
                self.feed(PullIn::Held {
                    peer: to.clone(),
                    row,
                    tags: &[w.tag],
                });
            } else {
                self.serve(to, w);
            }
        }
    }

    /// The receipts came: every held want goes.
    fn open_gates(&mut self) {
        self.second_lost.clear();
        for (peer, row, w) in std::mem::take(&mut self.gated) {
            self.feed(PullIn::GateOpen {
                peer: peer.clone(),
                row,
                tags: &[w.tag],
            });
            self.serve(&peer, &w);
        }
        self.run();
    }
}

/// The cancels sent to `to`, as tags.
fn cancels_to(w: &World, to: &PeerRef) -> Vec<u32> {
    w.sends
        .iter()
        .filter(|(p, _)| p == to)
        .filter_map(|(_, f)| match f {
            BlobFrame::Cancel { tags } => Some(tags.clone()),
            _ => None,
        })
        .flatten()
        .collect()
}

/// Catches a puller that holds a blob while it arrives: with a run of one
/// byte, every byte goes to the store with the piece that brought it, in
/// order, and the store is told when the last is in. Nothing of a blob stays
/// in the book between pieces.
#[test]
fn the_bytes_of_a_blob_go_to_the_store_as_they_arrive_and_none_stay_in_the_book() {
    let cfg = PullConfig {
        store_run: 1,
        ..PullConfig::default()
    };
    let mut w = World::with(cfg, 5, 2_000, &honest3());
    w.start();
    w.run();
    assert!(w.complete());
    assert_eq!(w.most_buffered, 0, "no byte waited in the book");
    assert_eq!(w.written, 5 * 2_000, "every byte written once");
    assert_eq!(w.begun, w.finished, "every receiver begun was finished");
    assert!(w.aborted.is_empty());
    assert_eq!(w.book.receivers(), 0);
    w.assert_adopted_exactly_once();
}

/// Small pieces are handed to the store a run at a time: a piece on a link
/// without streams is a few hundred bytes, and each hand-on is a call of the
/// store. Catches a hand-on for every piece, a blob held whole until its end,
/// and bytes left in the book when the blob is in: the first and the last
/// bytes go at once, and between them less than a run and a piece waits.
#[test]
fn small_pieces_are_handed_to_the_store_a_run_at_a_time() {
    let cfg = PullConfig {
        store_run: 1_000,
        ..PullConfig::default()
    };
    let (chunks, len) = (2u64, 6_000u64);
    let mut w = World::with(cfg, 2, 6_000, &[(1, Behavior::Honest, 0)]);
    w.piece_len = 300;
    w.start();
    w.run();
    assert!(w.complete());
    assert_eq!(w.written, chunks * len, "every byte written once");
    let pieces = chunks * len / 300;
    // The first piece of each blob, then runs of four pieces (1,200 bytes).
    assert!(
        w.hand_ons <= chunks * (2 + len / 1_000),
        "{} hand-ons for {pieces} pieces",
        w.hand_ons
    );
    assert!(w.hand_ons >= chunks * 2, "not held whole: {}", w.hand_ons);
    assert!(
        w.most_buffered < 1_000 + 300,
        "less than a run and a piece waits: {}",
        w.most_buffered
    );
    assert_eq!(w.book.buffered_bytes(), 0);
    w.assert_adopted_exactly_once();
}

/// A slow sender's bytes do not wait for a run to fill: what came is handed
/// on when the last hand-on was [`STORE_RUN_WAIT_MS`] ago, so the store's
/// receiver hears of them and is not given up as idle.
#[test]
fn a_slow_senders_bytes_do_not_wait_for_a_run_to_fill() {
    let mut w = World::new(1, 3_000, &[(1, Behavior::Honest, 0)]);
    w.piece_len = 300;
    w.piece_gap_ms = STORE_RUN_WAIT_MS;
    w.start();
    w.run();
    assert!(w.complete());
    assert_eq!(w.written, 3_000);
    assert_eq!(w.hand_ons, 3_000 / 300, "each piece went on by itself");
}

/// A piece past a hole is the one thing kept here: it waits for the hole,
/// and goes to the store with it, in order.
#[test]
fn only_the_pieces_past_a_hole_wait_in_the_book() {
    let mut w = World::new(1, 2_000, &[(1, Behavior::Honest, 0)]);
    w.shed_offsets.insert(300);
    w.shed_notes = true;
    w.start();
    w.run();
    assert!(w.complete());
    assert!(w.most_buffered > 0, "what came past the hole was kept");
    assert!(w.most_buffered <= 2_000 - 600, "and only that");
    assert_eq!(w.written, 2_000, "every byte written once, in order");
    assert_eq!(w.book.buffered_bytes(), 0);
    w.assert_adopted_exactly_once();
}

/// The store decides at a blob's begin where it can. Catches a puller that
/// goes on fetching a blob the store already holds: its want is cancelled at
/// the first piece, no byte is written, and the blob counts as held.
#[test]
fn a_blob_the_store_holds_at_its_begin_is_cancelled_and_counts_as_held() {
    let mut w = World::new(1, 3_000, &[(1, Behavior::Honest, 0)]);
    w.begin_script.push_back(AdoptOutcome::AlreadyHeld);
    w.start();
    w.run();
    assert!(w.complete());
    assert_eq!(w.written, 0);
    assert_eq!(w.finished, 0);
    assert_eq!(
        cancels_to(&w, &peer(1)).len(),
        1,
        "the sender is told to stop"
    );
    assert_eq!(w.book.live_tags(), 0);
    assert_eq!(w.book.receivers(), 0);
}

/// A wait at a blob's begin (its row or its manifest is not here yet) is not
/// a refusal: the want is cancelled, nothing is written, and the blob is
/// asked for again when the wait is over.
#[test]
fn a_wait_at_a_blobs_begin_cancels_the_want_and_the_blob_is_asked_for_again() {
    let mut w = World::new(1, 1_000, &[(1, Behavior::Honest, 0)]);
    w.begin_script.push_back(AdoptOutcome::Defer {
        retry_after_ms: 3_000,
    });
    w.start();
    w.run();
    assert!(!w.complete());
    assert!(w.ended().is_empty(), "a wait ends nothing");
    assert_eq!(w.written, 0);
    assert_eq!(w.book.live_tags(), 0, "its want is gone");
    assert_eq!(w.book.receivers(), 0);
    assert_eq!(w.asks.len(), 1);
    w.advance(2_999);
    assert_eq!(w.asks.len(), 1, "not before the wait is over");
    w.advance(1);
    assert!(w.complete());
    assert_eq!(w.asks.len(), 2, "asked again, from its start");
    assert_eq!(w.asks[1].2, 0);
}

/// Catches a receiver left open at the store: a want that goes before its
/// last byte (its pull is cancelled) gives its receiver up, and the store's
/// answer for a receiver the book no longer knows changes nothing.
#[test]
fn a_want_that_goes_before_its_last_byte_gives_its_receiver_up() {
    let mut w = World::new(2, 3_000, &[(1, Behavior::Honest, 0)]);
    w.start();
    // The store's answers, then three pieces of the first want.
    while let Some(o) = w.outq.pop_front() {
        w.dispatch(o);
    }
    for _ in 0..3 {
        let Some(Net::Piece {
            from,
            tag,
            offset,
            total,
            bytes,
        }) = w.net.pop_front()
        else {
            panic!("a piece is on its way");
        };
        w.feed(PullIn::Piece {
            from,
            tag,
            offset,
            total,
            bytes: &bytes,
            stream: false,
        });
        while let Some(o) = w.outq.pop_front() {
            w.dispatch(o);
        }
    }
    assert_eq!(w.receiving.len(), 1, "one blob is being written");
    assert_eq!(w.book.receivers(), 1);
    let open: Vec<u32> = w.receiving.keys().copied().collect();
    let r = w.row;
    w.feed(PullIn::Cancel { row: r });
    w.net.clear();
    w.run();
    assert_eq!(w.aborted, open, "its receiver was given up");
    assert!(w.receiving.is_empty());
    assert_eq!(w.book.receivers(), 0);
    assert_eq!(w.finished, 0);
    // An answer that comes late is counted and changes nothing.
    w.feed(PullIn::Stored {
        recv: open[0],
        outcome: AdoptOutcome::Admitted,
    });
    w.run();
    assert_eq!(w.count(PULL_STALE_VERDICT), 1);
    assert_eq!(w.book.pull_count(), 0);
}

/// Each want writes into a receiver of its own, and a second want for a blob
/// goes on until the store has kept it. Catches a sender of other bytes that
/// costs the honest holder its want: the store refuses the first holder's
/// bytes, that holder is demoted, and the blob lands from the second holder's
/// want as it was, never asked for again.
#[test]
fn a_sender_of_other_bytes_does_not_cost_the_other_holder_its_want() {
    let mut w = World::new(
        1,
        900,
        &[(1, Behavior::Corrupt, 0), (2, Behavior::Honest, 1)],
    );
    w.start();
    w.run();
    assert!(w.complete());
    assert_eq!(w.count(PULL_ENDGAME_DUP), 1, "both were asked at once");
    assert_eq!(w.begun, 2, "a receiver for each want");
    assert_eq!(w.count(PULL_STORE_MISMATCH), 1);
    let to_two: Vec<u32> = w
        .asks
        .iter()
        .filter(|(p, _, _)| *p == peer(2))
        .map(|(_, _, off)| *off)
        .collect();
    assert_eq!(to_two, vec![0], "the honest holder was asked once");
    assert!(cancels_to(&w, &peer(2)).is_empty(), "and never cancelled");
    assert_eq!(w.adopt_items.len(), 2);
    assert_eq!(w.adopt_items[0].from, peer(1));
    assert_ne!(sha(&w.adopt_items[0].bytes), w.adopt_items[0].id);
    assert_eq!(w.adopt_items[1].from, peer(2));
    assert_eq!(w.book.receivers(), 0);
    w.assert_adopted_exactly_once();
}

/// The first of two wants to be kept wins: the other want is cancelled, its
/// receiver given up, and the blob is kept once.
#[test]
fn the_first_want_the_store_keeps_wins_and_the_others_receiver_is_given_up() {
    let mut w = World::new(
        1,
        900,
        &[(1, Behavior::Honest, 0), (2, Behavior::Honest, 1)],
    );
    w.piece_len = 300;
    w.start();
    // Deliver the two holders' pieces in turn, so both receivers are open
    // when the first is finished.
    while let Some(o) = w.outq.pop_front() {
        w.dispatch(o);
    }
    let mut one: VecDeque<Net> = VecDeque::new();
    let mut two: VecDeque<Net> = VecDeque::new();
    for n in std::mem::take(&mut w.net) {
        match &n {
            Net::Piece { from, .. } if *from == peer(1) => one.push_back(n),
            _ => two.push_back(n),
        }
    }
    assert_eq!((one.len(), two.len()), (3, 3), "both were asked");
    while !one.is_empty() || !two.is_empty() {
        for q in [&mut two, &mut one] {
            if let Some(n) = q.pop_front() {
                w.net.push_back(n);
            }
        }
    }
    w.run();
    assert!(w.complete());
    assert_eq!(w.begun, 2);
    assert_eq!(w.finished, 1, "one was finished");
    assert_eq!(w.aborted.len(), 1, "the other given up");
    assert_eq!(w.adopted.len(), 1, "kept once");
    assert_eq!(w.book.receivers(), 0);
    assert_eq!(w.book.live_tags(), 0);
}
