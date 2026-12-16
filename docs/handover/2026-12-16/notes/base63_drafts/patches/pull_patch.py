import sys
P=sys.argv[1]
s=open(P).read()
def rep(a,b,n=1):
    global s
    c=s.count(a)
    assert c==n,(c,a[:90])
    s=s.replace(a,b)

rep('''//! variant `timerstrike`: every timeout a strike).

use''','''//! variant `timerstrike`: every timeout a strike).
//!
//! # A want held at the receive gate moves (CIRISEdge#1153)
//!
//! A want goes out only when this node holds the holder's receipt; until then
//! the wire holds it and tells the book ([`PullIn::Held`]). The holder was
//! sent nothing, so it is neither silent nor struck. Its wants go to another
//! holder at once, and it is asked again only when nobody else can be: it
//! keeps a want then, so its receipt's arrival finds one to send. The holder
//! question is asked again when the store's mark moves and when a manifest is
//! kept (no receipt can be read as the file's before it), and a holder the
//! store lists by its receipt goes before a linked peer it does not.

use''')
rep('''/// The name a pull ends by when its plan''','''/// A running pull asked for its holders again after the store's mark moved.
pub const PULL_HOLDERS_REASKED: &str = "blob_pull_holders_reasked";
/// A want held for the holder's receipt was taken back: another holder can be
/// asked for the chunk.
pub const PULL_HELD_MOVED: &str = "blob_pull_held_want_moved";
/// A holder retired for the pull: no receipt of its came by the deadline.
pub const PULL_RECEIPT_RETIRED: &str = "blob_pull_receipt_retired";
/// The name a pull ends by when its plan''')
rep('''    /// The wire shed a piece of the live want `tag` from `from` (its inbox
''','''    /// The wire holds the wants `tags` to `peer` for `row` back: this node
    /// holds no receipt of the peer for them, so nothing was sent.
    Held {
        /// The holder the wants are for.
        peer: PeerRef,
        /// The row.
        row: RowId,
        /// The wants held.
        tags: &'a [u32],
        /// The gate's word.
        reason: Arc<str>,
    },
    /// The wants `tags` to `peer` for `row` passed the receive gate and went.
    GateOpen {
        /// The holder.
        peer: PeerRef,
        /// The row.
        row: RowId,
        /// The wants sent.
        tags: &'a [u32],
    },
    /// The last [`PullIn::Holders`] answer lists these nodes by the receipts
    /// held, not as linked peers the row's audience allows.
    Receipted {
        /// The row.
        row: RowId,
        /// The nodes listed.
        peers: &'a [PeerRef],
    },
    /// No receipt of `peer` came for `row` by the wire's deadline: the holder
    /// is retired for this pull. The wire sends this only while another holder
    /// is left ([`PullBook::other_holder_left`]).
    ReceiptLate {
        /// The holder.
        peer: PeerRef,
        /// The row.
        row: RowId,
    },
    /// The wire shed a piece of the live want `tag` from `from` (its inbox
''')
rep('''    /// The pull is moving again.
    Resumed,
''','''    /// The pull is moving again.
    Resumed,
    /// A holder's wants are held back until its receipt is held. The pull
    /// goes on with another holder when there is one.
    HolderWaiting {
        /// The holder waited for.
        peer: PeerRef,
        /// The receive gate's word.
        reason: Arc<str>,
    },
''')
rep('''    /// Ask the store `holders_of(row)`.
''','''    /// A holder of `row` held back for its receipt is now listed by it: its
    /// receipt wait is over.
    ReceiptHeld {
        /// The holder.
        peer: PeerRef,
        /// The row.
        row: RowId,
    },
    /// Ask the store `holders_of(row)`.
''')
rep('''    pending_since: Option<u64>,
    listed: bool,
}
''','''    pending_since: Option<u64>,
    listed: bool,
    /// The store listed it by a receipt it holds.
    receipted: bool,
    /// The receive gate held a want to it: asked only when nobody else can be.
    gated: bool,
}
''')
rep('''                            pending_since: None,
                            listed: true,
''','''                            pending_since: None,
                            listed: true,
                            receipted: false,
                            gated: false,
''')
rep('''    awaiting_holders: bool,
    awaiting_has: usize,
    held_chunks''','''    awaiting_holders: bool,
    /// The store's mark moved since the holder question was last asked: its
    /// answer may be older than the mark.
    holders_due: bool,
    holders_asked_ms: u64,
    awaiting_has: usize,
    held_chunks''')
rep('''                awaiting_holders: false,
                awaiting_has: 0,
''','''                awaiting_holders: false,
                holders_due: false,
                holders_asked_ms: 0,
                awaiting_has: 0,
''')
rep('''    rewanted: bool,
    first_piece: bool,
''','''    rewanted: bool,
    first_piece: bool,
    /// The wire holds this want at the receive gate: it was never sent.
    held: bool,
''')
rep('''                first_piece: false,
                ahead: BTreeMap::new(),
''','''                first_piece: false,
                held: false,
                ahead: BTreeMap::new(),
''')
rep('''/// The pull core. See the module docs.
pub struct PullBook {''','''/// A holder that can be asked for a chunk.
struct Eligible {
    peer: PeerRef,
    rank: u8,
    ewma: Option<f64>,
    room: bool,
    receipted: bool,
    gated: bool,
}

/// The pull core. See the module docs.
pub struct PullBook {''')
rep('''    /// When the book next needs a `Tick`.
''','''    /// Whether the want `tag` to `peer` is still live: for `row` and `id`.
    #[must_use]
    pub fn want_live(&self, peer: &PeerRef, tag: u32, row: &RowId, id: &BlobId) -> bool {
        self.tags
            .get(&(peer.clone(), tag))
            .is_some_and(|t| t.row == *row && t.id == *id)
    }

    /// Whether `row`'s pull has a holder besides `peer` to go on with or to
    /// wait for: not demoted, and linked or known by its receipt.
    #[must_use]
    pub fn other_holder_left(&self, row: &RowId, peer: &PeerRef) -> bool {
        self.pulls.get(row).is_some_and(|p| {
            p.holders.iter().any(|(q, h)| {
                q != peer && !h.demoted() && (h.receipted || self.links.contains_key(q))
            })
        })
    }

    /// When the book next needs a `Tick`.
''')
rep('''            PullIn::Cancel { row } => self.cancel(&row, out),
''','''            PullIn::Held {
                peer,
                row,
                tags,
                reason,
            } => self.held(&peer, &row, tags, reason, out),
            PullIn::GateOpen { peer, row, tags } => self.gate_open(&peer, &row, tags),
            PullIn::Receipted { row, peers } => self.receipted(&row, peers, out),
            PullIn::ReceiptLate { peer, row } => {
                out.push(PullOut::Count(PULL_RECEIPT_RETIRED));
                self.demote_soft(&row, &peer, out);
            }
            PullIn::Cancel { row } => self.cancel(&row, out),
''')
rep('''    /// The longest a pull parked on its holder question waits between asks.
''','''    /// The least time between two asks of a running pull's holder question,
    /// however often the store's mark moves.
    pub holder_reask_min_ms: u64,
    /// The longest a pull parked on its holder question waits between asks.
''')
rep('''            holder_rescan_max_ms: 10_000,
''','''            holder_reask_min_ms: 2_000,
            holder_rescan_max_ms: 10_000,
''')
rep('''            for c in p.chunks.values() {
                if c.stage == Stage::Retry {
                    note(c.retry_until);''','''            if let Some(t) = self.holders_due_at(row, p) {
                note(t);
            }
            for c in p.chunks.values() {
                if c.stage == Stage::Retry {
                    note(c.retry_until);''')
rep('''        // Chunks whose adopt retry is due go back''','''        self.reask_holders(out);
        // Chunks whose adopt retry is due go back''')
# asking holders: one door
rep('''        if !p.holders_known && !p.awaiting_holders {
            p.awaiting_holders = true;
            out.push(PullOut::AskHolders(*row));
        }
''','''        if !p.holders_known && !p.awaiting_holders {
            self.ask_holders(row, out);
        }
''',2)
rep('''    /// Park `row` on a wait. Never a failure.
''','''    /// Ask who holds `row`. With the question out already, its answer may be
    /// older than what made this ask: that is noted as a mark's move is.
    fn ask_holders(&mut self, row: &RowId, out: &mut Vec<PullOut>) {
        let now = self.now;
        let Some(p) = self.pulls.get_mut(row) else {
            return;
        };
        if p.awaiting_holders {
            p.holders_due = true;
            return;
        }
        p.awaiting_holders = true;
        p.holders_due = false;
        p.holders_asked_ms = now;
        out.push(PullOut::AskHolders(*row));
    }

    /// Park `row` on a wait. Never a failure.
''')
# cancels only for wants that were sent
rep('''        for (peer, tag) in keys {
            self.release_tag(&peer, tag);
            cancels.entry(peer).or_default().push(tag);
        }
        if notify {''','''        for (peer, tag) in keys {
            if self.release_tag(&peer, tag).is_some_and(|t| !t.held) {
                cancels.entry(peer).or_default().push(tag);
            }
        }
        if notify {''')
rep('''        let keys: Vec<u32> = self
            .tags
            .iter()
            .filter(|((p, _), t)| p == peer && t.row == *row)
            .map(|((_, tag), _)| *tag)
            .collect();
        for t in &keys {
            self.release_tag(peer, *t);
        }
''','''        let mut keys: Vec<u32> = self
            .tags
            .iter()
            .filter(|((p, _), t)| p == peer && t.row == *row)
            .map(|((_, tag), _)| *tag)
            .collect();
        // A want held at the receive gate was never sent: nothing to cancel.
        keys.retain(|t| self.release_tag(peer, *t).is_some_and(|t| !t.held));
''')
rep('''        for (peer, tg) in others {
            self.release_tag(&peer, tg);
            cancels.entry(peer).or_default().push(tg);
        }
''','''        for (peer, tg) in others {
            if self.release_tag(&peer, tg).is_some_and(|t| !t.held) {
                cancels.entry(peer).or_default().push(tg);
            }
        }
''')
rep('''                if p.holders.is_empty() {
                    p.holders_known = true;
                    self.park(&row, ParkCause::Waiting(kind), ParkAsk::Holders, None, out);
                }
            }
        }
    }
''','''                if p.holders.is_empty() {
                    p.holders_known = true;
                    self.park(&row, ParkCause::Waiting(kind), ParkAsk::Holders, None, out);
                }
            }
        }
    }

    /// The store lists `peers` by the receipts it holds. One held back at the
    /// receive gate before that is asked again (once: what it lacks after it
    /// holds it back again).
    fn receipted(&mut self, row: &RowId, peers: &[PeerRef], out: &mut Vec<PullOut>) {
        let Some(p) = self.pulls.get_mut(row) else {
            return;
        };
        for peer in peers {
            let Some(h) = p.holders.get_mut(peer) else {
                continue;
            };
            if std::mem::replace(&mut h.receipted, true) {
                continue;
            }
            if std::mem::take(&mut h.gated) {
                out.push(PullOut::ReceiptHeld {
                    peer: peer.clone(),
                    row: *row,
                });
            }
        }
    }
''')
# window
rep('''    /// The pieces still owed on every live want, node-wide: each want's
    /// remaining bytes over its link's piece size.
    fn owed_pieces(&self) -> usize {
        self.tags
            .iter()
''','''    /// The pieces still owed on every live want, node-wide: each want's
    /// remaining bytes over its link's piece size. A want held at the receive
    /// gate was never sent and owes none; it is counted only `with_held`.
    fn owed_pieces(&self, with_held: bool) -> usize {
        self.tags
            .iter()
            .filter(|(_, t)| with_held || !t.held)
''')
rep('''    /// Whether a new want of `len` bytes to `peer` fits the window. One want
    /// is always allowed.
    fn window_allows(&self, peer: &PeerRef, len: u32) -> bool {
        let owed = self.owed_pieces();
''','''    /// Whether a new want of `len` bytes to `peer` fits the window. One want
    /// is always allowed. A want that will itself be held counts the held
    /// ones: they may all go at once when the receipts come.
    fn window_allows(&self, row: &RowId, peer: &PeerRef, len: u32) -> bool {
        let gated = self
            .pulls
            .get(row)
            .and_then(|p| p.holders.get(peer))
            .is_some_and(|h| h.gated);
        let owed = self.owed_pieces(gated);
''')
rep('if !self.window_allows(&peer, len) {','if !self.window_allows(row, &peer, len) {',2)
rep('.filter(|o| self.window_allows(o, len))','.filter(|o| self.window_allows(&row, o, len))')
# eligible / pick
rep('''    fn eligible_holders(&self, row: &RowId, seq: u32) -> Vec<(PeerRef, u8, Option<f64>, bool)> {''','''    fn eligible_holders(&self, row: &RowId, seq: u32) -> Vec<Eligible> {''')
rep('''                (peer.clone(), l.facts.path_rank, h.ewma, room)
''','''                Eligible {
                    peer: peer.clone(),
                    rank: l.facts.path_rank,
                    ewma: h.ewma,
                    room,
                    receipted: h.receipted,
                    gated: h.gated,
                }
''')
a=s.index('    /// The old ranking: only the best path rank')
b=s.index('        if cands.is_empty() {\n            return None;',a)
s=s[:a]+'''    /// A holder whose receipt is held goes before one without; then the old
    /// ranking: only the best path rank among holders still eligible for this
    /// chunk (a busy direct holder is waited for, never spilled past), then
    /// untimed holders, then the lowest round-trip average; ties go to the
    /// seeded draw. A holder held back at the receive gate is taken only
    /// `or_gated`, and only when no other is eligible.
    fn pick_holder(&mut self, row: &RowId, seq: u32, or_gated: bool) -> Option<PeerRef> {
        let mut eligible = self.eligible_holders(row, seq);
        if eligible.iter().any(|e| !e.gated) || !or_gated {
            eligible.retain(|e| !e.gated);
        }
        let best = eligible.iter().map(|e| (!e.receipted, e.rank)).min()?;
        let mut cands: Vec<&Eligible> = eligible
            .iter()
            .filter(|e| (!e.receipted, e.rank) == best && e.room)
            .collect();
'''+s[b:]
rep('cands.sort_by(|a, b| match (a.2, b.2) {','cands.sort_by(|a, b| match (a.ewma, b.ewma) {')
rep('.take_while(|c| match (c.2, first.2) {','.take_while(|c| match (c.ewma, first.ewma) {')
rep('Some(cands[pick].0.clone())','Some(cands[pick].peer.clone())')
rep('''            let Some(peer) = self.pick_holder(row, seq) else {
                break;''','''            let Some(peer) = self.pick_holder(row, seq, true) else {
                break;''')
rep('''            let Some(peer) = self.pick_holder(row, seq) else {
                continue;''','''            let Some(peer) = self.pick_holder(row, seq, false) else {
                continue;''')
rep('''                .pick_holder(&row, seq)
''','''                .pick_holder(&row, seq, false)
''')
rep('''    fn alloc_tag(&mut self''','''    /// Take back every held want of `row` whose chunk another holder can be
    /// asked for, or already is: the chunk is wanted there next. Nothing was
    /// sent, so nothing is cancelled.
    fn move_held(&mut self, row: &RowId, out: &mut Vec<PullOut>) {
        let mut held: Vec<(PeerRef, u32, u32)> = self
            .tags
            .iter()
            .filter(|(_, t)| t.held && t.row == *row)
            .map(|((p, tag), t)| (p.clone(), *tag, t.seq))
            .collect();
        held.sort();
        for (peer, tag, seq) in held {
            let wanted = self
                .pulls
                .get(row)
                .and_then(|p| p.chunks.get(&seq))
                .is_some_and(|c| c.wants.iter().any(|(q, _)| *q != peer));
            if wanted || self.eligible_holders(row, seq).iter().any(|e| !e.gated) {
                out.push(PullOut::Count(PULL_HELD_MOVED));
                self.release_tag(&peer, tag);
            }
        }
    }

    fn alloc_tag(&mut self''')
rep('''        self.want_more(row, out);
        self.adopt_ready(row, out);''','''        self.move_held(row, out);
        self.want_more(row, out);
        self.adopt_ready(row, out);''')
rep('''                out.push(PullOut::AskPlan(*row));
            }
            return;
        }
        // With no plan yet''','''                out.push(PullOut::AskPlan(*row));
                // Only now can the store read a receipt as this file's: what
                // it answered before was the linked peers.
                self.ask_holders(row, out);
            }
            return;
        }
        // With no plan yet''')
rep('''        if need_holders && !p.awaiting_holders {
            p.awaiting_holders = true;
            out.push(PullOut::AskHolders(*row));
        }
    }

    /// The store's mark moved: every parked pull asks its parking question
    /// once. Between marks a parked pull asks nothing but its backoff.
''','''        if need_holders {
            self.ask_holders(row, out);
        }
    }

    /// The store's mark moved: every parked pull asks its parking question
    /// once. Between marks a parked pull asks nothing but its backoff.
    ///
    /// What moved may be a receipt, so a running pull with no holder the store
    /// lists by one asks for its holders again ([`Self::reask_holders`]).
''')
rep('''                k.retry_at = now + k.backoff;
            }
        }
    }

    fn touch(''','''                k.retry_at = now + k.backoff;
            }
        }
        // A running pull notes it, and [`Self::reask_holders`] asks when its
        // interval is up: a mark moves on every admitted row.
        for p in self.pulls.values_mut() {
            p.holders_due |= matches!(p.state, PState::Active);
        }
        self.reask_holders(out);
    }

    /// Whether `p` lacks a linked holder the store lists by its receipt.
    fn lacks_holder(&self, p: &Pull) -> bool {
        !p.holders.iter().any(|(q, h)| {
            h.receipted && !h.gated && !h.demoted() && self.links.contains_key(q)
        })
    }

    /// Whether every want `row` has out is held back at the receive gate.
    /// The other holders missed what it wants, or are retired: it is as stuck
    /// as a pull parked on its holder question, and is asked about as one.
    fn stalled(&self, row: &RowId) -> bool {
        let mut out = self.tags.values().filter(|t| t.row == *row).peekable();
        out.peek().is_some() && out.all(|t| t.held)
    }

    /// When a running pull's holders may be asked for again: after a mark
    /// while it has no holder with a receipt, and now and then while it is
    /// stalled. `None`: not at all, or the question is out.
    fn holders_due_at(&self, row: &RowId, p: &Pull) -> Option<u64> {
        if p.awaiting_holders || !matches!(p.state, PState::Active) {
            return None;
        }
        let stalled = self.stalled(row);
        let wait = if p.holders_due && (stalled || self.lacks_holder(p)) {
            self.cfg.holder_reask_min_ms
        } else if stalled {
            self.cfg.holder_rescan_max_ms
        } else {
            return None;
        };
        Some(p.holders_asked_ms + wait)
    }

    /// Ask who holds each running pull's file again, where a mark moved since
    /// and the interval is up. However many rows the store admits, a pull
    /// asks once per interval, and not at all while it has a holder with a
    /// receipt.
    fn reask_holders(&mut self, out: &mut Vec<PullOut>) {
        let now = self.now;
        let rows: Vec<RowId> = self
            .pulls
            .iter()
            .filter(|(r, p)| self.holders_due_at(r, p).is_some_and(|at| at <= now))
            .map(|(r, _)| *r)
            .collect();
        for row in rows {
            // A stalled pull forgives the holders that can be asked what they
            // missed, as a parked one does: "not yet" is not "never".
            if self.stalled(&row) {
                if let Some(p) = self.pulls.get_mut(&row) {
                    for h in p.holders.values_mut().filter(|h| !h.gated) {
                        h.soft = false;
                        h.missed.clear();
                    }
                }
            }
            out.push(PullOut::Count(PULL_HOLDERS_REASKED));
            self.ask_holders(&row, out);
        }
    }

    /// The receive gate holds `tags` to `peer` back for its receipt: not
    /// silence, and no mark against the holder. [`Self::move_held`] takes them
    /// back when another holder can be asked.
    fn held(
        &mut self,
        peer: &PeerRef,
        row: &RowId,
        tags: &[u32],
        reason: Arc<str>,
        out: &mut Vec<PullOut>,
    ) {
        for tag in tags {
            if let Some(t) = self.tags.get_mut(&(peer.clone(), *tag)) {
                t.held |= t.row == *row;
            }
        }
        self.touch(peer, row);
        let Some(h) = self
            .pulls
            .get_mut(row)
            .and_then(|p| p.holders.get_mut(peer))
        else {
            return;
        };
        if !std::mem::replace(&mut h.gated, true) {
            let peer = peer.clone();
            Self::event(*row, PullEvent::HolderWaiting { peer, reason }, out);
        }
    }

    /// `tags` to `peer` passed the receive gate and went: their clocks start.
    fn gate_open(&mut self, peer: &PeerRef, row: &RowId, tags: &[u32]) {
        for tag in tags {
            if let Some(t) = self.tags.get_mut(&(peer.clone(), *tag)) {
                t.held = false;
            }
        }
        self.touch(peer, row);
        if let Some(h) = self
            .pulls
            .get_mut(row)
            .and_then(|p| p.holders.get_mut(peer))
        {
            h.gated = false;
        }
    }

    fn touch(''')
i=s.index('    pub fn poll_timeout');j=s.index('        for p in self.pulls.values() {',i)
s=s[:j]+s[j:].replace('        for p in self.pulls.values() {','        for (row, p) in &self.pulls {',1)
open(P,'w').write(s)
