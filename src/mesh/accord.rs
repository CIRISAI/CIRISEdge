//! The accord set on a link's first frames (CIRISEdge#1039, owed item 2).
//!
//! The accord's rows ride the first frames after the handshake of every link,
//! to attributed and unattributed peers alike, so a node outside the root
//! carries them once it has checked the seated holder's signature. Carrying is
//! not obeying: edge only moves the bytes. The STORE decides what the set is,
//! its order (rank 0, bundles and halts, first) and where it is cut to meet
//! the bounds edge hands it; edge derives and reorders nothing. What arrives is
//! applied at the store's door by the replication session.
//!
//! # Contract for the runtime owner
//!
//! 1. After the handshake, on EVERY new link and at BOTH ends (this code does
//!    not know a dialler from a dialled node), ask the store
//!    `accord_set(MAX_ACCORD_STATEMENTS, MAX_ACCORD_BYTES)`, run it through
//!    [`guard_accord`], count `plan.counts`, and send [`accord_first_frames`]
//!    in order, before any `Have`. A peer this end knows by its key is not
//!    handed again what crossed to it on an earlier link ([`AccordShown`]).
//! 2. Then feed `Event::LinkUp` to the link's replication session. It accepts
//!    the peer's accord `Row` frames until the peer's first `Have`, `Want` or
//!    `Miss`, and applies them through the store's door.
//! 3. The `Hello` carries none of this and stays at `MAX_HELLO_STATEMENTS`.
//!
//! `driver::accord_frames_to_send_first` does the asking, guarding and
//! counting of step 1 for a link run by `run_peer`.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;

use sha2::{Digest, Sha256};

use super::frame::{Frame, ObjectId as WireObject, RowId as WireRow, StatementId as WireStmt};
use super::link::LinkHandle;
use crate::store_port::{AccordItem, AccordSet, PeerRef};

/// Most accord statements on a link's first frames.
pub const MAX_ACCORD_STATEMENTS: usize = super::frame::MAX_OBJECT_STATEMENTS;
/// Most statement bytes of the accord set on a link's first frames.
pub const MAX_ACCORD_BYTES: usize = super::frame::MAX_OBJECT_LEN;
/// Count (by amount): items the STORE left out to meet the bounds, as it said.
pub const TOKEN_ACCORD_TRUNCATED: &str = "mesh_accord_truncated";
/// Count (by amount): items the store gave beyond the bounds it was handed.
/// A store fault: edge cut the tail of the store's order.
pub const TOKEN_ACCORD_STORE_OVER_BOUND: &str = "mesh_accord_store_over_bound";
/// Count (by amount): empty statements the store gave; never sent.
pub const TOKEN_ACCORD_STORE_EMPTY: &str = "mesh_accord_store_empty";
/// Count (by amount): rows a bundle cites that the node does not hold.
pub const TOKEN_ACCORD_LACKS: &str = "mesh_accord_lacks";
/// Count (by amount): rows a bundle cites that belong to another node.
pub const TOKEN_ACCORD_CITED_OTHER: &str = "mesh_accord_cited_other";
/// Count: an object (a bundle) was too large for one frame and was not sent.
/// A store fault: an object is never split.
pub const TOKEN_ACCORD_OBJECT_TOO_LARGE: &str = "mesh_accord_object_too_large";
/// Which bundles a node sends in a link's accord set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AccordBundles {
    /// Every bundle the store gives, in its order.
    All,
    /// Only the first bundle in the store's order (the root: the store puts
    /// ancestors first), and no successor. A node on persist 62.10 or older
    /// that is handed a successor stores it beside its root and at its next
    /// start reads the accord root as undecided ("several bundles held and no
    /// reader supplied"), so a successor travels with the host's release, not
    /// on a link. The cited rows still go.
    #[default]
    FirstOnly,
    /// No bundle at all; rows only.
    None,
}

/// Count (by amount): bundles the store gave that this node did not send,
/// by [`AccordBundles`].
pub const TOKEN_ACCORD_BUNDLE_WITHHELD: &str = "mesh_accord_bundle_withheld";

/// Keep the frames [`AccordBundles`] allows: rows always; objects (bundles)
/// all, the first only, or none. Returns how many objects were left out.
#[must_use]
pub fn keep_bundles(frames: Vec<Frame>, mode: AccordBundles) -> (Vec<Frame>, u64) {
    let mut seen = 0usize;
    let mut withheld = 0u64;
    let kept = frames
        .into_iter()
        .filter(|f| {
            if !matches!(f, Frame::Object { .. }) {
                return true;
            }
            seen += 1;
            let keep = match mode {
                AccordBundles::All => true,
                AccordBundles::FirstOnly => seen == 1,
                AccordBundles::None => false,
            };
            if !keep {
                withheld += 1;
            }
            keep
        })
        .collect();
    (kept, withheld)
}

/// Count: the store has no accord read; nothing was sent.
pub const TOKEN_ACCORD_UNAVAILABLE: &str = "mesh_accord_unavailable";

/// Limits of the node-wide accord budget for intake from UNATTRIBUTED links.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccordBudgetConfig {
    /// Not-held accord statements all unattributed sessions together may send
    /// to the store's door per window.
    pub statements_per_window: u32,
    /// Length of a window, in milliseconds.
    pub window_ms: u64,
    /// Accord bytes all unattributed sessions together may hold at once (in
    /// held checks and in buffers of waiting items).
    pub max_buffered_bytes: usize,
}

impl Default for AccordBudgetConfig {
    /// Two full accord sets (128 statements) per 10 s and 4 MiB.
    fn default() -> Self {
        Self {
            statements_per_window: 128,
            window_ms: 10_000,
            max_buffered_bytes: 4 * 1024 * 1024,
        }
    }
}

/// The node-wide budget for accord intake from unattributed links, shared by
/// every such session (`Arc`). A stranger that mints a fresh key per link is
/// limited per link by the 64-statement, 256 KiB window and node-wide by this.
/// A pure bookkeeping type: the clock is passed in, every number is bounded.
///
/// # Worst case with the defaults
///
/// * Door calls (a composite signature check each): at most A = 128 per 10 s
///   node-wide, from every stranger together, re-offers included (every call to
///   the door is charged, not only the first offer), that is 12.8 per second. The honest
///   case costs none: a statement the store already holds never reaches the
///   door (see `mesh_accord_already_held`).
/// * Bytes held by accord intake from strangers, all sessions together: at
///   most 4 MiB (not 512 sessions x 256 KiB = 128 MiB).
/// * Held checks (`id_of`, a hash, then `has`, a lookup; no signature) are not
///   charged: at most 64 per link, so about 25.6 links/s x 64 = 1,638 hash and
///   lookup pairs per second at the node-wide handshake rate. Cheap; bounded.
///
/// An attributed link is not charged here: it has a proven key and its own
/// admission accounting.
#[derive(Debug)]
pub struct AccordBudget {
    cfg: AccordBudgetConfig,
    inner: std::sync::Mutex<BudgetState>,
}

#[derive(Debug, Default)]
struct BudgetState {
    window: u64,
    used: u64,
    bytes: usize,
}

impl AccordBudget {
    /// A budget with nothing spent.
    #[must_use]
    pub fn new(cfg: AccordBudgetConfig) -> Self {
        Self {
            cfg,
            inner: std::sync::Mutex::new(BudgetState::default()),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, BudgetState> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Charge `n` statements that are about to go to the door (a first offer or
    /// a re-offer), in the fixed window of `now_ms`. All or nothing: false means none were charged.
    pub fn try_charge_statements(&self, now_ms: u64, n: usize) -> bool {
        let mut g = self.lock();
        let w = now_ms / self.cfg.window_ms.max(1);
        if g.window != w {
            g.window = w;
            g.used = 0;
        }
        let want = g.used.saturating_add(n as u64);
        if want > u64::from(self.cfg.statements_per_window) {
            return false;
        }
        g.used = want;
        true
    }

    /// Reserve `n` bytes of buffer. False means the node-wide bytes are spent.
    pub fn try_reserve_bytes(&self, n: usize) -> bool {
        let mut g = self.lock();
        if g.bytes.saturating_add(n) > self.cfg.max_buffered_bytes {
            return false;
        }
        g.bytes += n;
        true
    }

    /// Give back `n` reserved bytes.
    pub fn release_bytes(&self, n: usize) {
        let mut g = self.lock();
        g.bytes = g.bytes.saturating_sub(n);
    }

    /// Bytes reserved now.
    #[must_use]
    pub fn bytes_in_use(&self) -> usize {
        self.lock().bytes
    }

    /// Statements charged in the window of `now_ms`.
    #[must_use]
    pub fn statements_in_window(&self, now_ms: u64) -> u64 {
        let g = self.lock();
        if g.window == now_ms / self.cfg.window_ms.max(1) {
            g.used
        } else {
            0
        }
    }
}

/// What rides, and the numbers to count.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccordPlan {
    /// The items to send, in the store's order, unchanged.
    pub items: Vec<AccordItem>,
    /// Statement bytes in `items`.
    pub bytes: usize,
    /// `(token, amount)` pairs to count. Amounts of zero are left out.
    pub counts: Vec<(&'static str, u64)>,
    /// How many items of each opaque `kind` ride, for telemetry only.
    pub kinds: BTreeMap<Arc<str>, u64>,
}

/// Check the store's answer against the bounds as a frame limit. Items go
/// out exactly as given. If the store exceeded the bounds, the tail is cut in
/// the given order and counted as a store fault. An empty statement is never
/// sent. Nothing is derived, reordered or branched on (`rank` and `kind` are
/// the store's).
#[must_use]
pub fn guard_accord(set: AccordSet, max_statements: usize, max_bytes: usize) -> AccordPlan {
    let mut items = Vec::new();
    let mut bytes = 0usize;
    let mut cut = false;
    let mut over = 0u64;
    let mut empty = 0u64;
    for item in set.items {
        if item.bytes.is_empty() {
            empty += 1;
            continue;
        }
        if cut
            || items.len() >= max_statements
            || bytes.saturating_add(item.bytes.len()) > max_bytes
        {
            cut = true;
            over += 1;
            continue;
        }
        bytes += item.bytes.len();
        items.push(item);
    }
    // An object goes whole or not at all: if the cut fell inside one, the part
    // already taken is not sent either.
    if cut {
        if let Some(oid) = items.last().and_then(|i| i.object_id) {
            let before = items.len();
            while items.last().is_some_and(|i| i.object_id == Some(oid)) {
                if let Some(i) = items.pop() {
                    bytes = bytes.saturating_sub(i.bytes.len());
                }
            }
            over += (before - items.len()) as u64;
        }
    }
    let said = if set.truncated {
        (set.not_included_count as u64).max(1)
    } else {
        0
    };
    let mut kinds: BTreeMap<Arc<str>, u64> = BTreeMap::new();
    for i in &items {
        *kinds.entry(Arc::clone(&i.kind)).or_insert(0) += 1;
    }
    let counts = [
        (TOKEN_ACCORD_TRUNCATED, said),
        (TOKEN_ACCORD_STORE_OVER_BOUND, over),
        (TOKEN_ACCORD_STORE_EMPTY, empty),
        (TOKEN_ACCORD_LACKS, set.lacks as u64),
        (TOKEN_ACCORD_CITED_OTHER, set.cited_other as u64),
    ]
    .into_iter()
    .filter(|(_, n)| *n > 0)
    .collect();
    AccordPlan {
        items,
        bytes,
        counts,
        kinds,
    }
}

/// The frames to send first on a new link, in order, with what to count.
/// Consecutive items that share an object id become ONE `Object` frame (a
/// bundle, admitted whole); an item with a row id becomes a `Row` frame. An
/// item with neither (the store gave no id) offers its statement id as its
/// row id. An object is never split: one too large for a frame is not sent
/// and is counted ([`TOKEN_ACCORD_OBJECT_TOO_LARGE`]). The store's order is
/// kept. Direction neutral: the same call at a dialler and at a dialled node.
#[must_use]
pub fn accord_first_frames(plan: &AccordPlan) -> (Vec<Frame>, Vec<(&'static str, u64)>) {
    let mut frames = Vec::new();
    let mut too_large = 0u64;
    let mut i = 0;
    while i < plan.items.len() {
        let item = &plan.items[i];
        if let (None, Some(oid)) = (item.row_id, item.object_id) {
            let mut j = i;
            while j < plan.items.len()
                && plan.items[j].row_id.is_none()
                && plan.items[j].object_id == Some(oid)
            {
                j += 1;
            }
            let group = &plan.items[i..j];
            let frame = Frame::Object {
                object_id: WireObject(oid.0),
                statements: group.iter().map(|g| Arc::clone(&g.bytes)).collect(),
            };
            if frame.encode().is_ok() {
                frames.push(frame);
            } else {
                too_large += 1;
            }
            i = j;
            continue;
        }
        frames.push(Frame::Row {
            row_id: WireRow(item.row_id.map_or(item.statement_id.0, |r| r.0)),
            statement_id: WireStmt(item.statement_id.0),
            statement: Arc::clone(&item.bytes),
        });
        i += 1;
    }
    let counts = if too_large > 0 {
        vec![(TOKEN_ACCORD_OBJECT_TOO_LARGE, too_large)]
    } else {
        Vec::new()
    };
    (frames, counts)
}

/// A set is taken to have crossed when its link is still up this long after
/// it was queued: on the slowest shaped link the set takes half of it, and a
/// dead link ends within seconds.
pub const ACCORD_CROSSED_MS: u64 = 60_000;
/// How long a peer is not handed again what crossed to it. After that it is:
/// a peer that lost its store has it back within hours, whoever stays up.
pub const ACCORD_SHOWN_MS: u64 = 6 * 60 * 60 * 1_000;
/// Most peers remembered. Past it the one handed the set longest ago goes, and
/// is handed it once more.
pub const ACCORD_SHOWN_MAX: usize = 16_384;
/// Count (by amount): frames of the accord set not sent, for they had crossed
/// to this peer on an earlier link (CIRISEdge#1210).
pub const TOKEN_ACCORD_SHOWN: &str = "mesh_accord_already_shown";

/// What an accord frame carries, by content: an object that gains a statement
/// is another object.
fn frame_id(f: &Frame) -> [u8; 32] {
    match f {
        Frame::Row { statement_id, .. } => statement_id.0,
        Frame::Object {
            object_id,
            statements,
        } => {
            let mut h = Sha256::new();
            h.update(object_id.0);
            for s in statements {
                h.update(Sha256::digest(s));
            }
            h.finalize().into()
        }
        _ => [0; 32],
    }
}

#[derive(Debug)]
struct Shown {
    /// Shared by every peer that was handed the same set.
    ids: Arc<BTreeSet<[u8; 32]>>,
    /// Where the newest of them went out, and when.
    link: LinkHandle,
    at_ms: u64,
    /// When the peer was last handed the whole set.
    whole_ms: u64,
}

/// Which peer was handed which accord frames, so a new link to it does not
/// begin with what it has. On a slow line the set took seconds, and what a
/// person had just written waited behind it (CIRISEdge#1210). In memory only:
/// after a start every peer is handed the set once.
#[derive(Debug, Default)]
pub struct AccordShown {
    peers: HashMap<PeerRef, Shown>,
    last: Arc<BTreeSet<[u8; 32]>>,
}

impl AccordShown {
    /// The frames to send `peer` first on the new `link`: `frames` less those
    /// that crossed to it before, and how many those are.
    pub fn to_send(
        &mut self,
        peer: &PeerRef,
        link: LinkHandle,
        frames: Vec<Frame>,
        now_ms: u64,
    ) -> (Vec<Frame>, u64) {
        let ids: BTreeSet<[u8; 32]> = frames.iter().map(frame_id).collect();
        if *self.last != ids {
            self.last = Arc::new(ids);
        }
        let known = self.peers.get(peer).filter(|s| {
            now_ms.saturating_sub(s.at_ms) >= ACCORD_CROSSED_MS
                && now_ms.saturating_sub(s.whole_ms) < ACCORD_SHOWN_MS
        });
        let whole_ms = known.map_or(now_ms, |s| s.whole_ms);
        let before = frames.len();
        let out: Vec<Frame> = match known {
            Some(s) => frames
                .into_iter()
                .filter(|f| !s.ids.contains(&frame_id(f)))
                .collect(),
            None => frames,
        };
        let shown = before - out.len();
        if !out.is_empty() {
            self.make_room(peer);
            self.peers.insert(
                peer.clone(),
                Shown {
                    ids: Arc::clone(&self.last),
                    link,
                    at_ms: now_ms,
                    whole_ms,
                },
            );
        }
        (out, u64::try_from(shown).unwrap_or(u64::MAX))
    }

    /// `link` to `peer` closed. What went out on it too short a time ago is
    /// not taken to have crossed.
    pub fn link_closed(&mut self, peer: &PeerRef, link: LinkHandle, now_ms: u64) {
        let lost = |s: &Shown| s.link == link && now_ms.saturating_sub(s.at_ms) < ACCORD_CROSSED_MS;
        if self.peers.get(peer).is_some_and(lost) {
            self.peers.remove(peer);
        }
    }

    fn make_room(&mut self, peer: &PeerRef) {
        if self.peers.len() < ACCORD_SHOWN_MAX || self.peers.contains_key(peer) {
            return;
        }
        let oldest = self
            .peers
            .iter()
            .min_by_key(|(_, s)| s.at_ms)
            .map(|(p, _)| p.clone());
        if let Some(p) = oldest {
            self.peers.remove(&p);
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::store_port::mem::{IdRule, MemStore};
    use crate::store_port::{RowId, StatementId, StorePort};

    fn row_frame(n: u8) -> Frame {
        Frame::Row {
            row_id: WireRow([n; 32]),
            statement_id: WireStmt([n; 32]),
            statement: Arc::from(vec![n; 3]),
        }
    }

    fn object_frame(parts: &[u8]) -> Frame {
        Frame::Object {
            object_id: WireObject([9; 32]),
            statements: parts.iter().map(|p| Arc::from(vec![*p; 3])).collect(),
        }
    }

    /// Catches a new link that begins with what the peer has had for minutes
    /// (#1210), and a memory that keeps something from it: a new row, a bundle
    /// that gained a statement, another peer's set, the set of a peer that may
    /// have lost its store.
    #[test]
    fn a_peer_is_handed_on_a_new_link_only_what_did_not_cross_before() {
        let (one, two) = (PeerRef(Arc::from("a")), PeerRef(Arc::from("b")));
        let mut shown = AccordShown::default();
        let first = vec![object_frame(&[1]), row_frame(2), row_frame(3)];
        let link = LinkHandle;
        assert_eq!(
            shown.to_send(&one, link(1), first.clone(), 0),
            (first.clone(), 0)
        );
        shown.link_closed(&one, link(1), ACCORD_CROSSED_MS);
        let t = ACCORD_CROSSED_MS + 1;
        assert_eq!(shown.to_send(&one, link(2), first.clone(), t), (vec![], 3));
        assert_eq!(
            shown.to_send(&two, link(3), first.clone(), t),
            (first.clone(), 0)
        );
        // The set grew: only what is new, on this link and after it.
        let grown = vec![
            object_frame(&[1, 4]),
            row_frame(2),
            row_frame(3),
            row_frame(5),
        ];
        let new = vec![object_frame(&[1, 4]), row_frame(5)];
        assert_eq!(shown.to_send(&one, link(4), grown.clone(), t + 1), (new, 2));
        let t = t + 1 + ACCORD_CROSSED_MS;
        assert_eq!(shown.to_send(&one, link(5), grown.clone(), t), (vec![], 4));
        // Six hours after the whole set, not after the last addition.
        let t = ACCORD_SHOWN_MS;
        assert_eq!(shown.to_send(&one, link(6), grown.clone(), t), (grown, 0));
    }

    /// Catches a set that went into a dead link and is taken as had, and a
    /// close of another link that makes it forgotten.
    #[test]
    fn a_set_whose_link_ended_soon_after_is_handed_over_again() {
        let one = PeerRef(Arc::from("a"));
        let mut shown = AccordShown::default();
        let set = vec![row_frame(1), row_frame(2)];
        let link = LinkHandle;
        let whole = (set.clone(), 0);
        assert_eq!(shown.to_send(&one, link(1), set.clone(), 0), whole);
        // A second link while the first may still be a dead one.
        assert_eq!(shown.to_send(&one, link(2), set.clone(), 5_000), whole);
        shown.link_closed(&one, link(1), 6_000);
        shown.link_closed(&one, link(2), 5_000 + ACCORD_CROSSED_MS - 1);
        let t = 10 * ACCORD_CROSSED_MS;
        assert_eq!(shown.to_send(&one, link(3), set.clone(), t), whole);
        shown.link_closed(&one, link(2), t + 1);
        shown.link_closed(&one, link(3), t + ACCORD_CROSSED_MS);
        let later = t + ACCORD_CROSSED_MS;
        assert_eq!(shown.to_send(&one, link(4), set, later), (vec![], 2));
    }

    /// Catches a memory that grows with every peer a server ever saw.
    #[test]
    fn the_peers_remembered_are_bounded_and_the_longest_ago_goes_first() {
        let mut s = AccordShown::default();
        let set = vec![row_frame(1)];
        let peer = |i: usize| PeerRef(Arc::from(format!("p{i}")));
        for i in 0..=ACCORD_SHOWN_MAX {
            s.to_send(&peer(i), LinkHandle(1), set.clone(), i as u64);
        }
        assert_eq!(s.peers.len(), ACCORD_SHOWN_MAX);
        let t = ACCORD_CROSSED_MS + ACCORD_SHOWN_MAX as u64;
        assert_eq!(s.to_send(&peer(1), LinkHandle(2), set.clone(), t).1, 1);
        assert_eq!(s.to_send(&peer(0), LinkHandle(2), set, t).1, 0);
    }

    fn item(n: u8, rank: u8, len: usize) -> AccordItem {
        AccordItem {
            statement_id: StatementId([n; 32]),
            row_id: Some(RowId([n; 32])),
            object_id: None,
            bytes: Arc::from(vec![n; len]),
            rank,
            kind: Arc::from("k"),
        }
    }

    fn set(items: Vec<AccordItem>) -> AccordSet {
        AccordSet {
            items,
            ..AccordSet::default()
        }
    }

    fn ids(p: &AccordPlan) -> Vec<u8> {
        p.items.iter().map(|i| i.statement_id.0[0]).collect()
    }

    /// Catches a guard that reorders what the store ordered.
    #[test]
    fn items_go_out_in_the_stores_order_unchanged() {
        let plan = guard_accord(
            set(vec![item(3, 1, 10), item(1, 0, 10), item(2, 1, 10)]),
            64,
            1 << 20,
        );
        assert_eq!(ids(&plan), vec![3, 1, 2], "no sort, no rank branch");
        assert!(plan.counts.is_empty());
        let (frames, counts) = accord_first_frames(&plan);
        assert!(counts.is_empty());
        assert_eq!(frames.len(), 3);
        assert!(matches!(&frames[0], Frame::Row { statement_id, .. } if statement_id.0[0] == 3));
    }

    /// Catches the store's own truncation (and its lacks) not reaching
    /// telemetry.
    #[test]
    fn the_stores_truncated_flag_count_and_lacks_reach_the_counts() {
        let mut s = set(vec![item(1, 0, 10)]);
        s.truncated = true;
        s.not_included_count = 6;
        s.lacks = 2;
        s.cited_other = 1;
        let plan = guard_accord(s, 64, 1 << 20);
        assert!(plan.counts.contains(&(TOKEN_ACCORD_TRUNCATED, 6)));
        assert!(plan.counts.contains(&(TOKEN_ACCORD_LACKS, 2)));
        assert!(plan.counts.contains(&(TOKEN_ACCORD_CITED_OTHER, 1)));
        assert_eq!(plan.kinds.get("k"), Some(&1));
    }

    /// Catches a store that gave more than the bounds and was believed: the
    /// tail is cut in the given order and counted as a fault, never skipping
    /// past a statement that did not fit.
    #[test]
    fn a_store_answer_over_the_bound_is_cut_in_order_and_counted_as_a_fault() {
        let items: Vec<AccordItem> = (0..70u8).map(|n| item(n, 0, 10)).collect();
        let plan = guard_accord(set(items), 64, 1 << 20);
        assert_eq!(plan.items.len(), 64);
        assert_eq!(ids(&plan)[..3], [0, 1, 2]);
        assert!(plan.counts.contains(&(TOKEN_ACCORD_STORE_OVER_BOUND, 6)));
        let big = vec![
            item(1, 0, 100 * 1024),
            item(2, 0, 100 * 1024),
            item(3, 0, 100 * 1024),
            item(4, 0, 10),
        ];
        let plan = guard_accord(set(big), 64, MAX_ACCORD_BYTES);
        assert_eq!(ids(&plan), vec![1, 2], "the fourth waits behind the third");
        assert!(plan.counts.contains(&(TOKEN_ACCORD_STORE_OVER_BOUND, 2)));
    }

    /// Catches an empty statement being sent (a frame refuses it).
    #[test]
    fn an_empty_statement_is_never_sent_and_is_counted() {
        let plan = guard_accord(set(vec![item(1, 0, 10), item(2, 0, 0)]), 64, 1 << 20);
        assert_eq!(ids(&plan), vec![1]);
        assert!(plan.counts.contains(&(TOKEN_ACCORD_STORE_EMPTY, 1)));
    }

    /// Catches a bundle (no row id) getting a made-up row id other than its
    /// statement id, and a frame that does not encode.
    #[test]
    fn a_bundle_offers_its_statement_id_as_its_row_id_and_the_frames_encode() {
        let mut b = item(5, 0, 10);
        b.row_id = None;
        let plan = guard_accord(set(vec![b]), 64, 1 << 20);
        let (frames, _) = accord_first_frames(&plan);
        let Frame::Row {
            row_id,
            statement_id,
            ..
        } = &frames[0]
        else {
            panic!("not a row")
        };
        assert_eq!(row_id.0, statement_id.0);
        assert!(frames[0].encode().is_ok());
    }

    /// MemStore with 70 held and 3 rank 0 at the end of insertion order
    /// returns those 3 first, and cuts in rank order to the bounds passed.
    #[tokio::test]
    async fn mem_store_returns_rank_0_first_and_cuts_in_rank_order() {
        let m = MemStore::new(IdRule::Sha256);
        let bodies: Vec<Vec<u8>> = (0..70u8).map(|i| vec![b'a', i]).collect();
        let mut rows: Vec<(u8, &[u8])> = bodies[..67].iter().map(|b| (1, b.as_slice())).collect();
        rows.extend(bodies[67..].iter().map(|b| (0, b.as_slice())));
        m.set_accord_items(&rows);
        let got = m.accord_set(64, 1 << 20).await.unwrap();
        assert_eq!(got.items.len(), 64);
        assert!(got.truncated);
        assert_eq!(got.not_included_count, 6);
        assert!(
            got.items[..3].iter().all(|i| i.rank == 0),
            "the 3 rank 0 items first"
        );
        assert_eq!(got.items[0].bytes[1], 67);
        // A store that is not asked for the bound's worth answers whole.
        let all = m.accord_set(100, 1 << 20).await.unwrap();
        assert_eq!(all.items.len(), 70);
        assert!(!all.truncated);
    }

    /// A row with several statements goes whole or not at all: with a
    /// 3-statement rank 0 row and a statement bound of 2 the answer has no
    /// rank 0 item (and no rank 1 item behind it), and says so.
    #[tokio::test]
    async fn a_multi_statement_row_goes_whole_or_not_at_all() {
        let m = MemStore::new(IdRule::RowPrefix(4));
        m.set_accord_items(&[
            (0, b"ROW1 statement one"),
            (0, b"ROW1 statement two"),
            (0, b"ROW1 statement three"),
            (1, b"ROW2 only statement"),
        ]);
        let got = m.accord_set(2, 1 << 20).await.unwrap();
        assert!(got.items.is_empty(), "{:?}", got.items.len());
        assert!(got.truncated);
        assert_eq!(got.not_included_count, 4);
        let all = m.accord_set(3, 1 << 20).await.unwrap();
        assert_eq!(all.items.len(), 3, "the whole row, nothing behind it");
        assert!(all.items.iter().all(|i| i.rank == 0));
        let plan = guard_accord(got, 2, 1 << 20);
        assert!(plan.counts.contains(&(TOKEN_ACCORD_TRUNCATED, 4)));
    }

    fn object_item(n: u8, oid: u8, len: usize) -> AccordItem {
        AccordItem {
            statement_id: StatementId([n; 32]),
            row_id: None,
            object_id: Some(crate::store_port::ObjectId([oid; 32])),
            bytes: Arc::from(vec![n; len]),
            rank: 0,
            kind: Arc::from("bundle"),
        }
    }

    /// Consecutive items that share an object id become ONE Object frame in
    /// the store's order, rows stay Row frames. Property:
    /// AccordReachesAStranger.
    #[test]
    fn consecutive_items_of_one_object_become_one_frame_and_the_order_is_kept() {
        let plan = guard_accord(
            set(vec![
                object_item(1, 9, 10),
                object_item(2, 9, 10),
                object_item(3, 9, 10),
                item(4, 1, 10),
                object_item(5, 8, 10),
            ]),
            64,
            1 << 20,
        );
        let (frames, counts) = accord_first_frames(&plan);
        assert!(counts.is_empty());
        assert_eq!(frames.len(), 3);
        assert!(matches!(&frames[0], Frame::Object { statements, .. } if statements.len() == 3));
        assert!(matches!(&frames[1], Frame::Row { .. }));
        assert!(matches!(&frames[2], Frame::Object { statements, .. } if statements.len() == 1));
        assert!(frames.iter().all(|f| f.encode().is_ok()));
    }

    /// An object over the frame bound is never split and never sent, and is
    /// counted as a fault; the rest of the set still goes.
    #[test]
    fn an_object_over_the_frame_bound_is_not_sent_and_is_counted() {
        let plan = AccordPlan {
            items: vec![
                object_item(1, 9, 100 * 1024),
                object_item(2, 9, 100 * 1024),
                object_item(3, 9, 100 * 1024),
                item(4, 1, 10),
            ],
            bytes: 0,
            counts: Vec::new(),
            kinds: BTreeMap::new(),
        };
        let (frames, counts) = accord_first_frames(&plan);
        assert_eq!(frames.len(), 1, "only the row goes");
        assert!(matches!(&frames[0], Frame::Row { .. }));
        assert_eq!(counts, vec![(TOKEN_ACCORD_OBJECT_TOO_LARGE, 1)]);
    }

    /// A store that cut inside an object never gets half of it sent.
    #[test]
    fn a_cut_inside_an_object_drops_the_part_already_taken() {
        let items = vec![
            item(1, 0, 10),
            object_item(2, 9, 10),
            object_item(3, 9, 10),
            object_item(4, 9, 10),
        ];
        let plan = guard_accord(set(items), 3, 1 << 20);
        assert_eq!(ids(&plan), vec![1], "the object was cut inside: none of it");
        assert!(plan.counts.contains(&(TOKEN_ACCORD_STORE_OVER_BOUND, 3)));
    }
}
