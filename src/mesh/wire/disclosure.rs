//! The disclosure-set fetch (CC 2.6.1.10): a set over the 16 KiB a row may
//! carry inline moves on the bytes plane, on an UNSHAPED link only.
//!
//! The row travels bare in the ordinary `Row` frame. A member that holds the
//! row and wants its set sends `CBDF` (a
//! [`BlobFrame::DiscFetch`](crate::blob::wire::BlobFrame::DiscFetch)) on an
//! unshaped link. The holder asks its store for the set as that peer may read
//! it; a set comes back as `CBDP` pieces, and every other case, a stranger, an
//! unknown row, a set not held, a set erased, comes back as the same `CBDM`.
//!
//! This file is the pure part: the books of what is asked and what is being
//! served, with every bound named. The blob wire task drives it.

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};

use crate::blob::wire::{decode_set, MAX_DISC_SET_LEN};
use crate::mesh::link::LinkHandle;
use crate::store_port::{PeerRef, RowId};

/// A fetch sent on an unshaped link.
pub const TOKEN_FETCH_SENT: &str = "mesh_disclosure_fetch_sent";
/// A fetch answered with a set.
pub const TOKEN_FETCH_SERVED: &str = "mesh_disclosure_fetch_served";
/// A fetch answered with the one refusal.
pub const TOKEN_FETCH_REFUSED: &str = "mesh_disclosure_fetch_refused";
/// A fetch with no unshaped link to send it on: it ends by name and the
/// late-reader re-want retries later, within its bound.
pub const TOKEN_FETCH_NO_BULK_LINK: &str = "mesh_disclosure_fetch_no_bulk_link";
/// A fetch shed at the serving bounds (answered with the one refusal).
pub const TOKEN_FETCH_SHED: &str = "mesh_disclosure_fetch_shed";
/// A fetch we sent that was refused.
pub const TOKEN_FETCH_MISSED: &str = "mesh_disclosure_fetch_missed";
/// A fetch with no answer in time.
pub const TOKEN_FETCH_TIMEOUT: &str = "mesh_disclosure_fetch_timeout";
/// A set whose bytes do not read, or a piece out of order: dropped.
pub const TOKEN_FETCH_BAD: &str = "mesh_disclosure_fetch_bad";
/// A fetch the store could not answer yet (a wait, never a refusal).
pub const TOKEN_FETCH_STORE_WAIT: &str = "mesh_disclosure_fetch_store_wait";
/// A set the store kept.
pub const TOKEN_SET_KEPT: &str = "mesh_disclosure_set_kept";
/// A set whose sender the store cannot judge yet: it waits there, and the
/// sender may be asked again.
pub const TOKEN_SET_WAITS: &str = "mesh_disclosure_set_waits";
/// A set the store refused: never retried from that presenter for that row.
pub const TOKEN_SET_REFUSED: &str = "mesh_disclosure_set_refused";

/// Most fetches one link serves at once.
pub const MAX_SERVING_PER_LINK: usize = 4;
/// Most fetches the node serves at once.
pub const MAX_SERVING: usize = 16;
/// Most fetches the node has out at once.
pub const MAX_PENDING: usize = 16;
/// Most fetches out on one link.
pub const MAX_PENDING_PER_LINK: usize = 4;
/// Most peers one wanted row is fetched from at once.
pub const MAX_FETCH_PEERS: usize = 3;
/// How long a fetch waits for its set, in milliseconds.
pub const FETCH_TIMEOUT_MS: u64 = 60_000;
/// Most (presenter, row) pairs whose refusal is remembered.
pub const REFUSED_FROM_MAX: usize = 4_096;

/// What the serving side does with a fetch that arrived.
#[derive(Debug, PartialEq, Eq)]
pub enum Serve {
    /// Ask the store for the set; the answer comes back through
    /// [`DiscPlane::serve_done`].
    Ask,
    /// Over a bound: answer with the one refusal.
    Shed,
}

/// What a piece did to its fetch.
#[derive(Debug, PartialEq, Eq)]
pub enum Piece {
    /// More to come.
    More,
    /// The whole set arrived and reads: hand it to the store.
    Done {
        /// The peer that sent it.
        peer: PeerRef,
        /// The row.
        row: RowId,
        /// The disclosures.
        set: Vec<Vec<u8>>,
    },
    /// The bytes do not read, or came out of order: the fetch ends.
    Bad {
        /// The peer that sent it.
        peer: PeerRef,
        /// The row.
        row: RowId,
    },
    /// No fetch is waiting under this tag on this link.
    Unknown,
}

struct Pending {
    peer: PeerRef,
    row: RowId,
    deadline_ms: u64,
    total: Option<u32>,
    buf: Vec<u8>,
}

/// The books of one node's disclosure fetches.
#[derive(Default)]
pub struct DiscPlane {
    next_tag: u32,
    pending: HashMap<(LinkHandle, u32), Pending>,
    serving: HashSet<(LinkHandle, u32)>,
    /// (presenter, row) pairs whose set the store refused, oldest first.
    refused: VecDeque<(PeerRef, RowId)>,
    refused_set: BTreeSet<(PeerRef, RowId)>,
}

impl DiscPlane {
    /// A new, empty book.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// A fetch arrived on `link`.
    pub fn on_fetch(&mut self, link: LinkHandle, tag: u32) -> Serve {
        let on_link = self.serving.iter().filter(|(l, _)| *l == link).count();
        if self.serving.contains(&(link, tag))
            || on_link >= MAX_SERVING_PER_LINK
            || self.serving.len() >= MAX_SERVING
        {
            return Serve::Shed;
        }
        self.serving.insert((link, tag));
        Serve::Ask
    }

    /// A fetch this node was serving is finished (sent or refused).
    pub fn serve_done(&mut self, link: LinkHandle, tag: u32) {
        self.serving.remove(&(link, tag));
    }

    /// Whether `peer` was refused a set of `row` before: never asked again.
    #[must_use]
    pub fn was_refused(&self, peer: &PeerRef, row: &RowId) -> bool {
        self.refused_set.contains(&(peer.clone(), *row))
    }

    /// Remember a refusal. Bounded: the oldest is forgotten first.
    pub fn note_refused(&mut self, peer: &PeerRef, row: &RowId) {
        if !self.refused_set.insert((peer.clone(), *row)) {
            return;
        }
        self.refused.push_back((peer.clone(), *row));
        while self.refused.len() > REFUSED_FROM_MAX {
            if let Some(old) = self.refused.pop_front() {
                self.refused_set.remove(&old);
            }
        }
    }

    /// Whether a fetch of `row` is already out to `peer`.
    #[must_use]
    pub fn is_pending(&self, peer: &PeerRef, row: &RowId) -> bool {
        self.pending
            .values()
            .any(|p| p.peer == *peer && p.row == *row)
    }

    /// Start a fetch of `row` from `peer` on `link`. The tag to send, or
    /// `None` when a bound is reached.
    pub fn begin(
        &mut self,
        now_ms: u64,
        link: LinkHandle,
        peer: &PeerRef,
        row: RowId,
    ) -> Option<u32> {
        let on_link = self.pending.keys().filter(|(l, _)| *l == link).count();
        if self.pending.len() >= MAX_PENDING || on_link >= MAX_PENDING_PER_LINK {
            return None;
        }
        let mut tag = self.next_tag;
        while self.pending.contains_key(&(link, tag)) {
            tag = tag.wrapping_add(1);
        }
        self.next_tag = tag.wrapping_add(1);
        self.pending.insert(
            (link, tag),
            Pending {
                peer: peer.clone(),
                row,
                deadline_ms: now_ms.saturating_add(FETCH_TIMEOUT_MS),
                total: None,
                buf: Vec::new(),
            },
        );
        Some(tag)
    }

    /// A piece arrived on `link`.
    pub fn on_piece(
        &mut self,
        now_ms: u64,
        link: LinkHandle,
        tag: u32,
        offset: u32,
        total: u32,
        bytes: &[u8],
    ) -> Piece {
        let Some(p) = self.pending.get_mut(&(link, tag)) else {
            return Piece::Unknown;
        };
        let in_order = usize::try_from(offset).is_ok_and(|o| o == p.buf.len());
        let same_total = p.total.is_none_or(|t| t == total);
        if !in_order || !same_total || total == 0 || total > MAX_DISC_SET_LEN {
            let Some(p) = self.pending.remove(&(link, tag)) else {
                return Piece::Unknown;
            };
            return Piece::Bad {
                peer: p.peer,
                row: p.row,
            };
        }
        p.total = Some(total);
        p.buf.extend_from_slice(bytes);
        // A live fetch is not timed out while pieces arrive.
        p.deadline_ms = now_ms.saturating_add(FETCH_TIMEOUT_MS);
        let have = u32::try_from(p.buf.len()).unwrap_or(u32::MAX);
        if have < total {
            return Piece::More;
        }
        let Some(p) = self.pending.remove(&(link, tag)) else {
            return Piece::Unknown;
        };
        match (have == total).then(|| decode_set(&p.buf)).flatten() {
            Some(set) => Piece::Done {
                peer: p.peer,
                row: p.row,
                set,
            },
            None => Piece::Bad {
                peer: p.peer,
                row: p.row,
            },
        }
    }

    /// The fetch `tag` was refused.
    pub fn on_miss(&mut self, link: LinkHandle, tag: u32) -> Option<(PeerRef, RowId)> {
        self.pending.remove(&(link, tag)).map(|p| (p.peer, p.row))
    }

    /// Fetches with no answer by `now_ms`, removed.
    pub fn expire(&mut self, now_ms: u64) -> Vec<(PeerRef, RowId)> {
        let late: Vec<(LinkHandle, u32)> = self
            .pending
            .iter()
            .filter(|(_, p)| p.deadline_ms <= now_ms)
            .map(|(k, _)| *k)
            .collect();
        late.into_iter()
            .filter_map(|k| self.pending.remove(&k).map(|p| (p.peer, p.row)))
            .collect()
    }

    /// The earliest deadline of a live fetch.
    #[must_use]
    pub fn next_deadline(&self) -> Option<u64> {
        self.pending.values().map(|p| p.deadline_ms).min()
    }

    /// A link closed: its fetches and servings end.
    pub fn link_down(&mut self, link: LinkHandle) -> Vec<(PeerRef, RowId)> {
        self.serving.retain(|(l, _)| *l != link);
        let gone: Vec<(LinkHandle, u32)> = self
            .pending
            .keys()
            .filter(|(l, _)| *l == link)
            .copied()
            .collect();
        gone.into_iter()
            .filter_map(|k| self.pending.remove(&k).map(|p| (p.peer, p.row)))
            .collect()
    }

    /// Fetches out now.
    #[must_use]
    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::many_single_char_names,
    clippy::cast_possible_truncation
)]
mod tests {
    use super::*;
    use crate::blob::wire::encode_set;

    fn peer(n: u8) -> PeerRef {
        PeerRef::new(&format!("urn:p{n}"))
    }

    /// Would catch a serving side with no bound: a link serves four fetches
    /// at once, the node sixteen, and an over-bound fetch is shed (the
    /// refusal), a repeated tag too.
    #[test]
    fn serving_is_bounded_per_link_and_per_node() {
        let mut d = DiscPlane::new();
        let l = LinkHandle(1);
        for tag in 0..MAX_SERVING_PER_LINK as u32 {
            assert_eq!(d.on_fetch(l, tag), Serve::Ask);
        }
        assert_eq!(d.on_fetch(l, 99), Serve::Shed, "per link");
        assert_eq!(d.on_fetch(l, 0), Serve::Shed, "a repeated tag");
        for k in 2..=(MAX_SERVING / MAX_SERVING_PER_LINK) as u64 {
            for tag in 0..MAX_SERVING_PER_LINK as u32 {
                assert_eq!(d.on_fetch(LinkHandle(k), tag), Serve::Ask);
            }
        }
        assert_eq!(d.on_fetch(LinkHandle(77), 0), Serve::Shed, "per node");
        d.serve_done(l, 0);
        assert_eq!(
            d.on_fetch(l, 100),
            Serve::Ask,
            "a finished one frees a slot"
        );
    }

    /// Would catch a set that is not reassembled whole and in order, or that
    /// is handed up unread: pieces make the set; a gap, a changed total, or
    /// bytes that do not read end the fetch as bad.
    #[test]
    fn a_set_is_reassembled_in_order_and_a_bad_one_ends_the_fetch() {
        let set = vec![vec![1u8; 40], vec![2u8; 70]];
        let bytes = encode_set(&set).unwrap();
        let total = u32::try_from(bytes.len()).unwrap();
        let (l, p) = (LinkHandle(1), peer(1));
        let row = RowId([4; 32]);

        let mut d = DiscPlane::new();
        let tag = d.begin(0, l, &p, row).unwrap();
        let (a, b) = bytes.split_at(50);
        assert_eq!(d.on_piece(1, l, tag, 0, total, a), Piece::More);
        assert_eq!(
            d.on_piece(2, l, tag, 50, total, b),
            Piece::Done {
                peer: p.clone(),
                row,
                set: set.clone()
            }
        );
        assert_eq!(d.pending_len(), 0);

        for (offset, total2, what) in [(10, total, "gap"), (50, total + 1, "total moved")] {
            let tag = d.begin(0, l, &p, row).unwrap();
            assert_eq!(d.on_piece(1, l, tag, 0, total, a), Piece::More);
            assert!(
                matches!(d.on_piece(2, l, tag, offset, total2, b), Piece::Bad { .. }),
                "{what}"
            );
        }
        // Whole but not a set.
        let tag = d.begin(0, l, &p, row).unwrap();
        assert!(matches!(
            d.on_piece(1, l, tag, 0, 3, &[0, 1, 2]),
            Piece::Bad { .. }
        ));
        // A piece for nothing.
        assert_eq!(d.on_piece(1, l, 4_000, 0, 10, &[0; 10]), Piece::Unknown);
        // A set over the bound is refused at its first piece.
        let tag = d.begin(0, l, &p, row).unwrap();
        assert!(matches!(
            d.on_piece(1, l, tag, 0, MAX_DISC_SET_LEN + 1, &[0; 8]),
            Piece::Bad { .. }
        ));
    }

    /// Would catch fetches without a bound or a timeout: sixteen out at once
    /// (four per link), one that waits too long is dropped, a piece keeps it
    /// alive, a miss ends it, and a closed link takes its fetches.
    #[test]
    fn fetches_out_are_bounded_time_out_and_end_with_their_link() {
        let mut d = DiscPlane::new();
        let (l, p) = (LinkHandle(1), peer(1));
        let tags: Vec<u32> = (0..MAX_PENDING_PER_LINK)
            .map(|i| d.begin(0, l, &p, RowId([i as u8; 32])).unwrap())
            .collect();
        assert!(d.begin(0, l, &p, RowId([99; 32])).is_none(), "per link");
        assert!(d.is_pending(&p, &RowId([0; 32])));
        assert_eq!(d.next_deadline(), Some(FETCH_TIMEOUT_MS));
        // A piece moves the deadline.
        let set = encode_set(&[vec![5; 9]]).unwrap();
        let total = u32::try_from(set.len()).unwrap();
        assert_eq!(
            d.on_piece(30_000, l, tags[0], 0, total + 1, &set),
            Piece::More
        );
        let late = d.expire(FETCH_TIMEOUT_MS);
        assert_eq!(late.len(), MAX_PENDING_PER_LINK - 1);
        assert!(d.on_miss(l, tags[0]).is_some());
        assert_eq!(d.pending_len(), 0);
        let t = d.begin(0, l, &p, RowId([1; 32])).unwrap();
        assert_eq!(d.link_down(l).len(), 1);
        assert!(d.on_miss(l, t).is_none());
        // The node's bound across links.
        for k in 0..(MAX_PENDING / MAX_PENDING_PER_LINK) as u64 {
            for i in 0..MAX_PENDING_PER_LINK {
                assert!(d
                    .begin(0, LinkHandle(k + 10), &p, RowId([i as u8; 32]))
                    .is_some());
            }
        }
        assert!(d.begin(0, LinkHandle(500), &p, RowId([1; 32])).is_none());
    }

    /// Would catch a refusal that is forgotten or never bounded: a refused
    /// (presenter, row) stays refused, and the memory keeps at most its bound,
    /// oldest out first.
    #[test]
    fn a_refusal_is_remembered_and_the_memory_is_bounded() {
        let mut d = DiscPlane::new();
        let p = peer(1);
        let first = RowId([0; 32]);
        d.note_refused(&p, &first);
        assert!(d.was_refused(&p, &first));
        assert!(!d.was_refused(&peer(2), &first), "per presenter");
        for i in 0..REFUSED_FROM_MAX {
            let mut r = [1u8; 32];
            r[..8].copy_from_slice(&(i as u64).to_be_bytes());
            d.note_refused(&p, &RowId(r));
        }
        assert!(!d.was_refused(&p, &first), "the oldest is forgotten");
        assert_eq!(d.refused.len(), REFUSED_FROM_MAX);
    }
}
