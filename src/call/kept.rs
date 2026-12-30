//! Keeping an own stream of a call: the stream's log, and what the call hands
//! its keeper.
//!
//! A call is live and nothing of it is held past forwarding. A member may
//! keep its **own** streams, and nobody else's. A kept stream is its sealed
//! units as they went out, bit for bit, under the keys they were sealed with:
//! nothing is sealed again for the store.
//!
//! # The log
//!
//! A stream is its own log (CC 5.3.3.8). The rules this module follows are the
//! owner's rulings on the points the Constitution left open; they are computed
//! here and nowhere else, so that a change to them is a change to this file:
//!
//! 1. **Position.** The log runs over the stream's epochs in order, and inside
//!    an epoch by the unit's number. A unit's position is the count of units
//!    sealed in every earlier epoch plus its number. Every sealed unit is a
//!    leaf, sent or not.
//! 2. **Leaf.** [`leaf`]: the SHA-256 of the whole unit as sent (header, inner
//!    ciphertext, trailer).
//! 3. **Root.** RFC 6962 over the leaves: a leaf is hashed under `0x00`, an
//!    inner node under `0x01`.
//! 4. **End of an epoch.** No unit marks it. The head signed at the change
//!    names the epoch that ended, and its size is where the next begins.
//!
//! [`Log`] holds the roots of the perfect subtrees that cover the leaves so
//! far, at most 64 hashes, so the call keeps a stream's log without keeping
//! its leaves. Every own stream has one from its first unit, kept or not:
//! keeping can then be turned on in the middle of a stream, and the heads
//! signed after that still cover the stream from its start. A stream kept from
//! position `from` keeps those subtree roots of its first `from` leaves beside
//! its units ([`Kept::Span`]), and a reader makes each head's root from them
//! and the units it holds ([`Log::resume`]).
//!
//! # What the keeper is handed
//!
//! [`Kept`], in the order the call produced it. The call never waits for the
//! keeper: an item the keeper cannot take ends the keeping of that stream at
//! the last unit it held.

use std::sync::Arc;

use sha2::{Digest, Sha256};

use super::types::StreamId;

/// A head is due once this many units were sealed since the last.
pub const HEAD_EVERY_UNITS: u64 = 1024;
/// A head is due once this long passed since the last and a unit was sealed.
pub const HEAD_EVERY_MS: u64 = 30_000;

/// The room forbids keeping.
pub const KEEPING_FORBIDDEN: &str = "call_keeping_forbidden";
/// This node has nowhere to keep a stream.
pub const KEEPING_NO_STORE: &str = "call_keeping_no_store";
/// The keeper did not take an item in time: it fell behind.
pub const KEEPING_FELL_BEHIND: &str = "call_keeping_fell_behind";
/// The key of the epoch is not held, so it cannot be kept for the store.
pub const KEEPING_NO_KEY: &str = "call_keeping_key_not_held";
/// This node could not read what the room says of keeping, so it keeps
/// nothing.
pub const KEEPING_ROOM_UNREAD: &str = "call_keeping_room_unread";

/// What a room says of keeping the streams of its calls. A room may forbid it
/// and never require it; a room that says nothing allows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RoomKeeping {
    /// A member may keep its own streams.
    #[default]
    Allowed,
    /// Nobody keeps a stream of this room's calls.
    Forbidden,
    /// This node could not read what the room says. It keeps nothing until
    /// it can: a room that forbids is not to be passed over for want of an
    /// answer.
    Unread,
}

impl RoomKeeping {
    /// Why a stream of this room is not kept, as a stable token; `None`
    /// where the room allows it.
    #[must_use]
    pub const fn refusal(self) -> Option<&'static str> {
        match self {
            Self::Allowed => None,
            Self::Forbidden => Some(KEEPING_FORBIDDEN),
            Self::Unread => Some(KEEPING_ROOM_UNREAD),
        }
    }
}

/// The leaf of one sealed unit: the SHA-256 of the whole unit as sent.
#[must_use]
pub fn leaf(unit: &[u8]) -> [u8; 32] {
    Sha256::digest(unit).into()
}

fn leaf_node(leaf: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([0x00]);
    h.update(leaf);
    h.finalize().into()
}

fn inner_node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([0x01]);
    h.update(left);
    h.update(right);
    h.finalize().into()
}

/// A stream's log, as far as it has come: its size and the roots of the
/// perfect subtrees that cover it, the largest first.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Log {
    size: u64,
    peaks: Vec<[u8; 32]>,
}

impl Log {
    /// The log of a stream with no unit yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The log of `size` leaves whose subtree roots are `peaks`, the largest
    /// first. `None` where their count is not the one `size` has.
    #[must_use]
    pub fn resume(size: u64, peaks: Vec<[u8; 32]>) -> Option<Self> {
        (u32::try_from(peaks.len()) == Ok(size.count_ones())).then_some(Self { size, peaks })
    }

    /// How many leaves it has: the position the next unit takes.
    #[must_use]
    pub fn size(&self) -> u64 {
        self.size
    }

    /// The subtree roots, the largest first.
    #[must_use]
    pub fn peaks(&self) -> &[[u8; 32]] {
        &self.peaks
    }

    /// Add the next leaf.
    pub fn push(&mut self, leaf: &[u8; 32]) {
        let mut node = leaf_node(leaf);
        let mut n = self.size;
        while n & 1 == 1 {
            let Some(left) = self.peaks.pop() else { break };
            node = inner_node(&left, &node);
            n >>= 1;
        }
        self.peaks.push(node);
        self.size = self.size.saturating_add(1);
    }

    /// The root over every leaf so far. `None` for an empty log: a head covers
    /// at least one unit.
    #[must_use]
    pub fn root(&self) -> Option<[u8; 32]> {
        let mut smallest_first = self.peaks.iter().rev();
        let mut root = *smallest_first.next()?;
        for peak in smallest_first {
            root = inner_node(peak, &root);
        }
        Some(root)
    }
}

/// What the call hands its keeper about one own stream, in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kept {
    /// Keeping begins at position `from`. `peaks` are the subtree roots of the
    /// log's first `from` leaves, none where `from` is 0.
    Span {
        /// The stream.
        stream: StreamId,
        /// The position of the first unit that is kept.
        from: u64,
        /// The log before it.
        peaks: Vec<[u8; 32]>,
    },
    /// An epoch of the stream whose units are kept. It comes before the first
    /// of them. The driver adds the epoch's key for the keeper.
    Epoch {
        /// The stream.
        stream: StreamId,
        /// The epoch.
        epoch: u64,
        /// The position of the epoch's unit 0.
        first: u64,
        /// The signed binding of the stream in this epoch, as it went out.
        binding: Vec<u8>,
    },
    /// One sealed unit.
    Unit {
        /// The stream.
        stream: StreamId,
        /// The epoch it is sealed at.
        epoch: u64,
        /// Its number in the epoch.
        seq: u64,
        /// Its position in the log.
        at: u64,
        /// The unit as sent.
        bytes: Arc<[u8]>,
    },
    /// A head is due over the first `tree_size` leaves.
    Head {
        /// The stream.
        stream: StreamId,
        /// The epoch of the last unit it covers.
        epoch: u64,
        /// How many leaves it covers.
        tree_size: u64,
        /// The root over them.
        root: [u8; 32],
        /// The stream ended here.
        sealed: bool,
    },
    /// Keeping stops at position `at` and the stream goes on.
    Off {
        /// The stream.
        stream: StreamId,
        /// The position of the first unit that is not kept.
        at: u64,
    },
}

impl Kept {
    /// The stream it is about.
    #[must_use]
    pub fn stream(&self) -> StreamId {
        match self {
            Self::Span { stream, .. }
            | Self::Epoch { stream, .. }
            | Self::Unit { stream, .. }
            | Self::Head { stream, .. }
            | Self::Off { stream, .. } => *stream,
        }
    }

    /// How many units of the stream came before it.
    #[must_use]
    pub fn at(&self) -> u64 {
        match self {
            Self::Span { from: at, .. } | Self::Unit { at, .. } | Self::Off { at, .. } => *at,
            Self::Epoch { first, .. } => *first,
            Self::Head { tree_size, .. } => *tree_size,
        }
    }
}

/// The keeping of one own stream, as the call core holds it.
#[derive(Debug, Default)]
pub(super) struct Keeping {
    /// Every unit of the stream is a leaf of the log: the node had a keeper
    /// when the stream began. A node with nowhere to keep hashes nothing,
    /// and a stream that began so is not kept later, because its first
    /// units are in no log.
    pub logged: bool,
    /// The stream's log, from its first unit.
    pub log: Log,
    /// Units go to the keeper.
    pub on: bool,
    /// The position of the current epoch's unit 0.
    pub epoch_first: u64,
    /// The epoch of the last unit in the log: the one a head names.
    pub last_epoch: u64,
    /// The size the last head covered.
    pub head_at: u64,
    /// When the last head was due.
    pub head_ms: u64,
}

impl Keeping {
    /// The head over the log as it is, if one is due: always for the head that
    /// seals, else only where a unit was sealed since the last.
    pub fn head(&mut self, stream: StreamId, now_ms: u64, sealed: bool) -> Option<Kept> {
        let tree_size = self.log.size();
        if !sealed && tree_size <= self.head_at {
            return None;
        }
        let root = self.log.root()?;
        self.head_at = tree_size;
        self.head_ms = now_ms;
        Some(Kept::Head {
            stream,
            epoch: self.last_epoch,
            tree_size,
            root,
            sealed,
        })
    }

    /// A head is due by count or by time.
    pub fn head_due(&self, now_ms: u64) -> bool {
        let since = self.log.size().saturating_sub(self.head_at);
        since >= HEAD_EVERY_UNITS
            || (since > 0 && now_ms.saturating_sub(self.head_ms) >= HEAD_EVERY_MS)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use ciris_verify_core::edition2::receipt::tree_root;

    use super::*;

    fn leaves(n: usize) -> Vec<[u8; 32]> {
        (0..n)
            .map(|i| leaf(format!("unit {i}").as_bytes()))
            .collect()
    }

    /// The verifier's RFC 9162 root over the same leaves: another
    /// implementation, written for receipts. It takes leaf hashes, so the
    /// `0x00` prefix is written out here.
    fn theirs(leaves: &[[u8; 32]]) -> [u8; 32] {
        let hashes: Vec<[u8; 32]> = leaves
            .iter()
            .map(|l| {
                let mut h = Sha256::new();
                h.update([0x00]);
                h.update(l);
                h.finalize().into()
            })
            .collect();
        tree_root(&hashes)
    }

    /// Roots computed in Python from the rule's own words, apart from both
    /// Rust implementations: unit `i` is the text `unit i`.
    #[test]
    fn the_root_has_its_known_answers() {
        let known = [
            (
                1,
                "eea9f108cd412680d5ad0ab7440739d03224ca42f8d233e1557db06fa0ff4a59",
            ),
            (
                2,
                "28407bfdb87fef97f9bbc6cdc653318689580459b0db18e5d420dd5e3096d20e",
            ),
            (
                3,
                "12029249cc4a21ab72c12a419e1852af87a12387b2e40c68cb0472dbfcf6880e",
            ),
            (
                7,
                "2b582f5b65b86056b71af644f54bc35d0ce0b25bee934243f10fc91c3a04d053",
            ),
            (
                8,
                "8ba41b59e9812cafc7899eec25e207693061f7ebb1d5632a8efbdcc23c82a771",
            ),
            (
                13,
                "afaf22ce9baab7c1db7954a63d882c25488aaaba44b11f81cbb3438478aa0618",
            ),
        ];
        for (n, root) in known {
            let mut log = Log::new();
            for l in leaves(n) {
                log.push(&l);
            }
            assert_eq!(hex::encode(log.root().unwrap()), root, "size {n}");
        }
    }

    #[test]
    fn the_leaf_is_the_sha256_of_the_unit_as_sent() {
        // SHA-256("abc"), FIPS 180-4.
        assert_eq!(
            hex::encode(leaf(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn the_root_is_rfc_6962s_at_every_size() {
        let all = leaves(300);
        let mut log = Log::new();
        assert_eq!(log.root(), None, "no head over nothing");
        for (i, l) in all.iter().enumerate() {
            log.push(l);
            assert_eq!(log.size(), i as u64 + 1);
            assert_eq!(log.root().unwrap(), theirs(&all[..=i]), "size {}", i + 1);
            assert_eq!(log.peaks().len(), log.size().count_ones() as usize);
        }
    }

    #[test]
    fn a_log_taken_up_in_the_middle_comes_to_the_same_roots() {
        let all = leaves(200);
        for from in [0usize, 1, 2, 3, 7, 8, 100, 127, 128, 199] {
            let mut whole = Log::new();
            for l in &all[..from] {
                whole.push(l);
            }
            // What a kept stream holds of the part before it: the peaks.
            let mut later = Log::resume(from as u64, whole.peaks().to_vec()).unwrap();
            for (i, l) in all.iter().enumerate().skip(from) {
                later.push(l);
                assert_eq!(
                    later.root().unwrap(),
                    theirs(&all[..=i]),
                    "from {from}, size {}",
                    i + 1
                );
            }
        }
    }

    #[test]
    fn peaks_that_do_not_fit_the_size_are_not_a_log() {
        assert!(Log::resume(0, Vec::new()).is_some());
        assert!(Log::resume(5, vec![[1; 32]]).is_none());
        assert!(Log::resume(5, vec![[1; 32], [2; 32]]).is_some());
        assert!(Log::resume(4, vec![[1; 32], [2; 32]]).is_none());
    }

    #[test]
    fn a_head_is_due_by_count_or_by_time_and_never_twice_over_one_size() {
        let s = StreamId([7; 32]);
        let mut k = Keeping::default();
        assert_eq!(k.head(s, 0, false), None, "nothing sealed");
        assert_eq!(k.head(s, 0, true), None, "an empty log has no root");
        k.log.push(&leaf(b"a"));
        assert!(!k.head_due(HEAD_EVERY_MS - 1));
        assert!(k.head_due(HEAD_EVERY_MS), "by time, once a unit was sealed");
        let h = k.head(s, HEAD_EVERY_MS, false).unwrap();
        assert!(matches!(
            h,
            Kept::Head {
                tree_size: 1,
                sealed: false,
                ..
            }
        ));
        assert_eq!(k.head(s, HEAD_EVERY_MS, false), None, "not twice");
        assert!(!k.head_due(10 * HEAD_EVERY_MS), "and not by time alone");
        // The head that seals may repeat a size.
        assert!(matches!(
            k.head(s, HEAD_EVERY_MS, true),
            Some(Kept::Head {
                tree_size: 1,
                sealed: true,
                ..
            })
        ));
        for i in 0..HEAD_EVERY_UNITS {
            assert!(!k.head_due(HEAD_EVERY_MS));
            k.log.push(&leaf(&i.to_be_bytes()));
        }
        assert!(k.head_due(HEAD_EVERY_MS), "by count");
    }
}
