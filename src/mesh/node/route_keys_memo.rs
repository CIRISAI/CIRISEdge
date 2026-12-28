//! The keys a dial takes from the store, kept until the store changes.
//!
//! A dial names a destination and asks the store which node stands there and
//! what its Reticulum keys are (`node_at`, then `node_route`). `node_at` is a
//! reverse lookup: the store reads the route of every node it knows. On a seat
//! that holds a thousand nodes one dial cost seconds of CPU, and a seat that
//! redials a destination that is gone paid it on every try.
//!
//! The answer for a destination cannot change while the store does not, except
//! by a route's term beginning or ending with no row written. So an answer is
//! kept for the store's current change count and at most [`MEMO_MS`]; any
//! store change drops them all. Bounded at [`MEMO_CAP`] destinations.

use std::collections::HashMap;

use crate::mesh::link::PeerKeys;

/// Most destinations kept. A full memo is emptied: the next dials read again.
pub(super) const MEMO_CAP: usize = 1_024;
/// How long an answer stands with no store change: a route's term can begin
/// or end with no row written.
pub(super) const MEMO_MS: u64 = 600_000;

/// Count: a dial (or a held destination's recheck) took its keys from the
/// memo; the store was not read.
pub const TOKEN_KEYS_MEMO: &str = "mesh_node_dial_keys_memo";
/// Count: a dial (or a held destination's recheck) read its keys from the
/// store.
pub const TOKEN_KEYS_READ: &str = "mesh_node_dial_keys_read";

/// What the memo holds for a destination.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Kept {
    /// Nothing usable: read the store.
    Read,
    /// The store's answer, kept: its keys, or that it names none.
    Answer(Option<PeerKeys>),
}

/// See the module.
#[derive(Debug, Default)]
pub(super) struct RouteKeysMemo {
    /// The store change count the answers were read at.
    store_gen: u64,
    /// Destination to its answer and when it was read (the node's clock, ms).
    at: HashMap<[u8; 16], (Option<PeerKeys>, u64)>,
}

impl RouteKeysMemo {
    /// The kept answer for `destination`, if one was read at `store_gen` and
    /// less than [`MEMO_MS`] ago.
    pub(super) fn get(&mut self, store_gen: u64, destination: &[u8; 16], now_ms: u64) -> Kept {
        self.at_gen(store_gen);
        self.at
            .get(destination)
            .filter(|(_, read_ms)| now_ms.saturating_sub(*read_ms) < MEMO_MS)
            .map_or(Kept::Read, |(keys, _)| Kept::Answer(*keys))
    }

    /// Keep `keys` as the store's answer for `destination`. `read_gen` is the
    /// change count taken BEFORE the read and `store_gen` the count now: an
    /// answer read while the store changed is not kept.
    pub(super) fn put(
        &mut self,
        read_gen: u64,
        store_gen: u64,
        destination: [u8; 16],
        keys: Option<PeerKeys>,
        now_ms: u64,
    ) {
        self.at_gen(store_gen);
        if read_gen != store_gen {
            return;
        }
        if self.at.len() >= MEMO_CAP && !self.at.contains_key(&destination) {
            self.at.clear();
        }
        self.at.insert(destination, (keys, now_ms));
    }

    /// Drop every answer read at another change count.
    fn at_gen(&mut self, store_gen: u64) {
        if self.store_gen != store_gen {
            self.store_gen = store_gen;
            self.at.clear();
        }
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.at.len()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const D1: [u8; 16] = [1; 16];
    const D2: [u8; 16] = [2; 16];

    fn keys(n: u8) -> PeerKeys {
        PeerKeys {
            reticulum_x25519: [n; 32],
            reticulum_ed25519: [n.wrapping_add(1); 32],
        }
    }

    /// Catches a memo that answers before anything was read, that forgets an
    /// answer while the store is unchanged, or that folds "no keys" into
    /// "read the store" (a gone destination would then cost a read per dial).
    #[test]
    fn an_answer_is_kept_while_the_store_does_not_change() {
        let mut m = RouteKeysMemo::default();
        assert_eq!(m.get(7, &D1, 0), Kept::Read);
        m.put(7, 7, D1, Some(keys(1)), 0);
        m.put(7, 7, D2, None, 0);
        assert_eq!(m.get(7, &D1, 1_000), Kept::Answer(Some(keys(1))));
        assert_eq!(m.get(7, &D2, 1_000), Kept::Answer(None));
        assert_eq!(m.get(7, &D1, MEMO_MS - 1), Kept::Answer(Some(keys(1))));
    }

    /// Catches a memo that outlives a store change: a route row that lands
    /// must be seen by the next dial.
    #[test]
    fn any_store_change_drops_every_answer() {
        let mut m = RouteKeysMemo::default();
        m.put(7, 7, D1, None, 0);
        m.put(7, 7, D2, Some(keys(2)), 0);
        assert_eq!(m.get(8, &D1, 1), Kept::Read);
        assert_eq!(m.get(8, &D2, 1), Kept::Read);
        assert_eq!(m.len(), 0);
    }

    /// Catches an answer kept past a route's possible term change.
    #[test]
    fn an_answer_is_read_again_after_its_age_bound() {
        let mut m = RouteKeysMemo::default();
        m.put(7, 7, D1, Some(keys(1)), 100);
        assert_eq!(m.get(7, &D1, 100 + MEMO_MS), Kept::Read);
        // Read again and kept again.
        m.put(7, 7, D1, Some(keys(3)), 100 + MEMO_MS);
        assert_eq!(
            m.get(7, &D1, 100 + MEMO_MS + 1),
            Kept::Answer(Some(keys(3)))
        );
    }

    /// Catches an answer read while the store changed being kept as the new
    /// count's answer: the read may have missed the row that changed it.
    #[test]
    fn an_answer_read_across_a_store_change_is_not_kept() {
        let mut m = RouteKeysMemo::default();
        m.put(7, 8, D1, None, 0);
        assert_eq!(m.get(8, &D1, 1), Kept::Read);
        assert_eq!(m.len(), 0);
    }

    /// Catches a memo that grows without bound.
    #[test]
    fn the_memo_is_bounded() {
        let mut m = RouteKeysMemo::default();
        let dest = |i: usize| {
            let mut d = [0u8; 16];
            d[..8].copy_from_slice(&u64::try_from(i).unwrap().to_be_bytes());
            d
        };
        for i in 0..(MEMO_CAP + 10) {
            m.put(1, 1, dest(i), None, 0);
            assert!(m.len() <= MEMO_CAP);
        }
        // An entry already kept is replaced in place, never a reason to empty.
        let before = m.len();
        let d = dest(MEMO_CAP + 9);
        m.put(1, 1, d, Some(keys(9)), 5);
        assert_eq!(m.len(), before);
        assert_eq!(m.get(1, &d, 6), Kept::Answer(Some(keys(9))));
    }
}
