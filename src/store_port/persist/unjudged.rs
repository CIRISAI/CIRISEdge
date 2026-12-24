//! Content whose sender this store cannot judge yet.
//!
//! The engine keeps a disclosure set only when it can see that whoever sent it
//! is in the row's audience. A device that has just joined a room gets the
//! room's rows with their content, and what ties the sender to the room a
//! moment later: the engine drops the content, and the row stays without it
//! until somebody is asked again. So a set the engine answers "not in the
//! audience" or "no such row" for is kept here, bounded, and offered to it
//! again after the store changed (`StorePort::settle_disclosures`).

use std::collections::VecDeque;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use crate::store_port::{PeerRef, RowId};

/// The most sets kept, in all and from one sender.
const MAX_SETS: usize = 256;
const MAX_PER_SENDER: usize = 64;
/// The most bytes kept.
const MAX_BYTES: usize = 4 << 20;
/// A set waits this long at most: past it the sender is not coming in.
const MAX_AGE: Duration = Duration::from_secs(30 * 60);

/// A set, who sent it, and for which row.
#[derive(Debug, Clone)]
pub(super) struct Unjudged {
    pub(super) presenter: PeerRef,
    pub(super) row: RowId,
    pub(super) set: Vec<Vec<u8>>,
    since: Instant,
}

impl Unjudged {
    pub(super) fn new(presenter: PeerRef, row: RowId, set: Vec<Vec<u8>>) -> Self {
        Self {
            presenter,
            row,
            set,
            since: Instant::now(),
        }
    }

    fn bytes(&self) -> usize {
        self.set.iter().map(Vec::len).sum()
    }
}

/// The sets kept, oldest first.
#[derive(Debug, Default)]
pub(super) struct UnjudgedSets(Mutex<VecDeque<Unjudged>>);

impl UnjudgedSets {
    fn lock(&self) -> std::sync::MutexGuard<'_, VecDeque<Unjudged>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Keep `u`. The same sender's set for the same row is replaced; past a
    /// bound the oldest goes, a sender over its own bound losing its own.
    pub(super) fn keep(&self, u: Unjudged) {
        if u.bytes() > MAX_BYTES || u.since.elapsed() >= MAX_AGE {
            return;
        }
        let mut q = self.lock();
        q.retain(|o| o.row != u.row || o.presenter != u.presenter);
        if q.iter().filter(|o| o.presenter == u.presenter).count() >= MAX_PER_SENDER {
            if let Some(i) = q.iter().position(|o| o.presenter == u.presenter) {
                q.remove(i);
            }
        }
        q.push_back(u);
        let mut bytes: usize = q.iter().map(Unjudged::bytes).sum();
        while q.len() > MAX_SETS || bytes > MAX_BYTES {
            let Some(old) = q.pop_front() else { break };
            bytes -= old.bytes();
        }
    }

    /// Every set kept, taken out: what still waits is kept again.
    pub(super) fn take(&self) -> Vec<Unjudged> {
        self.lock().drain(..).collect()
    }

    /// How many are kept.
    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.lock().len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(sender: u8, row: u8, len: usize) -> Unjudged {
        Unjudged::new(
            PeerRef::new(&format!("urn:p{sender}")),
            RowId([row; 32]),
            vec![vec![0; len]],
        )
    }

    /// Catches one sender pushing out what others sent, and memory without
    /// a bound.
    #[test]
    fn the_sets_kept_are_bounded_in_all_and_for_each_sender() {
        let kept = UnjudgedSets::default();
        kept.keep(set(1, 0, 10));
        for row in 0..200 {
            kept.keep(set(2, row, 10));
        }
        assert_eq!(kept.len(), 1 + MAX_PER_SENDER, "the other's set is there");
        kept.keep(set(2, 199, 10));
        assert_eq!(kept.len(), 1 + MAX_PER_SENDER, "the same set once");
        for sender in 3..9 {
            kept.keep(set(sender, 1, 1 << 20));
        }
        let left = kept.take();
        assert!(left.iter().map(Unjudged::bytes).sum::<usize>() <= MAX_BYTES);
        assert_eq!(left.last().unwrap().presenter, PeerRef::new("urn:p8"));
        assert_eq!(kept.len(), 0);
        kept.keep(set(1, 0, MAX_BYTES + 1));
        assert_eq!(kept.len(), 0, "one that alone is over the bound");
    }
}
