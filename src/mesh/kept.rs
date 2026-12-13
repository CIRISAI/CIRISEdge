//! The replication sessions a node keeps for peers whose link has ended, so
//! a peer that comes back resumes where it left off (CIRISEdge#1117).
//!
//! Each entry is a [`KeptSession`]: cursors and pass positions, a fixed size
//! (1,296 bytes and the peer's name; 1,359 bytes with its map node
//! and table slot for a 15-byte name), never an id set. The map is bounded
//! two ways, both by freshness of access:
//!
//! * **Count.** At most [`KeptSessionsConfig::max`] entries per lane; past it
//!   the least recently kept goes first (`mesh_node_repl_kept_evicted`).
//! * **Idle.** An entry kept longer than [`KeptSessionsConfig::idle_ms`] ago
//!   is dropped (`mesh_node_repl_kept_expired`), at the next keep or the
//!   node's sweep ([`KeptSessionsConfig::sweep_every_ms`]).
//!
//! Both bounds are the host's
//! ([`WireConfig::kept_sessions`](super::node::WireConfig::kept_sessions)).
//! The node reports, with its counters (`metrics_snapshot`, `metrics_totals`),
//! the levels `mesh_node_repl_live`, `mesh_node_repl_live_bulk`,
//! `mesh_node_repl_kept`, `mesh_node_repl_kept_bulk` and
//! `mesh_node_repl_kept_bytes` (values now, under the node's scope), beside
//! the counters `mesh_node_repl_kept_evicted` and `mesh_node_repl_kept_expired`.
//!
//! Losing an entry loses only the position: the peer's next session is a new
//! one and starts from the feed's start, which is what a peer that never
//! connected before gets.
//!
//! An entry is used only by taking it out (a resumed session runs with it),
//! so the least recently kept is the least recently used.

use hashlink::LinkedHashMap;

use super::replicate::KeptSession;
use crate::store_port::PeerRef;

/// Count: a kept replication session was dropped because the lane's kept map
/// was full (the least recently kept goes first).
pub const TOKEN_KEPT_EVICTED: &str = "mesh_node_repl_kept_evicted";
/// Count: a kept replication session was dropped because it had been kept
/// longer than the idle bound.
pub const TOKEN_KEPT_EXPIRED: &str = "mesh_node_repl_kept_expired";

/// Level: identity-link replication sessions running now.
pub const TOKEN_LIVE: &str = "mesh_node_repl_live";
/// Level: bulk-link replication sessions running now.
pub const TOKEN_LIVE_BULK: &str = "mesh_node_repl_live_bulk";
/// Level: identity-link sessions kept for a resume now.
pub const TOKEN_KEPT: &str = "mesh_node_repl_kept";
/// Level: bulk-link sessions kept for a resume now.
pub const TOKEN_KEPT_BULK: &str = "mesh_node_repl_kept_bulk";
/// Level: bytes the kept entries of both lanes hold now.
pub const TOKEN_KEPT_BYTES: &str = "mesh_node_repl_kept_bytes";

/// Most sessions kept per lane by default. At about 1.4 KB an entry that is
/// about 22 MB a lane at the cap.
pub const KEPT_SESSIONS_MAX: usize = 16_384;

/// How long a session is kept after its link ended, by default: six hours.
pub const KEPT_IDLE_MS: u64 = 6 * 60 * 60 * 1_000;

/// The longest the node waits between sweeps for kept sessions past the
/// idle bound, in milliseconds, when no session ends to do it. A shorter
/// idle bound sweeps more often ([`KeptSessionsConfig::sweep_every_ms`]).
pub const KEPT_SWEEP_EVERY_MS: u64 = 60_000;

/// The bounds on kept sessions. One applies to each lane on its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeptSessionsConfig {
    /// Most entries kept per lane. `0` keeps none (every session starts new).
    pub max: usize,
    /// An entry kept longer than this, in milliseconds, is dropped.
    pub idle_ms: u64,
}

impl KeptSessionsConfig {
    /// How often the node sweeps: a quarter of the idle bound, between a
    /// quarter of a second and [`KEPT_SWEEP_EVERY_MS`]. An entry is dropped
    /// at most a quarter of the idle bound after it is due (a test that sets
    /// the bound to seconds sees it go in seconds).
    #[must_use]
    pub fn sweep_every_ms(&self) -> u64 {
        (self.idle_ms / 4).clamp(250, KEPT_SWEEP_EVERY_MS)
    }
}

impl Default for KeptSessionsConfig {
    fn default() -> Self {
        Self {
            max: KEPT_SESSIONS_MAX,
            idle_ms: KEPT_IDLE_MS,
        }
    }
}

/// What one keep or sweep dropped.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Swept {
    /// Dropped because the map was full.
    pub evicted: u64,
    /// Dropped because they were kept past the idle bound.
    pub expired: u64,
}

/// What one kept entry costs the map: the session's fixed size and the
/// peer's name, its node (key, value and the two order links) and its slot
/// in the table. The table's spare slots (a pointer each) are not counted.
#[must_use]
pub fn entry_bytes(kept: &KeptSession) -> usize {
    std::mem::size_of::<(PeerRef, Entry)>() + kept.peer().0.len() + 3 * std::mem::size_of::<usize>()
}

#[derive(Debug)]
struct Entry {
    kept: KeptSession,
    at_ms: u64,
}

/// One lane's kept sessions, least recently kept first: one
/// insertion-ordered map (`hashlink`), so taking, keeping, evicting the
/// oldest and expiring from the front are each O(1) per entry.
///
/// `hashlink` is a stopgap: this moves to the shared expiring map in
/// `leviculum_core::bounded_map` when it lands (CIRISAI/leviculum#124).
#[derive(Debug)]
pub struct KeptSessions {
    cfg: KeptSessionsConfig,
    /// Keep order: the front is the least recently kept.
    map: LinkedHashMap<PeerRef, Entry>,
    bytes: usize,
    evicted: u64,
    expired: u64,
}

impl KeptSessions {
    /// An empty map with these bounds.
    #[must_use]
    pub fn new(cfg: KeptSessionsConfig) -> Self {
        Self {
            cfg,
            map: LinkedHashMap::new(),
            bytes: 0,
            evicted: 0,
            expired: 0,
        }
    }

    /// Take `peer`'s kept session out, to resume it.
    pub fn take(&mut self, peer: &PeerRef) -> Option<KeptSession> {
        let e = self.map.remove(peer)?;
        self.bytes = self.bytes.saturating_sub(entry_bytes(&e.kept));
        Some(e.kept)
    }

    /// Keep a session at `now_ms` (replacing one kept for the same peer, at
    /// the back), then drop what is past the bounds.
    pub fn keep(&mut self, kept: KeptSession, now_ms: u64) -> Swept {
        let peer = kept.peer().clone();
        let _ = self.take(&peer);
        if self.cfg.max == 0 {
            self.evicted = self.evicted.saturating_add(1);
            return Swept {
                evicted: 1,
                expired: 0,
            };
        }
        self.bytes = self.bytes.saturating_add(entry_bytes(&kept));
        self.map.insert(
            peer,
            Entry {
                kept,
                at_ms: now_ms,
            },
        );
        self.sweep(now_ms)
    }

    /// Drop every entry kept longer than the idle bound, then the least
    /// recently kept past the count bound. Both from the front: O(1) an entry
    /// dropped, never a scan.
    pub fn sweep(&mut self, now_ms: u64) -> Swept {
        let mut out = Swept::default();
        while self
            .map
            .front()
            .is_some_and(|(_, e)| now_ms.saturating_sub(e.at_ms) >= self.cfg.idle_ms)
        {
            self.pop_front();
            out.expired += 1;
        }
        while self.map.len() > self.cfg.max {
            self.pop_front();
            out.evicted += 1;
        }
        self.evicted = self.evicted.saturating_add(out.evicted);
        self.expired = self.expired.saturating_add(out.expired);
        out
    }

    fn pop_front(&mut self) {
        if let Some((_, e)) = self.map.pop_front() {
            self.bytes = self.bytes.saturating_sub(entry_bytes(&e.kept));
        }
    }

    /// Whether a session is kept for `peer`.
    #[must_use]
    pub fn contains(&self, peer: &PeerRef) -> bool {
        self.map.contains_key(peer)
    }

    /// How many sessions are kept.
    #[must_use]
    pub fn len(&self) -> usize {
        self.map.len()
    }

    /// Whether none is kept.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    /// The bytes the kept entries hold ([`entry_bytes`] each).
    #[must_use]
    pub fn bytes(&self) -> usize {
        self.bytes
    }

    /// Entries dropped because the map was full, ever.
    #[must_use]
    pub fn evicted(&self) -> u64 {
        self.evicted
    }

    /// Entries dropped past the idle bound, ever.
    #[must_use]
    pub fn expired(&self) -> u64 {
        self.expired
    }
}

/// The node's replication sessions now, per lane: the gauges of
/// [`MeshHandle::replication_sessions`](super::MeshHandle::replication_sessions).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReplicationSessions {
    /// Identity-link sessions running now.
    pub live: u64,
    /// Bulk-link sessions running now.
    pub live_bulk: u64,
    /// Identity-link sessions kept for a resume.
    pub kept: u64,
    /// Bulk-link sessions kept for a resume.
    pub kept_bulk: u64,
    /// Bytes the kept entries of both lanes hold.
    pub kept_bytes: u64,
    /// Kept sessions dropped because a lane's map was full, ever.
    pub evicted: u64,
    /// Kept sessions dropped past the idle bound, ever.
    pub expired: u64,
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::mesh::replicate::{PeerSession, ReplicateConfig};

    fn kept(name: &str) -> KeptSession {
        PeerSession::new(PeerRef::new(name), ReplicateConfig::default()).into_kept()
    }

    fn name(i: usize) -> String {
        format!("urn:peer:{i:06}")
    }

    /// Catches an entry that is not the fixed size a cap is priced at.
    #[test]
    fn a_kept_entry_is_a_fixed_size_of_well_under_two_kilobytes() {
        let k = kept(&name(1));
        let fixed = std::mem::size_of::<KeptSession>();
        assert_eq!(k.bytes(), fixed + name(1).len());
        assert!(fixed < 2_048, "{fixed} bytes");
        // With its map node and table slot: well under 2 KiB, against
        // the 64 KiB a peer a seat budgets.
        assert!(entry_bytes(&k) < 2_048, "{}", entry_bytes(&k));
    }

    /// Catches a kept map that grows past its cap, and an eviction that takes
    /// anything but the least recently kept.
    #[test]
    fn the_map_never_passes_its_cap_and_the_least_recently_kept_goes_first() {
        let mut m = KeptSessions::new(KeptSessionsConfig {
            max: 3,
            idle_ms: u64::MAX,
        });
        for i in 0..3 {
            assert_eq!(m.keep(kept(&name(i)), 10), Swept::default());
        }
        // Peer 0 comes back and ends again: it is now the most recent.
        let k0 = m.take(&PeerRef::new(&name(0))).unwrap();
        m.keep(k0, 20);
        let s = m.keep(kept(&name(3)), 30);
        assert_eq!(
            s,
            Swept {
                evicted: 1,
                expired: 0
            }
        );
        assert_eq!(m.len(), 3);
        assert!(!m.contains(&PeerRef::new(&name(1))), "1 was least recent");
        for i in [0, 2, 3] {
            assert!(m.contains(&PeerRef::new(&name(i))), "{i}");
        }
        for i in 4..100 {
            m.keep(kept(&name(i)), 40);
            assert!(m.len() <= 3);
        }
        assert_eq!(m.evicted(), 97);
        let left: Vec<bool> = (97..100)
            .map(|i| m.contains(&PeerRef::new(&name(i))))
            .collect();
        assert_eq!(left, [true, true, true]);
        assert_eq!(
            m.bytes(),
            (97..100)
                .map(|i| entry_bytes(&kept(&name(i))))
                .sum::<usize>()
        );
    }

    /// Catches an idle entry that is never dropped when nothing new is kept,
    /// and one dropped before its time.
    #[test]
    fn idle_entries_expire_at_the_bound_and_fresh_ones_stay() {
        let mut m = KeptSessions::new(KeptSessionsConfig {
            max: 100,
            idle_ms: 1_000,
        });
        m.keep(kept(&name(0)), 0);
        m.keep(kept(&name(1)), 500);
        assert_eq!(m.sweep(999), Swept::default());
        assert_eq!(
            m.sweep(1_000),
            Swept {
                evicted: 0,
                expired: 1
            }
        );
        assert!(!m.contains(&PeerRef::new(&name(0))));
        assert!(m.contains(&PeerRef::new(&name(1))));
        // A take and keep refreshes it.
        let k1 = m.take(&PeerRef::new(&name(1))).unwrap();
        m.keep(k1, 1_400);
        assert_eq!(m.sweep(2_000).expired, 0);
        assert_eq!(m.sweep(2_400).expired, 1);
        assert!(m.is_empty());
        assert_eq!(m.bytes(), 0);
        assert_eq!(m.expired(), 2);
    }

    /// Catches a sweep too slow for a short idle bound, or too eager for a
    /// long one.
    #[test]
    fn the_sweep_follows_the_idle_bound_within_its_limits() {
        let at = |idle_ms| KeptSessionsConfig { max: 1, idle_ms }.sweep_every_ms();
        assert_eq!(at(2_000), 500);
        assert_eq!(at(100), 250);
        assert_eq!(at(KEPT_IDLE_MS), KEPT_SWEEP_EVERY_MS);
    }

    /// Catches a cap of zero that keeps anything.
    #[test]
    fn a_cap_of_zero_keeps_nothing() {
        let mut m = KeptSessions::new(KeptSessionsConfig {
            max: 0,
            idle_ms: 1_000,
        });
        assert_eq!(m.keep(kept(&name(0)), 0).evicted, 1);
        assert!(m.is_empty());
    }

    /// Catches kept memory that grows with every peer ever seen: N peers
    /// connect, take the whole feed, and leave for good. The kept map holds
    /// at most its cap of fixed-size entries, and none after the idle bound.
    #[test]
    fn churn_of_many_peers_keeps_memory_bounded_by_count_and_bytes() {
        let cap = 256;
        let mut m = KeptSessions::new(KeptSessionsConfig {
            max: cap,
            idle_ms: 60_000,
        });
        let per = entry_bytes(&kept(&name(0)));
        for i in 0..5_000usize {
            m.keep(kept(&name(i)), i as u64);
            assert!(m.len() <= cap);
            assert!(m.bytes() <= cap * per, "{}", m.bytes());
        }
        assert_eq!(m.evicted(), 5_000 - cap as u64);
        m.sweep(5_000 + 60_000);
        assert!(m.is_empty());
        assert_eq!(m.bytes(), 0);
    }
}
