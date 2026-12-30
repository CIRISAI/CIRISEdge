//! The bulk replication lane: which of two sessions to a peer advertises a
//! statement, and which peers agreed to carry replication on the bulk link.
//!
//! Between two nodes that agreed shaping as offering pairs (neither asks for
//! it) two links may stand: the shaped identity link and the unshaped bulk
//! link (plane 1, the media plane). The kernel's plane rule puts a row of a
//! bulk family on the bulk link. Replication runs a session on each link, and
//! a statement is advertised by exactly ONE of them:
//!
//! * the bulk session when a bulk link is up and the kernel says Bulk;
//! * the identity session otherwise.
//!
//! Nothing is sent into a bulk link before the far end has said it carries
//! replication there (the bulk statement: a request of kind
//! [`BULK_STATEMENT_KIND`] on the identity link, answered `Ok` by a node that
//! carries it and `Refused(no_handler)` by one that does not, which stays on
//! the identity link as it always did). This file is the pure part; the node
//! drives it.
//!
//! **A bulk link that goes costs no walk.** While it is up the identity session passes over
//! the rows of the bulk lane. When it goes, new rows are the identity session's at once. What
//! it has passed over is still the bulk session's, which goes on where it was once the link
//! is back. Only where it stays away does the identity session read its feed again from the
//! start ([`BulkBook::give_back`]), and only the one with this peer: every session with every
//! peer did it before, at each bulk link that came or went (#1060).

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, PoisonError};

use tokio::sync::watch;

use crate::store_port::plane::{row_plane, LinkShaping, RowPlane};
use crate::store_port::PeerRef;

/// The request kind of the bulk statement ("BULK"): "I carry replication on
/// the bulk link". Sent on the identity link; a node that does not know the
/// kind answers `Refused(no_handler)`.
pub const BULK_STATEMENT_KIND: u32 = 0x4255_4c4b;

/// The bulk statement, version 1: `CBLK` and the version byte.
pub const BULK_STATEMENT_V1: [u8; 5] = *b"CBLK\x01";

/// Most peers the book remembers (agreed and up each).
pub const BULK_BOOK_MAX: usize = 4_096;

/// Which session a statement belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lane {
    /// The identity (shaped) link's session.
    Identity,
    /// The bulk link's session.
    Bulk,
}

/// The lane a statement of `family` and encoded length `size` rides toward a
/// peer, given whether a bulk link is up to it. The kernel decides what is
/// bulk: a family on its list, or a row over 64 KiB by its encoded length.
#[must_use]
pub fn lane_for(family: &str, size: usize, bulk_up: bool) -> Lane {
    let whole = u64::try_from(size).unwrap_or(u64::MAX);
    if bulk_up && row_plane(family, whole, LinkShaping::Offering) == Ok(RowPlane::Bulk) {
        Lane::Bulk
    } else {
        Lane::Identity
    }
}

/// What a presented disclosure set may add to a statement's bytes: the set's
/// own bound (16 KiB) and the `sd_claims` header around it.
///
/// A row's feed size is the length of the BARE statement. What a peer is sent
/// is the statement presented to that peer, up to this much longer, and the
/// shaped link refuses a row over 64 KiB by the length actually sent. So a
/// statement is laned by the length it can reach, never by the length it has
/// when held: a row whose set could carry it across 64 KiB is the bulk
/// session's whenever a bulk link is up, and no session ever advertises a row
/// it would then have to refuse.
pub const PRESENTED_SET_ALLOWANCE: usize = 16_384 + 256;

/// What the node knows of bulk replication per peer. Bounded.
#[derive(Debug, Default)]
pub struct BulkBook {
    inner: Mutex<Inner>,
}

#[derive(Debug, Default)]
struct Inner {
    /// Peers that said they carry replication on the bulk link.
    agreed: HashSet<PeerRef>,
    /// Peers with a bulk link up that carries replication.
    up: HashSet<PeerRef>,
    /// Peers whose identity session has passed over rows of the bulk lane: once
    /// no bulk session offers them it has to read them again. With how often
    /// the bulk link has gone.
    passed: HashMap<PeerRef, u64>,
    /// Tells a peer's identity session to do so.
    again: HashMap<PeerRef, watch::Sender<u64>>,
    /// Peers that declined the bulk statement on the current link (a 47.0.0
    /// peer, or a shaped-only node): no bulk link will come up on it.
    declined: HashSet<PeerRef>,
}

impl BulkBook {
    /// A new book.
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// `peer` said it carries replication on the bulk link. False when the
    /// book is full (the peer stays on the identity link).
    pub fn agree(&self, peer: &PeerRef) -> bool {
        let mut g = self.lock();
        if g.agreed.contains(peer) {
            return true;
        }
        if g.agreed.len() >= BULK_BOOK_MAX {
            return false;
        }
        g.agreed.insert(peer.clone())
    }

    /// Whether `peer` said it carries replication on the bulk link.
    #[must_use]
    pub fn agreed(&self, peer: &PeerRef) -> bool {
        self.lock().agreed.contains(peer)
    }

    /// The bulk link to `peer` is up (or down). Returns whether it changed.
    pub fn set_up(&self, peer: &PeerRef, up: bool) -> bool {
        let mut g = self.lock();
        if up {
            if g.up.len() >= BULK_BOOK_MAX && !g.up.contains(peer) {
                return false;
            }
            g.passed.entry(peer.clone()).or_insert(0);
            g.up.insert(peer.clone())
        } else {
            let was = g.up.remove(peer);
            if let Some(gone) = g.passed.get_mut(peer).filter(|_| was) {
                *gone += 1;
            }
            was
        }
    }

    /// The identity session with `peer` begins: what tells it to read its feed
    /// again from the start.
    #[must_use]
    pub fn listen(&self, peer: &PeerRef) -> watch::Receiver<u64> {
        let mut g = self.lock();
        g.again.retain(|_, tx| tx.receiver_count() > 0);
        if let Some(tx) = g.again.get(peer) {
            return tx.subscribe();
        }
        let (tx, rx) = watch::channel(0);
        g.again.insert(peer.clone(), tx);
        rx
    }

    /// Where the bulk link to `peer` is gone and its rows are owed: how often it has gone, for
    /// [`Self::give_back`].
    #[must_use]
    pub fn owed(&self, peer: &PeerRef) -> Option<u64> {
        let g = self.lock();
        let gone = g.passed.get(peer).copied();
        gone.filter(|_| !g.up.contains(peer))
    }

    /// Where no bulk link to `peer` has been up since it had gone `gone` times
    /// ([`Self::owed`]), its identity session is told to read again what it has
    /// passed over. False where it was, or where no such session runs: the next
    /// one asks.
    pub fn give_back(&self, peer: &PeerRef, gone: u64) -> bool {
        let mut g = self.lock();
        if g.up.contains(peer) || g.passed.get(peer) != Some(&gone) {
            return false;
        }
        let Some(tx) = g.again.get(peer).filter(|tx| tx.receiver_count() > 0) else {
            return false;
        };
        tx.send_modify(|n| *n = n.wrapping_add(1));
        g.passed.remove(peer);
        true
    }

    /// Whether a bulk link to `peer` is up.
    #[must_use]
    pub fn is_up(&self, peer: &PeerRef) -> bool {
        self.lock().up.contains(peer)
    }

    /// `peer` declined the bulk statement: final for this link's life.
    pub fn decline(&self, peer: &PeerRef) {
        let mut g = self.lock();
        if g.declined.len() < BULK_BOOK_MAX {
            g.declined.insert(peer.clone());
        }
    }

    /// A new link to `peer` asks again: its earlier decline no longer holds.
    pub fn clear_decline(&self, peer: &PeerRef) {
        self.lock().declined.remove(peer);
    }

    /// Whether `peer` declined the bulk statement on the current link.
    #[must_use]
    pub fn is_declined(&self, peer: &PeerRef) -> bool {
        self.lock().declined.contains(peer)
    }

    /// Forget `peer` (its identity link closed for good).
    pub fn forget(&self, peer: &PeerRef) {
        let mut g = self.lock();
        g.agreed.remove(peer);
        g.up.remove(peer);
    }

    /// The lane of a statement of `family` and BARE length `size` toward `peer`
    /// now, by the length it can reach once presented to a reader.
    #[must_use]
    pub fn lane_of(&self, peer: &PeerRef, family: &str, size: usize) -> Lane {
        lane_for(
            family,
            size.saturating_add(PRESENTED_SET_ALLOWANCE),
            self.is_up(peer),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The partition: a bulk family rides the bulk lane only while a bulk
    /// link is up; everything else, and everything while it is down, rides
    /// the identity lane.
    #[test]
    fn a_statement_has_exactly_one_lane_and_it_follows_the_bulk_link() {
        let book = BulkBook::new();
        let p = PeerRef::new("urn:p");
        for (family, bulk) in [
            ("chat:message:v1", true),
            ("file:v1", true),
            ("stream:head", true),
            ("delivery_ack:s1", true),
            ("key:record", false),
            ("scores:other", false),
        ] {
            assert_eq!(book.lane_of(&p, family, 0), Lane::Identity, "{family} down");
            book.set_up(&p, true);
            assert_eq!(
                book.lane_of(&p, family, 0),
                if bulk { Lane::Bulk } else { Lane::Identity },
                "{family} up"
            );
            book.set_up(&p, false);
        }
    }

    /// Would catch: a bulk link of one peer that goes or comes, for which the sessions with
    /// all the others read their feeds from the start (#1060); one that is back, for which its
    /// own does; and rows nobody offers any more once it stays away, also where it went while
    /// the peer was not there.
    #[test]
    fn only_the_session_with_a_peer_whose_bulk_link_stays_away_reads_again() {
        let book = BulkBook::new();
        let (p, other) = (PeerRef::new("urn:p"), PeerRef::new("urn:q"));
        let (mut rx, rx_other) = (book.listen(&p), book.listen(&other));
        assert_eq!(book.owed(&p), None, "it has passed over nothing");
        for q in [&p, &other] {
            book.set_up(q, true);
        }
        assert!(
            !rx.has_changed().unwrap(),
            "a link that comes costs nothing"
        );
        book.set_up(&p, false);
        assert!(!rx.has_changed().unwrap(), "nor one that has just gone");
        let first = book.owed(&p).unwrap();
        book.set_up(&p, true);
        assert!(!book.give_back(&p, first), "it is back");
        book.set_up(&p, false);
        assert!(
            !book.give_back(&p, first),
            "it was, and has just gone again"
        );
        let second = book.owed(&p).unwrap();
        assert!(book.give_back(&p, second), "it stays away");
        assert!(rx.has_changed().unwrap());
        rx.mark_unchanged();
        assert!(!book.give_back(&p, second), "once");
        assert!(!rx_other.has_changed().unwrap());
        // It goes with the peer: whoever comes back is told that it is owed.
        book.set_up(&p, true);
        drop(rx);
        book.set_up(&p, false);
        let gone = book.owed(&p).unwrap();
        assert!(!book.give_back(&p, gone), "nobody to tell");
        let rx = book.listen(&p);
        assert_eq!(book.owed(&p), Some(gone));
        assert!(book.give_back(&p, gone) && rx.has_changed().unwrap());
    }

    /// Would catch a large non-file row advertised by the identity session:
    /// with a bulk link up, a row over 64 KiB by its encoded length is the
    /// bulk lane's whatever its family; at 64 KiB it is not.
    #[test]
    fn a_large_row_of_any_family_is_the_bulk_lane_while_a_bulk_link_is_up() {
        let big = usize::try_from(crate::store_port::plane::LARGE_ROW_BYTES).unwrap() + 1;
        let at = big - 1;
        assert_eq!(lane_for("scores:other", big, true), Lane::Bulk);
        assert_eq!(lane_for("scores:other", at, true), Lane::Identity);
        assert_eq!(lane_for("scores:other", big, false), Lane::Identity);
    }

    /// Would catch a row laned by its bare length: a statement whose presented
    /// set could carry it past 64 KiB is the bulk session's while a bulk link
    /// is up, and a smaller one is not; with no bulk link both stay on the
    /// identity link, as before.
    #[test]
    fn a_row_whose_presented_set_crosses_64_kib_rides_the_bulk_session() {
        let book = BulkBook::new();
        let p = PeerRef::new("urn:p");
        let line = usize::try_from(crate::store_port::plane::LARGE_ROW_BYTES).unwrap();
        let near = line - PRESENTED_SET_ALLOWANCE + 1;
        let far = line - PRESENTED_SET_ALLOWANCE;
        assert_eq!(book.lane_of(&p, "chat:message:v1", near), Lane::Identity);
        book.set_up(&p, true);
        assert_eq!(book.lane_of(&p, "chat:message:v1", near), Lane::Bulk);
        assert_eq!(book.lane_of(&p, "scores:other", near), Lane::Bulk);
        assert_eq!(book.lane_of(&p, "scores:other", far), Lane::Identity);
        // Whatever set rides along, a row advertised on the identity link
        // stays within what that link carries.
        assert!(far + PRESENTED_SET_ALLOWANCE <= line);
    }

    /// The agreement is per peer, bounded, and forgotten with the peer.
    #[test]
    fn agreement_is_per_peer_and_bounded() {
        let book = BulkBook::new();
        let (a, b) = (PeerRef::new("urn:a"), PeerRef::new("urn:b"));
        assert!(!book.agreed(&a));
        assert!(book.agree(&a));
        assert!(book.agreed(&a) && !book.agreed(&b));
        book.forget(&a);
        assert!(!book.agreed(&a));
        for i in 0..BULK_BOOK_MAX {
            assert!(book.agree(&PeerRef::new(&format!("urn:{i}"))));
        }
        assert!(!book.agree(&PeerRef::new("urn:one-more")));
    }

    /// The statement's bytes and kind are the ones `SHAPING_WIRE_FORMS.md`
    /// states.
    #[test]
    fn the_bulk_statement_matches_the_wire_forms_document() {
        let doc = include_str!("../../docs/SHAPING_WIRE_FORMS.md");
        let hex = hex::encode(BULK_STATEMENT_V1);
        assert_eq!(hex, "43424c4b01");
        assert!(doc.contains(&hex), "the document gives the known answer");
        assert!(doc.contains("0x42554c4b") && BULK_STATEMENT_KIND == 0x4255_4c4b);
    }
}
