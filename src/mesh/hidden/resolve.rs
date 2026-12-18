//! Resolution: another member's scoped address, from what this node holds
//! and the derivation, never by asking the network.
//!
//! A member's address under a key is a function of the key and the member's
//! id (the derivation), so a dialler needs no lookup, no announce and no
//! answer from anyone. It holds the room's keys (the table lists them) and
//! the peer's id (the roster, the store's). Which key to dial under is the
//! dialler's choice among the keys it holds, in an order that tries the
//! likeliest first:
//!
//! 1. its OWN minted key, live (the peer holds it iff it was granted it,
//!    which is how a writing device is read at all);
//! 2. the other live keys, newest epoch first;
//! 3. superseded keys still inside their window (a peer that has not yet
//!    received the replacement still answers there).
//!
//! The list is offered a round at a time ([`ROUND`] addresses), because a
//! dial that times out under one key is retried under the next, and the
//! round is over when [`Resolved::Hit::more`] is false. A miss is an honest
//! miss: no key held for the room, or the peer is this node.

use std::cmp::Reverse;

use super::derive::{scope_address, ScopeHash};
use super::table::{HeldKeys, KeyId, ScopeBook};

/// Addresses offered per round of a dial.
pub const ROUND: usize = 2;

/// One address a dialler can try.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Candidate {
    /// The key it derives from.
    pub handle: KeyId,
    /// The address.
    pub hash: ScopeHash,
}

/// Why there is no address to dial.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Miss {
    /// This node holds no key for the room.
    NoKey,
    /// The peer is this node: it never dials itself.
    SelfPeer,
    /// The key store no longer holds the key it listed.
    KeyGone,
}

/// The answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Resolved {
    /// Addresses to try this round.
    Hit {
        /// At most [`ROUND`] of them, likeliest first.
        addresses: Vec<Candidate>,
        /// Another round holds more.
        more: bool,
    },
    /// Nothing to dial.
    Miss(Miss),
}

impl ScopeBook {
    /// `peer`'s addresses for `room`, `round` (from 0) of the dial.
    ///
    /// **`ResolveEmitsNothing`.** Resolving takes `&self` and returns a value:
    /// it changes no state, returns no action, sends no frame, registers
    /// nothing and touches no network, so an observer of the wire sees
    /// nothing from it, and a miss looks the same as a hit. (No formal model
    /// checks this yet; the test of the same name pins it on the type and on
    /// the table's state.)
    #[must_use]
    pub fn resolve(&self, room: &str, peer: &str, round: usize, keys: &dyn HeldKeys) -> Resolved {
        if peer == self.me() {
            return Resolved::Miss(Miss::SelfPeer);
        }
        let mut held = self.keys_of(room);
        if held.is_empty() {
            return Resolved::Miss(Miss::NoKey);
        }
        let me = self.me();
        held.sort_by_key(|(h, minter, epoch, superseded)| {
            (*superseded, *minter != me, Reverse(*epoch), *h)
        });
        let start = round.saturating_mul(ROUND);
        let mut addresses = Vec::new();
        for (handle, minter, epoch, _) in held.iter().skip(start).take(ROUND) {
            let Some(key) = keys.key(*handle) else {
                return Resolved::Miss(Miss::KeyGone);
            };
            let Ok(hash) = scope_address(&key, room, minter, *epoch, peer) else {
                return Resolved::Miss(Miss::KeyGone);
            };
            addresses.push(Candidate {
                handle: *handle,
                hash,
            });
        }
        if addresses.is_empty() {
            return Resolved::Miss(Miss::NoKey);
        }
        Resolved::Hit {
            addresses,
            more: held.len() > start + ROUND,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::table::tests::{feed, held, Keys};
    use super::super::table::{Admission, ScopeBook, ScopeConfig};
    use super::*;

    fn book(me: &str, k: &Keys, keys: &[(&str, u64, &str, u64)]) -> ScopeBook {
        let mut b = ScopeBook::new(ScopeConfig::default(), me.into());
        for (room, h, minter, epoch) in keys {
            let _ = feed(&mut b, 0, held(room, *h, minter, *epoch), k);
        }
        b
    }

    /// **`ResolveEmitsNothing`**: resolving takes `&self` and returns a
    /// value, so it cannot emit an action, send a frame or register
    /// anything; here it also leaves the table exactly as it was, and a hit
    /// and a miss are both plain returns. (No formal model checks this yet.)
    #[test]
    fn resolve_emits_nothing() {
        let k = Keys::default().with(1, 1);
        let b = book("me", &k, &[("r", 1, "me", 1)]);
        let before = format!("{b:?}");
        let _ = b.resolve("r", "peer", 0, &k);
        let _ = b.resolve("nowhere", "peer", 0, &k);
        let _ = b.resolve("r", "me", 0, &k);
        assert_eq!(format!("{b:?}"), before, "the table is unchanged");
        assert_eq!(b.len(), 1, "nothing was registered for the peer (H-R5)");
    }

    /// A miss is an honest miss.
    #[test]
    fn a_miss_is_honest() {
        let k = Keys::default().with(1, 1);
        let b = book("me", &k, &[("r", 1, "me", 1)]);
        assert_eq!(
            b.resolve("other-room", "p", 0, &k),
            Resolved::Miss(Miss::NoKey)
        );
        assert_eq!(b.resolve("r", "me", 0, &k), Resolved::Miss(Miss::SelfPeer));
        assert_eq!(
            b.resolve("r", "p", 1, &k),
            Resolved::Miss(Miss::NoKey),
            "past the last round"
        );
        let gone = Keys::default();
        assert_eq!(b.resolve("r", "p", 0, &gone), Resolved::Miss(Miss::KeyGone));
    }

    /// The order a dialler tries: its own live key, then the other live
    /// keys newest first, then superseded keys inside their window; two a
    /// round.
    #[test]
    fn own_key_first_then_newest_then_superseded() {
        let k = Keys::default().with(1, 1).with(2, 2).with(3, 3).with(4, 4);
        let mut b = book(
            "me",
            &k,
            &[("r", 1, "me", 1), ("r", 2, "d2", 5), ("r", 3, "d3", 2)],
        );
        // me's epoch 2 supersedes its epoch 1.
        let _ = feed(&mut b, 10, held("r", 4, "me", 2), &k);
        let order = |round| match b.resolve("r", "p", round, &k) {
            Resolved::Hit { addresses, more } => (
                addresses.iter().map(|c| c.handle.0).collect::<Vec<_>>(),
                more,
            ),
            Resolved::Miss(m) => panic!("{m:?}"),
        };
        assert_eq!(order(0), (vec![4, 2], true), "own live, then newest other");
        assert_eq!(
            order(1),
            (vec![3, 1], false),
            "older live, then the superseded"
        );
    }

    /// `AcceptSuperset`: for two members that hold a common key, every
    /// address the dialler offers under a key the listener holds is one the
    /// listener answers at, including a key the dialler has since
    /// superseded and the listener has not yet received a replacement for.
    #[test]
    fn what_a_dialler_derives_the_listener_answers_at() {
        let k = Keys::default().with(1, 1).with(2, 2).with(3, 3);
        // The dialler holds A's epochs 1 and 2 (2 supersedes 1) and B's key;
        // the listener has A's epoch 1 (the old one) and B's key only.
        let dial = book(
            "a",
            &k,
            &[("r", 1, "a", 1), ("r", 3, "b", 1), ("r", 2, "a", 2)],
        );
        let listen = book("b", &k, &[("r", 1, "a", 1), ("r", 3, "b", 1)]);
        let mut hits = 0;
        for round in 0..3 {
            if let Resolved::Hit { addresses, .. } = dial.resolve("r", "b", round, &k) {
                for c in addresses {
                    if matches!(listen.admit(&c.hash), Admission::Scoped { .. }) {
                        hits += 1;
                    }
                }
            }
        }
        assert_eq!(
            hits, 2,
            "the shared keys land (a's old epoch, b's key); a's new epoch is not held yet"
        );
    }

    /// A member removed from the room cannot derive the address minted on
    /// its removal: it holds only the old key, and the new address is under
    /// a key it never received.
    #[test]
    fn a_removed_member_cannot_reach_the_new_address() {
        let k = Keys::default().with(1, 1).with(2, 2);
        let remaining = book("a", &k, &[("r", 2, "a", 2)]);
        let removed = book("x", &k, &[("r", 1, "a", 1)]);
        let Resolved::Hit { addresses, .. } = remaining.resolve("r", "b", 0, &k) else {
            panic!("a hit");
        };
        let b_listens = book("b", &k, &[("r", 2, "a", 2)]);
        assert!(matches!(
            b_listens.admit(&addresses[0].hash),
            Admission::Scoped { .. }
        ));
        let Resolved::Hit { addresses: old, .. } = removed.resolve("r", "b", 0, &k) else {
            panic!("a hit");
        };
        assert_eq!(b_listens.admit(&old[0].hash), Admission::Unknown);
    }
}
