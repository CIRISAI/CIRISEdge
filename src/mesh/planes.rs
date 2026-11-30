//! The media plane's link table: one media link per peer, a pure core.
//!
//! A peer has at most one identity link and at most one media link. The
//! identity links are the dial policy's ([`super::dialer`]); a media link is
//! opened on demand for a call and has its own table here, with the same
//! tie-break the dial policy uses, so both ends keep the same link when two
//! cross: the one dialled by the lower destination, and where one end dialled
//! both, the lower wire id.

use std::collections::HashMap;

use super::link::LinkHandle;

/// What the table says about a link that just came up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MediaVerdict {
    /// Keep it. `close` is the link it replaces, if any.
    Keep {
        /// The older link this one beats.
        close: Option<LinkHandle>,
    },
    /// It loses to the link already held: close it.
    CloseNew,
}

#[derive(Debug, Clone, Copy)]
struct Entry {
    link: LinkHandle,
    wire_id: [u8; 16],
    initiator: bool,
}

/// One media link per destination.
#[derive(Debug, Default)]
pub struct MediaTable {
    by_dest: HashMap<[u8; 16], Entry>,
}

impl MediaTable {
    /// An empty table.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The link held for `dest`, if any.
    #[must_use]
    pub fn link_to(&self, dest: &[u8; 16]) -> Option<LinkHandle> {
        self.by_dest.get(dest).map(|e| e.link)
    }

    /// Every held link with its destination.
    #[must_use]
    pub fn entries(&self) -> Vec<([u8; 16], LinkHandle)> {
        self.by_dest.iter().map(|(d, e)| (*d, e.link)).collect()
    }

    /// How many media links are held.
    #[must_use]
    pub fn len(&self) -> usize {
        self.by_dest.len()
    }

    /// True when none is.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.by_dest.is_empty()
    }

    /// A media link to `dest` was attributed. `own` is this node's
    /// destination; `wire_id` is the id both ends derived for the link.
    pub fn attributed(
        &mut self,
        own: [u8; 16],
        dest: [u8; 16],
        link: LinkHandle,
        wire_id: [u8; 16],
        initiator: bool,
    ) -> MediaVerdict {
        let new = Entry {
            link,
            wire_id,
            initiator,
        };
        let Some(old) = self.by_dest.get(&dest).copied() else {
            self.by_dest.insert(dest, new);
            return MediaVerdict::Keep { close: None };
        };
        if old.link == link {
            return MediaVerdict::Keep { close: None };
        }
        let dialler = |e: &Entry| if e.initiator { own } else { dest };
        let (d_new, d_old) = (dialler(&new), dialler(&old));
        let new_wins = if d_new == d_old {
            new.wire_id < old.wire_id
        } else {
            d_new < d_old
        };
        if new_wins {
            self.by_dest.insert(dest, new);
            MediaVerdict::Keep {
                close: Some(old.link),
            }
        } else {
            MediaVerdict::CloseNew
        }
    }

    /// The link closed.
    pub fn closed(&mut self, link: LinkHandle) {
        self.by_dest.retain(|_, e| e.link != link);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: [u8; 16] = [1; 16];
    const B: [u8; 16] = [2; 16];

    /// Both ends must keep the same link of a crossing: the one the lower
    /// destination dialled.
    #[test]
    fn planes_both_ends_keep_the_link_the_lower_destination_dialled() {
        // A dialled link 1 (wire 9); B dialled link 2 (wire 5).
        let mut at_a = MediaTable::new();
        let mut at_b = MediaTable::new();
        // At A: link 1 initiator, link 2 responder.
        assert_eq!(
            at_a.attributed(A, B, LinkHandle(1), [9; 16], true),
            MediaVerdict::Keep { close: None }
        );
        let v_a = at_a.attributed(A, B, LinkHandle(2), [5; 16], false);
        // At B: link 12 is the one A dialled (responder), link 11 B's own.
        assert_eq!(
            at_b.attributed(B, A, LinkHandle(11), [5; 16], true),
            MediaVerdict::Keep { close: None }
        );
        let v_b = at_b.attributed(B, A, LinkHandle(12), [9; 16], false);
        // A is the lower: A's own dial (wire 9) wins at both ends.
        assert_eq!(v_a, MediaVerdict::CloseNew, "A closes the link B dialled");
        assert_eq!(
            v_b,
            MediaVerdict::Keep {
                close: Some(LinkHandle(11))
            },
            "B drops its own link for the one A dialled"
        );
        assert_eq!(at_a.link_to(&B), Some(LinkHandle(1)));
        assert_eq!(at_b.link_to(&A), Some(LinkHandle(12)));
    }

    /// The same end dialled both: the lower wire id wins, and the table
    /// holds one entry whatever the order.
    #[test]
    fn planes_one_end_dialling_twice_keeps_the_lower_wire_id() {
        let mut t = MediaTable::new();
        t.attributed(A, B, LinkHandle(1), [7; 16], true);
        assert_eq!(
            t.attributed(A, B, LinkHandle(2), [3; 16], true),
            MediaVerdict::Keep {
                close: Some(LinkHandle(1))
            }
        );
        assert_eq!(
            t.attributed(A, B, LinkHandle(3), [8; 16], true),
            MediaVerdict::CloseNew
        );
        assert_eq!(t.len(), 1);
        t.closed(LinkHandle(2));
        assert!(t.is_empty());
    }
}
