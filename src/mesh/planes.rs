//! The media plane's link table: one media link per peer, a pure core.
//!
//! A peer has at most one identity link and at most one media link. The
//! identity links are the dial policy's ([`super::dialer`]); a media link is
//! opened on demand for a call and has its own table here, with the same
//! tie-break the dial policy uses, so both ends keep the same link when two
//! cross: the one dialled by the lower destination. Where one end dialled both,
//! it did so on purpose (the path moved under a running call): both ends take
//! the newer one, and the older is kept beside it until the end that dialled
//! closes it, so nothing is lost in between and a newer link that dies leaves
//! the older one in use.

use std::collections::HashMap;

use super::link::{LinkHandle, PathKind};

/// What the table says about a link that just came up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MediaVerdict {
    /// Keep it. `close` is the link it replaces, if any.
    Keep {
        /// The older link this one beats.
        close: Option<LinkHandle>,
        /// The older link it takes over from, which stays open for now.
        beside: Option<LinkHandle>,
    },
    /// It loses to the link already held: close it.
    CloseNew,
}

#[derive(Debug, Clone, Copy)]
struct Entry {
    link: LinkHandle,
    initiator: bool,
    path: PathKind,
}

/// The link in use for a destination, as the keeper reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MediaHeld {
    /// The link.
    pub link: LinkHandle,
    /// Whether this node dialled it.
    pub initiator: bool,
    /// The path it came up on.
    pub path: PathKind,
}

/// One media link per destination.
#[derive(Debug, Default)]
pub struct MediaTable {
    by_dest: HashMap<[u8; 16], Entry>,
    /// Links a newer one took over from, oldest first.
    beside: Vec<([u8; 16], Entry)>,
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

    /// The link in use for `dest`, with who dialled it and its path.
    #[must_use]
    pub fn held(&self, dest: &[u8; 16]) -> Option<MediaHeld> {
        self.by_dest.get(dest).map(|e| MediaHeld {
            link: e.link,
            initiator: e.initiator,
            path: e.path,
        })
    }

    /// The link that took over from `link`, while `link` is kept beside it.
    #[must_use]
    pub fn taken_over_by(&self, link: LinkHandle) -> Option<LinkHandle> {
        let (d, _) = self.beside.iter().find(|(_, e)| e.link == link)?;
        self.link_to(d)
    }
    /// The path of `link`, unknown when it came up, is this.
    pub fn path_known(&mut self, link: LinkHandle, path: PathKind) {
        for e in self.by_dest.values_mut().filter(|e| e.link == link) {
            e.path = path;
        }
    }

    /// Whether a link to `dest` is still kept beside the one in use.
    #[must_use]
    pub fn is_moving(&self, dest: &[u8; 16]) -> bool {
        self.beside.iter().any(|(d, _)| d == dest)
    }

    /// Every link in use with its destination.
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
    /// destination; `path` is the path the link came up on.
    pub fn attributed(
        &mut self,
        own: [u8; 16],
        dest: [u8; 16],
        link: LinkHandle,
        path: PathKind,
        initiator: bool,
    ) -> MediaVerdict {
        let new = Entry {
            link,
            initiator,
            path,
        };
        let keep = MediaVerdict::Keep {
            close: None,
            beside: None,
        };
        let Some(old) = self.by_dest.get(&dest).copied() else {
            self.by_dest.insert(dest, new);
            return keep;
        };
        if old.link == link {
            return keep;
        }
        if new.initiator == old.initiator {
            self.by_dest.insert(dest, new);
            self.beside.push((dest, old));
            return MediaVerdict::Keep {
                close: None,
                beside: Some(old.link),
            };
        }
        let dialler = |e: &Entry| if e.initiator { own } else { dest };
        if dialler(&new) < dialler(&old) {
            self.by_dest.insert(dest, new);
            MediaVerdict::Keep {
                close: Some(old.link),
                beside: None,
            }
        } else {
            MediaVerdict::CloseNew
        }
    }

    /// The link closed. If it was the one in use, the newest link kept beside
    /// it is in use again.
    pub fn closed(&mut self, link: LinkHandle) {
        self.beside.retain(|(_, e)| e.link != link);
        let Some(dest) = self
            .by_dest
            .iter()
            .find(|(_, e)| e.link == link)
            .map(|(d, _)| *d)
        else {
            return;
        };
        self.by_dest.remove(&dest);
        if let Some(i) = self.beside.iter().rposition(|(d, _)| *d == dest) {
            let (_, older) = self.beside.remove(i);
            self.by_dest.insert(dest, older);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: [u8; 16] = [1; 16];
    const B: [u8; 16] = [2; 16];

    const KEEP: MediaVerdict = MediaVerdict::Keep {
        close: None,
        beside: None,
    };
    const RELAYED: PathKind = PathKind::Forwarded { hops: 2 };

    /// Both ends must keep the same link of a crossing: the one the lower
    /// destination dialled.
    #[test]
    fn planes_both_ends_keep_the_link_the_lower_destination_dialled() {
        // A dialled link 1; B dialled link 2.
        let mut at_a = MediaTable::new();
        let mut at_b = MediaTable::new();
        // At A: link 1 initiator, link 2 responder.
        assert_eq!(at_a.attributed(A, B, LinkHandle(1), RELAYED, true), KEEP);
        let v_a = at_a.attributed(A, B, LinkHandle(2), RELAYED, false);
        // At B: link 12 is the one A dialled (responder), link 11 B's own.
        assert_eq!(at_b.attributed(B, A, LinkHandle(11), RELAYED, true), KEEP);
        let v_b = at_b.attributed(B, A, LinkHandle(12), RELAYED, false);
        // A is the lower: A's own dial wins at both ends.
        assert_eq!(v_a, MediaVerdict::CloseNew, "A closes the link B dialled");
        assert_eq!(
            v_b,
            MediaVerdict::Keep {
                close: Some(LinkHandle(11)),
                beside: None
            },
            "B drops its own link for the one A dialled"
        );
        assert_eq!(at_a.link_to(&B), Some(LinkHandle(1)));
        assert_eq!(at_b.link_to(&A), Some(LinkHandle(12)));
    }

    /// One end dialled both: the newer is in use at both ends, the older stays
    /// open beside it, and whichever of the two closes, the other is in use.
    /// Would catch a move that leaves a running call without a link, or one end
    /// on each of the two.
    #[test]
    fn planes_one_end_dialling_twice_moves_to_the_newer_and_keeps_the_older_beside() {
        for initiator in [true, false] {
            let moved = || {
                let mut t = MediaTable::new();
                assert_eq!(t.attributed(A, B, LinkHandle(1), RELAYED, initiator), KEEP);
                assert_eq!(
                    t.attributed(A, B, LinkHandle(2), PathKind::Direct, initiator),
                    MediaVerdict::Keep {
                        close: None,
                        beside: Some(LinkHandle(1))
                    }
                );
                assert_eq!(
                    t.held(&B),
                    Some(MediaHeld {
                        link: LinkHandle(2),
                        initiator,
                        path: PathKind::Direct
                    })
                );
                assert_eq!(t.taken_over_by(LinkHandle(1)), Some(LinkHandle(2)));
                assert_eq!(t.taken_over_by(LinkHandle(2)), None);
                assert_eq!(t.len(), 1);
                assert!(t.is_moving(&B));
                t
            };
            // The older closes: the newer stays in use.
            let mut t = moved();
            t.closed(LinkHandle(1));
            assert_eq!(t.link_to(&B), Some(LinkHandle(2)));
            assert!(!t.is_moving(&B));
            t.closed(LinkHandle(2));
            assert!(t.is_empty());
            // The newer dies first: the older is in use again, at its own path.
            let mut t = moved();
            t.closed(LinkHandle(2));
            assert_eq!(t.link_to(&B), Some(LinkHandle(1)));
            assert_eq!(t.held(&B).unwrap().path, RELAYED);
            assert_eq!(t.taken_over_by(LinkHandle(1)), None);
        }
    }
}
