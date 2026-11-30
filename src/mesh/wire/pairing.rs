//! The matching code a device-join shows on both screens, and the host's
//! confirm or deny that the join door waits on.
//!
//! When a link is keyed, both ends compute the same code from the two nodes'
//! 32-byte key thumbprints ([`pairing_digits`], [`pairing_words`]: the
//! construction `SHA-256(cde["CEG-pairing-code/1", min, max])`; for the pinned
//! inputs `0x00..0x1f` and `0x20..0x3f` the six digits are `592843`). The code
//! is exposed for the host to show ([`PairingBook::code`]). The owner compares
//! the two screens and tells the host; the host calls
//! [`PairingBook::confirm`] or [`PairingBook::deny`]. The join door's request
//! is HELD until then ([`PairingBook::on_request_delivered`]) and released with
//! a verdict, so no join is answered on a link the owner has not matched.
//!
//! A pure core: the clock is passed in, every table is bounded
//! ([`PairingConfig::max_links`]), nothing awaits. A decision the host makes
//! before the request arrives is kept and applied when it does. An undecided
//! link expires after [`PairingConfig::ttl_ms`] and a held request is released
//! `Expired`. A closed link releases its held request `Denied`.
//!
//! # RUNTIME HOOKUP
//!
//! Where this goes in `node.rs` / `peer.rs`. Nothing here edits them.
//!
//! **State.** One [`PairingBook`] in the node's shared state behind the same
//! `std::sync::Mutex` as the other cores; `MeshConfig.pairing: PairingConfig`
//! (a new field, `Default` is right) builds it.
//!
//! **Events.**
//! 1. The link is keyed and its peer is named (the handshake's `Keyed` step,
//!    when the dialled end learns the initiator or the dialling end learns the
//!    responder): `book.on_keyed(now_ms, link, &own_kid, &peer_kid)` with both
//!    thumbprints as `[u8; 32]`. Take them with `kid_thumbprint(key_id)` in
//!    `node.rs` (the identity reference's base64url thumbprint). Push the
//!    returned [`PairingEvent::Show`] to the host's event stream.
//! 2. The join door delivers a request (`RequestDecision::Deliver`), instead of
//!    handing it to the host handler at once: `book.on_request_delivered(now_ms,
//!    link, request_id)`. `Ok(Some(event))` is a decision already made: act on
//!    it now (step 4). `Ok(None)`: held; do nothing else.
//! 3. The host's call (new `MeshHandle` methods below): `book.confirm(now_ms,
//!    link)` or `book.deny(now_ms, link)`; act on each returned event (step 4).
//! 4. A [`PairingEvent::Decided`] carrying `Some(request_id)`: on `Confirmed`
//!    hand the request to the host handler; on `Denied` or `Expired` call
//!    `door.answer(request_id, Status::Refused(token), vec![], now_ms)` with
//!    the verdict's [`Verdict::token`], and count that token.
//! 5. `LinkEvent::Closed`: `book.on_link_closed(link)` and act on each event.
//! 6. The timer: `book.tick(now_ms)` when `book.next_wake()` is due (one timer,
//!    re-armed after every call); act on each event.
//!
//! **`MeshConfig`:** `pub pairing: PairingConfig`.
//! **`MeshHandle`:** `pairing_code(&self, link: LinkHandle) -> Option<PairingCode>`
//! (reads [`PairingBook::code`]); `async confirm_pairing(&self, link)` and
//! `async deny_pairing(&self, link)` (take the lock, call the book, act on the
//! events); `pairing_events(&self) -> mpsc::Receiver<PairingEvent>` taken once,
//! bounded, a full receiver drops the event and counts
//! `mesh_pairing_events_dropped`.
//! **Store verbs:** none.
//! **Tokens added:** `mesh_pairing_denied`, `mesh_pairing_expired`,
//! `mesh_pairing_unknown_link`, `mesh_pairing_full`, `mesh_pairing_busy`,
//! `mesh_pairing_events_dropped`.

use std::collections::HashMap;

use crate::mesh::link::LinkHandle;
use crate::mesh::pairing_code::{
    pairing_digits, pairing_words, PairingCodeError, DEFAULT_DIGITS, DEFAULT_WORDS,
};

/// Most links with a code at once.
pub const MAX_PAIRING_LINKS: usize = 64;
/// How long a code waits for the host's decision (ms).
pub const PAIRING_TTL_MS: u64 = 120_000;

/// Refusal token: the host denied the join.
pub const TOKEN_DENIED: &str = "mesh_pairing_denied";
/// Refusal token: nobody decided in time.
pub const TOKEN_EXPIRED: &str = "mesh_pairing_expired";
/// Refusal token: the call named a link with no code.
pub const TOKEN_UNKNOWN_LINK: &str = "mesh_pairing_unknown_link";
/// Refusal token: the table of codes is full.
pub const TOKEN_FULL: &str = "mesh_pairing_full";
/// Refusal token: the link already holds a request.
pub const TOKEN_BUSY: &str = "mesh_pairing_busy";

/// Settings for [`PairingBook`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PairingConfig {
    /// Most links with a code at once.
    pub max_links: usize,
    /// How long a code waits for the host (ms).
    pub ttl_ms: u64,
    /// Digits shown.
    pub digits: u8,
    /// Words shown.
    pub words: u8,
}

impl Default for PairingConfig {
    fn default() -> Self {
        Self {
            max_links: MAX_PAIRING_LINKS,
            ttl_ms: PAIRING_TTL_MS,
            digits: DEFAULT_DIGITS,
            words: DEFAULT_WORDS,
        }
    }
}

/// The code the host shows: digits and words, the same on both screens.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairingCode {
    /// The link it belongs to.
    pub link: LinkHandle,
    /// Decimal digits.
    pub digits: String,
    /// The same code as words.
    pub words: Vec<&'static str>,
}

/// How a held request ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// The host confirmed the codes match.
    Confirmed,
    /// The host denied, or the link closed.
    Denied,
    /// Nobody decided in time.
    Expired,
}

impl Verdict {
    /// The refusal token a refused request is answered with and counted as;
    /// `None` for a confirmation.
    #[must_use]
    pub const fn token(self) -> Option<&'static str> {
        match self {
            Self::Confirmed => None,
            Self::Denied => Some(TOKEN_DENIED),
            Self::Expired => Some(TOKEN_EXPIRED),
        }
    }
}

/// What the book tells the runtime to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PairingEvent {
    /// Show this code to the host.
    Show(PairingCode),
    /// A decision. `request_id` is the join request it releases, if one was
    /// held; with `None` the decision was kept for the request to come.
    Decided {
        /// The link.
        link: LinkHandle,
        /// The held request, if any.
        request_id: Option<[u8; 16]>,
        /// How it ended.
        verdict: Verdict,
    },
    /// The code was withdrawn (link closed or expired with nothing held).
    Gone {
        /// The link.
        link: LinkHandle,
    },
}

/// Why a call was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PairingError {
    /// No code on that link.
    #[error("mesh_pairing_unknown_link")]
    UnknownLink,
    /// The table of codes is full.
    #[error("mesh_pairing_full")]
    Full,
    /// The link already holds a request.
    #[error("mesh_pairing_busy")]
    Busy,
    /// The configured digit or word count is out of range.
    #[error("{0}")]
    Code(PairingCodeError),
}

impl PairingError {
    /// The telemetry token.
    #[must_use]
    pub const fn token(&self) -> &'static str {
        match self {
            Self::UnknownLink => TOKEN_UNKNOWN_LINK,
            Self::Full => TOKEN_FULL,
            Self::Busy => TOKEN_BUSY,
            Self::Code(_) => "mesh_pairing_code_range",
        }
    }
}

#[derive(Debug)]
struct Slot {
    code: PairingCode,
    deadline_ms: u64,
    /// The host's decision, if made before or after the request.
    decided: Option<Verdict>,
    /// The join request held for the decision.
    held: Option<[u8; 16]>,
}

/// The codes of keyed links, and the join requests held for the host.
#[derive(Debug)]
pub struct PairingBook {
    cfg: PairingConfig,
    slots: HashMap<LinkHandle, Slot>,
}

impl PairingBook {
    /// No codes.
    #[must_use]
    pub fn new(cfg: PairingConfig) -> Self {
        Self {
            cfg,
            slots: HashMap::new(),
        }
    }

    /// The link is keyed and both ends are named: compute the code. A second
    /// call for the same link gives the same code and changes nothing.
    ///
    /// # Errors
    /// [`PairingError::Full`] with the table full; [`PairingError::Code`] if
    /// the configured digit or word count is out of range.
    pub fn on_keyed(
        &mut self,
        now_ms: u64,
        link: LinkHandle,
        own: &[u8; 32],
        peer: &[u8; 32],
    ) -> Result<PairingEvent, PairingError> {
        if let Some(s) = self.slots.get(&link) {
            return Ok(PairingEvent::Show(s.code.clone()));
        }
        if self.slots.len() >= self.cfg.max_links {
            return Err(PairingError::Full);
        }
        let digits = pairing_digits(own, peer, self.cfg.digits).map_err(PairingError::Code)?;
        let words = pairing_words(own, peer, self.cfg.words).map_err(PairingError::Code)?;
        let code = PairingCode {
            link,
            digits,
            words,
        };
        self.slots.insert(
            link,
            Slot {
                code: code.clone(),
                deadline_ms: now_ms.saturating_add(self.cfg.ttl_ms),
                decided: None,
                held: None,
            },
        );
        Ok(PairingEvent::Show(code))
    }

    /// The code to show for a link.
    #[must_use]
    pub fn code(&self, link: LinkHandle) -> Option<PairingCode> {
        self.slots.get(&link).map(|s| s.code.clone())
    }

    /// The join door delivered `request_id` on `link`: hold it for the
    /// host. `Some(Decided)` when the host had already decided (the request is
    /// released now, and the link's slot is spent); `None` when it is held.
    ///
    /// # Errors
    /// [`PairingError::UnknownLink`] with no code on the link (the request
    /// must not be handed on); [`PairingError::Busy`] when it already holds one.
    pub fn on_request_delivered(
        &mut self,
        _now_ms: u64,
        link: LinkHandle,
        request_id: [u8; 16],
    ) -> Result<Option<PairingEvent>, PairingError> {
        let slot = self.slots.get_mut(&link).ok_or(PairingError::UnknownLink)?;
        if slot.held.is_some() {
            return Err(PairingError::Busy);
        }
        if let Some(verdict) = slot.decided {
            self.slots.remove(&link);
            return Ok(Some(PairingEvent::Decided {
                link,
                request_id: Some(request_id),
                verdict,
            }));
        }
        slot.held = Some(request_id);
        Ok(None)
    }

    fn decide(
        &mut self,
        link: LinkHandle,
        verdict: Verdict,
    ) -> Result<Vec<PairingEvent>, PairingError> {
        let slot = self.slots.get_mut(&link).ok_or(PairingError::UnknownLink)?;
        match slot.held.take() {
            Some(request_id) => {
                self.slots.remove(&link);
                Ok(vec![PairingEvent::Decided {
                    link,
                    request_id: Some(request_id),
                    verdict,
                }])
            }
            None => {
                // Kept for the request to come.
                slot.decided = Some(verdict);
                Ok(vec![PairingEvent::Decided {
                    link,
                    request_id: None,
                    verdict,
                }])
            }
        }
    }

    /// The host confirms the two screens match.
    ///
    /// # Errors
    /// [`PairingError::UnknownLink`] with no code on the link.
    pub fn confirm(
        &mut self,
        _now_ms: u64,
        link: LinkHandle,
    ) -> Result<Vec<PairingEvent>, PairingError> {
        self.decide(link, Verdict::Confirmed)
    }

    /// The host denies: the screens do not match, or it does not want the
    /// device.
    ///
    /// # Errors
    /// [`PairingError::UnknownLink`] with no code on the link.
    pub fn deny(
        &mut self,
        _now_ms: u64,
        link: LinkHandle,
    ) -> Result<Vec<PairingEvent>, PairingError> {
        self.decide(link, Verdict::Denied)
    }

    /// The link closed: its code is withdrawn and a held request is released
    /// `Denied`.
    pub fn on_link_closed(&mut self, link: LinkHandle) -> Vec<PairingEvent> {
        match self.slots.remove(&link) {
            None => Vec::new(),
            Some(Slot {
                held: Some(request_id),
                ..
            }) => vec![PairingEvent::Decided {
                link,
                request_id: Some(request_id),
                verdict: Verdict::Denied,
            }],
            Some(_) => vec![PairingEvent::Gone { link }],
        }
    }

    /// Expire the codes nobody decided in time: a held request is released
    /// `Expired`; a code with nothing held is withdrawn.
    pub fn tick(&mut self, now_ms: u64) -> Vec<PairingEvent> {
        let due: Vec<LinkHandle> = self
            .slots
            .iter()
            .filter(|(_, s)| s.decided.is_none() && now_ms >= s.deadline_ms)
            .map(|(l, _)| *l)
            .collect();
        let mut out = Vec::new();
        for link in due {
            if let Some(s) = self.slots.remove(&link) {
                out.push(match s.held {
                    Some(request_id) => PairingEvent::Decided {
                        link,
                        request_id: Some(request_id),
                        verdict: Verdict::Expired,
                    },
                    None => PairingEvent::Gone { link },
                });
            }
        }
        out
    }

    /// The time the next undecided code expires (ms). `None`: none waits.
    #[must_use]
    pub fn next_wake(&self) -> Option<u64> {
        self.slots
            .values()
            .filter(|s| s.decided.is_none())
            .map(|s| s.deadline_ms)
            .min()
    }

    /// How many links hold a code.
    #[must_use]
    pub fn len(&self) -> usize {
        self.slots.len()
    }

    /// True when no link holds a code.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    const L1: LinkHandle = LinkHandle(1);
    const L2: LinkHandle = LinkHandle(2);
    const RQ: [u8; 16] = [9; 16];

    fn a() -> [u8; 32] {
        core::array::from_fn(|i| u8::try_from(i).unwrap())
    }
    fn b() -> [u8; 32] {
        core::array::from_fn(|i| 0x20 + u8::try_from(i).unwrap())
    }

    fn book() -> PairingBook {
        PairingBook::new(PairingConfig::default())
    }

    fn shown(e: PairingEvent) -> PairingCode {
        match e {
            PairingEvent::Show(c) => c,
            other => panic!("{other:?}"),
        }
    }

    /// Both ends show the same code whichever way round they name the two
    /// keys, and for the pinned inputs it is the known answer.
    #[test]
    fn both_screens_show_the_same_code_and_it_is_the_known_answer() {
        let mut here = book();
        let mut there = book();
        let c1 = shown(here.on_keyed(0, L1, &a(), &b()).unwrap());
        let c2 = shown(there.on_keyed(0, L2, &b(), &a()).unwrap());
        assert_eq!(c1.digits, "592843");
        assert_eq!(c1.digits, c2.digits);
        assert_eq!(c1.words, c2.words);
        assert_eq!(c1.words.join(" "), "runway zoo busy cup joke");
        assert_eq!(here.code(L1).unwrap(), c1);
        // Asking again changes nothing.
        let again = shown(here.on_keyed(5, L1, &a(), &b()).unwrap());
        assert_eq!(again, c1);
        assert_eq!(here.len(), 1);
    }

    /// A different peer key is a different code: a man in the middle shows
    /// on the owner's screen.
    #[test]
    fn another_peer_key_shows_another_code() {
        let mut p = book();
        let mut other = b();
        other[31] ^= 1;
        let c1 = shown(p.on_keyed(0, L1, &a(), &b()).unwrap());
        let c2 = shown(p.on_keyed(0, L2, &a(), &other).unwrap());
        assert_ne!(c1.digits, c2.digits);
    }

    /// The join request is held until the host confirms, then released
    /// `Confirmed`, and the link's slot is spent.
    #[test]
    fn a_request_waits_for_the_host_and_a_confirm_releases_it() {
        let mut p = book();
        p.on_keyed(0, L1, &a(), &b()).unwrap();
        assert_eq!(p.on_request_delivered(10, L1, RQ).unwrap(), None);
        let ev = p.confirm(20, L1).unwrap();
        assert_eq!(
            ev,
            vec![PairingEvent::Decided {
                link: L1,
                request_id: Some(RQ),
                verdict: Verdict::Confirmed
            }]
        );
        assert!(p.is_empty());
        assert_eq!(p.confirm(30, L1), Err(PairingError::UnknownLink));
    }

    /// A deny releases a held request `Denied` with its refusal token.
    #[test]
    fn a_deny_releases_the_held_request_denied() {
        let mut p = book();
        p.on_keyed(0, L1, &a(), &b()).unwrap();
        p.on_request_delivered(10, L1, RQ).unwrap();
        let ev = p.deny(20, L1).unwrap();
        assert_eq!(
            ev,
            vec![PairingEvent::Decided {
                link: L1,
                request_id: Some(RQ),
                verdict: Verdict::Denied
            }]
        );
        assert_eq!(Verdict::Denied.token(), Some("mesh_pairing_denied"));
        assert_eq!(Verdict::Expired.token(), Some("mesh_pairing_expired"));
        assert_eq!(Verdict::Confirmed.token(), None);
    }

    /// A decision made before the request arrives is kept and applied the
    /// moment it does.
    #[test]
    fn a_decision_before_the_request_is_kept_for_it() {
        let mut p = book();
        p.on_keyed(0, L1, &a(), &b()).unwrap();
        let ev = p.confirm(5, L1).unwrap();
        assert_eq!(
            ev,
            vec![PairingEvent::Decided {
                link: L1,
                request_id: None,
                verdict: Verdict::Confirmed
            }]
        );
        let ev = p.on_request_delivered(6, L1, RQ).unwrap();
        assert_eq!(
            ev,
            Some(PairingEvent::Decided {
                link: L1,
                request_id: Some(RQ),
                verdict: Verdict::Confirmed
            })
        );
        assert!(p.is_empty(), "spent once applied");
    }

    /// A request on a link with no code is refused by name (never handed to
    /// the host), and a second request on a holding link is refused.
    #[test]
    fn a_request_without_a_code_or_a_second_one_is_refused_by_name() {
        let mut p = book();
        let e = p.on_request_delivered(0, L1, RQ).unwrap_err();
        assert_eq!(e, PairingError::UnknownLink);
        assert_eq!(e.token(), "mesh_pairing_unknown_link");
        p.on_keyed(0, L1, &a(), &b()).unwrap();
        p.on_request_delivered(1, L1, RQ).unwrap();
        let e = p.on_request_delivered(2, L1, [8; 16]).unwrap_err();
        assert_eq!(e, PairingError::Busy);
        assert_eq!(e.token(), "mesh_pairing_busy");
    }

    /// An undecided code expires: a held request is released `Expired`, a
    /// code with nothing held is withdrawn, and a decided slot is not
    /// expired out from under its request.
    #[test]
    fn an_undecided_code_expires_after_the_ttl() {
        let mut p = PairingBook::new(PairingConfig {
            ttl_ms: 1_000,
            ..PairingConfig::default()
        });
        p.on_keyed(0, L1, &a(), &b()).unwrap();
        p.on_keyed(0, L2, &b(), &a()).unwrap();
        p.on_request_delivered(10, L1, RQ).unwrap();
        assert_eq!(p.next_wake(), Some(1_000));
        assert!(p.tick(999).is_empty());
        let mut ev = p.tick(1_000);
        ev.sort_by_key(|e| match e {
            PairingEvent::Decided { link, .. } | PairingEvent::Gone { link } => link.0,
            PairingEvent::Show(_) => u64::MAX,
        });
        assert_eq!(
            ev,
            vec![
                PairingEvent::Decided {
                    link: L1,
                    request_id: Some(RQ),
                    verdict: Verdict::Expired
                },
                PairingEvent::Gone { link: L2 },
            ]
        );
        assert!(p.is_empty());
        assert_eq!(p.next_wake(), None);
        // A decided slot waits for its request past the ttl.
        p.on_keyed(2_000, L1, &a(), &b()).unwrap();
        p.confirm(2_100, L1).unwrap();
        assert!(p.tick(10_000).is_empty());
        assert_eq!(p.next_wake(), None);
    }

    /// A closed link withdraws its code and releases a held request `Denied`.
    #[test]
    fn a_closed_link_releases_its_held_request_denied() {
        let mut p = book();
        p.on_keyed(0, L1, &a(), &b()).unwrap();
        p.on_keyed(0, L2, &b(), &a()).unwrap();
        p.on_request_delivered(1, L1, RQ).unwrap();
        assert_eq!(
            p.on_link_closed(L1),
            vec![PairingEvent::Decided {
                link: L1,
                request_id: Some(RQ),
                verdict: Verdict::Denied
            }]
        );
        assert_eq!(p.on_link_closed(L2), vec![PairingEvent::Gone { link: L2 }]);
        assert!(p.on_link_closed(L2).is_empty());
        assert!(p.is_empty());
    }

    /// The table of codes is bounded and refuses by name.
    #[test]
    fn the_table_of_codes_is_bounded() {
        let mut p = PairingBook::new(PairingConfig {
            max_links: 2,
            ..PairingConfig::default()
        });
        p.on_keyed(0, LinkHandle(1), &a(), &b()).unwrap();
        p.on_keyed(0, LinkHandle(2), &a(), &b()).unwrap();
        let e = p.on_keyed(0, LinkHandle(3), &a(), &b()).unwrap_err();
        assert_eq!(e, PairingError::Full);
        assert_eq!(e.token(), "mesh_pairing_full");
        // A link that already has one is not refused.
        assert!(p.on_keyed(1, LinkHandle(1), &a(), &b()).is_ok());
        assert_eq!(p.len(), 2);
    }

    /// An out-of-range configured count is refused by name, not shown.
    #[test]
    fn an_out_of_range_count_is_refused_by_name() {
        let mut p = PairingBook::new(PairingConfig {
            digits: 0,
            ..PairingConfig::default()
        });
        let e = p.on_keyed(0, L1, &a(), &b()).unwrap_err();
        assert!(matches!(e, PairingError::Code(_)));
        assert!(p.is_empty());
    }
}
