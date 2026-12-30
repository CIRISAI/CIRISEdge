//! The two small ports the media pipelines stand on, and the per-link hop
//! sender.
//!
//! [`MediaOut`] is the way out: one datagram, never waiting. The real media port
//! of the mesh satisfies it with a thin adapter. [`PaceIntake`] is the way into
//! the node's pacer. Both are defined here so the pipelines depend on nothing
//! that lives on another branch.
//!
//! **The hop seal is applied at the last moment.** A unit waits in the pacer as
//! `header || inner ciphertext || trailer`, shared by every child link. It is
//! sealed for one hop only when the pacer lets it go, by [`HopLink::send`], so
//! the hop counter advances only for what is really sent and a unit the pacer
//! drops never costs a counter.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use thiserror::Error;

use super::inner::{seal_hop, HopKey, SealError, LINK_ID_LEN};
use super::parts::{divide, Sent, PART_OVERHEAD};
use super::thin::{Goes, Thin};
use super::types::{Class, StreamId};
use super::wire::{BASE_CHUNK_PLAINTEXT, HEADER_LEN};

/// A link, as the call names it. The caller hands these out.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct LinkId(pub u64);

/// Which lane a unit rides.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lane {
    /// Unordered, unreliable datagrams: media.
    Datagram,
    /// The reliable ordered channel: control.
    Channel,
}

/// Why a datagram was not sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum MediaSendError {
    /// The link is not ready for media yet (attribution or a promotion is in
    /// flight). Nothing left the node.
    #[error("media link is not ready")]
    NotReady,
    /// The link refused the datagram for now. Nothing left the node.
    #[error("media link is congested")]
    Congested,
    /// The datagram is over the link's limit now.
    #[error("media datagram is over the link limit {max}")]
    TooLarge {
        /// The largest datagram the link takes.
        max: usize,
    },
    /// The link is closed.
    #[error("media link is closed")]
    Closed,
}

impl MediaSendError {
    /// A stable lowercase token for telemetry.
    pub const fn token(&self) -> &'static str {
        match self {
            MediaSendError::NotReady => "call_media_not_ready",
            MediaSendError::Congested => "call_media_congested",
            MediaSendError::TooLarge { .. } => "call_media_too_large",
            MediaSendError::Closed => "call_media_closed",
        }
    }

    /// Whether the datagram provably never left the node, so the hop counter
    /// it was sealed at may be used again.
    pub const fn nothing_left(&self) -> bool {
        matches!(self, MediaSendError::NotReady | MediaSendError::Congested)
    }
}

/// One link's way out for media.
pub trait MediaOut {
    /// Hand one datagram to the link. Never waits.
    ///
    /// Returns the number the link gave it: they rise by one, and what the other
    /// end finds missing it asks for by them.
    ///
    /// **Contract:** `Err(NotReady)` and `Err(Congested)` mean nothing left the
    /// node. Any other error means the datagram may have.
    fn try_send(&self, datagram: &[u8]) -> Result<u32, MediaSendError>;
    /// [`Self::try_send`] for a datagram of sound on a link where nothing
    /// else goes as datagrams: the link may send it ahead of what is not
    /// sound. A link that orders nothing sends it as any other.
    ///
    /// # Errors
    /// As [`Self::try_send`].
    fn try_send_sound(&self, datagram: &[u8]) -> Result<u32, MediaSendError> {
        self.try_send(datagram)
    }
    /// The most plaintext one datagram may carry on this link now; `None`
    /// once the layer no longer holds the link (it closed).
    fn mtu(&self) -> Option<usize>;
}

/// A unit waiting for the pacer: `header || inner ciphertext || trailer`, not yet
/// sealed for a hop.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PaceUnit {
    /// The unit's class.
    pub class: Class,
    /// The link it goes out on.
    pub link: LinkId,
    /// The bytes, shared across every child link.
    pub bytes: Arc<[u8]>,
    /// What the unit costs on the wire, charged once.
    pub wire_bytes: usize,
    /// When it is too late to send, in milliseconds on the source clock.
    pub deadline_ms: Option<u64>,
    /// The lane.
    pub lane: Lane,
    /// What it says of its picture, where it may go as a stream
    /// ([`super::picture`]). `None`: it goes as a datagram, whatever the link
    /// takes.
    pub picture: Option<super::picture::PictureMark>,
}

/// What the pacer did with an offered unit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Offered {
    /// Queued.
    Queued,
    /// Dropped at once, for this stable reason.
    Dropped(&'static str),
}

/// The node pacer's intake. It never waits.
pub trait PaceIntake {
    /// Offer one unit at `now_ms`.
    fn offer(&self, now_ms: u64, unit: PaceUnit) -> Offered;
}

/// Bytes the lower layers add to one chunk datagram, beyond the datagram itself:
/// the link seal (26), the link sequence (4), and the transport's framing (48 and
/// 19). Padding to the cipher block is not counted here.
pub const WIRE_FIXED_OVERHEAD: usize = 26 + 4 + 48 + 19;

/// What a unit of `unit_len` bytes (`header || inner || trailer`) costs on the
/// wire once sealed for a hop: the unit, the 16-byte outer tag, and the fixed
/// overhead. The one cost function, so a unit is charged once at wire size.
pub const fn wire_bytes(unit_len: usize) -> usize {
    unit_len + 16 + WIRE_FIXED_OVERHEAD
}

/// What [`HopLink::send`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HopSent {
    /// Handed to the link.
    Sent,
    /// Past its deadline: dropped, never sent late.
    Stale,
    /// The link would not take it for now. The counter did not move.
    Refused(MediaSendError),
}

/// Why a link cannot carry a call at all.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum LinkError {
    /// The link's limit is under the base chunk size. Every chunk is cut for the
    /// base, so a smaller link cannot carry the call.
    #[error("link carries {have} bytes, the call needs {BASE_CHUNK_PLAINTEXT}")]
    TooSmall {
        /// What the link carries.
        have: usize,
    },
    /// The link closed before the call took it: it carries nothing, whatever
    /// its size was.
    #[error("link is closed")]
    Closed,
    /// A unit is shorter than a header.
    #[error("unit is shorter than a chunk header")]
    BadUnit,
    /// The hop seal failed.
    #[error("hop seal failed: {0}")]
    Seal(SealError),
}

impl LinkError {
    /// A stable lowercase token for telemetry.
    pub const fn token(&self) -> &'static str {
        match self {
            LinkError::TooSmall { .. } => "call_link_too_small",
            LinkError::Closed => "call_link_closed",
            LinkError::BadUnit => "call_unit_malformed",
            LinkError::Seal(e) => e.token(),
        }
    }
}

/// Refuse a link that cannot carry the base chunk, by name: a closed link as
/// closed, never as too small.
pub fn require_base_mtu(out: &dyn MediaOut) -> Result<(), LinkError> {
    let have = out.mtu().ok_or(LinkError::Closed)?;
    if have < BASE_CHUNK_PLAINTEXT {
        return Err(LinkError::TooSmall { have });
    }
    Ok(())
}

/// The next hop counter of one link's sending direction.
///
/// It belongs to the link, not to a call: a call that takes over a link another
/// call used goes on from where that one is, because the far end never opens a
/// counter behind the one it expects. Clones share the counter, and
/// [`HopLink::send`] holds it for the whole send, so two calls on one link (one
/// sending its last word) stay in step with the link.
///
/// With it goes whether the link's media is divided ([`super::parts`]). That is
/// never taken back: in the older form the far end works the counter out from the
/// numbers of the datagrams, and the two are no longer in step.
#[derive(Clone, Debug, Default)]
pub struct HopCounter(Arc<Mutex<HopState>>);

#[derive(Debug, Default)]
struct HopState {
    next: u64,
    parts: bool,
}

impl HopCounter {
    /// A counter whose next value is `next`.
    pub fn at(next: u64) -> Self {
        Self(Arc::new(Mutex::new(HopState { next, parts: false })))
    }

    fn hold(&self) -> MutexGuard<'_, HopState> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// One direction of one link's hop seal: the key, the link id and the next
/// counter.
pub struct HopLink {
    key: HopKey,
    link_id: [u8; LINK_ID_LEN],
    next: HopCounter,
    sent: Sent,
    thin: Thin,
}

impl HopLink {
    /// A hop sender on a link of its own, at counter `next_seq`, which starts
    /// at 0 on a new link.
    pub fn new(key: HopKey, link_id: [u8; LINK_ID_LEN], next_seq: u64) -> Self {
        Self::on_counter(key, link_id, HopCounter::at(next_seq))
    }

    /// A hop sender that goes on from the link's own counter.
    pub fn on_counter(key: HopKey, link_id: [u8; LINK_ID_LEN], next: HopCounter) -> Self {
        Self {
            key,
            link_id,
            next,
            sent: Sent::default(),
            thin: Thin::default(),
        }
    }

    /// The far end takes divided media ([`super::parts`]): send no other from now
    /// on.
    pub fn use_parts(&mut self) {
        self.next.hold().parts = true;
    }

    /// What `unit` costs on the wire on a link of `mtu`: every datagram of it.
    pub fn wire_bytes(&self, unit: &PaceUnit, mtu: impl Fn() -> Option<usize>) -> usize {
        if !self.next.hold().parts {
            return unit.wire_bytes;
        }
        let per = mtu().unwrap_or(0).saturating_sub(PART_OVERHEAD);
        if per == 0 {
            return unit.wire_bytes;
        }
        let whole = unit.bytes.len() + 16;
        whole + whole.div_ceil(per) * (WIRE_FIXED_OVERHEAD + PART_OVERHEAD)
    }

    /// The far end says what came of what was sent here.
    pub fn reported(&mut self, now_ms: u64, r: &super::parts::Report) {
        self.sent.reported(now_ms, r);
    }

    /// Whether a piece of a picture may go out now ([`Sent::room`]). Always to an end
    /// that reports nothing.
    pub fn room(&mut self, now_ms: u64) -> bool {
        let parts = self.next.hold().parts;
        !parts || self.sent.room(now_ms)
    }

    /// Whether a sound of `of` goes out now, a second copy if `spare`: there is room
    /// ([`Sent::room_for_sound`]), or it is another speaker's turn to go without ([`Thin`]).
    /// Always to an end that reports nothing.
    ///
    /// [`Thin`]: super::thin::Thin
    pub fn sound(&mut self, now_ms: u64, of: StreamId, spare: bool) -> Goes {
        if !self.next.hold().parts {
            return Goes::Out;
        }
        let room = self.sent.room_for_sound(now_ms);
        self.thin.next(now_ms, of, spare, room)
    }

    /// When the far end last reported ([`Sent::heard_ms`]).
    pub fn heard_ms(&self) -> Option<u64> {
        self.sent.heard_ms()
    }

    /// How long the queue on the line was by the last report (ms).
    pub fn queue_ms(&self) -> u64 {
        self.sent.queue_ms()
    }

    /// What the far end's reports say of the line ([`Sent::line`]).
    pub fn line(&self, now_ms: u64) -> Option<crate::mesh::budget::LineReading> {
        self.sent.line(now_ms)
    }

    /// Send again what the far end asks for. How many went, and how many were
    /// held back, for a line that loses so much is full.
    pub fn send_again(&mut self, now_ms: u64, seqs: &[u32], out: &dyn MediaOut) -> (usize, usize) {
        let (again, over) = self.sent.again(now_ms, seqs);
        let sent = again.iter().filter(|d| out.try_send(d).is_ok()).count();
        (sent, over + again.len() - sent)
    }

    /// The counter the next datagram is sealed at.
    pub fn next_seq(&self) -> u64 {
        self.next.hold().next
    }

    /// The link's key phase changed: a new key, and the counter goes on.
    pub fn rekey(&mut self, key: HopKey) {
        self.key = key;
    }

    /// Seal `unit` for this hop and hand it to `out`.
    ///
    /// A unit past `deadline_ms` is `Stale`, never sent. The counter advances
    /// only when the datagram may have left: a refusal that sent nothing
    /// (`NotReady`, `Congested`) leaves it where it was, so the same counter is
    /// never used for two different plaintexts that both left the node.
    pub fn send(
        &mut self,
        now_ms: u64,
        unit: &PaceUnit,
        out: &dyn MediaOut,
    ) -> Result<HopSent, LinkError> {
        self.send_as(now_ms, unit, out, false)
    }

    /// [`Self::send`]; with `sound_first` the datagram is handed over as
    /// sound ([`MediaOut::try_send_sound`]). The caller says so only for a
    /// unit of sound on a link whose pictures do not go as datagrams: the
    /// far end takes datagrams by the numbers the link gave them, and one
    /// that is passed by many arrives too far behind.
    ///
    /// # Errors
    /// As [`Self::send`].
    pub fn send_as(
        &mut self,
        now_ms: u64,
        unit: &PaceUnit,
        out: &dyn MediaOut,
        sound_first: bool,
    ) -> Result<HopSent, LinkError> {
        let put = |d: &[u8]| {
            if sound_first {
                out.try_send_sound(d)
            } else {
                out.try_send(d)
            }
        };
        if unit.deadline_ms.is_some_and(|d| now_ms >= d) {
            return Ok(HopSent::Stale);
        }
        let (header, rest) = unit
            .bytes
            .split_at_checked(HEADER_LEN)
            .ok_or(LinkError::BadUnit)?;
        let mut next = self.next.hold();
        let unit_no = next.next;
        let sealed = seal_hop(&self.key, &self.link_id, unit_no, rest).map_err(LinkError::Seal)?;
        let mut datagram = Vec::with_capacity(header.len() + sealed.len());
        datagram.extend_from_slice(header);
        datagram.extend_from_slice(&sealed);
        if next.parts {
            let mtu = out.mtu().ok_or(LinkError::Closed)?;
            let parts = divide(unit_no, &datagram, mtu).ok_or(LinkError::BadUnit)?;
            for (i, part) in parts.into_iter().enumerate() {
                match put(&part) {
                    Ok(seq) => {
                        next.next = unit_no + 1;
                        let until = unit.deadline_ms.unwrap_or(u64::MAX);
                        self.sent
                            .note(now_ms, seq, unit.class == Class::Audio, until, part);
                    }
                    Err(e) => {
                        if i > 0 || !e.nothing_left() {
                            next.next = unit_no + 1;
                        }
                        return Ok(HopSent::Refused(e));
                    }
                }
            }
            return Ok(HopSent::Sent);
        }
        match put(&datagram) {
            Ok(_) => {
                next.next += 1;
                Ok(HopSent::Sent)
            }
            Err(e) if e.nothing_left() => Ok(HopSent::Refused(e)),
            Err(e) => {
                next.next += 1;
                Ok(HopSent::Refused(e))
            }
        }
    }
}

/// Test doubles for the two ports.
#[cfg(test)]
#[allow(clippy::unwrap_used)]
pub(crate) mod doubles {
    use std::cell::RefCell;

    use super::*;

    /// A link that records what it is given and can be told to refuse.
    pub struct Wire {
        pub sent: RefCell<Vec<Vec<u8>>>,
        /// Of `sent`, by place: handed over as sound.
        pub sound: RefCell<Vec<usize>>,
        pub refuse: RefCell<Option<MediaSendError>>,
        /// `None`: the link is closed.
        pub mtu: Option<usize>,
    }

    impl Wire {
        pub fn new(mtu: usize) -> Self {
            Self {
                sent: RefCell::new(Vec::new()),
                sound: RefCell::new(Vec::new()),
                refuse: RefCell::new(None),
                mtu: Some(mtu),
            }
        }

        /// A link that has closed: it reports no limit.
        pub fn closed() -> Self {
            Self {
                mtu: None,
                ..Self::new(0)
            }
        }
    }

    impl MediaOut for Wire {
        fn try_send(&self, d: &[u8]) -> Result<u32, MediaSendError> {
            if let Some(e) = *self.refuse.borrow() {
                return Err(e);
            }
            let mut sent = self.sent.borrow_mut();
            sent.push(d.to_vec());
            Ok(u32::try_from(sent.len() - 1).unwrap())
        }
        fn try_send_sound(&self, d: &[u8]) -> Result<u32, MediaSendError> {
            let seq = self.try_send(d)?;
            self.sound.borrow_mut().push(seq as usize);
            Ok(seq)
        }
        fn mtu(&self) -> Option<usize> {
            self.mtu
        }
    }

    /// A pacer intake that records what it is offered, and drops what a
    /// configured full queue would.
    pub struct Intake {
        pub offered: RefCell<Vec<(u64, PaceUnit)>>,
        pub refuse_with: RefCell<Option<&'static str>>,
    }

    impl Intake {
        pub fn new() -> Self {
            Self {
                offered: RefCell::new(Vec::new()),
                refuse_with: RefCell::new(None),
            }
        }
    }

    impl PaceIntake for Intake {
        fn offer(&self, now_ms: u64, unit: PaceUnit) -> Offered {
            if let Some(why) = *self.refuse_with.borrow() {
                return Offered::Dropped(why);
            }
            self.offered.borrow_mut().push((now_ms, unit));
            Offered::Queued
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::doubles::Wire;
    use super::*;
    use crate::call::inner::open_hop_at;

    fn unit(deadline: Option<u64>) -> PaceUnit {
        let mut b = vec![0xAA; HEADER_LEN];
        b.extend_from_slice(&[7u8; 40]);
        PaceUnit {
            class: Class::Audio,
            link: LinkId(1),
            wire_bytes: wire_bytes(b.len()),
            bytes: Arc::from(b),
            deadline_ms: deadline,
            lane: Lane::Datagram,
            picture: None,
        }
    }

    #[test]
    fn a_unit_is_sealed_for_the_hop_at_send_time_and_opens_at_its_counter() {
        let key = HopKey::from_bytes([3; 32]);
        let mut hop = HopLink::new(key.clone(), [9; 16], 5);
        let w = Wire::new(401);
        assert_eq!(hop.send(0, &unit(None), &w).unwrap(), HopSent::Sent);
        assert_eq!(hop.next_seq(), 6);
        let d = w.sent.borrow()[0].clone();
        assert_eq!(&d[..HEADER_LEN], &[0xAA; HEADER_LEN][..]);
        assert_eq!(d.len(), HEADER_LEN + 40 + 16);
        assert_eq!(
            open_hop_at(&key, &[9; 16], 5, &d[HEADER_LEN..]).unwrap(),
            vec![7u8; 40]
        );
    }

    /// Would catch a mark that changes what is sent, or one set without being
    /// asked for: the far end opens a marked datagram at the same counter and
    /// to the same bytes, and only the one the caller named is handed over as
    /// sound.
    #[test]
    fn a_unit_sent_as_sound_is_the_same_datagram_handed_over_by_the_other_door() {
        let key = HopKey::from_bytes([3; 32]);
        let mut hop = HopLink::new(key.clone(), [9; 16], 5);
        let w = Wire::new(401);
        assert_eq!(hop.send(0, &unit(None), &w).unwrap(), HopSent::Sent);
        assert_eq!(
            hop.send_as(0, &unit(None), &w, true).unwrap(),
            HopSent::Sent
        );
        assert_eq!(
            hop.send_as(0, &unit(None), &w, false).unwrap(),
            HopSent::Sent
        );
        assert_eq!(*w.sound.borrow(), vec![1], "the second, and no other");
        assert_eq!(hop.next_seq(), 8);
        for (i, d) in w.sent.borrow().iter().enumerate() {
            assert_eq!(
                open_hop_at(&key, &[9; 16], 5 + i as u64, &d[HEADER_LEN..]).unwrap(),
                vec![7u8; 40]
            );
        }
    }

    #[test]
    fn a_unit_past_its_deadline_is_stale_and_costs_no_counter() {
        let mut hop = HopLink::new(HopKey::from_bytes([3; 32]), [9; 16], 0);
        let w = Wire::new(401);
        assert_eq!(
            hop.send(1000, &unit(Some(1000)), &w).unwrap(),
            HopSent::Stale
        );
        assert_eq!(
            hop.send(2000, &unit(Some(1000)), &w).unwrap(),
            HopSent::Stale
        );
        assert!(w.sent.borrow().is_empty());
        assert_eq!(hop.next_seq(), 0);
        assert_eq!(hop.send(999, &unit(Some(1000)), &w).unwrap(), HopSent::Sent);
    }

    /// A refusal that sent nothing leaves the counter; the datagram that never
    /// left is not a nonce anyone saw. A refusal that may have sent advances it.
    #[test]
    fn the_counter_moves_only_for_what_may_have_left() {
        let mut hop = HopLink::new(HopKey::from_bytes([3; 32]), [9; 16], 0);
        let w = Wire::new(401);
        for e in [MediaSendError::Congested, MediaSendError::NotReady] {
            *w.refuse.borrow_mut() = Some(e);
            assert_eq!(hop.send(0, &unit(None), &w).unwrap(), HopSent::Refused(e));
            assert_eq!(hop.next_seq(), 0, "{e}");
        }
        for e in [MediaSendError::Closed, MediaSendError::TooLarge { max: 10 }] {
            *w.refuse.borrow_mut() = Some(e);
            hop.send(0, &unit(None), &w).unwrap();
        }
        assert_eq!(hop.next_seq(), 2);
        assert!(MediaSendError::Congested.nothing_left());
        assert!(!MediaSendError::Closed.nothing_left());
    }

    #[test]
    fn a_link_under_the_base_chunk_is_refused_by_name() {
        assert!(require_base_mtu(&Wire::new(401)).is_ok());
        assert!(require_base_mtu(&Wire::new(1206)).is_ok());
        let e = require_base_mtu(&Wire::new(400)).unwrap_err();
        assert_eq!(e, LinkError::TooSmall { have: 400 });
        assert_eq!(e.token(), "call_link_too_small");
    }

    /// Would catch a link that closed before the call took it being counted
    /// as too small: the closed link reports no limit, and is refused as
    /// closed.
    #[test]
    fn a_closed_link_is_refused_as_closed_not_as_too_small() {
        let e = require_base_mtu(&Wire::closed()).unwrap_err();
        assert_eq!(e, LinkError::Closed);
        assert_eq!(e.token(), "call_link_closed");
    }

    #[test]
    fn a_unit_shorter_than_a_header_is_refused() {
        let mut hop = HopLink::new(HopKey::from_bytes([3; 32]), [9; 16], 0);
        let mut u = unit(None);
        u.bytes = Arc::from(vec![0u8; 10]);
        assert_eq!(
            hop.send(0, &u, &Wire::new(401)).unwrap_err(),
            LinkError::BadUnit
        );
    }

    #[test]
    fn wire_cost_is_the_unit_plus_the_outer_tag_and_the_fixed_overhead() {
        assert_eq!(WIRE_FIXED_OVERHEAD, 97);
        assert_eq!(wire_bytes(385), 385 + 16 + 97);
    }

    #[test]
    fn every_token_is_lowercase_snake_case() {
        for t in [
            MediaSendError::NotReady.token(),
            MediaSendError::Congested.token(),
            MediaSendError::TooLarge { max: 1 }.token(),
            MediaSendError::Closed.token(),
            LinkError::TooSmall { have: 1 }.token(),
            LinkError::BadUnit.token(),
        ] {
            assert!(t.starts_with("call_"));
            assert!(t.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'));
        }
    }
}
