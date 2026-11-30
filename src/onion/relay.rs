//! CC 5.4.6 items 4–5 — **the relay step** (FSD/ONION_ROUTING.md §6): what a
//! relay does with one onion packet that arrived on one link. Pure of I/O:
//! the transport hands in the packet and whether its link is shaped, and
//! gets back what to do or a refusal token.
//!
//! The acceptance order, to the model `Route.tla` (`StepSpec`; branch
//! `model/45.3-rules`), whose properties `ResendAfterHold`, `ReplayRefused`,
//! `RatesBeforeDecap`, `NoMailboxIn46` and `RefusalsCounted` it holds and the
//! v45.3.1 order fails:
//! 1. the link is shaped, else [`tokens::UNSHAPED_LINK`]: before any
//!    cryptography (an unshaped link carries no onion packet);
//! 2. the link is within its rate, else [`tokens::RATE_LIMITED`]: also
//!    before any cryptography ([`RATE_PER_LINK_PER_WINDOW`]);
//! 3. the packet peels under the current hop key or, for one period of
//!    rotation overlap, the previous one ([`packet::peel`]'s refusals);
//! 4. its period is this one or the last, else [`tokens::PERIOD_MISMATCH`];
//! 5. its encapsulation is new within two periods, else [`tokens::REPLAY`],
//!    and there is room for it in this period's replay set, else
//!    [`tokens::REPLAY_SET_FULL`] ([`REPLAY_BOUND`]);
//! 6. by kind: a final packet's payload is well formed, else
//!    [`tokens::EXIT_MALFORMED`]; a mailbox deposit or fetch is refused
//!    ([`tokens::MAILBOX_UNSUPPORTED`], [`tokens::FETCH_UNSUPPORTED`]); a
//!    forward fits under the hold bound, else [`tokens::HOLD_DEFERRED`].
//!
//! **The replay tag is kept only for a packet that was accepted** (a forward
//! or a final hand-off). On v45.3.1 it was inserted at step 5, before the
//! hold check, so a packet deferred for the hold could never be sent again:
//! its resend read as a replay.
//!
//! **The replay set is a hold** (CIRISEdge#955; CC 5.3.3.5 E1 rule 9: what a
//! node holds is bounded, refuses on overflow by name and never trims). Hop
//! keys are published, so anyone can mint valid packets with fresh
//! encapsulations; each would otherwise add an entry held for two periods.
//! The set therefore holds at most [`REPLAY_BOUND`] tags per period. Past it a
//! NEW tag is refused by name, never admitted by evicting a live one: evicting
//! would forget a tag a replay could then reuse. A replay of a tag already
//! held is still [`tokens::REPLAY`], full or not. The bound is a fixed
//! process bound derived from what the shaped links can legitimately carry,
//! not a lever.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use super::packet::{self, HopSecret, FLAG_FETCH, FLAG_FINAL, FLAG_MAILBOX};
use super::tokens;

/// The tag of an onion frame on a link: `CONP` ‖ the packet.
pub const ONION_FRAME_MAGIC: [u8; 4] = *b"CONP";

/// Whether `bytes` is an onion frame.
#[must_use]
pub fn is_onion_frame(bytes: &[u8]) -> bool {
    bytes.len() >= ONION_FRAME_MAGIC.len() && bytes[..ONION_FRAME_MAGIC.len()] == ONION_FRAME_MAGIC
}

/// The frame carrying `packet`.
#[must_use]
pub fn onion_frame(packet: &[u8]) -> Vec<u8> {
    let mut f = Vec::with_capacity(ONION_FRAME_MAGIC.len() + packet.len());
    f.extend_from_slice(&ONION_FRAME_MAGIC);
    f.extend_from_slice(packet);
    f
}

/// CIRISEdge#955 — the byte rate onion packets can legitimately reach a relay
/// at: the highest class a shaped link is agreed at (`seat`,
/// `link_shaping::SEAT_BYTES_PER_S` = 33,000 B/s) on every one of the node
/// cap's eight links (`link_shaping::NODE_CAP_LINKS`). Cover is dropped at the
/// shaper and a real body is at most ρ of the rate, so this over-counts what
/// can arrive: the bound errs toward admitting.
pub const REPLAY_ADMITTED_BYTES_PER_S: u64 = 33_000 * 8;

/// CIRISEdge#955 — the most replay tags a relay holds for one period: the
/// admitted rate × the period ([`PERIOD_SECONDS`], 3,600 s) ÷ the fixed packet
/// size ([`packet::PACKET`], 15,296 B), rounded up: **62,134**. The set holds
/// this period's tags and the last's, so at most 124,268 tags; a `HashSet` of
/// 62,134 32-byte tags sits in 131,072 buckets of 33 bytes, about 4.1 MiB, so
/// the whole set stays under 8.3 MiB.
///
/// [`PERIOD_SECONDS`]: crate::transport::onion_layers::PERIOD_SECONDS
#[allow(clippy::cast_possible_truncation, clippy::cast_lossless)] // 62,134 fits; `From` is not const
pub const REPLAY_BOUND: usize = (REPLAY_ADMITTED_BYTES_PER_S
    * crate::transport::onion_layers::PERIOD_SECONDS)
    .div_ceil(packet::PACKET as u64) as usize;

const _: () = assert!(REPLAY_BOUND == 62_134);
// The bound's inputs are the shaping layer's own constants, not copies that
// can drift (the shaping layer is compiled only with the Reticulum module).
#[cfg(feature = "_reticulum-module")]
const _: () = assert!(
    REPLAY_ADMITTED_BYTES_PER_S
        == crate::transport::link_shaping::SEAT_BYTES_PER_S as u64
            * crate::transport::link_shaping::NODE_CAP_LINKS as u64
);

/// The window a link's onion packets are counted over.
pub const RATE_WINDOW: Duration = Duration::from_secs(10);

/// The most onion packets one link may deliver in a [`RATE_WINDOW`]: what the
/// highest class a shaped link is agreed at can carry in that time
/// (`link_shaping::SEAT_BYTES_PER_S`, 33,000 B/s) ÷ the fixed packet size,
/// rounded up: **22**. The same input as [`REPLAY_BOUND`], so the two agree:
/// eight links at this rate fill the replay set in about one period. It
/// over-counts what a lower class can send, so it errs toward admitting.
#[allow(clippy::cast_possible_truncation)] // 22 fits
pub const RATE_PER_LINK_PER_WINDOW: u32 = ((REPLAY_ADMITTED_BYTES_PER_S / 8)
    * RATE_WINDOW.as_secs())
.div_ceil(packet::PACKET as u64) as u32;

const _: () = assert!(RATE_PER_LINK_PER_WINDOW == 22);

/// Onion packets counted per link over the current [`RATE_WINDOW`]. A window
/// that has ended carries nothing forward, so it is dropped; the table holds
/// one entry per link that sent in the last window.
#[derive(Debug, Default)]
struct LinkRates {
    windows: HashMap<[u8; 16], (Instant, u32)>,
}

impl LinkRates {
    /// Count one packet on `link` at `now`: `false` when the link is over
    /// its share for this window.
    fn admit(&mut self, link: [u8; 16], now: Instant) -> bool {
        self.windows
            .retain(|_, (start, _)| now.saturating_duration_since(*start) < RATE_WINDOW);
        let (_, n) = self.windows.entry(link).or_insert((now, 0));
        if *n >= RATE_PER_LINK_PER_WINDOW {
            return false;
        }
        *n += 1;
        true
    }
}

/// How many packets a relay holds waiting out their delay (FSD §6).
pub const DEFAULT_HOLD_BOUND: usize = 256;
/// The longest delay a relay honours; a longer one is clamped.
pub const MAX_HOLD_DELAY: Duration = Duration::from_mins(1);

/// What the relay does with a packet it accepted.
#[derive(Debug)]
pub enum RelayAction {
    /// Hold for `delay`, then send `packet` to `next_dest` over a shaped link.
    /// The hold slot is released when `hold` drops.
    Forward {
        /// The next hop's identity destination hash.
        next_dest: [u8; 16],
        /// The mixing delay.
        delay: Duration,
        /// The peeled packet.
        packet: Vec<u8>,
        /// The hold slot.
        hold: HoldSlot,
    },
    /// The final hop of a publication: hand the payload to the store's door
    /// (CC 5.4.6 item 2). The relay holds nothing.
    Store {
        /// The publication bytes.
        payload: Vec<u8>,
    },
}

/// One held packet's slot under the hold bound; released on drop.
#[derive(Debug)]
pub struct HoldSlot(Arc<AtomicUsize>);

impl Drop for HoldSlot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// The tags a relay has decapsulated this period and the last, at most
/// `bound` per period. See [the module docs](self).
#[derive(Debug)]
struct ReplaySet {
    period: u64,
    bound: usize,
    current: HashSet<[u8; 32]>,
    previous: HashSet<[u8; 32]>,
}

impl ReplaySet {
    fn new(bound: usize) -> Self {
        Self {
            period: 0,
            bound,
            current: HashSet::new(),
            previous: HashSet::new(),
        }
    }

    /// Whether `tag`, seen in `period`, is new and there is room for it.
    /// Nothing is kept: [`Self::commit`] keeps it, once the packet is
    /// accepted.
    ///
    /// # Errors
    /// [`tokens::REPLAY`] when the tag is held (this period or the last);
    /// [`tokens::REPLAY_SET_FULL`] when this period already holds `bound`
    /// tags. Nothing held is ever evicted to make room.
    fn check(&mut self, tag: &[u8; 32], period: u64) -> Result<(), &'static str> {
        if period > self.period {
            if period == self.period + 1 {
                self.previous = std::mem::take(&mut self.current);
            } else {
                self.previous.clear();
                self.current.clear();
            }
            self.period = period;
        }
        if self.current.contains(tag) || self.previous.contains(tag) {
            return Err(tokens::REPLAY);
        }
        if self.current.len() >= self.bound {
            return Err(tokens::REPLAY_SET_FULL);
        }
        Ok(())
    }

    /// Keep `tag` (after [`Self::check`], under the same lock).
    fn commit(&mut self, tag: [u8; 32]) {
        self.current.insert(tag);
    }

    /// [`Self::check`] then [`Self::commit`]: a tag seen and kept.
    #[cfg(test)]
    fn insert(&mut self, tag: [u8; 32], period: u64) -> Result<(), &'static str> {
        self.check(&tag, period)?;
        self.commit(tag);
        Ok(())
    }

    /// Tags held, this period and the last.
    fn len(&self) -> usize {
        self.current.len() + self.previous.len()
    }
}

/// A relay: its hop secrets, its replay set and its hold bound.
pub struct OnionRelay {
    current: HopSecret,
    previous: Option<HopSecret>,
    replay: Mutex<ReplaySet>,
    rates: Mutex<LinkRates>,
    held: Arc<AtomicUsize>,
    hold_bound: usize,
}

impl std::fmt::Debug for OnionRelay {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OnionRelay")
            .field("held", &self.held.load(Ordering::Relaxed))
            .field("hold_bound", &self.hold_bound)
            .finish_non_exhaustive()
    }
}

#[allow(clippy::cast_possible_truncation)] // the period's low 32 bits, by design
const fn low32(p: u64) -> u32 {
    p as u32
}

impl OnionRelay {
    /// A relay holding `current` (and `previous` for one period of rotation
    /// overlap).
    #[must_use]
    pub fn new(current: HopSecret, previous: Option<HopSecret>) -> Self {
        Self {
            current,
            previous,
            replay: Mutex::new(ReplaySet::new(REPLAY_BOUND)),
            rates: Mutex::new(LinkRates::default()),
            held: Arc::new(AtomicUsize::new(0)),
            hold_bound: DEFAULT_HOLD_BOUND,
        }
    }

    /// With a different hold bound.
    #[must_use]
    pub fn with_hold_bound(mut self, bound: usize) -> Self {
        self.hold_bound = bound;
        self
    }

    /// A smaller replay bound, so a test can fill the set with real packets.
    #[cfg(test)]
    pub(crate) fn with_replay_bound(self, bound: usize) -> Self {
        *self
            .replay
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = ReplaySet::new(bound);
        self
    }

    /// The public hop key this relay answers to.
    #[must_use]
    pub fn hop_key(&self) -> &packet::HopKey {
        self.current.public()
    }

    /// CIRISEdge#955 — replay tags now held, this period and the last (at most
    /// twice [`REPLAY_BOUND`]).
    #[must_use]
    pub fn replay_tags_held(&self) -> usize {
        self.replay
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }

    /// Packets now held.
    #[must_use]
    pub fn held(&self) -> usize {
        self.held.load(Ordering::Acquire)
    }

    /// One packet that arrived on `link` (shaped or not) in `now_period`, at
    /// `now`.
    ///
    /// # Errors
    /// A refusal token, in the acceptance order of the module docs.
    pub fn accept_on(
        &self,
        pkt: &[u8],
        link: [u8; 16],
        link_shaped: bool,
        now_period: u64,
        now: Instant,
    ) -> Result<RelayAction, &'static str> {
        if !link_shaped {
            return Err(tokens::UNSHAPED_LINK);
        }
        if !self
            .rates
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .admit(link, now)
        {
            return Err(tokens::RATE_LIMITED);
        }
        let peeled = match packet::peel(&self.current, pkt) {
            Err(packet::OnionError::HeaderOpenFailed) if self.previous.is_some() => {
                packet::peel(self.previous.as_ref().unwrap_or(&self.current), pkt)
            }
            other => other,
        }
        .map_err(|e| e.label())?;
        let p = peeled.block.period;
        if p != low32(now_period) && p != low32(now_period.wrapping_sub(1)) {
            return Err(tokens::PERIOD_MISMATCH);
        }
        // One lock from the check to the commit: two copies of one packet
        // arriving together cannot both pass.
        let mut replay = self
            .replay
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        replay.check(&peeled.replay_tag, now_period)?;
        let flags = peeled.block.flags;
        if flags & FLAG_FINAL != 0 {
            let payload = peeled.payload().map_err(|_| tokens::EXIT_MALFORMED)?;
            replay.commit(peeled.replay_tag);
            return Ok(RelayAction::Store { payload });
        }
        if flags & FLAG_MAILBOX != 0 {
            return Err(if flags & FLAG_FETCH != 0 {
                tokens::FETCH_UNSUPPORTED
            } else {
                tokens::MAILBOX_UNSUPPORTED
            });
        }
        let prev = self.held.fetch_add(1, Ordering::AcqRel);
        let hold = HoldSlot(Arc::clone(&self.held));
        if prev >= self.hold_bound {
            // Dropping `hold` releases the slot; the tag is not kept, so the
            // sender's resend is not a replay.
            return Err(tokens::HOLD_DEFERRED);
        }
        replay.commit(peeled.replay_tag);
        Ok(RelayAction::Forward {
            next_dest: peeled.block.next_dest,
            delay: Duration::from_millis(u64::from(peeled.block.delay_ms)).min(MAX_HOLD_DELAY),
            packet: peeled.packet,
            hold,
        })
    }

    /// [`Self::accept_on`] at the present instant, each call on a link of its
    /// own, so a test of the other steps never meets the per-link rate.
    #[cfg(test)]
    pub(crate) fn accept(
        &self,
        pkt: &[u8],
        link_shaped: bool,
        now_period: u64,
    ) -> Result<RelayAction, &'static str> {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let mut link = [0u8; 16];
        link[..8].copy_from_slice(&NEXT.fetch_add(1, Ordering::Relaxed).to_be_bytes());
        self.accept_on(pkt, link, link_shaped, now_period, Instant::now())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::onion::packet::{build_packet, HopSpec, RoutingBlock};

    fn relay(n: u8) -> HopSecret {
        HopSecret::from_xwing_seed(&[n; 32]).unwrap()
    }

    fn pkt(to: &HopSecret, period: u32, final_hop: bool) -> Vec<u8> {
        let mut hops = vec![HopSpec {
            key: to.public().clone(),
            block: RoutingBlock {
                next_dest: [7; 16],
                flags: 0,
                delay_ms: 65_000,
                period,
            },
        }];
        if final_hop {
            hops[0].block.flags = FLAG_FINAL;
        } else {
            let last = relay(99);
            hops.push(HopSpec {
                key: last.public().clone(),
                block: RoutingBlock {
                    next_dest: [0; 16],
                    flags: FLAG_FINAL,
                    delay_ms: 0,
                    period,
                },
            });
        }
        build_packet(&hops, b"p").unwrap()
    }

    /// CC 5.4.6 items 4–5 — **an unshaped link carries no onion packet**: the
    /// relay refuses it by name before touching the cryptography, and the
    /// same packet on a shaped link is accepted.
    #[test]
    fn a_relay_refuses_an_onion_packet_on_an_unshaped_link() {
        let r = relay(1);
        let p = pkt(&r, 10, false);
        let relay = OnionRelay::new(relay(1), None);
        assert_eq!(
            relay.accept(&p, false, 10).unwrap_err(),
            tokens::UNSHAPED_LINK
        );
        // Even garbage is refused as unshaped first: no crypto ran.
        assert_eq!(
            relay.accept(b"junk", false, 10).unwrap_err(),
            tokens::UNSHAPED_LINK
        );
        match relay.accept(&p, true, 10).expect("shaped") {
            RelayAction::Forward {
                next_dest, delay, ..
            } => {
                assert_eq!(next_dest, [7; 16]);
                assert_eq!(delay, MAX_HOLD_DELAY, "a 65 s delay is clamped to 60 s");
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn replay_period_and_hold_bound_are_refused_by_name() {
        let r = relay(1);
        let relay = OnionRelay::new(relay(1), None).with_hold_bound(1);
        let p = pkt(&r, 10, false);
        let first = relay.accept(&p, true, 10).expect("first");
        assert_eq!(relay.held(), 1);
        assert_eq!(relay.accept(&p, true, 10).unwrap_err(), tokens::REPLAY);
        assert_eq!(
            relay.accept(&p, true, 11).unwrap_err(),
            tokens::REPLAY,
            "two periods"
        );
        let q = pkt(&r, 10, false);
        assert_eq!(
            relay.accept(&q, true, 10).unwrap_err(),
            tokens::HOLD_DEFERRED
        );
        drop(first);
        assert_eq!(relay.held(), 0);
        let old = pkt(&r, 7, false);
        assert_eq!(
            relay.accept(&old, true, 10).unwrap_err(),
            tokens::PERIOD_MISMATCH
        );
        let wrong = pkt(&relay_other(), 10, false);
        assert_eq!(
            relay.accept(&wrong, true, 10).unwrap_err(),
            "onion_hdr_open_failed"
        );
        let fin = pkt(&r, 10, true);
        assert!(matches!(
            relay.accept(&fin, true, 10),
            Ok(RelayAction::Store { payload }) if payload == b"p"
        ));
    }

    /// CIRISEdge#955 — **the bound is the admitted rate × the period**: eight
    /// shaped links at the highest class, each carrying back-to-back packets
    /// for a whole period, fit under it, and it is no looser than one packet
    /// per link of rounding.
    #[test]
    fn the_replay_bound_is_the_admitted_rate_over_one_period() {
        let per_link_per_period =
            33_000 * crate::transport::onion_layers::PERIOD_SECONDS / packet::PACKET as u64;
        let eight_links = usize::try_from(8 * per_link_per_period).unwrap();
        assert!(
            eight_links <= REPLAY_BOUND,
            "{eight_links} > {REPLAY_BOUND}"
        );
        assert!(
            REPLAY_BOUND - eight_links <= 8,
            "the bound is the rate, not slack"
        );
        assert_eq!(REPLAY_BOUND, 62_134);
    }

    fn tag(i: usize) -> [u8; 32] {
        let mut t = [0u8; 32];
        t[..8].copy_from_slice(&(i as u64).to_le_bytes());
        t[31] = 0xA5;
        t
    }

    /// CIRISEdge#955 — **a flood past the bound is refused by name and the set
    /// stays bounded** (CC 5.3.3.5 E1 rule 9), at the production bound: eight
    /// links each present three times their share of distinct tags in one
    /// period. Exactly [`REPLAY_BOUND`] are admitted, every other one is
    /// [`tokens::REPLAY_SET_FULL`], the table never grows past what the bound
    /// filled, and every admitted tag is still [`tokens::REPLAY`] afterwards,
    /// in this period and across the rotation into the next, whose own flood
    /// is bounded the same way.
    #[test]
    fn a_replay_flood_past_the_bound_is_refused_by_name_and_held_tags_stay_refused() {
        const LINKS: usize = 8;
        let mut set = ReplaySet::new(REPLAY_BOUND);
        let flood = 3 * REPLAY_BOUND;
        let (mut admitted, mut full) = (Vec::new(), 0usize);
        let mut filled_capacity = None;
        // Interleave the eight links' packets, as the shaped links deliver them.
        for i in 0..flood {
            let (link, seq) = (i % LINKS, i / LINKS);
            let t = tag(link * flood + seq);
            match set.insert(t, 10) {
                Ok(()) => admitted.push(t),
                Err(e) => {
                    assert_eq!(e, tokens::REPLAY_SET_FULL);
                    full += 1;
                    filled_capacity.get_or_insert(set.current.capacity());
                }
            }
        }
        assert_eq!(admitted.len(), REPLAY_BOUND);
        assert_eq!(full, flood - REPLAY_BOUND);
        assert_eq!(set.len(), REPLAY_BOUND);
        assert_eq!(
            Some(set.current.capacity()),
            filled_capacity,
            "the overflow allocated nothing"
        );
        // About 4.1 MiB per period at 33 bytes a bucket.
        assert!(set.current.capacity() * 33 <= 5 << 20);
        for t in &admitted {
            assert_eq!(
                set.insert(*t, 10),
                Err(tokens::REPLAY),
                "nothing was evicted"
            );
        }
        // The next period: last period's tags are still refused as replays,
        // and the new flood is bounded on its own.
        let mut admitted_next = 0usize;
        for i in 0..flood {
            match set.insert(tag(LINKS * flood + i), 11) {
                Ok(()) => admitted_next += 1,
                Err(e) => assert_eq!(e, tokens::REPLAY_SET_FULL),
            }
        }
        assert_eq!(admitted_next, REPLAY_BOUND);
        assert_eq!(set.len(), 2 * REPLAY_BOUND);
        for t in &admitted {
            assert_eq!(set.insert(*t, 11), Err(tokens::REPLAY), "across rotation");
        }
    }

    /// CIRISEdge#955 — the same through the relay step with real packets: at
    /// the bound a fresh packet is [`tokens::REPLAY_SET_FULL`], an admitted
    /// one is still [`tokens::REPLAY`], and the next period has room again
    /// while the last period's packets stay refused.
    #[test]
    fn a_full_replay_set_refuses_a_fresh_packet_and_still_refuses_a_replay() {
        let r = relay(1);
        let relay = OnionRelay::new(relay(1), None).with_replay_bound(2);
        let (a, b, c) = (pkt(&r, 10, true), pkt(&r, 10, true), pkt(&r, 10, true));
        assert!(matches!(
            relay.accept(&a, true, 10),
            Ok(RelayAction::Store { .. })
        ));
        assert!(matches!(
            relay.accept(&b, true, 10),
            Ok(RelayAction::Store { .. })
        ));
        assert_eq!(
            relay.accept(&c, true, 10).unwrap_err(),
            tokens::REPLAY_SET_FULL
        );
        assert_eq!(relay.accept(&a, true, 10).unwrap_err(), tokens::REPLAY);
        assert_eq!(relay.replay_tags_held(), 2);
        assert_eq!(relay.accept(&a, true, 11).unwrap_err(), tokens::REPLAY);
        assert_eq!(relay.accept(&b, true, 11).unwrap_err(), tokens::REPLAY);
        assert!(matches!(
            relay.accept(&c, true, 11),
            Ok(RelayAction::Store { .. })
        ));
        assert_eq!(relay.replay_tags_held(), 3);
    }

    fn relay_other() -> HopSecret {
        relay(2)
    }

    /// One period of rotation overlap: a packet built to the previous hop key
    /// still peels.
    #[test]
    fn the_previous_hop_key_is_honoured_for_one_overlap() {
        let old = relay(1);
        let p = pkt(&old, 10, true);
        let relay = OnionRelay::new(relay(2), Some(relay(1)));
        assert!(matches!(
            relay.accept(&p, true, 10),
            Ok(RelayAction::Store { .. })
        ));
    }
    /// `RatesBeforeDecap` (model `Route.tla`): a link over its share for the
    /// window is refused by name BEFORE the packet is decapsulated, so a
    /// flood on one link costs no cryptography past its share; another link
    /// is not charged for it, and the share returns with the next window.
    /// Mutation: the rate check after `peel` answers the 23rd junk packet
    /// with the peel's refusal.
    #[test]
    fn a_link_over_its_rate_is_refused_before_any_decapsulation() {
        let relay = OnionRelay::new(relay(1), None);
        let (a, b) = ([1u8; 16], [2u8; 16]);
        let t0 = Instant::now();
        for _ in 0..RATE_PER_LINK_PER_WINDOW {
            let refused = relay.accept_on(b"junk", a, true, 10, t0).unwrap_err();
            assert_ne!(refused, tokens::RATE_LIMITED, "within the share: {refused}");
        }
        assert_eq!(
            relay.accept_on(b"junk", a, true, 10, t0).unwrap_err(),
            tokens::RATE_LIMITED
        );
        // A well-formed packet on the flooded link is refused the same way.
        let r = self::relay(1);
        assert_eq!(
            relay
                .accept_on(&pkt(&r, 10, true), a, true, 10, t0)
                .unwrap_err(),
            tokens::RATE_LIMITED
        );
        // Another link has its own share.
        assert!(relay.accept_on(&pkt(&r, 10, true), b, true, 10, t0).is_ok());
        // The next window: the flooded link is served again.
        assert!(relay
            .accept_on(&pkt(&r, 10, true), a, true, 10, t0 + RATE_WINDOW)
            .is_ok());
    }

    /// `ResendAfterHold` (model `Route.tla`): a packet deferred because the
    /// hold is full keeps no replay tag, so the same packet is accepted once
    /// the hold has room; once accepted, it is a replay. Mutation: keeping
    /// the tag before the hold check (the v45.3.1 order) answers the resend
    /// `onion_replay`.
    #[test]
    fn a_packet_deferred_for_the_hold_can_be_sent_again() {
        let r = self::relay(1);
        let relay = OnionRelay::new(self::relay(1), None).with_hold_bound(1);
        let (first, second) = (pkt(&r, 10, false), pkt(&r, 10, false));
        let held = relay.accept(&first, true, 10).expect("the hold has room");
        assert_eq!(
            relay.accept(&second, true, 10).unwrap_err(),
            tokens::HOLD_DEFERRED
        );
        drop(held);
        assert!(
            matches!(
                relay.accept(&second, true, 10),
                Ok(RelayAction::Forward { .. })
            ),
            "the deferred packet is accepted when sent again"
        );
        assert_eq!(relay.accept(&second, true, 10).unwrap_err(), tokens::REPLAY);
    }

    /// `NoMailboxIn46` (model `Route.tla`): a mailbox deposit and a fetch are
    /// refused by name and nothing of them is kept, a replay tag included.
    #[test]
    fn a_mailbox_deposit_and_a_fetch_are_refused_by_name() {
        let r = self::relay(1);
        let relay = OnionRelay::new(self::relay(1), None);
        for (flags, token) in [
            (FLAG_MAILBOX, tokens::MAILBOX_UNSUPPORTED),
            (FLAG_MAILBOX | FLAG_FETCH, tokens::FETCH_UNSUPPORTED),
        ] {
            let p = build_packet(
                &[HopSpec {
                    key: r.public().clone(),
                    block: RoutingBlock {
                        next_dest: [0; 16],
                        flags,
                        delay_ms: 0,
                        period: 10,
                    },
                }],
                b"p",
            )
            .unwrap();
            assert_eq!(relay.accept(&p, true, 10).unwrap_err(), token);
            assert_eq!(
                relay.accept(&p, true, 10).unwrap_err(),
                token,
                "no tag was kept"
            );
        }
        assert_eq!(relay.replay_tags_held(), 0);
    }
}
