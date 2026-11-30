//! The pacer and the budget, connected for the runtime: one [`Pacer`] per link.
//!
//! Each link has its own class queues and its own budget ([`Pacer`] over
//! [`BudgetCore`](crate::mesh::budget::BudgetCore)). What a link rides on comes
//! from [`LinkProfile`] (`LinkLayer::link_profile`), read when the link comes
//! up and again whenever its path changes:
//!
//! - `bitrate_bps: Some(n)` is a CLAIM: the layer was told the carrier's rate.
//!   The link's budget is held in force at no more than the claim times a
//!   headroom ([`PacerConfig::headroom`], less for a half-duplex carrier) and
//!   is never above it, so a claimed carrier is never unlimited.
//! - `bitrate_bps: None` (or `Some(0)`) is NO claim. It is never read as
//!   unlimited and never as zero: the link's budget is the pacer's own
//!   measurement from the egress reading, which is the state the pacer has
//!   with no budget in force until the first reading over the bound
//!   (`EstimateRate.tla`, `FirstCutFromUse`). There is no invented default
//!   rate: a default would sit above the model's "no budget in force" start and
//!   break `FirstCutFromUse`.
//! - `mtu` sets how many link parts a frame costs ([`charge_bytes`]).
//! - `half_duplex` lowers the headroom to [`PacerConfig::half_duplex_headroom`]:
//!   a radio that cannot send and receive at once keeps its quiet moment.
//!
//! A unit is offered as PLAINTEXT frame bytes and sealed by the runtime only
//! when [`LinkPacers::poll`] releases it, so the seal's counter order is the
//! wire order (media rule R1; the Channel's replay window). It is charged once,
//! at its wire size across the link's parts.
//!
//! The wake is `PacerWake.tla`'s: the minimum over every head's time to afford
//! its charge (ceiling, strictly after now) and every head's deadline drop.
//! There is no 20 ms cap ([`LinkPacers::poll`] returns it as `wake_at`).
//!
//! This is a pure core: the clock is passed in, every table is bounded
//! ([`MAX_PACED_LINKS`]), nothing awaits.
//!
//! # What each outbound frame class is charged to ([`class_of_kind`])
//!
//! | frames | class | lane |
//! |---|---|---|
//! | `Hello`, `Have`, `Want`, `Miss`, `Request`, `Response`, `SealedAck`, `SealedRecipients`, `Call` | `Control` (never held, charged) | Channel |
//! | `Row`, `Sealed`, `Object` | `Bulk` | Channel |
//! | blob pieces (`BlobFrame::Piece`) | `Blob` (offer with a [`PieceGate`](crate::mesh::pace::PieceGate) ticket) | Channel |
//! | call audio chunks | `Audio` | Datagram |
//! | call video chunks | `Video` | Datagram |
//!
//! # RUNTIME HOOKUP
//!
//! Where this goes in `node.rs` / `peer.rs`. Nothing here edits them.
//!
//! **State.** One [`LinkPacers`] in the node's shared state behind a
//! `std::sync::Mutex` (short, never held across an await), built from
//! `MeshConfig.pacer: PacerConfig` (a new field, `Default` is right).
//!
//! **Events.**
//! 1. `LinkEvent::Up` (the raw link exists): `pacers.on_link_up(now_ms, link,
//!    layer.link_profile(link))`. `Err(PacerError::Full)`: count
//!    `mesh_pacer_links_full` and send that link's frames unpaced.
//! 2. `LinkEvent::PathChanged` (and any other event that says the path or the
//!    interface moved, such as a direct-link upgrade or a fall-back):
//!    `pacers.on_path_changed(now_ms, link, layer.link_profile(link))`. This
//!    re-reads the profile and forgets the old path's estimate.
//! 3. `LinkEvent::Closed`: `for q in pacers.on_link_closed(link) { release
//!    q.ticket on the PieceGate }`.
//! 4. Every outbound frame that today goes `seal` then `layer.send`: encode it
//!    (or take the encoded bytes), call `pacers.offer(now_ms, link, class,
//!    bytes, deadline_ms, ticket)` (or `offer_frame`) instead, and act on a
//!    returned `PaceOut` as in step 6. Seal and send only what a `PaceOut::Send`
//!    carries, in the order it arrives.
//! 5. The 100 ms observe tick (`OBSERVE_EVERY_MS`), and once at start:
//!    `if let Some(l) = pacers.on_tick(now_ms, layer.egress_age_ms()) {
//!    layer.set_egress(l.rate_bps, l.floor_bps, l.media_age_bound_ms) }`.
//! 6. After every offer, every tick and every timer wake: `let p =
//!    pacers.poll(now_ms)`; for each `PaceOut::Send(q)` seal and send `q.bytes`
//!    on `q.link` by `q.lane` and release `q.ticket`; for each `PaceOut::Drop
//!    { item, why }` count `why` (`pace_stale`, `pace_overflow`,
//!    `pace_blob_full`) and release `item.ticket`; then arm the node's timer
//!    for `p.wake_at` (one timer, replaced each time; `None` leaves it off).
//!
//! **`MeshConfig`:** `pub pacer: PacerConfig`.
//! **`MeshHandle`:** `pub fn pacer_stats(&self) -> PacerStats` (reads
//! [`LinkPacers::stats`]); nothing else.
//! **Store verbs:** none.
//! **Tokens added:** `mesh_pacer_link_unknown`, `mesh_pacer_links_full`.
//! **Left to the runtime:** the node-wide `egress_age_ms` reading is fed to
//! EVERY link's pacer (the layer has one reading, not one per link), so two
//! links on one uplink both cut when it backs up; the levers it pushes are the
//! sum over links (see [`LinkPacers::on_tick`]).

use std::collections::HashMap;
use std::sync::Arc;

use crate::mesh::budget::{BudgetCore, Class};
use crate::mesh::frame::{EncodeError, Frame};
use crate::mesh::link::{LinkHandle, LinkProfile};
use crate::mesh::pace::{
    Lane, PaceOut, Pacer, Queued, DATAGRAM_SEQ, EGRESS_MIN_RATE_BPS, EGRESS_PACE_OVER_BUDGET,
    LINK_TOKEN, PACKET_HEADER, SEAL_OVERHEAD, VIDEO_STALE_MS,
};

/// Most links paced at once.
pub const MAX_PACED_LINKS: usize = 1_024;

/// Counted when an offer names a link the pacers were not told is up.
pub const TOKEN_LINK_UNKNOWN: &str = "mesh_pacer_link_unknown";
/// Counted when a link came up with the table full: it is sent unpaced.
pub const TOKEN_LINKS_FULL: &str = "mesh_pacer_links_full";

/// Settings for [`LinkPacers`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PacerConfig {
    /// The share of a claimed carrier rate the budget may use.
    pub headroom: f64,
    /// The share of a claimed half-duplex carrier rate the budget may use.
    pub half_duplex_headroom: f64,
    /// Most links paced.
    pub max_links: usize,
}

impl Default for PacerConfig {
    fn default() -> Self {
        Self {
            headroom: 0.9,
            half_duplex_headroom: 0.5,
            max_links: MAX_PACED_LINKS,
        }
    }
}

/// Why an offer or a link-up was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PacerError {
    /// The link is not paced (never up, or closed).
    #[error("mesh_pacer_link_unknown")]
    UnknownLink,
    /// The table of paced links is full.
    #[error("mesh_pacer_links_full")]
    Full,
    /// The frame did not encode.
    #[error("{0}")]
    Encode(EncodeError),
}

impl PacerError {
    /// The telemetry token.
    #[must_use]
    pub fn token(&self) -> &'static str {
        match self {
            Self::UnknownLink => TOKEN_LINK_UNKNOWN,
            Self::Full => TOKEN_LINKS_FULL,
            Self::Encode(e) => e.token(),
        }
    }
}

/// The class a frame kind is charged to ([`Frame::kind_name`]). An unknown
/// kind is `Bulk`: held, never ahead of control.
#[must_use]
pub fn class_of_kind(kind: &str) -> Class {
    match kind {
        "mesh_hello"
        | "mesh_have"
        | "mesh_want"
        | "mesh_miss"
        | "mesh_request"
        | "mesh_response"
        | "mesh_sealed_ack"
        | "mesh_sealed_recipients"
        | "mesh_call" => Class::Control,
        _ => Class::Bulk,
    }
}

/// The class a frame is charged to.
#[must_use]
pub fn class_of_frame(frame: &Frame) -> Class {
    class_of_kind(frame.kind_name())
}

/// The lane a class rides: media on datagrams, everything else on the Channel.
#[must_use]
pub const fn lane_of(class: Class) -> Lane {
    match class {
        Class::Audio | Class::Video => Lane::Datagram,
        _ => Lane::Channel,
    }
}

/// What a frame of `plaintext_len` bytes costs on the wire over a link whose
/// largest unfragmented part is `mtu`: its bytes plus one seal, sequence, link
/// token and packet header per part (`EnvelopeCost.tla`: one cost function,
/// charged once). For one part this is [`crate::mesh::pace::wire_cost`].
#[must_use]
pub fn charge_bytes(plaintext_len: usize, mtu: usize) -> usize {
    let part = mtu.max(1);
    let parts = plaintext_len.div_ceil(part).max(1);
    plaintext_len + parts * (SEAL_OVERHEAD + DATAGRAM_SEQ + LINK_TOKEN + PACKET_HEADER)
}

/// The rate (bits/s) a profile lets the budget use, or `None` for no claim.
/// A claim of zero is no claim (never zero).
#[must_use]
#[allow(clippy::cast_precision_loss)] // bits per second, far under 2^52
pub fn claim_of(profile: &LinkProfile, cfg: &PacerConfig) -> Option<f64> {
    let n = profile.bitrate_bps.filter(|n| *n > 0)?;
    let share = if profile.half_duplex {
        cfg.half_duplex_headroom
    } else {
        cfg.headroom
    };
    let c = n as f64 * share;
    (c.is_finite() && c > 0.0).then_some(c)
}

/// The levers for the layer's egress scheduler, as `LinkLayer::set_egress`
/// takes them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Levers {
    /// The pacing rate; `None` is unpaced.
    pub rate_bps: Option<u64>,
    /// The bulk floor.
    pub floor_bps: u64,
    /// The age past which a queued media datagram is dropped (ms).
    pub media_age_bound_ms: u64,
}

/// What [`LinkPacers::poll`] decided.
#[derive(Debug, Default, PartialEq)]
pub struct Polled {
    /// Units to seal and send, and units dropped, in the order decided.
    pub out: Vec<PaceOut>,
    /// The earliest time anything waiting could change, over every link.
    /// `None`: nothing waits.
    pub wake_at: Option<u64>,
}

/// What the pacers have done.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PacerStats {
    /// Offers for a link not paced.
    pub link_unknown: u64,
    /// Links that came up with the table full.
    pub links_full: u64,
    /// Path changes handled.
    pub path_changes: u64,
}

#[derive(Debug)]
struct LinkPacer {
    pacer: Pacer,
    profile: LinkProfile,
}

/// One [`Pacer`] per link, fed by each link's profile.
#[derive(Debug)]
pub struct LinkPacers {
    cfg: PacerConfig,
    links: HashMap<LinkHandle, LinkPacer>,
    pushed: Option<Levers>,
    stats: PacerStats,
}

impl LinkPacers {
    /// No links.
    #[must_use]
    pub fn new(cfg: PacerConfig) -> Self {
        Self {
            cfg,
            links: HashMap::new(),
            pushed: None,
            stats: PacerStats::default(),
        }
    }

    /// A link came up: pace it by its profile.
    ///
    /// # Errors
    /// [`PacerError::Full`] when [`PacerConfig::max_links`] links are paced
    /// (the link is then sent unpaced).
    pub fn on_link_up(
        &mut self,
        now_ms: u64,
        link: LinkHandle,
        profile: LinkProfile,
    ) -> Result<(), PacerError> {
        if self.links.contains_key(&link) {
            // Up again for a link already paced: a path re-read, queue kept.
            self.on_path_changed(now_ms, link, profile);
            return Ok(());
        }
        if self.links.len() >= self.cfg.max_links {
            self.stats.links_full += 1;
            return Err(PacerError::Full);
        }
        let mut pacer = Pacer::new();
        pacer.set_ceiling(now_ms, claim_of(&profile, &self.cfg));
        self.links.insert(link, LinkPacer { pacer, profile });
        Ok(())
    }

    /// The link's path changed: take the new profile, forget the old path's
    /// estimate, keep the queues. An unknown link is ignored.
    pub fn on_path_changed(&mut self, now_ms: u64, link: LinkHandle, profile: LinkProfile) {
        let claim = claim_of(&profile, &self.cfg);
        if let Some(lp) = self.links.get_mut(&link) {
            lp.profile = profile;
            lp.pacer.reset_budget(now_ms, claim);
            self.stats.path_changes += 1;
        }
    }

    /// The link closed: forget it and hand back every unit it still held, so
    /// the caller can release their tickets. Nothing is sent.
    pub fn on_link_closed(&mut self, link: LinkHandle) -> Vec<Queued> {
        self.links
            .remove(&link)
            .map(|mut lp| lp.pacer.drain_all())
            .unwrap_or_default()
    }

    /// Offer a unit of plaintext frame bytes for `link`. It is charged at its
    /// wire size over the link's parts. Control comes back at once as
    /// `Some(PaceOut::Send)`; anything else is queued (`None`) unless it is
    /// refused or overflows (`Some(PaceOut::Drop)`).
    ///
    /// # Errors
    /// [`PacerError::UnknownLink`] when the link is not paced.
    pub fn offer(
        &mut self,
        now_ms: u64,
        link: LinkHandle,
        class: Class,
        bytes: Arc<[u8]>,
        deadline_ms: Option<u64>,
        ticket: Option<u64>,
    ) -> Result<Option<PaceOut>, PacerError> {
        let Some(lp) = self.links.get_mut(&link) else {
            self.stats.link_unknown += 1;
            return Err(PacerError::UnknownLink);
        };
        let mut q = Queued::new(class, link, bytes, lane_of(class), deadline_ms);
        q.wire_bytes = charge_bytes(q.bytes.len(), lp.profile.mtu);
        q.ticket = ticket;
        Ok(lp.pacer.offer(now_ms, q))
    }

    /// [`Self::offer`] for a frame: encode it and classify it by its kind.
    ///
    /// # Errors
    /// [`PacerError::Encode`], or [`PacerError::UnknownLink`].
    pub fn offer_frame(
        &mut self,
        now_ms: u64,
        link: LinkHandle,
        frame: &Frame,
        deadline_ms: Option<u64>,
    ) -> Result<Option<PaceOut>, PacerError> {
        let bytes = frame.encode().map_err(PacerError::Encode)?;
        self.offer(
            now_ms,
            link,
            class_of_frame(frame),
            Arc::from(bytes),
            deadline_ms,
            None,
        )
    }

    /// Release everything that can go now, over every link, and name the time
    /// anything left could change.
    pub fn poll(&mut self, now_ms: u64) -> Polled {
        let mut polled = Polled::default();
        for lp in self.links.values_mut() {
            while let Some(o) = lp.pacer.poll(now_ms) {
                if let PaceOut::Wake(at) = o {
                    polled.wake_at = Some(polled.wake_at.map_or(at, |w| w.min(at)));
                    break;
                }
                polled.out.push(o);
            }
        }
        polled
    }

    /// The 100 ms tick: feed the layer's egress reading to every link's
    /// pacer and return the levers to push when they changed since the last
    /// push (the first call always returns them).
    ///
    /// The levers are the sum over links: each link's pacing rate is its
    /// budget times [`EGRESS_PACE_OVER_BUDGET`] (a claimed carrier: no more
    /// than its claim), its floor is the budget's floor. If any link has no
    /// rate in force the node is unpaced (`rate_bps: None`): one unbounded
    /// link makes the node-wide scheduler unbounded.
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)] // bits/s
    pub fn on_tick(&mut self, now_ms: u64, egress_age_ms: Option<u64>) -> Option<Levers> {
        for lp in self.links.values_mut() {
            lp.pacer.observe(now_ms, egress_age_ms);
        }
        let mut rate = 0.0_f64;
        let mut floor = 0.0_f64;
        let mut unpaced = self.links.is_empty();
        for lp in self.links.values() {
            match lp.pacer.rate_bps() {
                None => unpaced = true,
                Some(r) => {
                    let paced = r * EGRESS_PACE_OVER_BUDGET;
                    let paced = lp.pacer.budget().ceiling().map_or(paced, |c| paced.min(c));
                    rate += paced;
                    floor += BudgetCore::floor_of(r);
                }
            }
        }
        let levers = Levers {
            rate_bps: if unpaced {
                None
            } else {
                Some((rate.round() as u64).max(EGRESS_MIN_RATE_BPS))
            },
            floor_bps: floor.round() as u64,
            media_age_bound_ms: VIDEO_STALE_MS,
        };
        if self.pushed == Some(levers) {
            return None;
        }
        self.pushed = Some(levers);
        Some(levers)
    }

    /// The rate in force on a link (bits/s).
    #[must_use]
    pub fn rate_bps(&self, link: LinkHandle) -> Option<f64> {
        self.links.get(&link)?.pacer.rate_bps()
    }

    /// Units waiting on a link in a class.
    #[must_use]
    pub fn queued(&self, link: LinkHandle, class: Class) -> usize {
        self.links.get(&link).map_or(0, |lp| lp.pacer.queued(class))
    }

    /// How many links are paced.
    #[must_use]
    pub fn len(&self) -> usize {
        self.links.len()
    }

    /// True when no link is paced.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.links.is_empty()
    }

    /// What the pacers have done.
    #[must_use]
    pub fn stats(&self) -> PacerStats {
        self.stats
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_precision_loss
)]
mod tests {
    use super::*;
    use crate::mesh::frame::SealedStatus;
    use crate::mesh::pace::{wire_cost, PACE_STALE};

    const L1: LinkHandle = LinkHandle(1);
    const L2: LinkHandle = LinkHandle(2);

    fn prof(bitrate: Option<u64>) -> LinkProfile {
        LinkProfile {
            bitrate_bps: bitrate,
            mtu: 100_000,
            half_duplex: false,
        }
    }

    /// Settings with no headroom cut, so a claim is the budget's rate exactly.
    fn exact() -> PacerConfig {
        PacerConfig {
            headroom: 1.0,
            half_duplex_headroom: 0.5,
            max_links: MAX_PACED_LINKS,
        }
    }

    fn bytes_for_wire(wire: usize) -> Arc<[u8]> {
        // Over one part: wire = len + 97.
        vec![0u8; wire - (SEAL_OVERHEAD + DATAGRAM_SEQ + LINK_TOKEN + PACKET_HEADER)].into()
    }

    /// A profile with no claim is not unlimited and not zero: the link is
    /// paced by its own measurement (no budget until a reading over the
    /// bound), and a claim of zero is the same as none.
    #[test]
    fn no_claim_is_neither_unlimited_nor_zero() {
        let cfg = PacerConfig::default();
        assert_eq!(claim_of(&prof(None), &cfg), None);
        assert_eq!(claim_of(&prof(Some(0)), &cfg), None);
        let mut p = LinkPacers::new(cfg);
        p.on_link_up(0, L1, prof(None)).unwrap();
        assert_eq!(p.rate_bps(L1), None, "measured, not claimed");
        // A reading over the bound brings the link's own budget into force.
        let t = p.on_tick(250, Some(1_000));
        assert!(t.is_some());
        let r = p.rate_bps(L1).expect("its own measurement");
        assert!(r > 0.0, "never zero");
    }

    /// A claimed rate puts a budget in force at once and nothing the
    /// readings do takes it above the claim or lifts it.
    #[test]
    fn a_claim_bounds_the_budget_and_keeps_one_in_force() {
        let cfg = PacerConfig::default();
        let mut p = LinkPacers::new(cfg);
        p.on_link_up(0, L1, prof(Some(100_000))).unwrap();
        let r0 = p.rate_bps(L1).expect("in force at once");
        assert!((r0 - 90_000.0).abs() < 1e-6, "claim x headroom: {r0}");
        for i in 0..400u64 {
            let age = [Some(0), Some(1_000), None, Some(50)][(i % 4) as usize];
            p.on_tick(250 * (i + 1), age);
            let r = p.rate_bps(L1).expect("a budget is always in force");
            assert!(r <= 90_000.0 + 1e-6, "never above the claim: {r}");
            assert!(r > 0.0);
        }
    }

    /// A half-duplex carrier is given less of its claim.
    #[test]
    fn half_duplex_keeps_a_quiet_moment() {
        let mut p = LinkPacers::new(PacerConfig::default());
        let mut pr = prof(Some(100_000));
        pr.half_duplex = true;
        p.on_link_up(0, L1, pr).unwrap();
        assert_eq!(p.rate_bps(L1), Some(50_000.0));
    }

    /// The path changed: the profile is read again, the old estimate is
    /// forgotten, and the queued units stay.
    #[test]
    fn a_path_change_rereads_the_profile_and_keeps_the_queue() {
        let mut p = LinkPacers::new(exact());
        p.on_link_up(0, L1, prof(Some(64_000))).unwrap();
        // Drain the bucket so a bulk unit waits.
        let _ = p
            .offer(0, L1, Class::Control, bytes_for_wire(3_000), None, None)
            .unwrap();
        assert_eq!(
            p.offer(0, L1, Class::Bulk, bytes_for_wire(600), None, None)
                .unwrap(),
            None
        );
        assert_eq!(p.queued(L1, Class::Bulk), 1);
        // The carrier moves to a faster path.
        p.on_path_changed(10, L1, prof(Some(1_000_000)));
        assert_eq!(p.rate_bps(L1), Some(1_000_000.0), "the new claim");
        assert_eq!(p.queued(L1, Class::Bulk), 1, "the queue stays");
        assert_eq!(p.stats().path_changes, 1);
        // The path loses its claim: no claim, no budget (own measurement).
        p.on_path_changed(20, L1, prof(None));
        assert_eq!(p.rate_bps(L1), None);
        assert_eq!(p.queued(L1, Class::Bulk), 1);
        // An unknown link is ignored.
        p.on_path_changed(30, L2, prof(Some(1)));
        assert_eq!(p.stats().path_changes, 2);
    }

    /// `PacerWake.tla` `floordiv`: a video unit of 9,600 bits queued behind a
    /// drained bucket at 64 bits per ms names a wake strictly after now, at
    /// the CEILING (178 ms, not 177), with no 20 ms cap, and polling there
    /// sends.
    #[test]
    fn the_wake_is_the_ceiling_with_no_cap_and_polling_there_sends() {
        let mut p = LinkPacers::new(exact());
        p.on_link_up(0, L1, prof(Some(64_000))).unwrap();
        // 15,200 bits of control leave 800 of the 16,000 in the bucket.
        let c = p
            .offer(0, L1, Class::Control, bytes_for_wire(1_900), None, None)
            .unwrap();
        assert!(matches!(c, Some(PaceOut::Send(_))));
        assert_eq!(
            p.offer(0, L1, Class::Video, bytes_for_wire(1_200), None, None)
                .unwrap(),
            None
        );
        let polled = p.poll(0);
        assert!(polled.out.is_empty());
        assert_eq!(polled.wake_at, Some(178), "ceil((12160 - 800) / 64)");
        let polled = p.poll(178);
        assert_eq!(polled.out.len(), 1);
        assert!(matches!(polled.out[0], PaceOut::Send(_)));
        assert_eq!(polled.wake_at, None);
    }

    /// A unit past its deadline is dropped by name at the poll (its wake was
    /// the deadline), and the drop carries its ticket back.
    #[test]
    fn a_deadline_drop_carries_its_ticket() {
        let mut p = LinkPacers::new(exact());
        p.on_link_up(0, L1, prof(Some(16_000))).unwrap(); // depth 4,000 bits
                                                          // A video unit above the depth can never go: its wake is its deadline.
        let r = p
            .offer(
                0,
                L1,
                Class::Video,
                bytes_for_wire(1_200),
                Some(800),
                Some(7),
            )
            .unwrap();
        assert_eq!(r, None);
        assert_eq!(p.poll(0).wake_at, Some(800));
        let polled = p.poll(800);
        match &polled.out[..] {
            [PaceOut::Drop { item, why }] => {
                assert_eq!(*why, PACE_STALE);
                assert_eq!(item.ticket, Some(7));
            }
            other => panic!("{other:?}"),
        }
    }

    /// Closing a link hands back what it held, for the tickets, and forgets
    /// it.
    #[test]
    fn a_closed_link_returns_its_held_units() {
        let mut p = LinkPacers::new(exact());
        p.on_link_up(0, L1, prof(Some(64_000))).unwrap();
        let _ = p
            .offer(0, L1, Class::Control, bytes_for_wire(3_000), None, None)
            .unwrap();
        let _ = p
            .offer(0, L1, Class::Bulk, bytes_for_wire(600), None, Some(1))
            .unwrap();
        let _ = p
            .offer(0, L1, Class::Blob, bytes_for_wire(600), None, Some(2))
            .unwrap();
        let held = p.on_link_closed(L1);
        let mut tickets: Vec<_> = held.iter().filter_map(|q| q.ticket).collect();
        tickets.sort_unstable();
        assert_eq!(tickets, vec![1, 2]);
        assert!(p.is_empty());
        assert_eq!(
            p.offer(1, L1, Class::Bulk, bytes_for_wire(600), None, None),
            Err(PacerError::UnknownLink)
        );
        assert!(p.on_link_closed(L1).is_empty(), "closed once");
    }

    /// An offer on a link not paced is refused by name and counted, and the
    /// link table is bounded.
    #[test]
    fn unknown_links_are_refused_by_name_and_the_table_is_bounded() {
        let mut p = LinkPacers::new(PacerConfig {
            max_links: 2,
            ..PacerConfig::default()
        });
        let e = p
            .offer(0, L1, Class::Bulk, bytes_for_wire(200), None, None)
            .unwrap_err();
        assert_eq!(e.token(), "mesh_pacer_link_unknown");
        assert_eq!(p.stats().link_unknown, 1);
        p.on_link_up(0, L1, prof(None)).unwrap();
        p.on_link_up(0, L2, prof(None)).unwrap();
        let full = p.on_link_up(0, LinkHandle(3), prof(None)).unwrap_err();
        assert_eq!(full.token(), "mesh_pacer_links_full");
        assert_eq!(p.len(), 2);
        assert_eq!(p.stats().links_full, 1);
        // A link already paced may come up again (a path re-read).
        p.on_link_up(1, L1, prof(Some(1_000))).unwrap();
        assert_eq!(p.len(), 2);
    }

    /// Each frame class is charged to its class and lane, once, at its wire
    /// size over the link's parts.
    #[test]
    fn frames_are_classed_and_charged_once_at_their_wire_size() {
        use crate::mesh::frame::Frame;
        for k in [
            "mesh_hello",
            "mesh_have",
            "mesh_want",
            "mesh_miss",
            "mesh_request",
            "mesh_response",
            "mesh_sealed_ack",
            "mesh_sealed_recipients",
            "mesh_call",
        ] {
            assert_eq!(class_of_kind(k), Class::Control, "{k}");
        }
        for k in ["mesh_row", "mesh_sealed", "mesh_object", "mesh_unheard_of"] {
            assert_eq!(class_of_kind(k), Class::Bulk, "{k}");
        }
        assert_eq!(class_of_frame(&Frame::Want { ids: vec![] }), Class::Control);
        assert_eq!(
            class_of_frame(&Frame::SealedAck {
                id: [0; 16],
                status: SealedStatus::Held
            }),
            Class::Control
        );
        assert_eq!(lane_of(Class::Audio), Lane::Datagram);
        assert_eq!(lane_of(Class::Video), Lane::Datagram);
        assert_eq!(lane_of(Class::Bulk), Lane::Channel);
        assert_eq!(lane_of(Class::Blob), Lane::Channel);
        // One part: the pacer core's own cost function.
        assert_eq!(charge_bytes(250, 100_000), wire_cost(250, 0));
        // Three parts of 100: three seals, tokens and headers.
        assert_eq!(
            charge_bytes(250, 100),
            250 + 3 * (SEAL_OVERHEAD + DATAGRAM_SEQ + LINK_TOKEN + PACKET_HEADER)
        );
        // An empty frame still costs one part.
        assert_eq!(charge_bytes(0, 100), wire_cost(0, 0));
        // A frame is charged once: the unit's wire size equals the function.
        let mut p = LinkPacers::new(exact());
        let mut pr = prof(Some(1_000_000));
        pr.mtu = 100;
        p.on_link_up(0, L1, pr).unwrap();
        let before = p.links[&L1].pacer.budget().taken_bits();
        let out = p
            .offer(0, L1, Class::Control, vec![0u8; 250].into(), None, None)
            .unwrap();
        let Some(PaceOut::Send(q)) = out else {
            panic!("control goes at once")
        };
        assert_eq!(q.wire_bytes, charge_bytes(250, 100));
        let after = p.links[&L1].pacer.budget().taken_bits();
        assert!((after - before - q.wire_bytes as f64 * 8.0).abs() < 1e-6);
    }

    /// The reading is fed to every link's pacer: two links with no claim both
    /// bring their own budget into force on a reading over the bound.
    #[test]
    fn the_node_wide_reading_reaches_every_link() {
        let mut p = LinkPacers::new(PacerConfig::default());
        p.on_link_up(0, L1, prof(None)).unwrap();
        p.on_link_up(0, L2, prof(None)).unwrap();
        p.on_tick(250, Some(1_000));
        assert!(p.rate_bps(L1).is_some());
        assert!(p.rate_bps(L2).is_some());
    }

    /// The levers: unpaced with no links or any link without a rate; the sum
    /// of per-link rates otherwise, a claimed link no more than its claim;
    /// returned once per change.
    #[test]
    fn the_levers_are_the_sum_and_are_pushed_once_per_change() {
        let mut p = LinkPacers::new(exact());
        let first = p.on_tick(0, None).expect("the first call returns them");
        assert_eq!(first.rate_bps, None, "no links: unpaced");
        assert_eq!(first.media_age_bound_ms, VIDEO_STALE_MS);
        assert_eq!(p.on_tick(100, None), None, "nothing changed");
        p.on_link_up(100, L1, prof(Some(100_000))).unwrap();
        // One claimed link: min(R x 2, claim) = the claim.
        let l = p.on_tick(200, None).expect("changed");
        assert_eq!(l.rate_bps, Some(100_000));
        assert_eq!(l.floor_bps, 10_000_u64.max(8_000), "floor of 100 kbit/s");
        assert_eq!(p.on_tick(300, None), None);
        // A second link with no rate in force: the node is unpaced.
        p.on_link_up(300, L2, prof(None)).unwrap();
        let l = p.on_tick(400, None).expect("changed");
        assert_eq!(l.rate_bps, None);
        // Both claimed: the sum.
        p.on_path_changed(500, L2, prof(Some(50_000)));
        let l = p.on_tick(500, None).expect("changed");
        assert_eq!(l.rate_bps, Some(150_000));
    }
}
