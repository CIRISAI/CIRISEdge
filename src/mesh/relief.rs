//! Seat relief (CIRISEdge#1108, CC 5.4.3 and 5.2, rc24 at c04f7bf8): the
//! self-reports a referrer keeps, who it may name, and in what order.
//!
//! A pure core: no I/O, no clock (time comes in as `now_ms`), every table
//! bounded. The design is `docs/design/SEAT_RELIEF_REFERRALS.md`.
//!
//! **Freshness.** A node that offers relay reports its free shaped slots and
//! its count of unsolicited inbound dials (`CSHC`) on its shaped links. The
//! referrer keeps the last report of each peer with the time it came. "A
//! free-slot report older than 600 seconds makes no node eligible"
//! ([`SLOT_REPORT_FRESH_MS`]); neither does a report of no free slot.
//!
//! **Eligibility.** A node may be named when it is announced (the store's
//! [`RelayCandidate`] list; while the store cannot answer it, a serve seat on
//! the roster: edge never infers a relay offer), it offers relay with a fresh
//! report of a free slot (a node reports slots only while it offers relay),
//! it is not listed as anonymous, and it is neither the asker nor this node.
//! Owner, class and the opt-out marker are information only. The caller adds
//! the last test: the store holds a usable route for it.
//!
//! **Order.** "A referrer never orders the nodes it names by what they report
//! of themselves. It takes the eligible nodes in turn, or in an order it seeds
//! itself." [`Referrer::pick`] orders the eligible set by
//! `SHA-256(seed || node)`, the seed this node's own, and names the nodes in
//! turn from a cursor that moves on after each pick. No self-report and no
//! shared `capacity:` record is an input to the order: [`Referrer::pick`]
//! reads a report only to decide eligibility.
//!
//! **Supply** (informative): at least one eligible slot in three must come
//! from homes and servers. [`Referrer::supply_milli`] is that share.

use std::collections::{BTreeSet, HashMap};

use sha2::{Digest, Sha256};

use super::shape::cell::ControlError;
use super::shape::{MAX_ENTRY_ROWS, MAX_REFERRALS};
use crate::store_port::{DeviceClass, PeerRef, RelayCandidate, RelayKind, RowId, StatementId};

/// A free-slot report older than this makes no node eligible (CC 5.4.3).
pub const SLOT_REPORT_FRESH_MS: u64 = 600_000;
/// Most peers whose report is kept. The oldest report goes first.
pub const SLOT_TABLE_MAX: usize = 4_096;

/// Count: a peer's free-slot report was kept.
pub const TOKEN_SLOT_REPORT: &str = "mesh_relief_slot_report";
/// Count: a new peer's report was not kept, the table being full of fresh
/// reports. A fresh report is never pushed out for a newcomer (the
/// rate limiter's rule: neither the oldest nor the newest is charged).
pub const TOKEN_SLOT_TABLE_FULL: &str = "mesh_relief_slot_table_full";
/// Count: a relay offer from an anonymous identity was refused (CC 5.4.6:
/// it proxies and relays nothing).
pub const TOKEN_SLOT_ANONYMOUS: &str = "mesh_relief_slot_report_anonymous";
/// Count: reports older than [`SLOT_REPORT_FRESH_MS`] were dropped (by the
/// number dropped).
pub const TOKEN_SLOT_STALE: &str = "mesh_relief_slot_stale";

/// The least time between two referrals to the same asker: one per window.
pub const REFERRAL_REPEAT_MS: u64 = 600_000;
/// Most askers whose last referral is remembered.
pub const REFERRED_MAX: usize = 4_096;
/// Most nodes one pick names, so the caller can drop those with no usable
/// route and still name [`MAX_REFERRALS`].
pub const PICK_MAX: usize = 8;
/// Below this share, in thousandths, the eligible slots on homes and servers
/// are short of one in three.
pub const SUPPLY_FLOOR_MILLI: u32 = 333;

/// Count: a referral was sent with at least one entry.
pub const TOKEN_REFERRED: &str = "mesh_relief_referred";
/// Count: a refusal could refer, and no node was eligible.
pub const TOKEN_REFERRAL_EMPTY: &str = "mesh_relief_referral_empty";
/// Count: a refusal sent no referral because the asker had one inside
/// [`REFERRAL_REPEAT_MS`].
pub const TOKEN_REFERRAL_REPEAT_HELD: &str = "mesh_relief_referral_repeat_held";
/// Count: a pick found the share of eligible slots on homes and servers under
/// one in three.
pub const TOKEN_SUPPLY_SHORT: &str = "mesh_relief_supply_short";
/// Count: a refusal named no node, because the link it refused closes at
/// once and no dialler decodes a referral there yet (a shaped-only refusal).
pub const TOKEN_SHAPE_REFERRAL_BARE: &str = "mesh_shape_referral_bare";
/// Count: a referral arrived from a peer that refused this node.
pub const TOKEN_REFERRAL_RECEIVED: &str = "mesh_relief_referral_received";
/// Count: a payload that started like a referral did not decode.
pub const TOKEN_REFERRAL_MALFORMED: &str = "mesh_relief_referral_malformed";
/// Count (by amount): row ids a referral named that this node did not hold,
/// handed to the referring peer's replication session.
pub const TOKEN_REFERRAL_ROWS_OFFERED: &str = "mesh_relief_referral_rows_offered";
/// Count: a class 2 `Want` was answered `Miss` because the relief lever is on
/// and a referral could name a node.
pub const TOKEN_PULL_SHED: &str = "mesh_relief_pull_shed";
/// Count: a shed pull's referral came out empty at the store (no usable route
/// or no row the asker may have), so the asker is served from then on for
/// the window. Its next want is served.
pub const TOKEN_SHED_UNREFERRED: &str = "mesh_relief_shed_unreferred";
/// Count: a `CSHR` (a referral inline, before a shaping refusal) arrived and
/// was kept.
pub const TOKEN_SHAPE_REFERRAL_RECEIVED: &str = "mesh_shape_referral_received";
/// Count: the store cannot list relay candidates; only the roster's seats
/// are candidates until it can.
pub const TOKEN_CANDIDATES_UNAVAILABLE: &str = "mesh_relief_candidates_unavailable";

/// One peer's last free-slot report, as it reported it, and when it came.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlotEntry {
    /// Shaped links the peer says it can still take.
    pub free_slots: u8,
    /// Unsolicited inbound dials the peer says it had in the last hour.
    pub inbound_dials: u16,
    /// When the report arrived, on the referrer's clock.
    pub at_ms: u64,
}

impl SlotEntry {
    /// Whether the report is no older than [`SLOT_REPORT_FRESH_MS`] at `now`.
    /// A report stamped after `now` (a clock step back) counts as fresh.
    #[must_use]
    pub const fn is_fresh(&self, now_ms: u64) -> bool {
        now_ms.saturating_sub(self.at_ms) <= SLOT_REPORT_FRESH_MS
    }

    /// Whether the report makes its node eligible at `now`: fresh, and at
    /// least one free slot.
    #[must_use]
    pub const fn makes_eligible(&self, now_ms: u64) -> bool {
        self.free_slots > 0 && self.is_fresh(now_ms)
    }
}

/// What [`SlotTable::record`] did with a report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Recorded {
    /// Kept (a peer's new report replaces its last).
    Kept,
    /// Not kept: a new peer, and every report held is fresh.
    Full,
    /// Not kept: the peer is listed as an anonymous identity.
    Anonymous,
}

/// The peers' last free-slot reports, bounded at [`SLOT_TABLE_MAX`] (about
/// 1 MiB at the bound). Memory only: no report is written to the store.
///
/// A report costs `O(log n)` in the table's size, never a scan: an index by
/// arrival time finds the oldest report. When the table is full a new peer
/// takes the place of a stale report only; with every report fresh it is
/// refused and counted, so a flood of new identities cannot push out the
/// live reports already held.
#[derive(Debug, Default, Clone)]
pub struct SlotTable {
    map: HashMap<PeerRef, SlotEntry>,
    by_age: BTreeSet<(u64, PeerRef)>,
}

impl SlotTable {
    /// An empty table.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Keep `peer`'s report, replacing its last one. A new peer in a full
    /// table takes the place of the oldest report if that one is stale, and
    /// is refused otherwise.
    pub fn record(
        &mut self,
        peer: PeerRef,
        free_slots: u8,
        inbound_dials: u16,
        now_ms: u64,
    ) -> Recorded {
        if let Some(old) = self.map.get(&peer) {
            self.by_age.remove(&(old.at_ms, peer.clone()));
        } else if self.map.len() >= SLOT_TABLE_MAX {
            let stale = self
                .by_age
                .first()
                .filter(|(at, _)| now_ms.saturating_sub(*at) > SLOT_REPORT_FRESH_MS)
                .cloned();
            let Some(oldest) = stale else {
                return Recorded::Full;
            };
            self.by_age.remove(&oldest);
            self.map.remove(&oldest.1);
        }
        self.by_age.insert((now_ms, peer.clone()));
        self.map.insert(
            peer,
            SlotEntry {
                free_slots,
                inbound_dials,
                at_ms: now_ms,
            },
        );
        Recorded::Kept
    }

    /// `peer`'s report, fresh or not.
    #[must_use]
    pub fn get(&self, peer: &PeerRef) -> Option<SlotEntry> {
        self.map.get(peer).copied()
    }

    /// `peer`'s report if it makes the peer eligible at `now`.
    #[must_use]
    pub fn eligible(&self, peer: &PeerRef, now_ms: u64) -> Option<SlotEntry> {
        self.get(peer).filter(|e| e.makes_eligible(now_ms))
    }

    /// Every peer whose report makes it eligible at `now`, in no order.
    pub fn eligible_peers(&self, now_ms: u64) -> impl Iterator<Item = (&PeerRef, &SlotEntry)> {
        self.map
            .iter()
            .filter(move |(_, e)| e.makes_eligible(now_ms))
    }

    /// Drop every report older than [`SLOT_REPORT_FRESH_MS`]; returns how
    /// many. Costs the number dropped, from the age index.
    pub fn prune(&mut self, now_ms: u64) -> usize {
        let mut n = 0;
        while let Some((at, peer)) = self.by_age.first().cloned() {
            if now_ms.saturating_sub(at) <= SLOT_REPORT_FRESH_MS {
                break;
            }
            self.by_age.remove(&(at, peer.clone()));
            self.map.remove(&peer);
            n += 1;
        }
        n
    }

    /// Reports held, fresh or not.
    #[must_use]
    pub fn len(&self) -> usize {
        self.map.len()
    }

    /// No report held.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }
}

/// Where a node's place as a candidate comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Candidacy {
    /// Why it is listed (information only).
    pub kind: RelayKind,
    /// Its device class (information only, but for the supply share).
    pub device_class: DeviceClass,
    /// The store lists it as an anonymous identity: its relay offer is
    /// refused.
    pub anonymous: bool,
}

impl Candidacy {
    /// Whether its slots count as a home's or a server's for the supply share:
    /// every class but a phone's.
    #[must_use]
    pub const fn is_home_or_server(&self) -> bool {
        !matches!(self.device_class, DeviceClass::Phone)
    }
}

/// One node a pick names, with the report that made it eligible.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Named {
    /// The node.
    pub node: PeerRef,
    /// Its report.
    pub slots: SlotEntry,
}

/// What a refusal may send: the nodes, at most [`PICK_MAX`], in the order to
/// name them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Pick {
    /// The nodes, in order.
    pub named: Vec<Named>,
}

/// The referrer's book: reports, candidates, the order's seed and cursor, and
/// the askers recently referred. Bounded throughout.
#[derive(Debug, Clone)]
pub struct Referrer {
    slots: SlotTable,
    seed: [u8; 32],
    cursor: usize,
    /// `None` while the store cannot list candidates.
    candidates: Option<HashMap<PeerRef, Candidacy>>,
    seats: BTreeSet<PeerRef>,
    referred: HashMap<PeerRef, u64>,
    /// Askers a shed could not refer, served for the window.
    unreferable: HashMap<PeerRef, u64>,
}

/// The place of `node` in the order `seed` makes.
#[must_use]
pub fn order_key(seed: &[u8; 32], node: &PeerRef) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(seed);
    h.update(node.0.as_bytes());
    h.finalize().into()
}

/// `nodes` in the order `seed` makes. Nothing about a node but its name is
/// an input.
pub fn seeded_order(seed: &[u8; 32], nodes: &mut [PeerRef]) {
    nodes.sort_by_cached_key(|n| (order_key(seed, n), n.clone()));
}

impl Referrer {
    /// A referrer whose order is seeded by `seed` (the operating system's in
    /// production).
    #[must_use]
    pub fn new(seed: [u8; 32]) -> Self {
        Self {
            slots: SlotTable::new(),
            seed,
            cursor: 0,
            candidates: None,
            seats: BTreeSet::new(),
            referred: HashMap::new(),
            unreferable: HashMap::new(),
        }
    }

    /// Keep `peer`'s free-slot report (its relay offer: a node reports slots
    /// only while it offers relay). A peer the store lists as anonymous is
    /// refused.
    pub fn record(
        &mut self,
        peer: PeerRef,
        free_slots: u8,
        inbound_dials: u16,
        now_ms: u64,
    ) -> Recorded {
        if self
            .candidates
            .as_ref()
            .and_then(|m| m.get(&peer))
            .is_some_and(|c| c.anonymous)
        {
            return Recorded::Anonymous;
        }
        self.slots.record(peer, free_slots, inbound_dials, now_ms)
    }

    /// Drop the reports older than the window; returns how many.
    pub fn prune(&mut self, now_ms: u64) -> usize {
        self.slots.prune(now_ms)
    }

    /// The reports held.
    #[must_use]
    pub fn slots(&self) -> &SlotTable {
        &self.slots
    }

    /// The store's relay candidates; `None` when it cannot list them (then
    /// only the roster's serve seats are candidates).
    pub fn set_candidates(&mut self, list: Option<Vec<RelayCandidate>>) {
        self.candidates = list.map(|v| {
            v.into_iter()
                .take(SLOT_TABLE_MAX)
                .map(|c| {
                    (
                        c.node,
                        Candidacy {
                            kind: c.kind,
                            device_class: c.device_class,
                            anonymous: c.facts.anonymous,
                        },
                    )
                })
                .collect()
        });
    }

    /// The serve seats on the roster in force.
    pub fn set_seats(&mut self, seats: Vec<PeerRef>) {
        self.seats = seats.into_iter().take(SLOT_TABLE_MAX).collect();
    }

    /// Whether `peer` is a serve seat on the roster.
    #[must_use]
    pub fn is_seat(&self, peer: &PeerRef) -> bool {
        self.seats.contains(peer)
    }

    /// The serve seats on the roster, in name order.
    #[must_use]
    pub fn seats(&self) -> Vec<PeerRef> {
        self.seats.iter().cloned().collect()
    }

    /// Why `node` may be named, if it may.
    #[must_use]
    pub fn candidacy(&self, node: &PeerRef) -> Option<Candidacy> {
        match &self.candidates {
            Some(m) => m.get(node).copied(),
            None => self.seats.contains(node).then_some(Candidacy {
                kind: RelayKind::ServeSeat,
                device_class: DeviceClass::Server,
                anonymous: false,
            }),
        }
        .filter(|c| !c.anonymous)
    }

    /// Every eligible node at `now` but `exclude`, in the seeded order.
    #[must_use]
    pub fn eligible(&self, now_ms: u64, exclude: &[&PeerRef]) -> Vec<Named> {
        let mut nodes: Vec<PeerRef> = self
            .slots
            .eligible_peers(now_ms)
            .filter(|(p, _)| !exclude.contains(p) && self.candidacy(p).is_some())
            .map(|(p, _)| p.clone())
            .collect();
        seeded_order(&self.seed, &mut nodes);
        nodes
            .into_iter()
            .filter_map(|node| {
                let slots = self.slots.get(&node)?;
                Some(Named { node, slots })
            })
            .collect()
    }

    /// The share of eligible free slots on homes and servers at `now`, in
    /// thousandths; `None` when no slot is eligible.
    #[must_use]
    pub fn supply_milli(&self, now_ms: u64) -> Option<u32> {
        let (mut all, mut home) = (0u64, 0u64);
        for (p, e) in self.slots.eligible_peers(now_ms) {
            let Some(c) = self.candidacy(p) else { continue };
            all += u64::from(e.free_slots);
            if c.is_home_or_server() {
                home += u64::from(e.free_slots);
            }
        }
        (all > 0).then(|| u32::try_from(home * 1_000 / all).unwrap_or(1_000))
    }

    /// The nodes a referral to `asker` names now: up to [`PICK_MAX`] eligible
    /// nodes, never `asker` nor `me`, taken in turn from the cursor in the
    /// seeded order. The cursor moves on by [`MAX_REFERRALS`], so the next
    /// referral names the next nodes.
    pub fn pick(&mut self, asker: Option<&PeerRef>, me: &PeerRef, now_ms: u64) -> Pick {
        let mut exclude = vec![me];
        if let Some(a) = asker {
            exclude.push(a);
        }
        let all = self.eligible(now_ms, &exclude);
        if all.is_empty() {
            return Pick::default();
        }
        let start = self.cursor % all.len();
        self.cursor = start.wrapping_add(MAX_REFERRALS);
        let named = all
            .iter()
            .cycle()
            .skip(start)
            .take(all.len().min(PICK_MAX))
            .cloned()
            .collect();
        Pick { named }
    }

    /// Whether `asker` was sent a referral inside [`REFERRAL_REPEAT_MS`]: at
    /// most one goes per window.
    #[must_use]
    pub fn referred_recently(&self, asker: &PeerRef, now_ms: u64) -> bool {
        self.referred
            .get(asker)
            .is_some_and(|t| now_ms.saturating_sub(*t) < REFERRAL_REPEAT_MS)
    }

    /// Book a referral sent to `asker` now. The table is bounded at
    /// [`REFERRED_MAX`]: expired entries go first, then the oldest.
    pub fn book_referral(&mut self, asker: &PeerRef, now_ms: u64) {
        book_window(&mut self.referred, asker, now_ms);
    }

    /// Whether a shed pull from `asker` could carry a referral now: no shed
    /// of it came out empty inside the window, and some node is eligible.
    /// With none, the pull is served ("a shed with an empty referral set
    /// serves"). A shed is not held by the one-per-window rule: every shed
    /// pull carries its referral, as every shed must.
    #[must_use]
    pub fn can_refer(&self, asker: &PeerRef, me: &PeerRef, now_ms: u64) -> bool {
        if self
            .unreferable
            .get(asker)
            .is_some_and(|t| now_ms.saturating_sub(*t) < REFERRAL_REPEAT_MS)
        {
            return false;
        }
        self.slots
            .eligible_peers(now_ms)
            .any(|(p, _)| p != asker && p != me && self.candidacy(p).is_some())
    }

    /// A shed of `asker` found no node to name at the store: serve it for the
    /// window.
    pub fn hold_unreferable(&mut self, asker: &PeerRef, now_ms: u64) {
        book_window(&mut self.unreferable, asker, now_ms);
    }
}

/// Stamp `key` at `now` in a table bounded at [`REFERRED_MAX`]: expired
/// entries go first, then the oldest.
fn book_window(m: &mut HashMap<PeerRef, u64>, key: &PeerRef, now_ms: u64) {
    if !m.contains_key(key) && m.len() >= REFERRED_MAX {
        m.retain(|_, t| now_ms.saturating_sub(*t) < REFERRAL_REPEAT_MS);
        if m.len() >= REFERRED_MAX {
            if let Some(oldest) = m
                .iter()
                .min_by(|a, b| a.1.cmp(b.1).then_with(|| a.0.cmp(b.0)))
                .map(|(p, _)| p.clone())
            {
                m.remove(&oldest);
            }
        }
    }
    m.insert(key.clone(), now_ms);
}

// ---------------------------------------------------------------- the lever

/// The relief lever (`relief.shed_pulls`): a lease the host pulls, as every
/// shed lever is ([`crate::load_levers`]). While it holds, a class 2 `Want`
/// from a peer that is not a serve seat is answered `Miss` and a referral,
/// and only when the referral can name a node: with no eligible node the
/// pull is served. A pull holds at most [`crate::load_levers::LEASE_MAX`];
/// a host that stops renewing leaves the node serving. Off at start.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ShedLease {
    until_ms: u64,
}

impl ShedLease {
    /// Pull for `lease_ms` from `now` (renewing), at most the lever lease
    /// bound; `0` releases. Returns the lease held, in milliseconds.
    pub fn pull(&mut self, now_ms: u64, lease_ms: u64) -> u64 {
        let max = u64::try_from(crate::load_levers::LEASE_MAX.as_millis()).unwrap_or(u64::MAX);
        let held = lease_ms.min(max);
        self.until_ms = if held == 0 {
            0
        } else {
            now_ms.saturating_add(held)
        };
        held
    }

    /// Whether the lever holds at `now`.
    #[must_use]
    pub const fn on(&self, now_ms: u64) -> bool {
        now_ms < self.until_ms
    }
}

// ---------------------------------------------------------------- config

/// The default time between two revocation checks: 15 minutes, the model's
/// recommendation (a mean exposure of about 8 minutes).
pub const DEFAULT_REVOCATION_CHECK_MS: u64 = 900_000;

/// What `MeshConfig.relief` sets. The relief lever is not here: it is a
/// lease the host pulls ([`ShedLease`], `MeshHandle::pull_shed_pulls`), never
/// a setting left on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReliefConfig {
    /// The time between two revocation checks, in milliseconds; `0` turns the
    /// check off.
    pub revocation_check_interval_ms: u64,
}

impl Default for ReliefConfig {
    fn default() -> Self {
        Self {
            revocation_check_interval_ms: DEFAULT_REVOCATION_CHECK_MS,
        }
    }
}

// --------------------------------------------------- two-source revocations

/// Count: a revocation check ran.
pub const TOKEN_REVOCATION_CHECK: &str = "mesh_revocation_check";
/// Count: a revocation check had one source only (no second node to ask).
pub const TOKEN_REVOCATION_ONE_SOURCE: &str = "mesh_revocation_check_one_source";
/// Count: a revocation check came due with no node to ask.
pub const TOKEN_REVOCATION_NO_SOURCE: &str = "mesh_revocation_check_no_source";
/// Count: a source refused the check (an old peer: no handler).
pub const TOKEN_REVOCATION_SOURCE_REFUSED: &str = "mesh_revocation_source_refused";
/// Count: a source was busy or did not answer the check.
pub const TOKEN_REVOCATION_SOURCE_UNANSWERED: &str = "mesh_revocation_source_unanswered";
/// Count (by amount): revocation ids a source listed that this node did not
/// hold, handed to that source's replication session.
pub const TOKEN_REVOCATION_IDS_OFFERED: &str = "mesh_revocation_ids_offered";
/// Count: a `REVOCATION_IDS` request was served.
pub const TOKEN_REVOCATION_SERVED: &str = "mesh_revocation_ids_served";
/// Count: a `REVOCATION_IDS` request or answer did not decode.
pub const TOKEN_REVOCATION_MALFORMED: &str = "mesh_revocation_ids_malformed";

/// The sources of one revocation check.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CheckPlan {
    /// One or two nodes, a serve seat first when one is reachable.
    pub sources: Vec<PeerRef>,
    /// Whether the first source is a serve seat.
    pub with_seat: bool,
}

/// When to check for revocations, and whom to ask (CC 5.2, *Two sources for
/// revocations*): two sources at every check, never one, a reachable serve
/// seat and a peer, or two peers when no seat can be reached; the peer a
/// different one at each check where there is another to ask.
#[derive(Debug, Clone)]
pub struct RevocationCheck {
    interval_ms: u64,
    next_ms: Option<u64>,
    seat_turn: usize,
    peer_turn: usize,
}

impl RevocationCheck {
    /// A check every `interval_ms` (`0`: never).
    #[must_use]
    pub const fn new(interval_ms: u64) -> Self {
        Self {
            interval_ms,
            next_ms: None,
            seat_turn: 0,
            peer_turn: 0,
        }
    }

    /// Whether a check is due at `now`. The first is due one interval after
    /// the first call, so a node that just started has links to ask.
    pub fn due(&mut self, now_ms: u64) -> bool {
        if self.interval_ms == 0 {
            return false;
        }
        match self.next_ms {
            None => {
                self.next_ms = Some(now_ms.saturating_add(self.interval_ms));
                false
            }
            Some(t) => now_ms >= t,
        }
    }

    /// The sources of the check due now, from the serve seats with a link up
    /// (`seats`) and every other attributed peer (`peers`; a seat in it is a
    /// peer too). The next check is one interval on, whatever this one finds.
    pub fn plan(&mut self, now_ms: u64, seats: &[PeerRef], peers: &[PeerRef]) -> CheckPlan {
        self.next_ms = Some(now_ms.saturating_add(self.interval_ms));
        let mut seats: Vec<PeerRef> = seats.to_vec();
        seats.sort();
        seats.dedup();
        let mut sources = Vec::with_capacity(2);
        let with_seat = !seats.is_empty();
        if with_seat {
            sources.push(seats[self.seat_turn % seats.len()].clone());
            self.seat_turn = self.seat_turn.wrapping_add(1);
        }
        let mut pool: Vec<PeerRef> = peers
            .iter()
            .filter(|p| !sources.contains(p))
            .cloned()
            .collect();
        pool.sort();
        pool.dedup();
        let want = 2 - sources.len();
        if !pool.is_empty() {
            let start = self.peer_turn % pool.len();
            for p in pool.iter().cycle().skip(start).take(want.min(pool.len())) {
                sources.push(p.clone());
            }
            self.peer_turn = start.wrapping_add(want);
        }
        CheckPlan { sources, with_seat }
    }
}

// ----------------------------------------------------- REVOCATION_IDS wire

/// The request kind that lists a source's revocation ids.
pub const REVOCATION_IDS_KIND: u32 = 0x5245_564b; // "REVK"
/// Most ids in one answer: 33 bytes each, inside the 8 KiB payload.
pub const REVOCATION_IDS_PAGE: usize = 192;
/// Most pages one source is asked for in one check.
pub const REVOCATION_IDS_MAX_PAGES: u32 = 32;
const REVQ_MAGIC: [u8; 4] = *b"CRVQ";
const REVA_MAGIC: [u8; 4] = *b"CRVA";
const REV_VERSION: u8 = 0x01;
const CURSOR_LEN: usize = 8 + 32;

/// A position in a source's list of revocations: the store's cursor.
pub type RevCursor = crate::store_port::Cursor;

fn put_cursor(out: &mut Vec<u8>, c: Option<&RevCursor>) {
    match c {
        None => out.push(0),
        Some(c) => {
            out.push(1);
            out.extend_from_slice(&c.admitted_us.to_be_bytes());
            out.extend_from_slice(&c.statement_id);
        }
    }
}

fn get_cursor(rest: &mut &[u8]) -> Result<Option<RevCursor>, ControlError> {
    match take(rest, 1)?[0] {
        0 => Ok(None),
        1 => {
            let b = take(rest, CURSOR_LEN)?;
            let mut us = [0u8; 8];
            us.copy_from_slice(&b[..8]);
            let mut id = [0u8; 32];
            id.copy_from_slice(&b[8..]);
            Ok(Some(RevCursor {
                admitted_us: i64::from_be_bytes(us),
                statement_id: id,
            }))
        }
        _ => Err(ControlError::OutOfRange { field: "cursor" }),
    }
}

/// The request: `CRVQ`, version, then the cursor (`0`, or `1` and
/// `admitted_us` i64 and `statement_id[32]`).
#[must_use]
pub fn encode_rev_request(after: Option<&RevCursor>) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + 1 + CURSOR_LEN);
    out.extend_from_slice(&REVQ_MAGIC);
    out.push(REV_VERSION);
    put_cursor(&mut out, after);
    out
}

/// Decode a request: the cursor to list after (`None`: from the start).
///
/// # Errors
/// A wrong magic or version, a bad cursor flag, a cut message or trailing
/// bytes.
pub fn decode_rev_request(bytes: &[u8]) -> Result<Option<RevCursor>, ControlError> {
    let mut rest = bytes;
    let head = take(&mut rest, 5)?;
    if head[..4] != REVQ_MAGIC {
        return Err(ControlError::BadMagic);
    }
    if head[4] != REV_VERSION {
        return Err(ControlError::BadVersion);
    }
    let c = get_cursor(&mut rest)?;
    if rest.is_empty() {
        Ok(c)
    } else {
        Err(ControlError::WrongLength)
    }
}

/// One answer: the ids (with their serving class) and where the next page
/// starts, `None` when this was the last.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RevAnswer {
    /// At most [`REVOCATION_IDS_PAGE`] ids.
    pub ids: Vec<(StatementId, u8)>,
    /// The next page's cursor.
    pub next: Option<RevCursor>,
}

/// The answer: `CRVA`, version, count u16, count times `statement_id[32]`
/// and class u8, then the next cursor as in the request.
#[must_use]
pub fn encode_rev_answer(a: &RevAnswer) -> Vec<u8> {
    let ids = &a.ids[..a.ids.len().min(REVOCATION_IDS_PAGE)];
    let mut out = Vec::with_capacity(7 + ids.len() * 33 + 1 + CURSOR_LEN);
    out.extend_from_slice(&REVA_MAGIC);
    out.push(REV_VERSION);
    out.extend_from_slice(&u16::try_from(ids.len()).unwrap_or(u16::MAX).to_be_bytes());
    for (id, class) in ids {
        out.extend_from_slice(&id.0);
        out.push(*class);
    }
    put_cursor(&mut out, a.next.as_ref());
    out
}

/// Decode an answer; `None` when it is not one.
#[must_use]
pub fn decode_rev_answer(bytes: &[u8]) -> Option<RevAnswer> {
    let mut rest = bytes;
    let head = take(&mut rest, 7).ok()?;
    if head[..4] != REVA_MAGIC || head[4] != REV_VERSION {
        return None;
    }
    let n = usize::from(u16::from_be_bytes([head[5], head[6]]));
    if n > REVOCATION_IDS_PAGE {
        return None;
    }
    let mut ids = Vec::with_capacity(n);
    for _ in 0..n {
        let b = take(&mut rest, 33).ok()?;
        let mut id = [0u8; 32];
        id.copy_from_slice(&b[..32]);
        ids.push((StatementId(id), b[32]));
    }
    let next = get_cursor(&mut rest).ok()?;
    rest.is_empty().then_some(RevAnswer { ids, next })
}

// ------------------------------------------------------------------ CSRI

/// Magic of a referral by reference: the `CSHR` entry with its rows named by
/// id, for the replication and request planes (an old decoder takes at most
/// 8 KiB there, and a referral to a peer being shed should cost little).
pub const REFS_MAGIC: [u8; 4] = *b"CSRI";
/// The version byte of a `CSRI`.
pub const REFS_VERSION: u8 = 0x01;
const REFS_HEAD: usize = 6;
const REF_ROW: usize = 64;
/// The longest `CSRI`: three entries of eight rows.
pub const MAX_REFS_BYTES: usize = REFS_HEAD + MAX_REFERRALS * (4 + MAX_ENTRY_ROWS * REF_ROW);

/// The request id of the `Response` that carries a referral after a
/// replication `Miss`. No request of this node ever has it, so an old peer
/// drops the response as answering none of its requests; a new one reads it
/// as the sender's referral.
pub const REFERRAL_ID: [u8; 16] = *b"CIRIS-referral01";

/// One node a `CSRI` names: its report, as it reported it, and the ids of the
/// rows that let the asker reach it (its key record and route row).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefEntry {
    /// Shaped links the node reports free.
    pub free_slots: u8,
    /// Unsolicited inbound dials the node reports for the last hour.
    pub inbound_dials: u16,
    /// One to [`MAX_ENTRY_ROWS`] rows, by row id and statement id.
    pub rows: Vec<(RowId, StatementId)>,
}

/// A referral by reference.
///
/// Layout: `CSRI`, version, count u8 (0 to 3), then per entry `free_slots`
/// u8, `inbound_dials` u16, n u8 (1 to 8), and n times `row_id[32]`,
/// `statement_id[32]`. Unsigned advice: the asker checks every row it names
/// against its own trust root.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ReferralRefs {
    /// At most [`MAX_REFERRALS`] entries.
    pub entries: Vec<RefEntry>,
}

impl ReferralRefs {
    /// Encode.
    ///
    /// # Errors
    /// More than [`MAX_REFERRALS`] entries, or an entry with no row or more
    /// than [`MAX_ENTRY_ROWS`].
    pub fn encode(&self) -> Result<Vec<u8>, ControlError> {
        if self.entries.len() > MAX_REFERRALS {
            return Err(ControlError::OutOfRange { field: "count" });
        }
        let mut out = Vec::with_capacity(MAX_REFS_BYTES);
        out.extend_from_slice(&REFS_MAGIC);
        out.push(REFS_VERSION);
        out.push(
            u8::try_from(self.entries.len())
                .map_err(|_| ControlError::OutOfRange { field: "count" })?,
        );
        for e in &self.entries {
            if e.rows.is_empty() || e.rows.len() > MAX_ENTRY_ROWS {
                return Err(ControlError::OutOfRange { field: "rows" });
            }
            out.push(e.free_slots);
            out.extend_from_slice(&e.inbound_dials.to_be_bytes());
            out.push(
                u8::try_from(e.rows.len())
                    .map_err(|_| ControlError::OutOfRange { field: "rows" })?,
            );
            for (row, id) in &e.rows {
                out.extend_from_slice(&row.0);
                out.extend_from_slice(&id.0);
            }
        }
        Ok(out)
    }

    /// Decode exactly one `CSRI`.
    ///
    /// # Errors
    /// A wrong magic or version, a count or row count out of range, a short
    /// message or trailing bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, ControlError> {
        if bytes.len() > MAX_REFS_BYTES {
            return Err(ControlError::TooLarge);
        }
        let mut rest = bytes;
        let head = take(&mut rest, REFS_HEAD)?;
        if head[0..4] != REFS_MAGIC {
            return Err(ControlError::BadMagic);
        }
        if head[4] != REFS_VERSION {
            return Err(ControlError::BadVersion);
        }
        let count = usize::from(head[5]);
        if count > MAX_REFERRALS {
            return Err(ControlError::OutOfRange { field: "count" });
        }
        let mut entries = Vec::with_capacity(count);
        for _ in 0..count {
            let hd = take(&mut rest, 4)?;
            let n = usize::from(hd[3]);
            if n == 0 || n > MAX_ENTRY_ROWS {
                return Err(ControlError::OutOfRange { field: "rows" });
            }
            let mut rows = Vec::with_capacity(n);
            for _ in 0..n {
                let r = take(&mut rest, REF_ROW)?;
                let mut row = [0u8; 32];
                let mut id = [0u8; 32];
                row.copy_from_slice(&r[..32]);
                id.copy_from_slice(&r[32..]);
                rows.push((RowId(row), StatementId(id)));
            }
            entries.push(RefEntry {
                free_slots: hd[0],
                inbound_dials: u16::from_be_bytes([hd[1], hd[2]]),
                rows,
            });
        }
        if !rest.is_empty() {
            return Err(ControlError::WrongLength);
        }
        Ok(Self { entries })
    }

    /// Whether `bytes` starts like a `CSRI`.
    #[must_use]
    pub fn is_refs(bytes: &[u8]) -> bool {
        bytes.starts_with(&REFS_MAGIC)
    }
}

fn take<'a>(rest: &mut &'a [u8], n: usize) -> Result<&'a [u8], ControlError> {
    if rest.len() < n {
        return Err(ControlError::WrongLength);
    }
    let (h, t) = rest.split_at(n);
    *rest = t;
    Ok(h)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pr(n: u32) -> PeerRef {
        PeerRef::new(&format!("peer-{n}"))
    }

    /// Catches a window that is off by one either way, or a zero-slot report
    /// that makes a node eligible.
    #[test]
    fn a_report_older_than_600_s_or_with_no_free_slot_makes_no_node_eligible() {
        let mut t = SlotTable::new();
        t.record(pr(1), 3, 9, 1_000);
        t.record(pr(2), 0, 0, 1_000);
        assert!(t.eligible(&pr(1), 1_000).is_some());
        assert!(t.eligible(&pr(1), 1_000 + SLOT_REPORT_FRESH_MS).is_some());
        assert!(t.eligible(&pr(1), 1_001 + SLOT_REPORT_FRESH_MS).is_none());
        assert!(t.eligible(&pr(2), 1_000).is_none());
        // A later report renews the window and replaces the counts.
        t.record(pr(1), 1, 4, 500_000);
        let e = t.eligible(&pr(1), 1_001 + SLOT_REPORT_FRESH_MS).unwrap();
        assert_eq!((e.free_slots, e.inbound_dials), (1, 4));
        // A clock that stepped back keeps a report fresh, never stale.
        assert!(t.eligible(&pr(1), 0).is_some());
    }

    /// Catches a table that grows without bound, a flood of new identities
    /// that pushes out live reports, a stale report kept over a newcomer, or
    /// an age index that drifts from the table (a renewed report must not
    /// be pruned on its old time).
    #[test]
    fn the_table_is_bounded_and_a_newcomer_takes_only_a_stale_place() {
        let mut t = SlotTable::new();
        for n in 0..u32::try_from(SLOT_TABLE_MAX).unwrap() {
            assert_eq!(t.record(pr(n), 1, 0, 10 + u64::from(n)), Recorded::Kept);
        }
        assert_eq!(t.len(), SLOT_TABLE_MAX);
        // Every report fresh: the newcomer is refused and nothing moves.
        assert_eq!(t.record(pr(999_999), 1, 0, 50_000), Recorded::Full);
        assert_eq!(t.len(), SLOT_TABLE_MAX);
        assert!(t.get(&pr(0)).is_some() && t.get(&pr(999_999)).is_none());
        // Replacing a held peer evicts nobody, and renews its age.
        assert_eq!(t.record(pr(0), 2, 0, 700_000), Recorded::Kept);
        assert_eq!(t.len(), SLOT_TABLE_MAX);
        // Peer 1's report (at 11) is stale at 700_012: the newcomer takes its
        // place, and only its.
        assert_eq!(t.record(pr(999_999), 1, 0, 700_012), Recorded::Kept);
        assert!(t.get(&pr(1)).is_none());
        assert!(t.get(&pr(0)).is_some() && t.get(&pr(2)).is_some());
        assert_eq!(t.len(), SLOT_TABLE_MAX);
        // Peer 0 was renewed at 700_000: a prune at 700_012 keeps it.
        let dropped = t.prune(700_012);
        assert_eq!(dropped, SLOT_TABLE_MAX - 2);
        assert!(t.get(&pr(0)).is_some() && t.get(&pr(999_999)).is_some());
        assert_eq!(t.map.len(), t.by_age.len());
    }

    /// Catches a prune that keeps a stale report or drops a fresh one.
    #[test]
    fn prune_drops_only_stale_reports() {
        let mut t = SlotTable::new();
        t.record(pr(1), 1, 0, 0);
        t.record(pr(2), 1, 0, 100_000);
        assert_eq!(t.prune(SLOT_REPORT_FRESH_MS + 1), 1);
        assert!(t.get(&pr(1)).is_none() && t.get(&pr(2)).is_some());
        assert_eq!(t.eligible_peers(SLOT_REPORT_FRESH_MS + 1).count(), 1);
    }

    fn cand(n: u32, kind: RelayKind, class: DeviceClass) -> RelayCandidate {
        let mut id = [0u8; 32];
        id[..4].copy_from_slice(&n.to_be_bytes());
        RelayCandidate {
            node: pr(n),
            ..RelayCandidate::announced(id, kind, class)
        }
    }

    fn me() -> PeerRef {
        PeerRef::new("me")
    }

    fn names(p: &Pick) -> Vec<PeerRef> {
        p.named.iter().map(|n| n.node.clone()).collect()
    }

    /// Catches a referrer that names a node the store does not list as a
    /// relay candidate, a stale or slotless one, the asker or itself; or one
    /// that, with no store answer, names anything but a roster seat.
    #[test]
    fn only_fresh_listed_candidates_with_a_free_slot_are_named() {
        let mut r = Referrer::new([3; 32]);
        for n in 1..=6 {
            r.record(pr(n), 2, 0, 1_000);
        }
        r.record(me(), 5, 0, 1_000);
        r.record(pr(7), 2, 0, 0);
        r.record(pr(8), 0, 0, 1_000);
        r.set_seats(vec![pr(5)]);
        // No store answer: only the roster seat.
        assert_eq!(names(&r.pick(None, &me(), 1_000)), vec![pr(5)]);
        r.set_candidates(Some(vec![
            cand(1, RelayKind::Home, DeviceClass::Laptop),
            cand(2, RelayKind::Home, DeviceClass::Phone),
            cand(3, RelayKind::ServeSeat, DeviceClass::Server),
            cand(7, RelayKind::Home, DeviceClass::Laptop),
            cand(8, RelayKind::Home, DeviceClass::Laptop),
            RelayCandidate {
                node: me(),
                ..cand(99, RelayKind::ServeSeat, DeviceClass::Server)
            },
        ]));
        let now = 1 + SLOT_REPORT_FRESH_MS;
        let mut got = names(&r.pick(Some(&pr(3)), &me(), now));
        got.sort();
        // 7 is stale, 8 has no slot, 3 asked, 4 to 6 are not listed (5 is a
        // seat, but the store's list is the answer now), and never this node.
        assert_eq!(got, vec![pr(1), pr(2)]);
    }

    /// Witnesses `CLM-referral-order-not-self-report` (CC 5.4.3, rc24
    /// c04f7bf8): "A referrer never orders the nodes it names by what they
    /// report of themselves." Catches an order led by a self-report: the same
    /// eligible set must be named in the same order whatever slots and dials
    /// each reports, and a different seed must be able to order it otherwise.
    #[test]
    fn clm_referral_order_not_self_report_the_order_is_seeded() {
        let run = |seed: [u8; 32], loud: bool| {
            let mut r = Referrer::new(seed);
            r.set_candidates(Some(
                (1..=8)
                    .map(|n| cand(n, RelayKind::Home, DeviceClass::Laptop))
                    .collect(),
            ));
            for n in 1..=8u32 {
                let (free, dials) = if loud {
                    (
                        u8::try_from(n * 30).unwrap(),
                        u16::try_from(n * 900).unwrap(),
                    )
                } else {
                    (1, 0)
                };
                r.record(pr(n), free, dials, 0);
            }
            names(&r.pick(None, &me(), 0))
        };
        let quiet = run([9; 32], false);
        assert_eq!(quiet.len(), 8);
        assert_eq!(run([9; 32], true), quiet, "a self-report moved a node");
        assert!(
            (0u8..32).any(|s| run([s; 32], false) != quiet),
            "the seed orders nothing"
        );
        let mut by_name = quiet.clone();
        by_name.sort();
        let mut seeded = by_name.clone();
        seeded_order(&[9; 32], &mut seeded);
        assert_eq!(seeded, quiet);
    }

    /// Catches a referrer that names the same nodes first every time: the
    /// eligible nodes are taken in turn, three on from the last pick, and
    /// every one is named first within a round.
    #[test]
    fn nodes_are_named_in_turn() {
        let mut r = Referrer::new([1; 32]);
        r.set_candidates(Some(
            (1..=5)
                .map(|n| cand(n, RelayKind::Home, DeviceClass::Laptop))
                .collect(),
        ));
        for n in 1..=5 {
            r.record(pr(n), 1, 0, 0);
        }
        let order = names(&r.pick(None, &me(), 0));
        assert_eq!(order.len(), 5);
        let mut firsts = vec![order[0].clone()];
        for i in 1..5usize {
            let p = names(&r.pick(None, &me(), 0));
            assert_eq!(p[0], order[(i * MAX_REFERRALS) % 5], "pick {i}");
            firsts.push(p[0].clone());
        }
        firsts.sort();
        firsts.dedup();
        assert_eq!(firsts.len(), 5, "every node leads once in five picks");
    }

    /// Catches a supply share that counts a phone as a home or server, or
    /// weights nodes and not slots.
    #[test]
    fn supply_is_the_share_of_eligible_slots_on_homes_and_servers() {
        let mut r = Referrer::new([0; 32]);
        assert_eq!(r.supply_milli(0), None);
        r.set_candidates(Some(vec![
            cand(1, RelayKind::Home, DeviceClass::Laptop),
            cand(2, RelayKind::Home, DeviceClass::Phone),
            cand(3, RelayKind::ServeSeat, DeviceClass::Service),
        ]));
        r.record(pr(1), 1, 0, 0);
        r.record(pr(2), 6, 0, 0);
        r.record(pr(3), 1, 0, 0);
        assert_eq!(r.supply_milli(0), Some(250));
        assert!(r.supply_milli(0).unwrap() < SUPPLY_FLOOR_MILLI);
        r.record(pr(2), 2, 0, 0);
        assert_eq!(r.supply_milli(0), Some(500));
    }

    /// Catches a relay offer kept from an identity the store lists as
    /// anonymous (CC 5.4.6: it proxies and relays nothing), or such a node
    /// named; and an opted-out, unowned or phone node left out (CC rc24: the
    /// opt-out marker, owner and class are information only).
    #[test]
    fn an_anonymous_offer_is_refused_and_no_other_fact_narrows_the_set() {
        let mut r = Referrer::new([4; 32]);
        let mut anon = cand(1, RelayKind::Home, DeviceClass::Laptop);
        anon.facts.anonymous = true;
        let mut opted = cand(2, RelayKind::Home, DeviceClass::Phone);
        opted.facts.opted_out = true;
        opted.facts.owner_bound = false;
        r.set_candidates(Some(vec![
            anon,
            opted,
            cand(3, RelayKind::ServeSeat, DeviceClass::Server),
        ]));
        assert_eq!(r.record(pr(1), 4, 0, 0), Recorded::Anonymous);
        assert!(r.slots().get(&pr(1)).is_none());
        assert_eq!(r.record(pr(2), 1, 0, 0), Recorded::Kept);
        assert_eq!(r.record(pr(3), 1, 0, 0), Recorded::Kept);
        let mut got = names(&r.pick(None, &me(), 0));
        got.sort();
        assert_eq!(got, vec![pr(2), pr(3)]);
    }

    /// Catches a shed with an empty referral set: a pull may be shed only
    /// when a referral can name a node, and never after a shed of it came
    /// out empty at the store.
    #[test]
    fn a_pull_is_sheddable_only_while_a_referral_can_name_a_node() {
        let mut r = Referrer::new([5; 32]);
        r.set_candidates(Some(vec![
            cand(1, RelayKind::Home, DeviceClass::Laptop),
            cand(2, RelayKind::Home, DeviceClass::Laptop),
        ]));
        assert!(!r.can_refer(&pr(9), &me(), 0), "no report: nothing to name");
        r.record(pr(1), 1, 0, 0);
        assert!(!r.can_refer(&pr(1), &me(), 0), "the asker is never named");
        assert!(r.can_refer(&pr(9), &me(), 0));
        assert!(
            !r.can_refer(&pr(9), &me(), SLOT_REPORT_FRESH_MS + 1),
            "stale"
        );
        // A referral inside the window does not stop the next shed: each shed
        // carries its own.
        r.book_referral(&pr(9), 0);
        assert!(r.can_refer(&pr(9), &me(), 1));
        r.hold_unreferable(&pr(8), 0);
        assert!(!r.can_refer(&pr(8), &me(), 1));
        assert!(r.can_refer(&pr(8), &me(), REFERRAL_REPEAT_MS));
    }

    /// Catches a lever left on by a host that stopped renewing, a lease
    /// over the lever bound, or a release that does not release.
    #[test]
    fn the_relief_lever_is_a_lease_that_walks_back_to_off() {
        let max = u64::try_from(crate::load_levers::LEASE_MAX.as_millis()).unwrap();
        let mut l = ShedLease::default();
        assert!(!l.on(0), "off at start");
        assert_eq!(l.pull(1_000, 60_000), 60_000);
        assert!(l.on(60_999) && !l.on(61_000));
        assert_eq!(l.pull(2_000, 10 * max), max);
        assert!(l.on(1_999 + max) && !l.on(2_000 + max));
        assert_eq!(l.pull(3_000, 0), 0);
        assert!(!l.on(3_000));
    }

    /// Catches an asker sent a referral on every refusal, or never again.
    #[test]
    fn an_asker_gets_one_referral_per_window() {
        let mut r = Referrer::new([0; 32]);
        assert!(!r.referred_recently(&pr(1), 0));
        r.book_referral(&pr(1), 0);
        assert!(r.referred_recently(&pr(1), REFERRAL_REPEAT_MS - 1));
        assert!(!r.referred_recently(&pr(2), 1));
        assert!(!r.referred_recently(&pr(1), REFERRAL_REPEAT_MS));
        for n in 10..10 + u32::try_from(REFERRED_MAX).unwrap() {
            r.book_referral(&pr(n), REFERRAL_REPEAT_MS + 5);
        }
        assert!(r.referred.len() <= REFERRED_MAX);
        assert!(r.referred_recently(&pr(10), REFERRAL_REPEAT_MS + 6));
    }

    fn full_refs() -> ReferralRefs {
        ReferralRefs {
            entries: (0..MAX_REFERRALS)
                .map(|e| RefEntry {
                    free_slots: u8::try_from(e).unwrap(),
                    inbound_dials: 0xBEEF,
                    rows: (0..MAX_ENTRY_ROWS)
                        .map(|r| {
                            let b = u8::try_from(e * 16 + r).unwrap();
                            (RowId([b; 32]), StatementId([b ^ 0xFF; 32]))
                        })
                        .collect(),
                })
                .collect(),
        }
    }

    /// Catches a `CSRI` that does not round-trip, or whose largest form does
    /// not fit the opaque payload an old peer's decoder accepts (a `Busy`
    /// response over it would close that peer's link).
    #[test]
    fn a_referral_by_reference_round_trips_and_fits_an_old_peers_payload() {
        let r = full_refs();
        let b = r.encode().unwrap();
        assert_eq!(b.len(), MAX_REFS_BYTES);
        const { assert!(MAX_REFS_BYTES <= crate::mesh::frame::MAX_OPAQUE_PAYLOAD) };
        assert_eq!(ReferralRefs::decode(&b).unwrap(), r);
        assert!(ReferralRefs::is_refs(&b));
        let empty = ReferralRefs::default().encode().unwrap();
        assert_eq!(empty, b"CSRI\x01\x00".to_vec());
        assert_eq!(
            ReferralRefs::decode(&empty).unwrap(),
            ReferralRefs::default()
        );
    }

    /// Catches a decoder that takes a wrong magic or version, a count or row
    /// count out of range, a cut message or trailing bytes.
    #[test]
    fn a_malformed_referral_by_reference_is_refused() {
        let b = full_refs().encode().unwrap();
        let mut x = b.clone();
        x[0] = b'X';
        assert_eq!(ReferralRefs::decode(&x), Err(ControlError::BadMagic));
        let mut x = b.clone();
        x[4] = 2;
        assert_eq!(ReferralRefs::decode(&x), Err(ControlError::BadVersion));
        let mut x = b.clone();
        x[5] = 4;
        assert!(matches!(
            ReferralRefs::decode(&x),
            Err(ControlError::OutOfRange { .. })
        ));
        let mut x = b.clone();
        x[9] = 0;
        assert!(matches!(
            ReferralRefs::decode(&x),
            Err(ControlError::OutOfRange { .. })
        ));
        assert_eq!(
            ReferralRefs::decode(&b[..b.len() - 1]),
            Err(ControlError::WrongLength)
        );
        let mut x = ReferralRefs::default().encode().unwrap();
        x.push(0);
        assert_eq!(ReferralRefs::decode(&x), Err(ControlError::WrongLength));
        let too_many = ReferralRefs {
            entries: vec![full_refs().entries[0].clone(); MAX_REFERRALS + 1],
        };
        assert!(too_many.encode().is_err());
        assert_ne!(REFERRAL_ID, [0; 16]);
    }

    /// Witnesses `CLM-revocation-two-sources` (CC 5.2, rc24 c04f7bf8): every
    /// check asks a reachable serve seat and a peer, a different peer each
    /// time. Catches a check that asks one source while two can be asked,
    /// skips a reachable seat, or asks the same peer at two checks in a row
    /// while another could be asked.
    #[test]
    fn clm_revocation_two_sources_every_check_asks_a_seat_and_a_new_peer() {
        let mut c = RevocationCheck::new(DEFAULT_REVOCATION_CHECK_MS);
        assert!(!c.due(0), "the first check waits one interval");
        assert!(!c.due(DEFAULT_REVOCATION_CHECK_MS - 1));
        assert!(c.due(DEFAULT_REVOCATION_CHECK_MS));
        let seat = pr(100);
        let peers = vec![pr(1), pr(2), pr(3), seat.clone()];
        let mut last: Option<PeerRef> = None;
        let mut asked = Vec::new();
        for k in 0..6u64 {
            let now = DEFAULT_REVOCATION_CHECK_MS * (k + 1);
            let p = c.plan(now, std::slice::from_ref(&seat), &peers);
            assert!(p.with_seat);
            assert_eq!(p.sources.len(), 2);
            assert_eq!(p.sources[0], seat);
            assert_ne!(p.sources[1], seat);
            assert_ne!(
                Some(&p.sources[1]),
                last.as_ref(),
                "check {k} repeated its peer"
            );
            last = Some(p.sources[1].clone());
            asked.push(p.sources[1].clone());
            assert!(!c.due(now + DEFAULT_REVOCATION_CHECK_MS - 1));
        }
        asked.sort();
        asked.dedup();
        assert_eq!(asked, vec![pr(1), pr(2), pr(3)], "every peer gets its turn");
        // No seat reachable: two peers, never the same pair twice running
        // while there is a third.
        let mut c = RevocationCheck::new(1);
        let mut prev: Vec<PeerRef> = Vec::new();
        for k in 0..4 {
            let p = c.plan(k, &[], &[pr(1), pr(2), pr(3)]);
            assert!(!p.with_seat);
            assert_eq!(p.sources.len(), 2);
            assert_ne!(p.sources[0], p.sources[1]);
            assert_ne!(p.sources, prev);
            prev = p.sources;
        }
        // One node to ask: one source, said so by the plan's length.
        assert_eq!(c.plan(9, &[], &[pr(1)]).sources, vec![pr(1)]);
        assert_eq!(
            c.plan(9, std::slice::from_ref(&seat), std::slice::from_ref(&seat))
                .sources,
            vec![seat]
        );
        assert!(c.plan(9, &[], &[]).sources.is_empty());
        assert!(!RevocationCheck::new(0).due(u64::MAX), "0 turns it off");
    }

    /// Catches a `REVOCATION_IDS` request or answer that does not round-trip,
    /// takes trailing bytes, or overflows the 8 KiB payload at a full page.
    #[test]
    fn revocation_ids_round_trip_and_a_full_page_fits_the_payload() {
        let c = RevCursor {
            admitted_us: -7,
            statement_id: [9; 32],
        };
        for after in [None, Some(c)] {
            let q = encode_rev_request(after.as_ref());
            assert_eq!(decode_rev_request(&q), Ok(after));
            let mut x = q.clone();
            x.push(0);
            assert_eq!(decode_rev_request(&x), Err(ControlError::WrongLength));
        }
        let a = RevAnswer {
            ids: (0..REVOCATION_IDS_PAGE)
                .map(|n| (StatementId([u8::try_from(n).unwrap(); 32]), 0))
                .collect(),
            next: Some(c),
        };
        let b = encode_rev_answer(&a);
        assert!(b.len() <= crate::mesh::frame::MAX_OPAQUE_PAYLOAD);
        assert_eq!(decode_rev_answer(&b), Some(a));
        assert_eq!(decode_rev_answer(&b[..b.len() - 1]), None);
        assert_eq!(decode_rev_answer(b"CRVQ\x01"), None);
    }
}
