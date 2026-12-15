//! Node-wide admission for link bring-up: a pure core (rules H8 and H9).
//!
//! Events in, verdicts out. The clock is passed in, every table is bounded,
//! and nothing here does I/O. The per-key ledger is `rate_limit.rs`.
//!
//! * **H8.** At most `max_raw_links` links not yet keyed: a new one past the
//!   cap closes the OLDEST raw link. At most `max_unattributed` keyed but
//!   unattributed links: a new one past the cap closes the oldest. An
//!   unattributed link closes `unattributed_ttl_ms` after keying unless it is
//!   promoted. A raw link has no identity to charge, so oldest-first (bounded
//!   by the link layer's handshake deadline) is the only identity-free choice,
//!   and a flood cannot lock out a newcomer.
//! * **H9.** Decapsulation work in flight is bounded. BEFORE the handshake
//!   verifies only identity-free limits apply: one handshake per link, and a
//!   node-wide window. AFTER the confirmation verifies, the PROVEN key is
//!   charged (a smaller quota for a key with no stored route, a larger one for
//!   one with a route). A claimed but unproven key is never charged and never
//!   picks a pool: charging it would let anyone holding a public key record
//!   spend its owner's budget (`HonestNotStarvedByClaim`).
//!
//! # Calls the node driver makes (H-T8)
//!
//! `Admission::on` with, per link: `RawUp` when a raw link appears;
//! `HandshakeStart` before taking a decap permit for the first handshake
//! message (act on `Allow`, or close on `Close`); `HandshakeDone` when the CPU
//! step finishes, success or not; `Verified` once the confirmation verifies,
//! with the proven key and whether the store holds a route for it; `Keyed`
//! when the link is keyed; `Promoted` on attribution of a link that was keyed
//! unattributed; `Closed` whenever a link goes away; `Tick` on each
//! `WakeAt`. A `Close` action means: close that link now. The core has
//! already forgotten it, and a later `Closed` for it is harmless.

use std::collections::{BTreeMap, HashMap};

use super::link::LinkHandle;
use crate::rate_limit::{Class, Policy, Quota, RateLimiter};
use crate::store_port::PeerRef;

/// Close: the raw-link table is full; this is the oldest raw link.
pub const TOKEN_RAW_FULL: &str = "mesh_admit_raw_full";
/// Close: the unattributed table is full; this is the oldest.
pub const TOKEN_STRANGER_FULL: &str = "mesh_admit_stranger_full";
/// Close: the link stayed unattributed past its lifetime.
pub const TOKEN_UNATTRIBUTED_TTL: &str = "mesh_admit_unattributed_ttl";
/// Close: a second handshake began on one link.
pub const TOKEN_SECOND_HANDSHAKE: &str = "mesh_admit_second_handshake";
/// Close: the node-wide handshake window is spent.
pub const TOKEN_NODE_WINDOW: &str = "mesh_admit_node_window";
/// Close: too much decapsulation work is already in flight.
pub const TOKEN_DECAP_BUSY: &str = "mesh_admit_decap_busy";
/// Close: a proven key is past its handshake budget.
pub const TOKEN_KEY_WINDOW: &str = "mesh_admit_key_window";
/// Close: an event named a link the table does not hold.
pub const TOKEN_UNKNOWN_LINK: &str = "mesh_admit_unknown_link";

/// Limits of one [`Admission`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdmitConfig {
    /// Most links not yet keyed.
    pub max_raw_links: usize,
    /// Most keyed but unattributed links.
    pub max_unattributed: usize,
    /// How long a keyed link may stay unattributed, in milliseconds.
    pub unattributed_ttl_ms: u64,
    /// Length of a rate window, in milliseconds (whole seconds are used).
    pub window_ms: u64,
    /// Handshakes the node admits per window before any proof.
    pub node_per_window: u32,
    /// Handshakes per window for a proven key with no stored route.
    pub per_stranger_key: u32,
    /// Handshakes per window for a proven key with a stored route.
    pub per_standing_key: u32,
    /// Decapsulations that may run at once.
    pub decap_permits: usize,
    /// Handshakes allowed to wait for a permit, beyond those running.
    pub decap_queue: usize,
    /// Most proven keys tracked.
    pub keys_tracked: usize,
}

impl Default for AdmitConfig {
    fn default() -> Self {
        Self {
            max_raw_links: 1_024,
            max_unattributed: 512,
            unattributed_ttl_ms: 120_000,
            window_ms: 10_000,
            node_per_window: 256,
            per_stranger_key: 16,
            per_standing_key: 64,
            decap_permits: 2,
            decap_queue: 64,
            keys_tracked: 4_096,
        }
    }
}

/// Something that happened to a link.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdmitEvent {
    /// A raw link exists.
    RawUp {
        /// The link.
        link: LinkHandle,
        /// The caller's clock, in milliseconds.
        now_ms: u64,
    },
    /// The first handshake message arrived. No key is named: a claim selects
    /// a route to encapsulate to and nothing else.
    HandshakeStart {
        /// The link.
        link: LinkHandle,
        /// The caller's clock, in milliseconds.
        now_ms: u64,
    },
    /// A decapsulation finished (success or not).
    HandshakeDone {
        /// The link.
        link: LinkHandle,
    },
    /// The confirmation verified. `key` is PROVEN.
    Verified {
        /// The link.
        link: LinkHandle,
        /// The proven key.
        key: PeerRef,
        /// Whether the store holds a route for it.
        standing: bool,
        /// The caller's clock, in milliseconds.
        now_ms: u64,
    },
    /// The link is keyed.
    Keyed {
        /// The link.
        link: LinkHandle,
        /// Whether it is already attributed to a peer.
        attributed: bool,
        /// The caller's clock, in milliseconds.
        now_ms: u64,
    },
    /// A keyed unattributed link was attributed.
    Promoted {
        /// The link.
        link: LinkHandle,
    },
    /// The link is gone.
    Closed {
        /// The link.
        link: LinkHandle,
    },
    /// Time passed.
    Tick {
        /// The caller's clock, in milliseconds.
        now_ms: u64,
    },
}

/// What the caller must do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdmitAction {
    /// The step may proceed (take a decap permit and decapsulate, or go on).
    Allow {
        /// The link.
        link: LinkHandle,
    },
    /// Close this link now.
    Close {
        /// The link.
        link: LinkHandle,
        /// One of the `TOKEN_*` constants.
        token: &'static str,
    },
    /// Feed a `Tick` at or after this time.
    WakeAt {
        /// The time, in milliseconds.
        now_ms: u64,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    Raw,
    Unattributed { keyed_at: u64 },
    Attributed,
}

#[derive(Debug)]
struct LinkState {
    stage: Stage,
    seq: u64,
    handshakes: u8,
    in_flight: bool,
}

/// The admission core.
#[derive(Debug)]
pub struct Admission {
    cfg: AdmitConfig,
    links: HashMap<LinkHandle, LinkState>,
    raw: BTreeMap<u64, LinkHandle>,
    unattributed: BTreeMap<(u64, u64), LinkHandle>,
    seq: u64,
    in_flight: usize,
    node: RateLimiter<()>,
    keys: RateLimiter<PeerRef>,
    last_wake: Option<u64>,
}

fn secs(ms: u64) -> u64 {
    ms / 1_000
}

impl Admission {
    /// An empty admission table.
    pub fn new(cfg: AdmitConfig) -> Self {
        let window = secs(cfg.window_ms).max(1);
        let node = RateLimiter::new(Policy::quota(cfg.node_per_window, window, 1));
        let keys = RateLimiter::new(Policy::tiered(
            Quota::new(cfg.per_stranger_key, window),
            Quota::new(cfg.per_standing_key.max(cfg.per_stranger_key), window),
            cfg.keys_tracked.max(1),
        ));
        Self {
            cfg,
            links: HashMap::new(),
            raw: BTreeMap::new(),
            unattributed: BTreeMap::new(),
            seq: 0,
            in_flight: 0,
            node,
            keys,
            last_wake: None,
        }
    }

    /// Links held, in every stage.
    pub fn links(&self) -> usize {
        self.links.len()
    }

    /// Links not yet keyed.
    #[cfg(test)]
    pub fn raw_links(&self) -> usize {
        self.raw.len()
    }

    /// Keyed but unattributed links.
    #[cfg(test)]
    pub fn unattributed_links(&self) -> usize {
        self.unattributed.len()
    }

    /// Decapsulations running or waiting.
    #[cfg(test)]
    pub fn decaps_in_flight(&self) -> usize {
        self.in_flight
    }

    /// Proven keys the ledger tracks.
    pub fn keys_tracked(&self) -> usize {
        self.keys.tracked()
    }

    /// Feed one event; get the verdicts.
    pub fn on(&mut self, ev: AdmitEvent) -> Vec<AdmitAction> {
        let mut out = Vec::new();
        match ev {
            AdmitEvent::RawUp { link, .. } => self.raw_up(link, &mut out),
            AdmitEvent::HandshakeStart { link, now_ms } => {
                self.handshake_start(link, now_ms, &mut out);
            }
            AdmitEvent::HandshakeDone { link } => self.release(link),
            AdmitEvent::Verified {
                link,
                key,
                standing,
                now_ms,
            } => self.verified(link, &key, standing, now_ms, &mut out),
            AdmitEvent::Keyed {
                link,
                attributed,
                now_ms,
            } => self.keyed(link, attributed, now_ms, &mut out),
            AdmitEvent::Promoted { link } => self.promoted(link),
            AdmitEvent::Closed { link } => self.forget(link),
            AdmitEvent::Tick { now_ms } => self.tick(now_ms, &mut out),
        }
        self.wake(&mut out);
        out
    }

    fn next_seq(&mut self) -> u64 {
        self.seq = self.seq.wrapping_add(1);
        self.seq
    }

    fn release(&mut self, link: LinkHandle) {
        if let Some(l) = self.links.get_mut(&link) {
            if l.in_flight {
                l.in_flight = false;
                self.in_flight = self.in_flight.saturating_sub(1);
            }
        }
    }

    /// Drop a link from every table.
    fn forget(&mut self, link: LinkHandle) {
        self.release(link);
        if let Some(l) = self.links.remove(&link) {
            match l.stage {
                Stage::Raw => {
                    self.raw.remove(&l.seq);
                }
                Stage::Unattributed { keyed_at } => {
                    self.unattributed.remove(&(keyed_at, l.seq));
                }
                Stage::Attributed => {}
            }
        }
    }

    fn close(&mut self, link: LinkHandle, token: &'static str, out: &mut Vec<AdmitAction>) {
        self.forget(link);
        out.push(AdmitAction::Close { link, token });
    }

    fn raw_up(&mut self, link: LinkHandle, out: &mut Vec<AdmitAction>) {
        if self.links.contains_key(&link) {
            return;
        }
        let seq = self.next_seq();
        self.links.insert(
            link,
            LinkState {
                stage: Stage::Raw,
                seq,
                handshakes: 0,
                in_flight: false,
            },
        );
        self.raw.insert(seq, link);
        while self.raw.len() > self.cfg.max_raw_links {
            let Some(oldest) = self.raw.values().next().copied() else {
                break;
            };
            self.close(oldest, TOKEN_RAW_FULL, out);
        }
    }

    fn handshake_start(&mut self, link: LinkHandle, now_ms: u64, out: &mut Vec<AdmitAction>) {
        let Some(l) = self.links.get_mut(&link) else {
            out.push(AdmitAction::Close {
                link,
                token: TOKEN_UNKNOWN_LINK,
            });
            return;
        };
        // Cheap, identity-free checks in order: this link, the node window,
        // then work in flight.
        if l.handshakes >= 1 {
            self.close(link, TOKEN_SECOND_HANDSHAKE, out);
            return;
        }
        l.handshakes = 1;
        if !self.node.check(&(), secs(now_ms)).is_allowed() {
            self.close(link, TOKEN_NODE_WINDOW, out);
            return;
        }
        if self.in_flight >= self.cfg.decap_permits.max(1) + self.cfg.decap_queue {
            self.close(link, TOKEN_DECAP_BUSY, out);
            return;
        }
        if let Some(l) = self.links.get_mut(&link) {
            l.in_flight = true;
            self.in_flight += 1;
        }
        out.push(AdmitAction::Allow { link });
    }

    fn verified(
        &mut self,
        link: LinkHandle,
        key: &PeerRef,
        standing: bool,
        now_ms: u64,
        out: &mut Vec<AdmitAction>,
    ) {
        // Promotion clears the key's spend, so do it once, not per handshake.
        if standing && self.keys.class_of(key) != Class::Promoted {
            self.keys.promote(key);
        }
        if self.keys.check(key, secs(now_ms)).is_allowed() {
            out.push(AdmitAction::Allow { link });
        } else {
            self.close(link, TOKEN_KEY_WINDOW, out);
        }
    }

    fn keyed(
        &mut self,
        link: LinkHandle,
        attributed: bool,
        now_ms: u64,
        out: &mut Vec<AdmitAction>,
    ) {
        let Some(l) = self.links.get_mut(&link) else {
            out.push(AdmitAction::Close {
                link,
                token: TOKEN_UNKNOWN_LINK,
            });
            return;
        };
        if let Stage::Raw = l.stage {
            self.raw.remove(&l.seq);
        } else {
            return;
        }
        if attributed {
            l.stage = Stage::Attributed;
            return;
        }
        l.stage = Stage::Unattributed { keyed_at: now_ms };
        let seq = l.seq;
        self.unattributed.insert((now_ms, seq), link);
        while self.unattributed.len() > self.cfg.max_unattributed {
            let Some(oldest) = self.unattributed.values().next().copied() else {
                break;
            };
            self.close(oldest, TOKEN_STRANGER_FULL, out);
        }
    }

    fn promoted(&mut self, link: LinkHandle) {
        let Some(l) = self.links.get_mut(&link) else {
            return;
        };
        if let Stage::Unattributed { keyed_at } = l.stage {
            self.unattributed.remove(&(keyed_at, l.seq));
            l.stage = Stage::Attributed;
        }
    }

    fn tick(&mut self, now_ms: u64, out: &mut Vec<AdmitAction>) {
        let ttl = self.cfg.unattributed_ttl_ms;
        let expired: Vec<LinkHandle> = self
            .unattributed
            .iter()
            .take_while(|((at, _), _)| at.saturating_add(ttl) <= now_ms)
            .map(|(_, l)| *l)
            .collect();
        for link in expired {
            self.close(link, TOKEN_UNATTRIBUTED_TTL, out);
        }
    }

    fn wake(&mut self, out: &mut Vec<AdmitAction>) {
        let next = self
            .unattributed
            .keys()
            .next()
            .map(|(at, _)| at.saturating_add(self.cfg.unattributed_ttl_ms));
        if next != self.last_wake {
            self.last_wake = next;
            if let Some(t) = next {
                out.push(AdmitAction::WakeAt { now_ms: t });
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn l(n: u64) -> LinkHandle {
        LinkHandle(n)
    }

    fn closes(acts: &[AdmitAction]) -> Vec<(LinkHandle, &'static str)> {
        acts.iter()
            .filter_map(|a| match a {
                AdmitAction::Close { link, token } => Some((*link, *token)),
                _ => None,
            })
            .collect()
    }

    fn allowed(acts: &[AdmitAction]) -> bool {
        acts.iter().any(|a| matches!(a, AdmitAction::Allow { .. }))
    }

    fn key(n: u32) -> PeerRef {
        PeerRef::new(&format!("urn:key:{n}"))
    }

    fn big() -> AdmitConfig {
        AdmitConfig {
            node_per_window: 1_000_000,
            decap_permits: 1_000,
            ..AdmitConfig::default()
        }
    }

    /// Catches a raw table that refuses the newcomer, or closes a keyed link.
    /// Property: HonestFirstContactCompletesUnderFlood, TablesBounded (H8).
    #[test]
    fn the_1025th_raw_link_closes_the_oldest_raw_link_never_a_keyed_one() {
        let mut a = Admission::new(big());
        a.on(AdmitEvent::RawUp {
            link: l(0),
            now_ms: 0,
        });
        a.on(AdmitEvent::Keyed {
            link: l(0),
            attributed: false,
            now_ms: 0,
        });
        for i in 1..=1_024 {
            let acts = a.on(AdmitEvent::RawUp {
                link: l(i),
                now_ms: 0,
            });
            assert!(closes(&acts).is_empty());
        }
        let acts = a.on(AdmitEvent::RawUp {
            link: l(2_000),
            now_ms: 0,
        });
        assert_eq!(closes(&acts), vec![(l(1), TOKEN_RAW_FULL)]);
        assert_eq!(a.raw_links(), 1_024);
        assert_eq!(a.unattributed_links(), 1);
    }

    /// Catches an unattributed table that closes an attributed link or lets
    /// the table grow. Property: TablesBounded (H8).
    #[test]
    fn the_513th_unattributed_link_closes_the_oldest_unattributed_never_an_attributed_one() {
        let mut a = Admission::new(big());
        a.on(AdmitEvent::RawUp {
            link: l(9_999),
            now_ms: 0,
        });
        a.on(AdmitEvent::Keyed {
            link: l(9_999),
            attributed: true,
            now_ms: 0,
        });
        for i in 0..512 {
            a.on(AdmitEvent::RawUp {
                link: l(i),
                now_ms: 0,
            });
            let acts = a.on(AdmitEvent::Keyed {
                link: l(i),
                attributed: false,
                now_ms: i,
            });
            assert!(closes(&acts).is_empty());
        }
        a.on(AdmitEvent::RawUp {
            link: l(5_000),
            now_ms: 0,
        });
        let acts = a.on(AdmitEvent::Keyed {
            link: l(5_000),
            attributed: false,
            now_ms: 600,
        });
        assert_eq!(closes(&acts), vec![(l(0), TOKEN_STRANGER_FULL)]);
        assert_eq!(a.unattributed_links(), 512);
        assert_eq!(a.links(), 513);
    }

    /// Catches a lifetime that never fires or that closes a promoted link.
    /// Property: TablesBounded (H8): a link that never attributes leaves.
    #[test]
    fn an_unattributed_link_closes_120_seconds_after_keying_and_a_promoted_one_does_not() {
        let mut a = Admission::new(AdmitConfig::default());
        for i in 1..=2 {
            a.on(AdmitEvent::RawUp {
                link: l(i),
                now_ms: 0,
            });
        }
        let acts = a.on(AdmitEvent::Keyed {
            link: l(1),
            attributed: false,
            now_ms: 1_000,
        });
        assert!(acts.contains(&AdmitAction::WakeAt { now_ms: 121_000 }));
        a.on(AdmitEvent::Keyed {
            link: l(2),
            attributed: false,
            now_ms: 1_000,
        });
        a.on(AdmitEvent::Promoted { link: l(2) });
        assert!(closes(&a.on(AdmitEvent::Tick { now_ms: 120_999 })).is_empty());
        let acts = a.on(AdmitEvent::Tick { now_ms: 121_000 });
        assert_eq!(closes(&acts), vec![(l(1), TOKEN_UNATTRIBUTED_TTL)]);
        assert_eq!(a.links(), 1);
        assert!(closes(&a.on(AdmitEvent::Tick { now_ms: 10_000_000 })).is_empty());
    }

    fn start(a: &mut Admission, link: u64, now_ms: u64) -> Vec<AdmitAction> {
        a.on(AdmitEvent::RawUp {
            link: l(link),
            now_ms,
        });
        a.on(AdmitEvent::HandshakeStart {
            link: l(link),
            now_ms,
        })
    }

    fn verify(a: &mut Admission, link: u64, k: &PeerRef, standing: bool, now_ms: u64) -> bool {
        allowed(&a.on(AdmitEvent::Verified {
            link: l(link),
            key: k.clone(),
            standing,
            now_ms,
        }))
    }

    /// Catches a per-key budget that is not enforced, or a standing key held
    /// to the stranger quota. Property: DecapsBoundedPerWindow (H9).
    #[test]
    fn a_proven_stranger_key_past_16_handshakes_in_a_window_is_refused_and_a_standing_key_gets_64()
    {
        let mut a = Admission::new(big());
        let (s, g) = (key(1), key(2));
        for i in 0..16 {
            assert!(verify(&mut a, i, &s, false, 0), "{i}");
        }
        assert!(!verify(&mut a, 16, &s, false, 0));
        for i in 0..64 {
            assert!(verify(&mut a, 100 + i, &g, true, 0), "{i}");
        }
        assert!(!verify(&mut a, 200, &g, true, 0));
        // A new window refills.
        assert!(verify(&mut a, 300, &s, false, 20_000));
    }

    /// Catches a node window that is per identity, or that a flood of
    /// distinct claimed keys can walk around. Property: DecapsBoundedPerWindow.
    #[test]
    fn node_wide_the_257th_handshake_in_a_window_is_refused_before_any_key_is_named() {
        let mut a = Admission::new(AdmitConfig {
            decap_permits: 1_000,
            ..AdmitConfig::default()
        });
        for i in 0..256 {
            assert!(allowed(&start(&mut a, i, 0)), "{i}");
        }
        let acts = start(&mut a, 256, 0);
        assert_eq!(closes(&acts), vec![(l(256), TOKEN_NODE_WINDOW)]);
        // The next window admits again.
        assert!(allowed(&start(&mut a, 257, 11_000)));
    }

    /// Catches a key budget spent by a forger who only CLAIMS the key: the
    /// claim names no key at all, so a flood of handshakes cannot touch an
    /// honest key's quota. Property: HonestNotStarvedByClaim (H9).
    #[test]
    fn handshakes_that_never_verify_spend_no_key_budget() {
        let mut a = Admission::new(AdmitConfig {
            decap_permits: 1_000,
            node_per_window: 1_000,
            ..AdmitConfig::default()
        });
        for i in 0..200 {
            assert!(allowed(&start(&mut a, i, 0)));
            a.on(AdmitEvent::HandshakeDone { link: l(i) });
        }
        assert_eq!(a.keys_tracked(), 0);
        let honest = key(7);
        for i in 0..16 {
            assert!(verify(&mut a, 1_000 + i, &honest, false, 0));
        }
    }

    /// Catches a second handshake on one link, and decap work that is not
    /// bounded in flight. Property: DecapsBoundedPerWindow (H9).
    #[test]
    fn one_handshake_per_link_and_decap_work_in_flight_is_bounded() {
        let mut a = Admission::new(AdmitConfig {
            decap_permits: 2,
            decap_queue: 1,
            node_per_window: 1_000,
            ..AdmitConfig::default()
        });
        assert!(allowed(&start(&mut a, 1, 0)));
        let acts = a.on(AdmitEvent::HandshakeStart {
            link: l(1),
            now_ms: 0,
        });
        assert_eq!(closes(&acts), vec![(l(1), TOKEN_SECOND_HANDSHAKE)]);
        assert_eq!(a.decaps_in_flight(), 0, "closing releases the permit");
        for i in 2..5 {
            assert!(allowed(&start(&mut a, i, 0)));
        }
        assert_eq!(a.decaps_in_flight(), 3);
        let acts = start(&mut a, 9, 0);
        assert_eq!(closes(&acts), vec![(l(9), TOKEN_DECAP_BUSY)]);
        a.on(AdmitEvent::HandshakeDone { link: l(2) });
        assert!(allowed(&start(&mut a, 10, 0)));
        a.on(AdmitEvent::Closed { link: l(3) });
        assert_eq!(a.decaps_in_flight(), 2);
    }

    /// Catches a key ledger that grows past its bound under a flood of
    /// distinct keys, and a flooding key that grows it at all.
    /// Property: TablesBounded (H8/H9).
    #[test]
    fn the_key_ledger_never_exceeds_4096_keys_and_one_key_flooding_adds_no_entries() {
        let mut a = Admission::new(big());
        for i in 0..10_000u32 {
            verify(&mut a, u64::from(i), &key(i), false, 0);
            assert!(a.keys_tracked() <= 4_096);
        }
        let n = a.keys_tracked();
        for i in 0..200 {
            verify(&mut a, 50_000 + i, &key(3), false, 0);
        }
        assert!(a.keys_tracked() <= n.max(4_096));
        let mut b = Admission::new(big());
        for i in 0..200 {
            verify(&mut b, i, &key(1), false, 0);
        }
        assert_eq!(b.keys_tracked(), 1);
    }

    /// Catches stale state: a closed link must leave every table.
    #[test]
    fn a_closed_link_leaves_every_table() {
        let mut a = Admission::new(big());
        start(&mut a, 1, 0);
        a.on(AdmitEvent::Keyed {
            link: l(1),
            attributed: false,
            now_ms: 0,
        });
        start(&mut a, 2, 0);
        a.on(AdmitEvent::Closed { link: l(1) });
        a.on(AdmitEvent::Closed { link: l(2) });
        assert_eq!(
            (
                a.links(),
                a.raw_links(),
                a.unattributed_links(),
                a.decaps_in_flight()
            ),
            (0, 0, 0, 0)
        );
        let acts = a.on(AdmitEvent::HandshakeStart {
            link: l(2),
            now_ms: 0,
        });
        assert_eq!(closes(&acts), vec![(l(2), TOKEN_UNKNOWN_LINK)]);
    }
}
