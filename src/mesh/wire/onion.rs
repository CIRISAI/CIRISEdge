//! The Anonymous Tier, connected for the runtime.
//!
//! [`OnionWire`] owns this node's side of the tier: the relay core (when the
//! node holds a valid hop key), the layer deal over the relay set the store
//! names, this node's liveness ledger, the packets held out their mixing
//! delay, and whether the node is in anonymous mode. It is a pure core:
//! [`OnionIn`] events in, [`OnionOut`] actions out, the time passed in, every
//! table bounded, nothing logged. The thin async pieces are [`fetch_relays`]
//! and [`exit`], the two store-port calls.
//!
//! **Default for 47.0** (ruling of 2026-11-30 §§1d, 2, 5).
//! - RELAY: on. A node relays when it holds a valid hop key and has not opted
//!   out ([`RelaySetting::Default`]); a phone relays by default only on Wi-Fi
//!   while charging; a serve seat always relays (it MUST NOT opt out).
//! - SEND: off. A node sends through the tier only in anonymous mode, and
//!   [`OnionWire::enable_anonymous_mode`] REFUSES while the tier is below its
//!   floor (`onion_tier_unavailable_floor`, fewer than three relays dealt to
//!   some layer) or the floor holds but fewer than three per layer answer
//!   (`onion_tier_unavailable_liveness`). A refusal creates nothing and
//!   changes no state; it carries the per-layer counts and the served string
//!   ([`tokens::UNAVAILABLE_SERVED`]). With one canonical seat the floor does
//!   not hold, so in 47.0 no node enables it.
//! - A packet reaches the relay core only from a shaped link: an onion frame
//!   on an unshaped link is refused before anything else
//!   (`onion_unshaped_link`), then a node not relaying
//!   (`onion_relay_opted_out`, `onion_relay_device_policy`) or holding no
//!   valid hop key (`onion_no_valid_hop_key`), then the packet's own checks.
//!   Every refusal is one counted token; nothing about the packet is logged.
//!
//! RUNTIME HOOKUP
//! ==============
//! Nothing here edits `node.rs`, `peer.rs`, `dialer.rs`, `shape/*`,
//! `wire/shaper.rs` or `onion_status.rs`. The runtime owner makes these
//! changes, in the order below.
//!
//! 1. **Config.** `MeshConfig` gains `onion: Option<OnionConfig>`; `None`
//!    builds no `OnionWire` (no relaying, no sending). The host builds
//!    `Some(OnionConfig { relay, seat, device, ..Default::default() })` for an
//!    owned node, with `relay` the owner's choice ([`RelaySetting::OptedOut`]
//!    when the node's route row carries the `onion_relay` opt-out marker).
//!    The hop key: resolve `NodeLinkKeys::onion_hop` with
//!    [`crate::onion::hop_key::OwnHopKey::resolve`] (against the transit
//!    public key) and pass it to [`OnionWire::new`]; publish
//!    `OwnHopKey::route_row_bytes()` on the route row as
//!    `onion_hop_xwing_pubkey` (the host builds the row; edge never does).
//! 2. **A received `CONP`.** A shaped link's `ShapeOut::Deliver` hands the
//!    runtime a message; one that starts with `CONP` goes to
//!    `OnionIn::Frame { from, shaped: true, frame, now_ms }` instead of
//!    `Frame::decode`. A `CONP` that arrives bare on an unshaped link goes to
//!    the same input with `shaped: false` (it is refused there). The relay or
//!    final hop is decided inside: a forward comes out as `SendShaped` after
//!    its delay, a final hop as `Exit`.
//! 3. **`OnionOut::SendShaped { next_dest, frame, own }`.** Find the shaped
//!    link to the node at `next_dest` (the link layer's link to that
//!    destination, with `ShapeWire::is_shaped`) and enqueue `frame` on it as
//!    one message on lane [`crate::onion::carriage::ONION_LANE`]. No shaped
//!    link: count `onion_next_hop_unroutable` (`own: false`) or
//!    `onion_first_hop_unshaped` (`own: true`) and drop it. Never send it on
//!    an unshaped link and never on the bulk or A/V plane.
//! 4. **`OnionOut::Exit { payload }`.** Call [`exit`] with the store; count
//!    the token it returns. It answers `onion_exit_pending_persist` until the
//!    store has a door (a wait, never a refusal).
//! 5. **Sending.** `MeshHandle::onion_submit(payload, carry)` feeds
//!    `OnionIn::Submit`; it is refused unless anonymous mode is on and the
//!    tier is up on this node's own deal and liveness.
//! 6. **The tick.** After every input, `next_wake()`; the node's timer arm
//!    feeds `OnionIn::Tick` at or after it. Each period (and whenever the
//!    store's routes change), call [`fetch_relays`] and feed what it returns.
//! 7. **Liveness evidence.** On a shaped link coming up to a dealt relay
//!    (`ShapeOut::Release { shaped: true }` for the peer), feed
//!    `OnionIn::Evidence { kind: ShapedLinkUp }`; the other kinds as their
//!    events exist.
//! 8. **Anonymous mode.** The wizard's enable calls
//!    [`OnionWire::enable_anonymous_mode`] with the availability answer
//!    (`onion_status.rs`, built on another branch, gives [`TierInput`]; this
//!    file's own [`OnionWire::tier_input`] is the same answer from this
//!    node's deal and ledger). While on, [`OnionWire::may_carry_media`] and
//!    [`OnionWire::may_upgrade_direct`] refuse calls, streams and direct-link
//!    upgrades; the call and direct planes ask them first.
//! 9. **Counters.** Every `OnionOut::Count { token }` goes to
//!    `Metrics::count(token, Scope::Node)`.
//!
//! **`MeshHandle` methods to add:** `onion_submit(&self, payload: Vec<u8>,
//! carry: Carry)`, `onion_enable_anonymous(&self, tier: TierInput) ->
//! Result<&'static str, AnonymousRefusal>`, `onion_tier(&self) -> TierInput`.
//! The route-row hop-key bytes come from `onion::hop_key::OwnHopKey::route_row_bytes`.
//!
//! **Store-port verbs used:** `onion_relays` (the relay set and its keys) and
//! `onion_exit` (the final hop's publication), both new here with default
//! bodies answering `Unavailable`, which this file reads as a wait.

use std::collections::{BTreeMap, HashMap};

use crate::mesh::link::LinkHandle;
use crate::onion::carriage::{may_carry, Carry};
use crate::onion::hop_key::{hop_key_valid, OwnHopKey};
use crate::onion::layers::{
    deal_layers, is_relay, seat_violation, LayerDeal, RelayCandidate, SeatViolation,
    DEFAULT_CAP_FACTOR, LAYERS,
};
use crate::onion::liveness::{
    Availability, LivenessEvidence, LivenessFold, DEFAULT_LIVENESS_WINDOW_MS, MIN_ANSWERING,
};
use crate::onion::packet::{HopKey, SystemEntropy};
use crate::onion::relay::{onion_frame, packet_of_frame, HoldSlot, OnionRelay, RelayAction};
use crate::onion::sender::{build_publication, pick_route, RouteHop};
use crate::onion::{period_of_ms, tokens};
use crate::store_port::{OnionRelayFacts, PeerRef, PortError, PutOutcome, StorePort};

/// Most relays the store's answer may name; a larger answer is refused by
/// name and the last set is kept.
pub const MAX_RELAY_FACTS: usize = crate::onion::liveness::MAX_LIVENESS_ENTRIES;

/// The owner's relay setting (ruling §1c).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RelaySetting {
    /// The default: relay, subject to the device policy.
    #[default]
    Default,
    /// Relay whatever the device policy says.
    On,
    /// Opted out: the node carries nobody. Its route row carries the marker.
    /// Ignored on a serve seat, which MUST NOT opt out.
    OptedOut,
}

/// What the device policy reads (CC 5.4.6 item 1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DeviceRelay {
    /// A server or a home node: relays by default.
    #[default]
    Fixed,
    /// A phone: relays by default only on Wi-Fi while charging.
    Phone {
        /// On Wi-Fi (an unmetered network).
        wifi: bool,
        /// Charging.
        charging: bool,
    },
}

/// The tier's settings for this node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OnionConfig {
    /// The owner's relay setting.
    pub relay: RelaySetting,
    /// This node holds a serve seat.
    pub seat: bool,
    /// The device.
    pub device: DeviceRelay,
    /// The deal's cap factor (CC 5.4.6 item 4; a steward setting).
    pub cap_factor: u32,
    /// The sender's mean per-hop mixing delay, in milliseconds.
    pub mix_mean_delay_ms: u32,
    /// How long liveness evidence counts, in milliseconds.
    pub liveness_window_ms: u64,
}

impl Default for OnionConfig {
    fn default() -> Self {
        Self {
            relay: RelaySetting::Default,
            seat: false,
            device: DeviceRelay::Fixed,
            cap_factor: DEFAULT_CAP_FACTOR,
            mix_mean_delay_ms: 2_000,
            liveness_window_ms: DEFAULT_LIVENESS_WINDOW_MS,
        }
    }
}

/// Whether this node relays now.
///
/// # Errors
/// [`tokens::NO_VALID_HOP_KEY`], then (a non-seat only)
/// [`tokens::RELAY_OPTED_OUT`] and [`tokens::RELAY_DEVICE_POLICY`].
pub const fn relay_decision(
    cfg: &OnionConfig,
    has_valid_hop_key: bool,
) -> Result<(), &'static str> {
    if !has_valid_hop_key {
        return Err(tokens::NO_VALID_HOP_KEY);
    }
    if cfg.seat {
        return Ok(());
    }
    match (cfg.relay, cfg.device) {
        (RelaySetting::OptedOut, _) => Err(tokens::RELAY_OPTED_OUT),
        (RelaySetting::On, _)
        | (
            RelaySetting::Default,
            DeviceRelay::Fixed
            | DeviceRelay::Phone {
                wifi: true,
                charging: true,
            },
        ) => Ok(()),
        (RelaySetting::Default, DeviceRelay::Phone { .. }) => Err(tokens::RELAY_DEVICE_POLICY),
    }
}

/// The availability answer anonymous mode needs: per-layer relay counts and
/// whether liveness holds. Built by `onion_status.rs` (another branch) or by
/// [`OnionWire::tier_input`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TierInput {
    /// Relays dealt to each layer this period.
    pub relays_per_layer: [usize; LAYERS],
    /// At least three relays per layer answered within the window.
    pub liveness_holds: bool,
}

impl TierInput {
    /// `None` when the tier is up; else the registered token.
    #[must_use]
    pub fn unavailable(&self) -> Option<&'static str> {
        // The ONE availability answer: `onion_status`'s, so the wizard and the
        // wire can never disagree.
        match crate::mesh::onion_status::onion_tier_status(
            self.relays_per_layer,
            self.liveness_holds,
        ) {
            crate::mesh::onion_status::OnionTierStatus::Available => None,
            crate::mesh::onion_status::OnionTierStatus::Unavailable { token, .. } => Some(token),
        }
    }
}

impl From<&Availability> for TierInput {
    fn from(a: &Availability) -> Self {
        Self {
            relays_per_layer: [a.layers[0].dealt, a.layers[1].dealt, a.layers[2].dealt],
            liveness_holds: a.layers.iter().all(|l| l.answering >= MIN_ANSWERING),
        }
    }
}

/// Anonymous mode refused: the tier is below its floor or not live.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AnonymousRefusal {
    /// `onion_tier_unavailable_floor` or `onion_tier_unavailable_liveness`.
    pub token: &'static str,
    /// The served string, the same for both.
    pub served: &'static str,
    /// The per-layer relay counts the client shows.
    pub relays_per_layer: [usize; LAYERS],
}

/// One input.
#[derive(Debug)]
pub enum OnionIn<'a> {
    /// A message that starts with `CONP`, on link `from`.
    Frame {
        /// The link it came on.
        from: LinkHandle,
        /// The link is shaped (it came out of a shaped link's cells).
        shaped: bool,
        /// The whole message.
        frame: &'a [u8],
        /// The time, unix milliseconds.
        now_ms: u64,
    },
    /// Send `payload` through the tier as a publication.
    Submit {
        /// The bytes.
        payload: &'a [u8],
        /// What it is.
        carry: Carry,
        /// The time, unix milliseconds.
        now_ms: u64,
    },
    /// The store's relay set.
    Relays {
        /// Its answer.
        facts: Vec<OnionRelayFacts>,
        /// The time, unix milliseconds.
        now_ms: u64,
    },
    /// The store could not name the relay set yet.
    RelaysWaiting,
    /// Evidence that `relay` answers.
    Evidence {
        /// The relay.
        relay: PeerRef,
        /// What showed it.
        kind: LivenessEvidence,
        /// The time, unix milliseconds.
        now_ms: u64,
    },
    /// Time passed.
    Tick {
        /// The time, unix milliseconds.
        now_ms: u64,
    },
}

/// One action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OnionOut {
    /// Enqueue `frame` (`CONP` ‖ packet) on the shaped link to the node at
    /// `next_dest`.
    SendShaped {
        /// The next hop's identity destination hash.
        next_dest: [u8; 16],
        /// The frame.
        frame: Vec<u8>,
        /// This node's own packet (to its first hop), not a forward.
        own: bool,
    },
    /// Hand a final hop's publication to the store ([`exit`]).
    Exit {
        /// The publication bytes.
        payload: Vec<u8>,
    },
    /// Add one to a counter (a refusal or an outcome).
    Count {
        /// The counter.
        token: &'static str,
    },
}

struct Held {
    due_ms: u64,
    next_dest: [u8; 16],
    packet: Vec<u8>,
    _slot: HoldSlot,
}

struct Dealt {
    dest: [u8; 16],
    key: HopKey,
}

/// This node's side of the tier.
pub struct OnionWire {
    me: PeerRef,
    cfg: OnionConfig,
    relay: Option<OnionRelay>,
    hop_bytes: Option<[u8; 1216]>,
    candidates: Vec<RelayCandidate>,
    directory: HashMap<PeerRef, Dealt>,
    deal: Option<LayerDeal>,
    liveness: LivenessFold,
    anonymous: bool,
    held: Vec<Held>,
}

impl std::fmt::Debug for OnionWire {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OnionWire")
            .field("relaying", &self.relay.is_some())
            .field("relays", &self.candidates.len())
            .field("anonymous", &self.anonymous)
            .field("held", &self.held.len())
            .finish_non_exhaustive()
    }
}

impl OnionWire {
    /// The tier for node `me`, with its own hop key if it has one.
    #[must_use]
    pub fn new(me: PeerRef, cfg: OnionConfig, hop: Option<OwnHopKey>) -> Self {
        let hop_bytes = hop.as_ref().map(OwnHopKey::route_row_bytes);
        Self {
            me,
            cfg,
            relay: hop.map(|h| OnionRelay::new(h.into_secret(), None)),
            hop_bytes,
            candidates: Vec::new(),
            directory: HashMap::new(),
            deal: None,
            liveness: LivenessFold::new(),
            anonymous: false,
            held: Vec::new(),
        }
    }

    /// The hop key bytes for the route row, if this node holds one.
    #[must_use]
    pub fn hop_key_bytes(&self) -> Option<[u8; 1216]> {
        self.hop_bytes
    }

    /// Whether anonymous mode is on.
    #[must_use]
    pub fn is_anonymous(&self) -> bool {
        self.anonymous
    }

    /// Packets now held out their delay.
    #[must_use]
    pub fn held(&self) -> usize {
        self.held.len()
    }

    /// The earliest time a held packet is due, for the node's timer arm.
    #[must_use]
    pub fn next_wake(&self) -> Option<u64> {
        self.held.iter().map(|h| h.due_ms).min()
    }

    /// The tier's availability on this node's own deal and ledger at `now_ms`.
    #[must_use]
    pub fn tier_input(&mut self, now_ms: u64) -> TierInput {
        self.ensure_deal(now_ms);
        self.deal.as_ref().map_or(
            TierInput {
                relays_per_layer: [0; LAYERS],
                liveness_holds: false,
            },
            |d| {
                TierInput::from(&self.liveness.availability_at(
                    d,
                    now_ms,
                    self.cfg.liveness_window_ms,
                ))
            },
        )
    }

    /// **Enable anonymous mode** (ruling §5): refused while the tier is below
    /// its floor or not live, with the token, the served string and the
    /// per-layer counts; a refusal creates nothing and changes no state.
    ///
    /// # Errors
    /// [`AnonymousRefusal`].
    pub fn enable_anonymous_mode(
        &mut self,
        tier: &TierInput,
    ) -> Result<&'static str, AnonymousRefusal> {
        if let Some(token) = tier.unavailable() {
            return Err(AnonymousRefusal {
                token,
                served: tokens::UNAVAILABLE_SERVED,
                relays_per_layer: tier.relays_per_layer,
            });
        }
        self.anonymous = true;
        Ok(tokens::ANONYMOUS_ENABLED)
    }

    /// Whether this node may hold a call or a stream.
    ///
    /// # Errors
    /// [`tokens::ANONYMOUS_NO_MEDIA`] in anonymous mode.
    pub fn may_carry_media(&self) -> Result<(), &'static str> {
        if self.anonymous {
            Err(tokens::ANONYMOUS_NO_MEDIA)
        } else {
            Ok(())
        }
    }

    /// Whether this node may propose or accept a direct-link upgrade.
    ///
    /// # Errors
    /// [`tokens::ANONYMOUS_NO_DIRECT`] in anonymous mode.
    pub fn may_upgrade_direct(&self) -> Result<(), &'static str> {
        if self.anonymous {
            Err(tokens::ANONYMOUS_NO_DIRECT)
        } else {
            Ok(())
        }
    }

    fn ensure_deal(&mut self, now_ms: u64) {
        let period = period_of_ms(now_ms);
        if self.deal.as_ref().is_some_and(|d| d.period == period) || self.candidates.is_empty() {
            return;
        }
        self.deal = Some(deal_layers(&self.candidates, period, self.cfg.cap_factor));
    }

    /// One input; what to do.
    pub fn on(&mut self, ev: OnionIn<'_>) -> Vec<OnionOut> {
        let mut out = Vec::new();
        match ev {
            OnionIn::Frame {
                from: _,
                shaped,
                frame,
                now_ms,
            } => self.on_frame(shaped, frame, now_ms, &mut out),
            OnionIn::Submit {
                payload,
                carry,
                now_ms,
            } => self.on_submit(payload, carry, now_ms, &mut out),
            OnionIn::Relays { facts, now_ms } => self.on_relays(facts, now_ms, &mut out),
            OnionIn::RelaysWaiting => out.push(count(tokens::RELAY_SET_WAITING)),
            OnionIn::Evidence {
                relay,
                kind,
                now_ms,
            } => {
                if let Err(t) =
                    self.liveness
                        .observe(&relay, kind, now_ms, self.cfg.liveness_window_ms)
                {
                    out.push(count(t));
                }
            }
            OnionIn::Tick { now_ms } => self.on_tick(now_ms, &mut out),
        }
        out
    }

    fn on_frame(&mut self, shaped: bool, frame: &[u8], now_ms: u64, out: &mut Vec<OnionOut>) {
        // Step 1, before anything else: an unshaped link carries no onion packet.
        if !shaped {
            out.push(count(tokens::UNSHAPED_LINK));
            return;
        }
        if let Err(t) = relay_decision(&self.cfg, self.relay.is_some()) {
            out.push(count(t));
            return;
        }
        let Some(relay) = self.relay.as_ref() else {
            out.push(count(tokens::NO_VALID_HOP_KEY));
            return;
        };
        let packet = match packet_of_frame(frame) {
            Ok(p) => p,
            Err(t) => {
                out.push(count(t));
                return;
            }
        };
        match relay.accept(packet, true, period_of_ms(now_ms)) {
            Err(t) => out.push(count(t)),
            Ok(RelayAction::Forward {
                next_dest,
                delay,
                packet,
                hold,
            }) => {
                let delay_ms = u64::try_from(delay.as_millis()).unwrap_or(u64::MAX);
                self.held.push(Held {
                    due_ms: now_ms.saturating_add(delay_ms),
                    next_dest,
                    packet,
                    _slot: hold,
                });
                if delay_ms == 0 {
                    self.on_tick(now_ms, out);
                }
            }
            Ok(RelayAction::Store { payload }) => out.push(OnionOut::Exit { payload }),
            Ok(RelayAction::Mailbox { .. }) => out.push(count(tokens::MAILBOX_UNSPECIFIED)),
        }
    }

    fn on_tick(&mut self, now_ms: u64, out: &mut Vec<OnionOut>) {
        let (due, kept): (Vec<Held>, Vec<Held>) = std::mem::take(&mut self.held)
            .into_iter()
            .partition(|h| h.due_ms <= now_ms);
        self.held = kept;
        for h in due {
            out.push(OnionOut::SendShaped {
                next_dest: h.next_dest,
                frame: onion_frame(&h.packet),
                own: false,
            });
            out.push(count(tokens::FORWARDED));
        }
        self.liveness.prune(now_ms, self.cfg.liveness_window_ms);
        self.ensure_deal(now_ms);
    }

    fn on_relays(&mut self, facts: Vec<OnionRelayFacts>, now_ms: u64, out: &mut Vec<OnionOut>) {
        if facts.len() > MAX_RELAY_FACTS {
            out.push(count(tokens::RELAY_SET_TOO_LARGE));
            return;
        }
        let mut candidates = Vec::with_capacity(facts.len());
        let mut directory = HashMap::with_capacity(facts.len());
        let mut owners_of = Vec::with_capacity(facts.len());
        for f in facts {
            let key = f
                .onion_hop_xwing_pubkey
                .as_deref()
                .and_then(|b| HopKey::from_xwing_bytes(b).ok());
            let valid = key.as_ref().is_some_and(|k| {
                f.transit_xwing_pubkey
                    .as_deref()
                    .is_none_or(|t| hop_key_valid(k, &[&t[..]]))
            });
            let c = RelayCandidate {
                key_id: f.node.clone(),
                is_seat: f.seat,
                relay_standing: f.relay_standing,
                row_live: f.row_live,
                announced: f.announced,
                hop_key_valid: valid,
                opted_out: f.opted_out,
                owner_bound_under_bundle_root: f.owner_bound,
                owner_aged: f.owner_aged,
            };
            match seat_violation(&c) {
                Some(SeatViolation::OptedOut) => out.push(count(tokens::SEAT_OPTED_OUT)),
                Some(SeatViolation::WithoutHopKey) => {
                    out.push(count(tokens::SEAT_WITHOUT_HOP_KEY));
                }
                None => {}
            }
            if let (true, Some(key)) = (valid, key) {
                directory.insert(
                    f.node,
                    Dealt {
                        dest: f.destination_hash,
                        key,
                    },
                );
            }
            owners_of.push(f.owner);
            candidates.push(c);
        }
        // At most one relay per owner (CC 5.4.6), the store's to choose:
        // an answer that names two dealable relays of one owner is refused
        // whole, and the last set stays.
        let mut owners = std::collections::HashSet::new();
        if candidates
            .iter()
            .zip(&owners_of)
            .filter(|(c, _)| is_relay(c))
            .any(|(_, o)| !owners.insert(o.clone()))
        {
            out.retain(|o| !matches!(o, OnionOut::Count { .. }));
            out.push(count(tokens::RELAY_SET_OWNER_REPEATED));
            return;
        }
        self.candidates = candidates;
        self.directory = directory;
        self.deal = None;
        self.ensure_deal(now_ms);
    }

    fn on_submit(&mut self, payload: &[u8], carry: Carry, now_ms: u64, out: &mut Vec<OnionOut>) {
        if !self.anonymous {
            out.push(count(tokens::NOT_OPTED_IN));
            return;
        }
        if let Err(t) = may_carry(carry).and(may_carry(Carry::Row { len: payload.len() })) {
            out.push(count(t));
            return;
        }
        self.ensure_deal(now_ms);
        let Some(deal) = self.deal.as_ref() else {
            out.push(count(tokens::RELAY_SET_WAITING));
            return;
        };
        let window = self.cfg.liveness_window_ms;
        let availability = self.liveness.availability_at(deal, now_ms, window);
        if let Some(t) = availability.reason {
            out.push(count(t));
            return;
        }
        let liveness = &self.liveness;
        let directory = &self.directory;
        let answering = |k: &PeerRef| liveness.answering(k, now_ms, window);
        let mut rng = SystemEntropy;
        let picked = match pick_route(deal, &self.me, &answering, &mut rng) {
            Ok(p) => p,
            Err(t) => {
                out.push(count(t));
                return;
            }
        };
        let mut hops = Vec::with_capacity(LAYERS);
        for k in picked {
            let Some(d) = directory.get(&k) else {
                out.push(count(tokens::ROUTE_FAILED));
                return;
            };
            hops.push(RouteHop {
                key_id: k,
                dest: d.dest,
                key: d.key.clone(),
            });
        }
        let Ok(route): Result<[RouteHop; LAYERS], _> = hops.try_into() else {
            out.push(count(tokens::ROUTE_FAILED));
            return;
        };
        match build_publication(
            &route,
            payload,
            period_of_ms(now_ms),
            self.cfg.mix_mean_delay_ms,
            &mut rng,
        ) {
            Ok(packet) => {
                out.push(OnionOut::SendShaped {
                    next_dest: route[0].dest,
                    frame: onion_frame(&packet),
                    own: true,
                });
                out.push(count(tokens::PUBLISHED));
            }
            Err(e) => out.push(count(e.label())),
        }
    }
}

const fn count(token: &'static str) -> OnionOut {
    OnionOut::Count { token }
}

/// Ask the store for the relay set at `now_ms`; feed the result to
/// [`OnionWire::on`]. A store that cannot answer is a wait.
pub async fn fetch_relays(store: &dyn StorePort, now_ms: u64) -> OnionIn<'static> {
    let at = i64::try_from(now_ms).unwrap_or(i64::MAX);
    match store.onion_relays(at).await {
        Ok(facts) => OnionIn::Relays { facts, now_ms },
        Err(_) => OnionIn::RelaysWaiting,
    }
}

/// Hand a final hop's publication to the store; the token to count.
pub async fn exit(store: &dyn StorePort, payload: &[u8]) -> &'static str {
    match store.onion_exit(payload).await {
        Ok(PutOutcome::Admitted | PutOutcome::AlreadyHeld | PutOutcome::Held { .. }) => {
            tokens::EXIT_ADMITTED
        }
        Ok(PutOutcome::Waiting { .. }) | Err(PortError::Unavailable(_)) => {
            tokens::EXIT_PENDING_PERSIST
        }
        Ok(PutOutcome::Refused { .. }) => tokens::EXIT_REFUSED,
        Err(PortError::Corrupt(_)) => tokens::EXIT_STORE_CORRUPT,
    }
}

/// Counts of tokens in a run of outputs, for tests and for the caller's
/// metrics batching.
#[must_use]
pub fn tally(out: &[OnionOut]) -> BTreeMap<&'static str, usize> {
    let mut m = BTreeMap::new();
    for o in out {
        if let OnionOut::Count { token } = o {
            *m.entry(*token).or_insert(0) += 1;
        }
    }
    m
}

#[cfg(test)]
#[path = "onion_tests.rs"]
mod tests;
