//! Observability — structured logs + OTLP metrics + health probes.
//!
//! Mission: every message in or out is auditable. Federation trust
//! requires that any peer can answer "what did you receive, what did
//! you send, what was the verify outcome, when, from whom" — without
//! forensic archaeology.
//! ([`MISSION.md`](../../MISSION.md) §2 `observability/`.)
//!
//! # CIRISEdge#28 v0.19.0 — Observability surface
//!
//! Three load-bearing capabilities ship in this cut:
//!
//! 1. **Tracing spans** — `tracing::instrument` annotations on every
//!    `Edge::send*` / `dispatch_inbound` / transport `send` call site,
//!    with structured fields (`recipient_key_id`, `message_type`,
//!    `delivery_class`, `transport_id`, `signing_key_id`,
//!    `body_sha256_prefix`, `verify_outcome`, `attempt_n`). Consumers
//!    (CIRISLens, CIRISAgent UI) tail the tracing-subscriber-emitted
//!    structured logs and join on the same fields persist's forensic
//!    indices key on.
//!
//! 2. **EdgeMetrics struct** — a snapshot-able counter / gauge bag
//!    living on [`crate::Edge`]. Every send / receive / verify-failure
//!    / transport-bytes path increments the appropriate counter; the
//!    `metrics_snapshot` reads project the live state into a typed
//!    `EdgeMetricsBundle` consumers (PyO3 / UniFFI) can render. The
//!    struct uses `Arc<parking_lot::RwLock<HashMap<...>>>` per the
//!    Cargo.toml note — `parking_lot` is already a v0.11.0 dep
//!    (CIRISEdge#29 `ReachabilityTracker`); `dashmap` is intentionally
//!    NOT pulled (extra license surface + the contention pattern
//!    counter-bumps produce doesn't justify a sharded map).
//!
//! 3. **Pymethod surface** — [`crate::ffi::pyo3::PyEdge::metrics_snapshot`]
//!    returns a Python `dict` of `dict`s; consumers call it repeatedly
//!    for change-detection. The shape is documented on the pymethod.
//!
//! # Structured log fields (per-message)
//!
//! - `signing_key_id` — sender's federation_keys.key_id
//! - `body_sha256_prefix` — joins to persist's forensic indices
//!   (Bridge already trained on this join key during the v0.2.x
//!   debug)
//! - `verify_result` — typed reject code or `verified`
//! - `handler_duration_ms` — handler-time, excludes verify
//! - `transport` — TransportId (http / reticulum-rs / lora / ...)
//!
//! # Counter labels
//!
//! Stable label cardinality:
//!
//! - `envelopes_sent_total[MessageType]` — every successful send/enqueue
//! - `envelopes_received_total[MessageType]` — every verified inbound envelope
//! - `send_failures_total[(TransportId, ErrorClass)]` — typed transport faults
//! - `verify_failures_total[VerifyErrorClass]` — typed verify pipeline rejects
//! - `transport_bytes_in_total[TransportId]` — bytes-counted by the
//!   listener side
//! - `transport_bytes_out_total[TransportId]` — bytes-counted by the
//!   send side (both: application envelopes only)
//! - `transport_wire_bytes_{in,out}_total["transport:plane"]` — every byte
//!   an interface carried, by closed transport and plane
//!   ([`crate::wire_bytes`], CIRISEdge#1025)
//!
//! Gauges:
//!
//! - `durable_queue_depth` — the RESIDENT durable depth (rows `pending`,
//!   `sending` or `awaiting_ack`), read from persist's
//!   `OutboundQueue::outbound_counts` at snapshot time (CIRISEdge#845), not
//!   kept here. The cumulative enqueue count per delivery class is the
//!   counter `durable_enqueued_total[DeliveryClass]`.
//! - `peer_reachability_ratio[(peer_key_id, medium)]` — rolling
//!   reachability window ratio, mirror of `ReachabilityTracker::snapshot_all`

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

use parking_lot::RwLock;

use crate::messages::MessageType;
use crate::replication::protocol::EnvelopeKind;
use crate::transport::TransportId;

/// Classification of a `VerifyError` for metrics labelling. Mirrors
/// the discriminator on [`crate::verify::VerifyError`] but is `Copy +
/// Eq + Hash` so it can sit in a `HashMap` key. Strings (the typed
/// `VerifyError` payload) are deliberately excluded — high-cardinality
/// label values explode metric storage downstream (Prometheus / OTLP),
/// and the classification is the load-bearing dimension consumers
/// alert on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VerifyErrorClass {
    BodyTooLarge,
    SchemaInvalid,
    UnsupportedSchemaVersion,
    Misrouted,
    ReplayDetected,
    UnknownKey,
    SignatureMismatch,
    PqcPendingStrictReject,
    /// CIRISEdge#957 / CIRISPersist#1233 — a verifier policy other than
    /// `Strict` reached persist's verify door.
    PolicyViolation,
    CanonicalizationFailed,
    VerifyUnavailable,
    ContentIntegrity,
}

impl VerifyErrorClass {
    /// Snake-case stable label string. Used as the dict-key on the
    /// PyO3 `metrics_snapshot` surface.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BodyTooLarge => "body_too_large",
            Self::SchemaInvalid => "schema_invalid",
            Self::UnsupportedSchemaVersion => "unsupported_schema_version",
            Self::Misrouted => "misrouted",
            Self::ReplayDetected => "replay_detected",
            Self::UnknownKey => "unknown_key",
            Self::SignatureMismatch => "signature_mismatch",
            Self::PqcPendingStrictReject => "pqc_pending_strict_reject",
            Self::PolicyViolation => "verify_policy_violation",
            Self::CanonicalizationFailed => "canonicalization_failed",
            Self::VerifyUnavailable => "verify_unavailable",
            Self::ContentIntegrity => "content_integrity",
        }
    }

    /// Classify a live [`crate::verify::VerifyError`] for counter
    /// labelling. Lives here (not on `VerifyError`) so the metrics
    /// taxonomy can evolve independently of the typed error tree.
    #[must_use]
    pub fn from_verify_error(e: &crate::verify::VerifyError) -> Self {
        use crate::verify::VerifyError as V;
        match e {
            V::BodyTooLarge { .. } => Self::BodyTooLarge,
            V::SchemaInvalid(_) => Self::SchemaInvalid,
            V::UnsupportedSchemaVersion(_) => Self::UnsupportedSchemaVersion,
            V::Misrouted => Self::Misrouted,
            V::ReplayDetected => Self::ReplayDetected,
            V::UnknownKey(_) => Self::UnknownKey,
            V::SignatureMismatch(_) => Self::SignatureMismatch,
            V::PqcPendingStrictReject => Self::PqcPendingStrictReject,
            V::PolicyViolation(_) => Self::PolicyViolation,
            V::CanonicalizationFailed(_) => Self::CanonicalizationFailed,
            V::VerifyUnavailable(_) => Self::VerifyUnavailable,
            V::ContentIntegrity { .. } => Self::ContentIntegrity,
        }
    }
}

/// Delivery-class discriminator for the durable-queue gauge.
/// Distinct from [`crate::handler::Delivery`] (the type-level message
/// trait) — this is the runtime label used in the metric key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DeliveryClass {
    Ephemeral,
    Durable,
    Mandatory,
    Federation,
}

impl DeliveryClass {
    /// Snake-case stable label string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ephemeral => "ephemeral",
            Self::Durable => "durable",
            Self::Mandatory => "mandatory",
            Self::Federation => "federation",
        }
    }
}

/// Terminal outcome of a single anti-entropy replication round, as the
/// scheduler's per-coordinator run loop observed it (the metrics-facing
/// projection of [`crate::replication::scheduler::RoundEvent`]). It is
/// `Copy + Eq + Hash` so it sits in the counter `HashMap` key; the
/// [`crate::replication::RoundReport`] payload the `Completed` event
/// carries is deliberately dropped here — high-cardinality per-round
/// detail belongs on the tracing span, not the counter label.
///
/// CIRISEdge#370 — this is the instrument that makes the transport
/// concurrency ceiling measurable in the field. Below the saturation
/// cliff rounds `Completed`; once inbound crypto + outbound sends
/// serialize on leviculum's single `Mutex<StdNodeCore>` past the peer
/// count one link can service, rounds shift to `TimedOut`. A climbing
/// `timed_out` share against a flat `completed` count is the signature
/// of the ceiling — a throughput wall, not a per-peer latency gradient.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RoundOutcome {
    /// The round drove to `Complete` — the peer replied and the
    /// diff/deliver phases finished within `round_timeout`.
    Completed,
    /// The coordinator refused the round (malformed / out-of-state
    /// peer message); the scheduler reset the session.
    Refused,
    /// `round_timeout` elapsed waiting for the peer's reply between
    /// SendThenWait phases — the dominant saturation signal.
    TimedOut,
    /// A transport / protocol / inbound-closed error aborted the round.
    Error,
    /// The transport has no route to the peer: an offline client, not a fault.
    NoRoute,
}

impl RoundOutcome {
    /// Snake-case stable label string. Used as the dict-key on the
    /// PyO3 `metrics_snapshot` surface.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Completed => "completed",
            Self::Refused => "refused",
            Self::TimedOut => "timed_out",
            Self::Error => "error",
            Self::NoRoute => "no_route",
        }
    }
}

/// CIRISEdge#433 — the closed taxonomy of *withhold* reasons: every branch on a
/// serving path where a row WAS eligible to go and did not.
///
/// # Why this exists
///
/// The metrics surface counted successes (`envelopes_sent_total`), failures
/// (`send_failures_total`), and drops (back-pressure / low-trust) — but a gate
/// deciding "I will not serve this row to this peer" emitted nothing countable.
/// A withholding node therefore reported EXACTLY what an idle node reported:
/// `envelopes_sent_total: 0`, round `completed`, perfect health, zero carriage.
/// That is the #423–#429 silent-refusal arc's last uncounted limb, and the
/// mirror image of the replication-plane send blindness
/// [`EdgeMetrics::replication_envelopes_served_total`] closes.
///
/// # The two properties this type enforces
///
/// 1. **A withhold is an event, not a non-event.** Every `return None` /
///    `continue` on a serving path in [`crate::replication::bridge`] increments
///    one of these.
/// 2. **The reason is the BRANCH, not a disjunction.** Each variant maps to ONE
///    code branch (documented per-variant with the gate it belongs to), so a
///    `bool`-returning gate that folds five refusal legs into `false` — as
///    `peer_has_serve_capability` did — reports each leg separately. Collapsing
///    "the peer has no role" into "the directory read failed" is exactly the
///    class of confident-but-wrong report #425 Exhibit C called out.
///
/// `Copy + Eq + Hash` so it sits in the counter `HashMap` key. The peer and any
/// per-event detail ride the bounded [`WithholdRecord`] ring, never the label —
/// unbounded label cardinality explodes downstream metric storage.
///
/// `#[non_exhaustive]` (v37.0.0): new named refusals are added as the serve
/// gates grow (#713, #718, #717 each added one, and each forced a MAJOR bump
/// on every downstream exhaustive match). A consumer matches the reasons it
/// treats specially and routes the rest through a `_` arm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum WithholdReason {
    /// The requested `(kind, envelope_hash)` did not resolve to bytes in local
    /// state. This is the bridge-level origin of the #429
    /// *advertised-then-unfetchable* event: every hash the responder's
    /// `pack_bounded_deliver` reports in its `dropped` set is a `None` from
    /// [`crate::replication::bridge::FederationDirectoryReplicationBridge`]'s
    /// recipient-aware fetch, and this is that `None` — stale wire-index, pruned
    /// row, or hash skew. Deliberately distinct from every policy gate below, so
    /// "we chose not to" never hides inside "we could not find it".
    EnvelopeUnfetchable,
    /// The bridge has no `local_key_id`, so the `I` whose consent / trust would
    /// be evaluated does not exist. Fail-closed at two sites that share this ONE
    /// condition and ONE operator remedy (wire
    /// `ReplicationRuntimeConfig::local_key_id`): the #396 item-1 consent
    /// send-set resolution and the #386 leg-B trust-root walk. A wiring fault,
    /// not a policy decision — the `detail` names which site observed it.
    LocalIdentityMissing,
    /// The consent send-set (`consent_peers_by_principals(local)`, persist's E7
    /// projection) could not be read. Fail-closed: a transient directory error
    /// is NOT a statement that the peer is unconsented (#396 item 1).
    SendSetUnresolved,
    /// The send-set resolved and the peer is NOT in it — the #396 item-1
    /// consent-membership fan-out bound, working as designed. The whole
    /// Attestation plane is withheld from this peer.
    RecipientNotInSendSet,
    /// #379/#386 leg A — the recipient holds no accord-conferred, still-verifying
    /// `infra:serve`. A `trace:*` row is withheld. This is the reason a fleet
    /// that has not re-genesised with an `infra:serve`-blessed canonical sees a
    /// dark trace plane (CIRISPersist#480).
    ServeCapabilityMissing,
    /// #386 leg A — the `infra:serve` DIRECTORY READ failed. #425 Exhibit C:
    /// reported as a read error, never folded into [`Self::ServeCapabilityMissing`],
    /// because a transient failure reported as a confident statement about the
    /// peer's blessing sends the operator looking in the wrong place.
    ServeCapabilityReadError,
    /// #386 leg B — the recipient's `infra:serve` roots to no root THIS node
    /// trusts. One of three inputs is absent: the root→peer scoped grant, our own
    /// trust edge to that root, or a live root charter.
    ServeCapabilityNotRooted,
    /// #386 leg B — the trust-root walk itself errored. Same Exhibit C split as
    /// [`Self::ServeCapabilityReadError`]: transient, not a trust verdict.
    TrustRootWalkError,
    /// CIRISEdge#659 — the recipient is ATTRIBUTED but not ROOTED: this node and
    /// the peer hold no valid trust root in common through their owner-bindings
    /// (`FSD/CIRIS_EDGE_TRANSPORT.md` §5.3). Nothing is served below Rooted; the
    /// peer may still deliver. Not a read error: an unreadable directory is
    /// [`Self::TrustRootWalkError`].
    RecipientNotRooted,
    /// #396 item 6 — the DATA PRODUCER attached a `recipient_capability`
    /// restriction to its own `consent:replication:v1` grant covering this row's
    /// dimension, and the recipient does not hold that capability.
    RecipientCapabilityRestriction,
    /// A `trace:` row of this node's own (or its owner's) authorship was
    /// withheld from a serve-capable consent peer because no live
    /// `consent:replication` grant naming that peer covers the row's dimension.
    /// Being found and sharing traces are two consents: a grant covering
    /// `trace:` for one peer says nothing about another peer whose grant only
    /// announces the node.
    TraceNotConsentedToRecipient,
    /// The read behind that decision failed (a grant, the owner of this node or
    /// the owner of the peer). Fail-closed, and held apart from
    /// [`Self::TraceNotConsentedToRecipient`]: a transient read error is not a
    /// statement about what the owner consented to.
    TraceConsentReadError,
    /// A row present in local state could not be serialized to its content hash
    /// (`content_hash_of` / `serde_json::to_value` returned nothing), so it is
    /// OMITTED from the advertise set and will never replicate. Near-impossible
    /// for these types — which is exactly why it must speak if it ever fires.
    RowNotSerializable,
    /// A row's `persist_row_hash` was not decodable as 32 hex-encoded bytes, so
    /// the row is absent from the advertise set. Distinct from
    /// [`Self::RowNotSerializable`]: the row serializes fine, its persist-side
    /// hash is the wrong shape.
    RowHashUndecodable,
    /// #440 — the mesh-config plane relieved `feature.trace_replication` to `0`
    /// (a root's TTL'd congestion relief, persist's per-root most-restrictive
    /// fold), so `trace:*` rows are withheld from the advertise sweep and the
    /// direct-fetch twin. A POLICY pause with an expiry, not a fault: it lifts
    /// on the row's TTL or a superseding row, with no operator action here.
    ConfigPaused,
    /// #440 ask 3 — the row's AUTHOR is under a live `quarantine:withheld:v1`
    /// marker (persist's tier-2 withhold-from-serving fold, CIRISPersist#570
    /// ask 5): the row is withheld from peers while retained locally
    /// (reversible — a `quarantine:released:v1` marker lifts it). The marker
    /// plane itself is never withheld (a quarantine that stops replicating
    /// could not be folded, and a release that stops replicating would make a
    /// reversible control irreversible).
    QuarantinedAuthor,
    /// #440 ask 3 — the quarantine consult for the row's author FAILED
    /// (fail-closed: the row is withheld). The #425 Exhibit C split, again:
    /// a transient read error is NOT a statement that the author is
    /// quarantined, and folding it into [`Self::QuarantinedAuthor`] would send
    /// the operator to review a marker that does not exist.
    QuarantineReadError,
    /// Workstream F — an `accord:*` row was withheld because this node holds no
    /// FAMILY under the accord root, so persist's
    /// [`RelayVerdict`](ciris_persist::federation::trust_root::RelayVerdict)
    /// reported `roster_resolvable: false`: **"I cannot judge"**. Its own
    /// variant, never folded into [`Self::AccordRelaySignerNotSeated`] — an
    /// unjudgeable root and an unseated signer are different things to go fix
    /// (sync the family record vs. look at the signer), and CIRISPersist#713
    /// wrote a mutation specifically to keep them apart.
    AccordRelayRosterUnresolvable,
    /// Workstream F — the accord roster resolved and the row's
    /// `attesting_key_id` holds no live seat on it (revocation-folded).
    /// Trusting a root does not make every key naming it authoritative.
    AccordRelaySignerNotSeated,
    /// Workstream F — no live `delegates_to(self → accord root)`: this node
    /// never granted the root, or has cut the edge. CC 4.2.1 — *"a node that
    /// never trusted the accord … is simply not reached"*. This is the leg the
    /// `accord:*` `Global` projection row runs over on its own, and the reason
    /// the relay predicate exists.
    AccordRelayNoTrustEdge,
    /// Workstream F — the relay verdict was NOT RESOLVED (never primed, expired,
    /// or invalidated and not yet re-resolved), so the sync serve gate refused
    /// fail-closed. Deliberately distinct from every decided refusal above: this
    /// says *"we never ran the check"*, which is a wiring/timing fact, not a
    /// statement about the signer or the root.
    AccordRelayUnresolved,
    /// CIRISPersist#731 — the wire value is not an
    /// [`Attestation`](ciris_persist::federation::Attestation) at all: it does
    /// not deserialize into persist's row type, so there is no row to hand the
    /// relay verb and nothing to ask. Withheld — LOUD and named, never a silent
    /// `continue` (CIRISEdge#425/#433). A producer/serialization fault, not a
    /// trust statement.
    AccordRelayObjectUnreadable,
    /// CIRISPersist#733 — the row deserialized, but its signed
    /// [`RowMirror`](ciris_persist::federation::envelope::RowMirror) is ABSENT
    /// (a pre-#643 unstamped row) or DIVERGES from the typed columns, so the
    /// columns assert nothing: persist's
    /// [`check_row_column_binding`](ciris_persist::federation::admission::check_row_column_binding)
    /// refuses it and its own relay verb treats that as *"I cannot judge"*.
    ///
    /// Never folded into [`Self::AccordRelayObjectUnreadable`]: a DIVERGENCE is a
    /// security event (a relay rewriting a signed row's identity, verb, signer or
    /// subject while the signature still verifies — CIRISPersist#643's whole
    /// class), while a missing mirror is a producer-vintage problem. Different
    /// findings, different remedies.
    AccordRelayMirrorUnbound,
    /// CIRISPersist#733 — persist's own classifier says the row is not on the
    /// `accord:*` family at all
    /// ([`AccordRootClaim::NotAccord`](ciris_persist::federation::trust_root::AccordRootClaim)),
    /// so it "is not this predicate's to judge" and the verb refuses it.
    /// Structurally unreachable through the serve path (the `accord:*` early-out
    /// runs persist's own `attestation_family` first) and booked anyway, so a
    /// classifier disagreement surfaces as a NAMED withhold rather than as an
    /// allow.
    AccordRelayObjectNotAccord,
    /// CIRISPersist#733 — the row is on the `accord:*` family and **nothing in
    /// it names the accord this object acts under**: no signed `accord_root`
    /// key, and not the one dimension whose fallback rule persist defines. A
    /// pre-#733 row or an unadopted producer's. "Which root?" has no
    /// object-derived answer, and answering it from construction state instead
    /// is precisely the permissive failure #731 reports — so it refuses. The
    /// durable narrowing #733 accepted, not a local misconfiguration.
    AccordRelayObjectRootUnnamed,
    /// CIRISPersist#733 — **ONE ARTIFACT ASSERTING TWO ACCORDS**: the row's
    /// signed `accord_root` key and the drill-dimension rule name DIFFERENT
    /// roots. Neither is preferred (preferring the key lets an emitter relabel a
    /// heartbeat's accord; preferring the column makes the new field
    /// decorative), so the row is refused rather than resolved.
    ///
    /// Reachable at RELAY even though persist's write door refuses the same
    /// shape: that door protects rows this node ADMITS, and relaying is exactly
    /// when a node handles rows it never admitted. Its own variant, never folded
    /// into [`Self::AccordRelayObjectRootUnnamed`] — "names none" sends an
    /// operator to add a key, "names two" sends them to remove one.
    AccordRelayObjectRootDisagrees,
    /// CIRISEdge#499 (blob plane) — an inbound `BlobChunkFetch` was refused
    /// because the responder could not determine the blob's SCOPE, so it could
    /// not evaluate whether this requester is entitled to it. Fail-closed, and
    /// its own branch: "I do not know what this content is" is a wiring fact
    /// (`BlobChunkSource::chunk_scope` unwired or returning `None`) with an
    /// operator remedy, not a statement about the requester.
    BlobScopeUndeterminable,
    /// CIRISEdge#717 (blob plane) — an inbound `BlobChunkFetch` named a DAG
    /// the requester IS entitled to (`blob_sha256`, the scope gate's input)
    /// and a `chunk_sha256` that is not one of that DAG's chunks in this
    /// node's store. The scope gate authorizes by the NAMED file, so a chunk
    /// outside it is a request for content the gate never judged — a chunk of
    /// another room's file, named under a file of this one. Refused at the
    /// serve door ([`crate::blob_swarm::ChunkSourceRefusal::ChunkNotInNamedDag`]).
    ChunkNotInNamedDag,
    /// CIRISEdge#499 (blob plane) — the blob's scope does not admit the scope
    /// the request ARRIVED on, per the #48-A
    /// [`allows_recipient_scope`](crate::cohort_scope::CohortScope::allows_recipient_scope)
    /// predicate. The canonical case: family-scoped content requested over the
    /// federation address, where reaching a public discovery endpoint proves
    /// nothing about family membership. This is the gate working as designed.
    BlobArrivalScopeInsufficient,
    /// CIRISEdge#499 (blob plane) — the arrival SCOPE matched but the request
    /// arrived on an address derived from a DIFFERENT group's MLS
    /// `exporter_secret`. Its own branch because the scope predicate
    /// structurally cannot see it (`Family` vs `Family` is a match), and yet
    /// possession of one family's group secret proves nothing about another's —
    /// folding this into [`Self::BlobArrivalScopeInsufficient`] would report a
    /// cross-group access attempt as an ordinary scope mismatch.
    BlobArrivalGroupMismatch,
    /// CIRISEdge#718 (CC 5.4.6, CIRISConstitution#132) — a `BlobChunkFetch` on
    /// the identity-plane link carried an in-link scope discriminator naming
    /// NO derived address this node holds (unknown bytes, another member's
    /// address, or any discriminator on a node without a table). Refused by
    /// name at `BlobScopeRouter::scoped_arrival`.
    BlobDiscriminatorUnheld,
    /// CIRISEdge#718 — a `BlobChunkFetch` arrived ON a derived address AND
    /// carried a discriminator: a mismatch (a body on the derived address needs
    /// none; one that carries it names a path it did not take).
    BlobDiscriminatorOnDerivedAddress,
    /// CIRISEdge#499 (swarm holdings plane) — the publisher could not determine
    /// a held content's SCOPE on a scope-native node, so it cannot know which
    /// peers are entitled to learn the holding exists. Fail-closed, and its own
    /// branch: "I do not know what this content is" is a wiring fact
    /// ([`FountainHoldingsSource::content_scope`](crate::swarm::FountainHoldingsSource::content_scope)
    /// unwired or returning `None`) with an operator remedy, not a statement
    /// about any peer.
    HoldingScopeUndeterminable,
    /// CIRISEdge#499 (swarm holdings plane) — the host declared a scope GROUP at
    /// `Public` cohort scope. A private roster paired with a public audience is a
    /// contradiction, not a configuration, and is refused before any roster
    /// lookup — never folded into [`Self::HoldingScopePeerNotInRoster`], which
    /// would send an operator to edit a membership list instead of the
    /// declaration.
    HoldingScopePublicGroup,
    /// CIRISEdge#499 (swarm holdings plane) — persist's
    /// `projection_for(Plane::FountainContent, …)` bound this holding's audience
    /// to the record's OWN roster (`Cohort` over a named group, or the
    /// structurally-invisible `SelfOwn`) and the peer holds no derived address in
    /// that group at any live epoch. **The leak this cut closes**: before it, a
    /// family- or community-scoped holding — content id AND symbol ids — was
    /// announced on a timer to every peer the cohort callback returned.
    HoldingScopePeerNotInRoster,
    /// CIRISEdge#499 (swarm holdings plane) — the projection named an audience
    /// KIND the publisher has no peer-set mechanism for on this plane
    /// (`Capability` / `Subject`, which `Plane::FountainContent` has no cell for
    /// today). Structurally unreachable against persist v37's table and booked
    /// fail-closed anyway, so a future persist widening surfaces as a NAMED
    /// withhold rather than as an allow.
    HoldingScopeProjectionUnsupported,
    /// CIRISPersist#744 (swarm holdings plane) — the gate is ARMED (a scope
    /// address table is installed) but no `FederationDirectory` is wired, so
    /// neither `holdings_authority` nor `resolve_projection_recipients` can be
    /// asked. A WIRING fault, not a policy decision. Refused rather than
    /// falling back to the pre-#744 hard-coded `ProducerSteward`, which would
    /// resurrect the under-advertisement defect invisibly.
    HoldingScopeDirectoryMissing,
    /// CIRISPersist#744 (swarm holdings plane) — persist's `holdings_authority`
    /// errored: the accord-co-scrub trust-root walk over the PUBLISHER's key
    /// could not be completed. Never folded into a `ProducerSteward` default —
    /// a read that failed is not a statement that the publisher is a plain
    /// producer (the #425 Exhibit C split, on the authority axis).
    HoldingScopeAuthorityUnresolved,
    /// CIRISPersist#744 (swarm holdings plane) — persist's
    /// `resolve_projection_recipients` returned `set_resolvable: false`:
    /// **"I cannot judge"** this record's recipient set. Its own variant,
    /// never folded into [`Self::HoldingScopePeerNotInRoster`] — persist keeps
    /// the two bools separate precisely so an admission of ignorance is not
    /// reported as an accusation about the peer, and the remedies differ (fix
    /// a roster table or a group registration vs. fix a membership list).
    HoldingScopeRecipientSetUnresolved,
    /// CIRISPersist#744 (swarm holdings plane) — persist's
    /// `resolve_projection_recipients` returned `Err`. Distinct from
    /// [`Self::HoldingScopeRecipientSetUnresolved`], which is a VERDICT persist
    /// reached deliberately; this is an infrastructure fault. Persist retains
    /// the `Result` for exactly this split.
    HoldingScopeRecipientReadError,

    // ── CIRISEdge#169 — the LXMF propagation HOST serve path ────────────
    //
    // These ten are the refusal taxonomy of
    // [`crate::transport::lxmf_serve`]: this node acting as an LXMF
    // propagation node, holding and serving THIRD-PARTY mail. They are
    // defined unconditionally rather than under the serve path's own
    // `cfg`, because the withhold taxonomy is a stable operator-facing
    // vocabulary: a snapshot's reason set must not change shape with the
    // build's feature flags, and cfg-gating variants would fork
    // `parameter_of`'s exhaustive match across feature combinations —
    // the proper-subset build hazard this repo keeps re-learning. A
    // default build simply never constructs them.
    /// #169 — a propagation request arrived and this node does NOT operate
    /// as a propagation node ([`crate::transport::lxmf_serve::PropagationAudience::Disabled`],
    /// the default). Serving strangers' mail is an explicit operator act,
    /// so the OFF state is a named refusal rather than an unhandled path:
    /// an operator who believes they enabled propagation and sees this
    /// reason is looking at the answer.
    LxmfPropagationDisabled,
    /// #169 — the destination is not one this node holds mail for. Fires
    /// on BOTH legs of the same roster (`detail` names which): an upload
    /// whose recipient is off-roster, and a `/get` from a requester who is
    /// off-roster. One condition, one remedy — put the destination on the
    /// roster — so one reason.
    LxmfDestinationNotServed,
    /// #169 — a `/get` arrived on a link whose remote identity edge could
    /// not resolve, so there is no destination to scope the mailbox to.
    /// Fail-closed: an unattributed request is never answered with mail,
    /// because "whose mailbox is this" has no answer.
    LxmfRequesterUnidentified,
    /// #169 — the requester asked for a transient ID that is parked for a
    /// DIFFERENT destination. This is the cross-recipient mailbox probe
    /// the per-destination index exists to defeat; it is reported rather
    /// than merely omitted, because it is the one `/get` miss that is
    /// evidence of an attack rather than of a race.
    LxmfMailboxScopeMismatch,
    /// #169 — an upload's proof-of-work propagation stamp did not meet the
    /// cost this node advertises in its
    /// [`PropagationNodeAnnounce`](leviculum_lxmf::PropagationNodeAnnounce).
    /// The advertised cost IS the node's published term of carriage; an
    /// upload that has not paid it has not met the rule it was offered.
    LxmfStampBelowCost,
    /// #169 — the bytes do not decode as the LXMF propagation wire this
    /// endpoint speaks (`detail` names the leg: `/get` request body or
    /// upload envelope). Distinct from [`Self::LxmfPeerSyncUnsupported`]:
    /// these bytes are malformed, those are well-formed and for another
    /// endpoint.
    LxmfWireUnparseable,
    /// #169 — a well-formed MULTI-message upload: the node-to-node
    /// `/offer` peer-sync form, which `leviculum-lxmf` deliberately does
    /// not implement (leviculum#209) and reports as
    /// `PropagationError::MultipleMessages`. Its own reason because the
    /// remedy is not "fix your client" but "you have pointed a peer sync
    /// at a node that serves clients only".
    LxmfPeerSyncUnsupported,
    /// #169 — a byte or count ceiling refused carriage before any work was
    /// done (`detail` names which: request body, upload envelope, the
    /// transient-ID list in one request, or the per-response transfer
    /// cap). A propagation node serves strangers by definition, so every
    /// buffer it fills on their behalf has an explicit ceiling, and
    /// hitting one is an event.
    LxmfFrameOversized,
    /// #169 — the mailbox is at a retention ceiling (total bytes, messages
    /// for this destination, or distinct destinations) and the upload was
    /// REFUSED rather than admitted by evicting. Refusing is the security
    /// property: a node that evicted to admit would let an attacker flush
    /// a victim's pending mail with junk uploads, turning a capacity bound
    /// into a censorship lever.
    LxmfMailboxFull,
    /// #169 — a parked message reached the retention window without being
    /// collected and was evicted undelivered. The bounded-retention
    /// promise kept, and kept LOUDLY: a propagation node that dropped
    /// third-party mail silently would be indistinguishable from one that
    /// never received it.
    LxmfRetentionExpired,
    /// CIRISEdge#682 (CC 5.4.6, CIRISServer#655) — an `IdentityOccurrence` or
    /// `TransportDestination` row about an OWNED node that is **not announced**
    /// (no live owner-binding `owner → node` at `cohort_scope: federation`),
    /// asked for by a peer that is not one of that owner's own nodes. The
    /// darknet half of the per-node announce ruling: an unannounced device is
    /// reachable by its person's own nodes and by whoever they hand a code to,
    /// never listed. Booked on the advertise, the direct-fetch twin and the
    /// subject-Pull alike (`detail` names which). Not a fault — the peer is
    /// outside the audience the owner chose.
    IdentityRowNodeNotAnnounced,
    /// CIRISEdge#682 — the announce state of the node an identity-plane row is
    /// about could not be decided (`owner_of` ambiguous or a directory read
    /// failed). Fail-closed: the row is served only to the node itself, because
    /// "I could not read whether you announced" is not "you announced".
    /// Distinct from [`Self::IdentityRowNodeNotAnnounced`] so an operator is
    /// sent to the directory, not to the announce wizard.
    IdentityRowAnnounceUnresolved,
    /// CIRISEdge#971 (CC 5.4.6) — an `IdentityOccurrence` or
    /// `TransportDestination` row about a node that has NO live owner-binding
    /// held here and is held as the occurrence of another identity: a
    /// person's device whose binding was released, lapsed, or has not reached
    /// this holder (an unannounced node, seen from a seat). Served to that
    /// identity's own nodes and active occurrences only. Distinct from
    /// [`Self::IdentityRowNodeNotAnnounced`] (an owner is known and chose not
    /// to announce) so an operator whose node stopped being listed is sent to
    /// the owner-binding, not to the announce wizard.
    IdentityRowOccurrenceUnowned,
    /// CIRISEdge#758 (CC 5.4.6) — a `Family` / `Community` RECORD asked for (on
    /// the advertise or the direct-fetch twin) by a peer whose person
    /// (`owner_of(peer)`, the peer itself when unowned) is neither a live
    /// member of that group nor the invitee (`subject_key_ids`) of a live
    /// `membership:proposal:v1` into it held on this node. The construction
    /// hides a group's existence and membership from outsiders; a founder's
    /// node offering the record to every peer disclosed both. Not a fault —
    /// the peer is outside the group. `detail` names the plane and the site.
    /// persist v61 (CIRISPersist#991): the record and its membership events are
    /// `group:roster:v1` / `membership:*:v1` rows on the Attestation plane;
    /// this is their withhold there.
    GroupRecordNotMemberOrInvitee,
}

impl WithholdReason {
    /// Snake-case stable label string. Used as the dict-key on the PyO3
    /// `metrics_snapshot` surface; stable across releases.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EnvelopeUnfetchable => "envelope_unfetchable",
            Self::LocalIdentityMissing => "local_identity_missing",
            Self::SendSetUnresolved => "send_set_unresolved",
            Self::RecipientNotInSendSet => "recipient_not_in_send_set",
            Self::ServeCapabilityMissing => "serve_capability_missing",
            Self::ServeCapabilityReadError => "serve_capability_read_error",
            Self::ServeCapabilityNotRooted => "serve_capability_not_rooted",
            Self::TrustRootWalkError => "trust_root_walk_error",
            Self::RecipientNotRooted => "recipient_not_rooted",
            Self::RecipientCapabilityRestriction => "recipient_capability_restriction",
            Self::TraceNotConsentedToRecipient => "trace_not_consented_to_recipient",
            Self::TraceConsentReadError => "trace_consent_read_error",
            Self::RowNotSerializable => "row_not_serializable",
            Self::RowHashUndecodable => "row_hash_undecodable",
            Self::ConfigPaused => "config_paused",
            Self::QuarantinedAuthor => "quarantined_author",
            Self::QuarantineReadError => "quarantine_read_error",
            Self::AccordRelayRosterUnresolvable => "accord_relay_roster_unresolvable",
            Self::AccordRelaySignerNotSeated => "accord_relay_signer_not_seated",
            Self::AccordRelayNoTrustEdge => "accord_relay_no_trust_edge",
            Self::AccordRelayUnresolved => "accord_relay_unresolved",
            Self::AccordRelayObjectUnreadable => "accord_relay_object_unreadable",
            Self::AccordRelayMirrorUnbound => "accord_relay_mirror_unbound",
            Self::AccordRelayObjectNotAccord => "accord_relay_object_not_accord",
            Self::AccordRelayObjectRootUnnamed => "accord_relay_object_root_unnamed",
            Self::AccordRelayObjectRootDisagrees => "accord_relay_object_root_disagrees",
            Self::BlobScopeUndeterminable => "blob_scope_undeterminable",
            Self::ChunkNotInNamedDag => "chunk_not_in_named_dag",
            Self::BlobArrivalScopeInsufficient => "blob_arrival_scope_insufficient",
            Self::BlobArrivalGroupMismatch => "blob_arrival_group_mismatch",
            Self::BlobDiscriminatorUnheld => "blob_discriminator_unheld",
            Self::BlobDiscriminatorOnDerivedAddress => "blob_discriminator_on_derived_address",
            Self::HoldingScopeUndeterminable => "holding_scope_undeterminable",
            Self::HoldingScopePublicGroup => "holding_scope_public_group",
            Self::HoldingScopePeerNotInRoster => "holding_scope_peer_not_in_roster",
            Self::HoldingScopeDirectoryMissing => "holding_scope_directory_missing",
            Self::HoldingScopeAuthorityUnresolved => "holding_scope_authority_unresolved",
            Self::HoldingScopeRecipientSetUnresolved => "holding_scope_recipient_set_unresolved",
            Self::HoldingScopeRecipientReadError => "holding_scope_recipient_read_error",
            Self::HoldingScopeProjectionUnsupported => "holding_scope_projection_unsupported",
            Self::LxmfPropagationDisabled => "lxmf_propagation_disabled",
            Self::LxmfDestinationNotServed => "lxmf_destination_not_served",
            Self::LxmfRequesterUnidentified => "lxmf_requester_unidentified",
            Self::LxmfMailboxScopeMismatch => "lxmf_mailbox_scope_mismatch",
            Self::LxmfStampBelowCost => "lxmf_stamp_below_cost",
            Self::LxmfWireUnparseable => "lxmf_wire_unparseable",
            Self::LxmfPeerSyncUnsupported => "lxmf_peer_sync_unsupported",
            Self::LxmfFrameOversized => "lxmf_frame_oversized",
            Self::LxmfMailboxFull => "lxmf_mailbox_full",
            Self::LxmfRetentionExpired => "lxmf_retention_expired",
            Self::IdentityRowNodeNotAnnounced => "identity_row_node_not_announced",
            Self::IdentityRowAnnounceUnresolved => "identity_row_announce_unresolved",
            Self::IdentityRowOccurrenceUnowned => "identity_row_occurrence_unowned",
            Self::GroupRecordNotMemberOrInvitee => "group_record_not_member_or_invitee",
        }
    }
}

impl std::fmt::Display for WithholdReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// CIRISEdge#441 — per-(removal-row, peer) delivery state. The single most-
/// repeated PKI lesson is that revocation does not arrive (CRL/OCSP soft-
/// fail); every CIRIS removal primitive rides a pull-only plane, so absence
/// of delivery was invisible. The three states are deliberately distinct —
/// collapsing them is how "unverified" gets read as "delivered", the exact
/// failure receipts exist to expose.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemovalDeliveryState {
    /// The row exists locally; this peer has never been served it.
    NeverOffered,
    /// Served to the peer (packed into a Deliver) at the contained unix-ms
    /// instant; no evidence the peer holds it yet.
    Offered(u64),
    /// The peer's own subsequent Summary advertised the row's hash — the
    /// protocol-native receipt (a Summary IS a signed-session statement of
    /// holdings; no new wire). Unix-ms of the observing Summary.
    Acked(u64),
}

/// CIRISEdge#441 — the removal-receipt ledger: per removal-class row, the
/// per-peer delivery state. NOT a delivery guarantee — the instrument that
/// makes non-delivery visible ("peers that should have this and have not
/// acked"). Bounded: at most [`REMOVAL_LEDGER_CAP`] rows (oldest evicted);
/// peers per row bounded by observed cohort.
#[derive(Debug, Default)]
pub struct RemovalReceiptLedger {
    /// (kind, envelope_hash) → per-peer state. `VecDeque` tracks insertion
    /// order for eviction.
    rows: HashMap<(EnvelopeKind, [u8; 32]), HashMap<String, RemovalDeliveryState>>,
    order: VecDeque<(EnvelopeKind, [u8; 32])>,
}

/// CIRISEdge#441 — how many removal rows the ledger tracks (oldest evicted).
/// Removal primitives are rare; 1024 covers years of fleet churn.
pub const REMOVAL_LEDGER_CAP: usize = 1024;

/// CIRISEdge#763 — a durability pass filed this node's `here` (no live
/// report, or one older than the refresh).
pub const DURABILITY_FILED_HERE: &str = "filed_here";
/// CIRISEdge#763 — a durability pass found this node's `here` live and fresh
/// (persist v55: the write door filed it as it stored).
pub const DURABILITY_ALREADY_HERE: &str = "already_here";
/// CIRISEdge#763 — a durability pass corrected a live `here` to `none`.
pub const DURABILITY_FILED_NONE: &str = "filed_none";
/// CIRISEdge#763 — persist refused a durability pass's custody report.
pub const DURABILITY_REPORT_REFUSED: &str = "report_refused";
/// CIRISEdge#763 — a durability pass queued a repair.
pub const DURABILITY_REPAIR: &str = "repair";
/// persist v55 r3 — a durability pass met bytes a takedown or a steward purge
/// withholds: no `here` filed, no repair queued.
pub const DURABILITY_WITHHELD: &str = "withheld";

/// CIRISEdge#763 — the `blob_serve_refusals` tag for a chunk serve refused
/// `Withdrawn`: every reference to the file was withdrawn (CC 2.3), by edge's
/// revocation register or persist's tombstone fold.
pub const BLOB_SERVE_REFUSED_WITHDRAWN: &str = "withdrawn";

impl RemovalReceiptLedger {
    /// A removal-class row exists locally (seen at advertise assembly).
    /// Idempotent; evicts oldest past the cap.
    pub fn track(&mut self, kind: EnvelopeKind, hash: [u8; 32]) {
        let key = (kind, hash);
        if self.rows.contains_key(&key) {
            return;
        }
        while self.rows.len() >= REMOVAL_LEDGER_CAP {
            if let Some(old) = self.order.pop_front() {
                self.rows.remove(&old);
            } else {
                break;
            }
        }
        self.rows.insert(key, HashMap::new());
        self.order.push_back(key);
    }

    /// The row was SERVED to `peer` (the bridge's recipient-aware serve
    /// exit). Never downgrades an existing `Acked`.
    pub fn offer(&mut self, kind: EnvelopeKind, hash: [u8; 32], peer: &str, now_ms: u64) {
        self.track(kind, hash);
        if let Some(peers) = self.rows.get_mut(&(kind, hash)) {
            let e = peers
                .entry(peer.to_string())
                .or_insert(RemovalDeliveryState::NeverOffered);
            if !matches!(e, RemovalDeliveryState::Acked(_)) {
                *e = RemovalDeliveryState::Offered(now_ms);
            }
        }
    }

    /// `peer`'s Summary for `kind` advertised `hashes` — every tracked row
    /// among them is now `Acked` for that peer (including rows we never
    /// offered: the peer got it elsewhere, which is still a receipt).
    pub fn ack_from_summary(
        &mut self,
        peer: &str,
        kind: EnvelopeKind,
        hashes: &[[u8; 32]],
        now_ms: u64,
    ) {
        for h in hashes {
            if let Some(peers) = self.rows.get_mut(&(kind, *h)) {
                peers.insert(peer.to_string(), RemovalDeliveryState::Acked(now_ms));
            }
        }
    }

    /// The delta read: every tracked row with, per known peer, its state.
    /// A peer in the serving cohort that appears NOWHERE for a row is
    /// `NeverOffered` by definition — the caller composes that against its
    /// cohort list (the ledger only knows peers it has observed).
    #[must_use]
    pub fn delta(&self) -> Vec<RemovalRowDelta> {
        self.order
            .iter()
            .filter_map(|key| {
                let peers = self.rows.get(key)?;
                let offered = peers
                    .values()
                    .filter(|s| matches!(s, RemovalDeliveryState::Offered(_)))
                    .count();
                let acked = peers
                    .values()
                    .filter(|s| matches!(s, RemovalDeliveryState::Acked(_)))
                    .count();
                let mut unacked_peers: Vec<String> = peers
                    .iter()
                    .filter(|(_, s)| !matches!(s, RemovalDeliveryState::Acked(_)))
                    .map(|(p, _)| p.clone())
                    .collect();
                unacked_peers.sort();
                unacked_peers.truncate(16);
                Some(RemovalRowDelta {
                    kind: key.0,
                    envelope_hash: key.1,
                    offered,
                    acked,
                    unacked_peers,
                })
            })
            .collect()
    }
}

/// CIRISEdge#441 — one row of the removal-delivery delta read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemovalRowDelta {
    /// The removal plane.
    pub kind: EnvelopeKind,
    /// The row's envelope hash.
    pub envelope_hash: [u8; 32],
    /// Peers offered-but-unacked.
    pub offered: usize,
    /// Peers with a Summary-evidenced receipt.
    pub acked: usize,
    /// Offered/known peers still lacking an ack (sorted, capped at 16).
    pub unacked_peers: Vec<String>,
}

/// CIRISEdge#433 — one entry in the bounded recent-withholds ring: the
/// attribution a bare counter cannot carry, WITHOUT turning on debug logging.
///
/// `detail` is a short, low-cardinality descriptor built at the call site (the
/// envelope kind plus a hash prefix, or the gate leg) — never a full envelope,
/// never peer-supplied content. The ring itself is capped at
/// [`RECENT_WITHHOLDS_CAP`], so the memory this costs is bounded regardless of
/// how long a node withholds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WithholdRecord {
    /// The branch that withheld.
    pub reason: WithholdReason,
    /// The recipient the row was withheld from (`<unattributed>` when the
    /// withhold is peer-blind, e.g. an unserializable row on the advertise
    /// sweep).
    pub peer_key_id: String,
    /// Short attribution — envelope kind + hash prefix, or the gate leg.
    pub detail: String,
}

/// CIRISEdge#433 — how many recent withholds the attribution ring keeps. Fixed
/// (not tunable) and small: this is a *what just happened* window for an
/// operator reading a snapshot, not a log. Oldest is evicted first.
pub const RECENT_WITHHOLDS_CAP: usize = 64;

// ─── CIRISEdge#805 — `EdgeMetrics::av_plane` labels ──────────────────

/// A frame an A/V link's Channel accepted.
pub const AV_SENT: &str = "av_sent";
/// CIRISEdge#720 — a frame larger than the link Channel carries, refused by
/// name before it reached leviculum.
pub const AV_SEND_REFUSED_CHUNK_TOO_LARGE: &str = "av_send_refused_chunk_too_large";
/// The link refused under backpressure (`Busy` / `PacingDelay`, #591).
pub const AV_SEND_CONGESTED: &str = "av_send_congested";
/// The link is no longer held — nothing to send on.
pub const AV_SEND_LINK_GONE: &str = "av_send_link_gone";
/// Any other send failure.
pub const AV_SEND_FAILED: &str = "av_send_failed";
/// A link this node dialled to a peer's A/V address, established and
/// identified.
pub const AV_LINK_OPENED: &str = "av_link_opened";
/// A peer-opened A/V link handed to the A/V consumer (its first attributed
/// frame).
pub const AV_LINK_ARRIVED: &str = "av_link_arrived";
/// An inbound A/V frame queued for its consumer.
pub const AV_INBOUND_DELIVERED: &str = "av_inbound_delivered";
/// Dropped: the consumer is a full queue behind (the never-block policy).
pub const AV_INBOUND_DROPPED_QUEUE_FULL: &str = "av_inbound_dropped_queue_full";
/// 45.2.0 — of the A/V frames dropped at the sink, the ALM C3 control frames
/// (an offer, an answer, a subscribe): delivered by the transport and lost
/// before the call saw them.
pub const AV_INBOUND_CONTROL_DROPPED: &str = "av_inbound_control_dropped";
/// 45.2.0 — a received frame dropped because the host is not reading the
/// call's frames (its queue toward the host is full): delivery to the host
/// is lossy, the pumps behind it never wait.
pub const AV_FRAME_DROPPED_HOST_NOT_READING: &str = "av_frame_dropped_host_not_reading";
/// 45.2.0 — a call event dropped because the host is not reading the call's
/// events (its queue toward the host is full); nothing waits on it.
pub const AV_CALL_EVENT_DROPPED_HOST_NOT_READING: &str = "av_call_event_dropped_host_not_reading";
/// Dropped: the link's peer did not pass the #393 attribution gate.
pub const AV_INBOUND_DROPPED_UNATTRIBUTED: &str = "av_inbound_dropped_unattributed";
/// Dropped: a peer-opened A/V link arrived and nobody took the arrivals
/// receiver (or it was dropped) — nobody ever will.
pub const AV_INBOUND_DROPPED_NO_CONSUMER: &str = "av_inbound_dropped_no_consumer";
/// Dropped: a peer-opened A/V link found the arrivals queue full (the consumer
/// is behind taking links). Gap-reported to the link's first delivered frame.
pub const AV_INBOUND_DROPPED_ARRIVALS_FULL: &str = "av_inbound_dropped_arrivals_full";
/// Dropped: the link's consumer dropped its receiver.
pub const AV_INBOUND_DROPPED_CONSUMER_GONE: &str = "av_inbound_dropped_consumer_gone";
/// Dropped: a Resource completed on an A/V link (A/V rides the Channel only).
pub const AV_INBOUND_DROPPED_RESOURCE: &str = "av_inbound_dropped_resource";
/// CIRISEdge#805 item 8, cut 2 — a chunk already delivered from the
/// subscriber's other leg (the make-before-break overlap), dropped by the
/// dedupe above the per-leg opens. Not a loss.
pub const AV_INBOUND_DUPLICATE_LEG: &str = "av_inbound_duplicate_leg";
/// CIRISEdge#867 — an inbound A/V link that never opened a frame in
/// `LINK_ID_MISMATCH_FRAMES` tries was ended as a `link_id` mismatch
/// (leviculum#86) so it is re-dialled.
pub const AV_LINK_ID_MISMATCH: &str = "av_link_id_mismatch";
/// CIRISEdge#805 item 8, cut 2 — a subscriber that dialled this relay was not
/// entitled (not a live member of the dialled stream's group): refused, sent
/// nothing, link closed.
pub const AV_RELAY_DIALLER_REFUSED: &str = "av_relay_dialler_refused";
/// CIRISEdge#805 item 8, cut 2 — a subscriber that dialled this relay was
/// entitled and admitted to its fan-out.
pub const AV_RELAY_DIALLER_ADMITTED: &str = "av_relay_dialler_admitted";
/// CIRISEdge#805 item 5 — a call frame that did not open (outer or inner),
/// dropped; the call carries on.
pub const AV_CALL_FRAME_UNOPENED: &str = "av_call_frame_unopened";
/// CIRISEdge#805 item 5 — a call frame for a `(stream, epoch)` this node holds
/// no key for (an epoch it was never in, or one long gone): dropped.
pub const AV_CALL_FRAME_NO_KEY: &str = "av_call_frame_no_key";
/// CIRISEdge#805 item 5 — a call frame this node relayed to a member.
pub const AV_CALL_RELAYED: &str = "av_call_relayed";
/// CIRISEdge#805 — a call chunk whose source signature did not verify under
/// its stream's bound chunk key (or carried none): not the publisher's,
/// dropped and never relayed.
pub const AV_CALL_FRAME_FORGED: &str = "av_call_frame_forged";
/// CIRISEdge#805 — a call chunk for a `(stream, epoch)` with no verified
/// chunk-key binding: dropped and never relayed.
pub const AV_CALL_FRAME_UNBOUND: &str = "av_call_frame_unbound";
/// CIRISEdge#805 — a stream's chunk-key binding verified (the publisher's
/// hybrid signature) and installed.
pub const AV_CALL_BINDING_INSTALLED: &str = "av_call_binding_installed";
/// CIRISEdge#805 — a chunk-key binding refused (malformed, another room, not
/// the publisher's stream, not a member, or a bad hybrid signature).
pub const AV_CALL_BINDING_REFUSED: &str = "av_call_binding_refused";
/// CIRISEdge#805 item 6 — this attendee's call row was refused; the call
/// stays live.
pub const AV_CALL_RECORD_REFUSED: &str = "av_call_record_refused";

// ─── ALM stage 2 — `EdgeMetrics::av_plane` labels ────────────────────

/// leviculum#94 — a media frame sent with a deadline (a timed Channel frame).
pub const AV_SENT_TIMED: &str = "av_sent_timed";
/// leviculum#94 — a media frame that fills its Channel and so cannot carry
/// the 10-byte timed wrapper: sent untimed.
pub const AV_SENT_UNTIMED_FULL: &str = "av_sent_untimed_full";
/// leviculum#94 — this node's timed media frame passed its deadline
/// unconfirmed (an expired marker went in its place).
pub const AV_FRAME_EXPIRED_SENDER: &str = "av_frame_expired_sender";
/// leviculum#94 — a peer's timed frame arrived as its expired marker.
pub const AV_FRAME_EXPIRED_MARKED: &str = "av_frame_expired_marked";
/// leviculum#94 — a peer's timed frame arrived past its time to live and was
/// dropped, not delivered late.
pub const AV_FRAME_EXPIRED_LATE: &str = "av_frame_expired_late";
/// ALM C5 — a media frame older than its class budget dropped from the
/// inbound queue by age (oldest first) before it was opened.
pub const AV_FRAME_STALE_DROPPED: &str = "av_frame_stale_dropped";

// ─── leviculum#102 — unordered link datagrams, `av_plane` labels ─────

/// leviculum#102 — a media frame sent as an unordered link datagram
/// (`LinkHandle::try_send_unordered`) to a peer whose C3 `CAPS` carried
/// `CAP_LINK_DATAGRAMS`.
pub const AV_SENT_DATAGRAM: &str = "av_sent_datagram";
/// leviculum#102 — a media frame sent on the link's Channel (timed or not)
/// because the peer has not said it takes datagrams: an older edge, a peer
/// whose `CAPS` has not arrived yet, or a link outside a call.
pub const AV_SENT_DATAGRAM_FALLBACK: &str = "av_sent_datagram_fallback";
/// leviculum#102 — datagrams an interface had no room for and shed
/// (`DropReason::DatagramShed`), never retried. Node-wide, folded from
/// leviculum's transport stats.
pub const AV_DATAGRAM_SHED: &str = "av_datagram_shed";
/// leviculum#102 — datagrams this node received but leviculum shed because
/// the host's event sink was down to the room it keeps for the Channel.
pub const AV_DATAGRAM_SHED_SINK: &str = "av_datagram_shed_sink";
/// leviculum#102 — datagrams that arrived 64 or more behind the newest on
/// their link (leviculum's replay window): too late to play, not delivered.
pub const AV_DATAGRAM_LATE: &str = "av_datagram_late";
/// leviculum#102 — datagrams leviculum's replay window had already seen.
pub const AV_DATAGRAM_REPLAYED: &str = "av_datagram_replayed";
/// leviculum#102 — datagrams that did not decrypt for their link.
pub const AV_DATAGRAM_REFUSED: &str = "av_datagram_refused";
/// leviculum#102 — sequence numbers a link's datagrams skipped (lost or shed
/// on the way): reported to the hop counter as frames dropped before the next.
pub const AV_INBOUND_DATAGRAM_GAP: &str = "av_inbound_datagram_gap";
/// leviculum#102 — a datagram overtaken by a newer one on its link: the hop
/// counter is already past it, so it is dropped by name, never opened.
pub const AV_INBOUND_DATAGRAM_REORDERED: &str = "av_inbound_datagram_reordered";
/// leviculum#102 — a datagram on a link that is not an A/V link: edge sends
/// datagrams only on A/V legs, so it is dropped by name.
pub const AV_INBOUND_DATAGRAM_OFF_AV: &str = "av_inbound_datagram_off_av";
/// #591 — a chunk a leg refused under backpressure: dropped for that leg,
/// never queued. `av_send_congested` also counts control-frame retries; this
/// counts media actually lost to it.
pub const AV_CHUNK_DROPPED_CONGESTED: &str = "av_chunk_dropped_congested";
/// ALM C5 — a leg shed to the base layer after sustained congestion.
pub const AV_LEG_SHED_TO_BASE: &str = "av_leg_shed_to_base";
/// ALM C5 — a leg restored from the base layer after clean sends.
pub const AV_LEG_RESTORED: &str = "av_leg_restored";
/// v45 — a leg whose Channel did not prove the signed end delivered before
/// the leave's ceiling ([`crate::transport::av_call::END_FLUSH_CEILING`]): it
/// closed anyway.
pub const AV_CALL_END_FLUSH_UNCONFIRMED: &str = "end_flush_unconfirmed";
/// v45 — a leg whose Channel did not prove the replacement's binding
/// delivered before the switch's ceiling: the switch went anyway.
pub const AV_CALL_REPLACE_SWITCH_UNCONFIRMED: &str = "replace_switch_unconfirmed";
/// v45 — a signed end whose `final_seq` this node never received up to.
pub const AV_CALL_STREAM_TRUNCATED: &str = "av_call_stream_truncated";
/// v45 — a framed stream's chunk shorter than the fragment marker
/// (receiver-only, like every `av_frame_*`: a relay never opens the inner
/// seal).
pub const AV_FRAME_MARKER_SHORT: &str = "av_frame_marker_short";
/// v45 — a fragment marker whose count is 0 or over 256.
pub const AV_FRAME_COUNT_INVALID: &str = "av_frame_count_invalid";
/// v45 — a fragment marker whose index is at or past its count.
pub const AV_FRAME_INDEX_INVALID: &str = "av_frame_index_invalid";
/// v45 — a fragment whose count differs from its frame's.
pub const AV_FRAME_COUNT_MISMATCH: &str = "av_frame_count_mismatch";
/// v45 — a fragment whose codec_id or layer differs from its frame's.
pub const AV_FRAME_LAYER_MISMATCH: &str = "av_frame_layer_mismatch";
/// v45 — a fragment run that would cross the epoch.
pub const AV_FRAME_CROSSES_EPOCH: &str = "av_frame_crosses_epoch";
/// v45 — a fragment whose `frame_seq` differs from its frame's.
pub const AV_FRAME_SEQ_MISMATCH: &str = "av_frame_seq_mismatch";
/// v45 — a frame missing a fragment the reorder window gave up on: dropped
/// whole, once.
pub const AV_FRAME_INCOMPLETE: &str = "av_frame_incomplete";
/// v45 — a frame whose fragments pass 1 MiB: dropped whole.
pub const AV_FRAME_TOO_LARGE: &str = "av_frame_too_large";
/// v45 — a framed stream's chunk whose v2 binding (its framing) never came
/// within the hold: dropped, never parsed as unframed.
pub const AV_FRAME_FRAMING_UNKNOWN: &str = "av_frame_framing_unknown";
/// ALM C3 — a control frame sent / received / refused as malformed.
pub const ALM_C3_SENT: &str = "alm_c3_sent";
/// ALM C3 — a control frame that could not be sent to its member.
pub const ALM_C3_SEND_FAILED: &str = "alm_c3_send_failed";
/// ALM C3 — a must-arrive control frame delivered by a resend after the
/// link refused it.
pub const ALM_C3_RESENT: &str = "alm_c3_resent";
/// ALM C3 — a control frame received and applied.
pub const ALM_C3_RECEIVED: &str = "alm_c3_received";
/// ALM C3 — a frame that read as C3 and did not decode.
pub const ALM_C3_MALFORMED: &str = "alm_c3_malformed";
/// ALM C3 — a peer said it speaks C3 (its `CAPS`).
pub const ALM_C3_PEER_CAPABLE: &str = "alm_c3_peer_capable";
/// ALM C3 — an `OFFER` claiming depth 0 was dropped: only a stream's
/// publisher holds depth 0, and only its binding names that publisher.
pub const ALM_OFFER_REFUSED: &str = "alm_offer_refused";
/// [`ALM_OFFER_REFUSED`]: the binding names another member. Nothing honest
/// sends this.
pub const ALM_OFFER_REFUSED_NOT_PUBLISHER: &str = "alm_offer_refused:not_publisher";
/// [`ALM_OFFER_REFUSED`]: no binding is held for the stream yet. Normal for
/// the publisher's own first offers at a join: the next one, a second later,
/// is checked again.
pub const ALM_OFFER_REFUSED_UNBOUND: &str = "alm_offer_refused:unbound";
/// [`ALM_OFFER_REFUSED`]: a serve seat offered a stream it does not publish
/// (calls cut: a serve seat never relays call media, audio included).
pub const ALM_OFFER_REFUSED_SERVE_SEAT: &str = "alm_offer_refused:serve_seat";
/// ALM C2 — a subscribe admitted / refused at this node.
pub const ALM_ADMIT: &str = "alm_admit";
/// ALM C2 — a subscribe refused at this node (the token is counted too).
pub const ALM_REFUSE: &str = "alm_refuse";
/// ALM C2 — this serve seat refused a relay subscribe (calls cut: a serve
/// seat never relays call media). The wire says `relay_class_refused`.
pub const ALM_REFUSE_SERVE_SEAT: &str = "relay_serve_seat";
/// ALM C2 — a subscriber shed by this node.
pub const ALM_SHED: &str = "alm_shed";
/// ALM C2 — a child shed because this node turned relaying off
/// (`Call::set_relay(false)`). The wire says `relay_shed:upstream_lost`.
pub const ALM_RELAY_OFF_SHED: &str = "relay_shed:relay_off";
/// G8 — this node's uplink stalled: its legs' Channels held messages
/// unproved past `UPLINK_STALL_MS` on two legs or more. Counted on the rise.
pub const ALM_UPLINK_STALL: &str = "alm_uplink_stall";
/// 45.3 row DR — this node's uplink read backlogged and it began withholding
/// media but audio until the backlog drains (once per episode).
pub const ALM_DRAIN_ENTERED: &str = "alm_drain_entered";
/// 45.3 — an identity-plane send (an envelope) that waited on the node's
/// egress budget as bulk.
pub const AV_BULK_DEFERRED_DRAIN: &str = "av_bulk_deferred_budget";
/// 45.3 (leviculum ciris.5) — a FIRST-class envelope (call control, a key,
/// a removal) that went as a Resource: the transport schedules every
/// Resource as bulk, so it waited behind media. Channel-first carries FIRST
/// up to its fragment cap; this counts what fell past it.
pub const EGRESS_FIRST_ON_RESOURCE: &str = "egress_first_on_resource";
/// 45.3 (R29) — a publisher's backlog STAMP refused: under no bound chunk
/// key, a bad signature, or behind the highest chunk verified.
pub const AV_BACKLOG_STAMP_REFUSED: &str = "av_backlog_stamp_refused";
/// 45.4 — a publisher's backlog STAMP that verified but was behind the
/// highest chunk verified of its stream: superseded, not forged, and not
/// counted under [`AV_BACKLOG_STAMP_REFUSED`].
pub const AV_BACKLOG_STAMP_BEHIND: &str = "av_backlog_stamp_behind";
/// 45.3 (R31) — a stale chunk a relay forwarded on to its children as their
/// witness that the publisher's media is late (one a stream per period).
pub const AV_STALE_WITNESS_FORWARDED: &str = "av_stale_witness_forwarded";
/// 45.3 — FIRST-class bytes on the wire, family `accord`.
pub const AV_FIRST_BYTES_ACCORD: &str = "first_bytes:accord";
/// 45.3 — FIRST-class bytes on the wire, family `membership`.
pub const AV_FIRST_BYTES_MEMBERSHIP: &str = "first_bytes:membership";
/// 45.3 — FIRST-class bytes on the wire, family `key_grant`.
pub const AV_FIRST_BYTES_KEY_GRANT: &str = "first_bytes:key_grant";
/// 45.3 — FIRST-class bytes on the wire, family `key`.
pub const AV_FIRST_BYTES_KEY: &str = "first_bytes:key";
/// 45.3 — FIRST-class bytes on the wire, family `session`.
pub const AV_FIRST_BYTES_SESSION: &str = "first_bytes:session";
/// 45.3 — FIRST-class bytes on the wire, family `consent`.
pub const AV_FIRST_BYTES_CONSENT: &str = "first_bytes:consent";
/// 45.3 — FIRST-class bytes on the wire, family `moderation`.
pub const AV_FIRST_BYTES_MODERATION: &str = "first_bytes:moderation";
/// 45.3 — FIRST-class bytes on the wire, family `revocation`.
pub const AV_FIRST_BYTES_REVOCATION: &str = "first_bytes:revocation";
/// 45.3 — FIRST-class bytes on the wire, family `recants`.
pub const AV_FIRST_BYTES_RECANTS: &str = "first_bytes:recants";
/// 45.3 — FIRST-class bytes on the wire, family `withdraws`.
pub const AV_FIRST_BYTES_WITHDRAWS: &str = "first_bytes:withdraws";
/// 45.3 — FIRST-class bytes on the wire, family `duty`.
pub const AV_FIRST_BYTES_DUTY: &str = "first_bytes:duty";
/// 45.3 — FIRST-class bytes on the wire, family `ownership`.
pub const AV_FIRST_BYTES_OWNERSHIP: &str = "first_bytes:ownership";
/// 45.3 — FIRST-class bytes on the wire, family `unknown_dimension`.
pub const AV_FIRST_BYTES_UNKNOWN_DIMENSION: &str = "first_bytes:unknown_dimension";
/// 45.4 — FIRST bytes of rows under the unplaced stem `cosign:`.
pub const AV_FIRST_BYTES_STEM_COSIGN: &str = "first_bytes:cosign";
/// 45.4 — FIRST bytes of rows under the unplaced stem `group:roster:`.
pub const AV_FIRST_BYTES_STEM_GROUP_ROSTER: &str = "first_bytes:group_roster";
/// 45.4 — FIRST bytes of rows under the unplaced stem `holds_bytes:`.
pub const AV_FIRST_BYTES_STEM_HOLDS_BYTES: &str = "first_bytes:holds_bytes";
/// 45.4 — FIRST bytes of rows under the unplaced stem `custody:`.
pub const AV_FIRST_BYTES_STEM_CUSTODY: &str = "first_bytes:custody";
/// 45.4 — FIRST bytes of rows under the unplaced stem `delivery_receipt:`.
pub const AV_FIRST_BYTES_STEM_DELIVERY_RECEIPT: &str = "first_bytes:delivery_receipt";
/// 45.4 — FIRST bytes of rows under the unplaced stem `identity:occurrence_revocation:`.
pub const AV_FIRST_BYTES_STEM_IDENTITY_OCCURRENCE_REVOCATION: &str =
    "first_bytes:identity_occurrence_revocation";
/// 45.4 — FIRST bytes of rows under the unplaced stem `identity:occurrence:`.
pub const AV_FIRST_BYTES_STEM_IDENTITY_OCCURRENCE: &str = "first_bytes:identity_occurrence";
/// 45.4 — FIRST bytes of rows under the unplaced stem `identity:canonical_binding:`.
pub const AV_FIRST_BYTES_STEM_IDENTITY_CANONICAL_BINDING: &str =
    "first_bytes:identity_canonical_binding";
/// 45.4 — FIRST bytes of rows under the unplaced stem `self:delegates_to:`.
pub const AV_FIRST_BYTES_STEM_SELF_DELEGATES_TO: &str = "first_bytes:self_delegates_to";
/// 45.4 — FIRST bytes of rows under the unplaced stem `transport:reachability:`.
pub const AV_FIRST_BYTES_STEM_TRANSPORT_REACHABILITY: &str = "first_bytes:transport_reachability";
/// 45.4 — FIRST bytes of rows under the unplaced stem `transport:canonical_rebind:`.
pub const AV_FIRST_BYTES_STEM_TRANSPORT_CANONICAL_REBIND: &str =
    "first_bytes:transport_canonical_rebind";
/// 45.4 — FIRST bytes of rows under the unplaced stem `key_boundary:`.
pub const AV_FIRST_BYTES_STEM_KEY_BOUNDARY: &str = "first_bytes:key_boundary";
/// 45.4 — FIRST bytes of rows under the unplaced stem `community:listing:`.
pub const AV_FIRST_BYTES_STEM_COMMUNITY_LISTING: &str = "first_bytes:community_listing";
/// 45.4 — FIRST bytes of rows under the unplaced stem `quarantine:`.
pub const AV_FIRST_BYTES_STEM_QUARANTINE: &str = "first_bytes:quarantine";
/// 45.4 — FIRST bytes of rows under the unplaced stem `ledger:`.
pub const AV_FIRST_BYTES_STEM_LEDGER: &str = "first_bytes:ledger";
/// 45.4 — FIRST bytes of rows under the unplaced stem `credits:`.
pub const AV_FIRST_BYTES_STEM_CREDITS: &str = "first_bytes:credits";
/// 45.4 — FIRST bytes of rows under the unplaced stem `capacity_assurance:`.
pub const AV_FIRST_BYTES_STEM_CAPACITY_ASSURANCE: &str = "first_bytes:capacity_assurance";
/// 45.4 — FIRST bytes of rows under the unplaced stem `trace_summary:`.
pub const AV_FIRST_BYTES_STEM_TRACE_SUMMARY: &str = "first_bytes:trace_summary";
/// 45.4 — FIRST bytes of rows under the unplaced stem `identity_amendment:`.
pub const AV_FIRST_BYTES_STEM_IDENTITY_AMENDMENT: &str = "first_bytes:identity_amendment";
/// 45.4 — FIRST bytes of rows under the unplaced stem `deferral:`.
pub const AV_FIRST_BYTES_STEM_DEFERRAL: &str = "first_bytes:deferral";
/// 45.4 — FIRST bytes of rows under the unplaced stem `wa_adjudication:`.
pub const AV_FIRST_BYTES_STEM_WA_ADJUDICATION: &str = "first_bytes:wa_adjudication";
/// 45.4 — FIRST bytes of rows under the unplaced stem `mesh_config:`.
pub const AV_FIRST_BYTES_STEM_MESH_CONFIG: &str = "first_bytes:mesh_config";
/// 45.4 — FIRST bytes of rows under the unplaced stem `takedown_notice:`.
pub const AV_FIRST_BYTES_STEM_TAKEDOWN_NOTICE: &str = "first_bytes:takedown_notice";
/// 45.4 — FIRST bytes of rows under the unplaced stem `licensure:`.
pub const AV_FIRST_BYTES_STEM_LICENSURE: &str = "first_bytes:licensure";
/// 45.4 — FIRST bytes of rows under the unplaced stem `config:`.
pub const AV_FIRST_BYTES_STEM_CONFIG: &str = "first_bytes:config";
/// 45.4 — FIRST bytes of rows under the unplaced stem `goal:`.
pub const AV_FIRST_BYTES_STEM_GOAL: &str = "first_bytes:goal";
/// 45.4 — FIRST bytes of rows under the unplaced stem `hard_case:`.
pub const AV_FIRST_BYTES_STEM_HARD_CASE: &str = "first_bytes:hard_case";
/// 45.4 — FIRST bytes of rows under the unplaced stem `detection:`.
pub const AV_FIRST_BYTES_STEM_DETECTION: &str = "first_bytes:detection";
/// 45.4 — FIRST bytes of rows under the unplaced stem `settlement:`.
pub const AV_FIRST_BYTES_STEM_SETTLEMENT: &str = "first_bytes:settlement";
/// 45.4 — FIRST bytes of rows under the unplaced stem `census:`.
pub const AV_FIRST_BYTES_STEM_CENSUS: &str = "first_bytes:census";
/// 45.4 — FIRST bytes of rows under the unplaced stem `ballot:`.
pub const AV_FIRST_BYTES_STEM_BALLOT: &str = "first_bytes:ballot";
/// 45.4 — FIRST bytes of rows under the unplaced stem `observation:`.
pub const AV_FIRST_BYTES_STEM_OBSERVATION: &str = "first_bytes:observation";
/// 45.4 — FIRST bytes of rows under the unplaced stem `lineage_witness:`.
pub const AV_FIRST_BYTES_STEM_LINEAGE_WITNESS: &str = "first_bytes:lineage_witness";
/// 45.4 — FIRST bytes of rows under the unplaced stem `collection:`.
pub const AV_FIRST_BYTES_STEM_COLLECTION: &str = "first_bytes:collection";
/// 45.4 — FIRST bytes of rows under the unplaced stem `device:label`.
pub const AV_FIRST_BYTES_STEM_DEVICE_LABEL: &str = "first_bytes:device_label";
/// 45.4 — FIRST bytes of rows under the unplaced stem `rendezvous:`.
pub const AV_FIRST_BYTES_STEM_RENDEZVOUS: &str = "first_bytes:rendezvous";
/// 45.4 — FIRST bytes of rows under the unplaced stem `peer_reachability:`.
pub const AV_FIRST_BYTES_STEM_PEER_REACHABILITY: &str = "first_bytes:peer_reachability";
/// 45.4 — FIRST bytes of rows under the unplaced stem `delivery:`.
pub const AV_FIRST_BYTES_STEM_DELIVERY: &str = "first_bytes:delivery";
/// 45.3 — FIRST-class bytes on the wire, family `other_kind`.
pub const AV_FIRST_BYTES_OTHER_KIND: &str = "first_bytes:other_kind";
/// 45.3 — FIRST-class bytes on the wire, family `ephemeral_reply`.
pub const AV_FIRST_BYTES_EPHEMERAL_REPLY: &str = "first_bytes:ephemeral_reply";
/// 45.3 — FIRST-class bytes on the wire, a send no caller classed (FIRST by default).
pub const AV_FIRST_BYTES_UNCLASSED: &str = "first_bytes:unclassed";
/// 45.3 — a media frame (own: every fragment; relayed: one chunk) the egress
/// budget did not admit, so not sent.
pub const AV_FRAME_HELD_BUDGET: &str = "av_frame_held_budget";
/// 45.3 — own video resumed after edge held or dropped frames of it (the
/// egress budget, or row STALE): `CallEvent::KeyframeWanted` fires with it.
pub const AV_VIDEO_KEYFRAME_WANTED: &str = "av_video_keyframe_wanted";
/// 45.3 row STALE — one media chunk (own or relayed, audio included) not
/// handed to a backlogged uplink because it would reach its receivers past
/// their media budget.
pub const AV_CHUNK_DROPPED_STALE_AT_SENDER: &str = "av_chunk_dropped_stale_at_sender";
/// G8 — a periodic offer not sent on a leg whose oldest unproved Channel
/// message has waited past its floor by `UPLINK_BACKLOG_MS`: it would only
/// queue behind the backlog and spend that link's retry budget.
pub const ALM_OFFER_HELD_BACKLOG: &str = "alm_offer_held:backlog";
/// RM5 (ReceiverMoves) — a direct child left this node's live stream: read
/// as congestion (room = the children left, the probe backoff up one).
pub const ALM_DEPARTURE_CONGESTION: &str = "alm_departure_congestion";
/// RM2/RM3 (ReceiverMoves) — this node left a publisher whose media reached
/// it late for a member relay, on that relay's admit.
pub const ALM_LATE_MOVE: &str = "alm_late_move";
/// RM4 (ReceiverMoves) — a late episode in which this node did not move: it
/// is the lowest-ranked of the publisher's direct children (the one kept).
pub const ALM_LATE_SPARED: &str = "alm_late_spared";
/// RM6 (ReceiverMoves) — a late episode in which this node did not move:
/// every other source it hears is late too (its own downlink).
pub const ALM_LATE_OWN_DOWNLINK: &str = "alm_late_guarded:own_downlink";
/// G8 — a chunk a settling leg had parked went out on the flusher's retry.
pub const AV_CHUNK_PARKED_SENT: &str = "av_chunk_parked_sent";
/// G8 — a parked chunk replaced by a newer one (it never left the process).
pub const AV_CHUNK_PARKED_REPLACED: &str = "av_chunk_parked_replaced";
/// G8 C — a call leg waiting out a failed dial's backoff dialled at once
/// because the member's direct path came up.
pub const AV_LEG_REDIAL_ON_DIRECT_PATH: &str = "av_leg_redial_on_direct_path";
/// A verified chunk passed on to leviculum as evidence that its publisher's
/// node is alive (the peer-evidence hold), on one A/V link to that node.
pub const AV_PEER_EVIDENCE_NOTED: &str = "av_peer_evidence_noted";
/// G8 — a periodic stream-key binding re-announce skipped on one leg: the
/// uplink stall verdict held or the leg was backlogged.
pub const AV_BINDING_REANNOUNCE_HELD: &str = "av_binding_reannounce_held";
/// G8 serial redial — a leg redial deferred: this node's uplink stall
/// verdict holds and the member is heard through a relay.
pub const AV_LEG_REDIAL_DEFERRED: &str = "av_leg_redial_deferred";
/// 45.2.0 — a send found this node's own leg to a member gone (the link no
/// longer held): the leg is dropped from the call's legs so it is redialled.
pub const AV_LEG_GONE_ON_SEND: &str = "av_leg_gone_on_send";
/// 45.4 — a leg dial that found the leg already standing after it opened its
/// link (a second dial raced the first): its link closed with no hello, and
/// the member's end of it read "the link named no stream". Each one costs a
/// link setup and a transit KEX.
pub const AV_LEG_RACE_LOSER: &str = "av_leg_race_loser";
/// 45.4 — a member dialled this node while this node's own dial to it was
/// still young (under `RACE_AFTER_IN_FLIGHT`): no second dial was raced.
pub const AV_LEG_RACE_SKIPPED_YOUNG: &str = "av_leg_race_skipped_young_dial";
/// 45.4 — a member's link to this node carried no stream hello within the
/// budget (or its hello was lost before the sink): the link was closed.
pub const AV_CALL_LINK_NAMED_NO_STREAM: &str = "av_call_link_named_no_stream";
/// 45.4 — a Channel A/V frame on a link whose identity is proven but which no
/// binding names yet, held for the link's attribution (bounded in frames,
/// bytes and time, as the envelope path holds).
pub const AV_INBOUND_HELD_FOR_ATTRIBUTION: &str = "av_inbound_held_for_attribution";
/// 45.4 — a Channel A/V frame that did not fit the attribution hold: the hold
/// is discarded and the link refused.
pub const AV_INBOUND_HOLD_REFUSED: &str = "av_inbound_hold_refused";
/// 45.4 — a Channel A/V frame held while its link's attribution check runs
/// off the event loop (the link's first check, or a verdict past its serve
/// bound); replayed in order when the check lands.
pub const AV_INBOUND_HELD_VERDICT_PENDING: &str = "av_inbound_held_verdict_pending";
/// 45.4 — an A/V frame dropped while its link's attribution check runs: a
/// datagram (live media is never held), or a Channel frame past the hold's
/// bound. Counted on the link's hop counter.
pub const AV_INBOUND_DROPPED_VERDICT_PENDING: &str = "av_inbound_dropped_verdict_pending";
/// 45.4 — an A/V link's attribution check landed back on the event loop.
pub const AV_VERDICT_CHECKED: &str = "av_verdict_checked";
/// 45.4 — an A/V frame delivered under a verdict older than the refresh
/// point while its refresh ran off the loop (stale-while-revalidate).
pub const AV_VERDICT_SERVED_STALE: &str = "av_verdict_served_stale";
/// 45.4 — an A/V link whose refreshed check refused the peer it had
/// attributed: the link is closed.
pub const AV_ATTRIBUTION_REVOKED: &str = "av_attribution_revoked";
/// 45.2.0 — a call or A/V link refused on a shaped-only node: live A/V rides
/// unshaped links only (Eric 2026-11-06).
pub const SHAPED_ONLY_NO_MEDIA: &str = "shaped_only_no_media";
/// 45.2.0 — a live call ended because this node stopped carrying call media
/// (it turned shaped-only or anonymous), `EndCause::MediaRefused`.
pub const AV_CALL_ENDED_MEDIA_REFUSED: &str = "av_call_ended_media_refused";
/// 45.3 — a call's watch found its room's group behind the store's head
/// (another handle on the same store applied a commit) and reloaded it, so
/// the call rolls to the stored epoch.
pub const AV_CALL_ROOM_FOLLOWED_STORE: &str = "av_call_room_followed_store";
/// 45.3 — a call's roll to its room's new epoch failed (the group, the owner
/// bindings, the stream key or the DEK unreadable); retried every watch tick.
pub const AV_CALL_ROLL_FAILED: &str = "av_call_roll_failed";
/// 45.3 — a cached room-group handle could not follow the store's head when
/// opened (a store fault, a snapshot that will not load): handed out as it
/// was, counted here.
pub const AV_CALL_ROOM_REFRESH_FAILED: &str = "av_call_room_refresh_failed";
/// ALM — a chunk this node forwarded as an admitted media parent.
pub const ALM_FORWARDED: &str = "alm_forwarded";
/// ALM C4 — this node's primary parent for a stream changed.
pub const ALM_PARENT_CHANGE: &str = "alm_parent_change";
/// FSD CIRIS_MESH R2 — an identity link established through a roster relay.
pub const ALM_RELAY_TIER_ROSTER: &str = "alm_relay_tier_roster";
/// FSD CIRIS_MESH R2 — a roster relay's one attempt did not establish.
pub const ALM_RELAY_TIER_ROSTER_FAILED: &str = "alm_relay_tier_roster_failed";
/// FSD CIRIS_MESH R2 — no roster relay established: the default path (last
/// tier) was dialled.
pub const ALM_RELAY_TIER_DEFAULT: &str = "alm_relay_tier_default";
/// `FSD/CIRIS_MESH.md` §7.4 — one `load_ledger` cost entry.
#[derive(Debug, Clone, Default, PartialEq, serde::Serialize)]
pub struct LoadLedgerEntry {
    /// What it is: a forwarded link id (hex), a stream, or a peer.
    pub subject: String,
    /// Bits/s.
    pub bps: f64,
    /// Packets/s.
    pub pps: f64,
}

/// `FSD/CIRIS_MESH.md` §7.4 — the `load_ledger` metrics family: the top cost
/// entries this node carries, so shedding never sheds blind.
#[derive(Debug, Clone, Default, PartialEq, serde::Serialize)]
pub struct LoadLedger {
    /// The service tier now (0, 1, 2).
    pub tier: u8,
    /// Total forwarded packets/s.
    pub transit_pps: f64,
    /// Total forwarded bits/s.
    pub transit_bps: f64,
    /// The costliest forwarded links, most packets/s first (top 10).
    pub transit: Vec<LoadLedgerEntry>,
    /// The ladder's token counters (`load_tier:*` and their causes).
    pub counters: std::collections::BTreeMap<String, u64>,
    /// What this node forwards for others.
    pub forward: LoadLedgerForward,
    /// The host's shed levers (`FSD/CIRIS_MESH.md` §7.7).
    pub levers: Vec<crate::load_levers::LeverStatus>,
}

/// The forwarding half of the `load_ledger`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
pub struct LoadLedgerForward {
    /// Forwarded links admitted.
    pub admitted: u64,
    /// Link requests refused at a configured bound.
    pub refused_capacity: u64,
    /// Forwarded links now.
    pub live: u64,
}

/// `FSD/CIRIS_MESH.md` §7.7 — a link request refused at the configured link
/// bound. The one refusal of a forwarded link: the service tier makes none.
pub const FORWARD_REFUSED_CAPACITY: &str = "load_refuse:capacity";

// ─── CC 5.3.3.5 E1 — `EdgeMetrics::link_seal` labels ─────────────────
//
// Every RNS link carries the CC 3.3.6.2 hybrid transit KEX as its first frame
// and every edge frame after it under the per-link seal
// (`crate::transport::link_seal`). Each refusal is named; every
// `link_seal_refused_*` label closed the link (or never dialled it), and
// every `link_seal_dropped_*` label dropped one frame and kept the link.

/// This node dialled a link and sent its transit KEX handshake; the link's
/// keys are installed.
pub const LINK_SEAL_INITIATED: &str = "link_seal_initiated";
/// A dialler's handshake was answered; the link's keys are installed.
pub const LINK_SEAL_ACCEPTED: &str = "link_seal_accepted";
/// The dialled node publishes no usable transit KEX pair (CC 3.3.6.2: it
/// cannot relay or receive): the dial is refused and never made.
pub const LINK_SEAL_REFUSED_NO_PAIR: &str = "link_seal_refused_no_pair";
/// The dialled node's pair could not be read (no directory, or a directory
/// fault): the dial is refused and never made.
pub const LINK_SEAL_REFUSED_LOOKUP: &str = "link_seal_refused_lookup";
/// The handshake's claimed initiator is not the peer the link is attributed
/// to.
pub const LINK_SEAL_REFUSED_CLAIM_MISMATCH: &str = "link_seal_refused_claim_mismatch";
/// The handshake was addressed to another responder key.
pub const LINK_SEAL_REFUSED_RESPONDER_MISMATCH: &str = "link_seal_refused_responder_mismatch";
/// The link's first frame is not a transit KEX handshake frame (a peer that
/// skipped the KEX, or sent plaintext).
pub const LINK_SEAL_REFUSED_NOT_A_HANDSHAKE: &str = "link_seal_refused_not_a_handshake";
/// The handshake framing is wrong (unknown version, a continuation first, a
/// part past the declared length, ...).
pub const LINK_SEAL_REFUSED_MALFORMED: &str = "link_seal_refused_malformed";
/// The handshake declared more bytes than the reassembly bound admits.
pub const LINK_SEAL_REFUSED_TOO_LARGE: &str = "link_seal_refused_too_large";
/// The handshake names a construction other than the hybrid suite (a
/// classical-only or unknown suite).
pub const LINK_SEAL_REFUSED_SUITE: &str = "link_seal_refused_suite";
/// The KEX itself failed (a crypto refusal from `ciris_crypto::transit_kex`
/// other than a suite or responder mismatch).
pub const LINK_SEAL_REFUSED_KEX: &str = "link_seal_refused_kex";
/// The responder saw no complete handshake within the budget.
pub const LINK_SEAL_REFUSED_TIMEOUT: &str = "link_seal_refused_timeout";
/// The dialler could not send its handshake.
pub const LINK_SEAL_REFUSED_SEND: &str = "link_seal_refused_send";
/// A frame arrived on a link this node dialled before its own handshake had
/// gone out: the responder spoke first.
pub const LINK_SEAL_REFUSED_FRAME_BEFORE_KEYS: &str = "link_seal_refused_frame_before_keys";
/// A sealed frame failed to open (wrong key, wrong link, tampered or
/// truncated).
pub const LINK_SEAL_REFUSED_OPEN_FAILED: &str = "link_seal_refused_open_failed";
/// A frame other than first contact arrived on a sealed link whose
/// initiator is not attributed (the first-contact carve-out).
pub const LINK_SEAL_REFUSED_FIRST_CONTACT_ONLY: &str = "link_seal_refused_first_contact_only";
/// CLM-first-contact-seal-key-bound — a first-contact request on an
/// unattributed sealed link was signed by (or introduced) a key other than
/// the handshake's initiator key.
pub const LINK_SEAL_REFUSED_FIRST_CONTACT_SIGNER: &str = "link_seal_refused_first_contact_signer";
/// CC 3.2 (f) — a pairing-pinned transit pair was refused before any dial
/// (bound to another node, or the wrong key lengths).
pub const LINK_SEAL_REFUSED_PIN: &str = "link_seal_refused_pin";
/// An opened frame on a peer-dialled link whose identity was not proven yet
/// did not fit the bounded hold (`link_seal::HELD_FRAMES_MAX` /
/// `HELD_BYTES_MAX`): dropped, the link kept; the sender's retry finds the
/// identity proven.
pub const LINK_SEAL_DROPPED_HELD_OVERFLOW: &str = "link_seal_dropped_held_overflow";
/// A frame the first-contact carve-out would refuse, on a peer-dialled link
/// whose identity is proven but whose attribution has not landed yet: held
/// (`link_seal::ATTRIBUTION_HOLD_BUDGET`) and replayed once the link
/// attributes, or the link refused when the budget is spent.
pub const LINK_SEAL_HELD_FOR_ATTRIBUTION: &str = "link_seal_held_for_attribution";
/// This node tried to send on a link with no keys: refused, nothing sent.
pub const LINK_SEAL_REFUSED_UNSEALED_SEND: &str = "link_seal_refused_unsealed_send";
/// A sealed frame whose counter was already seen, or is older than the
/// replay window: dropped, the link kept.
pub const LINK_SEAL_DROPPED_REPLAY: &str = "link_seal_dropped_replay";
/// CC 3.3.6.2 (rc9) — a dial keyed on a pair from a live Rooted binding.
pub const LINK_SEAL_PAIR_ROOTED: &str = "link_seal_pair_rooted";
/// CC 3.3.6.2 (rc9) source (a) — a dial keyed on a pair from the dialled
/// node's own hybrid-signed route row (the node is not Rooted here).
pub const LINK_SEAL_PAIR_SELF_SIGNED_ROW: &str = "link_seal_pair_self_signed_row";
/// CIRISEdge#867 — a dialled link established through an establishment retry
/// under a fresh wire id; edge moved its state and the seal onto that id.
pub const LINK_REKEYED_TO_WIRE_ID: &str = "link_rekeyed_to_wire_id";
/// CC 3.2 (f) — a first contact keyed on the pairing payload's pinned pair.
pub const LINK_SEAL_PAIR_PIN: &str = "link_seal_pair_pin";
/// CC 5.3.3.5 E1 (`CLM-pre-seal-route-fetch`) — a dial keyed on a pair
/// fetched over the link itself: the dialled node's own signed route row,
/// asked for as the link's first frame and verified before the handshake.
pub const LINK_SEAL_PAIR_ROUTE_FETCH: &str = "link_seal_pair_route_fetch";
/// Pre-seal route fetch, dialler side — a route request went out as a
/// link's first frame (no pair was held for the dialled node).
pub const LINK_SEAL_ROUTE_REQUEST_SENT: &str = "link_seal_route_request_sent";
/// Pre-seal route fetch, responder side — a route request passed the
/// receiver order (per link once, node-wide rate) and named this node.
pub const LINK_SEAL_ROUTE_REQUESTED: &str = "link_seal_route_requested";
/// Pre-seal route fetch, responder side — this node's own signed route row
/// went out as the answer (the one unsealed frame set besides the handshake).
pub const LINK_SEAL_ROUTE_ANSWERED: &str = "link_seal_route_answered";
/// Refused: a route request that does not parse.
pub const LINK_SEAL_REFUSED_ROUTE_REQUEST: &str = "link_seal_refused_route_request";
/// Refused by the receiver order, before anything was read: a second request
/// on one link, or one over the node-wide rate.
pub const LINK_SEAL_REFUSED_ROUTE_RATE_LIMITED: &str = "link_seal_refused_route_rate_limited";
/// Refused before the key is compared: a route request on a scoped or A/V
/// link (a derived address must not answer "are you key X?").
pub const LINK_SEAL_REFUSED_ROUTE_OFF_IDENTITY_PLANE: &str =
    "link_seal_refused_route_off_identity_plane";
/// Refused: the request named a key that is not this node's.
pub const LINK_SEAL_REFUSED_ROUTE_NOT_OURS: &str = "link_seal_refused_route_not_ours";
/// Refused: this node holds no live signed route row of its own with a pair.
pub const LINK_SEAL_REFUSED_ROUTE_UNAVAILABLE: &str = "link_seal_refused_route_unavailable";
/// Refused at the dialler: the answer's framing, size, or shape.
pub const LINK_SEAL_REFUSED_ROUTE_ANSWER: &str = "link_seal_refused_route_answer";
/// Refused at the dialler: the answer's row is signed by, or about, a key
/// other than the dialled one; never stored.
pub const LINK_SEAL_REFUSED_ROUTE_ANSWER_SIGNER: &str = "link_seal_refused_route_answer_signer";
/// Refused at the dialler: the row (or its key record) failed persist's
/// authenticated admission or the `CLM-seal-authenticated-pair` checks.
pub const LINK_SEAL_REFUSED_ROUTE_ANSWER_UNVERIFIED: &str =
    "link_seal_refused_route_answer_unverified";
/// Refused at the dialler (CC 5.3.3.5 item 6, CIRISEdge#964): the dialled
/// key's record has an ML-DSA-65 key that does not hash to the PQC commitment
/// held before dialling; the record is not admitted, the pair is not used.
pub const LINK_SEAL_REFUSED_ROUTE_ANSWER_PQC_COMMITMENT: &str =
    "link_seal_refused_route_answer_pqc_commitment";
/// Refused at the dialler: no answer within the route-fetch budget.
pub const LINK_SEAL_REFUSED_ROUTE_TIMEOUT: &str = "link_seal_refused_route_timeout";
/// Refused at the dialler: the link closed before an answer (the responder
/// refused the request by its receiver order, or could not answer).
pub const LINK_SEAL_REFUSED_ROUTE_CLOSED: &str = "link_seal_refused_route_closed";
/// Refused: a request or answer frame could not be sent.
pub const LINK_SEAL_REFUSED_ROUTE_SEND: &str = "link_seal_refused_route_send";
/// CIRISEdge#993 — refused at the dialler before any link opened: the last
/// route fetch toward this destination failed and its backoff holds
/// (`transport::route_fetch_backoff`).
pub const LINK_SEAL_ROUTE_FETCH_BACKED_OFF: &str = "link_seal_route_fetch_backed_off";

// ─── CIRISEdge#627/#879 — on-link announce (`CANN`) receipt ──────────────
/// CIRISEdge#968 — `transport_inbound_drops` tag: a CRPL replication frame
/// dropped because its sender is not attributed here yet (`SkippedNoSourceKeyId`:
/// not rooted, or no hybrid route row binds its link). A new peer's first
/// rounds land here until its rooting does.
pub const DROP_REPLICATION_UNATTRIBUTED: &str = "replication_unattributed";
/// `transport_inbound_drops` tag: a `CANN` frame on a link with no proven
/// remote identity (a peer-dialled link before its LINKIDENTIFY, or a dialled
/// link whose announce names another destination).
pub const DROP_ANNOUNCE_FRAME_LINK_UNIDENTIFIED: &str = "announce_frame_link_unidentified";
/// `transport_inbound_drops` tag: a `CANN` frame whose transport key is not
/// the link's proven remote identity.
pub const DROP_ANNOUNCE_FRAME_IDENTITY_MISMATCH: &str = "announce_frame_identity_mismatch";
/// `peer_binding` label: a `CANN` frame bound to its link and received as an
/// announce (both directions: the responder's on the dialler, #879).
pub const ANNOUNCE_FRAME_BOUND: &str = "announce_frame_bound";

// ─── CC 5.4.3 — `EdgeMetrics::link_shaping` labels (CLM-link-shaping) ──────
/// A shaping offer went out on a link (this node's class is not `off`).
pub const LINK_SHAPING_OFFERED: &str = "link_shaping_offered";
/// Both offers were non-off: the link is shaped from here, both ways.
pub const LINK_SHAPING_AGREED: &str = "link_shaping_agreed";
/// One side offered `off` (or the peer never answered): the link runs
/// unshaped, by both sides' agreement.
pub const LINK_SHAPING_UNSHAPED: &str = "link_shaping_unshaped";
/// CC 5.4.3 `CLM-shaped-link-one-hop` — a link left unshaped because a
/// forwarder carries it: nothing offered, or an offer answered `off`.
pub const LINK_SHAPING_FORWARDED: &str = "link_shaping_unshaped:forwarded";
/// `CLM-shaping-offered-never-refused` — a node that does not offer shaping
/// gave a shaped link to a peer that asked.
pub const LINK_SHAPING_ASKED: &str = "link_shaping_agreed:asked";
/// `CLM-shaping-offered-never-refused` — such a link closed, idle past its TTL.
pub const LINK_SHAPING_ASKED_IDLE: &str = "link_shaping_asked_idle_closed";
/// `CLM-shaped-link-bound-refuse` — a link left unshaped past the bound, on a
/// node set neither to shaped-only nor to the anonymous tier.
pub const LINK_SHAPING_PAST_BOUND: &str = "link_shaping_unshaped:past_bound";
/// CC 5.4.3 — a row refused under `require_shaped_links`: the peer has no
/// direct path yet. A direct link was proposed before the refusal.
pub const LINK_SHAPING_NO_DIRECT_PATH: &str = "link_shaping_no_direct_path";
/// CC 5.4.3 — a shaped link closed because it left its direct path.
pub const LINK_SHAPING_DIRECT_LOST: &str = "link_shaping_direct_lost";
/// Refused: the peer offers no shaping and this node requires shaped links;
/// the link closed.
pub const LINK_SHAPING_REFUSED_UNSHAPED_PEER: &str = "link_shaping_refused_unshaped_peer";
/// CC 5.4.3 — a shaping peer past this node's shaped-link bound (or this
/// node past the peer's): the row link is refused and closed, never run
/// unshaped; the peer homes elsewhere (CIRISEdge#935) and keeps its unshaped
/// bulk link.
pub const LINK_SHAPING_HOME_ELSEWHERE: &str = "link_shaping_home_elsewhere";
/// One node named in a refusal this node sent (CC 5.4.3 referrals).
pub const LINK_SHAPING_REFERRAL_SENT: &str = "link_shaping_referral_sent";
/// A refusal went out with no node to name: no shaped peer reported room, or
/// none could be referred. The peer uses its fallback order.
pub const LINK_SHAPING_REFERRAL_EMPTY: &str = "link_shaping_referral_empty";
/// A candidate with free slots was not referred: not announced (for an owned
/// node, no live federation-scope owner binding), or with no live route
/// carrying a transit pair.
pub const LINK_SHAPING_REFERRAL_WITHHELD: &str = "link_shaping_referral_withheld";
/// One node a refusal named reached this node.
pub const LINK_SHAPING_REFERRAL_RECEIVED: &str = "link_shaping_referral_received";
/// A referral failed verification, or its frame could not be read.
pub const LINK_SHAPING_REFERRAL_REJECTED: &str = "link_shaping_referral_rejected";
/// A referred node took this node's row link: homed.
pub const LINK_SHAPING_REFERRAL_HOMED: &str = "link_shaping_referral_homed";
/// A referred node could not be dialled, or refused too; the next is tried.
pub const LINK_SHAPING_REFERRAL_FAILED: &str = "link_shaping_referral_failed";
/// No referral took: the peer falls back to its fallback order.
pub const LINK_SHAPING_REFERRAL_EXHAUSTED: &str = "link_shaping_referral_exhausted";
/// Refused: a malformed offer or shaped frame; the link closed.
pub const LINK_SHAPING_REFUSED_MALFORMED: &str = "link_shaping_refused_malformed";
/// Dropped and the link closed: a bare frame on a shaped link, a shaped
/// frame on an unshaped one, or a Resource on a shaped link.
pub const LINK_SHAPING_DROPPED_WRONG_KIND: &str = "link_shaping_dropped_wrong_kind";
/// A real frame emitted on a shaped link.
pub const LINK_SHAPING_FRAMES_REAL: &str = "link_shaping_frames_real";
/// A cover frame emitted on a shaped link.
pub const LINK_SHAPING_FRAMES_COVER: &str = "link_shaping_frames_cover";
/// A cover frame received on a shaped link (dropped, as designed).
pub const LINK_SHAPING_COVER_RECEIVED: &str = "link_shaping_cover_received";
/// A send deferred because the shaped link's queue was full (the caller
/// retries; nothing dropped).
pub const LINK_SHAPING_QUEUE_DEFERRED: &str = "link_shaping_queue_deferred";
/// A shaped frame could not be sent; the link closed.
pub const LINK_SHAPING_SEND_FAILED: &str = "link_shaping_send_failed";
/// CC 5.4.3 rc16 two planes — a frame beyond a shaped link's real-frame
/// budget for one window (bulk: a large blob) was refused from the row
/// plane; bulk rides an unshaped link of its own and makes no shaping claim.
pub const LINK_SHAPING_BULK_REFUSED: &str = "link_shaping_bulk_refused";
/// `link_shaping` key — a shaped frame over the Channel limit, dropped by name:
/// the link is alive (a move made its MDU smaller).
pub const LINK_SHAPING_FRAME_TOO_LARGE: &str = "link_shaping_frame_too_large";
/// `FSD/PRIVACY_MODES.md` §6.12 — a non-obligation peer's new shaped link
/// refused under Admit-close (`FSD/CIRIS_MESH.md` §7.3's token). It also counts
/// under [`LINK_SHAPING_HOME_ELSEWHERE`].
pub const LINK_SHAPING_LOAD_REFUSED: &str = "load_refuse:admit_closed";
/// `FSD/PRIVACY_MODES.md` §6.12 — a shaped link closed at tier 2.
pub const LINK_SHAPING_LOAD_SHED: &str = "load_shed:shaped";
/// A row the Attestation advertise's projection filter skipped (a `SelfOwn`
/// row whose attester is not in this node's self-publish set, ...). Not a
/// withhold: the row was not this node's to publish when it was read.
pub const ADVERTISE_NOT_ADVERTISABLE: &str = "advertise_not_advertisable";
/// CC 5.2 — a row a peer may receive and was not offered unasked: it is
/// neither required nor appropriate for it, or it is not the live state.
pub const ADVERTISE_AWAITS_REQUEST: &str = "advertise_awaits_request";
/// A row offered after an earlier round skipped it as not advertisable (its
/// reason has since cleared).
pub const ADVERTISE_REOFFERED_AFTER_SKIP: &str = "advertise_reoffered_after_skip";
/// A `(peer, plane)` watermark rewound to its earliest skipped row because an
/// advertise input (the self-publish set, the per-kind publish selector, the
/// cohort) changed.
pub const ADVERTISE_WATERMARK_REWOUND: &str = "advertise_watermark_rewound";
/// A rolling re-sweep cycle that walked its plane to the end.
pub const ADVERTISE_RESWEEP_CYCLE_COMPLETED: &str = "advertise_resweep_cycle_completed";
/// v44 LTS — a `(peer, plane)` cursor evicted at the cap: that peer re-sweeps
/// the plane from its start. Steady growth means the map is thrashing.
pub const ADVERTISE_WATERMARK_EVICTED: &str = "advertise_watermark_evicted";
/// v44 LTS — a sweep page's read failed: the cursor held, nothing wrapped.
pub const ADVERTISE_READ_FAILED: &str = "advertise_read_failed";
/// A rolling re-sweep cycle still running past its bound.
pub const ADVERTISE_RESWEEP_CYCLE_OVERDUE: &str = "advertise_resweep_cycle_overdue";
/// CIRISEdge#968 — a round's Attestation send set came from the memo.
pub const ADVERTISE_SEND_SET_MEMO_HIT: &str = "advertise_send_set_memo_hit";
/// CIRISEdge#968 — a round's Attestation send set was read from the store.
pub const ADVERTISE_SEND_SET_READ: &str = "advertise_send_set_read";
/// CIRISEdge#968 — a local write (a host kick, `note_local_write`, a released
/// signer) dropped the send-set memos, so the next round re-reads them.
pub const ADVERTISE_SEND_SET_INVALIDATED: &str = "advertise_send_set_invalidated";
/// CIRISEdge#971 — a door dropped a consent send-set memo that was still
/// LIVE (inside its TTL): the next round's send set pays a read it would
/// otherwise have answered from memory. The cause split of the #968 drops.
pub const ADVERTISE_SEND_SET_DROPPED_LIVE: &str = "advertise_send_set_dropped_live";
/// CIRISEdge#971 — a send-set read whose cause is the TTL: the memo was
/// present but past its TTL, or (45.1.9, A5) a door dropped a memo that had
/// already expired. The `ttl` reason of the send set's read causes, so
/// `advertise_send_set_read_miss + advertise_send_set_expired +
/// advertise_send_set_read_invalidated` equals the send set's store reads.
pub const ADVERTISE_SEND_SET_EXPIRED: &str = "advertise_send_set_expired";
/// 45.1.9 (attribution) — a send-set lookup answered from the consent memo,
/// at whichever caller asked (a round's advertise, a fetch, a shed's
/// `send_set_reaches`). With the reads below, the memo's hit rate.
pub const ADVERTISE_SEND_SET_LOOKUP_HIT: &str = "advertise_send_set_lookup_hit";
/// 45.1.9 — a send-set lookup that missed the memo and waited on a read
/// another caller had in flight (#817): no read of its own.
pub const ADVERTISE_SEND_SET_LOOKUP_JOINED: &str = "advertise_send_set_lookup_joined";
/// 45.1.9 — a send-set read because the memo was never filled. With
/// `advertise_send_set_expired` (its TTL) and
/// `advertise_send_set_read_invalidated` (a door dropped it), every read the
/// store served the consent memo, each under one cause.
pub const ADVERTISE_SEND_SET_READ_MISS: &str = "advertise_send_set_read_miss";
/// 45.1.9 — a send-set read because a door (a local write, an ownership
/// event, a revocation) dropped the memo while it was live.
pub const ADVERTISE_SEND_SET_READ_INVALIDATED: &str = "advertise_send_set_read_invalidated";
/// A request or response that completed on a link a peer dialled before the
/// event loop had answered its handshake (the two ride different event planes,
/// so a fast dialler's first frame can overtake its last handshake part), or a
/// Resource past the before-keys hold's bound: dropped, the link kept. The
/// budget still closes a link whose handshake never comes.
pub const LINK_SEAL_DROPPED_BEFORE_KEYS: &str = "link_seal_dropped_before_keys";
/// CIRISEdge#947 — a complete handshake over its sender's rate; refused
/// before it is parsed and the link closed.
pub const LINK_SEAL_REFUSED_HANDSHAKE_SENDER_RATE: &str = "link_seal_refused_handshake_sender_rate";
/// CIRISEdge#947 — a complete handshake over the node-wide rate for its class;
/// refused before it is parsed and the link closed.
pub const LINK_SEAL_REFUSED_HANDSHAKE_NODE_RATE: &str = "link_seal_refused_handshake_node_rate";
/// CIRISEdge#947 — the decapsulation queue for this handshake's class is full;
/// the new handshake is refused and the link closed.
pub const LINK_SEAL_REFUSED_DECAP_SATURATED: &str = "link_seal_refused_decap_saturated";
/// CIRISEdge#947 — the node held the most links awaiting a handshake it holds,
/// or the most bytes; the oldest such link is refused and closed.
pub const LINK_SEAL_REFUSED_AWAITING_CAP: &str = "link_seal_refused_awaiting_cap";
/// v44 LTS — the oldest keyed link with no standing, closed at
/// [`crate::transport::link_seal::STRANGER_KEYED_LINKS_MAX`].
pub const LINK_SEAL_REFUSED_STRANGER_CAP: &str = "link_seal_refused_stranger_cap";
/// CIRISEdge#947 — more frames arrived on a link during its keying than it may
/// hold; refused and closed rather than lose a frame its sender counted.
pub const LINK_SEAL_REFUSED_KEYING_HOLD: &str = "link_seal_refused_keying_hold";
/// CIRISEdge#947 — a frame waited on its link's keying (replayed in order).
pub const LINK_SEAL_HELD_DURING_KEYING: &str = "link_seal_held_during_keying";
/// CIRISEdge#947 — a decapsulation ran off the event path.
pub const LINK_SEAL_DECAPSULATED: &str = "link_seal_decapsulated";
/// A Resource that completed on a link a peer dialled before the event loop
/// had answered its handshake, HELD sealed and opened once the link is keyed
/// (bounded; past the bound it is `link_seal_dropped_before_keys`).
pub const LINK_SEAL_HELD_BEFORE_KEYS: &str = "link_seal_held_before_keys";
/// CIRISEdge#947 — a send on a pooled link found it gone or refused under it
/// (the peer's close had not landed yet); the link was closed here and the
/// send shipped once on a fresh lane.
pub const LINK_SEAL_POOLED_LINK_GONE_RETRIED: &str = "link_seal_pooled_link_gone_retried";

// ─── CIRISEdge#805 item 8 — `EdgeMetrics::direct_link` labels ─────────

/// A direct-link upgrade proposed on the identity link to a call member.
pub const DIRECT_LINK_PROPOSED: &str = "direct_link_proposed";
/// leviculum refused to start a proposal (cooldown, already upgrading, busy
/// channel, no active link).
pub const DIRECT_LINK_PROPOSE_REFUSED: &str = "direct_link_propose_refused";
/// No proposal: the member is already a one-hop neighbour.
pub const DIRECT_LINK_SKIPPED_NEIGHBOUR: &str = "direct_link_skipped_neighbour";
/// No proposal: the member's last proposal failed and is backing off (or was
/// refused on this link).
pub const DIRECT_LINK_SKIPPED_BACKOFF: &str = "direct_link_skipped_backoff";
/// v44 (leviculum#96) — this node wanted to propose on a link it did not
/// initiate and left the proposal to the initiator (the glare tie-break).
pub const DIRECT_LINK_YIELDED: &str = "direct_link_yielded";
/// No proposal: no identity link to the member could be had.
pub const DIRECT_LINK_SKIPPED_NO_LINK: &str = "direct_link_skipped_no_link";
/// A peer's direct-link request, accepted: it shares a room with this node.
pub const DIRECT_LINK_REQUEST_ACCEPTED: &str = "direct_link_request_accepted";
/// A peer's direct-link request, refused: not a room peer, unattributed, or
/// accepting turned off. Nothing about this node's address was sent.
pub const DIRECT_LINK_REQUEST_REFUSED: &str = "direct_link_request_refused";
/// A peer's direct-link request that came before this node shared a room
/// with it, held for that standing (`direct_path::DIRECT_STANDING_WAIT`)
/// rather than refused at once. It ends `accepted` or `refused` as well.
pub const DIRECT_LINK_REQUEST_HELD: &str = "direct_link_request_held";
/// A link moved onto a punched interface (either side).
pub const DIRECT_LINK_ESTABLISHED: &str = "direct_link_established";
/// The peer refused the upgrade.
pub const DIRECT_LINK_FAILED_REJECTED: &str = "direct_link_failed_rejected";
/// The facilitator did not answer this node's probe.
pub const DIRECT_LINK_FAILED_PROBE: &str = "direct_link_failed_probe";
/// The peer stopped answering partway through.
pub const DIRECT_LINK_FAILED_TIMEOUT: &str = "direct_link_failed_timeout";
/// No punch got through (symmetric NAT, a firewall, no route).
pub const DIRECT_LINK_FAILED_PUNCH: &str = "direct_link_failed_punch";
/// A punched link waited on the relay for a transfer to finish, and its unused
/// interface died first: leviculum says `Timeout`, later than any session
/// could (`direct_path::held_failure`).
pub const DIRECT_LINK_FAILED_HELD: &str = "direct_link_failed_held";
/// `direct_link` key — two proposals crossed and the peer's won (leviculum#96).
pub const DIRECT_LINK_FAILED_GLARE: &str = "direct_link_failed_glare";
/// `direct_link` key — the punched interface went down mid-move (leviculum#98).
pub const DIRECT_LINK_FAILED_INTERFACE_LOST: &str = "direct_link_failed_interface_lost";
/// `direct_link` key — the peer gave up the move and this end followed
/// (leviculum#98).
pub const DIRECT_LINK_FAILED_PEER_FELL_BACK: &str = "direct_link_failed_peer_fell_back";
/// A punched interface went down; its link is back on its relayed path.
pub const DIRECT_LINK_LOST: &str = "direct_link_lost";
/// G8 — a direct path forgotten because its LINK closed (the punched
/// interface went with it): the next dial proposes at once.
pub const DIRECT_LINK_RELEASED_LINK_CLOSED: &str = "direct_link_released_link_closed";
/// G8 C — at a direct path's release, a path request for the peer's
/// announced destination went out (its route rode the punched interface).
pub const DIRECT_LINK_RELEASED_PATH_REQUESTED: &str = "direct_link_released_path_requested";
/// A direct A/V leg's path was judged gone and the leg fell back
/// (`direct_path::direct_leg_stalled`).
pub const DIRECT_LINK_LEG_FELL_BACK: &str = "direct_link_leg_fell_back";

// ─── v44 — `EdgeMetrics::direct_link_upgrade_guarded` labels ──────────
//
// A Resource kept off a link with an upgrade in flight
// (`direct_path::DirectPathTracker::upgrade_in_flight`).

/// The identity pool passed over an upgrading link: the send took another
/// lane or dialled one.
pub const UPGRADE_GUARDED_POOL: &str = "upgrade_guarded_pool";
/// A send already on an upgrading link was refused its Resource: it tries the
/// Channel, then the bounded retry.
pub const UPGRADE_GUARDED_SHIP: &str = "upgrade_guarded_ship";

// ─── CIRISEdge#930 — `EdgeMetrics::key_plane_sweep` labels ──────────────
//
// The four per-subject key-plane listings (Key, IdentityOccurrence,
// Revocation, IdentityOccurrenceRevocation) answer from a per-subject memo
// invalidated by the store's admission cursor. Each listing books what it
// cost, so a sweep that starts reading every subject again names itself.

/// Key-plane listings answered (one per plane per peer round).
pub const KEY_PLANE_LISTINGS: &str = "key_plane_listings";
/// Listings that read the store for at least one subject.
pub const KEY_PLANE_SWEEPS: &str = "key_plane_sweeps";
/// Subjects read from the store (each is one to several persist reads).
pub const KEY_PLANE_SUBJECT_READS: &str = "key_plane_subject_reads";
/// Subjects answered from the memo, no store read.
pub const KEY_PLANE_MEMO_HITS: &str = "key_plane_memo_hits";
/// Subject reads the store did not serve (warned, not memoized, retried).
pub const KEY_PLANE_READ_FAILURES: &str = "key_plane_read_failures";
/// Wall-clock milliseconds spent in listings that read the store.
pub const KEY_PLANE_SWEEP_MS: &str = "key_plane_sweep_ms";
/// Change-probe pages read (`list_attestations_since` from the memo cursor).
pub const KEY_PLANE_PROBE_READS: &str = "key_plane_probe_reads";
/// Rows the change probe read.
pub const KEY_PLANE_PROBE_ROWS: &str = "key_plane_probe_rows";
/// Change probes the store did not serve (the memo was forgotten).
pub const KEY_PLANE_PROBE_FAILURES: &str = "key_plane_probe_failures";
/// Memoized answers dropped because a new row could change them.
pub const KEY_PLANE_INVALIDATED: &str = "key_plane_invalidated";
/// Memo rebuilds (first use, the TTL, or after a failed probe).
pub const KEY_PLANE_REBUILDS: &str = "key_plane_rebuilds";
/// CIRISEdge#971 — rebuilds by cause: the memo's first build.
pub const KEY_PLANE_REBUILDS_FIRST: &str = "key_plane_rebuilds_first";
/// CIRISEdge#971 — rebuilds by cause: the key-plane memo TTL expired.
pub const KEY_PLANE_REBUILDS_TTL: &str = "key_plane_rebuilds_ttl";
/// CIRISEdge#971 — a memo forgotten because the shared feed's probe failed
/// (its next listing reads every subject).
pub const KEY_PLANE_FORGOTTEN: &str = "key_plane_forgotten";
/// CIRISEdge#971 — a memo's inbox overflowed (more key-plane rows landed
/// between two of its listings than the inbox holds): the whole plane dropped.
pub const KEY_PLANE_INBOX_OVERFLOWS: &str = "key_plane_inbox_overflows";
/// CIRISEdge#971 — a delta row that drops a whole plane (a `key:revocation:v1`
/// on the Revocation plane, an occurrence-revocation carrier, an unresolvable
/// `withdraws` target).
pub const KEY_PLANE_PLANE_DIRT: &str = "key_plane_plane_dirt";
/// CIRISEdge#971 — feed asks answered without a store read because the last
/// probe was inside the spacing and no door had marked the feed dirty.
pub const KEY_PLANE_PROBES_SPACED: &str = "key_plane_probes_spaced";
/// CIRISEdge#971 — doors that marked the shared feed dirty (an admitted
/// apply, a host kick, `note_local_write(s)`, a released signer).
pub const KEY_PLANE_FEED_DIRTY_MARKS: &str = "key_plane_feed_dirty_marks";
/// CIRISEdge#971 — listings served whole from the plane's listing cache (no
/// walk of the memo: the memo's generation had not moved and the subject set
/// was equal).
pub const KEY_PLANE_LISTING_CACHE_HITS: &str = "key_plane_listing_cache_hits";
/// CIRISEdge#971 — subjects a listing left unread because its read budget was
/// spent (absent from that listing, read by a later one).
pub const KEY_PLANE_BUDGET_DEFERRED: &str = "key_plane_budget_deferred";
/// CIRISEdge#971 — stale answers served because the read budget was spent
/// before their revalidation read (stale-while-revalidate).
pub const KEY_PLANE_STALE_SERVED: &str = "key_plane_stale_served";
/// CIRISEdge#971 — stale answers re-read (their revalidation).
pub const KEY_PLANE_REVALIDATED: &str = "key_plane_revalidated";

// ─── CIRISEdge#971 — `EdgeMetrics::sweep_permits` labels ────────────────
//
// Every sweep-gate acquire, by the call site that took it. The gate's own
// `sweep_permit_wait_seconds.count` is the total; this is its split, so a
// seat's permit rate names its cause.

/// The holdings drain of persist's content-hash index (one per page).
pub const SWEEP_PERMIT_HOLDINGS_INDEX: &str = "holdings_index";
/// The holdings ROW drain (`list_attestation_holdings`, the fallback).
pub const SWEEP_PERMIT_HOLDINGS_ROWS: &str = "holdings_rows";
/// A since-cursor page of a non-attestation plane (`sweep_paged`).
pub const SWEEP_PERMIT_PLANE_PAGE: &str = "plane_page";
/// An accord-evidence cursor page.
pub const SWEEP_PERMIT_ACCORD_EVIDENCE: &str = "accord_evidence";
/// A subject Pull answer.
pub const SWEEP_PERMIT_SUBJECT_PULL: &str = "subject_pull";
/// An announced-testimony subject Pull answer.
pub const SWEEP_PERMIT_ANNOUNCED_TESTIMONY: &str = "announced_testimony";
/// One key-plane subject read (a memo miss).
pub const SWEEP_PERMIT_KEY_PLANE_SUBJECT: &str = "key_plane_subject";
/// A page of the shared Attestation serve-cursor feed.
pub const SWEEP_PERMIT_FEED_ATTESTATION: &str = "feed_attestation";
/// A page of the route serve-cursor feed.
pub const SWEEP_PERMIT_FEED_ROUTE: &str = "feed_route";
/// The consent send-set read (a consent-memo miss).
pub const SWEEP_PERMIT_SEND_SET: &str = "send_set";
/// An advertise page of the Attestation serve cursor.
pub const SWEEP_PERMIT_ADVERTISE_PAGE: &str = "advertise_page";
/// The advertise's required read.
pub const SWEEP_PERMIT_ADVERTISE_REQUIRED: &str = "advertise_required";
/// The holdings index's warm-up walk from the head of the log (one page).
pub const SWEEP_PERMIT_HOLDINGS_WARM: &str = "holdings_warm";
/// Any acquire that names no site (tests).
pub const SWEEP_PERMIT_OTHER: &str = "other";

// ─── CIRISEdge#971 — `EdgeMetrics::holdings_index` labels ───────────────
//
// The receive diff of the Attestation and TransportDestination content-hash
// indexes answered from a set kept equal to persist's `signed_wire_index`
// (`replication::holdings_index`). Per-plane labels are `[attestation,
// transport_destination]` pairs, indexed by the plane. Counters live in
// `holdings_index`, gauges in `holdings_index_gauge`.

/// Diffs answered from the set.
pub const HOLDINGS_ANSWERS_SET: [&str; 2] = [
    "attestation.answers_set",
    "transport_destination.answers_set",
];
/// Asks answered by draining the index (boot, audit, fallback).
pub const HOLDINGS_ANSWERS_DRAIN: [&str; 2] = [
    "attestation.answers_drain",
    "transport_destination.answers_drain",
];
/// Asks that fell back to the drain because the set was not booted.
pub const HOLDINGS_FALLBACK_UNBOOTED: [&str; 2] = [
    "attestation.fallback_unbooted",
    "transport_destination.fallback_unbooted",
];
/// Asks that fell back to the drain because the set was suspect.
pub const HOLDINGS_FALLBACK_SUSPECT: [&str; 2] = [
    "attestation.fallback_suspect",
    "transport_destination.fallback_suspect",
];
/// Boot drains completed.
pub const HOLDINGS_BOOTS: [&str; 2] = ["attestation.boots", "transport_destination.boots"];
/// Audit drains completed.
pub const HOLDINGS_AUDITS: [&str; 2] = ["attestation.audits", "transport_destination.audits"];
/// Boot or audit drains the store did not serve.
pub const HOLDINGS_DRAIN_FAILURES: [&str; 2] = [
    "attestation.drain_failures",
    "transport_destination.drain_failures",
];
/// Wall milliseconds spent in boot and audit drains.
pub const HOLDINGS_DRAIN_MS: [&str; 2] = ["attestation.drain_ms", "transport_destination.drain_ms"];
/// Hashes the index held that the set did not, found by an audit.
pub const HOLDINGS_DRIFT_MISSING: [&str; 2] = [
    "attestation.drift_missing",
    "transport_destination.drift_missing",
];
/// Hashes the set held that the index did not, found by an audit.
pub const HOLDINGS_DRIFT_EXTRA: [&str; 2] = [
    "attestation.drift_extra",
    "transport_destination.drift_extra",
];
/// Audits whose drift exceeded the tolerance (the plane went suspect).
pub const HOLDINGS_SUSPECT_AUDITS: [&str; 2] = [
    "attestation.suspect_audits",
    "transport_destination.suspect_audits",
];
/// Hashes inserted by the write-through on an admitted apply.
pub const HOLDINGS_WRITE_THROUGH: [&str; 2] = [
    "attestation.write_through",
    "transport_destination.write_through",
];
/// Hashes new to the set inserted by a cursor delta.
pub const HOLDINGS_FEED_INSERTS: [&str; 2] = [
    "attestation.feed_inserts",
    "transport_destination.feed_inserts",
];
/// A `Duplicate` apply of a hash the set said it lacked: the free "missing"
/// signal (the row was fetched although the store held it).
pub const HOLDINGS_DUPLICATE_UNHELD: [&str; 2] = [
    "attestation.duplicate_unheld",
    "transport_destination.duplicate_unheld",
];
/// Seat load 2026-11-13 (S0) — the advertise's rows as counters, by the
/// peer's class (its send-set reach, or `commons` between two seats) and
/// what became of each row: `advertise.rows.<class>.<outcome>`. Added once
/// per round (`listed_*`, `not_advertisable`, `withheld`, `duplicate`,
/// `awaits_request`, `offered`) and once per withheld row for the two arms
/// that book `recipient_not_in_send_set` (`withheld_reach`: the send-set
/// reach does not carry the row's scope; `withheld_first_contact`: a
/// first-contact peer and a row that is none of the shapes that reach
/// carries; `withheld_row`: persist's per-row audience resolver refused it).
/// The
/// throttled advertise log line carried these only as a sample.
pub const ADVERTISE_ROW_CLASSES: [&str; 6] = [
    "consent",
    "self_collective",
    "family",
    "first_contact",
    "commons",
    "none",
];
/// The outcomes of [`ADVERTISE_ROW_LABELS`], in its column order.
pub const ADVERTISE_ROW_OUTCOMES: [&str; 11] = [
    "listed_required",
    "listed_head",
    "listed_history",
    "not_advertisable",
    "withheld",
    "withheld_reach",
    "withheld_first_contact",
    "withheld_row",
    "duplicate",
    "awaits_request",
    "offered",
];
/// `advertise.rows.<class>.<outcome>`, class-major ([`advertise_row_label`]).
pub const ADVERTISE_ROW_LABELS: [&str; 66] = [
    "rows.consent.listed_required",
    "rows.consent.listed_head",
    "rows.consent.listed_history",
    "rows.consent.not_advertisable",
    "rows.consent.withheld",
    "rows.consent.withheld_reach",
    "rows.consent.withheld_first_contact",
    "rows.consent.withheld_row",
    "rows.consent.duplicate",
    "rows.consent.awaits_request",
    "rows.consent.offered",
    "rows.self_collective.listed_required",
    "rows.self_collective.listed_head",
    "rows.self_collective.listed_history",
    "rows.self_collective.not_advertisable",
    "rows.self_collective.withheld",
    "rows.self_collective.withheld_reach",
    "rows.self_collective.withheld_first_contact",
    "rows.self_collective.withheld_row",
    "rows.self_collective.duplicate",
    "rows.self_collective.awaits_request",
    "rows.self_collective.offered",
    "rows.family.listed_required",
    "rows.family.listed_head",
    "rows.family.listed_history",
    "rows.family.not_advertisable",
    "rows.family.withheld",
    "rows.family.withheld_reach",
    "rows.family.withheld_first_contact",
    "rows.family.withheld_row",
    "rows.family.duplicate",
    "rows.family.awaits_request",
    "rows.family.offered",
    "rows.first_contact.listed_required",
    "rows.first_contact.listed_head",
    "rows.first_contact.listed_history",
    "rows.first_contact.not_advertisable",
    "rows.first_contact.withheld",
    "rows.first_contact.withheld_reach",
    "rows.first_contact.withheld_first_contact",
    "rows.first_contact.withheld_row",
    "rows.first_contact.duplicate",
    "rows.first_contact.awaits_request",
    "rows.first_contact.offered",
    "rows.commons.listed_required",
    "rows.commons.listed_head",
    "rows.commons.listed_history",
    "rows.commons.not_advertisable",
    "rows.commons.withheld",
    "rows.commons.withheld_reach",
    "rows.commons.withheld_first_contact",
    "rows.commons.withheld_row",
    "rows.commons.duplicate",
    "rows.commons.awaits_request",
    "rows.commons.offered",
    "rows.none.listed_required",
    "rows.none.listed_head",
    "rows.none.listed_history",
    "rows.none.not_advertisable",
    "rows.none.withheld",
    "rows.none.withheld_reach",
    "rows.none.withheld_first_contact",
    "rows.none.withheld_row",
    "rows.none.duplicate",
    "rows.none.awaits_request",
    "rows.none.offered",
];

/// The `advertise.rows.<class>.<outcome>` label; `None` for a name outside
/// [`ADVERTISE_ROW_CLASSES`] × [`ADVERTISE_ROW_OUTCOMES`].
#[must_use]
pub fn advertise_row_label(class: &str, outcome: &str) -> Option<&'static str> {
    let c = ADVERTISE_ROW_CLASSES.iter().position(|x| *x == class)?;
    let o = ADVERTISE_ROW_OUTCOMES.iter().position(|x| *x == outcome)?;
    ADVERTISE_ROW_LABELS
        .get(c * ADVERTISE_ROW_OUTCOMES.len() + o)
        .copied()
}

/// Seat load 2026-11-13 (P3) — a delivered envelope whose exact bytes the
/// Ready set holds, answered `Duplicate` without calling persist.
pub const HOLDINGS_DUPLICATE_FROM_INDEX: [&str; 2] = [
    "attestation.duplicate_from_index",
    "transport_destination.duplicate_from_index",
];
/// Feed drains (one per serve-cursor catch-up that read the store).
pub const HOLDINGS_FEED_PROBES: [&str; 2] = [
    "attestation.feed_probes",
    "transport_destination.feed_probes",
];
/// Feed asks satisfied by a drain another caller had just run.
pub const HOLDINGS_FEED_COALESCED: [&str; 2] = [
    "attestation.feed_coalesced",
    "transport_destination.feed_coalesced",
];
/// Feed drains the store did not serve (the planes went suspect).
pub const HOLDINGS_FEED_FAILURES: [&str; 2] = [
    "attestation.feed_failures",
    "transport_destination.feed_failures",
];
/// Gauge: hashes in the set.
pub const HOLDINGS_GAUGE_SIZE: [&str; 2] = ["attestation.size", "transport_destination.size"];
/// Gauge: 0 unbooted, 1 booting, 2 ready, 3 suspect.
pub const HOLDINGS_GAUGE_STATUS: [&str; 2] = ["attestation.status", "transport_destination.status"];
/// Gauge: where the last answer came from, 1 the set, 2 a drain.
pub const HOLDINGS_GAUGE_SOURCE: [&str; 2] = ["attestation.source", "transport_destination.source"];
/// Gauge: the last audit's wall milliseconds.
pub const HOLDINGS_GAUGE_LAST_DRAIN_MS: [&str; 2] = [
    "attestation.last_drain_ms",
    "transport_destination.last_drain_ms",
];
/// Gauge: 1 when the lever is on.
pub const HOLDINGS_GAUGE_ENABLED: &str = "enabled";
/// CIRISEdge#971 — stale-route marks set (a replicated route older than the
/// one held, `holdings_index.stale_route.marked`).
pub const STALE_ROUTE_MARKED: &str = "stale_route.marked";
/// Wants a stale-route mark dropped (the older bytes not asked for again).
pub const STALE_ROUTE_SUPPRESSED: &str = "stale_route.suppressed";
/// Marks evicted, front-drop, to make room past the cap.
pub const STALE_ROUTE_EVICTED: &str = "stale_route.evicted";
/// Marks dropped because a route left the index (an audit's `extra`).
pub const STALE_ROUTE_CLEARED: &str = "stale_route.cleared";
/// Seat load 2026-11-13 (P2) — refs remembered as held (a `Duplicate` of a
/// ref the holdings set lacked, or persist's `HeldEquivalent`) forgotten
/// because an audit found a held hash gone from persist's index.
pub const HELD_EQUIVALENT_FORGOTTEN: &str = "held_equivalent.forgotten";
/// Gauge: stale-route marks held.
pub const HOLDINGS_GAUGE_STALE_ROUTE_SIZE: &str = "stale_route.size";
/// Gauge: answers held in each key-plane memo, by `KeyPlaneRead` slot (key
/// record, occurrence binding, revocation, occurrence withdrawal). Set after
/// every listing; bounded by the host's publish sets (see `PlaneMemo`).
pub const KEY_PLANE_GAUGE_MEMO_ENTRIES: [&str; 4] = [
    "key_plane.key_record.memo_entries",
    "key_plane.occurrence_binding.memo_entries",
    "key_plane.revocation.memo_entries",
    "key_plane.occurrence_withdrawal.memo_entries",
];
/// Gauge: subjects the last listing of each key plane left UNREAD because its
/// read budget was spent (absent from that listing), by `KeyPlaneRead` slot.
/// Non-zero for more than a few listings in a row is a stall.
pub const KEY_PLANE_GAUGE_UNREAD: [&str; 4] = [
    "key_plane.key_record.unread",
    "key_plane.occurrence_binding.unread",
    "key_plane.revocation.unread",
    "key_plane.occurrence_withdrawal.unread",
];
/// Gauge: stale answers the last listing of each key plane served while they
/// wait for their revalidation read, by `KeyPlaneRead` slot.
pub const KEY_PLANE_GAUGE_STALE: [&str; 4] = [
    "key_plane.key_record.stale",
    "key_plane.occurrence_binding.stale",
    "key_plane.revocation.stale",
    "key_plane.occurrence_withdrawal.stale",
];

// ─── 45.1.9 (attribution) — `EdgeMetrics::memo_reads` labels ─────────────
//
// Every lookup through a TTL memo on a hot path, by memo and by why it went
// to the store: `hit` (answered from the memo), `miss` (never filled, or
// evicted), `ttl` (the answer expired), `invalidated` (an event dropped it
// while it was live), and for a single-flight memo `joined` (it waited on a
// read another caller had in flight). A memo's reads are its `miss`, `ttl`
// and `invalidated`; no memo here has a forced bypass. The consent send-set
// memo is counted in `advertise` (`ADVERTISE_SEND_SET_LOOKUP_*`, `_READ_*`).
// Labels are `<memo>.<reason>`; nothing names a peer or a key.

/// The owner-binding memo (`owner_of`, CIRISEdge#523): answered from it.
pub const MEMO_READ_OWNER_HIT: &str = "owner.hit";
/// The owner memo: waited on another caller's read of the same node.
pub const MEMO_READ_OWNER_JOINED: &str = "owner.joined";
/// The owner memo: read, the node never memoized (or evicted).
pub const MEMO_READ_OWNER_MISS: &str = "owner.miss";
/// The owner memo: read, the node's answer past its 30 s TTL.
pub const MEMO_READ_OWNER_TTL: &str = "owner.ttl";
/// The owner memo: read, the node's answer dropped by an ownership,
/// revocation or local-write event.
pub const MEMO_READ_OWNER_INVALIDATED: &str = "owner.invalidated";
/// The announce memo (identity-row reach, CIRISEdge#682): answered from it.
pub const MEMO_READ_ANNOUNCE_HIT: &str = "announce.hit";
/// The announce memo: walked, the subject never memoized.
pub const MEMO_READ_ANNOUNCE_MISS: &str = "announce.miss";
/// The announce memo: walked, the subject's reach past its TTL.
pub const MEMO_READ_ANNOUNCE_TTL: &str = "announce.ttl";
/// The announce memo: walked, the subject's reach dropped by an event.
pub const MEMO_READ_ANNOUNCE_INVALIDATED: &str = "announce.invalidated";
/// The own-set memo (an identity's nodes and occurrences, CIRISEdge#971):
/// answered from it.
pub const MEMO_READ_OWN_SET_HIT: &str = "own_set.hit";
/// The own-set memo: read, the identity never memoized.
pub const MEMO_READ_OWN_SET_MISS: &str = "own_set.miss";
/// The own-set memo: read, the identity's set past its TTL.
pub const MEMO_READ_OWN_SET_TTL: &str = "own_set.ttl";
/// The own-set memo: read, the identity's set dropped by an event.
pub const MEMO_READ_OWN_SET_INVALIDATED: &str = "own_set.invalidated";
/// The `accord:*` relay verdict cache (workstream F): answered from it.
pub const MEMO_READ_ACCORD_RELAY_HIT: &str = "accord_relay.hit";
/// The accord relay cache: resolved, the `(root, signer)` pair never cached.
pub const MEMO_READ_ACCORD_RELAY_MISS: &str = "accord_relay.miss";
/// The accord relay cache: resolved, the pair's verdict past its 10 s TTL.
pub const MEMO_READ_ACCORD_RELAY_TTL: &str = "accord_relay.ttl";
/// The accord relay cache: resolved, the pair's verdict dropped by an event.
pub const MEMO_READ_ACCORD_RELAY_INVALIDATED: &str = "accord_relay.invalidated";
/// The key-plane memos (CIRISEdge#930), by `KeyPlaneRead` slot: a subject a
/// listing answered fresh from the memo (or from its listing cache).
pub const MEMO_READ_KEY_PLANE_HIT: [&str; 4] = [
    "key_plane.key_record.hit",
    "key_plane.occurrence_binding.hit",
    "key_plane.revocation.hit",
    "key_plane.occurrence_withdrawal.hit",
];
/// A key-plane subject read from the store, never memoized (or a first
/// build). The three read labels of a plane sum to its subject reads.
pub const MEMO_READ_KEY_PLANE_MISS: [&str; 4] = [
    "key_plane.key_record.miss",
    "key_plane.occurrence_binding.miss",
    "key_plane.revocation.miss",
    "key_plane.occurrence_withdrawal.miss",
];
/// A key-plane subject re-read because its answer aged out (the
/// stale-while-revalidate read, or an answer two epochs old).
pub const MEMO_READ_KEY_PLANE_TTL: [&str; 4] = [
    "key_plane.key_record.ttl",
    "key_plane.occurrence_binding.ttl",
    "key_plane.revocation.ttl",
    "key_plane.occurrence_withdrawal.ttl",
];
/// A key-plane subject re-read because a delta row dirtied it, the inbox
/// overflowed, or a failed probe forgot the memo.
pub const MEMO_READ_KEY_PLANE_INVALIDATED: [&str; 4] = [
    "key_plane.key_record.invalidated",
    "key_plane.occurrence_binding.invalidated",
    "key_plane.revocation.invalidated",
    "key_plane.occurrence_withdrawal.invalidated",
];
/// Every `memo_reads` key.
pub const MEMO_READ_LABELS: &[&str] = &[
    MEMO_READ_OWNER_HIT,
    MEMO_READ_OWNER_JOINED,
    MEMO_READ_OWNER_MISS,
    MEMO_READ_OWNER_TTL,
    MEMO_READ_OWNER_INVALIDATED,
    MEMO_READ_ANNOUNCE_HIT,
    MEMO_READ_ANNOUNCE_MISS,
    MEMO_READ_ANNOUNCE_TTL,
    MEMO_READ_ANNOUNCE_INVALIDATED,
    MEMO_READ_OWN_SET_HIT,
    MEMO_READ_OWN_SET_MISS,
    MEMO_READ_OWN_SET_TTL,
    MEMO_READ_OWN_SET_INVALIDATED,
    MEMO_READ_ACCORD_RELAY_HIT,
    MEMO_READ_ACCORD_RELAY_MISS,
    MEMO_READ_ACCORD_RELAY_TTL,
    MEMO_READ_ACCORD_RELAY_INVALIDATED,
    MEMO_READ_KEY_PLANE_HIT[0],
    MEMO_READ_KEY_PLANE_HIT[1],
    MEMO_READ_KEY_PLANE_HIT[2],
    MEMO_READ_KEY_PLANE_HIT[3],
    MEMO_READ_KEY_PLANE_MISS[0],
    MEMO_READ_KEY_PLANE_MISS[1],
    MEMO_READ_KEY_PLANE_MISS[2],
    MEMO_READ_KEY_PLANE_MISS[3],
    MEMO_READ_KEY_PLANE_TTL[0],
    MEMO_READ_KEY_PLANE_TTL[1],
    MEMO_READ_KEY_PLANE_TTL[2],
    MEMO_READ_KEY_PLANE_TTL[3],
    MEMO_READ_KEY_PLANE_INVALIDATED[0],
    MEMO_READ_KEY_PLANE_INVALIDATED[1],
    MEMO_READ_KEY_PLANE_INVALIDATED[2],
    MEMO_READ_KEY_PLANE_INVALIDATED[3],
];

/// 45.1.9 — the labels one memo's lookups are counted under.
#[derive(Debug, Clone, Copy)]
pub struct MemoReadLabels {
    /// Answered from the memo.
    pub hit: &'static str,
    /// Waited on another caller's read (single-flight memos only).
    pub joined: Option<&'static str>,
    /// Read: never filled, or evicted.
    pub miss: &'static str,
    /// Read: the answer expired.
    pub ttl: &'static str,
    /// Read: an event dropped the answer while it was live.
    pub invalidated: &'static str,
    /// `true`: the labels are `advertise` keys (the consent send set, whose
    /// family predates `memo_reads`); `false`: `memo_reads` keys.
    pub in_advertise: bool,
}

impl MemoReadLabels {
    /// Count one lookup under `label`, in this memo's family.
    pub fn inc(&self, metrics: &EdgeMetrics, label: &'static str) {
        if self.in_advertise {
            metrics.inc_advertise(label);
        } else {
            metrics.inc_memo_read(label);
        }
    }
}

/// The owner memo's labels.
pub const MEMO_READS_OWNER: MemoReadLabels = MemoReadLabels {
    hit: MEMO_READ_OWNER_HIT,
    joined: Some(MEMO_READ_OWNER_JOINED),
    miss: MEMO_READ_OWNER_MISS,
    ttl: MEMO_READ_OWNER_TTL,
    invalidated: MEMO_READ_OWNER_INVALIDATED,
    in_advertise: false,
};
/// The announce memo's labels.
pub const MEMO_READS_ANNOUNCE: MemoReadLabels = MemoReadLabels {
    hit: MEMO_READ_ANNOUNCE_HIT,
    joined: None,
    miss: MEMO_READ_ANNOUNCE_MISS,
    ttl: MEMO_READ_ANNOUNCE_TTL,
    invalidated: MEMO_READ_ANNOUNCE_INVALIDATED,
    in_advertise: false,
};
/// The own-set memo's labels.
pub const MEMO_READS_OWN_SET: MemoReadLabels = MemoReadLabels {
    hit: MEMO_READ_OWN_SET_HIT,
    joined: None,
    miss: MEMO_READ_OWN_SET_MISS,
    ttl: MEMO_READ_OWN_SET_TTL,
    invalidated: MEMO_READ_OWN_SET_INVALIDATED,
    in_advertise: false,
};
/// The accord relay cache's labels.
pub const MEMO_READS_ACCORD_RELAY: MemoReadLabels = MemoReadLabels {
    hit: MEMO_READ_ACCORD_RELAY_HIT,
    joined: None,
    miss: MEMO_READ_ACCORD_RELAY_MISS,
    ttl: MEMO_READ_ACCORD_RELAY_TTL,
    invalidated: MEMO_READ_ACCORD_RELAY_INVALIDATED,
    in_advertise: false,
};
/// The consent send-set memo's labels (in the `advertise` family).
pub const MEMO_READS_SEND_SET: MemoReadLabels = MemoReadLabels {
    hit: ADVERTISE_SEND_SET_LOOKUP_HIT,
    joined: Some(ADVERTISE_SEND_SET_LOOKUP_JOINED),
    miss: ADVERTISE_SEND_SET_READ_MISS,
    ttl: ADVERTISE_SEND_SET_EXPIRED,
    invalidated: ADVERTISE_SEND_SET_READ_INVALIDATED,
    in_advertise: true,
};

/// The labels of key-plane slot `slot` (a `KeyPlaneRead` index).
#[must_use]
pub const fn memo_reads_key_plane(slot: usize) -> MemoReadLabels {
    MemoReadLabels {
        hit: MEMO_READ_KEY_PLANE_HIT[slot],
        joined: None,
        miss: MEMO_READ_KEY_PLANE_MISS[slot],
        ttl: MEMO_READ_KEY_PLANE_TTL[slot],
        invalidated: MEMO_READ_KEY_PLANE_INVALIDATED[slot],
        in_advertise: false,
    }
}

// ─── 45.1.9 (attribution) — `EdgeMetrics::structure_sizes` labels ────────
//
// Gauges: entries held by the sets and indexes hot paths walk, each SET where
// the structure changes (never computed at scrape time). The holdings index
// sizes (`holdings_index_gauge.<plane>.size`), the key-plane memos
// (`holdings_index_gauge.key_plane.<plane>.memo_entries`) and the refusal
// memory (`refusal_memory_len`, `parked_on_signer_len`) were gauged before
// this and stay where they are.

/// Peers the live consent grants name directly, in the last send set read.
pub const STRUCTURE_SIZE_SEND_SET_NAMED: &str = "send_set.named";
/// Nodes the last send set reaches through a grant subject's owner-binding.
pub const STRUCTURE_SIZE_SEND_SET_OWNER_ROUTED: &str = "send_set.owner_routed";
/// Nodes the last send set reaches through the self-collective and family
/// widening.
pub const STRUCTURE_SIZE_SEND_SET_COLLECTIVE_ROUTED: &str = "send_set.collective_routed";
/// Nodes in the owner-binding memo, fresh or not.
pub const STRUCTURE_SIZE_OWNER_MEMO: &str = "owner_memo.entries";
/// Subjects in the announce memo, fresh or not.
pub const STRUCTURE_SIZE_ANNOUNCE_MEMO: &str = "announce_memo.entries";
/// Identities in the own-set memo, fresh or not.
pub const STRUCTURE_SIZE_OWN_SET_MEMO: &str = "own_set_memo.entries";
/// `(root, signer)` verdicts in the accord relay cache, fresh or not.
pub const STRUCTURE_SIZE_ACCORD_RELAY_VERDICTS: &str = "accord_relay.verdicts";
/// `(peer, plane)` advertise watermarks tracked, against 8192.
pub const STRUCTURE_SIZE_SWEEP_CURSORS: &str = "sweep_cursors.tracked";
/// Signers the refusal memory's park index holds rows under.
pub const STRUCTURE_SIZE_PARKED_SIGNERS: &str = "refusal_memory.parked_signers";
/// Rows waiting in each key-plane memo's store-feed inbox, by `KeyPlaneRead`
/// slot, against 4096 (past it the inbox collapses to "the plane is dirty").
pub const STRUCTURE_SIZE_FEED_INBOX: [&str; 4] = [
    "store_feed.inbox.key_record",
    "store_feed.inbox.occurrence_binding",
    "store_feed.inbox.revocation",
    "store_feed.inbox.occurrence_withdrawal",
];
/// Every `structure_sizes` key.
pub const STRUCTURE_SIZE_LABELS: &[&str] = &[
    STRUCTURE_SIZE_SEND_SET_NAMED,
    STRUCTURE_SIZE_SEND_SET_OWNER_ROUTED,
    STRUCTURE_SIZE_SEND_SET_COLLECTIVE_ROUTED,
    STRUCTURE_SIZE_OWNER_MEMO,
    STRUCTURE_SIZE_ANNOUNCE_MEMO,
    STRUCTURE_SIZE_OWN_SET_MEMO,
    STRUCTURE_SIZE_ACCORD_RELAY_VERDICTS,
    STRUCTURE_SIZE_SWEEP_CURSORS,
    STRUCTURE_SIZE_PARKED_SIGNERS,
    STRUCTURE_SIZE_FEED_INBOX[0],
    STRUCTURE_SIZE_FEED_INBOX[1],
    STRUCTURE_SIZE_FEED_INBOX[2],
    STRUCTURE_SIZE_FEED_INBOX[3],
];
/// Gauge: milliseconds from the runtime's warm-up start to this plane's set
/// being Ready (its walk from the head of the log plus its boot drain), set
/// once per process. Absent while the plane has not come up through the
/// warm-up.
pub const HOLDINGS_GAUGE_READY_AFTER_MS: [&str; 2] = [
    "attestation.ready_after_ms",
    "transport_destination.ready_after_ms",
];
/// Rows the warm-up's walk from the head of the log read, per plane.
pub const HOLDINGS_WARM_ROWS: [&str; 2] =
    ["attestation.warm_rows", "transport_destination.warm_rows"];
/// Warm-up walk pages the store did not serve (the plane then boots inline,
/// on its first ask, as without a warm-up).
pub const HOLDINGS_WARM_FAILURES: [&str; 2] = [
    "attestation.warm_failures",
    "transport_destination.warm_failures",
];

// ─── v44 LTS — `EdgeMetrics::persisted_standing` labels ─────────────────
//
// The refresh of the bindings a restart judges handshakes by
// (`transport::persisted_standing`). One pass at a time, bounded, paid for by
// what changed; `pass_ms / passes` is what a pass costs.

/// Passes run, whatever they found.
pub const PERSISTED_STANDING_PASSES: &str = "persisted_standing_passes";
/// Wall-clock milliseconds in those passes.
pub const PERSISTED_STANDING_PASS_MS: &str = "persisted_standing_pass_ms";
/// Ticks skipped because a pass was still running.
pub const PERSISTED_STANDING_PASSES_SKIPPED: &str = "persisted_standing_passes_skipped";
/// Passes cut at the bound: a read outlasted it.
pub const PERSISTED_STANDING_PASSES_CUT: &str = "persisted_standing_passes_cut";
/// Passes ended by a read the store did not serve (nobody stands until one is).
pub const PERSISTED_STANDING_READ_FAILURES: &str = "persisted_standing_read_failures";
/// Keys judged because a change named them.
pub const PERSISTED_STANDING_CHANGES_JUDGED: &str = "persisted_standing_changes_judged";
/// Sweeps of the whole list started.
pub const PERSISTED_STANDING_SWEEPS: &str = "persisted_standing_sweeps";
/// Rows a sweep walked.
pub const PERSISTED_STANDING_ROWS_WALKED: &str = "persisted_standing_rows_walked";

// ─── CIRISEdge#926 — `EdgeMetrics::link_stall` labels ─────────────────
//
// The link stall guard (`transport::link_stall`): a Channel send that landed
// nothing because the peer acknowledged nothing, and what the guard did once
// a link's run of them made it dead.

/// One Channel send landed zero fragments: the window never opened.
pub const LINK_STALL_ZERO_LANDED_SEND: &str = "link_stall_zero_landed_send";
/// A link judged dead was closed; the next send dials a fresh one.
pub const LINK_STALL_CLOSED: &str = "link_stall_closed";
/// A link judged dead on a punched interface was moved back onto its relayed
/// path (leviculum#83 `retire_direct_link`) instead of closed.
pub const LINK_STALL_RETIRED_DIRECT: &str = "link_stall_retired_direct";
/// A stalled link was NOT acted on: its peer is demonstrably alive (verified
/// media from it within the last seconds), so its acknowledgements are late
/// behind a queue, not lost.
pub const LINK_STALL_HELD_PEER_ALIVE: &str = "link_stall_held_peer_alive";

// ─── v43 InvalidProof triage — `EdgeMetrics::peer_binding` labels ──────
//
// A peer's binding is the key a dial hands leviculum to check the link
// proof against. A wrong key fails every dial to that peer with
// `InvalidProof`; each way edge now catches, corrects or refuses one is
// named here.

/// An owner's announce for the SAME named destination carried a different
/// transport key, and only the announced key reproduces that destination:
/// the stored key was provably wrong and was replaced (trust kept).
pub const PEER_BINDING_TRANSPORT_KEY_HEALED: &str = "peer_binding_transport_key_healed";
/// A dial found leviculum holding an announce-learned identity for the
/// destination whose Ed25519 is not the binding's: it dialled with
/// leviculum's (the destination hash commits to that identity).
pub const PEER_BINDING_DIAL_KEY_FROM_ANNOUNCE: &str = "peer_binding_dial_key_from_announce";
/// A dial's link closed `InvalidProof` before it established: the key it
/// checked the proof against is not the destination's.
pub const PEER_BINDING_LINK_PROOF_REFUSED: &str = "peer_binding_link_proof_refused";
/// [`crate::transport::reticulum::ReticulumTransport::prime_peer`] installed
/// a binding.
pub const PEER_BINDING_PRIMED: &str = "peer_binding_primed";
/// `prime_peer` refused a transport identity that does not reproduce the
/// named destination it was primed at.
pub const PEER_BINDING_PRIME_REFUSED: &str = "peer_binding_prime_refused";
/// CIRISEdge#888 — a link's proven transport identity is bound to MORE THAN
/// ONE key (an install's pre-split agent key and its node key both hold a
/// route for one destination). Counted once per attribution that had to
/// choose.
pub const PEER_BINDING_ATTRIBUTION_SHARED: &str = "peer_binding_attribution_shared";
/// CIRISEdge#888 — the shared identity was attributed to the key the
/// dialler's transit KEX claims: the claim is corroborated by that key's own
/// binding to this identity, not contradicted.
pub const PEER_BINDING_ATTRIBUTION_BY_CLAIM: &str = "peer_binding_attribution_by_claim";
/// CIRISEdge#888 — the shared identity was attributed to its `node`-typed key
/// (a node key is the transport identity; an actor key never is).
pub const PEER_BINDING_ATTRIBUTION_BY_NODE: &str = "peer_binding_attribution_by_node";

/// The live counter/gauge bag every [`crate::Edge`] owns.
///
/// # Concurrency
///
/// Every field is `Arc<RwLock<HashMap<_, _>>>` over `parking_lot::RwLock`
/// — uncontended write path is ~20ns (parking_lot is already on the
/// dep graph for [`crate::ReachabilityTracker`]; no new license surface).
/// `dashmap` was rejected for the same Cargo.toml-§125 reasoning the
/// reachability tracker captured: extra license surface, contention-
/// tuning we don't need.
///
/// # Cloning
///
/// `EdgeMetrics` is `Clone`; every field is an `Arc`, so a clone is
/// cheap. [`crate::Edge`] stores one and threads clones into
/// `dispatch_inbound` / the durable dispatcher loop / transport listen
/// loops.
/// CIRISEdge#853 — `responder_rounds_total` outcome: a responder driver
/// started for a `(peer, kind)` (the peer's first round reached us).
pub const RESPONDER_ROUND_STARTED: &str = "started";
/// CIRISEdge#853 — the responder served a round to completion (the
/// responder-final path, `DriveStep::Complete`).
pub const RESPONDER_ROUND_COMPLETED_RESPONDER_FINAL: &str = "completed_responder_final";
/// CIRISEdge#853 — a round completed on the initiator-final path
/// (`DriveStep::SendThenComplete`, CIRISEdge#380).
pub const RESPONDER_ROUND_COMPLETED_INITIATOR_FINAL: &str = "completed_initiator_final";
/// CIRISEdge#853 — a responder reply failed to send (an error or the
/// CIRISEdge#373 reply timeout); the round will not complete.
pub const RESPONDER_ROUND_REPLY_SEND_FAILED: &str = "reply_send_failed";
/// CIRISEdge#853 — a send on the initiator-final path failed.
pub const RESPONDER_ROUND_SEND_THEN_COMPLETE_FAILED: &str = "send_then_complete_failed";
/// CIRISEdge#943 — a frame that wanted an answer met a full reply lane: not
/// stepped, not answered; the peer's round times out and its next one is served.
pub const RESPONDER_ROUND_REPLY_SHED: &str = "reply_shed";
/// v44 LTS — a frame that reads bodies went unanswered at the node-wide reply
/// byte bound, its own lane having room.
pub const RESPONDER_ROUND_REPLY_SHED_NODE: &str = "reply_shed_node";
/// CIRISEdge#943 — a reply outlived its round in the lane and was not sent.
pub const RESPONDER_ROUND_REPLY_EXPIRED: &str = "reply_expired";
/// Seat load 2026-11-13 (S0) — `responder_rounds_total` outcome: a responder
/// round was opened by this inbound message type. Counted on the first frame of
/// a round (a new round id; for a legacy frame with no round id, a message that
/// only opens a round). `summary` is a whole-plane anti-entropy round, `pull` a
/// subject Pull, `cursor_pull` the accord cursor plane, `fetch` a by-hash ask,
/// `deliver` a bare push with no Summary before it.
pub const RESPONDER_ROUND_OPENED_SUMMARY: &str = "opened_summary";
/// See [`RESPONDER_ROUND_OPENED_SUMMARY`].
pub const RESPONDER_ROUND_OPENED_PULL: &str = "opened_pull";
/// See [`RESPONDER_ROUND_OPENED_SUMMARY`].
pub const RESPONDER_ROUND_OPENED_CURSOR_PULL: &str = "opened_cursor_pull";
/// See [`RESPONDER_ROUND_OPENED_SUMMARY`].
pub const RESPONDER_ROUND_OPENED_FETCH: &str = "opened_fetch";
/// See [`RESPONDER_ROUND_OPENED_SUMMARY`].
pub const RESPONDER_ROUND_OPENED_DELIVER: &str = "opened_deliver";
/// See [`RESPONDER_ROUND_OPENED_SUMMARY`]: a round whose first frame was a
/// Diff (its Summary was lost or overtaken).
pub const RESPONDER_ROUND_OPENED_DIFF: &str = "opened_diff";
/// Seat load 2026-11-13 (S0) — `replication_io` labels. `*_rows` are
/// envelopes carried by a `Deliver` (`deliver`: answering a Diff or a Fetch;
/// `push`: an initiator's proactive Deliver beside its Summary), `*_bytes`
/// their envelope bytes (the JSON frame around them is not counted),
/// `summary_refs` and `diff_want` the hashes a Summary lists and a Diff asks
/// for. `_in` is what this node received, `_out` what it sent.
/// CIRISEdge#1005 — `recovery_rounds` / `recovery_rounds_completed` count the
/// signer-recovery rounds (a Pull, no Summary), booked apart from the
/// ordinary rounds `first_sync_*` describes.
/// 45.1.5 — `wrap_courier_{sent,admitted,refused,gave_up}`: key-grant wraps
/// this node carried to a room member that is not its replication peer (rows,
/// on the Attestation plane). Since 45.1.6 (CIRISEdge#1014) `sent` is a row the
/// member asked for and was delivered, and each delivery is booked once more
/// by the member's next answer: `admitted` (it holds the row) or `refused`
/// (asked again, or withheld); `gave_up` at the courier's bound.
/// Range fingerprints, step A (`docs/design/RANGE_FINGERPRINTS.md` §8):
/// `summary_bytes_*`, `diff_bytes_*` and `deliver_wire_bytes_*` are the
/// FRAMES as they crossed the transport (the CRPL preamble and the JSON
/// included, unlike `deliver_bytes_*`). `summary_refs_built` /
/// `summary_bytes_built` book a Summary when it is BUILT, before
/// `transport.send`, so a listing built and never sent is visible (§11.2).
/// The `rf_*` labels count the receiver half: fingerprint nodes received,
/// answers given (`match`, `split`, `list`), `rf` members it could not read,
/// every `u` answer (`rf_unable`) and why (`receiver_unbooted`,
/// `salt_refused`, `answers_cap`, `mirror_capped`, `rebuilds_refused`,
/// `transport_refused`), salt changes accepted, bucket rebuilds run, ids the
/// restart seed added, ids the match feed handed a consumer, and pending ids
/// settled from that peer.
pub const REPLICATION_IO_LABELS: [&str; 48] = [
    "deliver_rows_out",
    "deliver_bytes_out",
    "deliver_rows_in",
    "deliver_bytes_in",
    "push_rows_out",
    "push_bytes_out",
    "summary_refs_out",
    "summary_refs_in",
    "diff_want_out",
    "diff_want_in",
    "pull_out",
    "pull_in",
    "first_sync_complete",
    "first_sync_ms",
    "first_sync_rounds",
    "first_sync_rows",
    "first_sync_bytes",
    "recovery_rounds",
    "recovery_rounds_completed",
    "wrap_courier_sent",
    "wrap_courier_admitted",
    "wrap_courier_refused",
    "wrap_courier_gave_up",
    "summary_bytes_out",
    "summary_bytes_in",
    "diff_bytes_out",
    "diff_bytes_in",
    "deliver_wire_bytes_out",
    "deliver_wire_bytes_in",
    "summary_refs_built",
    "summary_bytes_built",
    "rf_nodes_in",
    "rf_match",
    "rf_split",
    "rf_list",
    "rf_not_understood",
    "rf_unable",
    "rf_receiver_unbooted",
    "rf_salt_refused",
    "rf_answers_cap",
    "rf_mirror_capped",
    "rf_rebuilds_refused",
    "rf_transport_refused",
    "rf_salt_changes_received",
    "rf_peersums_built",
    "rf_seeded",
    "rf_match_feed_ids",
    "rf_settled_from_peer",
];

/// Range fingerprints, step A — the `holdings_index_gauge` label of the ids
/// held in every receiver mirror together (`rf_mirror_ids`, design §8).
pub const RF_MIRROR_IDS_GAUGE: &str = "rf_mirror_ids";
/// Range fingerprints, step A — the `holdings_index_gauge` label of the ids a
/// receiver has asked for and not yet seen admitted (`rf_pending_ids`).
pub const RF_PENDING_IDS_GAUGE: &str = "rf_pending_ids";
/// Range fingerprints, step A — the `holdings_index_gauge` label of the `rf`
/// members this process could not read since it started (`rf_parse_failed`,
/// design §2.5): a process-wide count, so a gauge.
pub const RF_PARSE_FAILED_GAUGE: &str = "rf_parse_failed";
/// Seat load 2026-11-13 (S0) — the classes a peer is counted under in
/// `peer_activity`: the axis of this node's attestation send set that last
/// resolved it (`consent`, `owner_routed`, `self_collective`, `first_contact`,
/// `none`), or `unknown` for a peer no advertise has resolved yet (one that
/// never rounds with this node on the Attestation plane). Class only, never a
/// key: the map from key to class lives in [`EdgeMetrics::set_peer_class`].
pub const PEER_CLASSES: [&str; 6] = [
    "consent",
    "owner_routed",
    "self_collective",
    "first_contact",
    "none",
    "unknown",
];
/// Seat load 2026-11-13 (S0) — how an initiator round toward a peer ended:
/// skipped by the no-route backoff, not started because the transport cannot
/// carry it, completed with rows exchanged or with nothing exchanged, timed
/// out, its send failed, or ended otherwise (an error or a refusal).
pub const INITIATOR_OUTCOMES: [&str; 7] = [
    "skipped_backoff",
    "not_carriable",
    "exchanged",
    "nothing_exchanged",
    "timed_out",
    "send_failed",
    "ended",
];
/// `peer_activity.initiator.<class>.<outcome>`, class-major.
pub const PEER_ACTIVITY_INITIATOR: [&str; 42] = [
    "initiator.consent.skipped_backoff",
    "initiator.consent.not_carriable",
    "initiator.consent.exchanged",
    "initiator.consent.nothing_exchanged",
    "initiator.consent.timed_out",
    "initiator.consent.send_failed",
    "initiator.consent.ended",
    "initiator.owner_routed.skipped_backoff",
    "initiator.owner_routed.not_carriable",
    "initiator.owner_routed.exchanged",
    "initiator.owner_routed.nothing_exchanged",
    "initiator.owner_routed.timed_out",
    "initiator.owner_routed.send_failed",
    "initiator.owner_routed.ended",
    "initiator.self_collective.skipped_backoff",
    "initiator.self_collective.not_carriable",
    "initiator.self_collective.exchanged",
    "initiator.self_collective.nothing_exchanged",
    "initiator.self_collective.timed_out",
    "initiator.self_collective.send_failed",
    "initiator.self_collective.ended",
    "initiator.first_contact.skipped_backoff",
    "initiator.first_contact.not_carriable",
    "initiator.first_contact.exchanged",
    "initiator.first_contact.nothing_exchanged",
    "initiator.first_contact.timed_out",
    "initiator.first_contact.send_failed",
    "initiator.first_contact.ended",
    "initiator.none.skipped_backoff",
    "initiator.none.not_carriable",
    "initiator.none.exchanged",
    "initiator.none.nothing_exchanged",
    "initiator.none.timed_out",
    "initiator.none.send_failed",
    "initiator.none.ended",
    "initiator.unknown.skipped_backoff",
    "initiator.unknown.not_carriable",
    "initiator.unknown.exchanged",
    "initiator.unknown.nothing_exchanged",
    "initiator.unknown.timed_out",
    "initiator.unknown.send_failed",
    "initiator.unknown.ended",
];
/// `peer_activity.link_up.<class>`: a link identified to a peer of `class`.
pub const PEER_ACTIVITY_LINK_UP: [&str; 6] = [
    "link_up.consent",
    "link_up.owner_routed",
    "link_up.self_collective",
    "link_up.first_contact",
    "link_up.none",
    "link_up.unknown",
];
/// `peer_activity.link_down.<class>.<cause>` (causes in [`LinkCloseCause::ALL`]
/// order), class-major: a link that was identified, closed.
pub const PEER_ACTIVITY_LINK_DOWN: [&str; 78] = [
    "link_down.consent.idle_expired",
    "link_down.consent.pool_idle_expired",
    "link_down.consent.pool_full",
    "link_down.consent.local_teardown",
    "link_down.consent.normal",
    "link_down.consent.peer_closed",
    "link_down.consent.timeout",
    "link_down.consent.stale",
    "link_down.consent.invalid_proof",
    "link_down.consent.channel_exhausted",
    "link_down.consent.blackholed",
    "link_down.consent.other",
    "link_down.consent.vanished",
    "link_down.owner_routed.idle_expired",
    "link_down.owner_routed.pool_idle_expired",
    "link_down.owner_routed.pool_full",
    "link_down.owner_routed.local_teardown",
    "link_down.owner_routed.normal",
    "link_down.owner_routed.peer_closed",
    "link_down.owner_routed.timeout",
    "link_down.owner_routed.stale",
    "link_down.owner_routed.invalid_proof",
    "link_down.owner_routed.channel_exhausted",
    "link_down.owner_routed.blackholed",
    "link_down.owner_routed.other",
    "link_down.owner_routed.vanished",
    "link_down.self_collective.idle_expired",
    "link_down.self_collective.pool_idle_expired",
    "link_down.self_collective.pool_full",
    "link_down.self_collective.local_teardown",
    "link_down.self_collective.normal",
    "link_down.self_collective.peer_closed",
    "link_down.self_collective.timeout",
    "link_down.self_collective.stale",
    "link_down.self_collective.invalid_proof",
    "link_down.self_collective.channel_exhausted",
    "link_down.self_collective.blackholed",
    "link_down.self_collective.other",
    "link_down.self_collective.vanished",
    "link_down.first_contact.idle_expired",
    "link_down.first_contact.pool_idle_expired",
    "link_down.first_contact.pool_full",
    "link_down.first_contact.local_teardown",
    "link_down.first_contact.normal",
    "link_down.first_contact.peer_closed",
    "link_down.first_contact.timeout",
    "link_down.first_contact.stale",
    "link_down.first_contact.invalid_proof",
    "link_down.first_contact.channel_exhausted",
    "link_down.first_contact.blackholed",
    "link_down.first_contact.other",
    "link_down.first_contact.vanished",
    "link_down.none.idle_expired",
    "link_down.none.pool_idle_expired",
    "link_down.none.pool_full",
    "link_down.none.local_teardown",
    "link_down.none.normal",
    "link_down.none.peer_closed",
    "link_down.none.timeout",
    "link_down.none.stale",
    "link_down.none.invalid_proof",
    "link_down.none.channel_exhausted",
    "link_down.none.blackholed",
    "link_down.none.other",
    "link_down.none.vanished",
    "link_down.unknown.idle_expired",
    "link_down.unknown.pool_idle_expired",
    "link_down.unknown.pool_full",
    "link_down.unknown.local_teardown",
    "link_down.unknown.normal",
    "link_down.unknown.peer_closed",
    "link_down.unknown.timeout",
    "link_down.unknown.stale",
    "link_down.unknown.invalid_proof",
    "link_down.unknown.channel_exhausted",
    "link_down.unknown.blackholed",
    "link_down.unknown.other",
    "link_down.unknown.vanished",
];
/// `peer_activity.wire.<level>`: a peer counted once per process at its first
/// replication frame, by the frame level it speaks: `v3` carries round
/// metadata (CIRISEdge#634, edge v26+), `legacy` does not (an older peer).
/// No handshake field carries a peer's edge version; this is the coarsest
/// version signal the wire has.
pub const PEER_ACTIVITY_WIRE: [&str; 2] = ["wire.legacy", "wire.v3"];

/// Seat load 2026-11-13 (S0) — persist's per-caller read counters, flattened
/// `<door>:<caller>.<reads|rows|bytes>` (edge labels every read it makes,
/// `crate::read_caller`; this is where they become readable).
#[must_use]
pub fn persist_reads_snapshot() -> HashMap<String, u64> {
    let mut out = HashMap::new();
    for c in ciris_persist::observe::snapshot().callers {
        let key = format!("{}:{}", c.door, c.caller);
        out.insert(format!("{key}.reads"), c.reads);
        out.insert(format!("{key}.rows"), c.rows);
        out.insert(format!("{key}.bytes"), c.bytes);
    }
    out
}

/// Index of `class` in [`PEER_CLASSES`]; `unknown` for anything else.
fn peer_class_index(class: &str) -> usize {
    PEER_CLASSES
        .iter()
        .position(|c| *c == class)
        .unwrap_or(PEER_CLASSES.len() - 1)
}

/// Cap on the key → class and link → class maps behind `peer_activity`.
/// Past it the map is cleared and refilled: a lost class reads `unknown`
/// once, never a wrong class.
pub const PEER_CLASS_MAP_CAP: usize = 8192;

/// Every `responder_rounds_total` outcome token.
pub const RESPONDER_ROUND_OUTCOMES: [&str; 14] = [
    RESPONDER_ROUND_STARTED,
    RESPONDER_ROUND_COMPLETED_RESPONDER_FINAL,
    RESPONDER_ROUND_COMPLETED_INITIATOR_FINAL,
    RESPONDER_ROUND_REPLY_SEND_FAILED,
    RESPONDER_ROUND_SEND_THEN_COMPLETE_FAILED,
    RESPONDER_ROUND_REPLY_SHED,
    RESPONDER_ROUND_REPLY_SHED_NODE,
    RESPONDER_ROUND_REPLY_EXPIRED,
    RESPONDER_ROUND_OPENED_SUMMARY,
    RESPONDER_ROUND_OPENED_PULL,
    RESPONDER_ROUND_OPENED_CURSOR_PULL,
    RESPONDER_ROUND_OPENED_FETCH,
    RESPONDER_ROUND_OPENED_DELIVER,
    RESPONDER_ROUND_OPENED_DIFF,
];

/// CIRISEdge#853 — `responder_link_up_seconds` stage: the dialer's link-borne
/// build-attestation bundle (`CBND`, #436) taken in and verified.
pub const LINK_UP_STAGE_BUNDLE_GATE: &str = "bundle_gate";
/// CIRISEdge#853 — stage: the dialer's link-borne announce (`CANN`, #627)
/// taken in.
pub const LINK_UP_STAGE_ANNOUNCE_INTAKE: &str = "announce_intake";
/// CIRISEdge#853 — stage: the dialer's owner binding (#727) admitted.
pub const LINK_UP_STAGE_OWNER_BINDING: &str = "owner_binding";
/// CIRISEdge#853 — `responder_link_up_total` outcome: the link-up work ended
/// and the link carried its first application frame.
pub const LINK_UP_OK: &str = "ok";
/// CIRISEdge#853 — outcome: the dialer's bundle was refused.
pub const LINK_UP_BUNDLE_REFUSED: &str = "bundle_refused";
/// CIRISEdge#853 — outcome: no application frame within the establish
/// window ([`RESPONDER_LINK_UP_TIMEOUT`]) of link-up.
pub const LINK_UP_TIMEOUT: &str = "timeout";
/// CIRISEdge#853 — outcome: the link closed before its link-up work ended.
pub const LINK_UP_LINK_GONE: &str = "link_gone";
/// Every `responder_link_up_total` outcome token.
pub const LINK_UP_OUTCOMES: [&str; 4] = [
    LINK_UP_OK,
    LINK_UP_BUNDLE_REFUSED,
    LINK_UP_TIMEOUT,
    LINK_UP_LINK_GONE,
];
/// CIRISEdge#853 — how long a responder's link-up may run before it counts
/// as `timeout`: the dialer's own establish-and-identify window.
pub const RESPONDER_LINK_UP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);
/// CIRISEdge#853 — the most responder link-ups tracked at once; past it a new
/// link-up is not timed (the counter still sees its outcome as nothing), so a
/// link flood cannot grow the tracker.
pub const RESPONDER_LINK_UP_TRACKED_MAX: usize = 4096;
/// CIRISEdge#853 — the upper bounds, in seconds, of
/// [`EdgeMetrics::responder_link_up_seconds`]'s buckets (time from
/// `LinkEstablished` on the responder to the end of each link-up stage).
pub const RESPONDER_LINK_UP_BUCKETS_SECONDS: &[f64] = &[0.01, 0.1, 0.5, 1.0, 5.0, 30.0];

// ─── v44 labels on the existing ledgers ────────────────────────────────────
// A key with a `:` refines the key before it, which still counts the total
// (the `alm_offer_refused` pattern), so a dashboard sums one or the other.

/// The keyer caught a panic in a decapsulation (CIRISEdge#947). One link was
/// refused and the worker lived; nonzero is a bug.
pub const LINK_SEAL_KEYER_PANICKED: &str = "link_seal_keyer_panicked";
/// A queued handshake whose link closed or ran out its budget: skipped
/// unstarted, so it never reaches [`LINK_SEAL_DECAPSULATED`].
pub const LINK_SEAL_KEYING_SKIPPED_STALE: &str = "link_seal_keying_skipped_stale";
/// [`LINK_SEAL_REFUSED_HANDSHAKE_SENDER_RATE`] for a sender with standing.
pub const LINK_SEAL_REFUSED_HANDSHAKE_SENDER_RATE_STANDING: &str =
    "link_seal_refused_handshake_sender_rate:standing";
/// [`LINK_SEAL_REFUSED_HANDSHAKE_SENDER_RATE`] for an identified stranger.
pub const LINK_SEAL_REFUSED_HANDSHAKE_SENDER_RATE_STRANGER: &str =
    "link_seal_refused_handshake_sender_rate:stranger";
/// [`LINK_SEAL_REFUSED_HANDSHAKE_SENDER_RATE`] for a link with no identity.
pub const LINK_SEAL_REFUSED_HANDSHAKE_SENDER_RATE_UNIDENTIFIED: &str =
    "link_seal_refused_handshake_sender_rate:unidentified";
/// [`LINK_SEAL_REFUSED_HANDSHAKE_NODE_RATE`] on the standing budget.
pub const LINK_SEAL_REFUSED_HANDSHAKE_NODE_RATE_STANDING: &str =
    "link_seal_refused_handshake_node_rate:standing";
/// [`LINK_SEAL_REFUSED_HANDSHAKE_NODE_RATE`] on the strangers' budget.
pub const LINK_SEAL_REFUSED_HANDSHAKE_NODE_RATE_STRANGER: &str =
    "link_seal_refused_handshake_node_rate:stranger";
/// [`LINK_SEAL_REFUSED_HANDSHAKE_NODE_RATE`] on the strangers' budget, from a
/// link with no identity.
pub const LINK_SEAL_REFUSED_HANDSHAKE_NODE_RATE_UNIDENTIFIED: &str =
    "link_seal_refused_handshake_node_rate:unidentified";
/// [`LINK_SEAL_REFUSED_DECAP_SATURATED`], the standing queue.
pub const LINK_SEAL_REFUSED_DECAP_SATURATED_STANDING: &str =
    "link_seal_refused_decap_saturated:standing";
/// [`LINK_SEAL_REFUSED_DECAP_SATURATED`], the strangers' queue.
pub const LINK_SEAL_REFUSED_DECAP_SATURATED_STRANGER: &str =
    "link_seal_refused_decap_saturated:stranger";

/// [`LINK_SHAPING_HOME_ELSEWHERE`]: THIS node refused a peer. Includes the
/// refusals [`LINK_SHAPING_LOAD_REFUSED`] names.
pub const LINK_SHAPING_HOME_ELSEWHERE_GIVEN: &str = "link_shaping_home_elsewhere:given";
/// [`LINK_SHAPING_HOME_ELSEWHERE`]: a peer refused THIS node. Those two are
/// the two sides of a wire: only `given` says this node is at its bound.
pub const LINK_SHAPING_HOME_ELSEWHERE_RECEIVED: &str = "link_shaping_home_elsewhere:received";
/// [`LINK_SHAPING_OFFERED`] on a link this node dialled.
pub const LINK_SHAPING_OFFERED_DIALLED: &str = "link_shaping_offered:dialled";
/// [`LINK_SHAPING_OFFERED`] answering a peer's offer.
pub const LINK_SHAPING_OFFERED_ANSWERED: &str = "link_shaping_offered:answered";
/// [`LINK_SHAPING_AGREED`] at the `seat` class.
pub const LINK_SHAPING_AGREED_SEAT: &str = "link_shaping_agreed:seat";
/// [`LINK_SHAPING_AGREED`] at the `server` class.
pub const LINK_SHAPING_AGREED_SERVER: &str = "link_shaping_agreed:server";
/// [`LINK_SHAPING_AGREED`] at the `home` class.
pub const LINK_SHAPING_AGREED_HOME: &str = "link_shaping_agreed:home";
/// [`LINK_SHAPING_AGREED`] at the `phone-wifi` class.
pub const LINK_SHAPING_AGREED_PHONE_WIFI: &str = "link_shaping_agreed:phone-wifi";
/// [`LINK_SHAPING_AGREED`] at the `phone-cellular` class.
pub const LINK_SHAPING_AGREED_PHONE_CELLULAR: &str = "link_shaping_agreed:phone-cellular";
/// A seat link closed because its peer left the active roster.
pub const LINK_SHAPING_SEAT_LOST: &str = "link_shaping_seat_lost";
/// The shaped links' rates went past the node cap.
pub const LINK_SHAPING_OVER_CAP: &str = "link_shaping_over_cap";
/// A row was taken back from a shaper: the link closed, or its budget ran out.
pub const LINK_SHAPING_ROW_RETRACTED: &str = "link_shaping_row_retracted";
/// A row did not leave within its budget.
pub const LINK_SHAPING_ROW_LEFT_TIMEOUT: &str = "link_shaping_row_left_timeout";
/// Bodies a shaped link took with it when it closed. Their rows retry.
pub const LINK_SHAPING_BODIES_STRANDED: &str = "link_shaping_bodies_stranded";
/// A policy or device change moved this node's shaping.
pub const LINK_SHAPING_POLICY_MOVED: &str = "link_shaping_policy_moved";

/// Failure-driven primary change (ALM C6).
pub const ALM_FAILOVER: &str = "alm_failover";
/// Make-before-break primary change (ALM C4).
pub const ALM_SWITCH: &str = "alm_switch";
/// A path's sequence numbers restarted with a newer room epoch.
pub const ALM_EPOCH_RESYNC: &str = "alm_epoch_resync";
/// A loop reached the ancestry backstop.
pub const ALM_LOOP_DETECTED: &str = "alm_loop_detected";
/// A forwarder's advertised capacity passed what it measured.
pub const ALM_OVER_CLAIM: &str = "alm_over_claim";

/// A direct link was not proposed: the node's proposing switch is off.
pub const DIRECT_LINK_OFF_PROPOSING_OFF: &str = "direct_link_off:proposing_off";
/// A direct link was not proposed: no facilitator resolved.
pub const DIRECT_LINK_OFF_NO_FACILITATOR: &str = "direct_link_off:no_facilitator";
/// A yielded proposal's wait ran out and this end proposed after all.
pub const DIRECT_LINK_YIELD_EXPIRED: &str = "direct_link_yield_expired";
/// v45.3 — a proposal not made: the peer does not pass the address
/// predicate (no room shared, not a contact).
pub const DIRECT_LINK_SKIPPED_NO_STANDING: &str = "direct_link_skipped_no_standing";
/// v45.3 — a direct link moved back to its relayed path: its peer no longer
/// passes the address predicate.
pub const DIRECT_LINK_RETIRED_NO_STANDING: &str = "direct_link_retired_no_standing";
/// v45.3 — leviculum's pending background re-proposals dropped, on a peer's
/// lost standing.
pub const DIRECT_LINK_RETRIES_DROPPED: &str = "direct_link_retries_dropped";

/// The `link_shaping_agreed` key of `class`.
#[must_use]
pub fn agreed_label(class: crate::telemetry::ShapingClass) -> &'static str {
    use crate::telemetry::ShapingClass as C;
    match class {
        C::Seat => LINK_SHAPING_AGREED_SEAT,
        C::Server => LINK_SHAPING_AGREED_SERVER,
        C::Home => LINK_SHAPING_AGREED_HOME,
        C::PhoneWifi => LINK_SHAPING_AGREED_PHONE_WIFI,
        C::PhoneCellular => LINK_SHAPING_AGREED_PHONE_CELLULAR,
    }
}

/// Every `link_seal` key.
pub const LINK_SEAL_LABELS: &[&str] = &[
    LINK_SEAL_INITIATED,
    LINK_SEAL_ACCEPTED,
    LINK_SEAL_REFUSED_NO_PAIR,
    LINK_SEAL_REFUSED_LOOKUP,
    LINK_SEAL_REFUSED_CLAIM_MISMATCH,
    LINK_SEAL_REFUSED_RESPONDER_MISMATCH,
    LINK_SEAL_REFUSED_NOT_A_HANDSHAKE,
    LINK_SEAL_REFUSED_MALFORMED,
    LINK_SEAL_REFUSED_TOO_LARGE,
    LINK_SEAL_REFUSED_SUITE,
    LINK_SEAL_REFUSED_KEX,
    LINK_SEAL_REFUSED_TIMEOUT,
    LINK_SEAL_REFUSED_SEND,
    LINK_SEAL_REFUSED_FRAME_BEFORE_KEYS,
    LINK_SEAL_REFUSED_OPEN_FAILED,
    LINK_SEAL_REFUSED_FIRST_CONTACT_ONLY,
    LINK_SEAL_REFUSED_FIRST_CONTACT_SIGNER,
    LINK_SEAL_REFUSED_PIN,
    LINK_SEAL_DROPPED_HELD_OVERFLOW,
    LINK_SEAL_HELD_FOR_ATTRIBUTION,
    LINK_SEAL_REFUSED_UNSEALED_SEND,
    LINK_SEAL_DROPPED_REPLAY,
    LINK_SEAL_PAIR_ROOTED,
    LINK_SEAL_PAIR_SELF_SIGNED_ROW,
    LINK_REKEYED_TO_WIRE_ID,
    LINK_SEAL_PAIR_PIN,
    LINK_SEAL_PAIR_ROUTE_FETCH,
    LINK_SEAL_ROUTE_REQUEST_SENT,
    LINK_SEAL_ROUTE_REQUESTED,
    LINK_SEAL_ROUTE_ANSWERED,
    LINK_SEAL_REFUSED_ROUTE_REQUEST,
    LINK_SEAL_REFUSED_ROUTE_RATE_LIMITED,
    LINK_SEAL_REFUSED_ROUTE_OFF_IDENTITY_PLANE,
    LINK_SEAL_REFUSED_ROUTE_NOT_OURS,
    LINK_SEAL_REFUSED_ROUTE_UNAVAILABLE,
    LINK_SEAL_REFUSED_ROUTE_ANSWER,
    LINK_SEAL_REFUSED_ROUTE_ANSWER_SIGNER,
    LINK_SEAL_REFUSED_ROUTE_ANSWER_UNVERIFIED,
    LINK_SEAL_REFUSED_ROUTE_ANSWER_PQC_COMMITMENT,
    LINK_SEAL_REFUSED_ROUTE_TIMEOUT,
    LINK_SEAL_REFUSED_ROUTE_CLOSED,
    LINK_SEAL_REFUSED_ROUTE_SEND,
    LINK_SEAL_ROUTE_FETCH_BACKED_OFF,
    LINK_SEAL_DROPPED_BEFORE_KEYS,
    LINK_SEAL_REFUSED_HANDSHAKE_SENDER_RATE,
    LINK_SEAL_REFUSED_HANDSHAKE_NODE_RATE,
    LINK_SEAL_REFUSED_DECAP_SATURATED,
    LINK_SEAL_REFUSED_AWAITING_CAP,
    LINK_SEAL_REFUSED_STRANGER_CAP,
    LINK_SEAL_REFUSED_KEYING_HOLD,
    LINK_SEAL_HELD_DURING_KEYING,
    LINK_SEAL_DECAPSULATED,
    LINK_SEAL_HELD_BEFORE_KEYS,
    LINK_SEAL_POOLED_LINK_GONE_RETRIED,
    LINK_SEAL_KEYER_PANICKED,
    LINK_SEAL_KEYING_SKIPPED_STALE,
    LINK_SEAL_REFUSED_HANDSHAKE_SENDER_RATE_STANDING,
    LINK_SEAL_REFUSED_HANDSHAKE_SENDER_RATE_STRANGER,
    LINK_SEAL_REFUSED_HANDSHAKE_SENDER_RATE_UNIDENTIFIED,
    LINK_SEAL_REFUSED_HANDSHAKE_NODE_RATE_STANDING,
    LINK_SEAL_REFUSED_HANDSHAKE_NODE_RATE_STRANGER,
    LINK_SEAL_REFUSED_HANDSHAKE_NODE_RATE_UNIDENTIFIED,
    LINK_SEAL_REFUSED_DECAP_SATURATED_STANDING,
    LINK_SEAL_REFUSED_DECAP_SATURATED_STRANGER,
];
/// Every `link_shaping` key but the raw real-frame count.
pub const LINK_SHAPING_LABELS: &[&str] = &[
    LINK_SHAPING_OFFERED,
    LINK_SHAPING_AGREED,
    LINK_SHAPING_UNSHAPED,
    LINK_SHAPING_FORWARDED,
    LINK_SHAPING_PAST_BOUND,
    LINK_SHAPING_ASKED,
    LINK_SHAPING_ASKED_IDLE,
    LINK_SHAPING_NO_DIRECT_PATH,
    LINK_SHAPING_DIRECT_LOST,
    LINK_SHAPING_REFUSED_UNSHAPED_PEER,
    LINK_SHAPING_HOME_ELSEWHERE,
    LINK_SHAPING_REFERRAL_SENT,
    LINK_SHAPING_REFERRAL_EMPTY,
    LINK_SHAPING_REFERRAL_WITHHELD,
    LINK_SHAPING_REFERRAL_RECEIVED,
    LINK_SHAPING_REFERRAL_REJECTED,
    LINK_SHAPING_REFERRAL_HOMED,
    LINK_SHAPING_REFERRAL_FAILED,
    LINK_SHAPING_REFERRAL_EXHAUSTED,
    LINK_SHAPING_REFUSED_MALFORMED,
    LINK_SHAPING_DROPPED_WRONG_KIND,
    LINK_SHAPING_FRAMES_COVER,
    LINK_SHAPING_COVER_RECEIVED,
    LINK_SHAPING_QUEUE_DEFERRED,
    LINK_SHAPING_SEND_FAILED,
    LINK_SHAPING_BULK_REFUSED,
    LINK_SHAPING_FRAME_TOO_LARGE,
    LINK_SHAPING_LOAD_REFUSED,
    LINK_SHAPING_LOAD_SHED,
    LINK_SHAPING_HOME_ELSEWHERE_GIVEN,
    LINK_SHAPING_HOME_ELSEWHERE_RECEIVED,
    LINK_SHAPING_OFFERED_DIALLED,
    LINK_SHAPING_OFFERED_ANSWERED,
    LINK_SHAPING_AGREED_SEAT,
    LINK_SHAPING_AGREED_SERVER,
    LINK_SHAPING_AGREED_HOME,
    LINK_SHAPING_AGREED_PHONE_WIFI,
    LINK_SHAPING_AGREED_PHONE_CELLULAR,
    LINK_SHAPING_SEAT_LOST,
    LINK_SHAPING_OVER_CAP,
    LINK_SHAPING_ROW_RETRACTED,
    LINK_SHAPING_ROW_LEFT_TIMEOUT,
    LINK_SHAPING_BODIES_STRANDED,
    LINK_SHAPING_POLICY_MOVED,
];
/// Every `direct_link` key.
pub const DIRECT_LINK_LABELS: &[&str] = &[
    DIRECT_LINK_PROPOSED,
    DIRECT_LINK_PROPOSE_REFUSED,
    DIRECT_LINK_SKIPPED_NEIGHBOUR,
    DIRECT_LINK_SKIPPED_BACKOFF,
    DIRECT_LINK_YIELDED,
    DIRECT_LINK_SKIPPED_NO_LINK,
    DIRECT_LINK_REQUEST_ACCEPTED,
    DIRECT_LINK_REQUEST_REFUSED,
    DIRECT_LINK_REQUEST_HELD,
    DIRECT_LINK_ESTABLISHED,
    DIRECT_LINK_FAILED_REJECTED,
    DIRECT_LINK_FAILED_PROBE,
    DIRECT_LINK_FAILED_TIMEOUT,
    DIRECT_LINK_FAILED_PUNCH,
    DIRECT_LINK_FAILED_HELD,
    DIRECT_LINK_FAILED_GLARE,
    DIRECT_LINK_FAILED_INTERFACE_LOST,
    DIRECT_LINK_FAILED_PEER_FELL_BACK,
    DIRECT_LINK_LOST,
    DIRECT_LINK_RELEASED_LINK_CLOSED,
    DIRECT_LINK_RELEASED_PATH_REQUESTED,
    DIRECT_LINK_LEG_FELL_BACK,
    DIRECT_LINK_OFF_PROPOSING_OFF,
    DIRECT_LINK_OFF_NO_FACILITATOR,
    DIRECT_LINK_YIELD_EXPIRED,
    DIRECT_LINK_SKIPPED_NO_STANDING,
    DIRECT_LINK_RETIRED_NO_STANDING,
    DIRECT_LINK_RETRIES_DROPPED,
];
/// Every `av_plane` key.
pub const AV_PLANE_LABELS: &[&str] = &[
    AV_SENT,
    AV_SEND_REFUSED_CHUNK_TOO_LARGE,
    AV_SEND_CONGESTED,
    AV_SEND_LINK_GONE,
    AV_SEND_FAILED,
    AV_LINK_OPENED,
    AV_LINK_ARRIVED,
    AV_INBOUND_DELIVERED,
    AV_INBOUND_DROPPED_QUEUE_FULL,
    AV_INBOUND_CONTROL_DROPPED,
    AV_FRAME_DROPPED_HOST_NOT_READING,
    AV_CALL_EVENT_DROPPED_HOST_NOT_READING,
    AV_INBOUND_DROPPED_UNATTRIBUTED,
    AV_INBOUND_DROPPED_NO_CONSUMER,
    AV_INBOUND_DROPPED_ARRIVALS_FULL,
    AV_INBOUND_DROPPED_CONSUMER_GONE,
    AV_INBOUND_DROPPED_RESOURCE,
    AV_INBOUND_DUPLICATE_LEG,
    AV_LINK_ID_MISMATCH,
    AV_RELAY_DIALLER_REFUSED,
    AV_RELAY_DIALLER_ADMITTED,
    AV_CALL_FRAME_UNOPENED,
    AV_CALL_FRAME_NO_KEY,
    AV_CALL_RELAYED,
    AV_CALL_FRAME_FORGED,
    AV_CALL_FRAME_UNBOUND,
    AV_CALL_BINDING_INSTALLED,
    AV_CALL_BINDING_REFUSED,
    AV_CALL_RECORD_REFUSED,
    AV_SENT_TIMED,
    AV_SENT_UNTIMED_FULL,
    AV_FRAME_EXPIRED_SENDER,
    AV_FRAME_EXPIRED_MARKED,
    AV_FRAME_EXPIRED_LATE,
    AV_FRAME_STALE_DROPPED,
    AV_SENT_DATAGRAM,
    AV_SENT_DATAGRAM_FALLBACK,
    AV_DATAGRAM_SHED,
    AV_DATAGRAM_SHED_SINK,
    AV_DATAGRAM_LATE,
    AV_DATAGRAM_REPLAYED,
    AV_DATAGRAM_REFUSED,
    AV_INBOUND_DATAGRAM_GAP,
    AV_INBOUND_DATAGRAM_REORDERED,
    AV_INBOUND_DATAGRAM_OFF_AV,
    AV_CHUNK_DROPPED_CONGESTED,
    AV_LEG_SHED_TO_BASE,
    AV_LEG_RESTORED,
    AV_CALL_END_FLUSH_UNCONFIRMED,
    AV_CALL_REPLACE_SWITCH_UNCONFIRMED,
    AV_CALL_STREAM_TRUNCATED,
    AV_FRAME_MARKER_SHORT,
    AV_FRAME_COUNT_INVALID,
    AV_FRAME_INDEX_INVALID,
    AV_FRAME_COUNT_MISMATCH,
    AV_FRAME_LAYER_MISMATCH,
    AV_FRAME_CROSSES_EPOCH,
    AV_FRAME_SEQ_MISMATCH,
    AV_FRAME_INCOMPLETE,
    AV_FRAME_TOO_LARGE,
    AV_FRAME_FRAMING_UNKNOWN,
    ALM_C3_SENT,
    ALM_C3_SEND_FAILED,
    ALM_C3_RESENT,
    ALM_C3_RECEIVED,
    ALM_C3_MALFORMED,
    ALM_C3_PEER_CAPABLE,
    ALM_OFFER_REFUSED,
    ALM_OFFER_REFUSED_NOT_PUBLISHER,
    ALM_OFFER_REFUSED_UNBOUND,
    ALM_OFFER_REFUSED_SERVE_SEAT,
    ALM_ADMIT,
    ALM_REFUSE,
    ALM_REFUSE_SERVE_SEAT,
    ALM_SHED,
    ALM_RELAY_OFF_SHED,
    ALM_UPLINK_STALL,
    ALM_DRAIN_ENTERED,
    AV_BULK_DEFERRED_DRAIN,
    EGRESS_FIRST_ON_RESOURCE,
    AV_BACKLOG_STAMP_REFUSED,
    AV_BACKLOG_STAMP_BEHIND,
    AV_STALE_WITNESS_FORWARDED,
    AV_FIRST_BYTES_ACCORD,
    AV_FIRST_BYTES_MEMBERSHIP,
    AV_FIRST_BYTES_KEY_GRANT,
    AV_FIRST_BYTES_KEY,
    AV_FIRST_BYTES_SESSION,
    AV_FIRST_BYTES_CONSENT,
    AV_FIRST_BYTES_MODERATION,
    AV_FIRST_BYTES_REVOCATION,
    AV_FIRST_BYTES_RECANTS,
    AV_FIRST_BYTES_WITHDRAWS,
    AV_FIRST_BYTES_DUTY,
    AV_FIRST_BYTES_OWNERSHIP,
    AV_FIRST_BYTES_UNKNOWN_DIMENSION,
    AV_FIRST_BYTES_STEM_COSIGN,
    AV_FIRST_BYTES_STEM_GROUP_ROSTER,
    AV_FIRST_BYTES_STEM_HOLDS_BYTES,
    AV_FIRST_BYTES_STEM_CUSTODY,
    AV_FIRST_BYTES_STEM_DELIVERY_RECEIPT,
    AV_FIRST_BYTES_STEM_IDENTITY_OCCURRENCE_REVOCATION,
    AV_FIRST_BYTES_STEM_IDENTITY_OCCURRENCE,
    AV_FIRST_BYTES_STEM_IDENTITY_CANONICAL_BINDING,
    AV_FIRST_BYTES_STEM_SELF_DELEGATES_TO,
    AV_FIRST_BYTES_STEM_TRANSPORT_REACHABILITY,
    AV_FIRST_BYTES_STEM_TRANSPORT_CANONICAL_REBIND,
    AV_FIRST_BYTES_STEM_KEY_BOUNDARY,
    AV_FIRST_BYTES_STEM_COMMUNITY_LISTING,
    AV_FIRST_BYTES_STEM_QUARANTINE,
    AV_FIRST_BYTES_STEM_LEDGER,
    AV_FIRST_BYTES_STEM_CREDITS,
    AV_FIRST_BYTES_STEM_CAPACITY_ASSURANCE,
    AV_FIRST_BYTES_STEM_TRACE_SUMMARY,
    AV_FIRST_BYTES_STEM_IDENTITY_AMENDMENT,
    AV_FIRST_BYTES_STEM_DEFERRAL,
    AV_FIRST_BYTES_STEM_WA_ADJUDICATION,
    AV_FIRST_BYTES_STEM_MESH_CONFIG,
    AV_FIRST_BYTES_STEM_TAKEDOWN_NOTICE,
    AV_FIRST_BYTES_STEM_LICENSURE,
    AV_FIRST_BYTES_STEM_CONFIG,
    AV_FIRST_BYTES_STEM_GOAL,
    AV_FIRST_BYTES_STEM_HARD_CASE,
    AV_FIRST_BYTES_STEM_DETECTION,
    AV_FIRST_BYTES_STEM_SETTLEMENT,
    AV_FIRST_BYTES_STEM_CENSUS,
    AV_FIRST_BYTES_STEM_BALLOT,
    AV_FIRST_BYTES_STEM_OBSERVATION,
    AV_FIRST_BYTES_STEM_LINEAGE_WITNESS,
    AV_FIRST_BYTES_STEM_COLLECTION,
    AV_FIRST_BYTES_STEM_DEVICE_LABEL,
    AV_FIRST_BYTES_STEM_RENDEZVOUS,
    AV_FIRST_BYTES_STEM_PEER_REACHABILITY,
    AV_FIRST_BYTES_STEM_DELIVERY,
    AV_FIRST_BYTES_OTHER_KIND,
    AV_FIRST_BYTES_EPHEMERAL_REPLY,
    AV_FIRST_BYTES_UNCLASSED,
    AV_FRAME_HELD_BUDGET,
    AV_VIDEO_KEYFRAME_WANTED,
    AV_CHUNK_DROPPED_STALE_AT_SENDER,
    ALM_OFFER_HELD_BACKLOG,
    ALM_DEPARTURE_CONGESTION,
    ALM_LATE_MOVE,
    ALM_LATE_SPARED,
    ALM_LATE_OWN_DOWNLINK,
    AV_CHUNK_PARKED_SENT,
    AV_CHUNK_PARKED_REPLACED,
    AV_LEG_REDIAL_ON_DIRECT_PATH,
    AV_PEER_EVIDENCE_NOTED,
    AV_BINDING_REANNOUNCE_HELD,
    AV_LEG_REDIAL_DEFERRED,
    AV_LEG_GONE_ON_SEND,
    AV_LEG_RACE_LOSER,
    AV_LEG_RACE_SKIPPED_YOUNG,
    AV_CALL_LINK_NAMED_NO_STREAM,
    AV_INBOUND_HELD_FOR_ATTRIBUTION,
    AV_INBOUND_HOLD_REFUSED,
    AV_INBOUND_HELD_VERDICT_PENDING,
    AV_INBOUND_DROPPED_VERDICT_PENDING,
    AV_VERDICT_CHECKED,
    AV_VERDICT_SERVED_STALE,
    AV_ATTRIBUTION_REVOKED,
    SHAPED_ONLY_NO_MEDIA,
    AV_CALL_ENDED_MEDIA_REFUSED,
    AV_CALL_ROOM_FOLLOWED_STORE,
    AV_CALL_ROLL_FAILED,
    AV_CALL_ROOM_REFRESH_FAILED,
    ALM_FORWARDED,
    ALM_PARENT_CHANGE,
    ALM_RELAY_TIER_ROSTER,
    ALM_RELAY_TIER_ROSTER_FAILED,
    ALM_RELAY_TIER_DEFAULT,
    ALM_FAILOVER,
    ALM_SWITCH,
    ALM_EPOCH_RESYNC,
    ALM_LOOP_DETECTED,
    ALM_OVER_CLAIM,
];
/// CIRISEdge#971 — a replication frame rode a link the peer opened (the
/// reverse path, CIRISEdge#353): the seat's offer on a NAT'd member's own link.
pub const REPLICATION_REACH_CARRIED_ON_INBOUND_LINK: &str = "carried_on_inbound_link";
/// CIRISEdge#971 — a replication frame took the dial path (no live link).
pub const REPLICATION_REACH_DIALLED: &str = "dialled";
/// CIRISEdge#971 — a replication send refused before any seek or dial: no
/// live link, no path and no authenticated transit pair, so CC 5.3.3.5 E1
/// lets no dial reach the peer. Booked as `no_route`, as before.
pub const REPLICATION_REACH_SKIPPED_UNDIALABLE: &str = "skipped_undialable";
/// CIRISEdge#971 — a round not started, before its advertise sweep, toward a
/// peer the transport cannot carry it to (the same predicate as above).
pub const REPLICATION_REACH_ROUND_SKIPPED: &str = "round_skipped_undialable";
/// CIRISEdge#971 — a path seek a dial raised found a path.
pub const REPLICATION_REACH_PATH_SEEK_FOUND: &str = "path_seek_found";
/// CIRISEdge#971 — a path seek a dial raised waited out its budget, pathless.
pub const REPLICATION_REACH_PATH_SEEK_NOT_FOUND: &str = "path_seek_not_found";
/// CIRISEdge#971 — a path request broadcast (one per destination per
/// `PATH_SEEK_MIN_INTERVAL`).
pub const REPLICATION_REACH_PATH_REQUEST_SENT: &str = "path_request_sent";
/// Every `replication_reach` key.
pub const REPLICATION_REACH_LABELS: &[&str] = &[
    REPLICATION_REACH_CARRIED_ON_INBOUND_LINK,
    REPLICATION_REACH_DIALLED,
    REPLICATION_REACH_SKIPPED_UNDIALABLE,
    REPLICATION_REACH_ROUND_SKIPPED,
    REPLICATION_REACH_PATH_SEEK_FOUND,
    REPLICATION_REACH_PATH_SEEK_NOT_FOUND,
    REPLICATION_REACH_PATH_REQUEST_SENT,
];
/// CIRISEdge#971 — initiator peers the host named (consent peers, `set_peers`).
pub const INITIATOR_PEERS_HOST: &str = "host";
/// CIRISEdge#971 — initiator peers from the bundle's seated serve nodes (#881).
pub const INITIATOR_PEERS_BUNDLE: &str = "bundle";
/// CIRISEdge#971 — initiator peers this node homed on after a refusal (CC 5.4.3).
pub const INITIATOR_PEERS_HOMED: &str = "homed";
/// CIRISEdge#971 (d) — a bundle-seat Pull cycle a seat's first contact ran.
pub const BUNDLE_PULL_CYCLE_FIRST_CONTACT: &str = "cycle_first_contact";
/// CIRISEdge#971 (d) — a bundle-seat Pull cycle the jittered timer ran.
pub const BUNDLE_PULL_CYCLE_TIMER: &str = "cycle_timer";
/// CIRISEdge#971 (d) — a bundle-seat Pull cycle a host kick (`round_now`)
/// ran: this node's and the seat's legs, never the owner's.
pub const BUNDLE_PULL_CYCLE_KICK: &str = "cycle_kick";
/// CIRISEdge#971 (d) — a bundle-seat Pull cycle a local write on a Pull plane
/// ran: the self-subject offering Pull on that plane only.
pub const BUNDLE_PULL_CYCLE_WRITE: &str = "cycle_write";
/// CIRISEdge#971 (d) — first contact ran out of quick tries with a seat that
/// does not yet hold our key and route; the ordinary timer asks from then on.
pub const BUNDLE_PULL_FIRST_CONTACT_GAVE_UP: &str = "first_contact_gave_up";
/// CIRISEdge#971 (d) — a Pull of this node's own rows (uncharged at the seat).
pub const BUNDLE_PULL_SELF: &str = "pull_self";
/// CIRISEdge#971 (d) — a Pull of the seat's own rows (uncharged at the seat).
pub const BUNDLE_PULL_SEAT: &str = "pull_seat";
/// CIRISEdge#971 (d) — a Pull of this node's owner's rows (one charged lookup).
pub const BUNDLE_PULL_OWNER: &str = "pull_owner";
/// CIRISEdge#971 (d) — a Pull not sent: the seat's throttle hint still runs.
pub const BUNDLE_PULL_HELD_BACK: &str = "held_back";
/// CIRISEdge#971 (d) — a no-consent seat answered a Pull about this node.
pub const BUNDLE_PULL_ANSWER_SELF: &str = "answer_self";
/// CIRISEdge#971 (d) — a no-consent seat answered a Pull about itself.
pub const BUNDLE_PULL_ANSWER_SEAT: &str = "answer_seat";
/// CIRISEdge#971 (d) — a no-consent seat answered a Pull about our owner.
pub const BUNDLE_PULL_ANSWER_OWNER: &str = "answer_owner";
/// CIRISEdge#971 (d) — a no-consent seat answered a Pull about anyone else:
/// only a host's own lookup (`pull_subject_testimony`) asks one; (d) never
/// does. Non-zero means the host is looking people up at a seat.
pub const BUNDLE_PULL_ANSWER_OTHER: &str = "answer_other";
/// CIRISEdge#971 (d) — a no-consent seat answered a Pull with a throttle.
pub const BUNDLE_PULL_ANSWER_THROTTLED: &str = "answer_throttled";
/// Every `bundle_pull` key.
pub const BUNDLE_PULL_LABELS: &[&str] = &[
    BUNDLE_PULL_CYCLE_FIRST_CONTACT,
    BUNDLE_PULL_CYCLE_TIMER,
    BUNDLE_PULL_CYCLE_KICK,
    BUNDLE_PULL_CYCLE_WRITE,
    BUNDLE_PULL_FIRST_CONTACT_GAVE_UP,
    BUNDLE_PULL_SELF,
    BUNDLE_PULL_SEAT,
    BUNDLE_PULL_OWNER,
    BUNDLE_PULL_HELD_BACK,
    BUNDLE_PULL_ANSWER_SELF,
    BUNDLE_PULL_ANSWER_SEAT,
    BUNDLE_PULL_ANSWER_OWNER,
    BUNDLE_PULL_ANSWER_OTHER,
    BUNDLE_PULL_ANSWER_THROTTLED,
];
/// Every `initiator_peers` key.
pub const INITIATOR_PEERS_LABELS: &[&str] = &[
    INITIATOR_PEERS_HOST,
    INITIATOR_PEERS_BUNDLE,
    INITIATOR_PEERS_HOMED,
];
/// Every `advertise` key.
pub const ADVERTISE_LABELS: &[&str] = &[
    ADVERTISE_NOT_ADVERTISABLE,
    ADVERTISE_AWAITS_REQUEST,
    ADVERTISE_REOFFERED_AFTER_SKIP,
    ADVERTISE_WATERMARK_REWOUND,
    ADVERTISE_WATERMARK_EVICTED,
    ADVERTISE_READ_FAILED,
    ADVERTISE_RESWEEP_CYCLE_COMPLETED,
    ADVERTISE_RESWEEP_CYCLE_OVERDUE,
    ADVERTISE_SEND_SET_MEMO_HIT,
    ADVERTISE_SEND_SET_READ,
    ADVERTISE_SEND_SET_INVALIDATED,
    ADVERTISE_SEND_SET_DROPPED_LIVE,
    ADVERTISE_SEND_SET_EXPIRED,
    ADVERTISE_SEND_SET_LOOKUP_HIT,
    ADVERTISE_SEND_SET_LOOKUP_JOINED,
    ADVERTISE_SEND_SET_READ_MISS,
    ADVERTISE_SEND_SET_READ_INVALIDATED,
    "rows.consent.listed_required",
    "rows.consent.listed_head",
    "rows.consent.listed_history",
    "rows.consent.not_advertisable",
    "rows.consent.withheld",
    "rows.consent.withheld_reach",
    "rows.consent.withheld_first_contact",
    "rows.consent.withheld_row",
    "rows.consent.duplicate",
    "rows.consent.awaits_request",
    "rows.consent.offered",
    "rows.self_collective.listed_required",
    "rows.self_collective.listed_head",
    "rows.self_collective.listed_history",
    "rows.self_collective.not_advertisable",
    "rows.self_collective.withheld",
    "rows.self_collective.withheld_reach",
    "rows.self_collective.withheld_first_contact",
    "rows.self_collective.withheld_row",
    "rows.self_collective.duplicate",
    "rows.self_collective.awaits_request",
    "rows.self_collective.offered",
    "rows.family.listed_required",
    "rows.family.listed_head",
    "rows.family.listed_history",
    "rows.family.not_advertisable",
    "rows.family.withheld",
    "rows.family.withheld_reach",
    "rows.family.withheld_first_contact",
    "rows.family.withheld_row",
    "rows.family.duplicate",
    "rows.family.awaits_request",
    "rows.family.offered",
    "rows.first_contact.listed_required",
    "rows.first_contact.listed_head",
    "rows.first_contact.listed_history",
    "rows.first_contact.not_advertisable",
    "rows.first_contact.withheld",
    "rows.first_contact.withheld_reach",
    "rows.first_contact.withheld_first_contact",
    "rows.first_contact.withheld_row",
    "rows.first_contact.duplicate",
    "rows.first_contact.awaits_request",
    "rows.first_contact.offered",
    "rows.commons.listed_required",
    "rows.commons.listed_head",
    "rows.commons.listed_history",
    "rows.commons.not_advertisable",
    "rows.commons.withheld",
    "rows.commons.withheld_reach",
    "rows.commons.withheld_first_contact",
    "rows.commons.withheld_row",
    "rows.commons.duplicate",
    "rows.commons.awaits_request",
    "rows.commons.offered",
    "rows.none.listed_required",
    "rows.none.listed_head",
    "rows.none.listed_history",
    "rows.none.not_advertisable",
    "rows.none.withheld",
    "rows.none.withheld_reach",
    "rows.none.withheld_first_contact",
    "rows.none.withheld_row",
    "rows.none.duplicate",
    "rows.none.awaits_request",
    "rows.none.offered",
];
/// Every `link_stall` key.
pub const LINK_STALL_LABELS: &[&str] = &[
    LINK_STALL_ZERO_LANDED_SEND,
    LINK_STALL_CLOSED,
    LINK_STALL_RETIRED_DIRECT,
    LINK_STALL_HELD_PEER_ALIVE,
];
/// Every `direct_link_upgrade_guarded` key.
pub const UPGRADE_GUARDED_LABELS: &[&str] = &[UPGRADE_GUARDED_POOL, UPGRADE_GUARDED_SHIP];
/// Every `peer_binding` key.
pub const PEER_BINDING_LABELS: &[&str] = &[
    PEER_BINDING_TRANSPORT_KEY_HEALED,
    PEER_BINDING_DIAL_KEY_FROM_ANNOUNCE,
    PEER_BINDING_LINK_PROOF_REFUSED,
    PEER_BINDING_PRIMED,
    PEER_BINDING_PRIME_REFUSED,
    PEER_BINDING_ATTRIBUTION_SHARED,
    PEER_BINDING_ATTRIBUTION_BY_CLAIM,
    PEER_BINDING_ATTRIBUTION_BY_NODE,
];

/// CIRISEdge P0 telemetry (CIRISServer `FSD/UNIFIED_TELEMETRY.md` §4) — the
/// upper bounds, in seconds, of
/// [`EdgeMetrics::replication_round_duration_seconds`]'s buckets. A final
/// `+Inf` bucket is implicit. OTel/Prometheus metric name:
/// [`REPLICATION_ROUND_DURATION_METRIC`].
pub const REPLICATION_ROUND_DURATION_BUCKETS_SECONDS: &[f64] =
    &[0.1, 0.5, 1.0, 5.0, 15.0, 60.0, 300.0];

/// The exported name of the round-duration histogram (`_bucket` / `_count` /
/// `_sum` series, label `kind`).
pub const REPLICATION_ROUND_DURATION_METRIC: &str = "edge_replication_round_duration_seconds";

/// CIRISEdge P0 telemetry — the upper bounds, in seconds, of
/// [`EdgeMetrics::sweep_permit_wait_seconds`]'s buckets. A final `+Inf`
/// bucket is implicit. Metric name: [`SWEEP_PERMIT_WAIT_METRIC`].
pub const SWEEP_PERMIT_WAIT_BUCKETS_SECONDS: &[f64] = &[0.01, 0.1, 1.0, 5.0, 30.0];

/// The exported name of the advertise-sweep permit-wait histogram.
pub const SWEEP_PERMIT_WAIT_METRIC: &str = "edge_sweep_permit_wait_seconds";

/// A fixed-bucket duration histogram: one counter per bucket plus a `+Inf`
/// bucket, a count and an exact nanosecond sum. No histogram crate — the
/// buckets are fixed at the call site's `const`, so recording is an index
/// search over a handful of bounds and two additions.
///
/// The bounds are passed in rather than stored so `Default` (which
/// [`EdgeMetrics`] derives) is the empty histogram; the counts grow to
/// `bounds.len() + 1` on the first observation.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FixedHistogram {
    /// NON-cumulative per-bucket counts; the last entry is `+Inf`.
    counts: Vec<u64>,
    /// Exact sum of every observation, in nanoseconds (saturating).
    sum_ns: u64,
}

impl FixedHistogram {
    /// Record one observation of `d` against `bounds` (ascending seconds).
    /// A value lands in the FIRST bucket whose bound is `>=` it (Prometheus
    /// `le` semantics); one above every bound lands in `+Inf`.
    pub fn observe(&mut self, bounds: &[f64], d: std::time::Duration) {
        if self.counts.len() != bounds.len() + 1 {
            self.counts.resize(bounds.len() + 1, 0);
        }
        let secs = d.as_secs_f64();
        let idx = bounds
            .iter()
            .position(|b| secs <= *b)
            .unwrap_or(bounds.len());
        self.counts[idx] = self.counts[idx].saturating_add(1);
        let ns = u64::try_from(d.as_nanos()).unwrap_or(u64::MAX);
        self.sum_ns = self.sum_ns.saturating_add(ns);
    }

    /// The point-in-time projection, with CUMULATIVE bucket counts as a
    /// Prometheus/OTel exporter emits them.
    #[must_use]
    pub fn snapshot(&self, bounds: &'static [f64]) -> HistogramSnapshot {
        let mut cumulative = Vec::with_capacity(bounds.len() + 1);
        let mut running = 0u64;
        for i in 0..=bounds.len() {
            running = running.saturating_add(self.counts.get(i).copied().unwrap_or(0));
            cumulative.push(running);
        }
        #[allow(clippy::cast_precision_loss)]
        let sum_seconds = self.sum_ns as f64 / 1e9;
        HistogramSnapshot {
            bounds,
            cumulative,
            count: running,
            sum_seconds,
        }
    }
}

/// Snapshot of one [`FixedHistogram`].
#[derive(Debug, Clone, PartialEq)]
pub struct HistogramSnapshot {
    /// The finite upper bounds, seconds, ascending.
    pub bounds: &'static [f64],
    /// CUMULATIVE count per bucket: `cumulative[i]` = observations `<=
    /// bounds[i]`; the final entry (index `bounds.len()`) is `+Inf` and
    /// equals [`Self::count`].
    pub cumulative: Vec<u64>,
    /// Number of observations (`_count`).
    pub count: u64,
    /// Sum of every observation in seconds (`_sum`).
    pub sum_seconds: f64,
}

impl HistogramSnapshot {
    /// `(le label, cumulative count)` for every bucket including `+Inf`,
    /// as the bindings and an exporter render them (`"0.1"`, …, `"+Inf"`).
    #[must_use]
    pub fn buckets(&self) -> Vec<(String, u64)> {
        let mut out: Vec<(String, u64)> = self
            .bounds
            .iter()
            .zip(&self.cumulative)
            .map(|(b, n)| (format!("{b}"), *n))
            .collect();
        out.push(("+Inf".to_string(), self.count));
        out
    }
}

#[derive(Debug, Clone, Default)]
pub struct EdgeMetrics {
    /// Per-[`MessageType`] count of envelopes the local edge has
    /// successfully signed + offered to a transport (or enqueued, for
    /// durable / mandatory / federation classes). Incremented at the
    /// success exit of [`crate::Edge::send`] / `send_durable` /
    /// `send_mandatory` / `send_federation`.
    pub envelopes_sent_total: Arc<RwLock<HashMap<MessageType, u64>>>,
    /// Per-[`MessageType`] count of envelopes the local edge has
    /// successfully verified at the inbound path. Incremented in
    /// `dispatch_inbound` after a successful `VerifyPipeline::verify`,
    /// keyed on the verified envelope's `message_type` field.
    pub envelopes_received_total: Arc<RwLock<HashMap<MessageType, u64>>>,
    /// Per-(transport, error-class) count of failed sends. The
    /// `String` is the snake-case error class produced by the same
    /// `transport_error_class` mapping the reachability tracker uses
    /// (`unreachable`, `timeout`, `config`, `io`, `body_too_large`,
    /// `peer_blackholed`).
    pub send_failures_total: Arc<RwLock<HashMap<(TransportId, String), u64>>>,
    /// Per-[`VerifyErrorClass`] count of inbound verify rejects.
    /// Incremented in `dispatch_inbound` when `VerifyPipeline::verify`
    /// returns `Err`.
    pub verify_failures_total: Arc<RwLock<HashMap<VerifyErrorClass, u64>>>,
    /// Counter — cumulative durable enqueues per delivery class, never
    /// decremented. Until CIRISEdge#845 this was reported under the name
    /// `durable_queue_depth`; the resident depth now comes from persist's
    /// `outbound_counts` (see [`crate::outbound::resident_depth`]).
    pub durable_enqueued_total: Arc<RwLock<HashMap<DeliveryClass, u64>>>,
    /// Per-transport byte count for inbound frames. Incremented by
    /// the inbound listener side when it pushes an [`crate::transport::InboundFrame`].
    /// Application envelopes only, once per envelope; the wire is
    /// [`Self::wire_bytes`].
    pub transport_bytes_in_total: Arc<RwLock<HashMap<TransportId, u64>>>,
    /// Per-transport byte count for outbound envelopes. Incremented
    /// at the success exit of [`crate::transport::Transport::send`]
    /// invocations (`Edge::send` direct path, durable dispatcher loop).
    /// Application envelopes only, once per envelope; the wire is
    /// [`Self::wire_bytes`].
    pub transport_bytes_out_total: Arc<RwLock<HashMap<TransportId, u64>>>,
    /// CIRISEdge#1025 — every byte that crossed an edge interface, by
    /// `(transport, plane)`: interface truth folded from leviculum's I/O
    /// counters, attributed at the E1 seal and the HTTP envelope sites
    /// ([`crate::wire_bytes`]). `transport_wire_bytes_{in,out}_total`.
    pub wire_bytes: Arc<crate::wire_bytes::WireBytes>,
    /// CIRISEdge#1025 — links by transport and direction, distinct peers per
    /// hour and day, the top peers by wire bytes, and link lifetimes
    /// ([`crate::link_census`]).
    pub link_census: Arc<crate::link_census::LinkCensus>,
    /// Gauge — per-(peer, medium) reachability ratio. Mirror of the
    /// reachability tracker; consumers can read the mirror without
    /// reaching across to [`crate::ReachabilityTracker`].
    pub peer_reachability_ratio: Arc<RwLock<HashMap<(String, String), f64>>>,
    /// CIRISEdge#48-B (v0.19.6) — count of inbound envelopes dropped
    /// at `dispatch_inbound` because the verified sender's trust
    /// score fell below [`crate::EdgeConfig::trust_threshold`].
    /// Incremented only on the dispatch-time drop path; envelopes
    /// admitted at-or-above threshold do NOT touch this counter.
    /// Single `Arc<AtomicU64>` (not a per-key bag) — the offending
    /// `signing_key_id` already rides on the matching
    /// `EventKind::TrustShortCircuited` event.
    pub inbound_dropped_low_trust: Arc<std::sync::atomic::AtomicU64>,
    /// CIRISEdge#370 — per-[`RoundOutcome`] count of anti-entropy
    /// replication rounds the scheduler has driven to a terminal state
    /// (Completed / Refused / TimedOut / Error). Incremented once per
    /// round by [`crate::replication::runtime::ReplicationRuntime::start`]'s
    /// scheduler event-sink consumer, active only when a live metrics
    /// handle is set on [`crate::replication::ReplicationRuntimeConfig`].
    /// A `timed_out` share that climbs with active-peer count is the
    /// field signature of the transport concurrency ceiling — the whole
    /// reason this counter exists.
    pub replication_round_outcomes_total: Arc<RwLock<HashMap<RoundOutcome, u64>>>,
    /// CIRISEdge#373 — cumulative count of inbound replication frames dropped
    /// because the target coordinator's bounded inbound channel was full
    /// (`RegistryError::BackPressure`). Before this counter the drop was a bare
    /// `tracing::warn!` — 100% of a churning mobile's Attestation trace was
    /// destroyed *silently*. CIRISEdge#634: the WARN names the ROLE whose inbox
    /// was full — a responder's means its driver stalled on a reply send long
    /// enough to park the drain (pairs with #370: the round would also show
    /// `timed_out`); an initiator's means replies outran the round being
    /// driven. Pre-#634 every drop read as the former while most were a
    /// peer's round-open queuing into an initiator nobody was draining.
    /// Single `Arc<AtomicU64>`; the offending peer + kind + role ride the
    /// matching throttled WARN.
    pub replication_inbound_backpressure_drops: Arc<std::sync::atomic::AtomicU64>,
    /// CIRISEdge#662 — the same drops, by the ROLE whose inbox was full
    /// (`"responder"` / `"initiator"`). The total could not say which; the
    /// canonical's 76-a-day were all responder-side, and that is the question
    /// the issue asked.
    pub replication_inbound_backpressure_drops_by_role: Arc<RwLock<HashMap<String, u64>>>,
    /// CIRISEdge#634 — cumulative inbound CRPL frames routed to a RESPONDER
    /// (the peer's round: an initiator-marked v3 frame or a legacy v1/v2 one).
    /// Pairs with `replication_routed_to_initiator_total`: on a healthy mutual
    /// pair BOTH climb; a node that only ever sees one side has the other
    /// direction dark.
    pub replication_routed_to_responder_total: Arc<std::sync::atomic::AtomicU64>,
    /// CIRISEdge#634 — cumulative inbound CRPL replies routed into one of our
    /// INITIATORS' round inboxes (a responder-marked v3 frame naming a round
    /// we are driving).
    pub replication_routed_to_initiator_total: Arc<std::sync::atomic::AtomicU64>,
    /// CIRISEdge#634 — cumulative CRPL replies DROPPED at the registry because
    /// they answered no round we are driving (`ReplyDropReason`: no initiator /
    /// no round in flight / round mismatch). Pre-#634 these frames queued into
    /// an initiator's channel and read as "a responder reply stalled". One per
    /// timed-out round from a slow peer is the honest steady state; a value
    /// climbing while `round_outcomes_total[completed]` does not is a peer
    /// answering rounds too late to count.
    pub replication_reply_dropped_total: Arc<std::sync::atomic::AtomicU64>,
    /// CIRISEdge#636 — bootstrap-door decisions per outcome label
    /// (`attributed` / `unbound` / `not_applicable`): how each bootstrap-kind
    /// Deliver on an identified link was attributed. A healthy first contact
    /// shows a few `unbound` (the records that carry the binding, before persist
    /// admits it) then `attributed`; `not_applicable` is the steady state (the
    /// link was attributed by its announce before any Deliver). The door never
    /// drops, so there is no drop label.
    pub bootstrap_door_outcomes: Arc<RwLock<HashMap<&'static str, u64>>>,
    /// CIRISEdge#728 — inbound frames the Reticulum transport REFUSED at its
    /// receive-side choke point (`drop_inbound`, #425), by the low-cardinality
    /// reason tag. Today's one counted tag is `identity_frame_on_scoped_link`:
    /// a replication / announce / bundle frame that arrived on a link dialled
    /// to a scope-derived address (`FSD/CIRIS_EDGE_TRANSPORT.md` §3.5). A
    /// non-zero count names a peer whose sender still selects links by peer
    /// alone (pre-#728); it is never the generic attribution miss.
    pub transport_inbound_drops: Arc<RwLock<HashMap<&'static str, u64>>>,
    /// CIRISEdge#683 — the opaque-plane first-contact door, per label
    /// (`FIRST_CONTACT.md` §2.2): `first_contact_admitted`,
    /// `first_contact_known_key`, every `first_contact_*` refusal, and
    /// `first_contact_unsolicited_introductions` on the requester's side. The
    /// refusals are drops; this ledger is how an operator reads them.
    pub first_contact_outcomes: Arc<RwLock<HashMap<&'static str, u64>>>,
    /// CIRISEdge#805 item 4 — the A/V plane on the live node, by label
    /// (`AV_*` constants in this module): frames sent on A/V links and each
    /// way a send was refused (`av_send_refused_chunk_too_large` is the
    /// #720 named refusal), A/V links that arrived, frames delivered to the
    /// transport's A/V sink, and each way an inbound A/V frame was dropped
    /// (`av_inbound_dropped_queue_full` is the never-block overflow policy).
    /// Every `av_inbound_dropped_*` label is a drop.
    pub av_plane: Arc<RwLock<HashMap<&'static str, u64>>>,
    /// CC 5.3.3.5 E1 — the per-link transit seal, by label (`LINK_SEAL_*`
    /// constants in this module): links keyed (`link_seal_initiated` /
    /// `link_seal_accepted`), each named refusal, and each dropped frame.
    pub link_seal: Arc<RwLock<HashMap<&'static str, u64>>>,
    /// CC 5.4.3 — link shaping, by label (`LINK_SHAPING_*` constants in
    /// this module): offers, agreements, refusals, real and cover frames.
    pub link_shaping: Arc<RwLock<HashMap<&'static str, u64>>>,
    /// The Attestation advertise's own ledger, by label (`ADVERTISE_*`
    /// constants in this module): rows the projection filter skipped, rows
    /// re-offered after being skipped, watermark rewinds on an advertise
    /// input change, and re-sweep cycles completed / overdue.
    pub advertise: Arc<RwLock<HashMap<&'static str, u64>>>,
    /// CIRISEdge#971 — how replication frames reached their peer, and what
    /// the path seeks a dial raised cost, by label (`REPLICATION_REACH_*`).
    pub replication_reach: Arc<RwLock<HashMap<&'static str, u64>>>,
    /// CIRISEdge#971 (d) — bundle-seat Pull cycles by cause and Pulls by
    /// subject (`BUNDLE_PULL_*`).
    pub bundle_pull: Arc<RwLock<HashMap<&'static str, u64>>>,
    /// CIRISEdge#971 — the distinct peers this node opens replication rounds
    /// toward, by where they came from (`INITIATOR_PEERS_*`). A gauge: set,
    /// not counted. All zero on a device with nobody to round with.
    pub initiator_peers: Arc<RwLock<HashMap<&'static str, u64>>>,
    /// 45.1.9 (attribution) — every lookup through a hot-path memo, by
    /// `<memo>.<reason>` (`MEMO_READ_*`).
    pub memo_reads: Arc<RwLock<HashMap<&'static str, u64>>>,
    /// 45.1.9 (attribution) — the sizes of the sets and indexes hot paths
    /// walk (`STRUCTURE_SIZE_*`). A gauge, set where the structure changes.
    pub structure_sizes: Arc<RwLock<HashMap<&'static str, u64>>>,
    /// CIRISEdge#805 item 8 — direct links (leviculum#70) by label
    /// (`DIRECT_LINK_*` constants in this module): proposals made, skipped
    /// and refused, and each outcome. Every `direct_link_failed_*` label is a
    /// proposal that ended without a direct path, the link untouched.
    pub direct_link: Arc<RwLock<HashMap<&'static str, u64>>>,
    /// The peer bindings a dial checks link proofs against, by label
    /// (`PEER_BINDING_*` constants in this module): wrong keys healed,
    /// corrected at dial, refused at prime, and proofs that failed.
    pub peer_binding: Arc<RwLock<HashMap<&'static str, u64>>>,
    /// CIRISEdge#930 — the key-plane listings' cost ledger, by label
    /// (`KEY_PLANE_*` constants in this module): listings, store sweeps,
    /// subject reads, memo hits, change-probe reads and rows, invalidations,
    /// rebuilds and the wall time spent reading.
    pub key_plane_sweep: Arc<RwLock<HashMap<&'static str, u64>>>,
    /// CIRISEdge#971 — sweep-gate acquires by call site (`SWEEP_PERMIT_*`).
    pub sweep_permits: Arc<RwLock<HashMap<&'static str, u64>>>,
    /// CIRISEdge#971 — the holdings index's counters, by `HOLDINGS_*` label.
    pub holdings_index: Arc<RwLock<HashMap<&'static str, u64>>>,
    /// CIRISEdge#971 — the holdings index's gauges, by `HOLDINGS_GAUGE_*`
    /// label: set size, status, source of the last answer, last drain time.
    pub holdings_index_gauge: Arc<RwLock<HashMap<&'static str, u64>>>,
    /// v44 LTS — the persisted-standing refresh by label
    /// (`PERSISTED_STANDING_*` constants in this module): passes, their wall
    /// time, ticks skipped, passes cut, sweeps and rows walked.
    pub persisted_standing: Arc<RwLock<HashMap<&'static str, u64>>>,
    /// CIRISEdge#926 — the link stall guard by label (`LINK_STALL_*`
    /// constants in this module): zero-landing Channel sends, and the dead
    /// links it closed or moved off a punched path.
    pub link_stall: Arc<RwLock<HashMap<&'static str, u64>>>,
    /// v44 — Resources kept off a link with an upgrade in flight, by
    /// `UPGRADE_GUARDED_*` label.
    pub direct_link_upgrade_guarded: Arc<RwLock<HashMap<&'static str, u64>>>,
    /// CIRISEdge#805 item 8 — peers with a direct path now, per reporting
    /// transport (keyed by its metrics source id, like `link_pool_sizes`).
    /// Read as [`Self::direct_links_active`] (the sum).
    pub direct_links_active: Arc<RwLock<HashMap<u64, u64>>>,
    /// CIRISEdge#640 — blob holders dropped from a pull's candidate set, by the
    /// router's refusal BRANCH (`ScopeRouteRefusal::reason_tag`):
    /// `blob_group_not_installed` (the host's lifecycle never installed the
    /// room — the remedy is an install), `blob_holder_not_in_group` (roster
    /// policy), `blob_holder_sealed_out` (a rotation closed before the holder
    /// re-keyed), `blob_no_address_table`, `blob_scope_undeterminable`,
    /// `blob_public_is_not_scoped`. Pre-#640 the first three were one number.
    pub blob_route_refusals: Arc<RwLock<HashMap<&'static str, u64>>>,
    /// CIRISEdge#640 — `BlobChunkFetch`es this node received and did not
    /// serve, by branch: the scope-admission tags (`blob_serve_scope_undeterminable`,
    /// `blob_serve_arrival_scope_insufficient`, `blob_serve_group_mismatch`, …)
    /// and `no_chunk_source_wired`. The serve-side twin of `blob_route_refusals`;
    /// the withhold ledger carries the same events keyed coarser.
    pub blob_serve_refusals: Arc<RwLock<HashMap<&'static str, u64>>>,
    /// CIRISEdge#771 — chunk serves whose DAG membership was answered by the
    /// LEGACY stream walk: a sealed `chunk_dag` manifest persist holds NO
    /// chunk→manifest link for (sealed or pulled before persist v53.1.0, and
    /// not yet re-related by CIRISPersist#994's backfill, or one this node
    /// cannot open). One per chunk served through it, so the fallback's
    /// sunset is measured in the field: it shrinks with #994's backfill, and
    /// what remains after it is the set of manifests no keyholder re-related.
    pub blob_serve_legacy_dag_walks: Arc<std::sync::atomic::AtomicU64>,
    /// CIRISEdge#718 (CC 5.4.6 at `4fd2e9e`, CIRISConstitution#132) — which link
    /// each scoped body rode, chosen ONCE per send from the path table:
    /// `send:derived_address` (a one-hop path — the zero-observer path),
    /// `send:identity_link` (only a forwarder's path — the members' E2E
    /// identity-plane link, the room discriminated inside it),
    /// `send:path_unknown_derived` (no path — never a forwarder on a guess);
    /// and on the serve side `serve:identity_link_admitted` (a discriminator
    /// resolved to THIS node's own address and stamped as the arrival). Both
    /// branches are counted so neither can go silent; the refusals ride
    /// `blob_serve_refusals` (`blob_serve_discriminator_*`).
    pub blob_scoped_carriers: Arc<RwLock<HashMap<&'static str, u64>>>,
    /// CIRISEdge#646 — where a pull found its holders, by `scope:source`:
    /// `self:author_nodes` / `family:author_nodes` (the row's author's nodes,
    /// no discovery — CC 5.2) vs `community:claim_index` /
    /// `federation:claim_index` (`list_holders`). The one line that proves a
    /// self/family pull never touched the directory.
    pub blob_pull_sources: Arc<RwLock<HashMap<&'static str, u64>>>,
    /// CIRISEdge#717 — pulls that fetched (or would have fetched) bytes and
    /// refused to STORE them, by reason: `size_mismatch` (a whole blob whose
    /// length is not the one its pointer implies, CC 5.3.2.5) and the DAG
    /// pull's rungs (`FSD/CONTENT_TRANSFER.md` §6.7): `dag_manifest_mismatch`,
    /// `dag_total_size_mismatch`, `dag_over_cap`, `dag_chunk_mismatch`,
    /// `dag_chunk_missing` (`blob_swarm::DagPullRefusal::tag`). Nothing is
    /// stored on any; a non-zero count is a file that is not on this device.
    pub blob_pull_refusals: Arc<RwLock<HashMap<&'static str, u64>>>,
    /// CIRISEdge#739 — the chunk-DAG pull's per-phase clock, `(total ns,
    /// samples)` by phase, so a run can say WHERE a pull's time went rather
    /// than only how long it took (`FSD/CONTENT_TRANSFER.md` §6.7.5). On the
    /// PULLING node: `dag_fetch_wait` (dispatch of a chunk request → its
    /// verified bytes in hand: the wire, the holder's serve, and this node's
    /// inbound verify), `dag_adopt` (`adopt_sealed_chunk`), `dag_promote`;
    /// on any node: `inbound_verify_chunk_body` (the hybrid verify + body
    /// parse of a `BlobChunkBody` envelope) and `serve_chunk` (a
    /// `BlobChunkFetch` answered: the store read, the signed response, the
    /// send). A closed key set; each key is a `&'static str` at its one
    /// producer.
    pub blob_dag_phases: Arc<RwLock<HashMap<&'static str, (u64, u64)>>>,
    /// CIRISEdge#739 — the chunk-DAG pull's chunk ledger by outcome:
    /// `adopted` (fetched, verified, `adopt_sealed_chunk` returned),
    /// `skipped_held` (already at its position with the manifest's sha when
    /// the walk started — a resume), `in_flight_peak` (the most requests the
    /// pipeline had outstanding at once, a gauge kept as a high-water mark).
    /// `adopted` summed across a pull and its resumes equals the manifest's
    /// chunk count exactly once — the witness for "each chunk adopted exactly
    /// once".
    pub blob_dag_chunks: Arc<RwLock<HashMap<&'static str, u64>>>,
    /// CIRISEdge#763 (CC 6.1.5.3), persist v55 (CIRISPersist#989) — what each
    /// durability pass found, per file in this node's audience, by tag
    /// (`DURABILITY_*`): a `here` filed (absent, lapsed or stale), a `here`
    /// already live and fresh (since v55 the write doors file it), a `none`
    /// filed for a lost copy, a report persist refused, a repair queued, bytes
    /// a takedown withholds (nothing filed or repaired).
    pub durability_custody: Arc<RwLock<HashMap<&'static str, u64>>>,
    /// CIRISEdge#738 — CC 5.3.3.6 delivery receipts for files, by tag
    /// (`receipts`): `emitted` / `not_emitted_*` on the receiving node;
    /// `admitted` and the named refusals (`receipt_root_unpublished`,
    /// `receipt_tree_size_short`, `receipt_epoch_mismatch`,
    /// `receipt_signer_not_member`, `receipt_duplicate`, `receipt_malformed`,
    /// `receipt_file_unknown`, `receipt_substrate`) on the author's; and
    /// `re_offer_suppressed_receipted` — a row not re-offered to a peer that
    /// receipted it in full.
    pub delivery_receipts: Arc<RwLock<HashMap<&'static str, u64>>>,
    /// CIRISEdge#530 — cumulative count of UNRETAINED peer bindings evicted from
    /// the live announce-intake map under **capacity backpressure** (the
    /// `MAX_PEERS` cap in `transport::reticulum`).
    ///
    /// The house pattern for this table class (leviculum#49) requires that
    /// evictions-under-pressure are **never silent**: a fleet sitting at cap is
    /// otherwise indistinguishable from a fleet with room, and the only prior
    /// signal was a `tracing::debug!` that production does not run at. A
    /// monotonically climbing value means announce intake is saturated and the
    /// node is shedding the least-recently-seen advisory routing hints — benign
    /// in isolation (the mesh re-announces, and an Advisory binding is a routing
    /// hint, never trust), but the field signature of advisory-admit pollution
    /// (an attacker or a QA runner minting keypairs) when it climbs fast.
    ///
    /// Counts ONLY pressure evictions of the unretained (`Advisory`) population.
    /// A `Rooted` binding is pinned and never evicted, so it can never appear
    /// here. Single `Arc<AtomicU64>` (not a per-key bag) — the evicted `key_id`
    /// rides on the matching throttled DEBUG line, and keying by peer would make
    /// cardinality grow with exactly the pollution this counts.
    pub announce_intake_evictions: Arc<std::sync::atomic::AtomicU64>,
    /// CIRISEdge#809 — packets the Reticulum transport dropped on arrival,
    /// as leviculum reports them (`NodeEvent::PacketDropped`, v0.29). One
    /// counter for every `DropReason` — duplicates, no path, IFAC, announce
    /// replay / rate limit / over-max-hops — the reason rides the matching
    /// DEBUG line. Nonzero is routine on a busy mesh; a step change is the
    /// signal (a flood, a misconfigured IFAC, a path table gone cold).
    pub transport_packets_dropped: Arc<std::sync::atomic::AtomicU64>,
    /// CIRISEdge#809 / leviculum#49 — identity-cap evictions in leviculum's
    /// known-destinations store, polled from
    /// `ReticulumNode::known_destination_evictions()` whenever the transport
    /// readback runs. A rising value means the node runs at its cap and the
    /// UNRETAINED, least-recently-used destinations are the ones going; a
    /// retained (load-bearing) destination is never evicted, so it never
    /// counts here. Zero on a node with room.
    ///
    /// One entry PER TRANSPORT INSTANCE (keyed by the transport's
    /// process-unique metrics source id), summed on read: an Edge may hold
    /// several Reticulum transports, each with its own node and its own
    /// cumulative count, and a single stored value would let the last
    /// refresh overwrite the others and move the total backward (Codex,
    /// #810).
    pub known_destination_evictions: Arc<RwLock<HashMap<u64, u64>>>,
    /// CIRISEdge#541/#805 — Reticulum transports whose federation signer is
    /// NOT the identity they advertise: 1 per such transport (keyed by its
    /// metrics source id, as `known_destination_evictions` is), summed on
    /// read. Such a node publishes its signed route and transit KEX pair
    /// under the signer's id while peers know it by the advertised one, so
    /// peers cannot root it or key an A/V hop to it. Zero on a correctly
    /// wired host; the fix is the host's (pass the advertised id's signer).
    pub transport_signer_id_mismatch: Arc<RwLock<HashMap<u64, u64>>>,
    /// CIRISEdge#819 — the Reticulum dial pools' size, ONE entry PER
    /// TRANSPORT INSTANCE (keyed by its metrics source id, as
    /// `known_destination_evictions` is): `(total pooled links, the most
    /// pooled for any one destination)`, set by that transport's pool reaper
    /// each pass. Read as [`Self::link_pool_links`] (the sum) and
    /// [`Self::link_pool_max_per_destination`] (the max), so one transport's
    /// pass never overwrites another's (Codex, #821). A gauge: steady under
    /// load and back toward zero when quiet; a climb that never comes back
    /// down is the #819 link leak.
    pub link_pool_sizes: Arc<RwLock<HashMap<u64, (u64, u64)>>>,
    /// CIRISEdge#819 — pooled links closed because they sat idle past the
    /// pool's idle bound.
    pub link_pool_closed_idle_expired: Arc<std::sync::atomic::AtomicU64>,
    /// CIRISEdge#819 — pooled links closed because their destination's pool
    /// already held its cap of idle lanes.
    pub link_pool_closed_pool_full: Arc<std::sync::atomic::AtomicU64>,
    /// CIRISEdge#819 — pooled links dropped from a pool because the link
    /// itself closed (the peer, leviculum's reap, or another teardown).
    pub link_pool_closed_link_closed: Arc<std::sync::atomic::AtomicU64>,
    /// CIRISEdge#853 — established Reticulum links by direction, ONE entry PER
    /// TRANSPORT INSTANCE (keyed by its metrics source id, as
    /// `link_pool_sizes` is): `(inbound, outbound)` — links a peer opened to
    /// this node, and links this node dialled. Set on every link establish and
    /// close. Read as [`Self::inbound_links`] / [`Self::outbound_links`]. An
    /// `inbound` that climbs while the pools stay small is the #853 leak: the
    /// node is the responder for peers that never let their links go.
    pub link_directions: Arc<RwLock<HashMap<u64, (u64, u64)>>>,
    /// CIRISEdge#853 — INBOUND links that left this node, one counter per
    /// [`LinkCloseCause`] (indexed by [`LinkCloseCause::index`]). Every way a
    /// link leaves lands in exactly one cause, including `vanished`: a link
    /// the node no longer holds whose close edge never heard.
    pub inbound_link_closed: Arc<[std::sync::atomic::AtomicU64; LinkCloseCause::COUNT]>,
    /// CIRISEdge#853 — the same for OUTBOUND links (this node dialled them).
    pub outbound_link_closed: Arc<[std::sync::atomic::AtomicU64; LinkCloseCause::COUNT]>,
    /// CIRISEdge#627 — links that came up IDENTIFIED before their announcer had
    /// a binding. Under announce-on-link + inline Stage 1 this is 0 in steady
    /// state; nonzero means the ordering the design guarantees broke.
    pub link_before_binding: Arc<std::sync::atomic::AtomicU64>,
    /// CIRISEdge#627 — first-seen announces whose Stage 2 (rooting walk) was
    /// dropped at a full priority lane. Must read 0 in every harness run.
    pub announce_queue_drop_first_seen: Arc<std::sync::atomic::AtomicU64>,
    /// CIRISEdge#722 — reverse-path frames that SKIPPED Channel-first because
    /// they cut to more than `CHANNEL_FIRST_MAX_FRAGMENTS` and went straight to
    /// the Resource path. A routing decision, so it is counted (and logged) —
    /// before #722 it was a silent `filter`, indistinguishable in the log from a
    /// Channel send that never happened.
    pub channel_first_skipped_over_cap: Arc<std::sync::atomic::AtomicU64>,
    /// CIRISEdge#627 — Stage-1 latency of the most recent first-seen bind
    /// (announce receipt → binding installed + links bound), milliseconds.
    /// A gauge of the last value, not a histogram: the question it answers is
    /// "is Stage 1 still directory-free?" — it should sit at 0–2 ms.
    pub announce_to_binding_ms_last: Arc<std::sync::atomic::AtomicU64>,
    /// CIRISEdge#547 — unix seconds at which the last anti-entropy round
    /// TERMINATED. `0` means "no round has completed since boot".
    ///
    /// These exist to answer ONE question without touching the store: is this
    /// runtime still making progress? A canonical ran 22 hours hung — one thread
    /// in `wait_on_page_bit_common` holding persist's single connection mutex,
    /// six parked behind it — and went unnoticed because the health surface that
    /// would have reported it reads the store, so it was inside the failure it
    /// was meant to detect.
    ///
    /// PLAIN ATOMICS, deliberately, not the `RwLock<HashMap>` the counters
    /// beside them use. A liveness signal must share no lock with any path that
    /// can block on I/O; if it did, a convoy would make the liveness read hang
    /// exactly when its answer matters. Reading these can never block.
    pub last_round_completed_unix: Arc<std::sync::atomic::AtomicU64>,
    /// CIRISEdge#433 — the WITHHOLD LEDGER: per-[`WithholdReason`] count of rows
    /// a serving-path gate declined to serve. Shaped exactly like
    /// [`Self::send_failures_total`] (same `Arc<RwLock<HashMap<_, _>>>` lock
    /// discipline, same clone-on-snapshot). Before it, a node withholding every
    /// `trace:*` row from every peer was indistinguishable from a node with
    /// nothing to send — both reported zero. Now they differ: an idle node's
    /// ledger is empty, a withholding node's is not.
    pub withholds_by_reason: Arc<RwLock<HashMap<WithholdReason, u64>>>,
    /// CIRISEdge#433 — bounded ring ([`RECENT_WITHHOLDS_CAP`] entries, oldest
    /// evicted) of recent [`WithholdRecord`]s. The counter says HOW MANY and WHY;
    /// this says TO WHOM and ABOUT WHAT, at bounded cardinality and with no need
    /// to turn on debug logging in the field.
    pub recent_withholds: Arc<RwLock<VecDeque<WithholdRecord>>>,
    /// persist v24.2.0 / CIRISPersist#565 — the RECEIVE-plane mirror of the
    /// withhold ledger, kind axis: per-[`EnvelopeKind`] count of envelopes this
    /// node REFUSED to apply (the #425 choke's `ApplyOutcome::Refused`, every
    /// plane, typed-or-stringy alike). Same inversion, other direction: not
    /// "did anything fail?" but "did anything move, and if not, what stopped
    /// it?" — asked of what we were OFFERED rather than what we serve.
    pub apply_refusals_by_kind: Arc<RwLock<HashMap<EnvelopeKind, u64>>>,
    /// CIRISEdge#457 — the receive plane's ACCEPTED-apply counters, the last
    /// uncounted limb of the #433 arc: `apply_refusals_by_kind` booked
    /// refusals but nothing booked an accepted apply, so "applied all N" and
    /// "offered nothing" both read `{}`. Two distinct counters, never
    /// collapsed (the #433 distinct-states rule): `applied` = a NEW row that
    /// changed local state (`ApplyOutcome::Admitted`), `duplicate` = a row
    /// already held (`ApplyOutcome::Duplicate`, routine, no state change).
    /// Together with `apply_refusals_by_kind` the receive plane now answers
    /// "did anything arrive, and what happened to it" from a scrape.
    pub replication_applied_total: Arc<RwLock<HashMap<EnvelopeKind, u64>>>,
    /// CIRISEdge#457 — per-kind count of already-held rows an apply saw
    /// (`ApplyOutcome::Duplicate`). Distinct from `replication_applied_total`
    /// so "applied new" and "already had it" never collapse.
    pub replication_duplicate_total: Arc<RwLock<HashMap<EnvelopeKind, u64>>>,
    /// persist v24.2.0 / CIRISPersist#565 — the receive-plane mirror, reason
    /// axis for the one plane persist types today: Key-plane policy refusals
    /// counted by persist's STABLE token (`pubkey_swap`, `downgrade`, …; a
    /// closed, append-only 9-token contract — bounded cardinality by
    /// construction). Duplicate halves (`Unchanged`,
    /// `already_anchored_identical`) never count here: the receiver already
    /// holds what was offered. Extends per-plane as persist types more
    /// refusals.
    pub key_apply_refusals_by_reason: Arc<RwLock<HashMap<String, u64>>>,
    /// CIRISEdge#459 (persist v36.0.0 / CIRISPersist#624) — the receive-plane
    /// mirror, reason axis for the ATTESTATION plane: policy refusals counted by
    /// persist's stable `AttestationRefusalReason` token
    /// (`conflicting_attestation`, `store_conflict`; a closed, append-only
    /// contract — bounded cardinality by construction). The duplicate halves
    /// (`Unchanged`, `Deduplicated`, `already_present_identical`) never count
    /// here: the receiver already holds what was offered. The same-id-
    /// different-bytes conflict that used to read `federation_backend` (a raw
    /// SQL constraint) is now a named mesh fact.
    pub attestation_apply_refusals_by_reason: Arc<RwLock<HashMap<String, u64>>>,
    /// CIRISEdge#522 (persist v38.2.0) — the receive plane's **door-class**
    /// axis: per-[`crate::replication::bridge::ApplyRefusalClass`] count of
    /// applies refused by one of the three doors that moved in persist
    /// v38.2.0. Keyed by the class's stable `as_str()` token, so cardinality
    /// is bounded by that closed enum, never by traffic — the same contract
    /// [`Self::key_apply_refusals_by_reason`] holds on the Key plane.
    ///
    /// # The state this exists to make visible
    ///
    /// [`Self::apply_refusals_by_kind`] answers "how many Attestation applies
    /// were refused". After v38.2.0 that number silently mixes three
    /// different situations: a node mid-sync whose community roster has not
    /// landed yet (self-healing, expected, `retry_after_roster`), a
    /// peer pushing rows about third parties into a cohort plane
    /// (`third_party_row`, a policy verdict someone should read), and two
    /// authorities disagreeing about one `community_key_id`
    /// (`community_roster_fork`, a fork). Before this ledger they were one
    /// number and one WARN each; a transient refusal nobody could name is
    /// exactly the silent-narrowing class this repo keeps closing.
    ///
    /// Booked at the bridge's single `refuse` site, alongside — never instead
    /// of — the kind axis, so a class-carrying refusal appears on both.
    pub apply_refusals_by_class: Arc<RwLock<HashMap<String, u64>>>,
    /// persist v59.0.0 (sealed-transport floor) — the receive plane's ONE
    /// entry for persist's `federation_envelope_kind_retired`: a framed
    /// key-plane object (a key record, a key revocation, an identity
    /// occurrence, an occurrence revocation) a peer offered, refused TERMINAL
    /// and never applied, counted by persist's `retired_detail` label of the
    /// kind (`key`, `revocation`, `identity_occurrence`,
    /// `identity_occurrence_revocation`). Bounded by persist's retired set.
    /// Non-zero means a peer still speaks the pre-v59 key plane.
    pub envelope_kind_retired_refusals: Arc<RwLock<HashMap<String, u64>>>,
    /// CIRISEdge#858 — the refusal memory's park ledger (the bridge kept
    /// these as accessors only, so no scrape could see a park hold or fail):
    /// rows PARKED on a signer, per plane, since start (an absent `Key`, or an
    /// occurrence signer whose standing has not landed).
    pub rows_parked_on_signer: Arc<RwLock<HashMap<EnvelopeKind, u64>>>,
    /// CIRISEdge#858 — rows RELEASED from a park since start (a `Key` admit, a
    /// binding / occurrence admit, or the host's `release_signer` hook).
    pub signer_releases: Arc<std::sync::atomic::AtomicU64>,
    /// CIRISEdge#858 — wanted hashes the refusal memory dropped from a round's
    /// `want` since start: the traffic that did NOT happen.
    pub retry_suppressions: Arc<std::sync::atomic::AtomicU64>,
    /// CIRISEdge#858 — parks the park capacity evicted since start; each costs
    /// one re-ask of a row that still cannot verify.
    pub signer_park_evictions: Arc<std::sync::atomic::AtomicU64>,
    /// CIRISEdge#858 — gauges, set by the bridge after every change to the
    /// memory: `(rows remembered, total capacity, rows parked on a signer,
    /// park capacity)`. Read as [`Self::refusal_memory`].
    pub refusal_memory: Arc<RwLock<RefusalMemoryGauges>>,
    /// CIRISEdge#441 — the removal-receipt ledger (revocation-class rows'
    /// per-peer delivery states; the pull-plane's missing arrival
    /// instrument). Fed by the bridge's serve exit (offers) + the
    /// coordinator's Summary observer (protocol-native acks).
    pub removal_receipts: Arc<RwLock<RemovalReceiptLedger>>,
    /// CIRISEdge#433 — per-[`EnvelopeKind`] count of envelopes the REPLICATION
    /// plane sent to a peer: pushed (an initiator's Deliver beside its
    /// Summary) or delivered (an answer to a Diff or a Fetch), each row once,
    /// when its send returned. `replication_io` holds the per-direction
    /// detail. The mirror-image defect of the withhold blindness:
    /// [`Self::envelopes_sent_total`] is bumped only from `src/edge.rs`
    /// application/durable paths, so a node that moved 56 trace rows through
    /// anti-entropy rounds reported `envelopes_sent_total: 0` — reporting broken
    /// while working, exactly as the withhold ledger fixes working-while-reporting-
    /// idle. Keyed on the SAME [`EnvelopeKind`] the replication wire uses (one
    /// kind list, not two).
    pub replication_envelopes_served_total: Arc<RwLock<HashMap<EnvelopeKind, u64>>>,
    /// CIRISEdge P0 telemetry — wall time of each anti-entropy round the
    /// scheduler drives, per [`EnvelopeKind`], from the moment the round
    /// holds its round-gate permit to its outcome (completed, refused, timed
    /// out or errored — a round that failed slowly is the one to see).
    /// Buckets: [`REPLICATION_ROUND_DURATION_BUCKETS_SECONDS`]. Cardinality
    /// is bounded by the closed `EnvelopeKind` set.
    pub replication_round_duration_seconds: Arc<RwLock<HashMap<EnvelopeKind, FixedHistogram>>>,
    /// CIRISEdge P0 telemetry — how long a bulk advertise sweep waited for
    /// its `SweepGate` permit (CIRISEdge#531's node-wide sweep bound), one
    /// observation per BOUNDED acquire. A rising tail means sweeps are
    /// queueing behind the bound — the shape the canonical's slow
    /// diagnosis could not see. Buckets: [`SWEEP_PERMIT_WAIT_BUCKETS_SECONDS`].
    pub sweep_permit_wait_seconds: Arc<RwLock<FixedHistogram>>,
    /// CIRISEdge#853 — responder round lifecycle, by `(kind, outcome)` with
    /// the outcome one of [`RESPONDER_ROUND_OUTCOMES`]. Lets the canonical tell
    /// a link that served a round and closed from one opened and closed empty.
    pub responder_rounds_total: Arc<RwLock<HashMap<(EnvelopeKind, &'static str), u64>>>,
    /// Seat load 2026-11-13 (S0) — replication rows and envelope bytes moved,
    /// by `(kind, label)` with the label one of [`REPLICATION_IO_LABELS`]. The
    /// transport byte counters exclude replication frames; this is what the
    /// replication plane itself carried, per plane and direction.
    pub replication_io: Arc<RwLock<HashMap<(EnvelopeKind, &'static str), u64>>>,
    /// Seat load 2026-11-13 (S0) — per-peer-class activity counters
    /// (`peer_activity.<label>`): initiator round outcomes, link up and down,
    /// and the replication frame level each peer speaks.
    pub peer_activity: Arc<RwLock<HashMap<&'static str, u64>>>,
    /// Seat load 2026-11-13 (S0) — the class each peer key was last resolved
    /// under (bounded; see [`PEER_CLASS_MAP_CAP`]). Never exported.
    pub peer_classes: Arc<RwLock<HashMap<String, &'static str>>>,
    /// Seat load 2026-11-13 (S0) — the class each identified link was booked
    /// under, so its close counts under the same class. Never exported.
    pub link_classes: Arc<RwLock<HashMap<[u8; 16], &'static str>>>,
    /// Seat load 2026-11-13 (S0) — peers whose wire level has been counted
    /// (once per process). Never exported.
    pub wire_seen: Arc<RwLock<std::collections::HashSet<String>>>,
    /// CIRISEdge#853 — responder link-up latency by stage (one of the
    /// `LINK_UP_STAGE_*` tokens): from `LinkEstablished` on a link a peer
    /// dialled to the end of that stage's intake. Buckets:
    /// [`RESPONDER_LINK_UP_BUCKETS_SECONDS`].
    pub responder_link_up_seconds: Arc<RwLock<HashMap<&'static str, FixedHistogram>>>,
    /// CIRISEdge#853 — responder link-ups by outcome ([`LINK_UP_OUTCOMES`]).
    pub responder_link_up_total: Arc<RwLock<HashMap<&'static str, u64>>>,
    /// CIRISEdge#853 — link-ups in progress: link id → when it established.
    /// Bounded by [`RESPONDER_LINK_UP_TRACKED_MAX`].
    pub responder_link_up_pending: Arc<RwLock<HashMap<[u8; 16], std::time::Instant>>>,
    /// CIRISEdge#853 — links whose `LinkEstablished` this node never processed
    /// (dropped at a full control plane) and whose bookkeeping was rebuilt from
    /// a later per-link event. Non-zero means establish events are being lost.
    pub recovered_links_total: Arc<std::sync::atomic::AtomicU64>,
    /// CIRISEdge#853 — ships refused because their lane was already claimed by
    /// another transfer. Unreachable by construction; non-zero is a regression.
    pub unclaimed_ship_refused_total: Arc<std::sync::atomic::AtomicU64>,
    /// v44 — the operator's telemetry ([`crate::telemetry`]).
    pub telemetry: Arc<crate::telemetry::EdgeTelemetry>,
}

/// A per-kind counter map with every [`EnvelopeKind`] present.
fn every_kind(map: &RwLock<HashMap<EnvelopeKind, u64>>) -> HashMap<EnvelopeKind, u64> {
    let held = map.read();
    EnvelopeKind::ALL
        .iter()
        .map(|k| (*k, held.get(k).copied().unwrap_or(0)))
        .collect()
}

/// A `&'static str`-keyed counter map, cloned out with owned keys for the
/// snapshot (the lock is held only for the copy).
fn owned_keys<V: Copy>(map: &RwLock<HashMap<&'static str, V>>) -> HashMap<String, V> {
    map.read()
        .iter()
        .map(|(k, v)| ((*k).to_string(), *v))
        .collect()
}

/// [`owned_keys`] with every label of a closed family present, so a series
/// that is absent is one this build does not have and 0 is one that did not
/// happen.
fn registered(map: &RwLock<HashMap<&'static str, u64>>, labels: &[&str]) -> HashMap<String, u64> {
    let mut out = owned_keys(map);
    for l in labels {
        out.entry((*l).to_string()).or_insert(0);
    }
    out
}

impl EdgeMetrics {
    /// Construct an empty metric bag.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// CIRISEdge#809 — are `self` and `other` handles to the SAME bag
    /// (clones share every `Arc`), as opposed to two bags with equal
    /// counts? Used to detect a transport counting into a bag the Edge
    /// does not read.
    #[must_use]
    pub fn is_same_bag(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.envelopes_sent_total, &other.envelopes_sent_total)
    }

    /// Increment the `envelopes_sent_total` counter for `mt`.
    pub fn inc_sent(&self, mt: &MessageType) {
        let mut guard = self.envelopes_sent_total.write();
        *guard.entry(mt.clone()).or_insert(0) += 1;
    }

    /// Increment the `envelopes_received_total` counter for `mt`.
    pub fn inc_received(&self, mt: &MessageType) {
        let mut guard = self.envelopes_received_total.write();
        *guard.entry(mt.clone()).or_insert(0) += 1;
    }

    /// Increment the `send_failures_total` counter for the
    /// (transport, error-class) pair.
    pub fn inc_send_failure(&self, transport: TransportId, error_class: &str) {
        let mut guard = self.send_failures_total.write();
        *guard
            .entry((transport, error_class.to_string()))
            .or_insert(0) += 1;
    }

    /// Increment the `verify_failures_total` counter for `class`.
    pub fn inc_verify_failure(&self, class: VerifyErrorClass) {
        let mut guard = self.verify_failures_total.write();
        *guard.entry(class).or_insert(0) += 1;
    }

    /// Add `bytes` to the inbound byte counter for `transport`.
    pub fn add_bytes_in(&self, transport: TransportId, bytes: u64) {
        {
            let mut guard = self.transport_bytes_in_total.write();
            *guard.entry(transport).or_insert(0) += bytes;
        }
        // CIRISEdge#1025 — HTTP owns its wire: its envelope bytes are its
        // application plane. A Reticulum envelope's bytes are counted at the
        // seal, as the frames that carried it.
        if transport == TransportId::HTTP {
            self.wire_bytes.add(
                crate::wire_bytes::WireDir::In,
                crate::wire_bytes::WireTransport::Http,
                crate::wire_bytes::WirePlane::Application,
                bytes,
            );
        }
    }

    /// Add `bytes` to the outbound byte counter for `transport`.
    pub fn add_bytes_out(&self, transport: TransportId, bytes: u64) {
        {
            let mut guard = self.transport_bytes_out_total.write();
            *guard.entry(transport).or_insert(0) += bytes;
        }
        if transport == TransportId::HTTP {
            self.wire_bytes.add(
                crate::wire_bytes::WireDir::Out,
                crate::wire_bytes::WireTransport::Http,
                crate::wire_bytes::WirePlane::Application,
                bytes,
            );
        }
    }

    /// Record an enqueue against the cumulative durable-enqueue counter.
    pub fn inc_durable_enqueued(&self, class: DeliveryClass) {
        let mut guard = self.durable_enqueued_total.write();
        *guard.entry(class).or_insert(0) += 1;
    }

    /// CIRISEdge#370 — increment the anti-entropy round-outcome counter
    /// for `outcome`. Called once per terminated round by the runtime's
    /// scheduler event-sink consumer (see
    /// [`crate::replication::runtime::ReplicationRuntime::start`]).
    pub fn inc_round_outcome(&self, outcome: RoundOutcome) {
        // CIRISEdge#547 — stamp progress BEFORE taking the counter lock. The
        // stamp is the liveness signal and must not be able to wait on anything;
        // ordering it first means even a contended counter map cannot delay the
        // evidence that this runtime is alive.
        Self::stamp_now(&self.last_round_completed_unix);
        let mut guard = self.replication_round_outcomes_total.write();
        *guard.entry(outcome).or_insert(0) += 1;
    }

    /// Wall-clock seconds into an atomic. Monotonically advanced only: a clock
    /// that steps backwards must never make progress look older than it is,
    /// because "no progress for N seconds" is the whole signal.
    fn stamp_now(slot: &std::sync::atomic::AtomicU64) {
        use std::sync::atomic::Ordering;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let _ = slot.fetch_max(now, Ordering::Relaxed);
    }

    /// CIRISEdge#547 — the store-free liveness view.
    ///
    /// Unix seconds of the last completed round, `0` for "none since boot".
    /// Reads ONE atomic: no store, no lock that a store-touching path holds, no
    /// allocation. A caller can compute "seconds since progress" and answer a
    /// health probe while the replication runtime is fully convoyed — which is
    /// precisely the state this exists to make visible. On the hung canonical
    /// this would have read 22 hours stale from the first minute.
    #[must_use]
    pub fn last_round_completed_unix(&self) -> u64 {
        self.last_round_completed_unix
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// CIRISEdge#373 — increment the inbound-backpressure-drop counter. Called
    /// once per dropped frame at the `route_replication_frame` back-pressure
    /// path, so the previously-silent 100% trace loss is countable.
    pub fn inc_inbound_backpressure_drop(&self) {
        self.replication_inbound_backpressure_drops
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    /// CIRISEdge#662 — count an inbound-backpressure drop under its role.
    pub fn inc_inbound_backpressure_drop_by_role(&self, role: &str) {
        let mut guard = self.replication_inbound_backpressure_drops_by_role.write();
        *guard.entry(role.to_owned()).or_insert(0) += 1;
    }

    /// CIRISEdge#373 — read the inbound-backpressure-drop counter (tests +
    /// snapshot projection).
    #[must_use]
    pub fn inbound_backpressure_drops(&self) -> u64 {
        self.replication_inbound_backpressure_drops
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// CIRISEdge#634 — a frame was routed to a responder.
    pub fn inc_routed_to_responder(&self) {
        self.replication_routed_to_responder_total
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    /// CIRISEdge#634 — a reply was routed into an initiator's round inbox.
    pub fn inc_routed_to_initiator(&self) {
        self.replication_routed_to_initiator_total
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    /// CIRISEdge#634 — a reply answered no driven round and was dropped.
    pub fn inc_reply_dropped(&self) {
        self.replication_reply_dropped_total
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    /// CIRISEdge#634 — read the three route counters as
    /// `(to_responder, to_initiator, reply_dropped)`.
    #[must_use]
    pub fn route_counters(&self) -> (u64, u64, u64) {
        use std::sync::atomic::Ordering::Relaxed;
        (
            self.replication_routed_to_responder_total.load(Relaxed),
            self.replication_routed_to_initiator_total.load(Relaxed),
            self.replication_reply_dropped_total.load(Relaxed),
        )
    }

    /// CIRISEdge#763 — book one chunk-source refusal at the serve door:
    /// [`BLOB_SERVE_REFUSED_WITHDRAWN`] for a file every reference to which
    /// was withdrawn (CC 2.3 at the bytes plane). Other refusals are booked
    /// where they are decided.
    pub fn book_chunk_source_refusal(&self, refusal: &crate::blob_swarm::ChunkSourceRefusal) {
        if *refusal == crate::blob_swarm::ChunkSourceRefusal::Withdrawn {
            self.inc_blob_serve_refusal(BLOB_SERVE_REFUSED_WITHDRAWN);
        }
    }

    /// CIRISEdge#640 — count one unserved `BlobChunkFetch` by its branch tag.
    pub fn inc_blob_serve_refusal(&self, reason_tag: &'static str) {
        *self
            .blob_serve_refusals
            .write()
            .entry(reason_tag)
            .or_insert(0) += 1;
    }

    /// CIRISEdge#646 — count one pull's holder source by its `scope:source` tag.
    pub fn inc_blob_pull_source(&self, tag: &'static str) {
        *self.blob_pull_sources.write().entry(tag).or_insert(0) += 1;
    }

    /// CIRISEdge#717 — count one pull that refused to store, by reason tag.
    pub fn inc_blob_pull_refusal(&self, reason_tag: &'static str) {
        *self
            .blob_pull_refusals
            .write()
            .entry(reason_tag)
            .or_insert(0) += 1;
    }

    /// CIRISEdge#739 — add one sample to a chunk-DAG phase clock.
    pub fn add_blob_dag_phase(&self, phase: &'static str, elapsed: std::time::Duration) {
        let ns = u64::try_from(elapsed.as_nanos()).unwrap_or(u64::MAX);
        let mut phases = self.blob_dag_phases.write();
        let slot = phases.entry(phase).or_insert((0, 0));
        slot.0 = slot.0.saturating_add(ns);
        slot.1 = slot.1.saturating_add(1);
    }

    /// CIRISEdge#763 — count one durability-pass custody outcome by tag.
    pub fn inc_durability_custody(&self, tag: &'static str) {
        *self.durability_custody.write().entry(tag).or_insert(0) += 1;
    }

    /// CIRISEdge#739 — count chunks in the DAG pull's ledger by outcome.
    pub fn add_blob_dag_chunks(&self, outcome: &'static str, n: u64) {
        let mut chunks = self.blob_dag_chunks.write();
        let slot = chunks.entry(outcome).or_insert(0);
        *slot = slot.saturating_add(n);
    }

    /// CIRISEdge#739 — raise a high-water mark in the DAG pull's ledger.
    pub fn max_blob_dag_chunks(&self, gauge: &'static str, value: u64) {
        let mut chunks = self.blob_dag_chunks.write();
        let slot = chunks.entry(gauge).or_insert(0);
        *slot = (*slot).max(value);
    }

    /// CIRISEdge#738 — count one delivery-receipt event by its tag.
    pub fn inc_delivery_receipt(&self, tag: &'static str) {
        *self.delivery_receipts.write().entry(tag).or_insert(0) += 1;
    }

    /// CIRISEdge#640 — count one blob-route refusal by its branch tag.
    pub fn inc_blob_route_refusal(&self, reason_tag: &'static str) {
        *self
            .blob_route_refusals
            .write()
            .entry(reason_tag)
            .or_insert(0) += 1;
    }

    /// CIRISEdge#718 — count one scoped-carrier choice (or identity-link
    /// admission) by its tag.
    pub fn inc_blob_scoped_carrier(&self, tag: &'static str) {
        *self.blob_scoped_carriers.write().entry(tag).or_insert(0) += 1;
    }

    /// CIRISEdge#636 — count one bootstrap-door decision by its label.
    pub fn inc_bootstrap_door(&self, decision: &'static str) {
        *self
            .bootstrap_door_outcomes
            .write()
            .entry(decision)
            .or_insert(0) += 1;
    }

    /// CIRISEdge#728 — count one transport receive-side refusal by its
    /// `drop_inbound` reason tag.
    pub fn inc_transport_inbound_drop(&self, reason_tag: &'static str) {
        *self
            .transport_inbound_drops
            .write()
            .entry(reason_tag)
            .or_insert(0) += 1;
    }

    /// CIRISEdge#728 — the transport receive-side refusals by reason tag
    /// (tests + the operator readback).
    #[must_use]
    pub fn transport_inbound_drops(&self) -> HashMap<String, u64> {
        self.transport_inbound_drops
            .read()
            .iter()
            .map(|(k, v)| ((*k).to_string(), *v))
            .collect()
    }

    /// CIRISEdge#805 — count one A/V-plane event by its `AV_*` label.
    pub fn inc_av_plane(&self, label: &'static str) {
        *self.av_plane.write().entry(label).or_insert(0) += 1;
    }

    /// leviculum#102 — add `n` A/V-plane events under one `AV_*` label (a
    /// delta folded from leviculum's own counters). Adding 0 is a no-op.
    pub fn add_av_plane(&self, label: &'static str, n: u64) {
        if n > 0 {
            let mut plane = self.av_plane.write();
            let v = plane.entry(label).or_insert(0);
            *v = v.saturating_add(n);
        }
    }

    /// CIRISEdge#805 — the A/V-plane ledger by label (tests + the operator
    /// readback).
    #[must_use]
    pub fn av_plane(&self) -> HashMap<String, u64> {
        self.av_plane
            .read()
            .iter()
            .map(|(k, v)| ((*k).to_string(), *v))
            .collect()
    }

    /// CC 5.3.3.5 E1 — count one per-link seal event by its `LINK_SEAL_*`
    /// label.
    pub fn inc_link_seal(&self, label: &'static str) {
        *self.link_seal.write().entry(label).or_insert(0) += 1;
    }

    /// Add `n` to a `LINK_SHAPING_*` key.
    pub fn add_link_shaping(&self, label: &'static str, n: u64) {
        if n > 0 {
            *self.link_shaping.write().entry(label).or_insert(0) += n;
        }
    }

    /// Count one link-shaping event by its `LINK_SHAPING_*` label.
    pub fn inc_link_shaping(&self, label: &'static str) {
        *self.link_shaping.write().entry(label).or_insert(0) += 1;
    }

    /// The link-shaping ledger by label (tests + the operator readback).
    #[must_use]
    pub fn link_shaping(&self) -> HashMap<String, u64> {
        self.link_shaping
            .read()
            .iter()
            .map(|(k, v)| ((*k).to_string(), *v))
            .collect()
    }

    /// Count one advertise event by its `ADVERTISE_*` label.
    pub fn inc_advertise(&self, label: &'static str) {
        *self.advertise.write().entry(label).or_insert(0) += 1;
    }

    /// Seat load 2026-11-13 (S0) — add `n` to one `advertise` label (a
    /// round's row totals are booked once, not per row). Zero adds nothing.
    pub fn add_advertise(&self, label: &'static str, n: u64) {
        if n > 0 {
            *self.advertise.write().entry(label).or_insert(0) += n;
        }
    }

    /// CIRISEdge#971 — count one `replication_reach` event.
    pub fn inc_replication_reach(&self, label: &'static str) {
        *self.replication_reach.write().entry(label).or_insert(0) += 1;
    }

    /// CIRISEdge#971 (d) — count one `bundle_pull` event.
    pub fn inc_bundle_pull(&self, label: &'static str) {
        *self.bundle_pull.write().entry(label).or_insert(0) += 1;
    }

    /// CIRISEdge#971 (d) — the `bundle_pull` ledger by label.
    #[must_use]
    pub fn bundle_pull(&self) -> HashMap<String, u64> {
        owned_keys(&self.bundle_pull)
    }

    /// CIRISEdge#971 — the `replication_reach` ledger by label.
    #[must_use]
    pub fn replication_reach(&self) -> HashMap<String, u64> {
        owned_keys(&self.replication_reach)
    }

    /// CIRISEdge#971 — set the `initiator_peers` gauge for `source`.
    pub fn set_initiator_peers(&self, source: &'static str, peers: u64) {
        self.initiator_peers.write().insert(source, peers);
    }

    /// 45.1.9 — count one memo lookup under `label` (a `MEMO_READ_*`).
    pub fn inc_memo_read(&self, label: &'static str) {
        *self.memo_reads.write().entry(label).or_insert(0) += 1;
    }

    /// 45.1.9 — add `n` memo lookups under `label`.
    pub fn add_memo_reads(&self, label: &'static str, n: u64) {
        if n > 0 {
            *self.memo_reads.write().entry(label).or_insert(0) += n;
        }
    }

    /// 45.1.9 — the memo lookups by label.
    #[must_use]
    pub fn memo_reads(&self) -> HashMap<String, u64> {
        owned_keys(&self.memo_reads)
    }

    /// 45.1.9 — set the size gauge `label` (a `STRUCTURE_SIZE_*`).
    pub fn set_structure_size(&self, label: &'static str, n: usize) {
        self.structure_sizes
            .write()
            .insert(label, u64::try_from(n).unwrap_or(u64::MAX));
    }

    /// 45.1.9 — the size gauges by label.
    #[must_use]
    pub fn structure_sizes(&self) -> HashMap<String, u64> {
        owned_keys(&self.structure_sizes)
    }

    /// CIRISEdge#971 — the `initiator_peers` gauge by source.
    #[must_use]
    pub fn initiator_peers(&self) -> HashMap<String, u64> {
        owned_keys(&self.initiator_peers)
    }

    /// The advertise ledger by label (tests + the operator readback).
    #[must_use]
    pub fn advertise(&self) -> HashMap<String, u64> {
        self.advertise
            .read()
            .iter()
            .map(|(k, v)| ((*k).to_string(), *v))
            .collect()
    }

    /// CC 5.3.3.5 E1 — the per-link seal ledger by label (tests + the
    /// operator readback).
    #[must_use]
    pub fn link_seal(&self) -> HashMap<String, u64> {
        self.link_seal
            .read()
            .iter()
            .map(|(k, v)| ((*k).to_string(), *v))
            .collect()
    }

    /// CIRISEdge#805 item 8 — count one direct-link event by its
    /// `DIRECT_LINK_*` label.
    pub fn inc_direct_link(&self, label: &'static str) {
        *self.direct_link.write().entry(label).or_insert(0) += 1;
    }

    /// CIRISEdge#805 item 8 — the direct-link ledger by label.
    #[must_use]
    pub fn direct_link(&self) -> HashMap<String, u64> {
        self.direct_link
            .read()
            .iter()
            .map(|(k, v)| ((*k).to_string(), *v))
            .collect()
    }

    /// v44 — count one Resource kept off an upgrading link by its
    /// `UPGRADE_GUARDED_*` label.
    pub fn inc_direct_link_upgrade_guarded(&self, label: &'static str) {
        *self
            .direct_link_upgrade_guarded
            .write()
            .entry(label)
            .or_insert(0) += 1;
    }

    /// v44 — the upgrade guard's ledger by label.
    #[must_use]
    pub fn direct_link_upgrade_guarded(&self) -> HashMap<String, u64> {
        self.direct_link_upgrade_guarded
            .read()
            .iter()
            .map(|(k, v)| ((*k).to_string(), *v))
            .collect()
    }

    /// CIRISEdge#926 — count one link-stall event by its `LINK_STALL_*` label.
    pub fn inc_link_stall(&self, label: &'static str) {
        *self.link_stall.write().entry(label).or_insert(0) += 1;
    }

    /// CIRISEdge#926 — the link-stall ledger by label.
    #[must_use]
    pub fn link_stall(&self) -> HashMap<String, u64> {
        self.link_stall
            .read()
            .iter()
            .map(|(k, v)| ((*k).to_string(), *v))
            .collect()
    }

    /// Count one peer-binding event by its `PEER_BINDING_*` label.
    pub fn inc_peer_binding(&self, label: &'static str) {
        *self.peer_binding.write().entry(label).or_insert(0) += 1;
    }

    /// The peer-binding ledger by label (tests + the operator readback).
    #[must_use]
    pub fn peer_binding(&self) -> HashMap<String, u64> {
        self.peer_binding
            .read()
            .iter()
            .map(|(k, v)| ((*k).to_string(), *v))
            .collect()
    }

    /// CIRISEdge#930 — add `n` to a `KEY_PLANE_*` label.
    pub fn add_key_plane_sweep(&self, label: &'static str, n: u64) {
        if n > 0 {
            *self.key_plane_sweep.write().entry(label).or_insert(0) += n;
        }
    }

    /// CIRISEdge#971 — one sweep-gate acquire at `site` (`SWEEP_PERMIT_*`).
    pub fn inc_sweep_permit(&self, site: &'static str) {
        *self.sweep_permits.write().entry(site).or_insert(0) += 1;
    }

    /// Sweep-gate acquires by site (tests + the operator readback).
    #[must_use]
    pub fn sweep_permits(&self) -> HashMap<String, u64> {
        self.sweep_permits
            .read()
            .iter()
            .map(|(k, v)| ((*k).to_string(), *v))
            .collect()
    }

    /// The key-plane listing ledger by label (tests + the operator readback).
    #[must_use]
    pub fn key_plane_sweep(&self) -> HashMap<String, u64> {
        self.key_plane_sweep
            .read()
            .iter()
            .map(|(k, v)| ((*k).to_string(), *v))
            .collect()
    }

    /// CIRISEdge#971 — add `n` to a `HOLDINGS_*` counter label.
    pub fn add_holdings_index(&self, label: &'static str, n: u64) {
        if n > 0 {
            *self.holdings_index.write().entry(label).or_insert(0) += n;
        }
    }

    /// CIRISEdge#971 — set a `HOLDINGS_GAUGE_*` label.
    pub fn set_holdings_index_gauge(&self, label: &'static str, v: u64) {
        self.holdings_index_gauge.write().insert(label, v);
    }

    /// The holdings index's counters by label (tests + the operator readback).
    #[must_use]
    pub fn holdings_index(&self) -> HashMap<String, u64> {
        self.holdings_index
            .read()
            .iter()
            .map(|(k, v)| ((*k).to_string(), *v))
            .collect()
    }

    /// The holdings index's gauges by label.
    #[must_use]
    pub fn holdings_index_gauge(&self) -> HashMap<String, u64> {
        self.holdings_index_gauge
            .read()
            .iter()
            .map(|(k, v)| ((*k).to_string(), *v))
            .collect()
    }

    /// v44 LTS — add `n` to a `PERSISTED_STANDING_*` label.
    pub fn add_persisted_standing(&self, label: &'static str, n: u64) {
        if n > 0 {
            *self.persisted_standing.write().entry(label).or_insert(0) += n;
        }
    }

    /// The persisted-standing ledger by label.
    #[must_use]
    pub fn persisted_standing(&self) -> HashMap<String, u64> {
        self.persisted_standing
            .read()
            .iter()
            .map(|(k, v)| ((*k).to_string(), *v))
            .collect()
    }

    /// CIRISEdge#805 item 8 — `source`'s count of peers with a direct path.
    pub fn set_direct_links_active(&self, source: u64, active: u64) {
        self.direct_links_active.write().insert(source, active);
    }

    /// CIRISEdge#805 item 8 — peers with a direct path, over every transport
    /// that has reported.
    #[must_use]
    pub fn direct_links_active(&self) -> u64 {
        self.direct_links_active
            .read()
            .values()
            .fold(0u64, |acc, n| acc.saturating_add(*n))
    }

    /// CIRISEdge#683 — count one first-contact door outcome by its label.
    pub fn inc_first_contact(&self, label: &'static str) {
        *self
            .first_contact_outcomes
            .write()
            .entry(label)
            .or_insert(0) += 1;
    }

    /// CIRISEdge#530 — increment the announce-intake pressure-eviction counter.
    /// Called once per evicted UNRETAINED binding at the `MAX_PEERS` cap, so the
    /// previously `debug!`-only eviction is countable in production.
    pub fn inc_announce_intake_eviction(&self) {
        self.announce_intake_evictions
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    /// CIRISEdge#530 — read the announce-intake pressure-eviction counter
    /// (tests + the metrics snapshot projection).
    #[must_use]
    pub fn announce_intake_evictions(&self) -> u64 {
        self.announce_intake_evictions
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// CIRISEdge#809 — one packet dropped by the transport on arrival
    /// (`NodeEvent::PacketDropped`). The reason is on the DEBUG line, not
    /// the counter.
    pub fn inc_transport_packet_dropped(&self) {
        self.transport_packets_dropped
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    /// CIRISEdge#809 — read the transport packet-drop counter.
    #[must_use]
    pub fn transport_packets_dropped(&self) -> u64 {
        self.transport_packets_dropped
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// CIRISEdge#809 — record one transport's cumulative known-destination
    /// eviction count. A `store` into that transport's own entry, not an
    /// increment: leviculum owns each node's counter and edge mirrors it
    /// on each readback, so two readbacks of one count never double it and
    /// one transport's refresh never overwrites another's.
    pub fn set_known_destination_evictions(&self, source: u64, evictions: u64) {
        self.known_destination_evictions
            .write()
            .insert(source, evictions);
    }

    /// CIRISEdge#541/#805 — record whether transport `source`'s signer is
    /// not the identity it advertises (1) or is (0).
    pub fn set_transport_signer_id_mismatch(&self, source: u64, mismatched: bool) {
        self.transport_signer_id_mismatch
            .write()
            .insert(source, u64::from(mismatched));
    }

    /// CIRISEdge#541/#805 — transports whose signer is not the identity they
    /// advertise. Zero on a correctly wired host.
    #[must_use]
    pub fn transport_signer_id_mismatch(&self) -> u64 {
        self.transport_signer_id_mismatch
            .read()
            .values()
            .fold(0u64, |acc, v| acc.saturating_add(*v))
    }

    /// CIRISEdge#809 — known-destination evictions across every transport
    /// that has reported: the sum of each one's last mirrored cumulative
    /// count. Monotonic as long as each source's count is.
    #[must_use]
    pub fn known_destination_evictions(&self) -> u64 {
        self.known_destination_evictions
            .read()
            .values()
            .fold(0u64, |acc, v| acc.saturating_add(*v))
    }

    /// CIRISEdge#819 — set one transport's dial-pool gauges: its total
    /// pooled links and its largest pool for one destination. `source` is the
    /// transport's process-unique metrics source id.
    pub fn set_link_pool_size(&self, source: u64, total: u64, max_per_destination: u64) {
        self.link_pool_sizes
            .write()
            .insert(source, (total, max_per_destination));
    }

    /// CIRISEdge#819 — pooled links across every transport that has reported.
    #[must_use]
    pub fn link_pool_links(&self) -> u64 {
        self.link_pool_sizes
            .read()
            .values()
            .fold(0u64, |acc, (total, _)| acc.saturating_add(*total))
    }

    /// CIRISEdge#819 — the largest pool for one destination, across every
    /// transport that has reported.
    #[must_use]
    pub fn link_pool_max_per_destination(&self) -> u64 {
        self.link_pool_sizes
            .read()
            .values()
            .map(|(_, max)| *max)
            .max()
            .unwrap_or(0)
    }

    /// CIRISEdge#819 — count `n` pooled links closed for `reason`.
    pub fn add_link_pool_closed(&self, reason: LinkPoolCloseReason, n: u64) {
        let counter = match reason {
            LinkPoolCloseReason::IdleExpired => &self.link_pool_closed_idle_expired,
            LinkPoolCloseReason::PoolFull => &self.link_pool_closed_pool_full,
            LinkPoolCloseReason::LinkClosed => &self.link_pool_closed_link_closed,
        };
        counter.fetch_add(n, std::sync::atomic::Ordering::Relaxed);
    }

    /// CIRISEdge#819 — pooled links closed, by reason token, every reason
    /// present (a zero is an answer).
    #[must_use]
    pub fn link_pool_closed_by_reason(&self) -> HashMap<String, u64> {
        [
            (
                LinkPoolCloseReason::IdleExpired,
                &self.link_pool_closed_idle_expired,
            ),
            (
                LinkPoolCloseReason::PoolFull,
                &self.link_pool_closed_pool_full,
            ),
            (
                LinkPoolCloseReason::LinkClosed,
                &self.link_pool_closed_link_closed,
            ),
        ]
        .into_iter()
        .map(|(r, c)| {
            (
                r.as_str().to_owned(),
                c.load(std::sync::atomic::Ordering::Relaxed),
            )
        })
        .collect()
    }

    /// CIRISEdge#853 — set one transport's link-direction gauges. `source` is
    /// the transport's process-unique metrics source id.
    pub fn set_link_directions(&self, source: u64, inbound: u64, outbound: u64) {
        self.link_directions
            .write()
            .insert(source, (inbound, outbound));
    }

    /// CIRISEdge#853 — established links a peer opened to this node, across
    /// every transport that has reported.
    #[must_use]
    pub fn inbound_links(&self) -> u64 {
        self.link_directions
            .read()
            .values()
            .fold(0u64, |acc, (inbound, _)| acc.saturating_add(*inbound))
    }

    /// CIRISEdge#853 — established links this node dialled, across every
    /// transport that has reported.
    #[must_use]
    pub fn outbound_links(&self) -> u64 {
        self.link_directions
            .read()
            .values()
            .fold(0u64, |acc, (_, outbound)| acc.saturating_add(*outbound))
    }

    /// CIRISEdge#853 — count `n` links closed for `cause`, on the inbound
    /// (`inbound = true`) or outbound side.
    pub fn add_link_closed(&self, inbound: bool, cause: LinkCloseCause, n: u64) {
        let counters = if inbound {
            &self.inbound_link_closed
        } else {
            &self.outbound_link_closed
        };
        counters[cause.index()].fetch_add(n, std::sync::atomic::Ordering::Relaxed);
    }

    /// CIRISEdge#853 — inbound links closed, by cause token, every cause
    /// present (a zero is an answer).
    #[must_use]
    pub fn inbound_link_closed_by_reason(&self) -> HashMap<String, u64> {
        link_closed_by_cause(&self.inbound_link_closed)
    }

    /// CIRISEdge#853 — outbound links closed, by cause token, every cause
    /// present.
    #[must_use]
    pub fn outbound_link_closed_by_reason(&self) -> HashMap<String, u64> {
        link_closed_by_cause(&self.outbound_link_closed)
    }

    /// CIRISEdge#627 — a link came up identified before its announcer was bound.
    pub fn inc_link_before_binding(&self) {
        self.link_before_binding
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
    /// CIRISEdge#627 — read `link_before_binding`.
    #[must_use]
    pub fn link_before_binding(&self) -> u64 {
        self.link_before_binding
            .load(std::sync::atomic::Ordering::Relaxed)
    }
    /// CIRISEdge#627 — a first-seen announce's Stage 2 was dropped at capacity.
    pub fn inc_announce_queue_drop_first_seen(&self) {
        self.announce_queue_drop_first_seen
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
    /// CIRISEdge#627 — read `announce_queue_drop_first_seen`.
    #[must_use]
    pub fn announce_queue_drop_first_seen(&self) -> u64 {
        self.announce_queue_drop_first_seen
            .load(std::sync::atomic::Ordering::Relaxed)
    }
    /// CIRISEdge#722 — a reverse-path frame skipped Channel-first (over the
    /// fragment cap) and went to the Resource path.
    pub fn inc_channel_first_skipped_over_cap(&self) {
        self.channel_first_skipped_over_cap
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
    /// CIRISEdge#722 — read `channel_first_skipped_over_cap`.
    #[must_use]
    pub fn channel_first_skipped_over_cap(&self) -> u64 {
        self.channel_first_skipped_over_cap
            .load(std::sync::atomic::Ordering::Relaxed)
    }
    /// CIRISEdge#627 — record the latest Stage-1 announce→binding latency.
    pub fn record_announce_to_binding_ms(&self, ms: u64) {
        self.announce_to_binding_ms_last
            .store(ms, std::sync::atomic::Ordering::Relaxed);
    }
    /// CIRISEdge#627 — read the latest Stage-1 latency.
    #[must_use]
    pub fn announce_to_binding_ms_last(&self) -> u64 {
        self.announce_to_binding_ms_last
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// CIRISEdge#48-B (v0.19.6) — increment the
    /// `inbound_dropped_low_trust` counter. Called from
    /// `dispatch_inbound` once per drop.
    /// CIRISEdge#771 — count one chunk serve answered by the legacy DAG
    /// stream walk (see the field).
    pub fn inc_blob_serve_legacy_dag_walk(&self) {
        self.blob_serve_legacy_dag_walks
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    /// CIRISEdge#771 — chunk serves answered by the legacy DAG stream walk.
    #[must_use]
    pub fn blob_serve_legacy_dag_walks(&self) -> u64 {
        self.blob_serve_legacy_dag_walks
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    pub fn inc_inbound_dropped_low_trust(&self) {
        self.inbound_dropped_low_trust
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    /// CIRISEdge#48-B (v0.19.6) — read the
    /// `inbound_dropped_low_trust` counter. Used by tests + the
    /// metrics snapshot projection.
    #[must_use]
    pub fn inbound_dropped_low_trust(&self) -> u64 {
        self.inbound_dropped_low_trust
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// CIRISEdge#433 — record ONE withhold: bump the per-reason counter and push
    /// the attribution onto the bounded ring.
    ///
    /// `peer` is the recipient the row was withheld from (`<unattributed>` for a
    /// peer-blind advertise-sweep withhold); `detail` is a SHORT descriptor — the
    /// envelope kind plus a hash prefix, or the gate leg. Never a full envelope:
    /// the ring is an attribution window, not a log sink, and its entries must
    /// stay bounded in size as well as in count.
    ///
    /// The two locks are taken sequentially, never nested — the counter guard is
    /// a statement temporary, matching [`Self::inc_send_failure`]'s discipline.
    pub fn inc_withhold(&self, reason: WithholdReason, peer: &str, detail: &str) {
        *self.withholds_by_reason.write().entry(reason).or_insert(0) += 1;
        let mut ring = self.recent_withholds.write();
        while ring.len() >= RECENT_WITHHOLDS_CAP {
            ring.pop_front();
        }
        ring.push_back(WithholdRecord {
            reason,
            peer_key_id: peer.to_string(),
            detail: detail.to_string(),
        });
    }

    /// CIRISEdge#433 — read the withhold count for `reason` (tests + consumers
    /// that want one reason without cloning the whole map).
    #[must_use]
    pub fn withholds(&self, reason: WithholdReason) -> u64 {
        self.withholds_by_reason
            .read()
            .get(&reason)
            .copied()
            .unwrap_or(0)
    }

    /// CIRISEdge#433 — increment the replication-plane served counter for `kind`.
    ///
    /// Called by the coordinator once per envelope of a `Deliver` whose send
    /// returned, pushed or delivered (each row is sent, and counted, once): not at a fetch, because a proactive push fetches before
    /// anything has left. It marks the transport taking the frame, not the
    /// peer acknowledging it.
    pub fn inc_replication_served(&self, kind: EnvelopeKind) {
        let mut guard = self.replication_envelopes_served_total.write();
        *guard.entry(kind).or_insert(0) += 1;
    }

    /// CIRISEdge#441 — record a removal-class row exists (advertise assembly).
    pub fn removal_track(&self, kind: EnvelopeKind, hash: [u8; 32]) {
        self.removal_receipts.write().track(kind, hash);
    }

    /// CIRISEdge#441 — record a removal-class row served to `peer`.
    pub fn removal_offer(&self, kind: EnvelopeKind, hash: [u8; 32], peer: &str, now_ms: u64) {
        self.removal_receipts
            .write()
            .offer(kind, hash, peer, now_ms);
    }

    /// CIRISEdge#441 — fold a peer's Summary into the receipt ledger (the
    /// protocol-native ack: a Summary is the peer's own statement of holdings).
    pub fn removal_ack_from_summary(
        &self,
        peer: &str,
        kind: EnvelopeKind,
        hashes: &[[u8; 32]],
        now_ms: u64,
    ) {
        self.removal_receipts
            .write()
            .ack_from_summary(peer, kind, hashes, now_ms);
    }

    /// persist v24.2.0 / #565 — count one refused apply on `kind` (the
    /// receive-plane mirror's kind axis, bumped at the #425 choke).
    pub fn inc_apply_refusal_kind(&self, kind: EnvelopeKind) {
        let mut guard = self.apply_refusals_by_kind.write();
        *guard.entry(kind).or_insert(0) += 1;
    }

    /// CIRISEdge#457 — count one ACCEPTED apply that changed local state
    /// (`ApplyOutcome::Admitted`) on `kind`, at the same #425 choke as the
    /// refusal counter.
    pub fn inc_applied(&self, kind: EnvelopeKind) {
        let mut guard = self.replication_applied_total.write();
        *guard.entry(kind).or_insert(0) += 1;
    }

    /// CIRISEdge#457 — count one already-held apply (`ApplyOutcome::Duplicate`)
    /// on `kind` — distinct from `inc_applied` so the two never collapse.
    pub fn inc_duplicate(&self, kind: EnvelopeKind) {
        let mut guard = self.replication_duplicate_total.write();
        *guard.entry(kind).or_insert(0) += 1;
    }

    /// persist v24.2.0 / #565 — count one TYPED Key-plane policy refusal by
    /// persist's stable token. `token` comes from `KeyRefusalReason::as_str()`
    /// — a closed, append-only set, so this map's cardinality is bounded by
    /// the persist contract, never by traffic.
    pub fn inc_key_apply_refusal(&self, token: &str) {
        let mut guard = self.key_apply_refusals_by_reason.write();
        *guard.entry(token.to_string()).or_insert(0) += 1;
    }

    /// CIRISEdge#459 — count one TYPED Attestation-plane policy refusal by
    /// persist's stable token (`AttestationRefusalReason::as_str()` — a closed,
    /// append-only set, so cardinality is bounded by the persist contract).
    pub fn inc_attestation_apply_refusal(&self, token: &str) {
        let mut guard = self.attestation_apply_refusals_by_reason.write();
        *guard.entry(token.to_string()).or_insert(0) += 1;
    }

    /// CIRISEdge#522 — count one v38.2.0 door-class refusal by its stable
    /// token. `token` comes from
    /// [`ApplyRefusalClass::as_str`](crate::replication::bridge::ApplyRefusalClass::as_str)
    /// — a closed set, so this map's cardinality is bounded by that enum.
    pub fn inc_apply_refusal_class(&self, token: &str) {
        let mut guard = self.apply_refusals_by_class.write();
        *guard.entry(token.to_string()).or_insert(0) += 1;
    }

    /// persist v59.0.0 — count one framed object of a retired kind, by
    /// persist's `retired_detail` label (see
    /// [`Self::envelope_kind_retired_refusals`]).
    pub fn inc_envelope_kind_retired(&self, kind_label: &str) {
        let mut guard = self.envelope_kind_retired_refusals.write();
        *guard.entry(kind_label.to_string()).or_insert(0) += 1;
    }

    /// CIRISEdge#858 — count one row parked on a signer on `kind`.
    pub fn inc_rows_parked_on_signer(&self, kind: EnvelopeKind) {
        *self.rows_parked_on_signer.write().entry(kind).or_insert(0) += 1;
    }

    /// CIRISEdge#858 — count `n` rows released from a park.
    pub fn add_signer_releases(&self, n: u64) {
        self.signer_releases
            .fetch_add(n, std::sync::atomic::Ordering::Relaxed);
    }

    /// CIRISEdge#858 — count one wanted hash dropped by the refusal memory.
    pub fn inc_retry_suppressions(&self) {
        self.retry_suppressions
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    /// CIRISEdge#858 — count `n` parks evicted by the park capacity.
    pub fn add_signer_park_evictions(&self, n: u64) {
        self.signer_park_evictions
            .fetch_add(n, std::sync::atomic::Ordering::Relaxed);
    }

    /// CIRISEdge#858 — set the refusal-memory gauges.
    pub fn set_refusal_memory(&self, gauges: RefusalMemoryGauges) {
        *self.refusal_memory.write() = gauges;
    }

    /// CIRISEdge#858 — the refusal-memory gauges as last set.
    #[must_use]
    pub fn refusal_memory(&self) -> RefusalMemoryGauges {
        *self.refusal_memory.read()
    }

    /// CIRISEdge#858 — rows released from a park since start.
    #[must_use]
    pub fn signer_releases(&self) -> u64 {
        self.signer_releases
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// CIRISEdge#858 — wanted hashes dropped by the refusal memory since start.
    #[must_use]
    pub fn retry_suppressions(&self) -> u64 {
        self.retry_suppressions
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// CIRISEdge#858 — parks evicted by the park capacity since start.
    #[must_use]
    pub fn signer_park_evictions(&self) -> u64 {
        self.signer_park_evictions
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Update the per-peer reachability ratio gauge. Replaces (does
    /// not accumulate) — the underlying tracker computes the rolling
    /// ratio and the gauge mirrors it.
    pub fn set_peer_reachability(&self, peer_key_id: &str, medium: &str, ratio: f64) {
        let mut guard = self.peer_reachability_ratio.write();
        guard.insert((peer_key_id.to_string(), medium.to_string()), ratio);
    }

    /// CIRISEdge#853 — one link's bookkeeping rebuilt after a lost
    /// `LinkEstablished`.
    pub fn inc_recovered_links(&self) {
        self.recovered_links_total
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    /// CIRISEdge#853 — a ship refused on a lane another transfer holds.
    pub fn inc_unclaimed_ship_refused(&self) {
        self.unclaimed_ship_refused_total
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    /// CIRISEdge#853 — read `unclaimed_ship_refused_total`.
    #[must_use]
    pub fn unclaimed_ship_refused_total(&self) -> u64 {
        self.unclaimed_ship_refused_total
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// CIRISEdge#853 — read `recovered_links_total`.
    #[must_use]
    pub fn recovered_links_total(&self) -> u64 {
        self.recovered_links_total
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Seat load 2026-11-13 (S0) — record the class `peer` resolved under.
    pub fn set_peer_class(&self, peer: &str, class: &'static str) {
        let mut map = self.peer_classes.write();
        if map.len() >= PEER_CLASS_MAP_CAP && !map.contains_key(peer) {
            map.clear();
        }
        map.insert(peer.to_owned(), PEER_CLASSES[peer_class_index(class)]);
    }

    /// Seat load 2026-11-13 (S0) — the class `peer` was last resolved under,
    /// `unknown` when none.
    #[must_use]
    pub fn peer_class(&self, peer: &str) -> &'static str {
        self.peer_classes
            .read()
            .get(peer)
            .copied()
            .unwrap_or("unknown")
    }

    fn inc_peer_activity(&self, label: &'static str) {
        *self.peer_activity.write().entry(label).or_insert(0) += 1;
    }

    /// Seat load 2026-11-13 (S0) — count an initiator round toward `peer`
    /// that ended in `outcome` (one of [`INITIATOR_OUTCOMES`]).
    pub fn inc_initiator_round(&self, peer: &str, outcome: &str) {
        let c = peer_class_index(self.peer_class(peer));
        if let Some(o) = INITIATOR_OUTCOMES.iter().position(|x| *x == outcome) {
            self.inc_peer_activity(PEER_ACTIVITY_INITIATOR[c * INITIATOR_OUTCOMES.len() + o]);
        }
    }

    /// Seat load 2026-11-13 (S0) — a link identified to `peer`: count it up
    /// under the peer's class and remember the class for its close.
    pub fn note_link_identified(&self, link: [u8; 16], peer: &str) {
        let class = self.peer_class(peer);
        {
            let mut map = self.link_classes.write();
            if map.len() >= PEER_CLASS_MAP_CAP && !map.contains_key(&link) {
                map.clear();
            }
            map.insert(link, class);
        }
        self.inc_peer_activity(PEER_ACTIVITY_LINK_UP[peer_class_index(class)]);
    }

    /// CIRISEdge#1025 — an established link closed under `cause` after
    /// `lifetime`: one `link_duration_seconds` observation, under the
    /// `peer_activity` class it came up under, else `dialled` (this node
    /// opened it, `inbound` false) or `unidentified`. Call before
    /// [`Self::note_link_closed_class`], which forgets the class.
    pub fn note_link_lifetime(
        &self,
        link: [u8; 16],
        inbound: bool,
        cause: LinkCloseCause,
        lifetime: std::time::Duration,
    ) {
        let unclassed = if inbound {
            crate::link_census::LINK_CLASS_UNIDENTIFIED
        } else {
            crate::link_census::LINK_CLASS_DIALLED
        };
        let class = self
            .link_classes
            .read()
            .get(&link)
            .map_or(unclassed, |c| peer_class_index(c));
        self.link_census
            .observe_link_lifetime(class, cause, lifetime);
    }

    /// Seat load 2026-11-13 (S0) — an identified link closed under `cause`:
    /// count it down under the class it came up under. A link never
    /// identified counts nothing here (its close is still in the
    /// direction counters).
    pub fn note_link_closed_class(&self, link: [u8; 16], cause: LinkCloseCause) {
        let Some(class) = self.link_classes.write().remove(&link) else {
            return;
        };
        let c = peer_class_index(class);
        self.inc_peer_activity(PEER_ACTIVITY_LINK_DOWN[c * LinkCloseCause::COUNT + cause.index()]);
    }

    /// Seat load 2026-11-13 (S0) — the first replication frame from `peer`
    /// in this process: count its wire level once. Returns whether it was
    /// the first (the caller logs it once).
    pub fn note_peer_wire(&self, peer: &str, v3: bool) -> bool {
        {
            let mut seen = self.wire_seen.write();
            if seen.contains(peer) {
                return false;
            }
            if seen.len() >= PEER_CLASS_MAP_CAP {
                seen.clear();
            }
            seen.insert(peer.to_owned());
        }
        self.inc_peer_activity(PEER_ACTIVITY_WIRE[usize::from(v3)]);
        true
    }

    /// Seat load 2026-11-13 (S0) — `peer_activity` by label.
    #[must_use]
    pub fn peer_activity(&self) -> HashMap<String, u64> {
        owned_keys(&self.peer_activity)
    }

    /// Seat load 2026-11-13 (S0) — add `n` to `replication_io` `(kind, label)`.
    pub fn add_replication_io(&self, kind: EnvelopeKind, label: &'static str, n: u64) {
        if n > 0 {
            *self
                .replication_io
                .write()
                .entry((kind, label))
                .or_insert(0) += n;
        }
    }

    /// Seat load 2026-11-13 (S0) — `replication_io`, keyed `<kind>:<label>`.
    #[must_use]
    pub fn replication_io(&self) -> HashMap<String, u64> {
        self.replication_io
            .read()
            .iter()
            .map(|((kind, label), n)| (format!("{}:{label}", kind.as_wire_str()), *n))
            .collect()
    }

    /// CIRISEdge#853 — count one responder round lifecycle `outcome` (one of
    /// [`RESPONDER_ROUND_OUTCOMES`]) for `kind`.
    pub fn inc_responder_round(&self, kind: EnvelopeKind, outcome: &'static str) {
        *self
            .responder_rounds_total
            .write()
            .entry((kind, outcome))
            .or_insert(0) += 1;
    }

    /// CIRISEdge#853 — a link a peer dialled established: start timing its
    /// link-up. Not tracked past [`RESPONDER_LINK_UP_TRACKED_MAX`] (after
    /// shedding entries older than [`RESPONDER_LINK_UP_TIMEOUT`], counted as
    /// `timeout`).
    pub fn responder_link_up_begin(&self, link: [u8; 16]) {
        let mut pending = self.responder_link_up_pending.write();
        if pending.len() >= RESPONDER_LINK_UP_TRACKED_MAX {
            let before = pending.len();
            pending.retain(|_, at| at.elapsed() < RESPONDER_LINK_UP_TIMEOUT);
            let shed = (before - pending.len()) as u64;
            if shed > 0 {
                *self
                    .responder_link_up_total
                    .write()
                    .entry(LINK_UP_TIMEOUT)
                    .or_insert(0) += shed;
            }
            if pending.len() >= RESPONDER_LINK_UP_TRACKED_MAX {
                return;
            }
        }
        pending.insert(link, std::time::Instant::now());
    }

    /// CIRISEdge#853 — a link-up `stage` (a `LINK_UP_STAGE_*` token) finished
    /// on `link`: record the time since its link-up began. A link not being
    /// timed (one this node dialled, or past the tracker's cap) records nothing.
    pub fn responder_link_up_stage(&self, link: [u8; 16], stage: &'static str) {
        let Some(at) = self.responder_link_up_pending.read().get(&link).copied() else {
            return;
        };
        self.responder_link_up_seconds
            .write()
            .entry(stage)
            .or_default()
            .observe(RESPONDER_LINK_UP_BUCKETS_SECONDS, at.elapsed());
    }

    /// CIRISEdge#853 — `link`'s link-up ended with `outcome` (one of
    /// [`LINK_UP_OUTCOMES`]); counted once, and only for a link being timed.
    pub fn responder_link_up_end(&self, link: [u8; 16], outcome: &'static str) {
        if self
            .responder_link_up_pending
            .write()
            .remove(&link)
            .is_none()
        {
            return;
        }
        *self
            .responder_link_up_total
            .write()
            .entry(outcome)
            .or_insert(0) += 1;
    }

    /// 45.4 test seam — whether `link`'s responder link-up is still being
    /// timed (no application frame has ended it yet).
    #[doc(hidden)]
    #[must_use]
    pub fn responder_link_up_pending_for_test(&self, link: [u8; 16]) -> bool {
        self.responder_link_up_pending.read().contains_key(&link)
    }

    /// CIRISEdge#853 — end every link-up older than
    /// [`RESPONDER_LINK_UP_TIMEOUT`] as `timeout`. Run on the reaper's tick.
    ///
    /// CIRISEdge#1019 — returns each expired link with its age, so the caller
    /// can name it: the counter alone could not say WHICH dialers opened a link
    /// and never sent on it.
    pub fn responder_link_up_expire(&self) -> Vec<([u8; 16], std::time::Duration)> {
        let mut pending = self.responder_link_up_pending.write();
        let mut gone = Vec::new();
        pending.retain(|link, at| {
            let age = at.elapsed();
            let keep = age < RESPONDER_LINK_UP_TIMEOUT;
            if !keep {
                gone.push((*link, age));
            }
            keep
        });
        if !gone.is_empty() {
            *self
                .responder_link_up_total
                .write()
                .entry(LINK_UP_TIMEOUT)
                .or_insert(0) += gone.len() as u64;
        }
        gone
    }

    /// CIRISEdge P0 telemetry — record one anti-entropy round's wall time
    /// for `kind` into [`Self::replication_round_duration_seconds`].
    pub fn observe_round_duration(&self, kind: EnvelopeKind, d: std::time::Duration) {
        self.replication_round_duration_seconds
            .write()
            .entry(kind)
            .or_default()
            .observe(REPLICATION_ROUND_DURATION_BUCKETS_SECONDS, d);
    }

    /// CIRISEdge P0 telemetry — record one advertise-sweep permit wait into
    /// [`Self::sweep_permit_wait_seconds`].
    pub fn observe_sweep_permit_wait(&self, d: std::time::Duration) {
        self.sweep_permit_wait_seconds
            .write()
            .observe(SWEEP_PERMIT_WAIT_BUCKETS_SECONDS, d);
    }

    /// CIRISEdge#853 — `responder_rounds_total`, keyed `<kind>:<outcome>`
    /// (the bundle's [`EdgeMetricsBundle::responder_rounds_total`]).
    #[must_use]
    pub fn responder_rounds_total(&self) -> HashMap<String, u64> {
        self.responder_rounds_total
            .read()
            .iter()
            .map(|((kind, outcome), n)| (format!("{}:{outcome}", kind.as_wire_str()), *n))
            .collect()
    }

    /// CIRISEdge#853 — `responder_link_up_seconds`, by stage.
    #[must_use]
    pub fn responder_link_up_seconds(&self) -> HashMap<String, HistogramSnapshot> {
        self.responder_link_up_seconds
            .read()
            .iter()
            .map(|(stage, h)| {
                (
                    (*stage).to_string(),
                    h.snapshot(RESPONDER_LINK_UP_BUCKETS_SECONDS),
                )
            })
            .collect()
    }

    /// CIRISEdge#853 — `responder_link_up_total`, every outcome present.
    #[must_use]
    pub fn responder_link_up_total(&self) -> HashMap<String, u64> {
        let totals = self.responder_link_up_total.read();
        LINK_UP_OUTCOMES
            .iter()
            .map(|o| ((*o).to_string(), totals.get(o).copied().unwrap_or(0)))
            .collect()
    }

    /// Snapshot all counters + gauges as plain `HashMap`s — the
    /// projection consumers (PyO3 / UniFFI / Prometheus exposition)
    /// render into their respective wire shapes. Each `HashMap` is a
    /// fresh clone of the live state; the live map is unlocked
    /// immediately after the clone so emitters aren't blocked across
    /// the projection step.
    // A flat field-by-field projection, one line per counter family;
    // straight-line, nothing to factor. `edge_metrics_bundle_fields!` holds
    // it to the bundle (CIRISEdge#848).
    #[allow(clippy::too_many_lines)]
    #[must_use]
    pub fn snapshot(&self) -> EdgeMetricsBundle {
        let t = self.telemetry.snapshot();
        let wire = self.wire_bytes.snapshot();
        // The raw count of real frames is a clock of the node's real traffic;
        // it leaves only through `ShapingWindows`.
        let mut link_shaping = registered(&self.link_shaping, LINK_SHAPING_LABELS);
        link_shaping.remove(LINK_SHAPING_FRAMES_REAL);
        // Milliseconds and entry counts, far below 2^52.
        #[allow(clippy::cast_precision_loss)]
        let holdings_index_gauge = self
            .holdings_index_gauge()
            .into_iter()
            .map(|(k, v)| (k, v as f64))
            .collect();
        // Entry counts, far below 2^52.
        #[allow(clippy::cast_precision_loss)]
        let structure_sizes = registered(&self.structure_sizes, STRUCTURE_SIZE_LABELS)
            .into_iter()
            .map(|(k, v)| (k, v as f64))
            .collect();
        EdgeMetricsBundle {
            envelopes_sent_total: self.envelopes_sent_total.read().clone(),
            envelopes_received_total: self.envelopes_received_total.read().clone(),
            send_failures_total: self.send_failures_total.read().clone(),
            verify_failures_total: self.verify_failures_total.read().clone(),
            durable_enqueued_total: self.durable_enqueued_total.read().clone(),
            transport_bytes_in_total: self.transport_bytes_in_total.read().clone(),
            transport_bytes_out_total: self.transport_bytes_out_total.read().clone(),
            transport_wire_bytes_in_total: wire.family(crate::wire_bytes::WireDir::In),
            transport_wire_bytes_out_total: wire.family(crate::wire_bytes::WireDir::Out),
            links_active: self.link_census.links_active(),
            distinct_peers_1h: self.link_census.distinct_peers_1h(),
            distinct_peers_24h: self.link_census.distinct_peers_24h(),
            top_peers_by_bytes: self.link_census.top_peers_by_bytes(),
            link_duration_seconds: self.link_census.link_duration_seconds(),
            peer_reachability_ratio: self.peer_reachability_ratio.read().clone(),
            inbound_dropped_low_trust: self.inbound_dropped_low_trust(),
            blob_serve_legacy_dag_walks: self.blob_serve_legacy_dag_walks(),
            replication_round_outcomes_total: {
                let held = self.replication_round_outcomes_total.read();
                [
                    RoundOutcome::Completed,
                    RoundOutcome::Refused,
                    RoundOutcome::TimedOut,
                    RoundOutcome::Error,
                    RoundOutcome::NoRoute,
                ]
                .iter()
                .map(|o| (*o, held.get(o).copied().unwrap_or(0)))
                .collect()
            },
            replication_inbound_backpressure_drops: self.inbound_backpressure_drops(),
            replication_inbound_backpressure_drops_by_role: self
                .replication_inbound_backpressure_drops_by_role
                .read()
                .clone(),
            blob_serve_refusals: self
                .blob_serve_refusals
                .read()
                .iter()
                .map(|(k, v)| ((*k).to_string(), *v))
                .collect(),
            blob_pull_sources: self
                .blob_pull_sources
                .read()
                .iter()
                .map(|(k, v)| ((*k).to_string(), *v))
                .collect(),
            blob_pull_refusals: self
                .blob_pull_refusals
                .read()
                .iter()
                .map(|(k, v)| ((*k).to_string(), *v))
                .collect(),
            blob_dag_phases: owned_keys(&self.blob_dag_phases),
            blob_dag_chunks: owned_keys(&self.blob_dag_chunks),
            durability_custody: owned_keys(&self.durability_custody),
            delivery_receipts: owned_keys(&self.delivery_receipts),
            blob_route_refusals: self
                .blob_route_refusals
                .read()
                .iter()
                .map(|(k, v)| ((*k).to_string(), *v))
                .collect(),
            blob_scoped_carriers: self
                .blob_scoped_carriers
                .read()
                .iter()
                .map(|(k, v)| ((*k).to_string(), *v))
                .collect(),
            bootstrap_door_outcomes: self
                .bootstrap_door_outcomes
                .read()
                .iter()
                .map(|(k, v)| ((*k).to_string(), *v))
                .collect(),
            transport_inbound_drops: self.transport_inbound_drops(),
            av_plane: registered(&self.av_plane, AV_PLANE_LABELS),
            link_seal: registered(&self.link_seal, LINK_SEAL_LABELS),
            link_shaping,
            direct_link: registered(&self.direct_link, DIRECT_LINK_LABELS),
            peer_binding: registered(&self.peer_binding, PEER_BINDING_LABELS),
            key_plane_sweep: self.key_plane_sweep(),
            sweep_permits: self.sweep_permits(),
            holdings_index: self.holdings_index(),
            holdings_index_gauge,
            persisted_standing: self.persisted_standing(),
            link_stall: registered(&self.link_stall, LINK_STALL_LABELS),
            direct_link_upgrade_guarded: registered(
                &self.direct_link_upgrade_guarded,
                UPGRADE_GUARDED_LABELS,
            ),
            advertise: registered(&self.advertise, ADVERTISE_LABELS),
            replication_reach: registered(&self.replication_reach, REPLICATION_REACH_LABELS),
            bundle_pull: registered(&self.bundle_pull, BUNDLE_PULL_LABELS),
            initiator_peers: registered(&self.initiator_peers, INITIATOR_PEERS_LABELS),
            memo_reads: registered(&self.memo_reads, MEMO_READ_LABELS),
            structure_sizes,
            direct_links_active: self.direct_links_active(),
            first_contact_outcomes: self
                .first_contact_outcomes
                .read()
                .iter()
                .map(|(k, v)| ((*k).to_string(), *v))
                .collect(),
            replication_routed_to_responder_total: self.route_counters().0,
            replication_routed_to_initiator_total: self.route_counters().1,
            replication_reply_dropped_total: self.route_counters().2,
            announce_intake_evictions: self.announce_intake_evictions(),
            transport_packets_dropped: self.transport_packets_dropped(),
            known_destination_evictions: self.known_destination_evictions(),
            transport_signer_id_mismatch: self.transport_signer_id_mismatch(),
            link_pool_links: self.link_pool_links(),
            link_pool_max_per_destination: self.link_pool_max_per_destination(),
            link_pool_closed_by_reason: self.link_pool_closed_by_reason(),
            inbound_links: self.inbound_links(),
            outbound_links: self.outbound_links(),
            inbound_link_closed_by_reason: self.inbound_link_closed_by_reason(),
            outbound_link_closed_by_reason: self.outbound_link_closed_by_reason(),
            link_before_binding: self.link_before_binding(),
            announce_queue_drop_first_seen: self.announce_queue_drop_first_seen(),
            channel_first_skipped_over_cap: self.channel_first_skipped_over_cap(),
            announce_to_binding_ms_last: self.announce_to_binding_ms_last(),
            withholds_by_reason: self.withholds_by_reason.read().clone(),
            recent_withholds: self.recent_withholds.read().iter().cloned().collect(),
            replication_envelopes_served_total: every_kind(
                &self.replication_envelopes_served_total,
            ),
            apply_refusals_by_kind: every_kind(&self.apply_refusals_by_kind),
            key_apply_refusals_by_reason: self.key_apply_refusals_by_reason.read().clone(),
            attestation_apply_refusals_by_reason: self
                .attestation_apply_refusals_by_reason
                .read()
                .clone(),
            apply_refusals_by_class: self.apply_refusals_by_class.read().clone(),
            envelope_kind_retired_refusals: self.envelope_kind_retired_refusals.read().clone(),
            rows_parked_on_signer: every_kind(&self.rows_parked_on_signer),
            signer_releases: self.signer_releases(),
            retry_suppressions: self.retry_suppressions(),
            signer_park_evictions: self.signer_park_evictions(),
            refusal_memory_len: self.refusal_memory().len,
            refusal_memory_capacity: self.refusal_memory().capacity,
            parked_on_signer_len: self.refusal_memory().parked_on_signer_len,
            parked_on_signer_capacity: self.refusal_memory().parked_on_signer_capacity,
            replication_applied_total: every_kind(&self.replication_applied_total),
            replication_duplicate_total: every_kind(&self.replication_duplicate_total),
            removal_delivery: self.removal_receipts.read().delta(),
            replication_round_duration_seconds: {
                let held = self.replication_round_duration_seconds.read();
                EnvelopeKind::ALL
                    .iter()
                    .map(|k| {
                        let h = held.get(k).cloned().unwrap_or_default();
                        (*k, h.snapshot(REPLICATION_ROUND_DURATION_BUCKETS_SECONDS))
                    })
                    .collect()
            },
            sweep_permit_wait_seconds: self
                .sweep_permit_wait_seconds
                .read()
                .snapshot(SWEEP_PERMIT_WAIT_BUCKETS_SECONDS),
            responder_rounds_total: self.responder_rounds_total(),
            replication_io: self.replication_io(),
            peer_activity: self.peer_activity(),
            persist_reads: persist_reads_snapshot(),
            responder_link_up_seconds: self.responder_link_up_seconds(),
            responder_link_up_total: self.responder_link_up_total(),
            recovered_links_total: self.recovered_links_total(),
            unclaimed_ship_refused_total: self.unclaimed_ship_refused_total(),
            event_handler_duration_seconds: t.event_handler_duration_seconds,
            seal_keying_duration_seconds: t.seal_keying_duration_seconds,
            replication_inbound_wait_seconds: t.replication_inbound_wait_seconds,
            replication_reply_wait_seconds: t.replication_reply_wait_seconds,
            shaping_row_wait_seconds: t.shaping_row_wait_seconds,
            alm_failover_gap_seconds: t.alm_failover_gap_seconds,
            call_setup_duration_seconds: t.call_setup_duration_seconds,
            first_contact_duration_seconds: t.first_contact_duration_seconds,
            refusal_attempts: t.refusal_attempts,
            wake_first_round_duration_seconds: t.wake_first_round_duration_seconds,
            seal_keyer_queued: t.seal_keyer_queued,
            seal_keyer_workers: t.seal_keyer_workers,
            seal_awaiting_links: t.seal_awaiting_links,
            seal_awaiting_bytes: t.seal_awaiting_bytes,
            seal_held_bytes: t.seal_held_bytes,
            replication_reply_queued: t.replication_reply_queued,
            load_tier: t.load_tier,
            load_host_pressure: t.load_host_pressure,
            load_pressure_report_age_seconds: t.load_pressure_report_age_seconds,
            load_tier_changes_total: t.load_tier_changes_total,
            load_lever_level: t.load_lever_level,
            load_lever_lease_seconds: t.load_lever_lease_seconds,
            load_lever_changes_total: t.load_lever_changes_total,
            forward_links_live: t.forward_links_live,
            forward_admitted_total: t.forward_admitted_total,
            forward_refusals_total: t.forward_refusals_total,
            forward_packets_per_second: t.forward_packets_per_second,
            forward_bits_per_second: t.forward_bits_per_second,
            shaping_enabled: t.shaping_enabled,
            av_datagrams_enabled: t.av_datagrams_enabled,
            shaping_links: t.shaping_links,
            shaping_free_slots: t.shaping_free_slots,
            shaping_seat_roster_age_seconds: t.shaping_seat_roster_age_seconds,
            shaping_frames_real_windowed: t.shaping_frames_real_windowed,
            shaping_windows_withheld: t.shaping_windows_withheld,
            leviculum_events_queued: t.leviculum_events_queued,
            leviculum_events_capacity: t.leviculum_events_capacity,
            leviculum_events_dropped: t.leviculum_events_dropped,
            leviculum_shed_packets: t.leviculum_shed_packets,
            direct_link_proposing: t.direct_link_proposing,
            alm_active_calls: t.alm_active_calls,
            alm_c3_peers: t.alm_c3_peers,
            alm_uplink_backlog_ms: t.alm_uplink_backlog_ms,
            alm_media_budget_bps: t.alm_media_budget_bps,
            decision_row_unheard_total: t.decision_row_unheard_total,
            decision_row_subscribers: t.decision_row_subscribers,
            group_backfill_rows_read_total: t.group_backfill_rows_read_total,
            group_backfill_rows_kept_total: t.group_backfill_rows_kept_total,
            group_backfill_completed_total: t.group_backfill_completed_total,
            apply_refusals: t.apply_refusals,
            loop_last_progress_age_seconds: t.loop_last_progress_age_seconds,
            node_alive: t.node_alive,
            call_legs: t.call_legs,
            call_legs_overflow: t.call_legs_overflow,
        }
    }
}

/// CIRISEdge#819 — why a pooled Reticulum link left its pool.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LinkPoolCloseReason {
    /// Idle past the pool's idle bound; edge closed it.
    IdleExpired,
    /// Released into a pool already holding its cap of idle lanes; edge
    /// closed it. RETIRED in v40.0.11 (CIRISEdge#853): no release trims a
    /// pool any more, so this always reads 0; the token stays so a dashboard
    /// keyed on it keeps a series.
    PoolFull,
    /// The link closed on its own (the peer, leviculum's reap, or another
    /// teardown) and its pool entry was dropped.
    LinkClosed,
}

impl LinkPoolCloseReason {
    /// The stable token.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::IdleExpired => "idle_expired",
            Self::PoolFull => "pool_full",
            Self::LinkClosed => "link_closed",
        }
    }
}

/// CIRISEdge#853 — every way an established Reticulum link leaves a node,
/// counted per direction (`inbound_link_closed_by_reason` /
/// `outbound_link_closed_by_reason`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LinkCloseCause {
    /// The responder-side inbound reap: idle past the inbound idle bound.
    IdleExpired,
    /// The pool reaper: a pooled lane idle past the pool bound (#819).
    PoolIdleExpired,
    /// The pool reaper: a lane released into a full pool (#819). RETIRED in
    /// v40.0.11 (no release trims a pool); always 0, kept for its series.
    PoolFull,
    /// Any other teardown this node asked for (the host's `link_teardown`, a
    /// scoped-lane eviction).
    LocalTeardown,
    /// leviculum `LinkClosed { Normal }` for a close edge did not ask for.
    Normal,
    /// leviculum `LinkClosed { PeerClosed }`: the far end closed it.
    PeerClosed,
    /// leviculum `LinkClosed { Timeout }`.
    Timeout,
    /// leviculum `LinkClosed { Stale }`: leviculum's own idle reap.
    Stale,
    /// leviculum `LinkClosed { InvalidProof }`.
    InvalidProof,
    /// leviculum `LinkClosed { ChannelExhausted }`.
    ChannelExhausted,
    /// leviculum `LinkClosed { Blackholed }`.
    Blackholed,
    /// A `LinkClosed` reason this edge does not know (leviculum's enum is
    /// non-exhaustive).
    Other,
    /// The node no longer holds the link and edge never heard it close (a
    /// `LinkClosed` lost to a control-plane overflow, or any other silent
    /// departure); found by the reaper's reconciliation pass.
    Vanished,
}

impl LinkCloseCause {
    /// How many causes there are.
    pub const COUNT: usize = 13;

    /// Every cause, in token order.
    pub const ALL: [Self; Self::COUNT] = [
        Self::IdleExpired,
        Self::PoolIdleExpired,
        Self::PoolFull,
        Self::LocalTeardown,
        Self::Normal,
        Self::PeerClosed,
        Self::Timeout,
        Self::Stale,
        Self::InvalidProof,
        Self::ChannelExhausted,
        Self::Blackholed,
        Self::Other,
        Self::Vanished,
    ];

    /// The stable token.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::IdleExpired => "idle_expired",
            Self::PoolIdleExpired => "pool_idle_expired",
            Self::PoolFull => "pool_full",
            Self::LocalTeardown => "local_teardown",
            Self::Normal => "normal",
            Self::PeerClosed => "peer_closed",
            Self::Timeout => "timeout",
            Self::Stale => "stale",
            Self::InvalidProof => "invalid_proof",
            Self::ChannelExhausted => "channel_exhausted",
            Self::Blackholed => "blackholed",
            Self::Other => "other",
            Self::Vanished => "vanished",
        }
    }

    /// This cause's counter slot.
    #[must_use]
    pub fn index(self) -> usize {
        Self::ALL.iter().position(|c| *c == self).unwrap_or(0)
    }
}

fn link_closed_by_cause(
    counters: &[std::sync::atomic::AtomicU64; LinkCloseCause::COUNT],
) -> HashMap<String, u64> {
    LinkCloseCause::ALL
        .iter()
        .map(|c| {
            (
                c.as_str().to_owned(),
                counters[c.index()].load(std::sync::atomic::Ordering::Relaxed),
            )
        })
        .collect()
}

/// CIRISEdge#858 — the replication refusal memory's size and bounds. A gauge
/// set by the one production bridge after every change to the memory, so the
/// snapshot is current without reaching into the replication runtime.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RefusalMemoryGauges {
    /// Rows remembered as refused, both classes (`refusal_memory_len`).
    pub len: u64,
    /// The bound on `len`: the ordinary cap plus the park cap.
    pub capacity: u64,
    /// Rows parked on a signer right now (`parked_on_signer_len`).
    pub parked_on_signer_len: u64,
    /// The bound on `parked_on_signer_len`.
    pub parked_on_signer_capacity: u64,
}

/// Point-in-time projection of [`EdgeMetrics`]. Returned by
/// [`EdgeMetrics::snapshot`]; consumed by the PyO3 / UniFFI projection
/// methods. Owned `HashMap`s — emitters can keep writing through the
/// underlying `Arc<RwLock<_>>` while a consumer renders the bundle.
///
/// A field added here MUST be added to [`EDGE_METRICS_BUNDLE_FIELDS`]'s
/// macro list too (the build fails otherwise), and the binding parity tests
/// then fail until BOTH the PyO3 and the UniFFI snapshot project it.
#[derive(Debug, Clone)]
pub struct EdgeMetricsBundle {
    pub envelopes_sent_total: HashMap<MessageType, u64>,
    pub envelopes_received_total: HashMap<MessageType, u64>,
    pub send_failures_total: HashMap<(TransportId, String), u64>,
    pub verify_failures_total: HashMap<VerifyErrorClass, u64>,
    pub durable_enqueued_total: HashMap<DeliveryClass, u64>,
    pub transport_bytes_in_total: HashMap<TransportId, u64>,
    pub transport_bytes_out_total: HashMap<TransportId, u64>,
    /// CIRISEdge#1025 — bytes received on the wire, keyed `transport:plane`
    /// ([`crate::wire_bytes`]). A transport's planes sum to what its
    /// interfaces carried; `other` is the part edge did not attribute.
    pub transport_wire_bytes_in_total: std::collections::BTreeMap<String, u64>,
    /// CIRISEdge#1025 — bytes sent on the wire, keyed `transport:plane`.
    pub transport_wire_bytes_out_total: std::collections::BTreeMap<String, u64>,
    /// CIRISEdge#1025 — established Reticulum links now, keyed
    /// `transport:direction` (every [`crate::link_census::LINKS_ACTIVE_KEYS`]
    /// key present). A link on a punched interface is `udp-direct`.
    pub links_active: std::collections::BTreeMap<String, u64>,
    /// CIRISEdge#1025 — distinct authenticated peers with a link to this node
    /// in the last hour (HyperLogLog, ±1.6 % standard error).
    pub distinct_peers_1h: u64,
    /// CIRISEdge#1025 — the same over the last 24 hours.
    pub distinct_peers_24h: u64,
    /// CIRISEdge#1025 — the heaviest peers by wire bytes since start, at most
    /// [`crate::link_census::TOP_PEERS_EXPORTED`], heaviest first, each keyed
    /// by a per-process salted hash (never a metric label).
    pub top_peers_by_bytes: Vec<crate::link_census::TopPeerBytes>,
    /// CIRISEdge#1025 — established → closed, keyed `class:cause`; a label
    /// set nothing closed under is absent.
    pub link_duration_seconds: HashMap<String, HistogramSnapshot>,
    pub peer_reachability_ratio: HashMap<(String, String), f64>,
    /// CIRISEdge#48-B (v0.19.6) — cumulative count of envelopes
    /// dropped at `dispatch_inbound` due to trust short-circuit.
    pub inbound_dropped_low_trust: u64,
    /// CIRISEdge#370 — cumulative per-outcome anti-entropy round count
    /// (keyed by [`RoundOutcome`]). Empty until the runtime is started
    /// with a live metrics handle configured.
    pub replication_round_outcomes_total: HashMap<RoundOutcome, u64>,
    /// CIRISEdge#373 — cumulative inbound frames dropped on coordinator
    /// channel back-pressure (previously a silent WARN).
    pub replication_inbound_backpressure_drops: u64,
    /// CIRISEdge#662 — the same, by role (`"responder"` / `"initiator"`).
    pub replication_inbound_backpressure_drops_by_role: HashMap<String, u64>,
    /// CIRISEdge#640 — blob holders dropped from a pull by refusal branch.
    pub blob_route_refusals: HashMap<String, u64>,
    /// CIRISEdge#640 — `BlobChunkFetch`es received and not served, by branch.
    pub blob_serve_refusals: HashMap<String, u64>,
    /// CIRISEdge#771 — chunk serves answered by the legacy DAG stream walk.
    pub blob_serve_legacy_dag_walks: u64,
    /// CIRISEdge#718 — which link each scoped body rode (`send:*`) and
    /// identity-link admissions (`serve:identity_link_admitted`).
    pub blob_scoped_carriers: HashMap<String, u64>,
    /// CIRISEdge#646 — where each pull found its holders, `scope:source`.
    pub blob_pull_sources: HashMap<String, u64>,
    /// CIRISEdge#717 — pulls that refused to store, by reason.
    pub blob_pull_refusals: HashMap<String, u64>,
    /// CIRISEdge#739 — chunk-DAG phase clocks, `(total ns, samples)` by phase.
    pub blob_dag_phases: HashMap<String, (u64, u64)>,
    /// CIRISEdge#739 — chunk-DAG chunk ledger by outcome (`adopted`,
    /// `skipped_held`, `in_flight_peak`).
    pub blob_dag_chunks: HashMap<String, u64>,
    /// CIRISEdge#763 — durability-pass custody outcomes by tag.
    pub durability_custody: HashMap<String, u64>,
    /// CIRISEdge#738 — delivery receipts for files, by tag.
    pub delivery_receipts: HashMap<String, u64>,
    /// CIRISEdge#636 — bootstrap-door decisions by label (`attributed` /
    /// `unbound` / `not_applicable`). The door never drops.
    pub bootstrap_door_outcomes: HashMap<String, u64>,
    /// CIRISEdge#728 — transport receive-side refusals by `drop_inbound`
    /// reason tag (`identity_frame_on_scoped_link`, …).
    pub transport_inbound_drops: HashMap<String, u64>,
    /// CIRISEdge#683 — the opaque-plane first-contact door by label.
    pub first_contact_outcomes: HashMap<String, u64>,
    /// CIRISEdge#805 — the A/V plane on the live node by `AV_*` label.
    pub av_plane: HashMap<String, u64>,
    /// CC 5.3.3.5 E1 — the per-link transit seal by `LINK_SEAL_*` label.
    pub link_seal: HashMap<String, u64>,
    /// CC 5.4.3 — link shaping by `LINK_SHAPING_*` label.
    pub link_shaping: HashMap<String, u64>,
    /// CIRISEdge#805 item 8 — direct links by `DIRECT_LINK_*` label.
    pub direct_link: HashMap<String, u64>,
    /// The peer bindings dials check link proofs against, by
    /// `PEER_BINDING_*` label.
    pub peer_binding: HashMap<String, u64>,
    /// CIRISEdge#930 — the key-plane listings' cost by `KEY_PLANE_*` label.
    pub key_plane_sweep: HashMap<String, u64>,
    /// CIRISEdge#971 — sweep-gate acquires by `SWEEP_PERMIT_*` site.
    pub sweep_permits: HashMap<String, u64>,
    /// CIRISEdge#971 — the holdings index's counters by `HOLDINGS_*` label.
    pub holdings_index: HashMap<String, u64>,
    /// CIRISEdge#971 — the holdings index's gauges by `HOLDINGS_GAUGE_*` label.
    pub holdings_index_gauge: HashMap<String, f64>,
    /// v44 LTS — the persisted-standing refresh by `PERSISTED_STANDING_*` label.
    pub persisted_standing: HashMap<String, u64>,
    /// CIRISEdge#926 — the link stall guard by `LINK_STALL_*` label.
    pub link_stall: HashMap<String, u64>,
    /// v44 — Resources kept off an upgrading link by `UPGRADE_GUARDED_*` label.
    pub direct_link_upgrade_guarded: HashMap<String, u64>,
    /// `advertise.<label>`: the advertise sweep's ledger.
    pub advertise: HashMap<String, u64>,
    /// CIRISEdge#971 — `replication_reach.<label>`.
    pub replication_reach: HashMap<String, u64>,
    /// CIRISEdge#971 (d) — `bundle_pull.<label>`.
    pub bundle_pull: HashMap<String, u64>,
    /// CIRISEdge#971 — `initiator_peers.<source>`, a gauge.
    pub initiator_peers: HashMap<String, u64>,
    /// 45.1.9 — `memo_reads.<memo>.<reason>`: every hot-path memo lookup.
    pub memo_reads: HashMap<String, u64>,
    /// 45.1.9 — `structure_sizes.<structure>`, gauges set where each changes.
    pub structure_sizes: HashMap<String, f64>,
    /// CIRISEdge#805 item 8 — peers with a direct path now.
    pub direct_links_active: u64,
    /// CIRISEdge#634 — inbound frames routed to a responder (the peer's round).
    pub replication_routed_to_responder_total: u64,
    /// CIRISEdge#634 — replies routed into an initiator's round inbox.
    pub replication_routed_to_initiator_total: u64,
    /// CIRISEdge#634 — replies dropped at the registry: no round we are
    /// driving answers to them.
    pub replication_reply_dropped_total: u64,
    /// CIRISEdge#530 — cumulative UNRETAINED peer bindings evicted from the live
    /// announce-intake map under capacity backpressure. Zero on a node with room;
    /// climbing on one at cap. `Rooted` bindings are pinned and never counted.
    pub announce_intake_evictions: u64,
    /// CIRISEdge#809 — packets the Reticulum transport dropped on arrival
    /// (every leviculum `DropReason`). Routine nonzero; watch the slope.
    pub transport_packets_dropped: u64,
    /// CIRISEdge#809 / leviculum#49 — identity-cap evictions in leviculum's
    /// known-destinations store, mirrored at the last transport readback.
    /// Zero with room; climbing = at cap, unretained LRU destinations going.
    pub known_destination_evictions: u64,
    /// CIRISEdge#541/#805 — transports whose federation signer is not the
    /// identity they advertise (peers cannot root them or key an A/V hop to
    /// them). Zero on a correctly wired host.
    pub transport_signer_id_mismatch: u64,
    /// CIRISEdge#819 — pooled Reticulum links (identity + scoped), at the
    /// transport's last pool-reaper pass.
    pub link_pool_links: u64,
    /// CIRISEdge#819 — the largest pool for one destination at that pass.
    pub link_pool_max_per_destination: u64,
    /// CIRISEdge#819 — pooled links closed, by [`LinkPoolCloseReason`] token
    /// (`idle_expired`, `pool_full`, `link_closed`); every token present.
    pub link_pool_closed_by_reason: HashMap<String, u64>,
    /// CIRISEdge#853 — established links a peer opened to this node.
    pub inbound_links: u64,
    /// CIRISEdge#853 — established links this node dialled.
    pub outbound_links: u64,
    /// CIRISEdge#853 — inbound links closed, by [`LinkCloseCause`] token
    /// (`idle_expired`, `peer_closed`, `timeout`, `stale`, `vanished`, …);
    /// every token present.
    pub inbound_link_closed_by_reason: HashMap<String, u64>,
    /// CIRISEdge#853 — outbound links closed, by [`LinkCloseCause`] token.
    pub outbound_link_closed_by_reason: HashMap<String, u64>,
    /// CIRISEdge#627 — links identified before their announcer was bound.
    /// 0 in steady state; nonzero = the announce-before-link ordering broke.
    pub link_before_binding: u64,
    /// CIRISEdge#627 — first-seen announces shed at a full priority lane. 0.
    pub announce_queue_drop_first_seen: u64,
    /// CIRISEdge#722 — reverse-path frames sent Resource-first because they
    /// exceeded `CHANNEL_FIRST_MAX_FRAGMENTS` (every hybrid-signed row does at a
    /// 500-byte MTU: the ML-DSA-65 signature alone outweighs eight fragments).
    pub channel_first_skipped_over_cap: u64,
    /// CIRISEdge#627 — latest Stage-1 announce→binding latency, ms (0–2 expected).
    pub announce_to_binding_ms_last: u64,
    /// CIRISEdge#433 — cumulative per-reason withhold count. Empty on an IDLE
    /// node; non-empty on a WITHHOLDING one. That difference is the whole point.
    pub withholds_by_reason: HashMap<WithholdReason, u64>,
    /// CIRISEdge#433 — the recent-withholds attribution window, oldest first,
    /// at most [`RECENT_WITHHOLDS_CAP`] entries.
    pub recent_withholds: Vec<WithholdRecord>,
    /// CIRISEdge#433 — cumulative per-kind count of envelopes the replication
    /// plane actually served (the counter `envelopes_sent_total` never saw).
    pub replication_envelopes_served_total: HashMap<EnvelopeKind, u64>,
    /// persist v24.2.0 / #565 — refused applies per envelope kind (the
    /// receive-plane mirror, kind axis).
    pub apply_refusals_by_kind: HashMap<EnvelopeKind, u64>,
    /// persist v24.2.0 / #565 — typed Key-plane policy refusals by persist's
    /// stable token (closed, append-only 9-token contract).
    pub key_apply_refusals_by_reason: HashMap<String, u64>,
    /// CIRISEdge#459 — typed Attestation-plane policy refusals by persist's
    /// stable `AttestationRefusalReason` token (closed, append-only).
    pub attestation_apply_refusals_by_reason: HashMap<String, u64>,
    /// CIRISEdge#522 — snapshot of
    /// [`EdgeMetrics::apply_refusals_by_class`]: the three v38.2.0 apply-door
    /// classes by their stable tokens.
    pub apply_refusals_by_class: HashMap<String, u64>,
    /// persist v59.0.0 — snapshot of
    /// [`EdgeMetrics::envelope_kind_retired_refusals`]: framed key-plane
    /// objects refused `federation_envelope_kind_retired`, per kind label.
    pub envelope_kind_retired_refusals: HashMap<String, u64>,
    /// CIRISEdge#858 — rows parked on a signer since start, per plane.
    pub rows_parked_on_signer: HashMap<EnvelopeKind, u64>,
    /// CIRISEdge#858 — rows released from a park since start.
    pub signer_releases: u64,
    /// CIRISEdge#858 — wanted hashes dropped by the refusal memory since start.
    pub retry_suppressions: u64,
    /// CIRISEdge#858 — parks evicted by the park capacity since start.
    pub signer_park_evictions: u64,
    /// CIRISEdge#858 — rows remembered as refused (both classes), as last
    /// set by the bridge.
    pub refusal_memory_len: u64,
    /// CIRISEdge#858 — the bound on `refusal_memory_len` (ordinary + park cap).
    pub refusal_memory_capacity: u64,
    /// CIRISEdge#858 — rows parked on a signer right now.
    pub parked_on_signer_len: u64,
    /// CIRISEdge#858 — the bound on `parked_on_signer_len`.
    pub parked_on_signer_capacity: u64,
    /// CIRISEdge#457 — per-kind accepted applies that changed local state.
    pub replication_applied_total: HashMap<EnvelopeKind, u64>,
    /// CIRISEdge#457 — per-kind already-held applies (distinct from applied).
    pub replication_duplicate_total: HashMap<EnvelopeKind, u64>,
    /// CIRISEdge#441 — the removal-delivery delta: per tracked removal row,
    /// offered/acked counts + peers still lacking a receipt.
    pub removal_delivery: Vec<RemovalRowDelta>,
    /// CIRISEdge P0 telemetry — anti-entropy round wall time per kind
    /// (exported as [`REPLICATION_ROUND_DURATION_METRIC`]).
    pub replication_round_duration_seconds: HashMap<EnvelopeKind, HistogramSnapshot>,
    /// CIRISEdge P0 telemetry — advertise-sweep permit wait (exported as
    /// [`SWEEP_PERMIT_WAIT_METRIC`]).
    pub sweep_permit_wait_seconds: HistogramSnapshot,
    /// CIRISEdge#853 — responder round lifecycle, keyed `<kind>:<outcome>`
    /// (outcomes: [`RESPONDER_ROUND_OUTCOMES`]).
    pub responder_rounds_total: HashMap<String, u64>,
    /// Seat load 2026-11-13 (S0) — replication rows and bytes moved, keyed
    /// `<kind>:<label>` (labels: [`REPLICATION_IO_LABELS`]).
    pub replication_io: HashMap<String, u64>,
    /// Seat load 2026-11-13 (S0) — `peer_activity.<label>`: initiator round
    /// outcomes and link up/down by peer class, and peers' wire levels.
    pub peer_activity: HashMap<String, u64>,
    /// Seat load 2026-11-13 (S0) — persist's read counters by caller, read
    /// from `ciris_persist::observe::snapshot().callers` at snapshot time:
    /// `<door>:<caller>.<reads|rows|bytes>`. Only the persist copy linked into
    /// this binary is read: in a host where the store runs in another
    /// binary's persist (the two-wheel Python case) it reads that copy's
    /// counters, not the store's.
    pub persist_reads: HashMap<String, u64>,
    /// CIRISEdge#853 — responder link-up latency by stage
    /// (`bundle_gate` / `announce_intake` / `owner_binding`).
    pub responder_link_up_seconds: HashMap<String, HistogramSnapshot>,
    /// CIRISEdge#853 — responder link-ups by outcome; every token present.
    pub responder_link_up_total: HashMap<String, u64>,
    /// CIRISEdge#853 — links recovered after a lost `LinkEstablished`.
    pub recovered_links_total: u64,
    /// CIRISEdge#853 — ships refused on a lane another transfer held.
    /// Unreachable by construction; non-zero is a regression.
    pub unclaimed_ship_refused_total: u64,
    /// v44 — see [`crate::telemetry::TELEMETRY_CATALOGUE`].
    pub event_handler_duration_seconds: HashMap<String, HistogramSnapshot>,
    /// v44 — see [`crate::telemetry::TELEMETRY_CATALOGUE`].
    pub seal_keying_duration_seconds: HashMap<String, HistogramSnapshot>,
    /// v44 — see [`crate::telemetry::TELEMETRY_CATALOGUE`].
    pub replication_inbound_wait_seconds: HashMap<String, HistogramSnapshot>,
    /// v44 — see [`crate::telemetry::TELEMETRY_CATALOGUE`].
    pub replication_reply_wait_seconds: HashMap<String, HistogramSnapshot>,
    /// v44 — see [`crate::telemetry::TELEMETRY_CATALOGUE`].
    pub shaping_row_wait_seconds: HashMap<String, HistogramSnapshot>,
    /// v44 — see [`crate::telemetry::TELEMETRY_CATALOGUE`].
    pub alm_failover_gap_seconds: HashMap<String, HistogramSnapshot>,
    /// v44 — see [`crate::telemetry::TELEMETRY_CATALOGUE`].
    pub call_setup_duration_seconds: HashMap<String, HistogramSnapshot>,
    /// v44 — see [`crate::telemetry::TELEMETRY_CATALOGUE`].
    pub first_contact_duration_seconds: HashMap<String, HistogramSnapshot>,
    /// v44 — see [`crate::telemetry::TELEMETRY_CATALOGUE`].
    pub refusal_attempts: HashMap<String, HistogramSnapshot>,
    /// v44 — see [`crate::telemetry::TELEMETRY_CATALOGUE`].
    pub wake_first_round_duration_seconds: HistogramSnapshot,
    /// v44 — see [`crate::telemetry::TELEMETRY_CATALOGUE`].
    pub seal_keyer_queued: HashMap<String, u64>,
    /// v44 — see [`crate::telemetry::TELEMETRY_CATALOGUE`].
    pub seal_keyer_workers: HashMap<String, u64>,
    /// v44 — see [`crate::telemetry::TELEMETRY_CATALOGUE`].
    pub seal_awaiting_links: u64,
    /// v44 — see [`crate::telemetry::TELEMETRY_CATALOGUE`].
    pub seal_awaiting_bytes: u64,
    /// v44 — see [`crate::telemetry::TELEMETRY_CATALOGUE`].
    pub seal_held_bytes: u64,
    /// v44 — see [`crate::telemetry::TELEMETRY_CATALOGUE`].
    pub replication_reply_queued: HashMap<String, u64>,
    /// v44 — see [`crate::telemetry::TELEMETRY_CATALOGUE`].
    pub load_tier: u64,
    /// v44 — see [`crate::telemetry::TELEMETRY_CATALOGUE`].
    pub load_host_pressure: u64,
    /// v44 — see [`crate::telemetry::TELEMETRY_CATALOGUE`].
    pub load_pressure_report_age_seconds: f64,
    /// v44 — see [`crate::telemetry::TELEMETRY_CATALOGUE`].
    pub load_tier_changes_total: HashMap<String, u64>,
    /// v44.1 — see [`crate::telemetry::TELEMETRY_CATALOGUE`].
    pub load_lever_level: HashMap<String, u64>,
    /// v44.1 — see [`crate::telemetry::TELEMETRY_CATALOGUE`].
    pub load_lever_lease_seconds: HashMap<String, u64>,
    /// v44.1 — see [`crate::telemetry::TELEMETRY_CATALOGUE`].
    pub load_lever_changes_total: HashMap<String, u64>,
    /// v44.1 — see [`crate::telemetry::TELEMETRY_CATALOGUE`].
    pub forward_links_live: u64,
    /// v44.1 — see [`crate::telemetry::TELEMETRY_CATALOGUE`].
    pub forward_admitted_total: u64,
    /// v44.1 — see [`crate::telemetry::TELEMETRY_CATALOGUE`].
    pub forward_refusals_total: HashMap<String, u64>,
    /// v44.1 — see [`crate::telemetry::TELEMETRY_CATALOGUE`].
    pub forward_packets_per_second: u64,
    /// v44.1 — see [`crate::telemetry::TELEMETRY_CATALOGUE`].
    pub forward_bits_per_second: u64,
    /// v44 — see [`crate::telemetry::TELEMETRY_CATALOGUE`].
    pub shaping_enabled: u64,
    /// leviculum#102 — see [`crate::telemetry::TELEMETRY_CATALOGUE`].
    pub av_datagrams_enabled: u64,
    /// v44 — see [`crate::telemetry::TELEMETRY_CATALOGUE`].
    pub shaping_links: HashMap<String, u64>,
    /// v44 — see [`crate::telemetry::TELEMETRY_CATALOGUE`].
    pub shaping_free_slots: u64,
    /// v44 — see [`crate::telemetry::TELEMETRY_CATALOGUE`].
    pub shaping_seat_roster_age_seconds: f64,
    /// v44 — see [`crate::telemetry::TELEMETRY_CATALOGUE`].
    pub shaping_frames_real_windowed: HashMap<String, u64>,
    /// v44 — see [`crate::telemetry::TELEMETRY_CATALOGUE`].
    pub shaping_windows_withheld: HashMap<String, u64>,
    /// v44 — see [`crate::telemetry::TELEMETRY_CATALOGUE`].
    pub leviculum_events_queued: HashMap<String, u64>,
    /// v44 — see [`crate::telemetry::TELEMETRY_CATALOGUE`].
    pub leviculum_events_capacity: HashMap<String, u64>,
    /// v44 — see [`crate::telemetry::TELEMETRY_CATALOGUE`].
    pub leviculum_events_dropped: HashMap<String, u64>,
    /// v44 — see [`crate::telemetry::TELEMETRY_CATALOGUE`].
    pub leviculum_shed_packets: u64,
    /// v44 — see [`crate::telemetry::TELEMETRY_CATALOGUE`].
    pub direct_link_proposing: u64,
    /// v44 — see [`crate::telemetry::TELEMETRY_CATALOGUE`].
    pub alm_active_calls: u64,
    /// v44 — see [`crate::telemetry::TELEMETRY_CATALOGUE`].
    pub alm_c3_peers: u64,
    /// 45.3 — see [`crate::telemetry::TELEMETRY_CATALOGUE`].
    pub alm_uplink_backlog_ms: u64,
    /// 45.3 — see [`crate::telemetry::TELEMETRY_CATALOGUE`].
    pub alm_media_budget_bps: u64,
    /// v44 — see [`crate::telemetry::TELEMETRY_CATALOGUE`].
    pub decision_row_unheard_total: HashMap<String, u64>,
    /// v44 — see [`crate::telemetry::TELEMETRY_CATALOGUE`].
    pub decision_row_subscribers: u64,
    /// CIRISEdge#968 — see [`crate::telemetry::TELEMETRY_CATALOGUE`].
    pub group_backfill_rows_read_total: u64,
    /// CIRISEdge#968 — see [`crate::telemetry::TELEMETRY_CATALOGUE`].
    pub group_backfill_rows_kept_total: u64,
    /// CIRISEdge#968 — see [`crate::telemetry::TELEMETRY_CATALOGUE`].
    pub group_backfill_completed_total: u64,
    /// v44 — see [`crate::telemetry::TELEMETRY_CATALOGUE`].
    pub apply_refusals: HashMap<String, u64>,
    /// v44 — see [`crate::telemetry::TELEMETRY_CATALOGUE`].
    pub loop_last_progress_age_seconds: HashMap<String, f64>,
    /// v44 — see [`crate::telemetry::TELEMETRY_CATALOGUE`].
    pub node_alive: u64,
    /// v45.1.7 — every live call leg's series, at most
    /// [`crate::telemetry::call_legs::CALL_LEG_ROWS_MAX`] rows; see
    /// [`crate::telemetry::call_legs`].
    pub call_legs: Vec<crate::telemetry::call_legs::CallLegSeries>,
    /// v45.1.7 — leg rows left out of this reading past the cap.
    pub call_legs_overflow: u64,
}

/// CIRISEdge P0 telemetry — an [`EdgeMetricsBundle`] flattened to two
/// string-keyed maps, the shape the UniFFI `EdgeMetricsSnapshot` carries
/// (and any flat exporter can). Built by [`EdgeMetricsBundle::flatten`].
#[derive(Debug, Clone, Default, PartialEq)]
pub struct FlatMetrics {
    /// Counters and integer gauges.
    pub counters: HashMap<String, u64>,
    /// Real-valued gauges (ratios, histogram sums in seconds).
    pub gauges: HashMap<String, f64>,
}

impl FlatMetrics {
    /// A labelled `u64` family: `name` = the sum over labels (present even
    /// when the family is empty, so the name is always projected), and
    /// `name.<label>` = each entry.
    fn family<'a, L: std::fmt::Display + 'a>(
        &mut self,
        name: &str,
        entries: impl IntoIterator<Item = (L, &'a u64)>,
    ) {
        let mut total = 0u64;
        for (label, v) in entries {
            total = total.saturating_add(*v);
            self.counters.insert(format!("{name}.{label}"), *v);
        }
        self.counters.insert(name.to_string(), total);
    }

    /// A labelled gauge family: `name` = the largest value, `name.<label>` =
    /// each.
    fn gauge_family(&mut self, name: &str, entries: &HashMap<String, f64>) {
        let mut most = f64::NEG_INFINITY;
        for (label, v) in entries {
            most = most.max(*v);
            self.gauges.insert(format!("{name}.{label}"), *v);
        }
        self.gauges.insert(name.to_string(), most.max(-1.0));
    }

    /// A labelled histogram family: `name` = every observation, and each
    /// label under `name.<label>`.
    fn histogram_family(&mut self, name: &str, entries: &HashMap<String, HistogramSnapshot>) {
        let mut total = 0u64;
        for (label, h) in entries {
            total = total.saturating_add(h.count);
            self.histogram(&format!("{name}.{label}"), h);
        }
        self.counters.insert(name.to_string(), total);
    }

    /// One histogram under `prefix`: `prefix.bucket.<le>` (cumulative),
    /// `prefix.count`, and the gauge `prefix.sum` (seconds).
    fn histogram(&mut self, prefix: &str, h: &HistogramSnapshot) {
        for (le, n) in h.buckets() {
            self.counters.insert(format!("{prefix}.bucket.{le}"), n);
        }
        self.counters.insert(format!("{prefix}.count"), h.count);
        self.gauges.insert(format!("{prefix}.sum"), h.sum_seconds);
    }
}

impl EdgeMetricsBundle {
    /// CIRISEdge P0 telemetry — flatten every field into dotted keys. Each
    /// field `f` of [`EDGE_METRICS_BUNDLE_FIELDS`] appears as the key `f`
    /// (a scalar's value; a labelled family's total; a list's length; a
    /// histogram's observation count) — present even when nothing was
    /// recorded — and labelled detail as `f.<label>`. The UniFFI binding
    /// projects exactly this, so it can never drop a field PyO3 carries.
    ///
    /// Shapes beyond `f.<label>`:
    /// - `send_failures_total.<transport>:<class>`;
    ///   `peer_reachability_ratio.<peer>:<medium>` is a GAUGE (the ratio),
    ///   and the counter `peer_reachability_ratio` is the entry count.
    /// - `blob_dag_phases.<phase>.total_ns` / `.samples`; the base key is
    ///   the total sample count.
    /// - `recent_withholds` is the attribution window's length (the
    ///   per-reason counts are `withholds_by_reason`; the string detail is
    ///   PyO3-only, a `u64` map cannot carry it).
    /// - `removal_delivery` is the tracked row count, with
    ///   `.offered_total` / `.acked_total` / `.unacked_peers_total`.
    /// - `replication_round_duration_seconds.<kind>.bucket.<le>` /
    ///   `.count` / gauge `.sum`; `sweep_permit_wait_seconds.bucket.<le>` /
    ///   `.count` / gauge `.sum`.
    // Straight-line field→key emission, one block per bundle field; its
    // length grows with the bundle, not with branching.
    #[allow(clippy::too_many_lines)]
    #[must_use]
    pub fn flatten(&self) -> FlatMetrics {
        let mut f = FlatMetrics::default();
        f.family(
            "envelopes_sent_total",
            self.envelopes_sent_total
                .iter()
                .map(|(k, v)| (format!("{k:?}"), v)),
        );
        f.family(
            "envelopes_received_total",
            self.envelopes_received_total
                .iter()
                .map(|(k, v)| (format!("{k:?}"), v)),
        );
        f.family(
            "send_failures_total",
            self.send_failures_total
                .iter()
                .map(|((t, c), v)| (format!("{}:{c}", t.0), v)),
        );
        f.family(
            "verify_failures_total",
            self.verify_failures_total
                .iter()
                .map(|(k, v)| (k.as_str(), v)),
        );
        f.family(
            "durable_enqueued_total",
            self.durable_enqueued_total
                .iter()
                .map(|(k, v)| (k.as_str(), v)),
        );
        f.family(
            "transport_bytes_in_total",
            self.transport_bytes_in_total.iter().map(|(k, v)| (k.0, v)),
        );
        f.family(
            "transport_bytes_out_total",
            self.transport_bytes_out_total.iter().map(|(k, v)| (k.0, v)),
        );
        f.family(
            "transport_wire_bytes_in_total",
            self.transport_wire_bytes_in_total.iter(),
        );
        f.family(
            "transport_wire_bytes_out_total",
            self.transport_wire_bytes_out_total.iter(),
        );
        // CIRISEdge#1025 — links, peers and link lifetimes.
        f.family("links_active", self.links_active.iter());
        f.counters
            .insert("distinct_peers_1h".to_string(), self.distinct_peers_1h);
        f.counters
            .insert("distinct_peers_24h".to_string(), self.distinct_peers_24h);
        // The top-N list is keyed by a salted peer hash, which no flat series
        // may carry (WORKLOAD_ATTRIBUTION A8): the flat form is the entry
        // count and each RANK's bytes.
        f.counters.insert(
            "top_peers_by_bytes".to_string(),
            self.top_peers_by_bytes.len() as u64,
        );
        for (rank, e) in self.top_peers_by_bytes.iter().enumerate() {
            f.counters
                .insert(format!("top_peers_by_bytes.{rank}.bytes_in"), e.bytes_in);
            f.counters
                .insert(format!("top_peers_by_bytes.{rank}.bytes_out"), e.bytes_out);
            f.counters.insert(
                format!("top_peers_by_bytes.{rank}.error_bytes"),
                e.error_bytes,
            );
        }
        f.histogram_family("link_duration_seconds", &self.link_duration_seconds);
        for ((peer, medium), ratio) in &self.peer_reachability_ratio {
            f.gauges
                .insert(format!("peer_reachability_ratio.{peer}:{medium}"), *ratio);
        }
        f.counters.insert(
            "peer_reachability_ratio".to_string(),
            self.peer_reachability_ratio.len() as u64,
        );
        f.counters.insert(
            "inbound_dropped_low_trust".to_string(),
            self.inbound_dropped_low_trust,
        );
        f.family(
            "replication_round_outcomes_total",
            self.replication_round_outcomes_total
                .iter()
                .map(|(k, v)| (k.as_str(), v)),
        );
        f.counters.insert(
            "replication_inbound_backpressure_drops".to_string(),
            self.replication_inbound_backpressure_drops,
        );
        f.family(
            "replication_inbound_backpressure_drops_by_role",
            &self.replication_inbound_backpressure_drops_by_role,
        );
        f.family("blob_route_refusals", &self.blob_route_refusals);
        f.family("blob_serve_refusals", &self.blob_serve_refusals);
        // CIRISEdge#771 — chunk serves answered by the legacy DAG walk.
        f.counters.insert(
            "blob_serve_legacy_dag_walks".to_string(),
            self.blob_serve_legacy_dag_walks,
        );
        f.family("blob_scoped_carriers", &self.blob_scoped_carriers);
        // CIRISEdge#819 / #820 — the dial pools.
        f.counters
            .insert("link_pool_links".to_string(), self.link_pool_links);
        f.counters.insert(
            "link_pool_max_per_destination".to_string(),
            self.link_pool_max_per_destination,
        );
        f.family(
            "link_pool_closed_by_reason",
            &self.link_pool_closed_by_reason,
        );
        // CIRISEdge#853 — links by direction, and inbound closes by reason.
        f.counters
            .insert("inbound_links".to_string(), self.inbound_links);
        f.counters
            .insert("outbound_links".to_string(), self.outbound_links);
        f.family(
            "inbound_link_closed_by_reason",
            &self.inbound_link_closed_by_reason,
        );
        f.family(
            "outbound_link_closed_by_reason",
            &self.outbound_link_closed_by_reason,
        );
        f.family("blob_pull_sources", &self.blob_pull_sources);
        f.family("blob_pull_refusals", &self.blob_pull_refusals);
        let mut dag_samples = 0u64;
        for (phase, (total_ns, samples)) in &self.blob_dag_phases {
            dag_samples = dag_samples.saturating_add(*samples);
            f.counters
                .insert(format!("blob_dag_phases.{phase}.total_ns"), *total_ns);
            f.counters
                .insert(format!("blob_dag_phases.{phase}.samples"), *samples);
        }
        f.counters
            .insert("blob_dag_phases".to_string(), dag_samples);
        f.family("blob_dag_chunks", &self.blob_dag_chunks);
        f.family("durability_custody", &self.durability_custody);
        f.family("delivery_receipts", &self.delivery_receipts);
        f.family("bootstrap_door_outcomes", &self.bootstrap_door_outcomes);
        f.family("transport_inbound_drops", &self.transport_inbound_drops);
        f.family("first_contact_outcomes", &self.first_contact_outcomes);
        // CIRISEdge#805 — the A/V plane ledger, `av_plane.<label>`.
        f.family("av_plane", &self.av_plane);
        // CC 5.3.3.5 E1 — the per-link seal ledger, `link_seal.<label>`.
        f.family("link_seal", &self.link_seal);
        // CC 5.4.3 — link shaping, `link_shaping.<label>`.
        f.family("link_shaping", &self.link_shaping);
        // CIRISEdge#805 item 8 — direct links, `direct_link.<label>`, and the
        // gauge of peers with a direct path now.
        f.family("direct_link", &self.direct_link);
        // The peer-binding ledger, `peer_binding.<label>`.
        f.family("peer_binding", &self.peer_binding);
        // CIRISEdge#930 — the key-plane listings, `key_plane_sweep.<label>`.
        f.family("key_plane_sweep", &self.key_plane_sweep);
        // CIRISEdge#971 — sweep-gate acquires, `sweep_permits.<site>`.
        f.family("sweep_permits", &self.sweep_permits);
        // CIRISEdge#971 — the holdings index, `holdings_index.<label>` and
        // the gauges `holdings_index_gauge.<label>`.
        f.family("holdings_index", &self.holdings_index);
        f.gauge_family("holdings_index_gauge", &self.holdings_index_gauge);
        // v44 LTS — the persisted-standing refresh, `persisted_standing.<label>`.
        f.family("persisted_standing", &self.persisted_standing);
        // CIRISEdge#926 — the link stall guard, `link_stall.<label>`.
        f.family("link_stall", &self.link_stall);
        // v44 — the upgrade guard, `direct_link_upgrade_guarded.<label>`.
        f.family(
            "direct_link_upgrade_guarded",
            &self.direct_link_upgrade_guarded,
        );
        f.family("advertise", &self.advertise);
        f.family("replication_reach", &self.replication_reach);
        f.family("bundle_pull", &self.bundle_pull);
        f.family("initiator_peers", &self.initiator_peers);
        // 45.1.9 — the memo lookups by reason, and the structure sizes.
        f.family("memo_reads", &self.memo_reads);
        f.gauge_family("structure_sizes", &self.structure_sizes);
        #[allow(clippy::cast_precision_loss)] // a peer count
        f.gauges.insert(
            "direct_links_active".to_string(),
            self.direct_links_active as f64,
        );
        for (name, v) in [
            (
                "replication_routed_to_responder_total",
                self.replication_routed_to_responder_total,
            ),
            (
                "replication_routed_to_initiator_total",
                self.replication_routed_to_initiator_total,
            ),
            (
                "replication_reply_dropped_total",
                self.replication_reply_dropped_total,
            ),
            ("announce_intake_evictions", self.announce_intake_evictions),
            // CIRISEdge#809 — the two leviculum pressure signals.
            ("transport_packets_dropped", self.transport_packets_dropped),
            (
                "known_destination_evictions",
                self.known_destination_evictions,
            ),
            (
                "transport_signer_id_mismatch",
                self.transport_signer_id_mismatch,
            ),
            ("link_before_binding", self.link_before_binding),
            (
                "announce_queue_drop_first_seen",
                self.announce_queue_drop_first_seen,
            ),
            (
                "channel_first_skipped_over_cap",
                self.channel_first_skipped_over_cap,
            ),
            (
                "announce_to_binding_ms_last",
                self.announce_to_binding_ms_last,
            ),
        ] {
            f.counters.insert(name.to_string(), v);
        }
        f.family(
            "withholds_by_reason",
            self.withholds_by_reason
                .iter()
                .map(|(k, v)| (k.as_str(), v)),
        );
        f.counters.insert(
            "recent_withholds".to_string(),
            self.recent_withholds.len() as u64,
        );
        for (name, map) in [
            (
                "replication_envelopes_served_total",
                &self.replication_envelopes_served_total,
            ),
            ("apply_refusals_by_kind", &self.apply_refusals_by_kind),
            ("replication_applied_total", &self.replication_applied_total),
            (
                "replication_duplicate_total",
                &self.replication_duplicate_total,
            ),
        ] {
            f.family(name, map.iter().map(|(k, v)| (k.as_wire_str(), v)));
        }
        f.family(
            "key_apply_refusals_by_reason",
            &self.key_apply_refusals_by_reason,
        );
        f.family(
            "attestation_apply_refusals_by_reason",
            &self.attestation_apply_refusals_by_reason,
        );
        f.family("apply_refusals_by_class", &self.apply_refusals_by_class);
        f.family(
            "envelope_kind_retired_refusals",
            &self.envelope_kind_retired_refusals,
        );
        let (mut offered, mut acked, mut unacked) = (0u64, 0u64, 0u64);
        for row in &self.removal_delivery {
            offered = offered.saturating_add(row.offered as u64);
            acked = acked.saturating_add(row.acked as u64);
            unacked = unacked.saturating_add(row.unacked_peers.len() as u64);
        }
        f.counters.insert(
            "removal_delivery".to_string(),
            self.removal_delivery.len() as u64,
        );
        f.counters
            .insert("removal_delivery.offered_total".to_string(), offered);
        f.counters
            .insert("removal_delivery.acked_total".to_string(), acked);
        f.counters
            .insert("removal_delivery.unacked_peers_total".to_string(), unacked);
        let mut rounds = 0u64;
        for (kind, h) in &self.replication_round_duration_seconds {
            rounds = rounds.saturating_add(h.count);
            f.histogram(
                &format!("replication_round_duration_seconds.{}", kind.as_wire_str()),
                h,
            );
        }
        f.counters
            .insert("replication_round_duration_seconds".to_string(), rounds);
        f.histogram("sweep_permit_wait_seconds", &self.sweep_permit_wait_seconds);
        f.counters.insert(
            "sweep_permit_wait_seconds".to_string(),
            self.sweep_permit_wait_seconds.count,
        );
        // CIRISEdge#853 — the responder's round lifecycle and link-up.
        f.family("responder_rounds_total", &self.responder_rounds_total);
        f.family("replication_io", &self.replication_io);
        f.family("peer_activity", &self.peer_activity);
        f.family("persist_reads", &self.persist_reads);
        let mut link_ups = 0u64;
        for (stage, h) in &self.responder_link_up_seconds {
            link_ups = link_ups.saturating_add(h.count);
            f.histogram(&format!("responder_link_up_seconds.{stage}"), h);
        }
        f.counters
            .insert("responder_link_up_seconds".to_string(), link_ups);
        f.family("responder_link_up_total", &self.responder_link_up_total);
        f.counters.insert(
            "recovered_links_total".to_string(),
            self.recovered_links_total,
        );
        f.counters.insert(
            "unclaimed_ship_refused_total".to_string(),
            self.unclaimed_ship_refused_total,
        );
        // CIRISEdge#858 — the refusal memory's park ledger.
        f.family(
            "rows_parked_on_signer",
            self.rows_parked_on_signer
                .iter()
                .map(|(k, v)| (k.as_wire_str(), v)),
        );
        for (name, value) in [
            ("signer_releases", self.signer_releases),
            ("retry_suppressions", self.retry_suppressions),
            ("signer_park_evictions", self.signer_park_evictions),
        ] {
            f.counters.insert(name.to_string(), value);
        }
        for (name, value) in [
            ("refusal_memory_len", self.refusal_memory_len),
            ("refusal_memory_capacity", self.refusal_memory_capacity),
            ("parked_on_signer_len", self.parked_on_signer_len),
            ("parked_on_signer_capacity", self.parked_on_signer_capacity),
        ] {
            #[allow(clippy::cast_precision_loss)]
            f.gauges.insert(name.to_string(), value as f64);
        }
        // v44 — the operator's telemetry. Closed labels are present at zero.
        for (name, family) in [
            (
                "event_handler_duration_seconds",
                &self.event_handler_duration_seconds,
            ),
            (
                "seal_keying_duration_seconds",
                &self.seal_keying_duration_seconds,
            ),
            (
                "replication_inbound_wait_seconds",
                &self.replication_inbound_wait_seconds,
            ),
            (
                "replication_reply_wait_seconds",
                &self.replication_reply_wait_seconds,
            ),
            ("shaping_row_wait_seconds", &self.shaping_row_wait_seconds),
            ("alm_failover_gap_seconds", &self.alm_failover_gap_seconds),
            (
                "call_setup_duration_seconds",
                &self.call_setup_duration_seconds,
            ),
            (
                "first_contact_duration_seconds",
                &self.first_contact_duration_seconds,
            ),
            ("refusal_attempts", &self.refusal_attempts),
        ] {
            f.histogram_family(name, family);
        }
        f.histogram(
            "wake_first_round_duration_seconds",
            &self.wake_first_round_duration_seconds,
        );
        f.counters.insert(
            "wake_first_round_duration_seconds".to_string(),
            self.wake_first_round_duration_seconds.count,
        );
        for (name, family) in [
            ("seal_keyer_queued", &self.seal_keyer_queued),
            ("seal_keyer_workers", &self.seal_keyer_workers),
            ("replication_reply_queued", &self.replication_reply_queued),
            ("load_tier_changes_total", &self.load_tier_changes_total),
            ("load_lever_level", &self.load_lever_level),
            ("load_lever_lease_seconds", &self.load_lever_lease_seconds),
            ("load_lever_changes_total", &self.load_lever_changes_total),
            ("forward_refusals_total", &self.forward_refusals_total),
            ("shaping_links", &self.shaping_links),
            (
                "shaping_frames_real_windowed",
                &self.shaping_frames_real_windowed,
            ),
            ("shaping_windows_withheld", &self.shaping_windows_withheld),
            ("leviculum_events_queued", &self.leviculum_events_queued),
            ("leviculum_events_capacity", &self.leviculum_events_capacity),
            ("leviculum_events_dropped", &self.leviculum_events_dropped),
            (
                "decision_row_unheard_total",
                &self.decision_row_unheard_total,
            ),
            ("apply_refusals", &self.apply_refusals),
        ] {
            f.family(name, family);
        }
        for (name, value) in [
            ("seal_awaiting_links", self.seal_awaiting_links),
            ("seal_awaiting_bytes", self.seal_awaiting_bytes),
            ("seal_held_bytes", self.seal_held_bytes),
            ("load_tier", self.load_tier),
            ("load_host_pressure", self.load_host_pressure),
            ("forward_links_live", self.forward_links_live),
            ("forward_admitted_total", self.forward_admitted_total),
            (
                "forward_packets_per_second",
                self.forward_packets_per_second,
            ),
            ("forward_bits_per_second", self.forward_bits_per_second),
            ("shaping_enabled", self.shaping_enabled),
            ("av_datagrams_enabled", self.av_datagrams_enabled),
            ("shaping_free_slots", self.shaping_free_slots),
            ("leviculum_shed_packets", self.leviculum_shed_packets),
            ("direct_link_proposing", self.direct_link_proposing),
            ("alm_active_calls", self.alm_active_calls),
            ("alm_c3_peers", self.alm_c3_peers),
            ("alm_uplink_backlog_ms", self.alm_uplink_backlog_ms),
            ("alm_media_budget_bps", self.alm_media_budget_bps),
            ("decision_row_subscribers", self.decision_row_subscribers),
            (
                "group_backfill_rows_read_total",
                self.group_backfill_rows_read_total,
            ),
            (
                "group_backfill_rows_kept_total",
                self.group_backfill_rows_kept_total,
            ),
            (
                "group_backfill_completed_total",
                self.group_backfill_completed_total,
            ),
            ("node_alive", self.node_alive),
        ] {
            f.counters.insert(name.to_string(), value);
        }
        f.gauges.insert(
            "load_pressure_report_age_seconds".to_string(),
            self.load_pressure_report_age_seconds,
        );
        f.gauges.insert(
            "shaping_seat_roster_age_seconds".to_string(),
            self.shaping_seat_roster_age_seconds,
        );
        f.gauge_family(
            "loop_last_progress_age_seconds",
            &self.loop_last_progress_age_seconds,
        );
        // v45.1.7 — the per-leg series are structured (they carry several
        // attributes each); the flat form carries how many there are.
        f.counters
            .insert("call_legs".to_string(), self.call_legs.len() as u64);
        #[allow(clippy::cast_precision_loss)]
        f.gauges.insert(
            "call_legs_overflow".to_string(),
            self.call_legs_overflow as f64,
        );
        f
    }
}

impl Default for EdgeMetricsBundle {
    fn default() -> Self {
        EdgeMetrics::new().snapshot()
    }
}

/// Declares [`EDGE_METRICS_BUNDLE_FIELDS`] from one list AND destructures
/// [`EdgeMetricsBundle`] exhaustively against the same list, so a field
/// added to the bundle but not to the list is a compile error, never a
/// silent omission from the binding parity tests.
macro_rules! edge_metrics_bundle_fields {
    ($($field:ident),* $(,)?) => {
        /// Every [`EdgeMetricsBundle`] field name, in declaration order. Both
        /// binding snapshots (PyO3 `metrics_snapshot()` dict keys; UniFFI
        /// counter/gauge keys, as the name itself or a `name.` prefix) must
        /// carry each one; the parity tests walk this list.
        pub const EDGE_METRICS_BUNDLE_FIELDS: &[&str] = &[$(stringify!($field)),*];

        #[allow(dead_code)]
        fn edge_metrics_bundle_fields_are_exhaustive(bundle: &EdgeMetricsBundle) {
            let EdgeMetricsBundle { $($field: _),* } = bundle;
        }
    };
}

edge_metrics_bundle_fields!(
    envelopes_sent_total,
    envelopes_received_total,
    send_failures_total,
    verify_failures_total,
    durable_enqueued_total,
    transport_bytes_in_total,
    transport_bytes_out_total,
    transport_wire_bytes_in_total,
    transport_wire_bytes_out_total,
    links_active,
    distinct_peers_1h,
    distinct_peers_24h,
    top_peers_by_bytes,
    link_duration_seconds,
    peer_reachability_ratio,
    inbound_dropped_low_trust,
    replication_round_outcomes_total,
    replication_inbound_backpressure_drops,
    replication_inbound_backpressure_drops_by_role,
    blob_route_refusals,
    blob_serve_refusals,
    blob_serve_legacy_dag_walks,
    blob_scoped_carriers,
    blob_pull_sources,
    blob_pull_refusals,
    blob_dag_phases,
    blob_dag_chunks,
    durability_custody,
    delivery_receipts,
    bootstrap_door_outcomes,
    transport_inbound_drops,
    first_contact_outcomes,
    av_plane,
    link_seal,
    link_shaping,
    direct_link,
    peer_binding,
    key_plane_sweep,
    sweep_permits,
    holdings_index,
    holdings_index_gauge,
    persisted_standing,
    link_stall,
    direct_link_upgrade_guarded,
    advertise,
    replication_reach,
    bundle_pull,
    initiator_peers,
    memo_reads,
    structure_sizes,
    direct_links_active,
    replication_routed_to_responder_total,
    replication_routed_to_initiator_total,
    replication_reply_dropped_total,
    announce_intake_evictions,
    transport_packets_dropped,
    known_destination_evictions,
    transport_signer_id_mismatch,
    link_pool_links,
    link_pool_max_per_destination,
    link_pool_closed_by_reason,
    inbound_links,
    outbound_links,
    inbound_link_closed_by_reason,
    outbound_link_closed_by_reason,
    link_before_binding,
    announce_queue_drop_first_seen,
    channel_first_skipped_over_cap,
    announce_to_binding_ms_last,
    withholds_by_reason,
    recent_withholds,
    replication_envelopes_served_total,
    apply_refusals_by_kind,
    key_apply_refusals_by_reason,
    attestation_apply_refusals_by_reason,
    apply_refusals_by_class,
    envelope_kind_retired_refusals,
    rows_parked_on_signer,
    signer_releases,
    retry_suppressions,
    signer_park_evictions,
    refusal_memory_len,
    refusal_memory_capacity,
    parked_on_signer_len,
    parked_on_signer_capacity,
    replication_applied_total,
    replication_duplicate_total,
    removal_delivery,
    replication_round_duration_seconds,
    sweep_permit_wait_seconds,
    responder_rounds_total,
    replication_io,
    peer_activity,
    persist_reads,
    responder_link_up_seconds,
    responder_link_up_total,
    recovered_links_total,
    unclaimed_ship_refused_total,
    event_handler_duration_seconds,
    seal_keying_duration_seconds,
    replication_inbound_wait_seconds,
    replication_reply_wait_seconds,
    shaping_row_wait_seconds,
    alm_failover_gap_seconds,
    call_setup_duration_seconds,
    first_contact_duration_seconds,
    refusal_attempts,
    wake_first_round_duration_seconds,
    seal_keyer_queued,
    seal_keyer_workers,
    seal_awaiting_links,
    seal_awaiting_bytes,
    seal_held_bytes,
    replication_reply_queued,
    load_tier,
    load_host_pressure,
    load_pressure_report_age_seconds,
    load_tier_changes_total,
    load_lever_level,
    load_lever_lease_seconds,
    load_lever_changes_total,
    forward_links_live,
    forward_admitted_total,
    forward_refusals_total,
    forward_packets_per_second,
    forward_bits_per_second,
    shaping_enabled,
    av_datagrams_enabled,
    shaping_links,
    shaping_free_slots,
    shaping_seat_roster_age_seconds,
    shaping_frames_real_windowed,
    shaping_windows_withheld,
    leviculum_events_queued,
    leviculum_events_capacity,
    leviculum_events_dropped,
    leviculum_shed_packets,
    direct_link_proposing,
    alm_active_calls,
    alm_c3_peers,
    alm_uplink_backlog_ms,
    alm_media_budget_bps,
    decision_row_unheard_total,
    decision_row_subscribers,
    group_backfill_rows_read_total,
    group_backfill_rows_kept_total,
    group_backfill_completed_total,
    apply_refusals,
    loop_last_progress_age_seconds,
    node_alive,
    call_legs,
    call_legs_overflow,
);

#[cfg(test)]
mod liveness_tests {
    //! CIRISEdge#547 — the store-free liveness stamp.
    use super::{EdgeMetrics, RoundOutcome};
    use std::sync::atomic::Ordering;

    /// Before any round completes the answer is "nothing since boot" — a
    /// distinct state from "a round completed at the epoch", which a bare
    /// timestamp would conflate.
    #[test]
    fn no_completed_round_reads_as_zero_not_a_stale_timestamp() {
        let m = EdgeMetrics::default();
        assert_eq!(m.last_round_completed_unix(), 0);
    }

    /// A terminated round stamps progress, whatever its outcome. A round that
    /// ended badly still proves the runtime is turning — which is the question
    /// this answers, and the reason it is not gated on success.
    #[test]
    fn any_terminated_round_stamps_progress() {
        let m = EdgeMetrics::default();
        m.inc_round_outcome(RoundOutcome::Completed);
        assert!(m.last_round_completed_unix() > 0);
    }

    /// The subtle one. The stamp advances MONOTONICALLY: a clock stepping
    /// backwards (NTP correction, a VM restored from a snapshot) must never make
    /// progress look older than it is, because "no progress for N seconds" is the
    /// entire signal and an inflated N is a false alarm on a healthy node —
    /// which is how a liveness probe gets muted by its own operators.
    #[test]
    fn a_backwards_clock_cannot_age_the_stamp() {
        let m = EdgeMetrics::default();
        let future = 4_000_000_000u64;
        m.last_round_completed_unix.store(future, Ordering::Relaxed);
        // A stamp taken "now" is far in the past relative to that value.
        m.inc_round_outcome(RoundOutcome::Completed);
        assert_eq!(
            m.last_round_completed_unix(),
            future,
            "fetch_max must keep the newer stamp; a regressing clock must not age it"
        );
    }
}

#[cfg(test)]
mod tests {

    /// Seat load 2026-11-13 (S0) — **peer activity is counted by class, never
    /// by key.** A first-contact peer's initiator outcome, a link up and its
    /// close, and the class map's default for a peer never resolved.
    #[test]
    fn peer_activity_is_counted_by_class_seat_load() {
        let m = EdgeMetrics::new();
        m.set_peer_class("node-fc", "first_contact");
        m.inc_initiator_round("node-fc", "not_carriable");
        m.inc_initiator_round("node-never", "timed_out");
        m.note_link_identified([7; 16], "node-fc");
        m.note_link_closed_class([7; 16], LinkCloseCause::Stale);
        m.note_link_closed_class([8; 16], LinkCloseCause::Stale);
        let a = m.peer_activity();
        assert_eq!(a.get("initiator.first_contact.not_carriable"), Some(&1));
        assert_eq!(a.get("initiator.unknown.timed_out"), Some(&1));
        assert_eq!(a.get("link_up.first_contact"), Some(&1));
        assert_eq!(a.get("link_down.first_contact.stale"), Some(&1));
        assert_eq!(
            a.values().sum::<u64>(),
            4,
            "an unidentified link counts nothing"
        );
        assert!(
            a.keys().all(|k| !k.contains("node-")),
            "class only, never a key"
        );
        let flat = m.snapshot().flatten();
        assert!(flat.counters.contains_key("peer_activity"));
        assert!(m.snapshot().persist_reads.values().all(|_| true));
    }
    use super::*;
    use crate::messages::MessageType;
    use crate::transport::TransportId;

    #[test]
    fn inc_sent_accumulates_per_message_type() {
        let m = EdgeMetrics::new();
        m.inc_sent(&MessageType::OpaqueEvent);
        m.inc_sent(&MessageType::OpaqueEvent);
        m.inc_sent(&MessageType::FederationAnnouncement);
        let snap = m.snapshot();
        assert_eq!(snap.envelopes_sent_total[&MessageType::OpaqueEvent], 2);
        assert_eq!(
            snap.envelopes_sent_total[&MessageType::FederationAnnouncement],
            1
        );
    }

    #[test]
    fn send_failure_keyed_by_transport_and_error_class() {
        let m = EdgeMetrics::new();
        m.inc_send_failure(TransportId::RETICULUM_RS, "unreachable");
        m.inc_send_failure(TransportId::RETICULUM_RS, "unreachable");
        m.inc_send_failure(TransportId::HTTP, "timeout");
        let snap = m.snapshot();
        assert_eq!(
            snap.send_failures_total[&(TransportId::RETICULUM_RS, "unreachable".to_string())],
            2
        );
        assert_eq!(
            snap.send_failures_total[&(TransportId::HTTP, "timeout".to_string())],
            1
        );
    }

    #[test]
    fn verify_failure_class_from_verify_error_taxonomy() {
        use crate::verify::VerifyError;
        let cases = [
            (VerifyError::Misrouted, VerifyErrorClass::Misrouted),
            (
                VerifyError::ReplayDetected,
                VerifyErrorClass::ReplayDetected,
            ),
            (
                VerifyError::UnknownKey("k".into()),
                VerifyErrorClass::UnknownKey,
            ),
            (
                VerifyError::SignatureMismatch("s".into()),
                VerifyErrorClass::SignatureMismatch,
            ),
        ];
        for (e, want) in cases {
            assert_eq!(VerifyErrorClass::from_verify_error(&e), want);
        }
    }

    #[test]
    fn round_outcomes_accumulate_per_outcome() {
        // CIRISEdge#370 — the field instrument: each terminal round outcome
        // increments its own counter, and the snapshot renders them keyed by
        // the stable snake-case label the PyO3 surface uses.
        let m = EdgeMetrics::new();
        m.inc_round_outcome(RoundOutcome::Completed);
        m.inc_round_outcome(RoundOutcome::Completed);
        m.inc_round_outcome(RoundOutcome::TimedOut);
        m.inc_round_outcome(RoundOutcome::TimedOut);
        m.inc_round_outcome(RoundOutcome::TimedOut);
        m.inc_round_outcome(RoundOutcome::Refused);
        let snap = m.snapshot();
        assert_eq!(
            snap.replication_round_outcomes_total[&RoundOutcome::Completed],
            2
        );
        assert_eq!(
            snap.replication_round_outcomes_total[&RoundOutcome::TimedOut],
            3
        );
        assert_eq!(
            snap.replication_round_outcomes_total[&RoundOutcome::Refused],
            1
        );
        // v44 — a never-emitted outcome is present at zero: a missing series
        // and a 0 are different answers.
        assert_eq!(
            snap.replication_round_outcomes_total[&RoundOutcome::Error],
            0
        );
        assert_eq!(RoundOutcome::TimedOut.as_str(), "timed_out");
    }

    #[test]
    fn bytes_in_out_counted_per_transport() {
        let m = EdgeMetrics::new();
        m.add_bytes_in(TransportId::RETICULUM_RS, 1024);
        m.add_bytes_in(TransportId::RETICULUM_RS, 2048);
        m.add_bytes_out(TransportId::HTTP, 512);
        let snap = m.snapshot();
        assert_eq!(
            snap.transport_bytes_in_total[&TransportId::RETICULUM_RS],
            3072
        );
        assert_eq!(snap.transport_bytes_out_total[&TransportId::HTTP], 512);
    }

    /// CIRISEdge#457 — the accepted-apply counters book on their own axes
    /// (the choke's match arms: Admitted→applied, Duplicate→duplicate). Direct
    /// smoke; the bridge test drives the Admitted path through the real apply.
    #[test]
    fn applied_and_duplicate_counters_are_independent() {
        let m = EdgeMetrics::new();
        m.inc_applied(EnvelopeKind::Key);
        m.inc_applied(EnvelopeKind::Key);
        m.inc_duplicate(EnvelopeKind::Attestation);
        let snap = m.snapshot();
        assert_eq!(
            snap.replication_applied_total
                .get(&EnvelopeKind::Key)
                .copied(),
            Some(2)
        );
        assert_eq!(
            snap.replication_duplicate_total
                .get(&EnvelopeKind::Attestation)
                .copied(),
            Some(1)
        );
        assert_eq!(
            snap.replication_applied_total[&EnvelopeKind::Attestation],
            0,
            "v44: a series before it happens, and one the other axis did not move"
        );
    }

    /// CIRISEdge#441 — the receipt ledger's three-state contract, driven with
    /// the shapes the seams produce: track at advertise, offer at serve,
    /// ack from the peer's own Summary. The states are never collapsed —
    /// that collapse is how "unverified" reads as "delivered".
    #[test]
    fn removal_receipts_distinguish_never_offered_offered_and_acked() {
        let mut l = RemovalReceiptLedger::default();
        let h = [7u8; 32];
        let k = EnvelopeKind::Revocation;
        l.track(k, h);
        // Tracked, nobody offered: delta row exists, empty peers.
        let d = l.delta();
        assert_eq!((d.len(), d[0].offered, d[0].acked), (1, 0, 0));
        // Offered to peer-a: visible as offered-unacked.
        l.offer(k, h, "peer-a", 1_000);
        let d = l.delta();
        assert_eq!((d[0].offered, d[0].acked), (1, 0));
        assert_eq!(d[0].unacked_peers, vec!["peer-a".to_string()]);
        // peer-a's next Summary advertises the hash: the protocol-native ack.
        l.ack_from_summary("peer-a", k, &[h], 2_000);
        let d = l.delta();
        assert_eq!((d[0].offered, d[0].acked), (0, 1));
        assert!(d[0].unacked_peers.is_empty());
        // A peer we never offered acks via Summary (got it elsewhere) — still
        // a receipt; and an ack is never downgraded by a later offer.
        l.ack_from_summary("peer-b", k, &[h], 3_000);
        l.offer(k, h, "peer-b", 4_000);
        let d = l.delta();
        assert_eq!(d[0].acked, 2, "an ack survives a later offer");
        // Un-tracked hashes in a Summary are ignored (no unbounded growth).
        l.ack_from_summary("peer-a", k, &[[9u8; 32]], 5_000);
        assert_eq!(l.delta().len(), 1);
    }

    /// CIRISEdge#441 — the ledger cap: oldest rows evict; the ledger can
    /// never grow past [`REMOVAL_LEDGER_CAP`].
    #[test]
    fn removal_receipts_cap_evicts_oldest() {
        let mut l = RemovalReceiptLedger::default();
        for i in 0..(REMOVAL_LEDGER_CAP + 5) {
            let mut h = [0u8; 32];
            h[..8].copy_from_slice(&(i as u64).to_be_bytes());
            l.track(EnvelopeKind::Revocation, h);
        }
        assert_eq!(l.delta().len(), REMOVAL_LEDGER_CAP);
        let mut h0 = [0u8; 32];
        h0[..8].copy_from_slice(&0u64.to_be_bytes());
        assert!(
            !l.delta().iter().any(|r| r.envelope_hash == h0),
            "the oldest row evicted"
        );
    }

    /// CIRISEdge#433 — the ring-buffer BOUND is the unit under test here, so this
    /// is the one test in the cut that calls `inc_withhold` directly (every
    /// per-reason test drives the real gate through the bridge instead). A ledger
    /// that grew without limit would be a memory leak on exactly the node that is
    /// withholding hardest — the failure mode this cap exists to prevent.
    #[test]
    fn recent_withholds_ring_is_capped_and_evicts_oldest() {
        let m = EdgeMetrics::new();
        for i in 0..(RECENT_WITHHOLDS_CAP + 10) {
            m.inc_withhold(
                WithholdReason::ServeCapabilityMissing,
                &format!("peer-{i}"),
                "legA-no-role",
            );
        }
        let snap = m.snapshot();
        // The COUNTER is exact — the cap bounds attribution, never the count.
        assert_eq!(
            snap.withholds_by_reason[&WithholdReason::ServeCapabilityMissing],
            (RECENT_WITHHOLDS_CAP + 10) as u64,
            "the cap bounds the ring, not the counter — a metric that under-counts lies"
        );
        assert_eq!(snap.recent_withholds.len(), RECENT_WITHHOLDS_CAP);
        // Oldest evicted, newest retained, order preserved (oldest first).
        assert_eq!(snap.recent_withholds[0].peer_key_id, "peer-10");
        assert_eq!(
            snap.recent_withholds[RECENT_WITHHOLDS_CAP - 1].peer_key_id,
            format!("peer-{}", RECENT_WITHHOLDS_CAP + 9)
        );
        assert_eq!(snap.recent_withholds[0].detail, "legA-no-role");
    }

    /// CIRISEdge#433 — the snake_case labels are the PyO3 dict keys downstream
    /// consumers alert on; pin the ones the issue named so a rename is a
    /// deliberate edit, not an accident.
    #[test]
    fn withhold_reason_labels_are_stable() {
        assert_eq!(
            WithholdReason::ServeCapabilityMissing.as_str(),
            "serve_capability_missing"
        );
        assert_eq!(
            WithholdReason::RecipientNotInSendSet.as_str(),
            "recipient_not_in_send_set"
        );
        assert_eq!(
            WithholdReason::SendSetUnresolved.as_str(),
            "send_set_unresolved"
        );
        assert_eq!(
            WithholdReason::RecipientCapabilityRestriction.as_str(),
            "recipient_capability_restriction"
        );
        // Display agrees with as_str, so `{reason}` in a log joins to the metric.
        assert_eq!(
            WithholdReason::EnvelopeUnfetchable.to_string(),
            "envelope_unfetchable"
        );
    }

    #[test]
    fn peer_reachability_gauge_replaces_not_accumulates() {
        let m = EdgeMetrics::new();
        m.set_peer_reachability("peer-1", "reticulum-rs", 0.5);
        m.set_peer_reachability("peer-1", "reticulum-rs", 0.9);
        let snap = m.snapshot();
        let v = snap.peer_reachability_ratio[&("peer-1".to_string(), "reticulum-rs".to_string())];
        assert!((v - 0.9).abs() < f64::EPSILON);
    }
}

#[cfg(test)]
mod p0_telemetry_tests {
    //! CIRISEdge P0 telemetry (CIRISServer `FSD/UNIFIED_TELEMETRY.md` §4):
    //! the two duration histograms and the flat projection's parity.
    use super::{
        EdgeMetrics, EdgeMetricsBundle, EDGE_METRICS_BUNDLE_FIELDS,
        REPLICATION_ROUND_DURATION_BUCKETS_SECONDS, SWEEP_PERMIT_WAIT_BUCKETS_SECONDS,
    };
    use crate::replication::EnvelopeKind;
    use std::time::Duration;

    /// Known round durations land in the right `le` buckets (cumulative),
    /// the count and the exact sum, per kind, and reach the snapshot.
    #[test]
    fn round_durations_land_in_their_buckets_per_kind() {
        let m = EdgeMetrics::new();
        // 0.05 → le 0.1; 0.1 (on the bound) → le 0.1; 3 → le 5;
        // 301 → +Inf only.
        for ms in [50, 100, 3_000, 301_000] {
            m.observe_round_duration(EnvelopeKind::Attestation, Duration::from_millis(ms));
        }
        m.observe_round_duration(EnvelopeKind::Key, Duration::from_secs(20));
        let snap = m.snapshot();
        let att = &snap.replication_round_duration_seconds[&EnvelopeKind::Attestation];
        assert_eq!(att.bounds, REPLICATION_ROUND_DURATION_BUCKETS_SECONDS);
        // le:      0.1 0.5 1  5  15 60 300 +Inf
        assert_eq!(att.cumulative, vec![2, 2, 2, 3, 3, 3, 3, 4]);
        assert_eq!(att.count, 4);
        assert!(
            (att.sum_seconds - 304.15).abs() < 1e-9,
            "{}",
            att.sum_seconds
        );
        let key = &snap.replication_round_duration_seconds[&EnvelopeKind::Key];
        assert_eq!(key.cumulative, vec![0, 0, 0, 0, 0, 1, 1, 1]);
        assert_eq!(
            key.buckets().last(),
            Some(&("+Inf".to_string(), 1)),
            "the +Inf bucket is the count"
        );
        assert_eq!(
            snap.replication_round_duration_seconds[&EnvelopeKind::Revocation].count,
            0,
            "v44: a kind with no rounds is a series at zero"
        );
    }

    /// Permit waits land in their buckets; an empty histogram snapshots as
    /// all-zero buckets (present, not absent).
    #[test]
    fn sweep_permit_waits_land_in_their_buckets() {
        let m = EdgeMetrics::new();
        let empty = m.snapshot().sweep_permit_wait_seconds;
        assert_eq!(empty.bounds, SWEEP_PERMIT_WAIT_BUCKETS_SECONDS);
        assert_eq!(empty.cumulative, vec![0; 6]);
        assert_eq!(empty.count, 0);
        for ms in [0, 5, 20, 2_000, 60_000] {
            m.observe_sweep_permit_wait(Duration::from_millis(ms));
        }
        let snap = m.snapshot().sweep_permit_wait_seconds;
        // le:     0.01 0.1 1 5 30 +Inf
        assert_eq!(snap.cumulative, vec![2, 3, 3, 4, 4, 5]);
        assert_eq!(snap.count, 5);
        assert!((snap.sum_seconds - 62.025).abs() < 1e-9);
        let labels: Vec<String> = snap.buckets().into_iter().map(|(le, _)| le).collect();
        assert_eq!(labels, ["0.01", "0.1", "1", "5", "30", "+Inf"]);
    }

    /// PARITY (the UniFFI side): every bundle field is a key of the flat
    /// projection, on an EMPTY bundle — a field nothing has recorded into
    /// is still projected, so "absent" can never be confused with "zero".
    /// `EDGE_METRICS_BUNDLE_FIELDS` is tied to the struct at compile time.
    #[test]
    fn flatten_projects_every_bundle_field_even_when_empty() {
        let flat = EdgeMetricsBundle::default().flatten();
        let missing: Vec<&&str> = EDGE_METRICS_BUNDLE_FIELDS
            .iter()
            .filter(|f| !flat.counters.contains_key(**f) && !flat.gauges.contains_key(**f))
            .collect();
        assert!(missing.is_empty(), "flatten() omits: {missing:?}");
    }

    /// The flat projection carries labelled detail and totals.
    #[test]
    fn flatten_carries_labels_totals_and_histograms() {
        let m = EdgeMetrics::new();
        m.inc_durable_enqueued(super::DeliveryClass::Durable);
        m.inc_durable_enqueued(super::DeliveryClass::Durable);
        m.inc_link_before_binding();
        m.observe_round_duration(EnvelopeKind::Attestation, Duration::from_millis(700));
        m.observe_sweep_permit_wait(Duration::from_millis(50));
        let flat = m.snapshot().flatten();
        assert_eq!(flat.counters["durable_enqueued_total"], 2);
        assert_eq!(flat.counters["durable_enqueued_total.durable"], 2);
        assert_eq!(flat.counters["link_before_binding"], 1);
        assert_eq!(flat.counters["replication_round_duration_seconds"], 1);
        assert_eq!(
            flat.counters["replication_round_duration_seconds.attestation.bucket.0.5"],
            0
        );
        assert_eq!(
            flat.counters["replication_round_duration_seconds.attestation.bucket.1"],
            1
        );
        assert_eq!(
            flat.counters["replication_round_duration_seconds.attestation.count"],
            1
        );
        assert!(
            (flat.gauges["replication_round_duration_seconds.attestation.sum"] - 0.7).abs() < 1e-9
        );
        assert_eq!(flat.counters["sweep_permit_wait_seconds"], 1);
        assert_eq!(flat.counters["sweep_permit_wait_seconds.bucket.0.1"], 1);
        assert_eq!(flat.counters["sweep_permit_wait_seconds.bucket.+Inf"], 1);
    }

    /// CIRISEdge#809 — clones are one bag; two `new()`s are two, even with
    /// equal counts.
    #[test]
    fn is_same_bag_tells_a_clone_from_a_twin() {
        let a = EdgeMetrics::new();
        assert!(a.is_same_bag(&a.clone()));
        assert!(!a.is_same_bag(&EdgeMetrics::new()));
    }
}

#[cfg(test)]
mod link_pool_gauge_tests {
    use super::EdgeMetrics;

    /// CIRISEdge#819 (Codex on #821) — two transports sharing one metrics bag
    /// each keep their own pool sizes: the total is their sum and the
    /// per-destination figure their max, and one transport's pass (here, its
    /// pool emptying) never wipes the other's. With one shared value the last
    /// writer won, so this read 0 / 0 after transport 2's empty pass.
    #[test]
    fn pool_gauges_aggregate_across_transports_819() {
        let m = EdgeMetrics::new();
        m.set_link_pool_size(1, 5, 3);
        m.set_link_pool_size(2, 4, 2);
        assert_eq!(m.link_pool_links(), 9);
        assert_eq!(m.link_pool_max_per_destination(), 3);
        m.set_link_pool_size(2, 0, 0);
        let b = m.snapshot();
        assert_eq!(b.link_pool_links, 5, "transport 1's lanes still count");
        assert_eq!(b.link_pool_max_per_destination, 3);
        m.set_link_pool_size(1, 0, 0);
        assert_eq!(m.snapshot().link_pool_links, 0);
    }
}

#[cfg(test)]
mod responder_telemetry_853_tests {
    //! CIRISEdge#853 — the responder's round lifecycle and link-up metrics.
    use super::EdgeMetrics;
    use crate::replication::EnvelopeKind;

    /// Each responder round outcome increments its own `<kind>:<outcome>`
    /// token once, and nothing else.
    #[test]
    fn each_responder_round_outcome_increments_its_token_once_853() {
        let m = EdgeMetrics::new();
        for outcome in super::RESPONDER_ROUND_OUTCOMES {
            m.inc_responder_round(EnvelopeKind::Attestation, outcome);
        }
        let rounds = m.responder_rounds_total();
        assert_eq!(rounds.len(), super::RESPONDER_ROUND_OUTCOMES.len());
        for outcome in super::RESPONDER_ROUND_OUTCOMES {
            assert_eq!(rounds[&format!("attestation:{outcome}")], 1, "{outcome}");
        }
        // CIRISEdge#848 — and the bundle carries them to both bindings.
        let snap = m.snapshot();
        assert_eq!(snap.responder_rounds_total, rounds);
        assert_eq!(
            snap.flatten().counters["responder_rounds_total"],
            super::RESPONDER_ROUND_OUTCOMES.len() as u64
        );
    }

    /// A recorded link-up stage lands in a bucket, its outcome token
    /// increments once, and a second end for the same link counts nothing;
    /// an untracked link records nothing.
    #[test]
    fn a_responder_link_up_lands_in_a_bucket_and_counts_its_outcome_853() {
        let m = EdgeMetrics::new();
        let link = [7u8; 16];
        m.responder_link_up_begin(link);
        m.responder_link_up_stage(link, super::LINK_UP_STAGE_ANNOUNCE_INTAKE);
        m.responder_link_up_stage([9u8; 16], super::LINK_UP_STAGE_BUNDLE_GATE);
        m.responder_link_up_end(link, super::LINK_UP_OK);
        m.responder_link_up_end(link, super::LINK_UP_OK);
        let stages = m.responder_link_up_seconds();
        let h = &stages["announce_intake"];
        assert_eq!(h.count, 1);
        assert_eq!(
            h.cumulative[0], 1,
            "an immediate stage is in the first bucket"
        );
        assert!(!stages.contains_key("bundle_gate"));
        let totals = m.responder_link_up_total();
        assert_eq!(totals["ok"], 1);
        for outcome in super::LINK_UP_OUTCOMES {
            assert!(totals.contains_key(outcome), "{outcome}");
        }
        // CIRISEdge#848 — and the bundle carries them to both bindings.
        let flat = m.snapshot().flatten();
        assert_eq!(flat.counters["responder_link_up_seconds"], 1);
        assert_eq!(
            flat.counters["responder_link_up_seconds.announce_intake.count"],
            1
        );
        assert_eq!(flat.counters["responder_link_up_total.ok"], 1);
    }
}
