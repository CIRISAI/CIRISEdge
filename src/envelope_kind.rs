//! The replication plane tags (47.0 cut). Lifted whole from the older protocol module: the tag set
//! and its wire names only; every method that reached the storage engine is gone.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnvelopeKind {
    /// `federation_keys` — newly-published key registrations.
    /// `put_public_key(SignedKeyRecord)`.
    Key,
    /// `federation_attestations` — trust grants / scores / withdraws /
    /// delegates_to / etc. `put_attestation(SignedAttestation)`.
    Attestation,
    /// `federation_revocations` — key-level revocations with R1/Q1
    /// quorum-merge per CIRISPersist V058.
    /// `put_revocation(SignedRevocation)`.
    Revocation,
    /// `federation_identity_occurrences` — agent / human / partner
    /// occurrence records per CEG 0.7.
    /// `put_identity_occurrence(SignedIdentityOccurrence)`.
    IdentityOccurrence,
    /// `federation_families` — family roster declarations per CEG 0.7.
    /// `put_family(SignedFamily)`.
    Family,
    /// `federation_communities` — community roster declarations per
    /// CEG 0.8. `put_community(SignedCommunity)`.
    Community,
    /// `federation_identity_occurrence_revocations` — Option-A forward-
    /// secrecy primitive per CIRISPersist v4.8.0 (#161).
    /// `put_identity_occurrence_revocation(...)`.
    IdentityOccurrenceRevocation,
    /// `federation_family_membership_revocations` — Option-A forward-
    /// secrecy primitive per CIRISPersist v4.8.0 (#161).
    /// `put_family_membership_revocation(...)`.
    FamilyMembershipRevocation,
    /// `federation_community_membership_revocations` — Option-A
    /// forward-secrecy primitive per CIRISPersist v4.8.0 (#161).
    /// `put_community_membership_revocation(...)`.
    CommunityMembershipRevocation,
    /// `federation_location_proofs` — CEG 0.8 §0.8.1 normative privacy
    /// primitive (H3 rough-only geographic claim, resolution ≤ 7).
    /// CIRISPersist v4.10.0 (#154) ships V068 + `LocationProof` /
    /// `SignedLocationProof` types + `put_location_proof` on all 3
    /// backends + the pure-Rust `h3o` validation helpers
    /// (`validate_location_cell` / `h3_cell_contained`). The substrate's
    /// resolution-≤-7 rejection IS the privacy enforcement — a producer
    /// can't over-share precise location even if client UI gating fails.
    /// `put_location_proof(SignedLocationProof)`.
    LocationProof,
    /// v2 wire (CEG 1.0-RC2 §5.6.8.13 / FSD §5.2) — operational-data
    /// envelope: an `organization` row (public org identity, LWW +
    /// withdrawal-forward-only). PII (`tax_id`, contacts, `metadata`)
    /// stays region-local; never federates. CIRISPersist v5.1.0 ships
    /// `put_organization(SignedOrganization, key_directory, root_stewards)`.
    /// REQUIRES `WIRE_PROTOCOL_VERSION = 0x02`.
    Organization,
    /// v2 wire (CEG 1.0-RC2 §5.6.8.13 / FSD §5.2) — operational-data
    /// envelope: an `org_membership` row (the authz binding —
    /// `user_id`/`org_id`/`role`/`status`; LWW + withdrawal-forward-only).
    /// User PII NEVER federates: only the role binding crosses. CIRISPersist
    /// v5.1.0 ships `put_org_membership(SignedOrgMembership, key_directory,
    /// root_stewards)`. REQUIRES `WIRE_PROTOCOL_VERSION = 0x02`.
    OrgMembership,
    /// v2 wire (CEG 1.0-RC2 §5.6.8.13 / FSD §5.2) — operational-data
    /// envelope: a `partner_record` row (combines old License+Partner;
    /// M-of-N steward quorum + monotonic-fail-secure merge — `revoked` >
    /// `suspended` > `active`). CIRISPersist v5.1.0 ships
    /// `put_partner_record(SignedPartnerRecord, steward_roster)`.
    /// REQUIRES `WIRE_PROTOCOL_VERSION = 0x02`.
    PartnerRecord,
    /// CIRISEdge#311 — `transport_destinations` reachability row
    /// (`TransportDestination`; V078). A member of persist v15.1.0's
    /// `ReplicatedKind::all()`, swept by the unified replication engine as
    /// the `SelfOwn` transport plane: a node publishes its OWN reachable
    /// address(es) so peers can dial it (the occurrence-KEX arc). Unlike the
    /// signed identity kinds this row carries **no signature /
    /// `persist_row_hash`** — it is mutable + disposable reachability, so its
    /// `envelope_hash` uses the JCS basis (`sha256(JCS(record))`) like the v2
    /// operational kinds. A NEW post-v1 tag: `put_transport_destination`.
    /// REQUIRES `WIRE_PROTOCOL_VERSION_V2` (v1-only peers refuse the unknown
    /// tag at serde-decode — the additive-and-safe transition per FSD §3.7).
    TransportDestination,
    /// CIRISEdge#474 / CIRISPersist v31.1.0 (#662) — the accord-quorum-evidence
    /// plane: a `put_accord_proposal` bundle (`proposal` + `participations` +
    /// `evidence_at`) that carries a steward-quorum decision projecting
    /// `RoleWithdrawals` across the federation (`WireTier::FederationOnly`).
    /// UNLIKE every other kind it is **cursor-served, NOT content-hash-indexed**:
    /// a bundle is an aggregate whose hash moves as each participation lands, so
    /// persist deliberately keeps it out of the `signed_wire_index`
    /// ([`Self::persist_index_kind`] returns `None`). It therefore rides the
    /// dedicated cursor path (`CursorPull` → `Deliver`, resume on `evidence_at`),
    /// never Summary/Diff/Fetch, and its RECEIVE gate **re-tallies** against the
    /// receiver's own roster (`apply_replicated_accord_evidence`) rather than
    /// trusting the sender's verdict. A NEW post-v1 tag: v1-only peers serde-reject
    /// it (`min_wire_version` → V2). `list_signed_accord_quorum_evidence_since`.
    AccordQuorumEvidence,
    /// CIRISPersist v44.3.0 (#848) — the **sixteenth** kind, appended: one
    /// CC 3 `key_grant` **set** — every recipient wrap for one minter's
    /// epoch (community / affiliations) or one blob (self / family). This is
    /// what makes the key follow the bytes: the wraps are opaque to everyone
    /// but their recipient, so they ride the attestation plane and each node
    /// projects, on admit, only the wraps addressed to an occurrence it holds
    /// the private half for.
    ///
    /// **Not a separately-pulled plane on edge.** Persist emits the set as an
    /// attestation row (`attestation_type` `key_grant:epoch:v1` /
    /// `key_grant:content:v1` / `key_grant:stream:v1`, the last one per
    /// self/family stream epoch since persist v53, CIRISPersist#969), so it
    /// arrives on the `Attestation` cursor
    /// this node already pulls — no new fetch. The kind exists here so the
    /// vocabulary mirrors persist's sixteen in order (`WIRE_VOCABULARY_KINDS.md`)
    /// and so a peer that frames one under this tag still lands on the
    /// right door. The one thing only edge can do is the ROUTING: a
    /// `key_grant:*` row must reach `Engine::apply_replicated_key_grant`, not
    /// the general attestation door, which admits the carrier and projects
    /// NO wraps (CIRISEdge#601's exact symptom, with the row present).
    KeyGrant,
    /// `federation_community_membership_widenings` — persist v48.0.0
    /// (CIRISPersist#860): the APPEND-plane mirror of
    /// `CommunityMembershipRevocation`. A room's roster is the fold of its
    /// record plus these two planes by `effective_at`; the record is never
    /// rewritten to grow (a rewritten record is a fork at every peer — the
    /// `CommunityRosterFork` class). Structural (peer-blind, `KindPolicy`),
    /// content-hash-indexed, E4 authority-signed.
    /// `put_community_membership_widening(...)`.
    CommunityMembershipWidening,
    /// `federation_family_membership_widenings` — persist v49.0.0
    /// (CIRISPersist#910): the family twin of `CommunityMembershipWidening`.
    /// Structural, content-hash-indexed, E4 authority-signed (co-signable).
    /// `put_family_membership_widening(...)`.
    FamilyMembershipWidening,
    /// `federation_community_membership_listings` — persist v49.0.0
    /// (CIRISPersist#912): CC 2's `listed`, a member's OWN per-membership
    /// opt-in to public view (`Some("public")` lists, absent clears; forward-
    /// only; counts only within the member's current membership span). Signer
    /// binding `SelfOwn` — only the member lists themself. Rides the room's
    /// membership planes' projection and no wider (a listing row reveals its
    /// signer is in the room). `put_community_membership_listing(...)`.
    CommunityMembershipListing,
}

impl EnvelopeKind {
    /// All 15 replicated wire kinds, in declaration order. Mirrors persist's
    /// `replication_policy::EnvelopeKind::ALL` (same 15 names/order, pinned by
    /// `REPLICATION_POLICY_HASH`). Basis for the serve/advertise manifest
    /// (CIRISEdge#393 item 3). `AccordQuorumEvidence` (CIRISEdge#474) is appended
    /// last — order is hashed, so it MUST stay at the end.
    /// **The `walk` lever** (`FSD/CIRIS_MESH.md` §7.2): whether this plane's
    /// cadence ticks may lengthen toward a peer owed nothing. False for what
    /// first contact and a key's life run on (the bootstrap kinds, every
    /// revocation) and for what chat and rooms need to open (`KeyGrant`, the
    /// rosters). `Attestation` stretches: it carries the walk's real cost, and
    /// chat and consent toward a peer owed them are kept by the obligation
    /// read, and elsewhere by the kicks a write sends, which no lever touches.
    #[must_use]
    pub const fn walk_stretches(self) -> bool {
        matches!(
            self,
            Self::Attestation
                | Self::LocationProof
                | Self::Organization
                | Self::OrgMembership
                | Self::PartnerRecord
        )
    }

    pub const ALL: [EnvelopeKind; 19] = [
        Self::Key,
        Self::Attestation,
        Self::Revocation,
        Self::IdentityOccurrence,
        Self::Family,
        Self::Community,
        Self::IdentityOccurrenceRevocation,
        Self::FamilyMembershipRevocation,
        Self::CommunityMembershipRevocation,
        Self::LocationProof,
        Self::Organization,
        Self::OrgMembership,
        Self::PartnerRecord,
        Self::TransportDestination,
        Self::AccordQuorumEvidence,
        // CIRISPersist#848 — appended; order is hashed.
        Self::KeyGrant,
        // CIRISPersist#860 (v48.0.0) — appended; order is hashed.
        Self::CommunityMembershipWidening,
        // CIRISPersist#910 / #912 (v49.0.0) — appended LAST, in this order
        // (`REPLICATION_POLICY_HASH` 5501d6b9…).
        Self::FamilyMembershipWidening,
        Self::CommunityMembershipListing,
    ];

    /// Stable snake_case wire name for this kind — the manifest/witness key
    /// (CIRISEdge#393 item 3). Stable across releases; a rename is a wire-policy
    /// change that must flip `SERVE_ADVERTISE_POLICY_HASH`.
    #[must_use]
    pub fn as_wire_str(self) -> &'static str {
        match self {
            Self::Key => "key",
            Self::Attestation => "attestation",
            Self::Revocation => "revocation",
            Self::IdentityOccurrence => "identity_occurrence",
            Self::Family => "family",
            Self::Community => "community",
            Self::IdentityOccurrenceRevocation => "identity_occurrence_revocation",
            Self::FamilyMembershipRevocation => "family_membership_revocation",
            Self::CommunityMembershipRevocation => "community_membership_revocation",
            Self::LocationProof => "location_proof",
            Self::Organization => "organization",
            Self::OrgMembership => "org_membership",
            Self::PartnerRecord => "partner_record",
            Self::TransportDestination => "transport_destination",
            Self::AccordQuorumEvidence => "accord_quorum_evidence",
            Self::KeyGrant => "key_grant",
            Self::CommunityMembershipWidening => "community_membership_widening",
            Self::FamilyMembershipWidening => "family_membership_widening",
            Self::CommunityMembershipListing => "community_membership_listing",
        }
    }
}
