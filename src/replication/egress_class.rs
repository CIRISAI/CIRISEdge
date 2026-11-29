//! 45.3 (CC review) — **which egress class an identity-plane replication
//! message rides**, from its row family and plane.
//!
//! FIRST class is never held by the egress budget (charged and counted like
//! call control): call control and proofs, link setup, a halt and the
//! accord's carriage, any revocation and key row, any removal, roster or
//! epoch row of a room, stream bindings and parts. BULK waits on the budget
//! (within the guaranteed floor): every other replication row, chat and
//! receipts, file transfer.
//!
//! **A family edge cannot place is FIRST, never bulk.** A misfiled bulk row
//! costs bandwidth; a misfiled removal costs exposure. So this is written
//! the safe way round: a message is BULK only when every row in it is
//! positively known to be bulk, and an envelope that does not parse, a
//! dimension with no prefix here, or a kind this build predates, is FIRST.
//!
//! Membership, roster and epoch rows are FIRST for every room, not only the
//! rooms this node is in a call of: telling the two apart needs the call
//! registry at the replication send, and the conservative side of the
//! difference costs only those (small, rare) rows' bandwidth.

use super::protocol::{EnvelopeKind, ReplicationMessage};
use crate::transport::egress_budget::SendClass;

/// Dimension prefixes whose rows are FIRST class: the accord (its halts and
/// carriage), membership (removal, roster, widening, the room's epoch keys),
/// call sessions, consent and moderation (who may see what), and any
/// revocation or recant.
pub const FIRST_PREFIXES: &[&str] = &[
    "accord:",
    "membership:",
    "key_grant:",
    "key:",
    "session:",
    "consent:",
    "moderation:",
    "revocation:",
    "recants:",
    // 45.3 (constitution ruling): a withdrawal, a duty and an ownership row
    // change who holds or answers for what; they do not wait behind media.
    "withdraws:",
    "duty:",
    "ownership:",
    // 45.4 (constitution ruling on the unplaced stems): a room's roster, a
    // quarantine, a key boundary, an occurrence's revocation, a canonical
    // rebind, a takedown notice, a delegation, and a call's attendance row
    // (it wins over BULK `chat:`: FIRST is read first).
    "group:roster:",
    "quarantine:",
    "key_boundary:",
    "identity:occurrence_revocation:",
    "transport:canonical_rebind:",
    "takedown_notice:",
    "self:delegates_to:",
    "chat:call:",
];

/// 45.3 — the `av_plane` label FIRST bytes are counted under, per
/// [`FIRST_PREFIXES`] entry (the prefix only, never a row's content).
pub const FIRST_FAMILIES: &[(&str, &str)] = &[
    ("accord:", crate::observability::AV_FIRST_BYTES_ACCORD),
    (
        "membership:",
        crate::observability::AV_FIRST_BYTES_MEMBERSHIP,
    ),
    ("key_grant:", crate::observability::AV_FIRST_BYTES_KEY_GRANT),
    ("key:", crate::observability::AV_FIRST_BYTES_KEY),
    ("session:", crate::observability::AV_FIRST_BYTES_SESSION),
    ("consent:", crate::observability::AV_FIRST_BYTES_CONSENT),
    (
        "moderation:",
        crate::observability::AV_FIRST_BYTES_MODERATION,
    ),
    (
        "revocation:",
        crate::observability::AV_FIRST_BYTES_REVOCATION,
    ),
    ("recants:", crate::observability::AV_FIRST_BYTES_RECANTS),
    ("withdraws:", crate::observability::AV_FIRST_BYTES_WITHDRAWS),
    ("duty:", crate::observability::AV_FIRST_BYTES_DUTY),
    ("ownership:", crate::observability::AV_FIRST_BYTES_OWNERSHIP),
    (
        "group:roster:",
        crate::observability::AV_FIRST_BYTES_STEM_GROUP_ROSTER,
    ),
    (
        "quarantine:",
        crate::observability::AV_FIRST_BYTES_STEM_QUARANTINE,
    ),
    (
        "key_boundary:",
        crate::observability::AV_FIRST_BYTES_STEM_KEY_BOUNDARY,
    ),
    (
        "identity:occurrence_revocation:",
        crate::observability::AV_FIRST_BYTES_STEM_IDENTITY_OCCURRENCE_REVOCATION,
    ),
    (
        "transport:canonical_rebind:",
        crate::observability::AV_FIRST_BYTES_STEM_TRANSPORT_CANONICAL_REBIND,
    ),
    (
        "takedown_notice:",
        crate::observability::AV_FIRST_BYTES_STEM_TAKEDOWN_NOTICE,
    ),
    (
        "self:delegates_to:",
        crate::observability::AV_FIRST_BYTES_STEM_SELF_DELEGATES_TO,
    ),
    (
        "chat:call:",
        crate::observability::AV_FIRST_BYTES_STEM_CHAT_CALL,
    ),
];

/// 45.4 — the registered stems neither class list names (the constitution
/// left them unknown, so FIRST), each counted under its own
/// `first_bytes:<stem>` label (a FIXED table: the prefix only, never a
/// row's content, so the label set is bounded). A row under none of these,
/// and in neither list, is `first_bytes:unknown_dimension`. Counting only.
pub const UNPLACED_STEMS: &[(&str, &str)] = &[
    (
        "identity_amendment:",
        crate::observability::AV_FIRST_BYTES_STEM_IDENTITY_AMENDMENT,
    ),
    (
        "deferral:",
        crate::observability::AV_FIRST_BYTES_STEM_DEFERRAL,
    ),
    (
        "wa_adjudication:",
        crate::observability::AV_FIRST_BYTES_STEM_WA_ADJUDICATION,
    ),
    (
        "mesh_config:",
        crate::observability::AV_FIRST_BYTES_STEM_MESH_CONFIG,
    ),
    (
        "licensure:",
        crate::observability::AV_FIRST_BYTES_STEM_LICENSURE,
    ),
    ("config:", crate::observability::AV_FIRST_BYTES_STEM_CONFIG),
    ("goal:", crate::observability::AV_FIRST_BYTES_STEM_GOAL),
    (
        "hard_case:",
        crate::observability::AV_FIRST_BYTES_STEM_HARD_CASE,
    ),
    (
        "detection:",
        crate::observability::AV_FIRST_BYTES_STEM_DETECTION,
    ),
    (
        "settlement:",
        crate::observability::AV_FIRST_BYTES_STEM_SETTLEMENT,
    ),
    ("ballot:", crate::observability::AV_FIRST_BYTES_STEM_BALLOT),
    (
        "lineage_witness:",
        crate::observability::AV_FIRST_BYTES_STEM_LINEAGE_WITNESS,
    ),
    (
        "collection:",
        crate::observability::AV_FIRST_BYTES_STEM_COLLECTION,
    ),
    (
        "delivery:",
        crate::observability::AV_FIRST_BYTES_STEM_DELIVERY,
    ),
];

/// Dimension prefixes positively known to be BULK: conversation and its
/// history, file holdings, and the scoring, capacity and health planes.
pub const BULK_PREFIXES: &[&str] = &[
    "chat:",
    "file:",
    "supersedes:",
    "scores:",
    "trust:",
    "capacity:",
    "content_class:",
    "substrate_health:",
    "provenance:build_manifest:",
    "trace:",
    "objection:",
    // 45.4 (constitution ruling on the unplaced stems). LIMIT: with
    // `cosign:` BULK, a counted act's voices wait at the bulk floor on a
    // capped uplink, so a counted removal or admission concludes later
    // there. That is safe: nothing concludes wrongly, and every lone act
    // that ends something is FIRST.
    "cosign:",
    "holds_bytes:",
    "custody:ack:",
    "delivery_receipt:",
    "identity:occurrence:",
    "identity:canonical_binding:",
    "transport:reachability:",
    "community:listing:",
    "ledger:",
    "credits:",
    "capacity_assurance:",
    "trace_summary:",
    "census:",
    "observation:",
    "peer_reachability:",
    "rendezvous:",
    "device:label",
];

/// The class of one Attestation row's dimension.
#[must_use]
pub fn class_of_dimension(dimension: &str) -> SendClass {
    if FIRST_PREFIXES.iter().any(|p| dimension.starts_with(p)) {
        return SendClass::First;
    }
    if BULK_PREFIXES.iter().any(|p| dimension.starts_with(p)) {
        return SendClass::Bulk;
    }
    SendClass::First
}

/// The class a message about `kind` rides when its rows are not read: the
/// key, revocation, accord and membership planes are FIRST, the directory
/// planes (identity occurrences, organisations, locations, transport
/// destinations, partner records) BULK, and `Attestation` BULK (a Deliver of
/// it is read row by row in [`class_of`]).
#[must_use]
pub fn class_of_kind(kind: EnvelopeKind) -> SendClass {
    match kind {
        EnvelopeKind::IdentityOccurrence
        | EnvelopeKind::LocationProof
        | EnvelopeKind::Organization
        | EnvelopeKind::OrgMembership
        | EnvelopeKind::PartnerRecord
        | EnvelopeKind::TransportDestination
        | EnvelopeKind::Attestation => SendClass::Bulk,
        // Key, Revocation and the membership revocations, the accord's
        // quorum evidence, key grants, and family/community rosters and
        // their widenings and listings, and any kind this build predates.
        _ => SendClass::First,
    }
}

#[derive(serde::Deserialize)]
struct RowDimension {
    attestation_envelope: Option<EnvelopeDimension>,
}

#[derive(serde::Deserialize)]
struct EnvelopeDimension {
    dimension: Option<String>,
}

/// The class `msg` rides. A Deliver of Attestation rows is BULK only when
/// every row's dimension is positively bulk; one row that is FIRST, does not
/// parse, or names no dimension makes the whole message FIRST.
#[must_use]
pub fn class_of(msg: &ReplicationMessage) -> SendClass {
    match msg {
        ReplicationMessage::Deliver(d) if d.kind == EnvelopeKind::Attestation => {
            let all_bulk = d.envelopes.iter().all(|e| {
                serde_json::from_slice::<RowDimension>(e)
                    .ok()
                    .and_then(|r| r.attestation_envelope)
                    .and_then(|a| a.dimension)
                    .is_some_and(|dim| class_of_dimension(&dim) == SendClass::Bulk)
            });
            if all_bulk {
                SendClass::Bulk
            } else {
                SendClass::First
            }
        }
        other => class_of_kind(other.kind()),
    }
}

/// 45.4 — the `av_plane` label of a dimension in neither class list: its
/// [`UNPLACED_STEMS`] label, else `first_bytes:unknown_dimension`.
#[must_use]
pub fn stem_label(dimension: &str) -> &'static str {
    UNPLACED_STEMS
        .iter()
        .find(|(p, _)| dimension.starts_with(p))
        .map_or(
            crate::observability::AV_FIRST_BYTES_UNKNOWN_DIMENSION,
            |(_, l)| l,
        )
}

/// 45.3 — the `av_plane` label a FIRST message's bytes are counted under:
/// the family prefix of its first FIRST row (an Attestation Deliver), the
/// [`UNPLACED_STEMS`] label of a row edge cannot place (45.4), else
/// `first_bytes:unknown_dimension`, or
/// `first_bytes:other_kind` for a non-Attestation kind. Prefix labels only.
#[must_use]
pub fn family_of(msg: &ReplicationMessage) -> &'static str {
    match msg {
        ReplicationMessage::Deliver(d) if d.kind == EnvelopeKind::Attestation => {
            // Two passes (model `Classes.tla`, `LabelNamesFamily`): a FIRST
            // family anywhere in the message names the label; only then the
            // first unplaced stem; only then unknown. One pass returned at
            // the first row it could not parse or place, and counted a
            // message that carried a FIRST row under the wrong label.
            let dims: Vec<Option<String>> = d
                .envelopes
                .iter()
                .map(|e| {
                    serde_json::from_slice::<RowDimension>(e)
                        .ok()
                        .and_then(|r| r.attestation_envelope)
                        .and_then(|a| a.dimension)
                })
                .collect();
            for dim in dims.iter().flatten() {
                if let Some((_, label)) = FIRST_FAMILIES.iter().find(|(p, _)| dim.starts_with(p)) {
                    return label;
                }
            }
            for dim in dims.iter().flatten() {
                if !BULK_PREFIXES.iter().any(|p| dim.starts_with(p)) {
                    return stem_label(dim);
                }
            }
            crate::observability::AV_FIRST_BYTES_UNKNOWN_DIMENSION
        }
        _ => crate::observability::AV_FIRST_BYTES_OTHER_KIND,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::replication::protocol::DeliverMessage;

    fn row(dimension: &str) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "attestation_id": "a",
            "attestation_type": "scores",
            "attestation_envelope": {"dimension": dimension},
        }))
        .expect("row")
    }

    fn deliver(rows: &[&str]) -> ReplicationMessage {
        ReplicationMessage::Deliver(DeliverMessage {
            kind: EnvelopeKind::Attestation,
            envelopes: rows.iter().map(|d| row(d)).collect(),
        })
    }

    /// A removal, roster, epoch, accord or call-session row is FIRST; a
    /// chat or score row is BULK; one FIRST row makes the message FIRST.
    #[test]
    fn a_removal_rides_first_and_a_chat_row_bulk() {
        assert_eq!(
            class_of(&deliver(&["membership:removal:v1"])),
            SendClass::First
        );
        assert_eq!(
            class_of(&deliver(&["key_grant:epoch:v1"])),
            SendClass::First
        );
        assert_eq!(class_of(&deliver(&["accord:halt:v1"])), SendClass::First);
        assert_eq!(class_of(&deliver(&["chat:message:v1"])), SendClass::Bulk);
        assert_eq!(
            class_of(&deliver(&[
                "chat:message:v1",
                "scores:x",
                "file:holding:v1"
            ])),
            SendClass::Bulk
        );
        assert_eq!(
            class_of(&deliver(&["chat:message:v1", "membership:removal:v1"])),
            SendClass::First
        );
    }

    /// What edge cannot place is FIRST, never bulk: an unknown dimension, a
    /// row with no dimension, bytes that do not parse.
    #[test]
    fn what_edge_cannot_place_rides_first() {
        assert_eq!(class_of(&deliver(&["zzz:new_family:v1"])), SendClass::First);
        let no_dim = ReplicationMessage::Deliver(DeliverMessage {
            kind: EnvelopeKind::Attestation,
            envelopes: vec![b"{\"attestation_id\":\"a\"}".to_vec(), b"not json".to_vec()],
        });
        assert_eq!(class_of(&no_dim), SendClass::First);
        assert_eq!(class_of_kind(EnvelopeKind::Key), SendClass::First);
        assert_eq!(class_of_kind(EnvelopeKind::Revocation), SendClass::First);
        assert_eq!(class_of_kind(EnvelopeKind::KeyGrant), SendClass::First);
        assert_eq!(class_of_kind(EnvelopeKind::LocationProof), SendClass::Bulk);
    }

    /// 45.3 (constitution ruling) — withdraws, duty and ownership rows ride
    /// FIRST (they were BULK).
    #[test]
    fn withdraws_duty_and_ownership_ride_first() {
        for dim in ["withdraws:v1", "duty:serve:v1", "ownership:claim:v1"] {
            assert_eq!(class_of(&deliver(&[dim])), SendClass::First, "{dim}");
            assert_eq!(class_of_dimension(dim), SendClass::First, "{dim}");
        }
        assert_eq!(class_of(&deliver(&["supersedes:v1"])), SendClass::Bulk);
    }

    /// FIRST bytes are labelled by family prefix only; every FIRST prefix
    /// has a label, and every label is a registered `av_plane` key.
    #[test]
    fn first_bytes_are_labelled_by_family_prefix() {
        assert_eq!(FIRST_FAMILIES.len(), FIRST_PREFIXES.len());
        for p in FIRST_PREFIXES {
            assert!(FIRST_FAMILIES.iter().any(|(q, _)| q == p), "{p} labelled");
        }
        for (_, l) in FIRST_FAMILIES {
            assert!(crate::observability::AV_PLANE_LABELS.contains(l), "{l}");
        }
        assert_eq!(
            family_of(&deliver(&["chat:message:v1", "membership:removal:v1"])),
            crate::observability::AV_FIRST_BYTES_MEMBERSHIP
        );
        assert_eq!(
            family_of(&deliver(&["zzz:new_family:v1"])),
            crate::observability::AV_FIRST_BYTES_UNKNOWN_DIMENSION
        );
        assert_eq!(
            family_of(&ReplicationMessage::Deliver(DeliverMessage {
                kind: EnvelopeKind::Key,
                envelopes: vec![],
            })),
            crate::observability::AV_FIRST_BYTES_OTHER_KIND
        );
    }

    /// 45.4 — a row in neither list is counted by its stem from the fixed
    /// table, prefix only; a stem outside the table stays
    /// `unknown_dimension`; the class of each is still FIRST (counting
    /// only). Every stem label is a registered `av_plane` key, distinct, and
    /// no table stem is a FIRST or BULK prefix (a stem placed by a class list
    /// is never counted here). Fails before: every such row read
    /// `unknown_dimension`.
    #[test]
    fn an_unplaced_row_is_counted_by_its_stem() {
        let cases = [
            ("identity_amendment:v1", "first_bytes:identity_amendment"),
            ("deferral:request:v1", "first_bytes:deferral"),
            ("wa_adjudication:petition:v1", "first_bytes:wa_adjudication"),
            ("mesh_config:x:v1", "first_bytes:mesh_config"),
            ("config:x", "first_bytes:config"),
            ("ballot:tally:x", "first_bytes:ballot"),
            ("delivery:x", "first_bytes:delivery"),
        ];
        for (dim, label) in cases {
            assert_eq!(family_of(&deliver(&[dim])), label, "{dim}");
            assert_eq!(class_of(&deliver(&[dim])), SendClass::First, "{dim}");
        }
        assert_eq!(
            family_of(&deliver(&["zzz:new_family:v1"])),
            crate::observability::AV_FIRST_BYTES_UNKNOWN_DIMENSION
        );
        let mut labels: Vec<&str> = UNPLACED_STEMS.iter().map(|(_, l)| *l).collect();
        for l in &labels {
            assert!(crate::observability::AV_PLANE_LABELS.contains(l), "{l}");
        }
        labels.sort_unstable();
        labels.dedup();
        assert_eq!(labels.len(), UNPLACED_STEMS.len(), "labels distinct");
        for (p, _) in UNPLACED_STEMS {
            assert!(
                !FIRST_PREFIXES
                    .iter()
                    .chain(BULK_PREFIXES)
                    .any(|q| p.starts_with(q)),
                "{p} is placed by a class list"
            );
        }
    }

    /// 45.4 (constitution ruling) — every prefix the ruling placed rides its
    /// class, FIRST rows labelled by family; and the prefix traps: `chat:call:`
    /// wins over BULK `chat:`, `identity:occurrence_revocation:` is not
    /// caught by BULK `identity:occurrence:`, and `key_boundary:`,
    /// `trace_summary:`, `capacity_assurance:` and `content:` are not taken
    /// for `key:`, `trace:`, `capacity:` and `content_class:`. Fails before:
    /// every one of these read FIRST as unknown.
    #[test]
    fn the_ruled_stems_ride_their_class() {
        let first = [
            ("group:roster:v1", "first_bytes:group_roster"),
            ("quarantine:withheld:v1", "first_bytes:quarantine"),
            ("key_boundary:self:v1", "first_bytes:key_boundary"),
            (
                "identity:occurrence_revocation:v1",
                "first_bytes:identity_occurrence_revocation",
            ),
            (
                "transport:canonical_rebind:v1",
                "first_bytes:transport_canonical_rebind",
            ),
            ("takedown_notice:x:v1", "first_bytes:takedown_notice"),
            ("self:delegates_to:v1", "first_bytes:self_delegates_to"),
            (
                "self:delegates_to:agent_occurrence:v1",
                "first_bytes:self_delegates_to",
            ),
            ("chat:call:v1", "first_bytes:chat_call"),
        ];
        for (dim, label) in first {
            assert_eq!(class_of_dimension(dim), SendClass::First, "{dim}");
            assert_eq!(class_of(&deliver(&[dim])), SendClass::First, "{dim}");
            assert_eq!(family_of(&deliver(&[dim])), label, "{dim}");
            assert_eq!(
                class_of(&deliver(&["chat:message:v1", dim])),
                SendClass::First,
                "{dim} among bulk rows"
            );
        }
        let bulk = [
            "cosign:signature:v1",
            "cosign:pending:v1",
            "holds_bytes:sha256:0a1b",
            "custody:ack:v1",
            "delivery_receipt:abc:v1",
            "identity:occurrence:v1",
            "identity:canonical_binding:abc",
            "transport:reachability:v1",
            "community:listing:v1",
            "ledger:head:hours:v1",
            "credits:x:v1",
            "capacity_assurance:reversible_pending:d:v1",
            "trace_summary:x:v1",
            "census:share:x",
            "observation:reachability:v1",
            "peer_reachability:x",
            "rendezvous:route:v1",
            "device:label",
        ];
        for dim in bulk {
            assert_eq!(class_of_dimension(dim), SendClass::Bulk, "{dim}");
            assert_eq!(class_of(&deliver(&[dim])), SendClass::Bulk, "{dim}");
        }
        // The traps.
        assert_eq!(class_of_dimension("chat:message:v1"), SendClass::Bulk);
        assert_eq!(class_of_dimension("chat:callx"), SendClass::Bulk);
        assert_eq!(class_of_dimension("custody:other:v1"), SendClass::First);
        assert_eq!(class_of_dimension("transport:other:v1"), SendClass::First);
        assert_eq!(
            class_of_dimension("content:established:v1"),
            SendClass::First
        );
        assert_eq!(
            family_of(&deliver(&["content:established:v1"])),
            crate::observability::AV_FIRST_BYTES_UNKNOWN_DIMENSION
        );
        // Registered stems the ruling left unknown stay FIRST.
        for dim in [
            "identity_amendment:v1",
            "deferral:request:v1",
            "goal:x",
            "licensure:x",
        ] {
            assert_eq!(class_of_dimension(dim), SendClass::First, "{dim}");
        }
    }
}
