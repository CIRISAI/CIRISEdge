//! perf/heap-v40 — the bridge test seed helpers over `&dyn FederationDirectory`
//! (generated from this tag's own `bridge.rs` fixtures), so the same seed
//! lands on a SQLite directory.
#![allow(dead_code, clippy::too_many_arguments)]
use super::*;

pub(super) async fn dyn_try_seed_scoped_attestation(
    backend: &dyn FederationDirectory,
    id: &str,
    attester: &str,
    subject: &str,
    attestation_type: &str,
    cohort_scope: &str,
    mut envelope: serde_json::Value,
) -> Result<(), String> {
    // CIRISPersist#598 (v31.0.0): truncate to MICROSECONDS — postgres TIMESTAMPTZ
    // can't store sub-µs, so a producer that mints ns precision makes an op
    // sequence a strict order on sqlite/memory but a TIE on postgres. The fold
    // refuses ns rows outright.
    let now = Utc::now().trunc_subsecs(6);
    // #598: the fold orders on the `asserted_at` COLUMN, so that instant must be
    // SIGNED — stamp it into the envelope (matching the column) before signing,
    // or the row is REFUSED as an unbound replay. RFC3339, the shape persist's
    // own fixtures bind.
    bind_attestation_envelope(
        &mut envelope,
        now,
        id,
        attester,
        attestation_type,
        subject,
        &[subject],
        cohort_scope,
    );
    let (hash, ed_sig, pqc_sig) = sign_attestation_envelope(attester, &envelope);
    let att = Attestation {
        attestation_id: id.to_string(),
        attesting_key_id: attester.to_string(),
        attested_key_id: subject.to_string(),
        attestation_type: attestation_type.to_string(),
        weight: None,
        asserted_at: now,
        expires_at: None,
        attestation_envelope: envelope,
        original_content_hash: hash,
        scrub_signature_classical: ed_sig,
        scrub_signature_pqc: pqc_sig,
        scrub_key_id: attester.to_string(),
        scrub_timestamp: now,
        pqc_completed_at: None,
        persist_row_hash: String::new(),
        subject_key_ids: vec![subject.to_string()],
        withdraws_admission_rule: None,
        additional_scrubs: Vec::new(),
        cohort_scope: cohort_scope.to_string(),
        tier: "federation".to_string(),
        promoted_at: None,
    };
    backend
        .put_attestation(SignedAttestation { attestation: att })
        .await
        .map(|_| ())
        .map_err(|e| format!("{e:?}"))
}

pub(super) async fn dyn_seed_scoped_attestation(
    backend: &dyn FederationDirectory,
    id: &str,
    attester: &str,
    subject: &str,
    attestation_type: &str,
    cohort_scope: &str,
    envelope: serde_json::Value,
) {
    dyn_try_seed_scoped_attestation(
        backend,
        id,
        attester,
        subject,
        attestation_type,
        cohort_scope,
        envelope,
    )
    .await
    .expect("seed trust-graph attestation");
}

pub(super) async fn dyn_seed_raw_attestation(
    backend: &dyn FederationDirectory,
    id: &str,
    attester: &str,
    subject: &str,
    attestation_type: &str,
    envelope: serde_json::Value,
) {
    dyn_seed_scoped_attestation(
        backend,
        id,
        attester,
        subject,
        attestation_type,
        "federation",
        envelope,
    )
    .await;
}

pub(super) async fn dyn_seed_owner_binding(
    backend: &dyn FederationDirectory,
    owner: &str,
    node: &str,
) -> String {
    let id = uuid::Uuid::new_v4().to_string();
    let envelope = owner_binding_envelope(&id, owner, node);
    dyn_seed_raw_attestation(backend, &id, owner, node, "delegates_to", envelope).await;
    id
}

pub(super) async fn dyn_seed_device_occurrence(
    backend: &dyn FederationDirectory,
    owner: &str,
    node: &str,
    class: &str,
) {
    backend
        .put_identity_occurrence_local(ciris_persist::federation::IdentityOccurrence {
            identity_key_id: owner.to_owned(),
            occurrence_key_id: node.to_owned(),
            device_class: class.to_owned(),
            hardware_attestation: None,
            asserted_at: Utc::now() - chrono::Duration::days(2),
            valid_until: None,
            encryption_pubkeys: None,
            transport_binding: None,
            persist_row_hash: String::new(),
        })
        .await
        .unwrap_or_else(|e| panic!("claim {owner} → {node}: {e}"));
}

pub(super) async fn dyn_seed_common_root(backend: &dyn FederationDirectory, subjects: &[&str]) {
    // Idempotent: the consent helpers call this per pair, so the root's
    // key record is registered once (a re-register is a `Conflict`, which
    // is the expected answer here) and acceptances accumulate. A second
    // charter row is harmless — the walk needs any live one.
    for (key_id, kind) in [
        ("root-r", identity_type::USER),
        ("succ-1", identity_type::USER),
    ] {
        match backend
            .put_public_key(SignedKeyRecord {
                record: fixture_key_record(key_id, kind),
            })
            .await
        {
            Ok(()) | Err(ciris_persist::federation::Error::Conflict(_)) => {}
            Err(e) => panic!("register common-root fixture key {key_id}: {e:?}"),
        }
    }
    dyn_seed_root_charter(backend, "root-r", &["succ-1".to_string()]).await;
    for subject in subjects {
        // A subject registered under keys the fixture signer does not hold
        // (persist's test-support `Identity`, a canonical record with a
        // placeholder pubkey) cannot be signed for: it stays UNROOTED, and
        // the test that needs it Rooted must seed the acceptance itself.
        // Loud, not silent.
        let id = uuid::Uuid::new_v4().to_string();
        let envelope = dyn_acceptance_envelope(
            backend,
            &id,
            subject,
            "root-r",
            &["infra:attest", "infra:serve"],
        )
        .await;
        if let Err(e) = dyn_try_seed_scoped_attestation(
            backend,
            &id,
            subject,
            "root-r",
            "delegates_to",
            "federation",
            envelope,
        )
        .await
        {
            eprintln!("seed_common_root: no acceptance signed for {subject} (not rooted): {e:?}");
        }
    }
}

pub(super) async fn dyn_seed_root_charter(
    backend: &dyn FederationDirectory,
    root: &str,
    successor_keys: &[String],
) -> String {
    let id = uuid::Uuid::new_v4().to_string();
    // persist v53 (CC 3.2 T3, rc7) — the commitment binds each successor's
    // key material, not its id: persist's deterministic test pair per id.
    let committed: Vec<_> = successor_keys
        .iter()
        .map(|k| ciris_persist::federation::trust_root::test_committed_key(k))
        .collect();
    let commitment = ciris_persist::federation::trust_root::pre_rotation_commitment(&committed)
        .expect("pre-rotation commitment");
    let envelope = serde_json::json!({
        "id": id,
        "references_attestation_id": id,
        "attesting_key_id": root,
        "attested_key_id": root,
        "attestation_type": "delegates_to",
        // persist v53 (#973): an unlabelled self-loop is no charter.
        "dimension": ciris_persist::federation::trust_root::TRUST_CHARTER_DIMENSION,
        "scope": ["infra:serve", "infra:attest"],
        "pre_rotation_commitment": commitment,
    });
    // persist v51 (CIRISPersist#937/#938) — the rc6 charter members. A key
    // root holds no lineage, so the T4a attach gate is not armed for it;
    // they ride every charter. persist v53 (#973) removed
    // `DEFAULT_WITNESS_QUORUM` (was 1): silence and `0` are one state,
    // witnessed mode off, and a declared `1` is refused at the charter
    // door (`charter_witness_quorum_below_majority`).
    let mut envelope = envelope;
    {
        use ciris_persist::federation::envelope::paths;
        envelope[paths::ATTACH_WINDOW_SECS] = serde_json::json!(604_800);
        envelope[paths::WITNESS_CADENCE_SECS] = serde_json::json!(86_400);
        envelope[paths::WITNESS_QUORUM] = serde_json::json!(0);
    }
    dyn_seed_raw_attestation(backend, &id, root, root, "delegates_to", envelope).await;
    id
}

pub(super) async fn dyn_acceptance_envelope(
    backend: &dyn FederationDirectory,
    id: &str,
    attester: &str,
    root: &str,
    scope: &[&str],
) -> serde_json::Value {
    let mut envelope = ciris_persist::federation::canonical_community::acceptance_edge_envelope(
        backend,
        root,
        scope,
        chrono::Utc::now(),
    )
    .await
    .expect("acceptance edge envelope");
    envelope["id"] = serde_json::json!(id);
    envelope["attesting_key_id"] = serde_json::json!(attester);
    envelope["attested_key_id"] = serde_json::json!(root);
    envelope["attestation_type"] = serde_json::json!("delegates_to");
    envelope
}

pub(super) async fn dyn_seed_consent_membership_unrooted(
    backend: &dyn FederationDirectory,
    granter: &str,
    peer: &str,
) {
    let id = uuid::Uuid::new_v4().to_string();
    let envelope = serde_json::json!({
        "id": id,
        "attesting_key_id": granter,
        "attested_key_id": peer,
        "attestation_type": "scores",
        "dimension": "consent:replication:v1",
        "payload": {
            "grants": "transfer",
            "attestation_prefixes": ["trace:"],
        },
    });
    dyn_seed_raw_attestation(backend, &id, granter, peer, "scores", envelope).await;
}

pub(super) async fn dyn_register_fixture_keys(
    backend: &dyn FederationDirectory,
    keys: &[(&str, &str)],
) {
    for (k, ty) in keys {
        backend
            .put_public_key(SignedKeyRecord {
                record: fixture_key_record(k, ty),
            })
            .await
            .expect("register fixture key");
    }
}
