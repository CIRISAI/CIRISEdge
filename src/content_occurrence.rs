//! CIRISEdge#599 — provisioning the content-encryption occurrence, so a node
//! can read the group content it writes.
//!
//! # The defect this closes
//!
//! persist's community-DEK cascade wraps the content key **per identity
//! OCCURRENCE**, not per roster member
//! (`community_dek::active_member_occurrences`):
//!
//! ```text
//! for member in &community.members {
//!     let occ = list_identity_occurrences_active(&member.key_id).await?;
//!     for o in occ { out.push((o.occurrence_key_id, o.encryption_pubkeys)); }
//! }
//! ```
//!
//! and the caller partitions exactly that list into `granted` / `excluded`.
//! So a roster member with **no** active occurrence contributes no wrap
//! target and appears in NEITHER list — invisible rather than excluded.
//!
//! Nothing in edge created one. A stock node therefore sealed community
//! content with `granted: []`: written, valid, pointed at by a well-formed
//! row, and readable by **nobody — including its author**. Measured by
//! CIRISServer while validating a release candidate (CIRISServer#590), and
//! `src/bin/edge_node.rs` had the same hole, presenting a viewer key naming
//! a row nothing registered.
//!
//! The chat suite was green throughout, because its fixture provisions the
//! occurrence. That is the shape of the bug: not an untested path, a tested
//! path with a precondition production never met.
//!
//! # Two occurrence classes — and a node needs the NODE class
//!
//! CIRISPersist v44.3.0 (#848) made the distinction load-bearing:
//!
//! | class | pubkeys come from | who decrypts | door |
//! |---|---|---|---|
//! | **node** | persist's sealed content-KEM identity (`load_or_init_content_kem_identity`, minted fresh, privates sealed under the content master) | **persist**, in `read_blob_as` | [`provision_engine_occurrence`] |
//! | **device** | `SelfEncKeys` / `self_enc` HKDF from the device's own seed | **the device**, in its own custody (`kex_respond`) | [`provision_from_seed`] |
//!
//! `read_blob_as` unwraps a grant with the node's content-KEM private pair
//! and nothing else, so a node can open exactly one occurrence's wraps: the
//! one whose pubkeys ARE that identity's, keyed by the engine's derived
//! signer id. A seed-derived occurrence on a node reads `NotGranted` forever
//! — the wrap exists, the node holds no key for it. That is the trap the
//! first cut of this module walked into, and why the device-class helpers
//! below are deprecated for node use.
//!
//! The same derived id is what persist admits a `key_grant` set FROM: the
//! emitter must resolve to a roster member, and a bare derived key resolves
//! to nobody. Registering it as an occurrence of the member is what makes
//! the node's seals emit at all.
//!
//! # Nothing here is new key material
//!
//! The content-enc keypair is **HKDF-derived from the identity's existing
//! Ed25519 seed** — [`ciris_keyring::self_enc_keys::SelfEncKeys`] for a
//! sealed identity, [`ciris_crypto::self_enc`] for a raw one. Same seed ⇒
//! same keypair on every open and every restore, which is what lets a
//! restored node keep the grants already wrapped to it.
//!
//! Three properties come from upstream rather than from here, and none of
//! them is edge's to re-decide:
//!
//! - **no second key home** — nothing is stored; the seed already exists;
//! - **CC §5.6.8.8.2 C4 separation** — `self_enc` HKDFs with per-scheme
//!   `info`, so the content x25519 is not the transport x25519;
//! - **no private byte leaves custody** — the sealed path derives in-process
//!   and scrubs; only public halves are returned.
//!
//! # Which door
//!
//! | shape | door |
//! |---|---|
//! | an app AND an agent under one identity | `Engine::self_at_login` — it co-admits both occurrences and runs the self-DEK cascade to them |
//! | a headless node, for its own owner | here: one content-only occurrence |
//!
//! This module is deliberately only the second. `self_at_login` also mints a
//! partnership grant/accept and an agent delegation, which a headless mesh
//! node has no counterparty for; calling it to get an occurrence would emit
//! three attestations nobody asked for.

use ciris_persist::federation::blobs::BlobStorage;
use ciris_persist::federation::types::{EncryptionPubkeys, IdentityOccurrence};
use ciris_persist::federation::FederationDirectory;

/// What provisioning did — reported rather than returned as `()`, because
/// "already correct" and "just created" are different operational facts and
/// the third arm is a problem.
///
/// `#[non_exhaustive]` (CIRISEdge#799): a match outside this crate carries a
/// wildcard arm, so the next outcome is not a MAJOR.
#[must_use = "provisioning reports drift, which is silent if dropped"]
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Provisioned {
    /// The occurrence already existed carrying exactly these pubkeys and
    /// this `device_class`.
    AlreadyCurrent,
    /// CIRISEdge#799 — the occurrence existed with these pubkeys under
    /// ANOTHER `device_class`, and was re-issued under the one asked for:
    /// same keys, a newer `asserted_at`, the stored `valid_until` carried.
    ///
    /// The class is not cosmetic. persist derives a node's replication
    /// audience from it (S1): a server-class occurrence (`server`,
    /// `embedded`, `service`, `agent`) is sent no self/family content, so a
    /// person's phone left labelled `server` is cut off from their own
    /// files. Keys unchanged means the grants wrapped to them still open.
    Reclassed {
        /// The class the stored row carried.
        from: String,
        /// The class it carries now.
        to: String,
    },
    /// CIRISEdge#799 — the occurrence exists with these pubkeys under
    /// ANOTHER `device_class`, but it is a SIGNED row: only its signer (the
    /// owner, e.g. the `self_at_login` fold for a split node's wire key) can
    /// re-issue it. The row is left exactly as it is and the caller carries
    /// on with it; the host re-issues it through the owner's pen when that is
    /// available. Not an error: the node still provisions.
    ReclassNeedsSigner {
        /// The class the signed row carries.
        from: String,
        /// The class asked for.
        to: String,
    },
    /// The occurrence was registered now.
    Created,
    /// An occurrence exists under this key id with **different** content
    /// pubkeys.
    ///
    /// Left alone rather than overwritten. The derivation is deterministic
    /// from the identity's seed, so a mismatch means the seed changed — and
    /// overwriting would silently orphan every grant already wrapped to the
    /// old keys, turning readable content unreadable at the next rotation.
    /// An operator has to decide that.
    Drifted,
}

/// **Device class — not for a node that reads through `read_blob_as`.**
///
/// The content-enc public halves for an identity holding a **raw** Ed25519
/// seed — the software-signer shape (the mesh harness, tests, a node whose
/// seed is not sealed).
///
/// The same derivation [`SelfEncKeys::enc_pubkeys`](ciris_keyring::self_enc_keys::SelfEncKeys::enc_pubkeys)
/// performs inside custody, over the same input, so a node that later moves
/// to a sealed seed derives the identical keypair and keeps its grants.
///
/// # Errors
/// ML-KEM-768 key generation failure.
#[deprecated(
    since = "24.1.0",
    note = "device-class keys: persist's read door cannot decrypt for them (CIRISPersist#848); \
            a node reading through `read_blob_as` needs `provision_engine_occurrence`"
)]
pub fn enc_pubkeys_from_seed(ed25519_seed: &[u8; 32]) -> Result<EncryptionPubkeys, String> {
    use base64::Engine as _;
    let b64 = base64::engine::general_purpose::STANDARD;
    // Only the PUBLIC halves leave this function; the secrets are scrubbed
    // before return, matching the custody path's motion even though this
    // input was never sealed.
    let (mut x_secret, x_public) = ciris_crypto::self_enc::derive_self_enc_x25519(ed25519_seed);
    x_secret.fill(0);
    let (mut dk_seed, ek) = ciris_crypto::self_enc::derive_self_enc_mlkem768(ed25519_seed)
        .map_err(|e| format!("ml-kem-768 derive: {e}"))?;
    dk_seed.fill(0);
    Ok(EncryptionPubkeys {
        x25519_base64: b64.encode(x_public),
        ml_kem_768_base64: b64.encode(ek),
    })
}

/// CIRISEdge#799 — refuse a `device_class` outside persist's closed set
/// before anything is written or signed, naming the set.
fn check_device_class(device_class: &str) -> Result<(), String> {
    use ciris_persist::federation::types::device_class;
    if device_class::is_valid(device_class) {
        Ok(())
    } else {
        Err(format!(
            "device_class {device_class:?} is not one of persist's {:?} — refused, never \
             published (CIRISEdge#799)",
            device_class::ALL
        ))
    }
}

/// Register `occurrence_key_id` as a **content-only** occurrence of
/// `identity_key_id`, so the DEK cascade has a wrap target for that identity
/// on this node. Idempotent. **Trusted-local door: the row never leaves this
/// node.** Since persist v44.3.0/v44.4.0 (CIRISPersist#851) a NODE's own
/// occurrence must be *published* so a far peer can fold it into `key_grant`
/// admission — that is [`provision_engine_occurrence`], which calls
/// `Engine::publish_self_occurrence`. This door remains right for a
/// DEVICE-class occurrence a node holds for someone else (a phone's, an
/// agent's — the `#856` shape) and for tests that need a local-only row.
///
/// `occurrence_key_id` must already exist in `federation_keys` — an
/// occurrence is a key that acts for an identity, not a bare label, and the
/// column is a foreign key. For a node provisioning its own owner that is
/// the node's own federation key, which is registered by construction.
///
/// `transport_binding` is `None` by design: this is a DEK-cascade KEX
/// target. Before v44.4.0 the trusted-local door was the only door a node
/// could write its own occurrence through (the signature-gated door required
/// a `transport_destination`); persist §20.2 added the content-only signed
/// form, and a node's own row now goes through that gated door (published)
/// rather than this one.
///
/// CIRISEdge#799 — a row with these pubkeys under another `device_class` is
/// re-written under the asked-for class ([`Provisioned::Reclassed`]), every
/// other column carried. Only an UNSIGNED row can be: this door never
/// mutates a signed occurrence (persist's `WHERE signature IS NULL`), and
/// only its signer can re-issue one, so a signed row of another class is
/// left untouched and reported [`Provisioned::ReclassNeedsSigner`] (logged
/// once per row and class pair) — never an error, since the host provisions
/// on every self-room tick and an error there would refuse every self write.
///
/// # Errors
/// An unknown `device_class`, or a directory read or write failure.
pub async fn ensure_content_occurrence(
    directory: &dyn FederationDirectory,
    identity_key_id: &str,
    occurrence_key_id: &str,
    device_class: &str,
    enc: EncryptionPubkeys,
) -> Result<Provisioned, String> {
    check_device_class(device_class)?;
    let existing = directory
        .list_identity_occurrences_active(identity_key_id)
        .await
        .map_err(|e| format!("list occurrences for {identity_key_id}: {e}"))?;

    if let Some(found) = existing
        .iter()
        .find(|o| o.occurrence_key_id == occurrence_key_id)
    {
        if found.encryption_pubkeys.as_ref() != Some(&enc) {
            return Ok(Provisioned::Drifted);
        }
        if found.device_class == device_class {
            return Ok(Provisioned::AlreadyCurrent);
        }
        if occurrence_is_on_signed_plane(directory, identity_key_id, occurrence_key_id).await? {
            let (from, to) = (found.device_class.clone(), device_class.to_owned());
            if first_reclass_needs_signer(identity_key_id, occurrence_key_id, &from, &to) {
                tracing::warn!(
                    identity = identity_key_id,
                    occurrence = occurrence_key_id,
                    from = %from,
                    to = %to,
                    "content occurrence is SIGNED under another device_class — left as it is; \
                     only its signer (the owner) can re-issue it under the new class, so the \
                     replication audience follows the old class until then (history: CIRISEdge#799)"
                );
            }
            return Ok(Provisioned::ReclassNeedsSigner { from, to });
        }
        let from = found.device_class.clone();
        directory
            .put_identity_occurrence_local(IdentityOccurrence {
                device_class: device_class.to_owned(),
                asserted_at: ciris_persist::federation::admission::truncate_to_substrate_resolution(
                    chrono::Utc::now(),
                ),
                persist_row_hash: String::new(),
                ..found.clone()
            })
            .await
            .map_err(|e| format!("reclass content occurrence {occurrence_key_id}: {e}"))?;
        return Ok(Provisioned::Reclassed {
            from,
            to: device_class.to_owned(),
        });
    }

    directory
        .put_identity_occurrence_local(IdentityOccurrence {
            identity_key_id: identity_key_id.to_owned(),
            occurrence_key_id: occurrence_key_id.to_owned(),
            device_class: device_class.to_owned(),
            hardware_attestation: None,
            // persist v61 (CC 2.6.2 strict): an occurrence instant is `.sssZ`.
            asserted_at: ciris_persist::federation::admission::truncate_to_substrate_resolution(
                chrono::Utc::now(),
            ),
            valid_until: None,
            encryption_pubkeys: Some(enc),
            transport_binding: None,
            persist_row_hash: String::new(),
        })
        .await
        .map_err(|e| format!("register content occurrence {occurrence_key_id}: {e}"))?;
    Ok(Provisioned::Created)
}

/// [`Provisioned::ReclassNeedsSigner`] is reported on every provisioning
/// call (the host calls on every self-room tick) but logged once per
/// `(identity, occurrence, from, to)` per process.
fn first_reclass_needs_signer(identity: &str, occurrence: &str, from: &str, to: &str) -> bool {
    static SEEN: std::sync::OnceLock<std::sync::Mutex<std::collections::HashSet<String>>> =
        std::sync::OnceLock::new();
    SEEN.get_or_init(Default::default)
        .lock()
        .map_or(true, |mut seen| {
            seen.insert(format!(
                "{identity}\u{1f}{occurrence}\u{1f}{from}\u{1f}{to}"
            ))
        })
}

/// [`ensure_content_occurrence`] with the pubkeys derived from a raw seed,
/// and the outcome LOGGED rather than returned silently.
///
/// The convenience a node start-up wants: one call, and a `Drifted` outcome
/// says so at WARN instead of being a value somebody dropped.
///
/// # Errors
/// Derivation or directory failure.
#[deprecated(
    since = "24.1.0",
    note = "provisions a DEVICE-class occurrence a node cannot decrypt for (CIRISPersist#848); \
            use `provision_engine_occurrence`"
)]
#[allow(deprecated)]
pub async fn provision_from_seed(
    directory: &dyn FederationDirectory,
    identity_key_id: &str,
    occurrence_key_id: &str,
    device_class: &str,
    ed25519_seed: &[u8; 32],
) -> Result<Provisioned, String> {
    let enc = enc_pubkeys_from_seed(ed25519_seed)?;
    let out = ensure_content_occurrence(
        directory,
        identity_key_id,
        occurrence_key_id,
        device_class,
        enc,
    )
    .await?;
    match out {
        Provisioned::Created => tracing::info!(
            identity = identity_key_id,
            occurrence = occurrence_key_id,
            "content occurrence registered — this node can now be granted community \
             content keys (CIRISEdge#599)"
        ),
        Provisioned::AlreadyCurrent => tracing::debug!(
            identity = identity_key_id,
            occurrence = occurrence_key_id,
            "content occurrence already current"
        ),
        Provisioned::Reclassed { ref from, ref to } => tracing::info!(
            identity = identity_key_id,
            occurrence = occurrence_key_id,
            from = %from,
            to = %to,
            "content occurrence RECLASSED — same keys (CIRISEdge#799)"
        ),
        // Logged once by `ensure_content_occurrence` itself.
        Provisioned::ReclassNeedsSigner { .. } => {}
        Provisioned::Drifted => tracing::warn!(
            identity = identity_key_id,
            occurrence = occurrence_key_id,
            "content occurrence exists with DIFFERENT encryption pubkeys — the \
             derivation is deterministic from the identity seed, so the seed \
             changed. NOT overwritten: every grant already wrapped to the old \
             keys would be orphaned. Operator decision (history: CIRISEdge#599)"
        ),
    }
    Ok(out)
}

/// Is `(identity_key_id, occurrence_key_id)` present on the **signed**
/// occurrence plane — the one a peer replicates from?
///
/// This is the only discriminator edge has between a row published through
/// the gated door and one written through the trusted-local door: both read
/// back from `list_identity_occurrences_active` as a bare
/// [`IdentityOccurrence`] with no signature, but only a signed-put occurrence
/// has an `identity:occurrence:v1` ROW, and since persist v59.0.0 the row is
/// the only form the occurrence travels in (the framed listing is retired). A
/// node whose row is absent is invisible to every peer's `key_grant`
/// membership fold, which is CIRISPersist#851.
///
/// Reads the rows attested about the identity through persist's bounded
/// attestation query and persist's own projection of each
/// (`key_plane::occurrence_of_row`); walked to exhaustion, page by page.
///
/// # Errors
/// Directory failure.
async fn occurrence_is_on_signed_plane<B>(
    backend: &B,
    identity_key_id: &str,
    occurrence_key_id: &str,
) -> Result<bool, String>
where
    B: FederationDirectory + ?Sized,
{
    Ok(
        signed_occurrence_row(backend, identity_key_id, occurrence_key_id)
            .await?
            .is_some(),
    )
}

/// The occurrence `(identity_key_id, occurrence_key_id)`'s
/// `identity:occurrence:v1` row carries, when this node holds one (persist
/// v59.0.0: the row IS the signed occurrence on the wire).
///
/// # Errors
/// Directory failure.
pub(crate) async fn signed_occurrence_row<B>(
    backend: &B,
    identity_key_id: &str,
    occurrence_key_id: &str,
) -> Result<Option<IdentityOccurrence>, String>
where
    B: FederationDirectory + ?Sized,
{
    let rows = crate::replication::key_plane_rows::occurrence_rows_about(backend, identity_key_id)
        .await
        .map_err(|e| format!("read the occurrence rows about {identity_key_id}: {e}"))?;
    Ok(rows
        .iter()
        .filter_map(ciris_persist::federation::key_plane::occurrence_of_row)
        .map(|s| s.identity_occurrence)
        .find(|o| o.occurrence_key_id == occurrence_key_id))
}

/// **The node class.** Register this engine's own signing key as a
/// content-only occurrence of `identity_key_id`, carrying the pubkeys of the
/// node's sealed content-KEM identity — the one pair `read_blob_as` can
/// unwrap with (CIRISPersist#848).
///
/// Three things, idempotent together, and each is load-bearing:
///
/// 1. `me = engine.local_derived_key_id()` — the id persist stamps as
///    `attesting_key_id` on everything this engine emits, including the
///    `key_grant` set every encrypted seal now carries.
/// 2. `me` is registered in `federation_keys` (both pubkeys, via
///    `register_self_federation_key`) if it is not already — the occurrence
///    column is an FK, and the holding claim a seal emits points here.
/// 3. `me` becomes an occurrence of `identity_key_id` with
///    `load_or_init_content_kem_identity()`'s pubkeys. This is what makes
///    the node **both** an admissible emitter (persist resolves `me` → a
///    roster member) **and** a grant recipient it can actually decrypt for.
///
/// Returns `(me, outcome)`; `me` is the viewer key for every read on this
/// node. This is the pattern persist's own two-node witness uses
/// (`key_grant_invariants.rs`, I61).
///
/// CIRISEdge#799 — the occurrence carries `device_class`, and a stored row
/// with these keys under another class is re-published under it
/// ([`Provisioned::Reclassed`]). persist derives the replication audience
/// from the class (S1), so a node first provisioned under the wrong one
/// would otherwise keep it forever.
///
/// # Errors
/// An unknown `device_class`, the derived id could not be computed,
/// registration failed, the content-KEM identity could not be loaded or
/// minted, the occurrence could not be published, or the directory write
/// failed.
pub async fn provision_engine_occurrence<B>(
    engine: &ciris_persist::Engine,
    backend: &B,
    identity_key_id: &str,
    device_class: &str,
) -> Result<(String, Provisioned), String>
where
    B: FederationDirectory + BlobStorage,
{
    check_device_class(device_class)?;
    let me = engine
        .local_derived_key_id()
        .await
        .map_err(|e| format!("derive this engine's federation key id: {e}"))?;

    if backend
        .lookup_public_key(&me)
        .await
        .map_err(|e| format!("lookup {me}: {e}"))?
        .is_none()
    {
        // v62: the record's identity is its key; there is no caller id.
        let registered = engine
            .register_self_federation_key("node", None, None)
            .await
            .map_err(|e| format!("register {me} as this node's federation key: {e}"))?;
        if registered != me {
            return Err(format!(
                "persist registered {registered}, not this engine's derived key {me}"
            ));
        }
    }

    let kem = backend
        .load_or_init_content_kem_identity()
        .await
        .map_err(|e| format!("load or mint the content-KEM identity: {e}"))?;
    let enc = EncryptionPubkeys {
        x25519_base64: kem.x25519_pubkey_b64,
        ml_kem_768_base64: kem.ml_kem_768_pubkey_b64,
    };

    // #851 / persist v44.4.0 §20.3 — the occurrence is PUBLISHED, not written
    // through the trusted-local door. A local-door row stores its signature
    // columns NULL and only a signed put gets an `identity:occurrence:v1`
    // row (persist v59.0.0: the row is the only carriage), so the row this
    // node needs a far peer to hold —
    // the one `key_grant` admission folds the minter's membership over — had
    // no replicable form at all. `publish_self_occurrence` signs the
    // content-only envelope with this node's LocalSigner and admits it through
    // the GATED door, so it is born on the plane.
    //
    // # When this republishes, and when it deliberately does not
    //
    // The signed put is a last-signed-wins UPSERT on `(identity_key_id,
    // occurrence_key_id)`, and `publish_self_occurrence` builds its envelope
    // from scratch with `valid_until: null`. So a republish is not a no-op: it
    // overwrites whatever metadata the stored row carries. Three refusals
    // follow from that, each for a different reason:
    //
    //  * DRIFTED — different pubkeys. Never touched: a peer may already hold
    //    grants wrapped to the stored keys, and which one is authoritative is
    //    the operator's call, not ours.
    //
    // And one case that ALWAYS republishes (CIRISEdge#799): RECLASSED — the
    // same pubkeys under another `device_class`. The signed put is
    // last-signed-wins on `device_class` too (persist's upsert, `WHERE
    // excluded.asserted_at > stored`), so re-signing now is what moves the
    // row, on this node and on every peer the plane carries it to; the
    // stored `valid_until` is carried as for the heal.
    //  * ALREADY ON THE PLANE — a signed row is already replicable, so there
    //    is nothing to heal and re-signing would only bump `asserted_at` and
    //    re-advertise the row to every peer on every boot.
    //  * CARRIES AN EXPIRY — a `valid_until` is an operator-selected lifetime,
    //    and a republish that dropped it would silently extend this node's
    //    grant membership past the moment the operator chose to end it. Since
    //    persist v44.5.0 (CIRISPersist#855) the publish door takes the expiry,
    //    so the row is re-issued WITH it — the heal reaches these rows now,
    //    and the refusal this arm used to be is gone.
    //
    // What remains is the case the heal exists for: a node upgrading from
    // v24.1.0, whose local-door row is invisible to the plane. Edge cannot
    // tell a local row from a signed one by reading it (both come back as a
    // bare `IdentityOccurrence`), so the discriminator is the plane itself.
    let existing = backend
        .list_identity_occurrences_active(identity_key_id)
        .await
        .map_err(|e| format!("list occurrences for {identity_key_id}: {e}"))?
        .into_iter()
        .find(|o| o.occurrence_key_id == me);

    let outcome = match &existing {
        Some(found) if found.encryption_pubkeys.as_ref() != Some(&enc) => Provisioned::Drifted,
        Some(found) if found.device_class != device_class => Provisioned::Reclassed {
            from: found.device_class.clone(),
            to: device_class.to_owned(),
        },
        Some(_) => Provisioned::AlreadyCurrent,
        None => Provisioned::Created,
    };

    // `Some(expiry)` = publish, carrying the stored row's expiry (`None` for a
    // fresh row, or a legacy row that never had one). `None` = do not publish.
    let publish: Option<Option<chrono::DateTime<chrono::Utc>>> = match &existing {
        // Drifted: never.
        Some(found) if found.encryption_pubkeys.as_ref() != Some(&enc) => None,
        // Reclassed: always, carrying the stored expiry.
        Some(found) if found.device_class != device_class => Some(found.valid_until),
        Some(found) => {
            if occurrence_is_on_signed_plane(backend, identity_key_id, &me).await? {
                None
            } else {
                // The heal. The upsert is last-signed-wins on `valid_until` too
                // (`excluded.valid_until`), so what the row carries is what
                // must be passed — a `None` here would drop it.
                Some(found.valid_until)
            }
        }
        None => Some(None),
    };

    if let Some(valid_until) = publish {
        // v62 (CC 3.3.6): the bind needs the AUTHOR's voice too. Edge holds
        // no member signer yet (the v62 member-key swap brings it), so an
        // author other than this node comes back as a draft, not a row.
        // TODO(v62 major): hand `author_draft` to the member's signer.
        let bind = engine
            .publish_self_occurrence(identity_key_id, device_class, valid_until, None)
            .await
            .map_err(|e| {
                format!("publish this node's content-only occurrence {me} (CIRISPersist#851): {e}")
            })?;
        if !bind.landed {
            tracing::warn!(
                identity = identity_key_id,
                occurrence = %me,
                row_id = %bind.row_id,
                author_draft = bind.author_draft.is_some(),
                "occurrence bind waits for the author's voice"
            );
        }
    }
    match &outcome {
        Provisioned::Created => tracing::info!(
            identity = identity_key_id,
            occurrence = %me,
            "engine occurrence PUBLISHED — this node emits key_grant sets as a member, \
             decrypts the wraps addressed to it (CIRISPersist#848), and the row now rides \
             the signed occurrence plane so a far peer can fold it (CIRISPersist#851)"
        ),
        Provisioned::AlreadyCurrent => {
            tracing::debug!(
                identity = identity_key_id,
                occurrence = %me,
                republished = publish.is_some(),
                "engine occurrence current"
            );
        }
        Provisioned::Reclassed { from, to } => tracing::info!(
            identity = identity_key_id,
            occurrence = %me,
            from = %from,
            to = %to,
            "engine occurrence RECLASSED and republished — same keys, so every grant wrapped \
             to them still opens; the replication audience follows the new class \
             (CIRISEdge#799)"
        ),
        // Not produced here: this door re-signs the engine's own row.
        Provisioned::ReclassNeedsSigner { .. } => {}
        Provisioned::Drifted => tracing::warn!(
            identity = identity_key_id,
            occurrence = %me,
            "engine occurrence exists with DIFFERENT pubkeys than this node's content-KEM \
             identity — reads for it will be NotGranted. NOT overwritten: an operator decides \
             (history: CIRISPersist#848)"
        ),
    }
    Ok((me, outcome))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blob_swarm::chunk_grants_779_tests::{device, federate, Ident, Node};
    use ciris_persist::federation::types::device_class;

    /// This node's own row: the active occurrence, and the signed one a peer
    /// replicates (`None` when it is not on the plane).
    async fn rows(
        node: &Node,
        identity: &str,
        occurrence: &str,
    ) -> (Option<IdentityOccurrence>, Option<IdentityOccurrence>) {
        let active = node
            .dir
            .list_identity_occurrences_active(identity)
            .await
            .expect("list")
            .into_iter()
            .find(|o| o.occurrence_key_id == occurrence);
        let signed = signed_occurrence_row(&*node.dir, identity, occurrence)
            .await
            .expect("plane");
        (active, signed)
    }

    fn pubkeys(fill: u8) -> EncryptionPubkeys {
        use base64::Engine as _;
        let b64 = base64::engine::general_purpose::STANDARD;
        EncryptionPubkeys {
            x25519_base64: b64.encode([fill; 32]),
            ml_kem_768_base64: b64.encode([fill; 1184]),
        }
    }

    /// **CIRISEdge#799 — a node provisioned `server` and reprovisioned
    /// `phone` is reclassed, on its own plane and on a peer's; a second call
    /// is current and re-signs nothing.**
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_server_occurrence_reprovisioned_as_a_phone_is_reclassed_799() {
        let alice = Ident::new("alice-fed", 0x11);
        let phone = Ident::new("alice-phone", 0x33);
        let laptop = Ident::new("alice-laptop", 0x44);
        // Both provisioned `server` by the harness, as the field did.
        let node = device(
            &[&alice, &phone],
            &alice,
            &phone,
            None,
            device_class::SERVER,
        )
        .await;
        let peer = device(
            &[&alice, &laptop],
            &alice,
            &laptop,
            None,
            device_class::SERVER,
        )
        .await;
        federate(&node, &peer).await;
        let (_, before) = rows(&node, &alice.key_id, &node.me).await;
        let before = before.expect("published on the plane");
        assert_eq!(before.device_class, device_class::SERVER);

        let (me, outcome) = provision_engine_occurrence(
            node.store.engine(),
            &*node.dir,
            &alice.key_id,
            device_class::PHONE,
        )
        .await
        .expect("reprovision");
        assert_eq!(me, node.me);
        assert_eq!(
            outcome,
            Provisioned::Reclassed {
                from: device_class::SERVER.to_owned(),
                to: device_class::PHONE.to_owned(),
            }
        );
        let (active, signed) = rows(&node, &alice.key_id, &node.me).await;
        let signed = signed.expect("still on the plane");
        assert_eq!(active.expect("active").device_class, device_class::PHONE);
        assert_eq!(
            signed.device_class,
            device_class::PHONE,
            "re-signed as a phone"
        );
        assert_eq!(
            signed.encryption_pubkeys, before.encryption_pubkeys,
            "same keys: every grant wrapped to them still opens"
        );
        assert!(signed.asserted_at > before.asserted_at, "a newer signature");

        // The peer takes the newer signed row: last-signed-wins on the class.
        federate(&node, &peer).await;
        let (on_peer, _) = rows(&peer, &alice.key_id, &node.me).await;
        assert_eq!(
            on_peer.expect("the peer holds it").device_class,
            device_class::PHONE
        );

        // Idempotent: nothing to change, nothing re-signed.
        let (_, again) = provision_engine_occurrence(
            node.store.engine(),
            &*node.dir,
            &alice.key_id,
            device_class::PHONE,
        )
        .await
        .expect("again");
        assert_eq!(again, Provisioned::AlreadyCurrent);
        let (_, after) = rows(&node, &alice.key_id, &node.me).await;
        assert_eq!(
            after.expect("plane").asserted_at,
            signed.asserted_at,
            "no asserted_at churn"
        );
    }

    /// **CIRISEdge#799 — an operator's expiry survives the reclass.**
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_reclass_carries_the_stored_expiry_799() {
        let alice = Ident::new("alice-fed", 0x11);
        let phone = Ident::new("alice-phone", 0x33);
        let node = device(
            &[&alice, &phone],
            &alice,
            &phone,
            None,
            device_class::SERVER,
        )
        .await;
        let expiry = chrono::Utc::now() + chrono::Duration::days(30);
        let expiry = chrono::DateTime::from_timestamp(expiry.timestamp(), 0).expect("ts");
        node.store
            .engine()
            .publish_self_occurrence(&alice.key_id, device_class::SERVER, Some(expiry), None)
            .await
            .expect("an operator sets an expiry");
        let (_, outcome) = provision_engine_occurrence(
            node.store.engine(),
            &*node.dir,
            &alice.key_id,
            device_class::LAPTOP,
        )
        .await
        .expect("reprovision");
        assert!(
            matches!(outcome, Provisioned::Reclassed { .. }),
            "{outcome:?}"
        );
        let (active, signed) = rows(&node, &alice.key_id, &node.me).await;
        assert_eq!(active.expect("active").valid_until, Some(expiry));
        let signed = signed.expect("plane");
        assert_eq!(signed.device_class, device_class::LAPTOP);
        assert_eq!(signed.valid_until, Some(expiry), "the expiry is carried");
    }

    /// **CIRISEdge#799 — the local door: same keys under another class is
    /// reclassed; other keys are Drifted and untouched; a signed row is
    /// refused by name; an unknown class is refused at both doors before
    /// anything is written.**
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::too_many_lines)] // one door, four outcomes, each asserted on the row
    async fn the_local_door_reclasses_and_never_touches_drift_799() {
        let alice = Ident::new("alice-fed", 0x11);
        let phone = Ident::new("alice-phone", 0x33);
        let node = device(
            &[&alice, &phone],
            &alice,
            &phone,
            None,
            device_class::SERVER,
        )
        .await;
        // A device-class row this node holds for someone else: the
        // phone's own key, unsigned (local door).
        let other = phone.key_id.clone();
        let keys = pubkeys(7);
        assert_eq!(
            ensure_content_occurrence(
                &*node.dir,
                &alice.key_id,
                &other,
                device_class::SERVER,
                keys.clone()
            )
            .await
            .expect("create"),
            Provisioned::Created
        );
        // Other keys: Drifted, the row as it was.
        assert_eq!(
            ensure_content_occurrence(
                &*node.dir,
                &alice.key_id,
                &other,
                device_class::PHONE,
                pubkeys(9)
            )
            .await
            .expect("drift"),
            Provisioned::Drifted
        );
        let (row, _) = rows(&node, &alice.key_id, &other).await;
        let row = row.expect("held");
        assert_eq!(
            (row.device_class.as_str(), row.encryption_pubkeys.as_ref()),
            (device_class::SERVER, Some(&keys)),
            "drift is never written"
        );
        // Same keys, another class: reclassed.
        assert_eq!(
            ensure_content_occurrence(
                &*node.dir,
                &alice.key_id,
                &other,
                device_class::PHONE,
                keys.clone()
            )
            .await
            .expect("reclass"),
            Provisioned::Reclassed {
                from: device_class::SERVER.to_owned(),
                to: device_class::PHONE.to_owned(),
            }
        );
        let (row, _) = rows(&node, &alice.key_id, &other).await;
        assert_eq!(row.expect("held").device_class, device_class::PHONE);
        assert_eq!(
            ensure_content_occurrence(&*node.dir, &alice.key_id, &other, device_class::PHONE, keys)
                .await
                .expect("again"),
            Provisioned::AlreadyCurrent
        );

        // This node's own row is SIGNED: the local door leaves it to its
        // signer, reports it, and the caller carries on with the row.
        let kem = node
            .dir
            .load_or_init_content_kem_identity()
            .await
            .expect("kem");
        let own = EncryptionPubkeys {
            x25519_base64: kem.x25519_pubkey_b64,
            ml_kem_768_base64: kem.ml_kem_768_pubkey_b64,
        };
        let (before, signed_before) = rows(&node, &alice.key_id, &node.me).await;
        assert_eq!(
            ensure_content_occurrence(
                &*node.dir,
                &alice.key_id,
                &node.me,
                device_class::PHONE,
                own,
            )
            .await
            .expect("a signed row of another class is not an error"),
            Provisioned::ReclassNeedsSigner {
                from: device_class::SERVER.to_owned(),
                to: device_class::PHONE.to_owned(),
            }
        );
        let (after, signed_after) = rows(&node, &alice.key_id, &node.me).await;
        assert_eq!(
            (after, signed_after),
            (before, signed_before),
            "the signed row is untouched: only its signer re-issues it"
        );

        // An unknown class: refused at both doors, nothing written.
        for bad in ["toaster", "Phone", ""] {
            assert!(
                ensure_content_occurrence(&*node.dir, &alice.key_id, &other, bad, pubkeys(7))
                    .await
                    .is_err_and(|e| e.contains("not one of"))
            );
            assert!(provision_engine_occurrence(
                node.store.engine(),
                &*node.dir,
                &alice.key_id,
                bad
            )
            .await
            .is_err_and(|e| e.contains("not one of")));
        }
        let (own_row, _) = rows(&node, &alice.key_id, &node.me).await;
        assert_eq!(
            own_row.expect("held").device_class,
            device_class::SERVER,
            "nothing published"
        );
    }
}
