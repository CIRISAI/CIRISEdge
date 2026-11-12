//! A room call's media keys — CIRISEdge#805 item 5 (`FSD/AV_CALL_API.md` §3.2).
//!
//! A call's MLS group IS its room's ([`CohortGroup`]): a room call never
//! mints a group of its own (the per-stream `AvSession` group is the
//! pre-item-5 shape). Each publisher's stream gets its OWN epoch DEK, derived
//! from the room's exporter at the room's current epoch:
//!
//! ```text
//! seed = MLS-Exporter(L, context = ∅, 32)                           (the room group)
//! dek  = HKDF-SHA256(ikm = seed, salt = ∅, info = L ‖ stream_id_utf8 ‖ u64_be(epoch))
//! ```
//!
//! `L` is [`STREAM_DEK_LABEL`]; `stream_id_utf8` is the stream label
//! (`realtime_av::stream_label`: `av-` + the lowercase hex of the 32-byte id,
//! the one spelling persist and the STREAM nonce use too). No length
//! prefixes: the fixed label, the fixed 67-byte stream label and the
//! fixed 8-byte epoch parse unambiguously.
//!
//! **Normative: CC 5.1 (rc8, CIRISConstitution#169).** One DEK per
//! `(stream_id, epoch)`: a `key_grant:stream:v1` wraps this per-stream DEK and
//! opens that one stream only; the exporter secret is never wrapped. KATs come
//! from CIRISVerify#308.
//!
//! TODO(CIRISVerify#308): when verify lands its `stream_dek` fn and vectors,
//! call it here instead of this derivation and run its KATs.
//!
//! **Why the bind is a KDF step, not the exporter context:** the room group
//! exports with an EMPTY context, deliberately and per verify (a context edge
//! chose for itself would make edge derive different bytes from every other
//! implementation).
//!
//! **No call id in the key:** the CC has no call object, and the MLS group
//! already binds the community. A call's id (`CallId`) is a signalling and API
//! handle only, never key input.
//!
//! **The current epoch only:** an MLS exporter exports the group's CURRENT
//! epoch. A DEK for any other epoch is refused ([`StreamKeyError::EpochNotCurrent`]),
//! never derived from the wrong secret.

pub use crate::mls::cohort_group::STREAM_DEK_LABEL;
use crate::mls::{CohortGroup, CohortGroupError};
use crate::transport::realtime_av::{stream_label, Epoch, EpochDek, StreamId};

/// A call's handle: `SHA-256("ciris-edge:call:v1" ‖ utf8(community_key_id))` of
/// the room the call lives in (FSD/AV_CALL_API.md §3.1; the CC has no call
/// row). A signalling and API handle, NEVER key input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CallId(pub [u8; 32]);

/// v45.1 — 64 lowercase hex, the call row's `call_id` spelling
/// (`av_call::call_id_hex`).
impl std::fmt::Display for CallId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&hex::encode(self.0))
    }
}

/// v45.1 — exactly 64 lowercase hex digits.
impl std::str::FromStr for CallId {
    type Err = crate::transport::realtime_av::IdParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        crate::transport::realtime_av::parse_lower_hex32(s)
            .map(Self)
            .ok_or(crate::transport::realtime_av::IdParseError {
                what: "call id",
                expected: "64 lowercase hex digits",
            })
    }
}

/// v45.1 — as its [`Display`](std::fmt::Display) string.
impl serde::Serialize for CallId {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(self.0))
    }
}

/// Why a stream DEK was not derived.
#[derive(Debug, thiserror::Error)]
pub enum StreamKeyError {
    /// The room group moved past (or has not reached) the epoch asked for; an
    /// MLS exporter exports only the current epoch.
    #[error("stream DEK asked for room epoch {asked}, the room group is at {current}")]
    EpochNotCurrent { asked: u64, current: u64 },
    /// The room group's exporter failed.
    #[error("room group: {0}")]
    Room(#[from] CohortGroupError),
    /// The HKDF step failed.
    #[error("stream DEK derivation: {0:?}")]
    Kdf(ciris_crypto::CryptoError),
}

/// The HKDF info prefix of a room call's destination secret (44.1).
pub const CALL_DESTINATION_INFO: &[u8] = b"ciris-edge:call-destination:v1";

/// **A room call's destination secret** (44.1): the room's destination-plane
/// secret `S_dest` (CC 5.4.6, exported under `DESTINATION_EXPORTER_LABEL`)
/// expanded for the call:
///
/// ```text
/// S_call = HKDF-SHA256(ikm = S_dest, salt = ∅, info = "ciris-edge:call-destination:v1" ‖ utf8(call_group_id))
/// ```
///
/// A call's addresses are derived from `S_call`, never from `S_dest` itself:
/// a call addresses the same members at the same epoch as its room, so under
/// the room's own secret every call address WAS the room's address for that
/// member, and a node holding both in one table refused the call as an
/// address collision (and an arrival could not say which group it was for).
/// The info binds the call's group id (`av-stream:` ‖ hex(call id)), so a call
/// is separated from its room and from every other call. No new MLS exporter
/// label: the room's destination secret is the one addressing input, as for
/// every derived address.
///
/// # Errors
/// The HKDF step failed.
pub fn call_destination_secret(
    room_destination_secret: &[u8; 32],
    call_group_id: &str,
) -> Result<[u8; 32], ciris_crypto::CryptoError> {
    let mut info = Vec::with_capacity(CALL_DESTINATION_INFO.len() + call_group_id.len());
    info.extend_from_slice(CALL_DESTINATION_INFO);
    info.extend_from_slice(call_group_id.as_bytes());
    let okm = ciris_crypto::kdf::hkdf_sha256(room_destination_secret, &[], &info, 32)?;
    let mut out = [0u8; 32];
    out.copy_from_slice(&okm);
    Ok(out)
}

/// The HKDF info of `stream_id`'s DEK at `epoch`: `L ‖ stream_id_utf8 ‖
/// u64_be(epoch)`.
#[must_use]
pub fn stream_dek_info(stream_id: StreamId, epoch: Epoch) -> Vec<u8> {
    let label = stream_label(stream_id);
    let mut info = Vec::with_capacity(STREAM_DEK_LABEL.len() + label.len() + 8);
    info.extend_from_slice(STREAM_DEK_LABEL.as_bytes());
    info.extend_from_slice(label.as_bytes());
    info.extend_from_slice(&epoch.0.to_be_bytes());
    info
}

/// The epoch DEK of `stream_id` at the room's CURRENT epoch `epoch`
/// (FSD/AV_CALL_API.md §3.2). Members of the room derive the same DEK without
/// exchanging anything; anyone outside the room's MLS group cannot.
///
/// # Errors
/// [`StreamKeyError::EpochNotCurrent`] when `epoch` is not the room group's
/// current epoch; [`StreamKeyError::Room`] / [`StreamKeyError::Kdf`] on a
/// failed export or derivation.
pub async fn stream_epoch_dek(
    room_group: &CohortGroup,
    stream_id: StreamId,
    epoch: Epoch,
) -> Result<EpochDek, StreamKeyError> {
    let (current, seed) = room_group.stream_key_seed().await?;
    if current != epoch.0 {
        return Err(StreamKeyError::EpochNotCurrent {
            asked: epoch.0,
            current,
        });
    }
    dek_from_seed(&seed, stream_id, epoch)
}

/// v45.1 R9 — the epoch DEK a RECEIVER opens `stream_id`'s chunks under at
/// `epoch`: the room's current epoch, or the one the room group advanced
/// FROM at its last merge, while this node was a member of it (chunks in
/// flight across a roll). `Ok(None)` for any other epoch.
///
/// # Errors
/// [`StreamKeyError::Room`] / [`StreamKeyError::Kdf`] on a failed export
/// or derivation.
pub async fn received_epoch_dek(
    room_group: &CohortGroup,
    stream_id: StreamId,
    epoch: Epoch,
    kept_for: std::time::Duration,
) -> Result<Option<EpochDek>, StreamKeyError> {
    match room_group.stream_key_seed_at(epoch.0, kept_for).await? {
        Some(seed) => dek_from_seed(&seed, stream_id, epoch).map(Some),
        None => Ok(None),
    }
}

fn dek_from_seed(
    seed: &crate::mls::cohort_group::CohortSecret,
    stream_id: StreamId,
    epoch: Epoch,
) -> Result<EpochDek, StreamKeyError> {
    let okm = ciris_crypto::kdf::hkdf_sha256(
        seed.as_bytes(),
        &[],
        &stream_dek_info(stream_id, epoch),
        32,
    )
    .map_err(StreamKeyError::Kdf)?;
    let mut dek = [0u8; 32];
    dek.copy_from_slice(&okm);
    Ok(EpochDek::from_bytes(dek))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use ciris_persist::encrypted_kv::XChaChaKvStore;

    use super::*;
    use crate::mls::cohort_group::mint_cohort_key_material;
    use crate::mls::ScopeStateProvider;

    const STREAM_A: StreamId = StreamId([0xA1; 32]);
    const STREAM_B: StreamId = StreamId([0xB2; 32]);
    const KEPT: std::time::Duration = std::time::Duration::from_secs(60);

    fn store() -> ScopeStateProvider {
        ScopeStateProvider::new(Arc::new(
            XChaChaKvStore::open_in_memory(b"av-call-key-test").unwrap(),
        ))
    }

    /// A room founded by `node-a` with `node-b` joined from the Welcome: two
    /// members on two stores, the deployment shape.
    async fn room(community: &str) -> (CohortGroup, CohortGroup) {
        let a = CohortGroup::create(store(), community, "node-a", 16)
            .await
            .unwrap();
        let (material, kp) = mint_cohort_key_material("node-b").unwrap();
        let add = a.add_member("node-b", kp).await.unwrap();
        let b = CohortGroup::join(
            store(),
            community,
            material,
            add.welcome().expect("an Add produces a Welcome"),
            16,
        )
        .await
        .unwrap();
        (a, b)
    }

    async fn dek(g: &CohortGroup, stream: StreamId) -> [u8; 32] {
        let epoch = Epoch(g.epoch().await);
        *stream_epoch_dek(g, stream, epoch)
            .await
            .expect("dek")
            .as_bytes()
    }

    /// The info layout is `L ‖ stream_id_utf8 ‖ u64_be(epoch)`, no length
    /// prefixes, with `L` the ruled `"ciris-stream-dek/v1"`; the stream part is
    /// the stream label, `av-` + 64 lowercase hex.
    #[test]
    fn the_info_layout_is_pinned() {
        let info = stream_dek_info(STREAM_A, Epoch(0x0102_0304_0506_0708));
        let l = STREAM_DEK_LABEL.as_bytes();
        assert_eq!(l, b"ciris-stream-dek/v1", "the label CC 5.1 (rc8) rules");
        assert_eq!(info.len(), l.len() + 3 + 64 + 8);
        assert_eq!(&info[..l.len()], l);
        assert_eq!(&info[l.len()..l.len() + 3], b"av-");
        assert_eq!(&info[l.len() + 3..l.len() + 67], "a1".repeat(32).as_bytes());
        assert_eq!(&info[l.len() + 67..], &[1, 2, 3, 4, 5, 6, 7, 8]);
    }

    /// Two members of the room derive the same DEK for a stream without
    /// exchanging it; a member of ANOTHER room derives a different one.
    #[tokio::test]
    async fn room_members_agree_and_outsiders_do_not() {
        let (a, b) = room("room-call-1").await;
        assert_eq!(dek(&a, STREAM_A).await, dek(&b, STREAM_A).await);
        let (other, _) = room("room-call-2").await;
        assert_ne!(dek(&a, STREAM_A).await, dek(&other, STREAM_A).await);
    }

    /// One DEK per stream: a key grant for one publisher's stream opens no
    /// other stream (CC 5.1, rc8, CIRISConstitution#169).
    #[tokio::test]
    async fn the_dek_is_per_stream() {
        let (a, _) = room("room-call-3").await;
        assert_ne!(dek(&a, STREAM_A).await, dek(&a, STREAM_B).await);
    }

    /// R9 — a receiver still derives the epoch its room just rolled FROM
    /// (the seed was kept at the merge), and the same DEK the publisher
    /// used there; never an older one, never one from before it joined.
    #[tokio::test]
    async fn a_receiver_derives_the_epoch_it_just_left_and_no_older() {
        let (a, b) = room("room-call-r9").await;
        let e0 = Epoch(a.epoch().await);
        let at_e0 = dek(&a, STREAM_A).await;
        // b joined at e0 (its Welcome): it never held e0 - 1.
        assert!(received_epoch_dek(&b, STREAM_A, Epoch(e0.0 - 1), KEPT)
            .await
            .unwrap()
            .is_none());
        // a's rotate is b's remote commit: both roll to e0 + 1.
        let c = a.rotate().await.unwrap();
        let _ = b.apply_remote_commit(c.commit()).await.unwrap();
        assert_eq!(b.epoch().await, e0.0 + 1);
        for g in [&a, &b] {
            let kept = received_epoch_dek(g, STREAM_A, e0, KEPT)
                .await
                .unwrap()
                .expect("the epoch just left");
            assert_eq!(*kept.as_bytes(), at_e0, "the publisher's DEK at e0");
            // A stream never seen at e0 derives too: the seed, not a cache.
            assert!(received_epoch_dek(g, STREAM_B, e0, KEPT)
                .await
                .unwrap()
                .is_some());
        }
        // One more roll: e0 is two back, gone.
        let c = a.rotate().await.unwrap();
        let _ = b.apply_remote_commit(c.commit()).await.unwrap();
        for g in [&a, &b] {
            assert!(received_epoch_dek(g, STREAM_A, e0, KEPT)
                .await
                .unwrap()
                .is_none());
            assert!(received_epoch_dek(g, STREAM_A, Epoch(e0.0 + 1), KEPT)
                .await
                .unwrap()
                .is_some());
        }
        // The publisher's path is unchanged: current epoch only.
        assert!(stream_epoch_dek(&a, STREAM_A, Epoch(e0.0 + 1))
            .await
            .is_err());
    }

    /// R9 a / R14 — the epoch just left is kept for `kept_for` after the
    /// move and not one moment longer (both sides of the bound), and a
    /// member the commit removed keeps nothing from it (R9 c).
    #[tokio::test]
    async fn the_epoch_just_left_is_kept_for_its_bound_and_never_by_the_removed() {
        let (a, b) = room("room-call-r9-bound").await;
        let e0 = Epoch(a.epoch().await);
        let c = a.rotate().await.unwrap();
        let _ = b.apply_remote_commit(c.commit()).await.unwrap();
        let bound = std::time::Duration::from_millis(200);
        // Inside the bound: kept.
        assert!(received_epoch_dek(&b, STREAM_A, e0, bound)
            .await
            .unwrap()
            .is_some());
        tokio::time::sleep(bound + std::time::Duration::from_millis(50)).await;
        // Past it: gone, and gone for good (a longer bound asked later does
        // not bring it back).
        assert!(received_epoch_dek(&b, STREAM_A, e0, bound)
            .await
            .unwrap()
            .is_none());
        assert!(received_epoch_dek(&b, STREAM_A, e0, KEPT)
            .await
            .unwrap()
            .is_none());
        // The removed member captures nothing from its removal.
        let e1 = Epoch(a.epoch().await);
        let rm = a.remove_member("node-b").await.unwrap();
        let _ = b.apply_remote_commit(rm.commit()).await;
        assert!(received_epoch_dek(&b, STREAM_A, e1, KEPT)
            .await
            .map(|d| d.is_none())
            .unwrap_or(true));
    }

    /// A room commit rolls the key, and the old epoch's key is no longer
    /// derivable (the exporter exports the current epoch only).
    #[tokio::test]
    async fn a_room_commit_rolls_the_key_and_the_old_epoch_is_refused() {
        let (a, _) = room("room-call-4").await;
        let e0 = Epoch(a.epoch().await);
        let before = *stream_epoch_dek(&a, STREAM_A, e0).await.unwrap().as_bytes();
        let _ = a.rotate().await.unwrap();
        let e1 = Epoch(a.epoch().await);
        assert_ne!(
            before,
            *stream_epoch_dek(&a, STREAM_A, e1).await.unwrap().as_bytes()
        );
        assert!(matches!(
            stream_epoch_dek(&a, STREAM_A, e0).await,
            Err(StreamKeyError::EpochNotCurrent { asked, current }) if asked == e0.0 && current == e1.0
        ));
    }

    /// The stream key is label-separated from the room's scope-privacy secrets
    /// and from the retired per-stream A/V label.
    #[tokio::test]
    async fn the_stream_key_is_separated_from_the_rooms_other_secrets() {
        assert_ne!(
            STREAM_DEK_LABEL,
            crate::scope_privacy::RECORD_EXPORTER_LABEL
        );
        assert_ne!(
            STREAM_DEK_LABEL,
            crate::scope_privacy::DESTINATION_EXPORTER_LABEL
        );
        assert_ne!(STREAM_DEK_LABEL, "ciris-realtime-av-epoch-dek-seed-v1");
        let (a, _) = room("room-call-5").await;
        let (_, seed) = a.stream_key_seed().await.unwrap();
        assert_ne!(seed.as_bytes(), a.record_secret().await.unwrap().as_bytes());
        assert_ne!(
            seed.as_bytes(),
            a.destination_secret().await.unwrap().as_bytes()
        );
        assert_ne!(
            &dek(&a, STREAM_A).await,
            seed.as_bytes(),
            "the DEK is not the raw seed"
        );
    }
}
