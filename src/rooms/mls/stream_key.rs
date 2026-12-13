//! The DEK of one stream at one epoch of a call group (CC 5.1, rc8; CC 5.3.3).
//!
//! ```text
//! DEK = HKDF-SHA256( ikm  = MLS-Exporter("ciris-stream-dek/v1", "", 32),
//!                    salt = "",
//!                    info = "ciris-stream-dek/v1" ‖ utf8(stream_id) ‖ epoch_be8 )
//! ```
//!
//! `stream_id` is `av-` and the 64 lowercase hex of the stream's 32 bytes: 67
//! bytes. The HKDF is Verify's ([`ciris_crypto::stream_dek::stream_dek`]), run
//! over the exporter seed this group yields; the exporter label is Verify's
//! [`STREAM_DEK_LABEL`] too, so no second owner of the label exists in edge.

use ciris_crypto::stream_dek::{stream_dek as derive, StreamDekError, STREAM_DEK_LEN};
use zeroize::Zeroizing;

use super::group::{CallSeed, RoomGroup, RoomGroupError};
use crate::call::types::{stream_label, StreamId};

pub use ciris_crypto::stream_dek::STREAM_DEK_LABEL;

/// A stream's DEK: 32 bytes, zeroized on drop.
pub type StreamDek = Zeroizing<[u8; STREAM_DEK_LEN]>;

/// The DEK of `stream` at the group's current epoch, with that epoch.
///
/// The standing gate, the exporter read and the epoch come under one lock of
/// the group ([`RoomGroup::call_epoch`]), so the epoch returned is the one the
/// seed is of and the one the gate was read at.
///
/// # Errors
/// [`RoomGroupError::ExportFailed`] where the exporter cannot be read, or where
/// the stream's id is not an `av-` stream id (it always is, for a [`StreamId`]).
pub async fn stream_dek(
    group: &RoomGroup,
    stream: StreamId,
) -> Result<Option<(u64, StreamDek)>, RoomGroupError> {
    let CallSeed::Open(at) = group.call_epoch().await? else {
        return Ok(None);
    };
    let dek = dek_of(at.seed.as_bytes(), stream, at.epoch)
        .map_err(|e| RoomGroupError::ExportFailed(format!("stream DEK: {e}")))?;
    Ok(Some((at.epoch, dek)))
}

/// The DEK from a seed already read: the pure half of [`stream_dek`].
///
/// # Errors
/// [`StreamDekError::MalformedStreamId`], which a [`StreamId`] never gives.
pub fn dek_of(
    seed: &[u8; STREAM_DEK_LEN],
    stream: StreamId,
    epoch: u64,
) -> Result<StreamDek, StreamDekError> {
    derive(seed, &stream_label(stream), epoch)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::call::types::CallId;
    use crate::rooms::mls::group::RoomGroup;
    use crate::rooms::mls::ids::GroupRef;
    use crate::rooms::mls::state::RoomState;
    use crate::rooms::mls::test_support::{leaf, room_ref, t_mint, TestDoor};

    const FILE: &str = include_str!("vectors/stream_dek_vectors.json");

    fn h32(s: &str) -> [u8; 32] {
        hex::decode(s).unwrap().try_into().unwrap()
    }

    #[test]
    fn the_stream_dek_matches_the_published_known_answers() {
        let d: serde_json::Value = serde_json::from_str(FILE).unwrap();
        assert_eq!(d["label"], STREAM_DEK_LABEL);
        let cases = d["valid"].as_array().unwrap();
        assert!(cases.len() >= 4);
        for c in cases {
            let id = c["id"].as_str().unwrap();
            let sid = c["stream_id"].as_str().unwrap();
            let stream = StreamId(h32(sid.strip_prefix("av-").unwrap()));
            assert_eq!(stream_label(stream), sid, "{id}");
            let dek = dek_of(
                &h32(c["exporter_secret_hex"].as_str().unwrap()),
                stream,
                c["epoch"].as_u64().unwrap(),
            )
            .unwrap();
            assert_eq!(hex::encode(*dek), c["dek_hex"].as_str().unwrap(), "{id}");
        }
    }

    async fn call_pair() -> (RoomGroup, RoomGroup) {
        let room = room_ref("call-dek");
        let gref = GroupRef::Call {
            room,
            call: CallId([7; 32]),
        };
        let door = TestDoor::new("call-dek");
        let (signer, p) = leaf("node-a");
        let a = RoomGroup::create(
            RoomState::in_memory_for_tests(),
            &gref,
            door.clone(),
            &p,
            signer,
            8,
        )
        .await
        .unwrap();
        let (material, kp) = t_mint("node-b").unwrap();
        let add = a.add_member("node-b", kp).await.unwrap();
        let b = RoomGroup::join(
            RoomState::in_memory_for_tests(),
            &gref,
            door,
            material,
            add.welcome().unwrap(),
            8,
        )
        .await
        .unwrap();
        (a, b)
    }

    #[tokio::test]
    async fn two_members_of_a_call_group_derive_one_dek_per_stream_and_epoch() {
        let (a, b) = call_pair().await;
        let s = StreamId([0x11; 32]);
        let (ea, da) = stream_dek(&a, s).await.unwrap().unwrap();
        let (eb, db) = stream_dek(&b, s).await.unwrap().unwrap();
        assert_eq!(ea, eb);
        assert_eq!(*da, *db);
    }

    #[tokio::test]
    async fn the_dek_changes_with_the_epoch_and_the_stream() {
        let (a, _b) = call_pair().await;
        let (s1, s2) = (StreamId([0x11; 32]), StreamId([0x22; 32]));
        let (e0, d0) = stream_dek(&a, s1).await.unwrap().unwrap();
        let (_, other_stream) = stream_dek(&a, s2).await.unwrap().unwrap();
        assert_ne!(*d0, *other_stream);
        let _ = a.rotate().await.unwrap();
        let (e1, d1) = stream_dek(&a, s1).await.unwrap().unwrap();
        assert_eq!(e1, e0 + 1);
        assert_ne!(*d0, *d1);
    }
}
