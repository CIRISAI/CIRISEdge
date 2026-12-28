//! The keys of a call's streams, by epoch.
//!
//! A stream's key is Verify's derivation ([`ciris_crypto::stream_dek`]) from the
//! exporter of the call's MLS group at one epoch:
//!
//! ```text
//! DEK = HKDF-SHA256( ikm  = MLS-Exporter("ciris-stream-dek/v1", "", 32),
//!                    info = "ciris-stream-dek/v1" || utf8(stream_id) || epoch_be8 )
//! ```
//!
//! Every member of the group derives the same key for a stream and an epoch, on
//! its own: nothing is granted and nothing about a key crosses the wire. The call
//! sees only [`CallKeys`], one synchronous local read that never waits.
//!
//! **A missing key is a wait, not a refusal.** A chunk of an epoch this node
//! holds no key of (`call_key_not_held`) is dropped and counted: the Commit has
//! not arrived, or the epoch's branch does not stand yet. The stream's later
//! chunks open once it does. Nothing is blamed on the sender.
//!
//! **A counter never starts again under one key.** The stream id is made from a
//! nonce drawn at each publish, so a publish after a restart has another key; and
//! a call moves its own streams only to a higher epoch.

use ciris_crypto::stream_dek::stream_dek;
use thiserror::Error;
use tokio::sync::watch;

use super::group::CallGroupView;
pub use super::inner::StreamDek;
use super::inner::{open_inner, Opened, SealError};
use super::types::{stream_label, StreamId};

/// The call's keys as the call reads them.
pub trait CallKeys: Send + Sync + 'static {
    /// The key of `stream` at `epoch`. Synchronous and local. `None` when this
    /// node holds no key of that epoch, or the epoch's branch does not stand.
    fn stream_dek(&self, epoch: u64, stream: &StreamId) -> Option<StreamDek>;
}

/// [`CallKeys`] from the call group's view: the last two epochs that stand.
#[derive(Clone, Debug)]
pub struct GroupKeys(pub watch::Receiver<CallGroupView>);

impl CallKeys for GroupKeys {
    fn stream_dek(&self, epoch: u64, stream: &StreamId) -> Option<StreamDek> {
        let v = self.0.borrow();
        let seed = v.seeds.iter().find(|s| s.epoch == epoch)?;
        derive(&seed.seed, epoch, stream)
    }
}

fn derive(
    seed: &[u8; ciris_crypto::stream_dek::STREAM_DEK_LEN],
    epoch: u64,
    stream: &StreamId,
) -> Option<StreamDek> {
    let dek = stream_dek(seed, &stream_label(*stream), epoch).ok()?;
    Some(StreamDek::new(*dek))
}

/// Why a chunk could not be opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum KeyError {
    /// The key of the chunk's epoch is not held. A wait, not a refusal.
    #[error("the key of the chunk's epoch is not held")]
    EpochNotHeld,
    /// The key is held and the chunk did not open under it.
    #[error("chunk does not open: {0}")]
    Seal(SealError),
}

impl KeyError {
    /// A stable lowercase token for telemetry.
    pub const fn token(&self) -> &'static str {
        match self {
            KeyError::EpochNotHeld => "call_key_not_held",
            KeyError::Seal(e) => e.token(),
        }
    }
}

/// Open chunk `seq` of `epoch` of `stream`. The key is held or it is not: there
/// is nothing to try.
pub fn open_chunk(
    keys: &dyn CallKeys,
    stream: StreamId,
    epoch: u64,
    seq: u64,
    ciphertext: &[u8],
) -> Result<Opened, KeyError> {
    let dek = keys
        .stream_dek(epoch, &stream)
        .ok_or(KeyError::EpochNotHeld)?;
    open_inner(&dek, stream, epoch, seq, ciphertext).map_err(KeyError::Seal)
}

/// [`CallKeys`] over a fixed set of seeds, with the real derivation: a test
/// double, in test builds and the `mesh-harness` feature only.
#[cfg(any(test, feature = "mesh-harness"))]
#[derive(Clone, Default)]
pub struct FixedKeys {
    seeds: std::collections::BTreeMap<u64, zeroize::Zeroizing<[u8; 32]>>,
}

#[cfg(any(test, feature = "mesh-harness"))]
impl FixedKeys {
    /// No keys.
    pub fn new() -> Self {
        Self::default()
    }

    /// Hold `epoch` with `seed`.
    #[must_use]
    pub fn with_key(mut self, epoch: u64, seed: [u8; 32]) -> Self {
        self.seeds.insert(epoch, zeroize::Zeroizing::new(seed));
        self
    }

    /// Whether `epoch` is held.
    pub fn holds(&self, epoch: u64) -> bool {
        self.seeds.contains_key(&epoch)
    }
}

#[cfg(any(test, feature = "mesh-harness"))]
impl CallKeys for FixedKeys {
    fn stream_dek(&self, epoch: u64, stream: &StreamId) -> Option<StreamDek> {
        derive(self.seeds.get(&epoch)?, epoch, stream)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::call::group::{CallGroupState, CallSeed};
    use crate::call::inner::seal_inner;

    fn sid(n: u8) -> StreamId {
        StreamId([n; 32])
    }

    fn probe(dek: &StreamDek) -> Vec<u8> {
        // The key's behaviour is the witness: seal a fixed text and compare.
        seal_inner(dek, sid(0), 0, 0, false, b"probe").unwrap()
    }

    fn view(seeds: &[(u64, [u8; 32])]) -> CallGroupView {
        CallGroupView {
            state: CallGroupState::In,
            epoch: seeds.first().map_or(0, |s| s.0),
            seeds: seeds
                .iter()
                .map(|(epoch, s)| CallSeed {
                    epoch: *epoch,
                    commit: None,
                    seed: Arc::new(zeroize::Zeroizing::new(*s)),
                })
                .collect(),
            ..CallGroupView::default()
        }
    }

    /// Verify's published known answers, through the read the call makes.
    #[test]
    fn the_calls_stream_keys_are_verifys_known_answers() {
        let d: serde_json::Value =
            serde_json::from_str(include_str!("../rooms/mls/vectors/stream_dek_vectors.json"))
                .unwrap();
        let h32 =
            |v: &serde_json::Value| <[u8; 32]>::try_from(hex::decode(v.as_str().unwrap()).unwrap());
        let cases = d["valid"].as_array().unwrap();
        assert!(cases.len() >= 4);
        for c in cases {
            let stream = StreamId(
                hex::decode(
                    c["stream_id"]
                        .as_str()
                        .unwrap()
                        .strip_prefix("av-")
                        .unwrap(),
                )
                .unwrap()
                .try_into()
                .unwrap(),
            );
            let epoch = c["epoch"].as_u64().unwrap();
            let (_tx, rx) =
                watch::channel(view(&[(epoch, h32(&c["exporter_secret_hex"]).unwrap())]));
            let got = GroupKeys(rx).stream_dek(epoch, &stream).unwrap();
            let want = StreamDek::new(h32(&c["dek_hex"]).unwrap());
            assert_eq!(probe(&got), probe(&want), "{}", c["id"]);
        }
    }

    #[test]
    fn the_key_differs_per_stream_epoch_and_seed() {
        let k = FixedKeys::new().with_key(5, [7; 32]).with_key(6, [7; 32]);
        let p = |k: &FixedKeys, e, s| probe(&k.stream_dek(e, &sid(s)).unwrap());
        let base = p(&k, 5, 1);
        assert_ne!(base, p(&k, 5, 2), "per stream");
        assert_ne!(base, p(&k, 6, 1), "per epoch");
        let other = FixedKeys::new().with_key(5, [8; 32]);
        assert_ne!(base, p(&other, 5, 1), "per seed");
    }

    /// A kept stream's wrap carries this key and nothing else (CC 5.1). Whoever
    /// is given it opens that stream at that epoch: no other stream of the same
    /// epoch, and no other epoch of the stream.
    #[test]
    fn one_streams_key_opens_one_stream_at_one_epoch() {
        let group = FixedKeys::new().with_key(5, [7; 32]).with_key(6, [7; 32]);
        let seal = |s: u8, e: u64| {
            let dek = group.stream_dek(e, &sid(s)).unwrap();
            seal_inner(&dek, sid(s), e, 0, false, b"kept").unwrap()
        };
        let given = group.stream_dek(5, &sid(1)).unwrap();
        let open = |s: u8, e: u64| open_inner(&given, sid(s), e, 0, &seal(s, e));
        assert_eq!(open(1, 5).unwrap().plaintext, b"kept");
        assert!(open(2, 5).is_err(), "a sibling in the same epoch");
        assert!(open(1, 6).is_err(), "the same stream's next epoch");
    }

    /// A key is there while the view holds the epoch, and only then: a later
    /// Commit brings the next one, a branch that does not stand brings none.
    #[test]
    fn a_missing_epoch_is_a_wait_that_the_groups_view_ends() {
        let s = sid(6);
        let sealed = seal_inner(
            &FixedKeys::new()
                .with_key(4, [4; 32])
                .stream_dek(4, &s)
                .unwrap(),
            s,
            4,
            0,
            false,
            b"late",
        )
        .unwrap();
        let (tx, rx) = watch::channel(view(&[(3, [3; 32])]));
        let keys = GroupKeys(rx);
        let e = open_chunk(&keys, s, 4, 0, &sealed).unwrap_err();
        assert_eq!(
            (e, e.token()),
            (KeyError::EpochNotHeld, "call_key_not_held")
        );
        tx.send_replace(view(&[(4, [4; 32]), (3, [3; 32])]));
        assert_eq!(
            open_chunk(&keys, s, 4, 0, &sealed).unwrap().plaintext,
            b"late"
        );
        // A held key that does not open the chunk is a different error: a blame.
        tx.send_replace(view(&[(4, [5; 32])]));
        let e = open_chunk(&keys, s, 4, 0, &sealed).unwrap_err();
        assert_eq!(e.token(), "call_inner_open_failed");
        // Out of the group, nothing opens.
        tx.send_replace(CallGroupView::default());
        assert!(keys.stream_dek(4, &s).is_none());
    }

    #[test]
    fn the_stream_key_and_the_seed_never_print_their_bytes() {
        let dek = FixedKeys::new()
            .with_key(1, [9; 32])
            .stream_dek(1, &sid(1))
            .unwrap();
        assert_eq!(format!("{dek:?}"), "StreamDek(..)");
        assert!(!format!("{:?}", view(&[(1, [9; 32])])).contains('9'));
    }
}
