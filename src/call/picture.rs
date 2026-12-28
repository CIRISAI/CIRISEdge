//! A picture as a stream.
//!
//! The older forms send a picture's chunks as datagrams: one each, or divided
//! for the link with what was lost asked for again ([`super::parts`]). Where
//! the far end of a link has said in its [`Carries`] that it reads them, the
//! chunks of one picture of one layer go to it as one sealed stream of the
//! link instead. The link layer then repairs what was lost, sends the picture
//! whole or tells both ends that it was late, and orders the pictures that
//! wait by their rank.
//!
//! ```text
//! meta    "CPIC" 0x01 || stream_id 32 || epoch u64 || codec u8 || spatial u8
//!         || temporal u8 || quality u8 || source_ms u64
//! record  one chunk as the pacer holds it: header || inner ciphertext || trailer
//! ```
//!
//! The meta is what all chunks of the stream share, and each chunk still says
//! it. The stream's seal ([`crate::mesh::streams`]) covers both, in place of
//! the hop seal of a datagram, so nobody between the two ends learns whose
//! picture it is. A chunk is signed by its publisher and checked by itself,
//! so one is used, and passed on, as it comes: a relay opens its children's
//! streams with the first chunk. A picture is whole at its last chunk, which
//! the stream marks.
//!
//! **What goes first** is the sender's to say, by what its viewer told it
//! ([`rank`]). The rank is given to the link layer with the stream and stays at
//! this node. A viewer says whom it looks at in [`LooksAt`], on the link's
//! sealed channel, to the end the stream comes from and to nobody else.
//!
//! **A tree can hold both.** A chunk that came as a datagram is passed on as
//! one, and a child that has not said it reads streams gets datagrams. Sound
//! stays in datagrams: a sound fits one, and nobody wants it late.
//!
//! [`Carries`]: super::wire::Carries
//! [`LooksAt`]: super::wire::LooksAt

use std::sync::Arc;

use super::types::{CodecClass, Layer, StreamId};
use super::wire::{parse_chunk, HEADER_LEN, TRAILER_LEN};

/// The first bytes of a picture stream's meta.
pub const PICTURE_META: [u8; 5] = *b"CPIC\x01";
/// Bytes of a picture stream's meta.
pub const PICTURE_META_LEN: usize = PICTURE_META.len() + 32 + 8 + 4 + 8;
/// The group all pictures of a call are opened in: of those that wait, the
/// oldest goes first.
pub const PICTURES_GROUP: u64 = 1;
/// The rank of the base layer of a stream the viewer looks at.
pub const RANK_LOOKED_AT: u8 = 0;
/// The rank of the base layer of any other stream.
pub const RANK_BASE: u8 = 1;
/// The rank of every upper layer.
pub const RANK_UPPER: u8 = 2;
/// Pictures of one stream and layer that may be under way to one child at
/// once. A child that is slower than that loses its oldest.
pub const PICTURES_WAITING: usize = 3;
/// Pictures under way to one child at once, over all streams.
pub const PICTURES_OPEN: usize = 64;
/// Chunks of one picture that may wait for the stream to take them.
pub const PICTURE_CHUNKS_WAITING: usize = 512;
/// Pictures one link may be reading at once.
pub const PICTURES_READING: usize = 128;
/// The code a writer gives for a picture a newer one of its layer has pushed
/// out.
pub const GIVEN_UP_SLOW: u32 = 0x4350_0001;
/// The code a writer gives for a picture that was not whole by its deadline.
pub const GIVEN_UP_LATE: u32 = 0x4350_0002;
/// The code a writer gives for a picture whose source gave it up.
pub const GIVEN_UP_SOURCE: u32 = 0x4350_0003;
/// The code a reader gives for a picture it has no room to read.
pub const REFUSED_FULL: u32 = 0x4350_0004;
/// The code a reader gives for a stream that carries what its meta does not
/// name.
pub const REFUSED_OTHER: u32 = 0x4350_0005;
/// The code a reader gives for a picture where no call is, or none on its
/// link.
pub const REFUSED_NO_CALL: u32 = 0x4350_0006;

/// The rank a picture of `layer` is sent at: the base layer of whom the viewer
/// looks at before the base layers of the others, and those before every upper
/// layer. What can wait (files, history) has the rank after these.
#[must_use]
pub const fn rank(layer: Layer, looked_at: bool) -> u8 {
    let base = layer.spatial == 0 && layer.temporal == 0 && layer.quality == 0;
    match (base, looked_at) {
        (true, true) => RANK_LOOKED_AT,
        (true, false) => RANK_BASE,
        (false, _) => RANK_UPPER,
    }
}

/// What a chunk says of the picture it is of, where it goes as a stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PictureMark {
    /// It is the picture's last chunk.
    pub last: bool,
    /// The rank its stream is sent at ([`rank`]).
    pub rank: u8,
}

/// One picture of one layer: what all its chunks share.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PictureKey {
    /// The stream.
    pub stream: StreamId,
    /// The epoch of the call group its chunks are sealed at.
    pub epoch: u64,
    /// The layer class.
    pub codec: CodecClass,
    /// The layer cell.
    pub layer: Layer,
    /// When it was captured, on the publisher's clock (ms).
    pub source_ms: u64,
}

impl PictureKey {
    /// The picture a chunk (`header || inner ciphertext || trailer`) is of.
    /// `None` for what is no chunk.
    #[must_use]
    pub fn of_unit(unit: &[u8]) -> Option<Self> {
        let h = parse_chunk(unit).ok()?.header;
        let at = unit.len().checked_sub(TRAILER_LEN)?;
        if at < HEADER_LEN {
            return None;
        }
        let ms: [u8; 8] = unit.get(at..at + 8)?.try_into().ok()?;
        Some(Self {
            stream: h.stream,
            epoch: h.epoch,
            codec: h.codec,
            layer: h.layer,
            source_ms: u64::from_be_bytes(ms),
        })
    }

    /// The meta of this picture's stream.
    #[must_use]
    pub fn meta(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(PICTURE_META_LEN);
        out.extend_from_slice(&PICTURE_META);
        out.extend_from_slice(&self.stream.0);
        out.extend_from_slice(&self.epoch.to_be_bytes());
        out.push(self.codec.byte());
        out.push(self.layer.spatial);
        out.push(self.layer.temporal);
        out.push(self.layer.quality);
        out.extend_from_slice(&self.source_ms.to_be_bytes());
        out
    }

    /// The picture a stream's meta names. `None` for any other meta, and for
    /// one that is longer or shorter than this build writes.
    #[must_use]
    pub fn from_meta(meta: &[u8]) -> Option<Self> {
        let rest = meta.strip_prefix(&PICTURE_META)?;
        if meta.len() != PICTURE_META_LEN {
            return None;
        }
        let stream: [u8; 32] = rest.get(..32)?.try_into().ok()?;
        let epoch: [u8; 8] = rest.get(32..40)?.try_into().ok()?;
        let codec = CodecClass::from_byte(*rest.get(40)?)?;
        let layer = Layer {
            spatial: *rest.get(41)?,
            temporal: *rest.get(42)?,
            quality: *rest.get(43)?,
        };
        let ms: [u8; 8] = rest.get(44..52)?.try_into().ok()?;
        Some(Self {
            stream: StreamId(stream),
            epoch: u64::from_be_bytes(epoch),
            codec,
            layer,
            source_ms: u64::from_be_bytes(ms),
        })
    }

    /// Whether `meta` is a picture stream's, by its first bytes.
    #[must_use]
    pub fn is_ours(meta: &[u8]) -> bool {
        meta.starts_with(&PICTURE_META)
    }
}

/// One chunk of a picture on its way to a link that takes pictures as
/// streams.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PictureUnit {
    /// The picture it is of.
    pub key: PictureKey,
    /// The chunk: `header || inner ciphertext || trailer`, shared by every
    /// child link.
    pub bytes: Arc<[u8]>,
    /// What it says of its picture.
    pub mark: PictureMark,
    /// Past this, on the source clock (ms), the picture is of no use.
    pub deadline_ms: u64,
    /// What the chunk costs on the wire.
    pub wire_bytes: usize,
}

/// What became of a picture that was handed to a link.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PictureEnd {
    /// The far end has all of it.
    Whole,
    /// It was given up: too late, or pushed out by a newer one, or the link
    /// would not take it.
    GivenUp,
}

/// One link's way out for pictures that go as streams.
pub trait PictureOut: Send + Sync {
    /// Whether a picture may go out as a stream now: the far end said it
    /// reads them and the link is ready.
    fn ready(&self) -> bool;
    /// Hand over one chunk of a picture at `now_ms`. Never waits. `false`: it
    /// was not taken, and nothing more of its picture goes out on this link.
    fn offer(&self, now_ms: u64, unit: PictureUnit) -> bool;
    /// The picture's source gave it up: so does this link.
    fn give_up(&self, key: &PictureKey);
    /// The far end said it reads pictures as streams.
    fn peer_reads(&self);
}

/// For tests: bytes laid out as a chunk of `stream` at `layer`, captured at
/// `source_ms`, number `seq`. Nothing in it is sealed or signed.
#[cfg(test)]
pub(crate) fn chunk_for_tests(stream: [u8; 32], layer: Layer, source_ms: u64, seq: u64) -> Vec<u8> {
    use crate::call::wire::{write_header, ChunkHeader, TAG_LEN};
    let h = ChunkHeader {
        stream: StreamId(stream),
        epoch: 3,
        seq,
        codec: CodecClass::Svc,
        layer,
    };
    let mut head = [0u8; HEADER_LEN];
    write_header(&h, &mut head);
    let mut u = head.to_vec();
    u.extend_from_slice(&[0xAB; 40 + TAG_LEN]);
    u.extend_from_slice(&source_ms.to_be_bytes());
    u.extend_from_slice(&[0xCD; 64]);
    u
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn unit(layer: Layer, source_ms: u64) -> Vec<u8> {
        chunk_for_tests([7; 32], layer, source_ms, 9)
    }

    /// Would catch a meta that loses a field, or a key read from the wrong
    /// place of a chunk: the picture a chunk names and the one its stream's
    /// meta names are the same.
    #[test]
    fn a_chunk_and_its_streams_meta_name_one_picture() {
        let layer = Layer {
            spatial: 1,
            temporal: 2,
            quality: 0,
        };
        let key = PictureKey::of_unit(&unit(layer, 0x0102_0304_0506_0708)).unwrap();
        assert_eq!(key.stream, StreamId([7; 32]));
        assert_eq!(key.epoch, 3);
        assert_eq!(key.layer, layer);
        assert_eq!(key.source_ms, 0x0102_0304_0506_0708);
        let meta = key.meta();
        assert_eq!(meta.len(), PICTURE_META_LEN);
        assert!(PictureKey::is_ours(&meta));
        assert_eq!(PictureKey::from_meta(&meta), Some(key));
    }

    /// Would catch a reader that takes a meta of another length, another
    /// version or another kind for a picture's.
    #[test]
    fn any_other_meta_names_no_picture() {
        let key = PictureKey::of_unit(&unit(Layer::BASE, 5)).unwrap();
        let meta = key.meta();
        assert_eq!(PictureKey::from_meta(&meta[..meta.len() - 1]), None);
        let mut longer = meta.clone();
        longer.push(0);
        assert_eq!(PictureKey::from_meta(&longer), None);
        let mut other = meta.clone();
        other[4] = 2;
        assert_eq!(PictureKey::from_meta(&other), None);
        let mut codec = meta;
        codec[5 + 40] = 0x7E;
        assert_eq!(PictureKey::from_meta(&codec), None);
        assert_eq!(PictureKey::of_unit(&[0u8; 20]), None);
    }

    /// Would catch a rank that puts an upper layer before somebody's base
    /// layer, or that ranks by anything but the layer and the viewer's look.
    #[test]
    fn the_base_layer_of_whom_the_viewer_looks_at_goes_first() {
        let upper = Layer {
            spatial: 1,
            temporal: 0,
            quality: 0,
        };
        let faster = Layer {
            spatial: 0,
            temporal: 1,
            quality: 0,
        };
        assert_eq!(rank(Layer::BASE, true), 0);
        assert_eq!(rank(Layer::BASE, false), 1);
        assert_eq!(rank(upper, true), 2);
        assert_eq!(rank(upper, false), 2);
        assert_eq!(rank(faster, true), 2);
        const { assert!(RANK_UPPER < 3) };
    }
}
