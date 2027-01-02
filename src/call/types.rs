//! Plain value types a call shares: ids, names, layers and the small enums the
//! wire carries.
//!
//! Nothing here does I/O, and nothing here names a key store. A roster member is
//! a [`MemberIx`], a small index the caller hands out, never a key id.

use std::fmt;
use std::sync::Arc;

use crate::store_port::PeerRef;

/// The room a call lives in: its text, as the binding and the stream id carry it.
pub type RoomRef = Arc<str>;

/// The id of a call. It names the call's own MLS group (the group id is made
/// from the room and it), so two ids are two groups and share no key. It is not
/// itself an input of any stream key.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct CallId(pub [u8; 32]);

/// The 32-byte id of one published stream.
///
/// It is derived from the room, the publisher and a join nonce, so it names its
/// publisher. See `call::auth::stream_id`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct StreamId(pub [u8; 32]);

/// A member's index in the call's roster. The core sorts the roster bytewise by
/// identity thumbprint before indexing, so every member indexes identically. The
/// tree keys every table by it; it never sees a key id.
pub type MemberIx = u32;

/// The codec byte of codec-opaque media (audio): its layer is always `(0, 0, 0)`
/// and every policy admits it.
pub const CODEC_OPAQUE: u8 = 0xFF;

/// The spelling of a stream's id for logs: `av-` and the lowercase hex of its 32
/// bytes.
pub fn stream_label(stream: StreamId) -> String {
    format!("av-{}", hex::encode(stream.0))
}

impl fmt::Debug for CallId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CallId({})", hex::encode(self.0))
    }
}

impl fmt::Debug for StreamId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "StreamId({})", hex::encode(self.0))
    }
}

impl fmt::Display for StreamId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex::encode(self.0))
    }
}

/// The layer class of a chunk. It names how the layers are laid out, never the
/// codec; the stream's binding names the codec.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CodecClass {
    /// Scalable video: spatial, temporal and quality layers. Wire byte 0x01.
    Svc,
    /// Temporal layers only, one spatial layer. Wire byte 0x04.
    TemporalLayered,
    /// No layers: audio and anything codec-opaque. Wire byte 0xFF.
    Opaque,
}

impl CodecClass {
    /// The wire byte.
    pub const fn byte(self) -> u8 {
        match self {
            CodecClass::Svc => 0x01,
            CodecClass::TemporalLayered => 0x04,
            CodecClass::Opaque => 0xFF,
        }
    }

    /// The class for a wire byte, or `None` for a byte this build does not
    /// know. The bytes 0x02 and 0x03 were reserved and never wired, so they
    /// are unknown too.
    pub const fn from_byte(b: u8) -> Option<Self> {
        match b {
            0x01 => Some(CodecClass::Svc),
            0x04 => Some(CodecClass::TemporalLayered),
            0xFF => Some(CodecClass::Opaque),
            _ => None,
        }
    }

    /// Whether `layer` is a layer this class may carry.
    ///
    /// An opaque chunk is `(0, 0, 0)`. A temporal-layered chunk has spatial and
    /// quality zero.
    pub const fn allows(self, layer: Layer) -> bool {
        match self {
            CodecClass::Svc => true,
            CodecClass::TemporalLayered => layer.spatial == 0 && layer.quality == 0,
            CodecClass::Opaque => layer.spatial == 0 && layer.temporal == 0 && layer.quality == 0,
        }
    }
}

/// The cell of a scalable stream one chunk carries. Zero on every axis is the
/// base layer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Layer {
    /// The spatial layer.
    pub spatial: u8,
    /// The temporal layer.
    pub temporal: u8,
    /// The quality layer.
    pub quality: u8,
}

impl Layer {
    /// The base cell, `(0, 0, 0)`.
    pub const BASE: Layer = Layer {
        spatial: 0,
        temporal: 0,
        quality: 0,
    };
}

/// The most of a stream a receiver takes, per axis. A chunk passes when each of
/// its axes is within the cap.
///
/// A person's sound and camera are one stream, so a receiver that wants the
/// sound alone cannot leave the stream: it says [`Self::SOUND_ONLY`], and is
/// sent the chunks of no picture codec and nothing else.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct LayerPolicy {
    /// The highest spatial layer taken.
    pub max_spatial: u8,
    /// The highest temporal layer taken.
    pub max_temporal: u8,
    /// The highest quality layer taken.
    pub max_quality: u8,
    /// No picture at all, not the base layer either: the three axes say
    /// nothing then. Use [`Self::SOUND_ONLY`].
    pub no_picture: bool,
}

impl LayerPolicy {
    /// Only the base cell.
    pub const BLINKING_DOT: LayerPolicy = LayerPolicy {
        max_spatial: 0,
        max_temporal: 0,
        max_quality: 0,
        no_picture: false,
    };

    /// No picture: the sound of a stream and nothing else. It is less than
    /// every other cap. Only a sender of a build that knows it obeys it; any
    /// other is asked for the base cell.
    pub const SOUND_ONLY: LayerPolicy = LayerPolicy {
        max_spatial: 0,
        max_temporal: 0,
        max_quality: 0,
        no_picture: true,
    };

    /// Every layer. On the wire this is 0xFF on each axis.
    pub const UNCAPPED: LayerPolicy = LayerPolicy {
        max_spatial: u8::MAX,
        max_temporal: u8::MAX,
        max_quality: u8::MAX,
        no_picture: false,
    };

    /// A cap of these three axes.
    #[must_use]
    pub const fn upto(max_spatial: u8, max_temporal: u8, max_quality: u8) -> Self {
        Self {
            max_spatial,
            max_temporal,
            max_quality,
            no_picture: false,
        }
    }

    /// Whether a picture's `layer` is within the cap on every axis. No layer
    /// is within [`Self::SOUND_ONLY`].
    pub const fn admits(self, layer: Layer) -> bool {
        !self.no_picture
            && layer.spatial <= self.max_spatial
            && layer.temporal <= self.max_temporal
            && layer.quality <= self.max_quality
    }

    /// The least cap that admits whatever `self` or `other` admits: the greater
    /// on each axis, and the other one where one of them takes no picture.
    #[must_use]
    pub const fn join(self, other: Self) -> Self {
        const fn most(a: u8, b: u8) -> u8 {
            if a > b {
                a
            } else {
                b
            }
        }
        if self.no_picture {
            return other;
        }
        if other.no_picture {
            return self;
        }
        Self {
            max_spatial: most(self.max_spatial, other.max_spatial),
            max_temporal: most(self.max_temporal, other.max_temporal),
            max_quality: most(self.max_quality, other.max_quality),
            no_picture: false,
        }
    }

    /// Whether a chunk of `codec` at `layer` passes this cap. An opaque chunk
    /// passes every cap.
    pub const fn admits_chunk(self, codec: CodecClass, layer: Layer) -> bool {
        matches!(codec, CodecClass::Opaque) || self.admits(layer)
    }
}

pub use super::tree::{RefuseReason, Role, ShedReason};

/// The class of a unit the node sends. The pacer serves them in this order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Class {
    /// Control frames and call rows.
    Control,
    /// Audio chunks.
    Audio,
    /// Video chunks.
    Video,
    /// Bulk replication.
    Bulk,
}

/// One media unit handed to the host: a whole frame (or one audio chunk), after
/// every check and the inner open.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReceivedFrame {
    /// Who published it.
    pub publisher: PeerRef,
    /// The stream.
    pub stream: StreamId,
    /// The epoch of the key it was sealed under.
    pub epoch: u64,
    /// The number of its first chunk in the epoch.
    pub chunk_seq: u64,
    /// The layer class.
    pub codec: CodecClass,
    /// The layer cell.
    pub layer: Layer,
    /// The publisher's signed source time, in milliseconds.
    pub source_ms: u64,
    /// The frame's number within its class and layer, for a framed stream.
    pub frame_seq: Option<u32>,
    /// The chunk was sealed as the final chunk of its epoch.
    pub last: bool,
    /// The media bytes.
    pub bytes: Vec<u8>,
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn codec_bytes_round_trip_and_the_reserved_bytes_are_unknown() {
        for c in [
            CodecClass::Svc,
            CodecClass::TemporalLayered,
            CodecClass::Opaque,
        ] {
            assert_eq!(CodecClass::from_byte(c.byte()), Some(c));
        }
        for b in 0..=255u8 {
            if ![0x01, 0x04, 0xFF].contains(&b) {
                assert_eq!(CodecClass::from_byte(b), None, "{b:#04x}");
            }
        }
    }

    #[test]
    fn each_class_allows_only_its_layers() {
        let l = |s, t, q| Layer {
            spatial: s,
            temporal: t,
            quality: q,
        };
        assert!(CodecClass::Svc.allows(l(2, 3, 1)));
        assert!(CodecClass::TemporalLayered.allows(l(0, 3, 0)));
        assert!(!CodecClass::TemporalLayered.allows(l(1, 0, 0)));
        assert!(!CodecClass::TemporalLayered.allows(l(0, 0, 1)));
        assert!(CodecClass::Opaque.allows(Layer::BASE));
        assert!(!CodecClass::Opaque.allows(l(0, 1, 0)));
    }

    /// Would catch: "no picture" letting the base layer through, which is all
    /// an app that sends one size sends; sound held back with the picture; and
    /// a relay that joins "no picture" with a listener's cap and asks for less
    /// than that listener shows, or for more than anybody does.
    #[test]
    fn sound_only_admits_no_picture_and_is_less_than_every_cap() {
        let none = LayerPolicy::SOUND_ONLY;
        assert!(!none.admits(Layer::BASE));
        for codec in [CodecClass::Svc, CodecClass::TemporalLayered] {
            assert!(!none.admits_chunk(codec, Layer::BASE));
        }
        assert!(none.admits_chunk(CodecClass::Opaque, Layer::BASE));
        let small = LayerPolicy::upto(0, 1, 0);
        for cap in [LayerPolicy::BLINKING_DOT, small, LayerPolicy::UNCAPPED] {
            assert_eq!(none.join(cap), cap);
            assert_eq!(cap.join(none), cap);
        }
        assert_eq!(none.join(none), none);
        assert_ne!(none, LayerPolicy::BLINKING_DOT);
        assert_eq!(
            small,
            LayerPolicy {
                max_spatial: 0,
                max_temporal: 1,
                max_quality: 0,
                no_picture: false,
            }
        );
    }

    #[test]
    fn a_layer_cap_admits_within_every_axis_and_an_opaque_chunk_always() {
        let cap = LayerPolicy {
            max_spatial: 1,
            max_temporal: 2,
            max_quality: 0,
            no_picture: false,
        };
        assert!(cap.admits(Layer {
            spatial: 1,
            temporal: 2,
            quality: 0
        }));
        assert!(!cap.admits(Layer {
            spatial: 2,
            temporal: 0,
            quality: 0
        }));
        assert!(!cap.admits(Layer {
            spatial: 0,
            temporal: 0,
            quality: 1
        }));
        assert!(LayerPolicy::BLINKING_DOT.admits(Layer::BASE));
        assert!(LayerPolicy::BLINKING_DOT.admits_chunk(CodecClass::Opaque, Layer::BASE));
        assert!(LayerPolicy::UNCAPPED.admits(Layer {
            spatial: 255,
            temporal: 255,
            quality: 255
        }));
    }

    #[test]
    fn reason_and_role_codes_round_trip_and_nothing_else_decodes() {
        for r in RefuseReason::ALL {
            assert_eq!(RefuseReason::from_code(r.code()), Some(r));
        }
        for r in ShedReason::ALL {
            assert_eq!(ShedReason::from_code(r.code()), Some(r));
        }
        for r in [Role::Primary, Role::Standby] {
            assert_eq!(Role::from_code(r.code()), Some(r));
        }
        assert_eq!(RefuseReason::from_code(7), None);
        assert_eq!(ShedReason::from_code(4), None);
        assert_eq!(Role::from_code(2), None);
    }
}
