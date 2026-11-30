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

/// The host's handle for a call. It names the call and is never key input.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct CallId(pub [u8; 32]);

/// The 32-byte id of one published stream.
///
/// It is derived from the room, the publisher and a join nonce, so it names its
/// publisher. See `call::auth::stream_id`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct StreamId(pub [u8; 32]);

/// An index into the call's roster. The caller hands these out.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct MemberIx(pub u16);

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

/// The name of a room key: the room, who minted it, and its epoch number.
///
/// The chunk header's `epoch` and the binding's `epoch` field carry `epoch`.
/// Two held keys may share a number when two members mint at once.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct KeyName {
    /// The room.
    pub room: RoomRef,
    /// The member that minted the key.
    pub minter: PeerRef,
    /// The key's epoch number.
    pub epoch: u64,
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
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct LayerPolicy {
    /// The highest spatial layer taken.
    pub max_spatial: u8,
    /// The highest temporal layer taken.
    pub max_temporal: u8,
    /// The highest quality layer taken.
    pub max_quality: u8,
}

impl LayerPolicy {
    /// Only the base cell.
    pub const BASE_ONLY: LayerPolicy = LayerPolicy {
        max_spatial: 0,
        max_temporal: 0,
        max_quality: 0,
    };

    /// Every layer. On the wire this is 0xFF on each axis.
    pub const UNCAPPED: LayerPolicy = LayerPolicy {
        max_spatial: u8::MAX,
        max_temporal: u8::MAX,
        max_quality: u8::MAX,
    };

    /// Whether `layer` is within the cap on every axis.
    pub const fn admits(self, layer: Layer) -> bool {
        layer.spatial <= self.max_spatial
            && layer.temporal <= self.max_temporal
            && layer.quality <= self.max_quality
    }

    /// Whether a chunk of `codec` at `layer` passes this cap. An opaque chunk
    /// passes every cap.
    pub const fn admits_chunk(self, codec: CodecClass, layer: Layer) -> bool {
        matches!(codec, CodecClass::Opaque) || self.admits(layer)
    }
}

/// What a subscription asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Role {
    /// The full stream. Wire byte 0.
    Primary,
    /// The warm standby: audio only, measured by real delivery. Wire byte 1.
    Standby,
}

impl Role {
    /// The wire byte.
    pub const fn byte(self) -> u8 {
        match self {
            Role::Primary => 0,
            Role::Standby => 1,
        }
    }

    /// The role for a wire byte.
    pub const fn from_byte(b: u8) -> Option<Self> {
        match b {
            0 => Some(Role::Primary),
            1 => Some(Role::Standby),
            _ => None,
        }
    }
}

/// Why a forwarder refused a subscription.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RefuseReason {
    /// No usable capacity. Wire byte 0.
    Capacity,
    /// The requester is in this forwarder's ancestry. Wire byte 1.
    Loop,
    /// The child would sit past the depth limit. Wire byte 2.
    DepthLimit,
    /// The forwarder has no healthy, delivering upstream. Wire byte 3.
    UpstreamUnhealthy,
    /// The requester, or the forwarder itself, is not a room member. Wire byte 4.
    NotMember,
    /// The forwarder's class policy refuses the flow. Wire byte 5.
    ClassRefused,
    /// The forwarder's service tier closed admission to new relay work. Wire byte 6.
    AdmitClosed,
}

impl RefuseReason {
    /// Every reason, in wire order.
    pub const ALL: [Self; 7] = [
        Self::Capacity,
        Self::Loop,
        Self::DepthLimit,
        Self::UpstreamUnhealthy,
        Self::NotMember,
        Self::ClassRefused,
        Self::AdmitClosed,
    ];

    /// The wire byte.
    pub const fn byte(self) -> u8 {
        self as u8
    }

    /// The reason for a wire byte.
    pub const fn from_byte(b: u8) -> Option<Self> {
        match b {
            0 => Some(Self::Capacity),
            1 => Some(Self::Loop),
            2 => Some(Self::DepthLimit),
            3 => Some(Self::UpstreamUnhealthy),
            4 => Some(Self::NotMember),
            5 => Some(Self::ClassRefused),
            6 => Some(Self::AdmitClosed),
            _ => None,
        }
    }

    /// A stable lowercase token for telemetry.
    pub const fn token(self) -> &'static str {
        match self {
            Self::Capacity => "relay_capacity",
            Self::Loop => "relay_loop",
            Self::DepthLimit => "relay_depth_limit",
            Self::UpstreamUnhealthy => "relay_upstream_unhealthy",
            Self::NotMember => "relay_nonmember_fanout",
            Self::ClassRefused => "relay_class_refused",
            Self::AdmitClosed => "relay_admit_closed",
        }
    }
}

/// Why a forwarder shed a subscriber.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ShedReason {
    /// Measured capacity fell below commitments. Wire byte 0.
    OverCommitted,
    /// The forwarder lost its upstream. Wire byte 1.
    UpstreamLost,
    /// Displaced by a subscriber that can forward. Wire byte 2.
    Preempted,
    /// Shed by the forwarder's service tier. Wire byte 3.
    LoadShed,
}

impl ShedReason {
    /// Every reason, in wire order.
    pub const ALL: [Self; 4] = [
        Self::OverCommitted,
        Self::UpstreamLost,
        Self::Preempted,
        Self::LoadShed,
    ];

    /// The wire byte.
    pub const fn byte(self) -> u8 {
        self as u8
    }

    /// The reason for a wire byte.
    pub const fn from_byte(b: u8) -> Option<Self> {
        match b {
            0 => Some(Self::OverCommitted),
            1 => Some(Self::UpstreamLost),
            2 => Some(Self::Preempted),
            3 => Some(Self::LoadShed),
            _ => None,
        }
    }

    /// A stable lowercase token for telemetry.
    pub const fn token(self) -> &'static str {
        match self {
            Self::OverCommitted => "relay_shed_over_committed",
            Self::UpstreamLost => "relay_shed_upstream_lost",
            Self::Preempted => "relay_shed_preempted",
            Self::LoadShed => "relay_shed_load_shed",
        }
    }
}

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

    #[test]
    fn a_layer_cap_admits_within_every_axis_and_an_opaque_chunk_always() {
        let cap = LayerPolicy {
            max_spatial: 1,
            max_temporal: 2,
            max_quality: 0,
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
        assert!(LayerPolicy::BASE_ONLY.admits(Layer::BASE));
        assert!(LayerPolicy::BASE_ONLY.admits_chunk(CodecClass::Opaque, Layer::BASE));
        assert!(LayerPolicy::UNCAPPED.admits(Layer {
            spatial: 255,
            temporal: 255,
            quality: 255
        }));
    }

    #[test]
    fn reason_and_role_bytes_round_trip_and_nothing_else_decodes() {
        for r in RefuseReason::ALL {
            assert_eq!(RefuseReason::from_byte(r.byte()), Some(r));
            assert!(r.token().starts_with("relay_"));
        }
        for r in ShedReason::ALL {
            assert_eq!(ShedReason::from_byte(r.byte()), Some(r));
        }
        for r in [Role::Primary, Role::Standby] {
            assert_eq!(Role::from_byte(r.byte()), Some(r));
        }
        assert_eq!(RefuseReason::from_byte(7), None);
        assert_eq!(ShedReason::from_byte(4), None);
        assert_eq!(Role::from_byte(2), None);
    }
}
