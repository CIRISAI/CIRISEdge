//! The plain value types the tree is written against.
//!
//! They are the old `realtime_av` ones, lifted with their old meaning and
//! under the names the design's C.3 gives them (`Layer`, `LayerPolicy`).
//! They live here only until the codec's `call::types` lands; integration is
//! then a re-export of that module's types from this one (the shapes are the
//! same: a 32-byte stream id, the three layer axes, the three maxima).

/// A member's index in the room's roster. The tree keys every table by it;
/// it never sees a key id. (The roster is at most 256 members.)
pub type MemberIx = u32;

/// Per-stream identity: 32 bytes,
/// `SHA-256("ciris-edge:call-stream:v2" ‖ room ‖ publisher ‖ join_nonce)`.
/// The tree treats it as an opaque key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StreamId(pub [u8; 32]);

/// The spelling of a stream's id as a string for logs: `av-` + the lowercase
/// hex of its 32 bytes.
#[must_use]
pub fn stream_label(stream_id: StreamId) -> String {
    let mut s = String::with_capacity(3 + 64);
    s.push_str("av-");
    for b in stream_id.0 {
        s.push(char::from_digit(u32::from(b >> 4), 16).unwrap_or('0'));
        s.push(char::from_digit(u32::from(b & 0xf), 16).unwrap_or('0'));
    }
    s
}

/// The codec id of codec-opaque media (audio): its layer is always
/// `(0, 0, 0)`, and every policy admits it.
pub const CODEC_OPAQUE: u8 = 0xFF;

/// SVC layer descriptor: three monotonic axes, 0 the base for each.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Layer {
    /// Spatial layer (0 = base resolution).
    pub spatial: u8,
    /// Temporal layer (0 = base framerate).
    pub temporal: u8,
    /// Quality (SNR) layer (0 = base quantizer).
    pub quality: u8,
}

impl Layer {
    /// The base cell `(0, 0, 0)`.
    pub const BASE: Self = Self {
        spatial: 0,
        temporal: 0,
        quality: 0,
    };
}

/// A receiver's layer-admission policy: per-axis maxima. It rides a
/// SUBSCRIBE as three bytes, and a relay forwards a child only what it
/// admits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LayerPolicy {
    /// Maximum acceptable spatial layer.
    pub max_spatial: u8,
    /// Maximum acceptable temporal layer.
    pub max_temporal: u8,
    /// Maximum acceptable quality layer.
    pub max_quality: u8,
}

impl LayerPolicy {
    /// Admits only the base cell.
    pub const BLINKING_DOT: Self = Self {
        max_spatial: 0,
        max_temporal: 0,
        max_quality: 0,
    };

    /// Admits every layer: what an absent cap means.
    pub const UNCAPPED: Self = Self {
        max_spatial: u8::MAX,
        max_temporal: u8::MAX,
        max_quality: u8::MAX,
    };

    /// Whether `layer` is within every per-axis cap.
    #[must_use]
    pub fn admits(self, layer: Layer) -> bool {
        layer.spatial <= self.max_spatial
            && layer.temporal <= self.max_temporal
            && layer.quality <= self.max_quality
    }
}
