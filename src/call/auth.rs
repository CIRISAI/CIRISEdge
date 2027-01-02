//! Source authentication of a call's chunks.
//!
//! # Why
//!
//! Every member of a room can derive every stream's key, so the inner seal
//! authenticates the room and not the sender. This module closes that. Members
//! still decrypt, but only a stream's publisher can produce chunks that a
//! receiver or a relay accepts as that stream's.
//!
//! # Construction (unchanged from the older wire)
//!
//! **A per-epoch chunk key.** At stream start and at every epoch roll the
//! publisher makes an ephemeral Ed25519 key ([`ChunkSigner`]) for that
//! `(stream, epoch)`. It signs every chunk of the epoch and is dropped at the
//! next roll.
//!
//! **Bound by the publisher's federation identity.** The public half rides in a
//! [`StreamKeyBinding`] signed by the publisher. A receiver takes a binding only
//! when its room is the call's room, its stream id re-derives from its
//! publisher and join nonce, its publisher is a member of the roster, and the
//! publisher's signature verifies. A stream id names its publisher, so no member
//! can bind a key to another member's stream, even with a valid signature of its
//! own.
//!
//! **A 72-byte trailer on every chunk**: `source_ms u64 || Ed25519 signature`,
//! over
//!
//! ```text
//! "ciris-edge:av-chunk-sig:v2" || stream_id || u64 epoch || u64 chunk_seq
//!     || codec || spatial || temporal || quality || u64 source_ms || inner
//! ```
//!
//! The trailer sits outside the inner seal, so a relay checks it without the
//! stream key.
//!
//! Checking a chunk is a map lookup and one strict Ed25519 verify. The hybrid
//! check runs once per binding, at stream setup and at an epoch roll.
//!
//! # What changed with the pinned crypto library
//!
//! - The publisher's signature is the composite of CC 2.6.1.7 (ML-DSA-65 with
//!   Ed25519, 3373 bytes), one signature where the older wire had two. The
//!   binding is read and its layout checked by the library's own
//!   `parse_stream_key_binding`; this module writes the same layout.
//! - The stream id is the library's `call_stream_id`, with length prefixes.
//! - The binding carries a profile byte after its framing byte.
//!
//! # Roster
//!
//! The store answers "is this publisher a member" ([`MemberAnswer`]): a member
//! with its verifying key, not a member, or not yet. A binding waits for the
//! answer in a bounded pending table (4 per link, 16 per call), for a bounded
//! time, and is never refused for waiting. Chunks never wait: a chunk whose
//! stream is not bound is counted and dropped. The roster check runs before the
//! signature check, so a flood from a stranger costs a lookup.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;

use ciris_crypto::composite::{CompositePublicKey, CompositeSigningKey, SIGNATURE_LEN};
use ciris_crypto::stream_binding as lib;
use ciris_crypto::stream_seal::call_stream_id;
use ciris_crypto::{ClassicalSigner as _, Ed25519Signer, Ed25519Verifier};
use sha2::{Digest as _, Sha256};
use thiserror::Error;
use zeroize::Zeroizing;

use super::types::{CodecClass, MemberIx, RoomRef, StreamId};
use super::wire::{
    split_opened, trailer_signature, trailer_source_ms, ChunkHeader, MAX_BINDING_LEN, STAMP_LEN,
    TRAILER_LEN,
};
use crate::store_port::PeerRef;

/// The chunk's Ed25519 source signature, in bytes.
pub const CHUNK_SIG_LEN: usize = 64;
/// The source timestamp that leads the trailer, in bytes.
pub const CHUNK_SOURCE_TS_LEN: usize = 8;
/// The composite signature on a binding, in bytes.
pub const BINDING_SIG_LEN: usize = SIGNATURE_LEN;
/// The version byte of a binding.
pub const BINDING_VERSION: u8 = 0x02;
/// The domain of a chunk's source signature.
pub const CHUNK_SIG_DOMAIN: &[u8] = b"ciris-edge:av-chunk-sig:v2";
/// The domain of a binding's signature: the library's label.
pub const BINDING_DOMAIN: &[u8] = lib::STREAM_KEY_BINDING_LABEL;
/// The domain of a backlog stamp's signature.
pub const BACKLOG_STAMP_DOMAIN: &[u8] = b"ciris-edge:av-backlog-stamp:v1";

/// The longest room or publisher a binding names, in bytes.
pub const MAX_ID_LEN: usize = 1024;
/// The most codec classes a binding's map names.
pub const MAX_CODEC_CLASSES: usize = 8;
/// The longest codec token, in bytes.
pub const MAX_TOKEN_LEN: usize = 32;
/// Bound streams held per publisher. A rejoin is a new stream.
pub const MAX_STREAMS_PER_PUBLISHER: usize = 4;
/// Bound streams held in all: the attendees of a call times the streams each may
/// publish.
pub const MAX_STREAMS: usize = super::core::MAX_ATTENDEES * MAX_STREAMS_PER_PUBLISHER;
/// Epochs held per stream.
pub const EPOCHS_PER_STREAM: usize = 2;
/// Ended streams remembered, since their signed end is final.
pub const ENDED_REMEMBERED: usize = 256;
/// Binding ids remembered as verified, so a re-sent binding costs a hash and
/// not a signature check: every epoch held of every stream.
pub const SEEN_IDS: usize = MAX_STREAMS * EPOCHS_PER_STREAM;
/// Bindings waiting for the store's answer, per link: a quarter of the call's,
/// so one link does not fill the table. A link that comes up is sent the
/// bindings its far end holds at once, before the store has answered for any.
pub const BINDINGS_PENDING_PER_LINK: usize = BINDINGS_PENDING_PER_CALL / 4;
/// Bindings waiting for the store's answer, per call: one for each stream.
pub const BINDINGS_PENDING_PER_CALL: usize = MAX_STREAMS;
/// Roster answers cached per call: the room's most members.
pub const MAX_ROSTER_CACHE: usize = 256;
/// How long a binding waits for the store, in milliseconds. A publisher
/// re-sends its binding every [`BINDING_REANNOUNCE_MS`], so a binding held this
/// long is replaced by a fresh copy before it is lost.
pub const BINDING_HOLD_MS: u64 = 10_000;
/// How often a publisher re-sends its current binding, in milliseconds.
pub const BINDING_REANNOUNCE_MS: u64 = 10_000;
/// `final_seq` of an end when the publisher sealed no chunk in the epoch.
pub const FINAL_SEQ_NONE: u64 = u64::MAX;
/// Bytes of a binding id: the first bytes of the SHA-256 of its encoding.
pub const BINDING_ID_LEN: usize = 8;

// ---------------------------------------------------------------- errors

/// Why a binding or a chunk was refused, or a key or binding could not be made.
///
/// Each refusal has a stable lowercase token ([`AuthError::token`]) that is used
/// in logs and as a counter label, and never renamed.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum AuthError {
    /// The bytes are not a binding, or a field is off its rule.
    #[error("malformed stream key binding: {0}")]
    Malformed(&'static str),
    /// The binding is for another room.
    #[error("the binding is for another room")]
    OtherRoom,
    /// The publisher is not in the roster.
    #[error("the publisher is not a member of the room")]
    PublisherNotMember,
    /// The stream id is not the publisher's.
    #[error("stream id is not derived from the publisher and the binding's nonce")]
    StreamNotDerived,
    /// The publisher's signature did not verify.
    #[error("publisher signature did not verify")]
    SignatureUnverified,
    /// Older than the epochs held for the stream.
    #[error("binding for epoch {0} is older than the stream's held epochs")]
    StaleEpoch(u64),
    /// A binding naming another codec map than the stream is bound to.
    #[error("the stream is bound to codecs {held}, not {got}")]
    CodecChanged {
        /// The map the stream is bound to.
        held: String,
        /// The map this binding names.
        got: String,
    },
    /// A binding for a stream whose signed end was verified: the end is final.
    #[error("the stream ended; a return is a new stream")]
    StreamEnded,
    /// A binding held for the roster was not answered in time.
    #[error("the roster did not answer for the held binding in time")]
    HoldExpired,
    /// The table of bound streams is full.
    #[error("the table of bound streams is full")]
    TableFull,
    /// A chunk for a `(stream, epoch)` with no verified binding.
    #[error("no verified binding for the chunk's stream and epoch")]
    ChunkUnbound,
    /// A chunk too short to hold a trailer after its outer seal is opened.
    #[error("chunk is too short to carry its trailer")]
    TrailerMissing,
    /// A chunk whose trailer does not verify under the bound key.
    #[error("chunk signature does not verify under the stream's bound key")]
    TrailerInvalid,
    /// A chunk whose layer class the stream's codec map does not name.
    #[error("the stream's codec map has no entry for the chunk's class")]
    ClassUnlisted,
    /// A chunk whose class names a codec this build does not know.
    #[error("the stream's codec for the chunk's class is not one this receiver decodes")]
    ClassUndecodable,
    /// A chunk numbered past its stream's signed `final_seq`.
    #[error("the chunk is past its stream's signed end")]
    PastEnd,
    /// A backlog stamp that verifies but is behind the highest chunk verified.
    #[error("backlog stamp is behind the highest chunk verified of its stream")]
    StampBehind,
    /// A chunk key is used for another stream or epoch than its own.
    #[error("chunk key is for epoch {key}, the chunk is for epoch {chunk}")]
    WrongEpoch {
        /// The key's epoch.
        key: u64,
        /// The chunk's epoch.
        chunk: u64,
    },
    /// A signer or a random source refused.
    #[error("signing failed: {0}")]
    Crypto(String),
}

impl AuthError {
    /// The stable lowercase token.
    pub const fn token(&self) -> &'static str {
        match self {
            Self::Malformed(_) => "av_binding_malformed",
            Self::OtherRoom => "av_binding_other_room",
            Self::PublisherNotMember => "av_binding_publisher_not_member",
            Self::StreamNotDerived => "av_binding_stream_not_derived",
            Self::SignatureUnverified => "av_binding_signature_unverified",
            Self::StaleEpoch(_) => "av_binding_stale_epoch",
            Self::CodecChanged { .. } => "av_binding_codec_changed",
            Self::StreamEnded => "av_binding_stream_ended",
            Self::HoldExpired => "av_binding_hold_expired",
            Self::TableFull => "av_binding_table_full",
            Self::ChunkUnbound => "av_chunk_unbound",
            Self::TrailerMissing => "av_chunk_trailer_missing",
            Self::TrailerInvalid => "av_chunk_trailer_invalid",
            Self::ClassUnlisted => "av_chunk_class_unlisted",
            Self::ClassUndecodable => "av_chunk_class_undecodable",
            Self::PastEnd => "av_chunk_past_end",
            Self::StampBehind => "av_backlog_stamp_behind",
            Self::WrongEpoch { .. } => "av_chunk_key_wrong_epoch",
            Self::Crypto(_) => "av_crypto_failed",
        }
    }

    /// An invalid trailer: not the publisher's chunk.
    pub const fn is_forged(&self) -> bool {
        matches!(self, Self::TrailerInvalid | Self::TrailerMissing)
    }
}

// ---------------------------------------------------------- stream id

/// The id of a call stream: `SHA-256("ciris-edge:call-stream:v3" || u16 len ||
/// room || u16 len || publisher || join_nonce)`, from the crypto library.
///
/// `room` and `publisher` are 1 to 1024 bytes each.
pub fn stream_id(
    room: &str,
    publisher: &str,
    join_nonce: &[u8; 32],
) -> Result<StreamId, AuthError> {
    call_stream_id(room, publisher, join_nonce)
        .map(StreamId)
        .map_err(|_| AuthError::Malformed("room or publisher length"))
}

// ------------------------------------------------------------- the trailer

/// The bytes a chunk's source signature covers.
pub fn chunk_sig_message(h: &ChunkHeader, source_ms: u64, inner: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(CHUNK_SIG_DOMAIN.len() + 32 + 8 + 8 + 4 + 8 + inner.len());
    m.extend_from_slice(CHUNK_SIG_DOMAIN);
    m.extend_from_slice(&h.stream.0);
    m.extend_from_slice(&h.epoch.to_be_bytes());
    m.extend_from_slice(&h.seq.to_be_bytes());
    m.push(h.codec.byte());
    m.push(h.layer.spatial);
    m.push(h.layer.temporal);
    m.push(h.layer.quality);
    m.extend_from_slice(&source_ms.to_be_bytes());
    m.extend_from_slice(inner);
    m
}

/// A publisher's ephemeral chunk key for one `(stream, epoch)`.
pub struct ChunkSigner {
    stream: StreamId,
    epoch: u64,
    key: Ed25519Signer,
    public: [u8; 32],
}

impl std::fmt::Debug for ChunkSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChunkSigner")
            .field("epoch", &self.epoch)
            .field("public", &hex::encode(self.public))
            .finish_non_exhaustive()
    }
}

impl ChunkSigner {
    /// A fresh key for `stream` at `epoch`, seeded from `rng`.
    pub fn generate(
        rng: &mut (impl rand::RngCore + rand::CryptoRng),
        stream: StreamId,
        epoch: u64,
    ) -> Result<Self, AuthError> {
        let mut seed = Zeroizing::new([0u8; 32]);
        rng.fill_bytes(seed.as_mut_slice());
        Self::from_seed(stream, epoch, &seed)
    }

    /// A key from a fixed seed: for a witness that needs the same key twice.
    pub fn from_seed(stream: StreamId, epoch: u64, seed: &[u8; 32]) -> Result<Self, AuthError> {
        let key = Ed25519Signer::from_seed(seed).map_err(|e| AuthError::Crypto(e.to_string()))?;
        let public = key.verifying_key().to_bytes();
        Ok(Self {
            stream,
            epoch,
            key,
            public,
        })
    }

    /// The key's public half.
    pub fn public(&self) -> [u8; 32] {
        self.public
    }

    /// The stream this key signs.
    pub fn stream(&self) -> StreamId {
        self.stream
    }

    /// The epoch this key signs.
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// The trailer for a chunk: `source_ms || signature`. The signature covers
    /// the header, the source time and the inner ciphertext.
    pub fn sign(
        &self,
        h: &ChunkHeader,
        source_ms: u64,
        inner: &[u8],
    ) -> Result<[u8; TRAILER_LEN], AuthError> {
        if h.stream != self.stream || h.epoch != self.epoch {
            return Err(AuthError::WrongEpoch {
                key: self.epoch,
                chunk: h.epoch,
            });
        }
        let sig = self
            .key
            .sign(&chunk_sig_message(h, source_ms, inner))
            .map_err(|e| AuthError::Crypto(e.to_string()))?;
        let mut out = [0u8; TRAILER_LEN];
        let (ts, rest) = out.split_at_mut(CHUNK_SOURCE_TS_LEN);
        ts.copy_from_slice(&source_ms.to_be_bytes());
        if sig.len() != CHUNK_SIG_LEN {
            return Err(AuthError::Crypto(
                "an Ed25519 signature that is not 64 bytes".into(),
            ));
        }
        rest.copy_from_slice(&sig);
        Ok(out)
    }

    /// This key's [`BacklogStamp`]: the uplink is `backlog_ms` behind at
    /// `sent_ms`, with `last_sealed_seq` sealed.
    pub fn stamp_backlog(
        &self,
        sent_ms: u64,
        backlog_ms: u32,
        last_sealed_seq: u64,
    ) -> Result<BacklogStamp, AuthError> {
        let mut st = BacklogStamp {
            stream: self.stream,
            epoch: self.epoch,
            sent_ms,
            backlog_ms,
            last_sealed_seq,
            sig: [0u8; CHUNK_SIG_LEN],
        };
        let sig = self
            .key
            .sign(&st.message())
            .map_err(|e| AuthError::Crypto(e.to_string()))?;
        if sig.len() != CHUNK_SIG_LEN {
            return Err(AuthError::Crypto(
                "an Ed25519 signature that is not 64 bytes".into(),
            ));
        }
        st.sig.copy_from_slice(&sig);
        Ok(st)
    }
}

// ------------------------------------------------------- the backlog stamp

/// A publisher's signed word that its own uplink is `backlog_ms` behind, at
/// `sent_ms`, having sealed up to `last_sealed_seq` of `(stream, epoch)`.
///
/// It is signed by the stream's chunk key, so a relay checks it without the
/// stream key, forwards it byte for byte, and can never mint one. A child excuses
/// its parent's silence only on this word.
///
/// Encoding, 124 bytes: `stream[32] || u64 epoch || u64 sent_ms || u32 backlog_ms
/// || u64 last_sealed_seq || signature[64]`. The signature covers
/// `"ciris-edge:av-backlog-stamp:v1" ||` the first 60 bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct BacklogStamp {
    /// The stream.
    pub stream: StreamId,
    /// Its epoch.
    pub epoch: u64,
    /// The publisher's clock when it stamped, in milliseconds.
    pub sent_ms: u64,
    /// Its uplink's backlog then, in milliseconds.
    pub backlog_ms: u32,
    /// The highest chunk number it had sealed then.
    pub last_sealed_seq: u64,
    /// The chunk key's signature over the rest.
    pub sig: [u8; CHUNK_SIG_LEN],
}

impl std::fmt::Debug for BacklogStamp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BacklogStamp")
            .field("epoch", &self.epoch)
            .field("sent_ms", &self.sent_ms)
            .field("backlog_ms", &self.backlog_ms)
            .field("last_sealed_seq", &self.last_sealed_seq)
            .finish_non_exhaustive()
    }
}

impl BacklogStamp {
    fn head(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(STAMP_LEN - CHUNK_SIG_LEN);
        v.extend_from_slice(&self.stream.0);
        v.extend_from_slice(&self.epoch.to_be_bytes());
        v.extend_from_slice(&self.sent_ms.to_be_bytes());
        v.extend_from_slice(&self.backlog_ms.to_be_bytes());
        v.extend_from_slice(&self.last_sealed_seq.to_be_bytes());
        v
    }

    fn message(&self) -> Vec<u8> {
        let mut m = BACKLOG_STAMP_DOMAIN.to_vec();
        m.extend_from_slice(&self.head());
        m
    }

    /// The stamp's encoding.
    pub fn to_bytes(&self) -> [u8; STAMP_LEN] {
        let mut out = [0u8; STAMP_LEN];
        let head = self.head();
        let (a, b) = out.split_at_mut(head.len());
        a.copy_from_slice(&head);
        b.copy_from_slice(&self.sig);
        out
    }

    /// Parse an encoding.
    pub fn from_bytes(b: &[u8; STAMP_LEN]) -> Self {
        let u64_at = |i: usize| {
            let mut a = [0u8; 8];
            if let Some(s) = b.get(i..i + 8) {
                a.copy_from_slice(s);
            }
            u64::from_be_bytes(a)
        };
        let mut stream = [0u8; 32];
        stream.copy_from_slice(b.get(..32).unwrap_or(&[0u8; 32]));
        let mut bl = [0u8; 4];
        bl.copy_from_slice(b.get(48..52).unwrap_or(&[0u8; 4]));
        let mut sig = [0u8; CHUNK_SIG_LEN];
        sig.copy_from_slice(b.get(60..).unwrap_or(&[0u8; CHUNK_SIG_LEN]));
        Self {
            stream: StreamId(stream),
            epoch: u64_at(32),
            sent_ms: u64_at(40),
            backlog_ms: u32::from_be_bytes(bl),
            last_sealed_seq: u64_at(52),
            sig,
        }
    }
}

// ------------------------------------------------------------ codec map

/// A registered codec token a binding names. The chunk header's codec byte
/// carries only the layer class; the binding names the codec of each class.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CodecToken {
    /// AV1 under the scalable class.
    Av1,
    /// H.264 under the temporal-layered class.
    H264,
    /// Opus audio under the opaque class.
    Opus,
}

impl CodecToken {
    /// Every registered token.
    pub const ALL: [Self; 3] = [Self::Av1, Self::H264, Self::Opus];

    /// The token's wire spelling.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Av1 => "av1",
            Self::H264 => "h264",
            Self::Opus => "opus",
        }
    }

    /// The token for a wire spelling, or `None` for an unregistered one.
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|t| t.as_str() == s)
    }

    /// The layer class the codec rides under.
    pub const fn class(self) -> CodecClass {
        match self {
            Self::Av1 => CodecClass::Svc,
            Self::H264 => CodecClass::TemporalLayered,
            Self::Opus => CodecClass::Opaque,
        }
    }
}

/// One codec token as a binding carries it: printable ASCII, 1 to
/// [`MAX_TOKEN_LEN`] bytes. A token this build does not know is kept as written.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Token(String);

impl Token {
    /// The token spelled `s`.
    pub fn new(s: &str) -> Result<Self, AuthError> {
        let b = s.as_bytes();
        if b.is_empty() || b.len() > MAX_TOKEN_LEN || !b.iter().all(u8::is_ascii_graphic) {
            return Err(AuthError::Malformed("codec token"));
        }
        Ok(Self(s.to_owned()))
    }

    /// Its spelling.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The registered token it spells, if this build knows it.
    pub fn known(&self) -> Option<CodecToken> {
        CodecToken::parse(&self.0)
    }
}

impl From<CodecToken> for Token {
    fn from(t: CodecToken) -> Self {
        Self(t.as_str().to_owned())
    }
}

impl std::fmt::Debug for Token {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}", self.0)
    }
}

/// What a codec map says of one layer class on this receiver.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClassCodec {
    /// The map names no codec for the class: its chunks are refused.
    Absent,
    /// A registered codec this build decodes.
    Known(CodecToken),
    /// A token this build does not know: the binding stands and this receiver
    /// drops the class's chunks, counted.
    Undecodable,
}

/// A binding's codec map: one token per layer class the stream uses, sorted by
/// class, no class twice. A registered token must sit under its own class; an
/// unregistered one binds as an undecodable class, so a codec registered later
/// never takes the audio away from an older receiver. Fixed for the stream's
/// life.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CodecMap {
    items: Vec<(u8, Token)>,
}

impl CodecMap {
    /// The map of registered `tokens`, each under its class.
    pub fn new(tokens: impl IntoIterator<Item = CodecToken>) -> Result<Self, AuthError> {
        Self::with_entries(
            tokens
                .into_iter()
                .map(|t| (t.class().byte(), Token::from(t))),
        )
    }

    /// The map of raw `(class, token)` entries as a binding carries them.
    pub fn with_entries(entries: impl IntoIterator<Item = (u8, Token)>) -> Result<Self, AuthError> {
        let mut v: Vec<(u8, Token)> = entries.into_iter().collect();
        v.sort_by_key(|(c, _)| *c);
        if v.is_empty() || v.len() > MAX_CODEC_CLASSES {
            return Err(AuthError::Malformed("codec map size"));
        }
        if v.windows(2).any(|w| match w {
            [a, b] => a.0 == b.0,
            _ => false,
        }) {
            return Err(AuthError::Malformed("codec map class twice"));
        }
        if v.iter()
            .any(|(c, t)| t.known().is_some_and(|k| k.class().byte() != *c))
        {
            return Err(AuthError::Malformed("codec class"));
        }
        Ok(Self { items: v })
    }

    /// The map as the library read it. An empty list is no map.
    fn from_wire(list: Vec<(u8, String)>) -> Result<Option<Self>, AuthError> {
        if list.is_empty() {
            return Ok(None);
        }
        let mut v = Vec::with_capacity(list.len());
        for (c, t) in list {
            v.push((c, Token::new(&t)?));
        }
        Self::with_entries(v).map(Some)
    }

    /// The entries, sorted by class.
    pub fn entries(&self) -> &[(u8, Token)] {
        &self.items
    }

    /// What the map says of the class byte `class` on this receiver.
    pub fn class_codec(&self, class: u8) -> ClassCodec {
        match self.items.iter().find(|(c, _)| *c == class) {
            None => ClassCodec::Absent,
            Some((_, t)) => t.known().map_or(ClassCodec::Undecodable, ClassCodec::Known),
        }
    }

    fn encode(&self, out: &mut Vec<u8>) -> Result<(), AuthError> {
        out.push(
            u8::try_from(self.items.len()).map_err(|_| AuthError::Malformed("codec map size"))?,
        );
        for (class, token) in &self.items {
            out.push(*class);
            let len = u16::try_from(token.as_str().len())
                .map_err(|_| AuthError::Malformed("codec token"))?;
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(token.as_str().as_bytes());
        }
        Ok(())
    }
}

impl std::fmt::Display for CodecMap {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let parts: Vec<String> = self
            .items
            .iter()
            .map(|(c, t)| format!("{c:#04x}:{}", t.as_str()))
            .collect();
        write!(f, "{{{}}}", parts.join(","))
    }
}

// ------------------------------------------------------------ the binding

/// How a stream ended, in the publisher's own signed word. A receiver acts on a
/// leave only from this verified field, never from an unsigned control frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SignedEnd {
    /// The attendee left the call. Wire byte 1.
    Left,
    /// The attendee's app went to the background. Wire byte 2.
    Backgrounded,
    /// This stream ended and nothing more: not a leave. Wire byte 3.
    Ended,
}

impl SignedEnd {
    const fn byte(self) -> u8 {
        match self {
            Self::Left => 1,
            Self::Backgrounded => 2,
            Self::Ended => 3,
        }
    }

    /// Whether this end says the member left, not only the stream.
    pub const fn is_leave(self) -> bool {
        !matches!(self, Self::Ended)
    }

    const fn from_lib(e: lib::StreamEnd) -> Self {
        match e {
            lib::StreamEnd::Left => Self::Left,
            lib::StreamEnd::Backgrounded => Self::Backgrounded,
            lib::StreamEnd::Ended => Self::Ended,
        }
    }
}

/// A signed end and the last chunk number sealed in the epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EndStatement {
    /// How the stream ended.
    pub how: SignedEnd,
    /// The last chunk number sealed in the epoch, or [`FINAL_SEQ_NONE`]. A relay
    /// cannot drop the tail unseen, and nothing past it plays.
    pub final_seq: u64,
}

/// What the stream is to a receiver's layout. It gates nothing: not admission,
/// keys, sealing, the trailer or shedding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StreamKind {
    /// A camera or a microphone. Wire byte 0. An unknown byte reads as this.
    Media,
    /// A shared desktop or window. Wire byte 1.
    Share,
}

/// Whether every non-opaque chunk of the stream carries the 8-byte fragment
/// marker. Fixed per `(stream, epoch)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Framing {
    /// One media frame per chunk, no marker. Wire byte 0.
    None,
    /// The marker `frag_index u16 || frag_count u16 || frame_seq u32` leads the
    /// plaintext. Wire byte 1.
    Fragments,
}

/// How a stream is held to account.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Profile {
    /// No stream head. Wire byte 0.
    BestEffort,
    /// A signed head at least every `head_interval_s` seconds, which is at least
    /// 30. Wire byte 1, then the interval as a u32.
    Accountable {
        /// The most seconds between heads.
        head_interval_s: u32,
    },
}

/// The least head interval an accountable binding states, in seconds.
pub const HEAD_INTERVAL_FLOOR_S: u32 = lib::HEAD_INTERVAL_FLOOR_SECS;

/// A publisher's signed statement that `chunk_key` signs its stream's chunks in
/// `epoch`.
///
/// Layout, version 0x02, all integers big-endian:
///
/// ```text
/// version u8 0x02
/// room u16 len || utf8, 1..=1024
/// publisher u16 len || utf8, 1..=1024
/// join_nonce 32 || stream_id 32 || epoch u64 || chunk_key 32
/// codec map: u8 count 0..=8, then count x (class u8 || u16 len || ascii token 1..=32)
/// replaces: u8 0, or u8 1 || stream_id 32
/// end: u8 0, or u8 1..=3 || final_seq u64
/// kind u8 || framing u8 || profile u8 [|| head_interval_s u32 when profile is 1]
/// signature: u16 3373 || composite
/// ```
///
/// The signature covers `"ciris-edge:av-stream-key:v2" ||` everything before it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamKeyBinding {
    /// The room the call lives in.
    pub room: RoomRef,
    /// The publisher's federation key id: the member whose stream it is.
    pub publisher: PeerRef,
    /// The join nonce the stream id is derived from.
    pub join_nonce: [u8; 32],
    /// The stream.
    pub stream: StreamId,
    /// The epoch the chunk key signs. It is the call group's epoch.
    pub epoch: u64,
    /// The Ed25519 public key that signs the stream's chunks in `epoch`.
    pub chunk_key: [u8; 32],
    /// The codec of each layer class. `None` names no codec, which is allowed
    /// only with `replaces` or `end`.
    pub codecs: Option<CodecMap>,
    /// The publisher's earlier stream this one replaces.
    pub replaces: Option<StreamId>,
    /// The publisher's signed word that the stream ends.
    pub end: Option<EndStatement>,
    /// The stream's kind.
    pub kind: StreamKind,
    /// The stream's framing.
    pub framing: Framing,
    /// How the stream is held to account.
    pub profile: Profile,
}

/// Something that signs a binding. It names no key store: the caller bridges its
/// own signer, which may be sealed hardware.
pub trait BindingSigner {
    /// The composite signature of CC 2.6.1.7 over `msg`: 3373 bytes.
    fn sign_composite(&self, msg: &[u8]) -> Result<Vec<u8>, AuthError>;
}

impl BindingSigner for CompositeSigningKey {
    fn sign_composite(&self, msg: &[u8]) -> Result<Vec<u8>, AuthError> {
        self.sign(msg).map_err(|e| AuthError::Crypto(e.to_string()))
    }
}

/// A binding as parsed: the binding, and what its signature covers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedBinding {
    /// The binding.
    pub binding: StreamKeyBinding,
    /// The bytes the signature covers: the label and the body.
    pub signed: Vec<u8>,
    /// The composite signature, 3373 bytes.
    pub signature: Vec<u8>,
}

fn put_text(out: &mut Vec<u8>, s: &str) -> Result<(), AuthError> {
    if s.is_empty() || s.len() > MAX_ID_LEN {
        return Err(AuthError::Malformed("id length"));
    }
    let len = u16::try_from(s.len()).map_err(|_| AuthError::Malformed("id length"))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(s.as_bytes());
    Ok(())
}

fn map_lib_error(e: lib::BindingError) -> AuthError {
    match e {
        lib::BindingError::TooLarge => AuthError::Malformed("too long"),
        lib::BindingError::Truncated => AuthError::Malformed("truncated"),
        lib::BindingError::TrailingBytes => AuthError::Malformed("trailing bytes"),
        lib::BindingError::Version => AuthError::Malformed("version"),
        lib::BindingError::Malformed(w) => AuthError::Malformed(w),
        lib::BindingError::StreamIdMismatch => AuthError::StreamNotDerived,
        lib::BindingError::HeadIntervalBelowFloor => AuthError::Malformed("head interval"),
        lib::BindingError::BadSignature => AuthError::SignatureUnverified,
        _ => AuthError::Malformed("binding"),
    }
}

impl StreamKeyBinding {
    /// The bytes before the signature: the body the signature covers, after the
    /// label.
    pub fn body(&self) -> Result<Vec<u8>, AuthError> {
        let mut out = Vec::with_capacity(256);
        out.push(BINDING_VERSION);
        put_text(&mut out, &self.room)?;
        put_text(&mut out, &self.publisher.0)?;
        out.extend_from_slice(&self.join_nonce);
        out.extend_from_slice(&self.stream.0);
        out.extend_from_slice(&self.epoch.to_be_bytes());
        out.extend_from_slice(&self.chunk_key);
        match &self.codecs {
            Some(map) => map.encode(&mut out)?,
            None => out.push(0),
        }
        match self.replaces {
            Some(old) => {
                out.push(1);
                out.extend_from_slice(&old.0);
            }
            None => out.push(0),
        }
        match self.end {
            Some(e) => {
                out.push(e.how.byte());
                out.extend_from_slice(&e.final_seq.to_be_bytes());
            }
            None => out.push(0),
        }
        out.push(match self.kind {
            StreamKind::Media => 0,
            StreamKind::Share => 1,
        });
        out.push(match self.framing {
            Framing::None => 0,
            Framing::Fragments => 1,
        });
        match self.profile {
            Profile::BestEffort => out.push(0),
            Profile::Accountable { head_interval_s } => {
                if head_interval_s < HEAD_INTERVAL_FLOOR_S {
                    return Err(AuthError::Malformed("head interval"));
                }
                out.push(1);
                out.extend_from_slice(&head_interval_s.to_be_bytes());
            }
        }
        Ok(out)
    }

    /// The bytes the publisher's signature covers: the label, then the body.
    pub fn signed_bytes(&self) -> Result<Vec<u8>, AuthError> {
        let mut m = BINDING_DOMAIN.to_vec();
        m.extend_from_slice(&self.body()?);
        Ok(m)
    }

    /// Sign this binding and return its encoding.
    ///
    /// It refuses a binding whose stream id is not derived from its room,
    /// publisher and nonce, so the signer never signs a lie about whose stream
    /// this is.
    pub fn sign(&self, signer: &dyn BindingSigner) -> Result<Vec<u8>, AuthError> {
        if stream_id(&self.room, &self.publisher.0, &self.join_nonce)? != self.stream {
            return Err(AuthError::StreamNotDerived);
        }
        let mut out = self.body()?;
        let mut msg = BINDING_DOMAIN.to_vec();
        msg.extend_from_slice(&out);
        let sig = signer.sign_composite(&msg)?;
        if sig.len() != BINDING_SIG_LEN {
            return Err(AuthError::Crypto(
                "a composite signature that is not 3373 bytes".into(),
            ));
        }
        out.extend_from_slice(
            &u16::try_from(BINDING_SIG_LEN)
                .unwrap_or(u16::MAX)
                .to_be_bytes(),
        );
        out.extend_from_slice(&sig);
        if out.len() > MAX_BINDING_LEN {
            return Err(AuthError::Malformed("too long"));
        }
        Ok(out)
    }

    /// Parse an encoding. The layout, the lengths, the codec map and the stream
    /// id are checked here; the signature is not.
    pub fn parse(bytes: &[u8]) -> Result<ParsedBinding, AuthError> {
        if bytes.len() > MAX_BINDING_LEN {
            return Err(AuthError::Malformed("too long"));
        }
        let l = lib::parse_stream_key_binding(bytes).map_err(map_lib_error)?;
        let codecs = CodecMap::from_wire(l.codecs)?;
        let mut signed = BINDING_DOMAIN.to_vec();
        signed.extend_from_slice(&l.body);
        let binding = StreamKeyBinding {
            room: Arc::from(l.room.as_str()),
            publisher: PeerRef::new(&l.publisher),
            join_nonce: l.join_nonce,
            stream: StreamId(l.stream_id),
            epoch: l.epoch,
            chunk_key: l.chunk_key,
            codecs,
            replaces: l.replaces.map(StreamId),
            end: l.end.map(|(how, final_seq)| EndStatement {
                how: SignedEnd::from_lib(how),
                final_seq,
            }),
            kind: if l.kind == 1 {
                StreamKind::Share
            } else {
                StreamKind::Media
            },
            framing: if l.framing == 1 {
                Framing::Fragments
            } else {
                Framing::None
            },
            profile: match l.head_interval_s {
                Some(head_interval_s) => Profile::Accountable { head_interval_s },
                None => Profile::BestEffort,
            },
        };
        Ok(ParsedBinding {
            binding,
            signed,
            signature: l.signature,
        })
    }

    /// The id of an encoded binding: the first 8 bytes of its SHA-256.
    pub fn id_of(wire: &[u8]) -> [u8; BINDING_ID_LEN] {
        let d = Sha256::digest(wire);
        let mut id = [0u8; BINDING_ID_LEN];
        id.copy_from_slice(d.get(..BINDING_ID_LEN).unwrap_or(&[0u8; BINDING_ID_LEN]));
        id
    }
}

// ----------------------------------------------------------- the roster seam

/// The store's answer to "is this publisher a member of the room", as plain
/// values. The library never parses a roster or a key row: the caller asks its
/// store and hands the answer in.
#[derive(Debug, Clone)]
pub enum MemberAnswer {
    /// A member now, with the index the caller gave it and the key that
    /// verifies the publisher's binding signature.
    Member {
        /// The member's index in the call's roster.
        ix: MemberIx,
        /// The member's composite verifying key (ML-DSA-65 then Ed25519).
        key: Box<CompositePublicKey>,
        /// The roster version the answer is read at.
        roster_version: u64,
    },
    /// Not a member.
    NotMember,
    /// The store cannot answer yet. The binding keeps waiting, and is never
    /// read as a refusal.
    Waiting,
}

// ------------------------------------------------------------- the table

/// What an installed binding came to, as the caller reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bound {
    /// The stream.
    pub stream: StreamId,
    /// The epoch bound.
    pub epoch: u64,
    /// The publisher's roster index.
    pub publisher: MemberIx,
    /// The stream's kind.
    pub kind: StreamKind,
    /// The stream's framing.
    pub framing: Framing,
    /// The signed end this binding carries, if any.
    pub end: Option<EndStatement>,
}

/// What [`Bindings::accept`] did with a binding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Accepted {
    /// Verified now and installed, on a cached roster answer.
    Installed(Bound),
    /// Already verified on an earlier copy and still held: nothing new.
    Known(Bound),
    /// The binding passed the checks that need no store and waits for the
    /// answer about `publisher`. The caller asks its store once, then calls
    /// [`Bindings::on_member`]. It is not refused.
    NeedMember {
        /// Whose membership to ask about.
        publisher: PeerRef,
    },
    /// The binding waits behind a question already asked about its publisher.
    Held,
}

/// What a verified chunk is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Authentic {
    /// The publisher's roster index.
    pub publisher: MemberIx,
    /// The publisher's signed source time, in milliseconds.
    pub source_ms: u64,
    /// The stream's framing.
    pub framing: Framing,
    /// The stream's kind.
    pub kind: StreamKind,
}

/// What [`Bindings`] counted.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct AuthCounts {
    /// Chunks whose signature verified.
    pub verified: u64,
    /// Chunks dropped for an invalid trailer.
    pub forged: u64,
    /// Chunks dropped for want of a bound key.
    pub unbound: u64,
    /// Bindings verified and installed.
    pub bindings_installed: u64,
    /// Bindings refused.
    pub bindings_refused: u64,
    /// Chunks dropped because their class's codec is not known here.
    pub undecodable: u64,
    /// Chunks refused for being past their stream's signed end.
    pub past_end: u64,
    /// Signed ends whose tail never fully arrived.
    pub truncated: u64,
    /// Stamps that verified but were behind the highest chunk verified.
    pub stamps_behind: u64,
    /// Bindings placed in the pending table for the roster.
    pub bindings_held: u64,
    /// Pending bindings that ended unanswered.
    pub holds_expired: u64,
    /// Pending bindings dropped because a table was full.
    pub holds_dropped: u64,
}

struct BoundKey {
    publisher: MemberIx,
    key: [u8; 32],
    framing: Framing,
    kind: StreamKind,
    end: Option<EndStatement>,
    wire: Arc<[u8]>,
}

struct Pending {
    id: [u8; BINDING_ID_LEN],
    link: u64,
    publisher: PeerRef,
    wire: Arc<[u8]>,
    deadline_ms: u64,
}

/// The bound-key table of one call: the verified bindings of its streams, at
/// most the two newest epochs of each stream and [`MAX_STREAMS_PER_PUBLISHER`]
/// streams per publisher.
///
/// It is pure apart from signature arithmetic, the clock comes in as `now_ms`,
/// and every table in it is bounded.
pub struct Bindings {
    room: RoomRef,
    bound: HashMap<(StreamId, u64), BoundKey>,
    streams: HashMap<MemberIx, VecDeque<StreamId>>,
    seen: VecDeque<[u8; BINDING_ID_LEN]>,
    codecs: HashMap<StreamId, CodecMap>,
    ended: HashMap<StreamId, (u64, u64)>,
    ended_order: VecDeque<StreamId>,
    truncated: HashSet<StreamId>,
    retired: HashSet<StreamId>,
    highest: HashMap<(StreamId, u64), u64>,
    pending: VecDeque<Pending>,
    /// What the last answer about a publisher installed, and the link each
    /// had come on. No more than were pending.
    finished_from: Vec<(StreamId, u64)>,
    members: HashMap<PeerRef, (MemberIx, CompositePublicKey)>,
    counts: AuthCounts,
}

impl Bindings {
    /// No bindings yet, for the call in `room`.
    pub fn new(room: RoomRef) -> Self {
        Self {
            room,
            bound: HashMap::new(),
            streams: HashMap::new(),
            seen: VecDeque::new(),
            codecs: HashMap::new(),
            ended: HashMap::new(),
            ended_order: VecDeque::new(),
            truncated: HashSet::new(),
            retired: HashSet::new(),
            highest: HashMap::new(),
            pending: VecDeque::new(),
            finished_from: Vec::new(),
            members: HashMap::new(),
            counts: AuthCounts::default(),
        }
    }

    /// The room this table is for.
    pub fn room(&self) -> &RoomRef {
        &self.room
    }

    /// The counters so far.
    pub fn counts(&self) -> AuthCounts {
        self.counts
    }

    /// Take one encoded binding that arrived on `link`.
    ///
    /// Steps 1 to 4 of the acceptance order run here, cheap checks first: parse
    /// (which re-derives the stream id), the seen ring, a signed end, the room.
    /// Step 5 needs the store. When this node already holds a current answer for
    /// the publisher, steps 5 to 7 run now. Otherwise the binding waits in the
    /// pending table and [`Accepted::NeedMember`] names who to ask. A refusal is
    /// not remembered, because its cause may pass.
    pub fn accept(&mut self, now_ms: u64, link: u64, bytes: &[u8]) -> Result<Accepted, AuthError> {
        let parsed = match StreamKeyBinding::parse(bytes) {
            Ok(p) => p,
            Err(e) => return Err(self.refused(e)),
        };
        let b = &parsed.binding;
        let wire: Arc<[u8]> = Arc::from(bytes);
        let id = StreamKeyBinding::id_of(&wire);
        if self.seen.contains(&id) {
            if let Some(known) = self.bound_view(b.stream, b.epoch) {
                return Ok(Accepted::Known(known));
            }
        }
        // A signed end is final: a later binding costs no signature check.
        if self.ended.contains_key(&b.stream) {
            return Err(self.refused(AuthError::StreamEnded));
        }
        if b.room != self.room {
            return Err(self.refused(AuthError::OtherRoom));
        }
        if let Some((ix, key)) = self.members.get(&b.publisher).cloned() {
            return match self.finish(&parsed, &wire, ix, &key) {
                Ok(bound) => Ok(Accepted::Installed(bound)),
                Err(e) => Err(self.refused(e)),
            };
        }
        let asked = self.pending.iter().any(|p| p.publisher == b.publisher);
        self.hold(now_ms, link, id, b.publisher.clone(), &wire);
        Ok(if asked {
            Accepted::Held
        } else {
            Accepted::NeedMember {
                publisher: b.publisher.clone(),
            }
        })
    }

    /// The store answered about `publisher`. Every binding waiting on that
    /// publisher is finished: installed, or refused, or kept waiting when the
    /// answer is [`MemberAnswer::Waiting`].
    pub fn on_member(
        &mut self,
        publisher: &PeerRef,
        answer: &MemberAnswer,
    ) -> Vec<Result<Bound, AuthError>> {
        let mut out = Vec::new();
        self.finished_from.clear();
        let waiting: Vec<Pending> = {
            let (mine, rest): (VecDeque<Pending>, VecDeque<Pending>) =
                std::mem::take(&mut self.pending)
                    .into_iter()
                    .partition(|p| &p.publisher == publisher);
            self.pending = rest;
            mine.into()
        };
        match answer {
            MemberAnswer::Waiting => {
                self.pending.extend(waiting);
            }
            MemberAnswer::NotMember => {
                self.members.remove(publisher);
                for _ in waiting {
                    out.push(Err(self.refused(AuthError::PublisherNotMember)));
                }
            }
            MemberAnswer::Member { ix, key, .. } => {
                if self.members.len() >= MAX_ROSTER_CACHE {
                    self.members.clear();
                }
                self.members
                    .insert(publisher.clone(), (*ix, (**key).clone()));
                for p in waiting {
                    let parsed = match StreamKeyBinding::parse(&p.wire) {
                        Ok(x) => x,
                        Err(e) => {
                            out.push(Err(self.refused(e)));
                            continue;
                        }
                    };
                    match self.finish(&parsed, &p.wire, *ix, key) {
                        Ok(bound) => {
                            self.finished_from.push((bound.stream, p.link));
                            out.push(Ok(bound));
                        }
                        Err(e) => out.push(Err(self.refused(e))),
                    }
                }
            }
        }
        out
    }

    /// The bindings the last [`Self::on_member`] installed, each with the
    /// link it had come on (what [`Self::accept`] was given).
    pub fn take_finished_from(&mut self) -> Vec<(StreamId, u64)> {
        std::mem::take(&mut self.finished_from)
    }

    /// Who may publish may have changed: no answer held is used again, and
    /// whoever has a binding waiting is to be asked about once more.
    pub fn ask_again(&mut self) -> Vec<PeerRef> {
        self.members.clear();
        let mut who: Vec<PeerRef> = Vec::new();
        for p in &self.pending {
            if !who.contains(&p.publisher) {
                who.push(p.publisher.clone());
            }
        }
        who
    }

    /// Refuse every pending binding whose deadline has passed, by name
    /// (`av_binding_hold_expired`). Call it on a tick.
    pub fn expire(&mut self, now_ms: u64) -> Vec<AuthError> {
        let mut out = Vec::new();
        let (dead, live): (VecDeque<Pending>, VecDeque<Pending>) =
            std::mem::take(&mut self.pending)
                .into_iter()
                .partition(|p| now_ms >= p.deadline_ms);
        self.pending = live;
        for _ in dead {
            self.counts.holds_expired += 1;
            out.push(self.refused(AuthError::HoldExpired));
        }
        out
    }

    /// The roster changed: forget every cached answer, so the next binding asks
    /// again, and hand back the publishers of the bindings still held so the
    /// caller can re-ask for them.
    pub fn roster_changed(&mut self) {
        self.members.clear();
    }

    /// The earliest deadline among the pending bindings, for the caller's timer.
    pub fn next_deadline(&self) -> Option<u64> {
        self.pending.iter().map(|p| p.deadline_ms).min()
    }

    /// How many bindings wait for the store.
    pub fn held_len(&self) -> usize {
        self.pending.len()
    }

    fn refused(&mut self, e: AuthError) -> AuthError {
        self.counts.bindings_refused += 1;
        e
    }

    fn hold(
        &mut self,
        now_ms: u64,
        link: u64,
        id: [u8; BINDING_ID_LEN],
        publisher: PeerRef,
        wire: &Arc<[u8]>,
    ) {
        if self.pending.iter().any(|p| p.id == id) {
            return;
        }
        let on_link = self.pending.iter().filter(|p| p.link == link).count();
        if on_link >= BINDINGS_PENDING_PER_LINK {
            if let Some(at) = self.pending.iter().position(|p| p.link == link) {
                self.pending.remove(at);
                self.counts.holds_dropped += 1;
            }
        }
        if self.pending.len() >= BINDINGS_PENDING_PER_CALL {
            self.pending.pop_front();
            self.counts.holds_dropped += 1;
        }
        self.counts.bindings_held += 1;
        self.pending.push_back(Pending {
            id,
            link,
            publisher,
            wire: Arc::clone(wire),
            deadline_ms: now_ms.saturating_add(BINDING_HOLD_MS),
        });
    }

    fn bound_view(&self, stream: StreamId, epoch: u64) -> Option<Bound> {
        self.bound.get(&(stream, epoch)).map(|b| Bound {
            stream,
            epoch,
            publisher: b.publisher,
            kind: b.kind,
            framing: b.framing,
            end: b.end,
        })
    }

    /// Steps 6 and 7: the signature, then install.
    fn finish(
        &mut self,
        parsed: &ParsedBinding,
        wire: &Arc<[u8]>,
        ix: MemberIx,
        key: &CompositePublicKey,
    ) -> Result<Bound, AuthError> {
        let b = &parsed.binding;
        if key.verify(&parsed.signed, &parsed.signature).is_err() {
            return Err(AuthError::SignatureUnverified);
        }
        self.install(b, Arc::clone(wire), ix)?;
        self.remember(StreamKeyBinding::id_of(wire));
        self.counts.bindings_installed += 1;
        Ok(self.bound_view(b.stream, b.epoch).unwrap_or(Bound {
            // The binding ended its stream: it is bound only until its verdict.
            stream: b.stream,
            epoch: b.epoch,
            publisher: ix,
            kind: b.kind,
            framing: b.framing,
            end: b.end,
        }))
    }

    fn remember(&mut self, id: [u8; BINDING_ID_LEN]) {
        if self.seen.len() >= SEEN_IDS {
            self.seen.pop_front();
        }
        self.seen.push_back(id);
    }

    /// Install a VERIFIED binding. It keeps the two newest epochs of its stream
    /// and the publisher's newest streams.
    #[allow(clippy::too_many_lines)] // the install's rules, in order, in one place
    pub(crate) fn install(
        &mut self,
        binding: &StreamKeyBinding,
        wire: Arc<[u8]>,
        publisher: MemberIx,
    ) -> Result<(), AuthError> {
        let stream = binding.stream;
        let epoch = binding.epoch;
        // A signed end is final: no further binding for the stream.
        if self.ended.contains_key(&stream) {
            return Err(AuthError::StreamEnded);
        }
        let mut epochs: Vec<u64> = self
            .bound
            .keys()
            .filter(|(s, _)| *s == stream)
            .map(|(_, e)| *e)
            .collect();
        epochs.sort_unstable();
        if epochs.len() >= EPOCHS_PER_STREAM
            && epochs
                .get(epochs.len() - EPOCHS_PER_STREAM)
                .is_some_and(|oldest_kept| epoch < *oldest_kept)
        {
            return Err(AuthError::StaleEpoch(epoch));
        }
        // One codec map per stream for its life: a binding naming another map
        // is refused in any epoch. A codec change is a new join nonce, hence a
        // new stream.
        if let Some(got) = &binding.codecs {
            if let Some(held) = self.codecs.get(&stream) {
                if held != got {
                    return Err(AuthError::CodecChanged {
                        held: held.to_string(),
                        got: got.to_string(),
                    });
                }
            }
        }
        // The table is bounded: a new stream that would need a slot no eviction
        // makes is refused.
        let known_stream = self
            .streams
            .get(&publisher)
            .is_some_and(|l| l.contains(&stream));
        if !known_stream && binding.end.is_none() {
            let mine = self.streams.get(&publisher).map_or(0, VecDeque::len);
            let all: usize = self.streams.values().map(VecDeque::len).sum();
            if mine < MAX_STREAMS_PER_PUBLISHER && all >= MAX_STREAMS {
                return Err(AuthError::TableFull);
            }
        }
        if let Some(got) = &binding.codecs {
            self.codecs.entry(stream).or_insert_with(|| got.clone());
        }
        self.bound.insert(
            (stream, epoch),
            BoundKey {
                publisher,
                key: binding.chunk_key,
                framing: binding.framing,
                kind: binding.kind,
                end: binding.end,
                wire,
            },
        );
        // The two newest epochs of the stream.
        epochs.push(epoch);
        epochs.sort_unstable();
        epochs.dedup();
        if epochs.len() > EPOCHS_PER_STREAM {
            let drop_n = epochs.len() - EPOCHS_PER_STREAM;
            for e in epochs.iter().take(drop_n) {
                self.bound.remove(&(stream, *e));
                self.highest.remove(&(stream, *e));
            }
        }
        // A replacement retires the stream it names (the same publisher's).
        if let Some(old) = binding.replaces.filter(|o| *o != stream) {
            if self
                .streams
                .get(&publisher)
                .is_some_and(|l| l.contains(&old))
            {
                self.retired.insert(old);
            }
        }
        // The publisher's newest streams. An ended stream leaves the list, so
        // ending a share never pushes out the camera.
        let evicted = {
            let list = self.streams.entry(publisher).or_default();
            list.retain(|s| *s != stream);
            if binding.end.is_none() {
                list.push_back(stream);
            }
            if list.len() > MAX_STREAMS_PER_PUBLISHER {
                // The oldest retired stream goes first; a live one only when
                // none is retired.
                let retired = &self.retired;
                let at = list.iter().position(|s| retired.contains(s)).unwrap_or(0);
                list.remove(at)
            } else {
                None
            }
        };
        if let Some(old) = evicted {
            self.retired.remove(&old);
            self.bound.retain(|(s, _), _| *s != old);
            self.codecs.remove(&old);
            self.highest.retain(|(s, _), _| *s != old);
        }
        // The signed end. Whether its tail arrived is settled later: chunks up
        // to `final_seq` still in flight when the end lands are not a truncation.
        if let Some(end) = binding.end {
            self.ended.insert(stream, (epoch, end.final_seq));
            self.ended_order.push_back(stream);
            while self.ended_order.len() > ENDED_REMEMBERED {
                if let Some(old) = self.ended_order.pop_front() {
                    self.ended.remove(&old);
                    self.truncated.remove(&old);
                    self.highest.retain(|(s, _), _| *s != old);
                }
            }
        }
        Ok(())
    }

    /// The truncation verdict on `stream`'s signed end, taken once the reorder
    /// window after the end has passed: `true` when this receiver never verified
    /// a chunk up to the end's `final_seq`. Only chunks at or below it count.
    /// Counted once per stream. `false` for a stream with no verified end, or an
    /// end that names no tail. Past the verdict nothing of the stream plays: its
    /// keys go.
    pub fn settle_end(&mut self, stream: StreamId) -> bool {
        let Some((epoch, final_seq)) = self.ended.get(&stream).copied() else {
            return false;
        };
        let got = self.highest.get(&(stream, epoch)).copied();
        let short = final_seq != FINAL_SEQ_NONE && got.is_none_or(|h| h < final_seq);
        if short && self.truncated.insert(stream) {
            self.counts.truncated += 1;
        }
        self.bound.retain(|(s, _), _| *s != stream);
        self.codecs.remove(&stream);
        short
    }

    /// Check a backlog stamp as a chunk is checked: by the bound chunk key of its
    /// `(stream, epoch)`, without the stream key. Returns its publisher.
    ///
    /// A stamp under no bound key is `ChunkUnbound`. A bad signature is
    /// `TrailerInvalid`. A stamp whose `last_sealed_seq` is under the highest
    /// chunk verified is `StampBehind`: the publisher did sign it, chunks have
    /// since passed it, and it is counted apart from forgeries. The signature is
    /// judged first.
    pub fn check_stamp(&mut self, stamp: &BacklogStamp) -> Result<MemberIx, AuthError> {
        let Some(bound) = self.bound.get(&(stamp.stream, stamp.epoch)) else {
            self.counts.unbound += 1;
            return Err(AuthError::ChunkUnbound);
        };
        let (key, publisher) = (bound.key, bound.publisher);
        let ok = Ed25519Verifier::new()
            .verify_strict(&key, &stamp.message(), &stamp.sig)
            .unwrap_or(false);
        if !ok {
            self.counts.forged += 1;
            return Err(AuthError::TrailerInvalid);
        }
        let behind = self
            .highest
            .get(&(stamp.stream, stamp.epoch))
            .is_some_and(|h| stamp.last_sealed_seq < *h);
        if behind {
            self.counts.stamps_behind += 1;
            return Err(AuthError::StampBehind);
        }
        Ok(publisher)
    }

    /// **The per-chunk check** (stage 4 of the receive path): the chunk's
    /// signature under the key bound to its `(stream, epoch)`.
    ///
    /// `opened` is what the outer hop open returned: `inner ciphertext ||
    /// 72-byte trailer`. It is a map lookup and one strict Ed25519 verify. The
    /// signature is judged before anything changes, so a forged chunk moves no
    /// state. Then the stream's codec map and signed end are applied. A relay
    /// calls this and re-seals the same inner bytes and trailer for the next hop.
    /// It never needs the stream key.
    pub fn check(&mut self, h: &ChunkHeader, opened: &[u8]) -> Result<Authentic, AuthError> {
        let Some(bound) = self.bound.get(&(h.stream, h.epoch)) else {
            self.counts.unbound += 1;
            return Err(AuthError::ChunkUnbound);
        };
        let (key, publisher, framing, kind) =
            (bound.key, bound.publisher, bound.framing, bound.kind);
        let Some((inner, trailer)) = split_opened(opened) else {
            self.counts.forged += 1;
            return Err(AuthError::TrailerMissing);
        };
        let source_ms = trailer_source_ms(trailer);
        let ok = Ed25519Verifier::new()
            .verify_strict(
                &key,
                &chunk_sig_message(h, source_ms, inner),
                &trailer_signature(trailer),
            )
            .unwrap_or(false);
        if !ok {
            self.counts.forged += 1;
            return Err(AuthError::TrailerInvalid);
        }
        // A stream that named its codecs carries only those classes; a class
        // whose codec this build does not know is dropped here.
        if let Some(map) = self.codecs.get(&h.stream) {
            match map.class_codec(h.codec.byte()) {
                ClassCodec::Absent => {
                    self.counts.unbound += 1;
                    return Err(AuthError::ClassUnlisted);
                }
                ClassCodec::Undecodable => {
                    self.counts.undecodable += 1;
                    return Err(AuthError::ClassUndecodable);
                }
                ClassCodec::Known(_) => {}
            }
        }
        // Nothing past a signed end plays.
        if let Some((e, final_seq)) = self.ended.get(&h.stream).copied() {
            if e == h.epoch && (final_seq == FINAL_SEQ_NONE || h.seq > final_seq) {
                self.counts.past_end += 1;
                return Err(AuthError::PastEnd);
            }
        }
        let hi = self.highest.entry((h.stream, h.epoch)).or_insert(h.seq);
        *hi = (*hi).max(h.seq);
        self.counts.verified += 1;
        Ok(Authentic {
            publisher,
            source_ms,
            framing,
            kind,
        })
    }

    /// Drop every binding of `m`, as when the roster no longer lists it. Its
    /// streams stop being bound at once, so nothing more is forwarded for them.
    pub fn drop_member(&mut self, m: MemberIx) {
        self.members.retain(|_, (ix, _)| *ix != m);
        let gone: HashSet<StreamId> = self
            .streams
            .remove(&m)
            .map(|l| l.into_iter().collect())
            .unwrap_or_default();
        let gone: HashSet<StreamId> = gone
            .into_iter()
            .chain(
                self.bound
                    .iter()
                    .filter(|(_, b)| b.publisher == m)
                    .map(|((s, _), _)| *s),
            )
            .collect();
        self.bound.retain(|(s, _), _| !gone.contains(s));
        self.codecs.retain(|s, _| !gone.contains(s));
        self.highest.retain(|(s, _), _| !gone.contains(s));
        self.retired.retain(|s| !gone.contains(s));
    }

    /// The bound key's view for `(stream, epoch)`, if any.
    pub fn bound(&self, stream: StreamId, epoch: u64) -> Option<Bound> {
        self.bound_view(stream, epoch)
    }

    /// The newest held binding of each stream whose publisher is not `except`,
    /// to send to a new subscriber or a new leg. Only the newest epoch goes: a
    /// newcomer is granted the current key, and an older binding could not be
    /// used.
    pub fn bindings_except(&self, except: MemberIx) -> Vec<Arc<[u8]>> {
        let mut newest: HashMap<StreamId, (u64, Arc<[u8]>)> = HashMap::new();
        for ((stream, epoch), b) in &self.bound {
            if b.publisher == except {
                continue;
            }
            match newest.get(stream) {
                Some((e, _)) if *e >= *epoch => {}
                _ => {
                    newest.insert(*stream, (*epoch, Arc::clone(&b.wire)));
                }
            }
        }
        newest.into_values().map(|(_, w)| w).collect()
    }

    /// The encoding of the binding held for `(stream, epoch)`.
    pub fn wire_of(&self, stream: StreamId, epoch: u64) -> Option<Arc<[u8]>> {
        self.bound
            .get(&(stream, epoch))
            .map(|b| Arc::clone(&b.wire))
    }

    /// Every held binding's encoding.
    pub fn all_wires(&self) -> Vec<Arc<[u8]>> {
        self.bound.values().map(|b| Arc::clone(&b.wire)).collect()
    }

    /// Every bound stream with its publisher.
    pub fn stream_publishers(&self) -> Vec<(StreamId, MemberIx)> {
        let mut seen = HashSet::new();
        self.bound
            .iter()
            .filter(|((s, _), _)| seen.insert(*s))
            .map(|((s, _), b)| (*s, b.publisher))
            .collect()
    }

    /// The members whose bindings are held, sorted, each once.
    pub fn publishers(&self) -> Vec<MemberIx> {
        let mut out: Vec<MemberIx> = self.bound.values().map(|b| b.publisher).collect();
        out.sort_unstable();
        out.dedup();
        out
    }

    /// The framing of `(stream, epoch)` when its binding is installed.
    pub fn framing_of(&self, stream: StreamId, epoch: u64) -> Option<Framing> {
        self.bound.get(&(stream, epoch)).map(|b| b.framing)
    }

    /// Whether any epoch of `stream` is bound here.
    pub fn is_bound(&self, stream: StreamId) -> bool {
        self.bound.keys().any(|(s, _)| *s == stream)
    }

    /// Whether this receiver ever verified a chunk of `stream`: its presence,
    /// which a binding alone never proves.
    pub fn heard(&self, stream: StreamId) -> bool {
        self.highest.keys().any(|(s, _)| *s == stream)
    }

    /// Whether `stream`'s signed end named a `final_seq` this receiver never
    /// received up to.
    pub fn truncated(&self, stream: StreamId) -> bool {
        self.truncated.contains(&stream)
    }

    /// The codec map `stream`'s bindings named, if any came.
    pub fn codecs_of(&self, stream: StreamId) -> Option<&CodecMap> {
        self.codecs.get(&stream)
    }

    /// How many streams are bound, across publishers.
    pub fn streams_held(&self) -> usize {
        self.streams.values().map(VecDeque::len).sum()
    }
}

#[cfg(test)]
#[path = "auth_tests.rs"]
mod tests;
