//! v45.1 — the audio marker (`45.1-audio-wire.md` §4.2): on a stream whose
//! v3 binding signs `framing = 2`, every `CODEC_OPAQUE` chunk's plaintext is
//! `audio_seq u32 ‖ flags u8 ‖ opus packet` (the packet absent under
//! `NO_PAYLOAD`). It sits inside the inner AEAD, so the publisher's
//! signature covers it and a relay can neither read nor change it. Edge
//! never reads the Opus bytes: the flags are what the client marked or what
//! edge built, never a guess from a length.

/// The marker's length.
pub const AUDIO_MARKER_LEN: usize = 5;
/// The client marked that silence starts after this chunk.
pub const SILENCE_FOLLOWS: u8 = 1 << 0;
/// A DTX update the client marked, or a keepalive edge made: not speech.
pub const COMFORT: u8 = 1 << 1;
/// Edge built this chunk with no Opus packet (a marker frame or a
/// keepalive).
pub const NO_PAYLOAD: u8 = 1 << 2;
/// Bits that must be zero.
pub const RESERVED: u8 = !(SILENCE_FOLLOWS | COMFORT | NO_PAYLOAD);

/// Why a marked audio plaintext was refused (`av_audio_marker_invalid`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AudioMarkerError {
    /// Under 5 bytes.
    Short,
    /// A reserved flag bit set.
    Reserved,
    /// `NO_PAYLOAD` with bytes after the marker.
    PayloadAfterNoPayload,
}

/// The marker for `audio_seq` with `flags`.
#[must_use]
pub fn marker(audio_seq: u32, flags: u8) -> [u8; AUDIO_MARKER_LEN] {
    let mut m = [0u8; AUDIO_MARKER_LEN];
    m[..4].copy_from_slice(&audio_seq.to_be_bytes());
    m[4] = flags;
    m
}

/// `opus` behind its marker.
#[must_use]
pub fn mark(audio_seq: u32, flags: u8, opus: &[u8]) -> Vec<u8> {
    let mut v = marker(audio_seq, flags).to_vec();
    v.extend_from_slice(opus);
    v
}

/// Split a marked plaintext: `(audio_seq, flags, opus packet)`.
///
/// # Errors
/// [`AudioMarkerError`]: edge's own framing is wrong (never a judgement of
/// the Opus bytes).
pub fn parse(pt: &[u8]) -> Result<(u32, u8, &[u8]), AudioMarkerError> {
    if pt.len() < AUDIO_MARKER_LEN {
        return Err(AudioMarkerError::Short);
    }
    let mut s = [0u8; 4];
    s.copy_from_slice(&pt[..4]);
    let flags = pt[4];
    if flags & RESERVED != 0 {
        return Err(AudioMarkerError::Reserved);
    }
    let rest = &pt[AUDIO_MARKER_LEN..];
    if flags & NO_PAYLOAD != 0 && !rest.is_empty() {
        return Err(AudioMarkerError::PayloadAfterNoPayload);
    }
    Ok((u32::from_be_bytes(s), flags, rest))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// **`audio_marker_kat`** (`45.1-audio-wire.md` §7): `audio_seq` 1000
    /// with `SILENCE_FOLLOWS` starts `000003e8 01`; a keepalive is exactly
    /// `000003e9 06`; a marker frame `000003e9 05`; bit 3 set, a 4-byte
    /// plaintext, or `NO_PAYLOAD` with one byte after it is refused.
    #[test]
    fn audio_marker_kat() {
        assert_eq!(
            hex::encode(mark(1000, SILENCE_FOLLOWS, b"\x0b\x0c")),
            "000003e8010b0c"
        );
        assert_eq!(
            hex::encode(marker(1001, COMFORT | NO_PAYLOAD)),
            "000003e906"
        );
        assert_eq!(
            hex::encode(marker(1001, SILENCE_FOLLOWS | NO_PAYLOAD)),
            "000003e905"
        );
        assert_eq!(
            parse(&marker(1001, COMFORT | NO_PAYLOAD)),
            Ok((1001, 6, &[][..]))
        );
        assert_eq!(parse(&mark(7, 0, b"op")), Ok((7, 0, &b"op"[..])));
        assert_eq!(parse(&marker(1, 1 << 3)), Err(AudioMarkerError::Reserved));
        assert_eq!(parse(&[0, 0, 0, 1]), Err(AudioMarkerError::Short));
        assert_eq!(
            parse(&mark(1, NO_PAYLOAD, b"x")),
            Err(AudioMarkerError::PayloadAfterNoPayload)
        );
    }
}
