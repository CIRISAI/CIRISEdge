//! v45.1 — per-frame source authentication: the signed frame manifest
//! (`docs/design/45.1-frame-auth.md` on the media-path branch, §3.7, §5, §6;
//! CAPS bit 10, registry §1). The pure parts: commitments, the five trailer
//! kinds, the signed bytes, the frame's commitment layout, and the
//! receiver's installed frames and hold. Nothing here is wired yet: a stream
//! signs per chunk until binding v3 says `auth = 1`.
//!
//! **One signature per frame.** The head (fragment 0 with a manifest
//! trailer) carries one Ed25519 signature over its clear header, fragment
//! 0's commitment `F0`, the frame's counts, `source_ms`, `frame_seq`,
//! `flags` and the commitments to the other fragments and to any
//! continuation chunks. Every other fragment carries a one-byte kind and
//! verifies with one SHA-256 against the installed commitments, before it is
//! forwarded (M1, R1): a relay forwards only what checked.
//!
//! Every count is explicit; no length selects a layout. A trailer is read
//! from the end: the kind byte, then the fixed part, then the commitments;
//! what is left at the front is the inner AEAD.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

use ciris_crypto::Ed25519Verifier;
use sha2::{Digest as _, Sha256};

/// A 16-byte commitment (truncated SHA-256).
pub type Commit = [u8; 16];

/// The chunk's clear header as on the wire: `stream_id[32] ‖ u64(epoch) ‖
/// u64(chunk_seq) ‖ codec_id ‖ spatial ‖ temporal ‖ quality`.
pub type Header52 = [u8; 52];

/// §5.2 — a fragment's commitment.
pub const FRAG_COMMIT_DOMAIN: &[u8] = b"ciris-edge:av-frag-commit:v1";
/// §5.2 — a continuation's commitment.
pub const CONT_COMMIT_DOMAIN: &[u8] = b"ciris-edge:av-manifest-cont:v1";
/// §5.4 — the frame manifest signature's message.
pub const MANIFEST_DOMAIN: &[u8] = b"ciris-edge:av-frame-manifest:v1";

/// Kind `0x00`: a one-chunk frame, signed.
pub const KIND_SINGLE: u8 = 0x00;
/// Kind `0x01`: a fragment covered by its frame's commitments.
pub const KIND_COVERED: u8 = 0x01;
/// Kind `0x02`: fragment 0 of a frame of n ≥ 2, with the manifest.
pub const KIND_HEAD: u8 = 0x02;
/// Kind `0x03`: a continuation carrying more commitments.
pub const KIND_CONT: u8 = 0x03;
/// Kind `0x04`: a head (or single) without fragment 0's ciphertext.
pub const KIND_STRIPPED: u8 = 0x04;

/// The AEAD tag every inner seal ends with.
pub const TAG_LEN: usize = 16;
/// The shortest fragment ciphertext: the 8-byte fragment marker and its tag.
pub const MIN_FRAGMENT_AEAD: usize = 8 + TAG_LEN;
/// A single's fixed trailer (`source_ms ‖ frame_seq ‖ flags ‖ sig ‖ kind`).
pub const SINGLE_FIXED: usize = 8 + 4 + 1 + 64 + 1;
/// A head's fixed trailer (`n ‖ M ‖ source_ms ‖ frame_seq ‖ flags ‖ m ‖ k ‖
/// sig ‖ kind`).
pub const HEAD_FIXED: usize = 2 + 2 + 8 + 4 + 1 + 1 + 1 + 64 + 1;
/// A continuation's fixed trailer (`m ‖ k ‖ kind`).
pub const CONT_FIXED: usize = 3;
/// A stripped head's fixed unit (`F0 ‖` a head's fixed part).
pub const STRIPPED_FIXED: usize = 16 + HEAD_FIXED;
/// `flags` bit 0: the frame is a switch point (decodable from here on its
/// layer). Other bits are sent zero and ignored.
pub const FLAG_SWITCH_POINT: u8 = 1;

/// Why a manifest-mode chunk was refused (the §7 tokens).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManifestRefusal {
    /// A head or single that does not parse or whose signature fails; a
    /// trailer whose counts run past the bytes.
    Invalid,
    /// A video chunk whose kind byte is not `0x00`–`0x04`.
    ModeMismatch,
    /// A covered fragment or continuation in a fully installed frame's range
    /// whose commitment is not in the set.
    CommitmentMismatch,
    /// A covered fragment or continuation whose manifest never verified.
    Missing,
    /// A verified head whose bytes differ from the installed head at the
    /// same `chunk_seq`.
    Conflict,
}

impl ManifestRefusal {
    /// The stable refusal token.
    #[must_use]
    pub const fn token(self) -> &'static str {
        match self {
            Self::Invalid => "av_chunk_manifest_invalid",
            Self::ModeMismatch => "av_chunk_mode_mismatch",
            Self::CommitmentMismatch => "av_chunk_commitment_mismatch",
            Self::Missing => "av_chunk_manifest_missing",
            Self::Conflict => "av_chunk_manifest_conflict",
        }
    }
}

fn trunc16(d: &[u8]) -> Commit {
    let mut c = [0u8; 16];
    c.copy_from_slice(&d[..16]);
    c
}

/// §5.2 — `F(chunk) = SHA-256(label ‖ header52 ‖ inner_aead)[0..16]`.
#[must_use]
pub fn frag_commit(header: &Header52, inner_aead: &[u8]) -> Commit {
    let mut h = Sha256::new();
    h.update(FRAG_COMMIT_DOMAIN);
    h.update(header);
    h.update(inner_aead);
    trunc16(&h.finalize())
}

/// §5.2 — `C(chunk) = SHA-256(label ‖ header52 ‖ inner_unit)[0..16]`, the
/// unit being the continuation's `inner_aead ‖ trailer`.
#[must_use]
pub fn cont_commit(header: &Header52, inner_unit: &[u8]) -> Commit {
    let mut h = Sha256::new();
    h.update(CONT_COMMIT_DOMAIN);
    h.update(header);
    h.update(inner_unit);
    trunc16(&h.finalize())
}

/// What a head (or a single, `n = 1`, `M = m = k = 0`) signs besides its
/// header and `F0`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    /// Fragments in the frame, fragment 0 included.
    pub n: u16,
    /// Continuation chunks in the frame, at every level.
    pub m_total: u16,
    /// The publisher's capture clock for the frame.
    pub source_ms: u64,
    /// The frame's per-class counter.
    pub frame_seq: u32,
    /// Bit 0: a switch point.
    pub flags: u8,
    /// Continuation commitments carried in this chunk.
    pub conts: Vec<Commit>,
    /// Fragment commitments carried in this chunk.
    pub frags: Vec<Commit>,
}

/// §5.4 — the signed bytes of a head or single.
#[must_use]
pub fn manifest_msg(header: &Header52, m: &Manifest, f0: &Commit) -> Vec<u8> {
    let mut v = Vec::with_capacity(
        MANIFEST_DOMAIN.len() + 52 + 19 + 16 * (m.conts.len() + m.frags.len() + 1),
    );
    v.extend_from_slice(MANIFEST_DOMAIN);
    v.extend_from_slice(header);
    put_counts(&mut v, m);
    for c in m.conts.iter().chain(&m.frags) {
        v.extend_from_slice(c);
    }
    v.extend_from_slice(f0);
    v
}

fn put_counts(v: &mut Vec<u8>, m: &Manifest) {
    v.extend_from_slice(&m.n.to_be_bytes());
    v.extend_from_slice(&m.m_total.to_be_bytes());
    v.extend_from_slice(&m.source_ms.to_be_bytes());
    v.extend_from_slice(&m.frame_seq.to_be_bytes());
    v.push(m.flags);
    v.push(u8::try_from(m.conts.len()).unwrap_or(u8::MAX));
    v.push(u8::try_from(m.frags.len()).unwrap_or(u8::MAX));
}

/// A parsed trailer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Trailer {
    /// Kind `0x00`.
    Single {
        /// The capture clock.
        source_ms: u64,
        /// The frame's counter.
        frame_seq: u32,
        /// Bit 0: a switch point.
        flags: u8,
        /// The chunk key's signature.
        sig: [u8; 64],
    },
    /// Kind `0x01`.
    Covered,
    /// Kind `0x02`.
    Head {
        /// What it signs.
        manifest: Manifest,
        /// The chunk key's signature.
        sig: [u8; 64],
    },
    /// Kind `0x03`.
    Cont {
        /// Continuation commitments it carries.
        conts: Vec<Commit>,
        /// Fragment commitments it carries.
        frags: Vec<Commit>,
    },
    /// Kind `0x04`.
    Stripped {
        /// Fragment 0's commitment, in place of its ciphertext.
        f0: Commit,
        /// What it signs.
        manifest: Manifest,
        /// The publisher's signature, unchanged.
        sig: [u8; 64],
    },
}

/// One trailer's bytes, read from the end.
struct Back<'a> {
    b: &'a [u8],
    end: usize,
}

impl<'a> Back<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], ManifestRefusal> {
        let start = self.end.checked_sub(n).ok_or(ManifestRefusal::Invalid)?;
        let s = &self.b[start..self.end];
        self.end = start;
        Ok(s)
    }
    fn u8(&mut self) -> Result<u8, ManifestRefusal> {
        Ok(self.take(1)?[0])
    }
    fn arr<const N: usize>(&mut self) -> Result<[u8; N], ManifestRefusal> {
        let mut a = [0u8; N];
        a.copy_from_slice(self.take(N)?);
        Ok(a)
    }
    fn commits(&mut self, n: usize) -> Result<Vec<Commit>, ManifestRefusal> {
        let raw = self.take(16 * n)?;
        Ok(raw.chunks_exact(16).map(trunc16).collect())
    }
}

/// Read a head's or stripped head's fixed part and commitments (after its
/// kind byte), in the order the trailer writes them.
fn head_part(r: &mut Back<'_>) -> Result<(Manifest, [u8; 64]), ManifestRefusal> {
    let sig = r.arr::<64>()?;
    let k = usize::from(r.u8()?);
    let m = usize::from(r.u8()?);
    let flag_bits = r.u8()?;
    let frame_seq = u32::from_be_bytes(r.arr::<4>()?);
    let source_ms = u64::from_be_bytes(r.arr::<8>()?);
    let m_total = u16::from_be_bytes(r.arr::<2>()?);
    let n = u16::from_be_bytes(r.arr::<2>()?);
    let frags = r.commits(k)?;
    let conts = r.commits(m)?;
    if n < 1 || k > usize::from(n) - 1 || m > usize::from(m_total) {
        return Err(ManifestRefusal::Invalid);
    }
    Ok((
        Manifest {
            n,
            m_total,
            source_ms,
            frame_seq,
            flags: flag_bits,
            conts,
            frags,
        },
        sig,
    ))
}

/// Parse a manifest-mode inner unit (`inner_aead ‖ trailer`): the length of
/// its inner AEAD and its trailer. A kind byte outside `0x00`–`0x04` is
/// [`ManifestRefusal::ModeMismatch`]; anything that does not parse,
/// [`ManifestRefusal::Invalid`].
///
/// # Errors
/// As above.
pub fn parse(unit: &[u8]) -> Result<(usize, Trailer), ManifestRefusal> {
    let mut r = Back {
        b: unit,
        end: unit.len(),
    };
    let kind = r.u8()?;
    let t = match kind {
        KIND_SINGLE => {
            let sig = r.arr::<64>()?;
            let flags = r.u8()?;
            let frame_seq = u32::from_be_bytes(r.arr::<4>()?);
            let source_ms = u64::from_be_bytes(r.arr::<8>()?);
            Trailer::Single {
                source_ms,
                frame_seq,
                flags,
                sig,
            }
        }
        KIND_COVERED => Trailer::Covered,
        KIND_HEAD => {
            let (manifest, sig) = head_part(&mut r)?;
            if manifest.n < 2 {
                return Err(ManifestRefusal::Invalid);
            }
            Trailer::Head { manifest, sig }
        }
        KIND_CONT => {
            let k = usize::from(r.u8()?);
            let m = usize::from(r.u8()?);
            let frags = r.commits(k)?;
            let conts = r.commits(m)?;
            Trailer::Cont { conts, frags }
        }
        KIND_STRIPPED => {
            let (manifest, sig) = head_part(&mut r)?;
            let f0 = r.arr::<16>()?;
            Trailer::Stripped { f0, manifest, sig }
        }
        _ => return Err(ManifestRefusal::ModeMismatch),
    };
    let aead = r.end;
    let ok = match &t {
        Trailer::Single { .. } | Trailer::Covered | Trailer::Head { .. } => {
            aead >= MIN_FRAGMENT_AEAD
        }
        Trailer::Cont { .. } => aead == TAG_LEN,
        Trailer::Stripped { .. } => aead == 0,
    };
    if !ok {
        return Err(ManifestRefusal::Invalid);
    }
    Ok((aead, t))
}

/// The trailer bytes for `t` (appended to the inner AEAD).
#[must_use]
pub fn encode(t: &Trailer) -> Vec<u8> {
    let mut v = Vec::new();
    match t {
        Trailer::Single {
            source_ms,
            frame_seq,
            flags,
            sig,
        } => {
            v.extend_from_slice(&source_ms.to_be_bytes());
            v.extend_from_slice(&frame_seq.to_be_bytes());
            v.push(*flags);
            v.extend_from_slice(sig);
            v.push(KIND_SINGLE);
        }
        Trailer::Covered => v.push(KIND_COVERED),
        Trailer::Head { manifest, sig } => {
            for c in manifest.conts.iter().chain(&manifest.frags) {
                v.extend_from_slice(c);
            }
            put_counts(&mut v, manifest);
            v.extend_from_slice(sig);
            v.push(KIND_HEAD);
        }
        Trailer::Cont { conts, frags } => {
            for c in conts.iter().chain(frags) {
                v.extend_from_slice(c);
            }
            v.push(u8::try_from(conts.len()).unwrap_or(u8::MAX));
            v.push(u8::try_from(frags.len()).unwrap_or(u8::MAX));
            v.push(KIND_CONT);
        }
        Trailer::Stripped { f0, manifest, sig } => {
            v.extend_from_slice(f0);
            for c in manifest.conts.iter().chain(&manifest.frags) {
                v.extend_from_slice(c);
            }
            put_counts(&mut v, manifest);
            v.extend_from_slice(sig);
            v.push(KIND_STRIPPED);
        }
    }
    v
}

/// A single's manifest form (`n = 1`, nothing committed).
#[must_use]
pub fn single_manifest(source_ms: u64, frame_seq: u32, flags: u8) -> Manifest {
    Manifest {
        n: 1,
        m_total: 0,
        source_ms,
        frame_seq,
        flags,
        conts: Vec::new(),
        frags: Vec::new(),
    }
}

/// `verify_strict` of `sig` over `msg` under the chunk key `key`.
#[must_use]
pub fn verify(key: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> bool {
    Ed25519Verifier::new()
        .verify_strict(key, msg, sig)
        .unwrap_or(false)
}

/// §5.5 — where a frame's commitments go: the head holds up to `head_cap`
/// commitments, each continuation up to `cont_cap`, breadth first, the head
/// first. `n` fragments (fragment 0 the head itself, so `n − 1` fragment
/// commitments). Returns, per manifest chunk (the head first, then the
/// continuations in `chunk_seq` order), the continuation indices and the
/// fragment indices (1-based fragment numbers) it commits to. `None` when
/// the caps cannot hold the frame (a cap under 2 with more than it fits).
#[must_use]
pub fn layout(n: usize, head_cap: usize, cont_cap: usize) -> Option<Vec<(Vec<usize>, Vec<usize>)>> {
    let frags: Vec<usize> = (1..n).collect();
    if frags.len() <= head_cap {
        return Some(vec![(Vec::new(), frags)]);
    }
    if cont_cap < 2 || head_cap < 1 {
        return None;
    }
    // The fewest continuations x: each brings cont_cap slots and takes one
    // slot of an earlier node as its pointer, so h + x·(c − 1) ≥ need.
    let need = frags.len();
    let conts = (need - head_cap).div_ceil(cont_cap - 1);
    // Breadth first: node 0 is the head, nodes 1..=conts the continuations
    // in `chunk_seq` order. Each node points to the next continuations
    // first (a parent is always an earlier chunk), then holds fragments.
    let caps: Vec<usize> = std::iter::once(head_cap)
        .chain(std::iter::repeat_n(cont_cap, conts))
        .collect();
    let mut out: Vec<(Vec<usize>, Vec<usize>)> = vec![(Vec::new(), Vec::new()); conts + 1];
    let mut next_cont = 1usize;
    let mut next_frag = 0usize;
    for (node, cap) in caps.iter().enumerate() {
        let mut slots = *cap;
        while slots > 0 && next_cont <= conts {
            out[node].0.push(next_cont);
            next_cont += 1;
            slots -= 1;
        }
        while slots > 0 && next_frag < need {
            out[node].1.push(frags[next_frag]);
            next_frag += 1;
            slots -= 1;
        }
    }
    (next_frag == need && next_cont == conts + 1).then_some(out)
}

/// One installed frame at a receiver: its range and the commitments it
/// still expects.
#[derive(Debug, Clone)]
pub struct Installed {
    /// The head's `chunk_seq`.
    pub start: u64,
    /// One past the frame's last chunk (`start + M + n`).
    pub end: u64,
    /// Expected commitments: covered fragments' and continuations'. Each
    /// binds its chunk's whole header, `chunk_seq` included, so a set is
    /// enough: a chunk at another slot has another commitment.
    pub expect: HashSet<Commit>,
    /// Continuations not yet installed.
    pub conts_missing: usize,
    /// Continuations installed (their commitments): a second copy of one is
    /// a duplicate (§8, each is sent twice), never a mismatch.
    pub conts_seen: HashSet<Commit>,
    /// The head's unit (for conflicts).
    pub head: Vec<u8>,
    /// When it was installed (ms).
    pub at_ms: u64,
}

/// The frames installed per (stream, epoch) and their bounds (§6.3).
pub const MAX_FRAMES: usize = 64;
/// Commitments held per stream at most.
pub const MAX_COMMITS: usize = 8_192;

/// What a covered fragment or continuation came to against the installed
/// frames.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fit {
    /// In an installed set at its own `chunk_seq`: verified.
    Verified,
    /// In a fully installed frame's range but not in its set.
    Mismatch,
    /// Below the oldest frame still retained: its manifest is gone.
    Gone,
    /// Neither: hold it.
    Hold,
    /// A continuation of an installed frame already installed: its second
    /// copy (§8).
    Duplicate,
}

/// One stream-epoch's installed frames.
#[derive(Debug, Default)]
pub struct Frames {
    installed: BTreeMap<u64, Installed>,
    commits: usize,
    /// The lowest `chunk_seq` still covered by a retained frame's range
    /// after an eviction (everything below it is gone).
    evicted_below: Option<u64>,
}

impl Frames {
    /// A verified head at `start` (`m_total`, `n`, its commitments) at
    /// `now`. `Err(Conflict)` when another head with other bytes is
    /// installed there; `Ok(false)` when the same head is (a duplicate).
    ///
    /// # Errors
    /// [`ManifestRefusal::Conflict`].
    pub fn install_head(
        &mut self,
        now_ms: u64,
        start: u64,
        man: &Manifest,
        head_unit: &[u8],
        commits: impl IntoIterator<Item = Commit>,
    ) -> Result<bool, ManifestRefusal> {
        if let Some(f) = self.installed.get(&start) {
            return if f.head == head_unit {
                Ok(false)
            } else {
                Err(ManifestRefusal::Conflict)
            };
        }
        let expect: HashSet<Commit> = commits.into_iter().collect();
        self.commits += expect.len();
        self.installed.insert(
            start,
            Installed {
                start,
                end: start + u64::from(man.m_total) + u64::from(man.n),
                expect,
                conts_missing: usize::from(man.m_total),
                conts_seen: HashSet::new(),
                head: head_unit.to_vec(),
                at_ms: now_ms,
            },
        );
        self.bound();
        Ok(true)
    }

    fn bound(&mut self) {
        while self.installed.len() > MAX_FRAMES || self.commits > MAX_COMMITS {
            let Some((&k, _)) = self.installed.iter().next() else {
                break;
            };
            if let Some(f) = self.installed.remove(&k) {
                self.commits -= f.expect.len();
                self.evicted_below = Some(self.evicted_below.map_or(f.end, |e| e.max(f.end)));
            }
        }
    }

    /// Where `seq`'s chunk with commitment `c` stands.
    #[must_use]
    pub fn fit(&self, seq: u64, c: &Commit) -> Fit {
        if self
            .installed
            .values()
            .any(|f| f.conts_seen.contains(c) && (f.start..f.end).contains(&seq))
        {
            return Fit::Duplicate;
        }
        for f in self.installed.values() {
            if f.expect.contains(c) && (f.start..f.end).contains(&seq) {
                return Fit::Verified;
            }
        }
        if let Some(f) = self
            .installed
            .values()
            .find(|f| (f.start..f.end).contains(&seq))
        {
            if f.conts_missing == 0 {
                return Fit::Mismatch;
            }
        }
        if self.evicted_below.is_some_and(|e| seq < e)
            && !self
                .installed
                .values()
                .any(|f| (f.start..f.end).contains(&seq))
        {
            return Fit::Gone;
        }
        Fit::Hold
    }

    /// A continuation at `seq` with commitment `c` verified: install its
    /// commitments. `false` when it was already installed (a duplicate).
    pub fn install_cont(
        &mut self,
        seq: u64,
        c: &Commit,
        commits: impl IntoIterator<Item = Commit>,
    ) -> bool {
        let Some(f) = self
            .installed
            .values_mut()
            .find(|f| f.expect.contains(c) && (f.start..f.end).contains(&seq))
        else {
            return false;
        };
        f.expect.remove(c);
        f.conts_seen.insert(*c);
        f.conts_missing = f.conts_missing.saturating_sub(1);
        let mut added = 0;
        for k in commits {
            if f.expect.insert(k) {
                added += 1;
            }
        }
        self.commits = self.commits + added - 1;
        self.bound();
        true
    }

    /// Frames installed now.
    #[must_use]
    pub fn len(&self) -> usize {
        self.installed.len()
    }

    /// Whether none is.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.installed.is_empty()
    }
}

/// §6.2 — the per-link, per-stream hold for chunks whose manifest has not
/// verified yet: at most this many per link and stream …
pub const HOLD_PER_LINK: usize = 256;
/// … and this many per node.
pub const HOLD_PER_NODE: usize = 1_024;
/// … each for at most this long (ms, `FRAMING_HOLD`).
pub const HOLD_MS: u64 = 400;

/// A node's hold. `T` is the held chunk; the key names its link and stream.
#[derive(Debug)]
pub struct Hold<K, T> {
    per: HashMap<K, VecDeque<(u64, T)>>,
    total: usize,
}

impl<K, T> Default for Hold<K, T> {
    fn default() -> Self {
        Self {
            per: HashMap::new(),
            total: 0,
        }
    }
}

impl<K: std::hash::Hash + Eq + Clone, T> Hold<K, T> {
    /// Hold `t` under `key` at `now`. Returns what overflow evicted (oldest
    /// first: its own key's at the per-link bound, the node's oldest at the
    /// node bound), each to be dropped as missing.
    pub fn hold(&mut self, now_ms: u64, key: &K, t: T) -> Vec<T> {
        let mut out = Vec::new();
        let q = self.per.entry(key.clone()).or_default();
        if q.len() >= HOLD_PER_LINK {
            if let Some((_, old)) = q.pop_front() {
                out.push(old);
                self.total -= 1;
            }
        }
        q.push_back((now_ms, t));
        self.total += 1;
        while self.total > HOLD_PER_NODE {
            let oldest = self
                .per
                .iter()
                .filter_map(|(k, q)| q.front().map(|(at, _)| (*at, k.clone())))
                .min_by_key(|(at, _)| *at)
                .map(|(_, k)| k);
            let Some(k) = oldest else { break };
            if let Some((_, old)) = self.per.get_mut(&k).and_then(VecDeque::pop_front) {
                out.push(old);
                self.total -= 1;
            }
        }
        self.per.retain(|_, q| !q.is_empty());
        out
    }

    /// Take everything held under `key` (to re-check after an install).
    pub fn take(&mut self, key: &K) -> Vec<T> {
        let q = self.per.remove(key).unwrap_or_default();
        self.total -= q.len();
        q.into_iter().map(|(_, t)| t).collect()
    }

    /// Everything held longer than [`HOLD_MS`] at `now`, removed.
    pub fn expire(&mut self, now_ms: u64) -> Vec<T> {
        let mut out = Vec::new();
        for q in self.per.values_mut() {
            while q
                .front()
                .is_some_and(|(at, _)| now_ms.saturating_sub(*at) >= HOLD_MS)
            {
                if let Some((_, t)) = q.pop_front() {
                    out.push(t);
                }
            }
        }
        self.total -= out.len();
        self.per.retain(|_, q| !q.is_empty());
        out
    }

    /// Held under `key`.
    #[must_use]
    pub fn held(&self, key: &K) -> usize {
        self.per.get(key).map_or(0, VecDeque::len)
    }

    /// Held across the node.
    #[must_use]
    pub const fn total(&self) -> usize {
        self.total
    }

    /// The most held under any one key (link and stream).
    #[must_use]
    pub fn most_per_key(&self) -> usize {
        self.per.values().map(VecDeque::len).max().unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ciris_crypto::{ClassicalSigner as _, Ed25519Signer};

    fn header(seq: u64) -> Header52 {
        let mut h = [0u8; 52];
        h[..32].copy_from_slice(&[0x5a; 32]);
        h[32..40].copy_from_slice(&5u64.to_be_bytes());
        h[40..48].copy_from_slice(&seq.to_be_bytes());
        h[48] = 0x04;
        h
    }

    fn key(seed: u8) -> (Ed25519Signer, [u8; 32]) {
        let k = Ed25519Signer::from_seed(&[seed; 32]).expect("seed");
        let p = k.verifying_key().to_bytes();
        (k, p)
    }

    fn sign(k: &Ed25519Signer, msg: &[u8]) -> [u8; 64] {
        let s = k.sign(msg).expect("sign");
        let mut a = [0u8; 64];
        a.copy_from_slice(&s);
        a
    }

    fn aead(len: usize, fill: u8) -> Vec<u8> {
        vec![fill; len]
    }

    /// §5.2 — the commitments bind the header (position, epoch, stream,
    /// layer) and the bytes; the two labels never collide.
    #[test]
    fn commitments_bind_the_header_and_the_bytes() {
        let a = aead(100, 1);
        let f = frag_commit(&header(10), &a);
        assert_eq!(f, frag_commit(&header(10), &a));
        assert_ne!(f, frag_commit(&header(11), &a), "moved to another slot");
        let mut relabel = header(10);
        relabel[50] = 1;
        assert_ne!(f, frag_commit(&relabel, &a), "another layer");
        assert_ne!(f, frag_commit(&header(10), &aead(100, 2)));
        assert_ne!(f, cont_commit(&header(10), &a), "domain separated");
    }

    /// Every kind round-trips; the fixed sizes are the spec's.
    #[test]
    fn every_kind_round_trips() {
        let man = Manifest {
            n: 5,
            m_total: 1,
            source_ms: 1_790_000_000_000,
            frame_seq: 7,
            flags: FLAG_SWITCH_POINT,
            conts: vec![[3; 16]],
            frags: vec![[4; 16], [5; 16]],
        };
        let cases = [
            (
                Trailer::Single {
                    source_ms: 9,
                    frame_seq: 2,
                    flags: 0,
                    sig: [7; 64],
                },
                aead(40, 9),
                SINGLE_FIXED,
            ),
            (Trailer::Covered, aead(40, 9), 1),
            (
                Trailer::Head {
                    manifest: man.clone(),
                    sig: [8; 64],
                },
                aead(40, 9),
                HEAD_FIXED + 48,
            ),
            (
                Trailer::Cont {
                    conts: vec![[1; 16]],
                    frags: vec![[2; 16]; 3],
                },
                aead(TAG_LEN, 9),
                CONT_FIXED + 64,
            ),
            (
                Trailer::Stripped {
                    f0: [6; 16],
                    manifest: man,
                    sig: [8; 64],
                },
                Vec::new(),
                STRIPPED_FIXED + 48,
            ),
        ];
        for (t, a, len) in cases {
            let tr = encode(&t);
            assert_eq!(tr.len(), len, "{t:?}");
            let mut unit = a.clone();
            unit.extend_from_slice(&tr);
            assert_eq!(parse(&unit), Ok((a.len(), t)));
        }
        assert_eq!(
            (SINGLE_FIXED, HEAD_FIXED, CONT_FIXED, STRIPPED_FIXED),
            (78, 84, 3, 100)
        );
    }

    /// Parse refusals: an unknown kind is a mode mismatch; counts past the
    /// bytes, `k > n − 1`, `m > M`, a short fragment, a continuation whose
    /// ciphertext is not one tag, a stripped head with bytes in front, are
    /// invalid.
    #[test]
    fn a_bad_trailer_is_refused_by_name() {
        let mut v2 = aead(40, 1);
        v2.extend_from_slice(&[0x77; 72]);
        assert_eq!(
            parse(&v2),
            Err(ManifestRefusal::ModeMismatch),
            "a v2 trailer"
        );
        let head = |n: u16, m_total: u16, conts: usize, frags: usize| {
            let t = Trailer::Head {
                manifest: Manifest {
                    n,
                    m_total,
                    source_ms: 0,
                    frame_seq: 0,
                    flags: 0,
                    conts: vec![[1; 16]; conts],
                    frags: vec![[2; 16]; frags],
                },
                sig: [0; 64],
            };
            let mut u = aead(40, 1);
            u.extend_from_slice(&encode(&t));
            u
        };
        assert!(parse(&head(3, 0, 0, 2)).is_ok());
        assert_eq!(
            parse(&head(3, 0, 0, 3)),
            Err(ManifestRefusal::Invalid),
            "k > n − 1"
        );
        assert_eq!(
            parse(&head(3, 0, 1, 1)),
            Err(ManifestRefusal::Invalid),
            "m > M"
        );
        assert_eq!(
            parse(&head(1, 0, 0, 0)),
            Err(ManifestRefusal::Invalid),
            "a head of one"
        );
        let mut short = head(3, 0, 0, 2);
        short.drain(..20);
        assert_eq!(
            parse(&short),
            Err(ManifestRefusal::Invalid),
            "fragment 0 too short"
        );
        assert_eq!(parse(&[KIND_SINGLE]), Err(ManifestRefusal::Invalid));
        let mut cont = aead(24, 1);
        cont.extend_from_slice(&encode(&Trailer::Cont {
            conts: vec![],
            frags: vec![[1; 16]],
        }));
        assert_eq!(
            parse(&cont),
            Err(ManifestRefusal::Invalid),
            "a cont carries one tag"
        );
        let mut covered = aead(10, 1);
        covered.push(KIND_COVERED);
        assert_eq!(parse(&covered), Err(ManifestRefusal::Invalid));
    }

    /// §5.4 — the head signs `F0`, so the stripped head made from it verifies
    /// with the same signature; a flipped `F0`, a byte of fragment 0, another
    /// key, or the head moved to another slot does not.
    #[test]
    fn the_head_signs_f0_and_a_stripped_head_verifies_alone() {
        let (signer, pubk) = key(0x0c);
        let (other_key, _) = key(0x0f);
        let hdr = header(40);
        let frag0 = aead(200, 0x33);
        let f0 = frag_commit(&hdr, &frag0);
        let man = Manifest {
            n: 3,
            m_total: 0,
            source_ms: 1_790_000_000_000,
            frame_seq: 0,
            flags: FLAG_SWITCH_POINT,
            conts: vec![],
            frags: vec![[1; 16], [2; 16]],
        };
        let sig = sign(&signer, &manifest_msg(&hdr, &man, &f0));
        assert!(verify(&pubk, &manifest_msg(&hdr, &man, &f0), &sig));
        let mut flipped = frag0.clone();
        flipped[0] ^= 1;
        assert!(!verify(
            &pubk,
            &manifest_msg(&hdr, &man, &frag_commit(&hdr, &flipped)),
            &sig
        ));
        assert!(
            !verify(&pubk, &manifest_msg(&header(41), &man, &f0), &sig),
            "another slot"
        );
        let forged = sign(&other_key, &manifest_msg(&hdr, &man, &f0));
        assert!(!verify(&pubk, &manifest_msg(&hdr, &man, &f0), &forged));
        // Stripped: F0 carried, the same signature.
        let stripped = encode(&Trailer::Stripped {
            f0,
            manifest: man.clone(),
            sig,
        });
        let (len, t) = parse(&stripped).expect("parses");
        assert_eq!(len, 0);
        let Trailer::Stripped {
            f0: g,
            manifest,
            sig: s,
        } = t
        else {
            panic!("stripped")
        };
        assert!(verify(&pubk, &manifest_msg(&hdr, &manifest, &g), &s));
        let mut bad = g;
        bad[0] ^= 1;
        assert!(!verify(&pubk, &manifest_msg(&hdr, &manifest, &bad), &s));
    }

    /// §5.5 — the layout: everything in the head while it fits; then the
    /// fewest continuations, breadth first, a parent always earlier; 266 at
    /// one level at the base MTU; past it, a second level.
    #[test]
    fn the_layout_is_the_fewest_continuations_breadth_first() {
        assert_eq!(layout(3, 14, 19), Some(vec![(vec![], vec![1, 2])]));
        assert_eq!(
            layout(15, 14, 19).map(|l| l.len()),
            Some(1),
            "14 fit the head"
        );
        let l = layout(16, 14, 19).expect("fits");
        assert_eq!(l.len(), 2);
        assert_eq!(l[0].0, vec![1]);
        assert_eq!(l[0].1.len() + l[1].1.len(), 15);
        for n in [107usize, 130, 267, 300, 1_000, 4_096] {
            let l = layout(n, 14, 19).expect("fits");
            let mut frags: Vec<usize> = l.iter().flat_map(|(_, f)| f.clone()).collect();
            frags.sort_unstable();
            assert_eq!(
                frags,
                (1..n).collect::<Vec<_>>(),
                "every fragment once, n = {n}"
            );
            let conts: Vec<usize> = l.iter().flat_map(|(c, _)| c.clone()).collect();
            assert_eq!(
                conts,
                (1..l.len()).collect::<Vec<_>>(),
                "every cont once, in order"
            );
            for (node, (cs, f)) in l.iter().enumerate() {
                assert!(cs.iter().all(|c| *c > node), "a parent is earlier");
                assert!(cs.len() + f.len() <= if node == 0 { 14 } else { 19 });
            }
            let x = l.len() - 1;
            assert!(
                14 + x * 18 >= n - 1 && (x == 0 || 14 + (x - 1) * 18 < n - 1),
                "fewest"
            );
        }
        assert_eq!(
            layout(267, 14, 19).map(|l| l.len() - 1),
            Some(14),
            "266 at one level"
        );
        let two = layout(268, 14, 19).expect("fits");
        assert_eq!(two.len() - 1, 15, "past one level");
        assert!(
            !two[1].0.is_empty(),
            "a continuation points to a continuation"
        );
        assert_eq!(layout(10, 0, 19), None);
    }

    /// §6.2/§6.3 — installed frames: a covered fragment at its own slot is
    /// verified; moved, or with other bytes, in a fully installed frame it
    /// is a mismatch; before a continuation installs it is held; a second
    /// head with other bytes is a conflict, the same bytes a duplicate.
    #[test]
    fn installed_frames_check_fragments_and_catch_conflicts() {
        let mut fr = Frames::default();
        let man = Manifest {
            n: 3,
            m_total: 1,
            source_ms: 0,
            frame_seq: 0,
            flags: 0,
            conts: vec![[9; 16]],
            frags: vec![[1; 16]],
        };
        // Head at 100, continuation at 101, fragments at 102, 103.
        assert_eq!(
            fr.install_head(0, 100, &man, b"head", [[9; 16], [1; 16]]),
            Ok(true)
        );
        assert_eq!(fr.install_head(0, 100, &man, b"head", []), Ok(false), "dup");
        assert_eq!(
            fr.install_head(0, 100, &man, b"other", []),
            Err(ManifestRefusal::Conflict)
        );
        assert_eq!(fr.fit(102, &[1; 16]), Fit::Verified);
        assert_eq!(
            fr.fit(103, &[2; 16]),
            Fit::Hold,
            "its continuation is not in yet"
        );
        assert!(fr.install_cont(101, &[9; 16], [[2; 16]]));
        assert_eq!(
            fr.fit(101, &[9; 16]),
            Fit::Duplicate,
            "its second copy (§8) is a duplicate, never a mismatch"
        );
        assert!(
            !fr.install_cont(101, &[9; 16], []),
            "a second copy changes nothing"
        );
        assert_eq!(fr.fit(103, &[2; 16]), Fit::Verified);
        assert_eq!(fr.fit(103, &[3; 16]), Fit::Mismatch, "not in the set");
        // A commitment binds its slot (`commitments_bind_the_header_and_the_bytes`);
        // a set member outside the frame's range is no match either.
        assert_eq!(fr.fit(500, &[2; 16]), Fit::Hold, "no frame there yet");
        // Evict past the bound: the oldest's range is gone.
        for i in 0..MAX_FRAMES as u64 {
            let start = 1_000 + 10 * i;
            fr.install_head(
                0,
                start,
                &single_manifest(0, 0, 0),
                &start.to_be_bytes(),
                [],
            )
            .expect("installs");
        }
        assert_eq!(fr.len(), MAX_FRAMES);
        assert_eq!(fr.fit(102, &[1; 16]), Fit::Gone);
    }

    /// §6.2 — the hold: 256 per link and stream, 1,024 per node, 400 ms.
    #[test]
    fn the_hold_is_bounded_per_link_and_per_node() {
        let mut h: Hold<u8, u32> = Hold::default();
        // A hostile link: never more than 256 held, the oldest dropped.
        let mut evicted = 0;
        for i in 0..10_000u32 {
            evicted += h.hold(u64::from(i / 100), &0, i).len();
        }
        assert_eq!(h.held(&0), HOLD_PER_LINK);
        assert_eq!(evicted, 10_000 - HOLD_PER_LINK);
        // Another link's frame, held later, is untouched by it.
        for i in 0..100u32 {
            assert!(h.hold(200, &1, i).is_empty());
        }
        // The node bound: 3 more full links; the oldest entries go first
        // (the hostile link's, held earliest).
        for link in 2..=4u8 {
            for i in 0..256u32 {
                let _ = h.hold(300, &link, i);
            }
        }
        assert_eq!(h.total(), HOLD_PER_NODE);
        assert_eq!(h.held(&0), HOLD_PER_LINK - 100, "the oldest went first");
        assert_eq!(h.held(&1), 100, "nothing newer than needed");
        assert_eq!(h.take(&1).len(), 100);
        // 400 ms each: the hostile link's (held at ≤ 99 ms) by 698, the rest
        // (held at 300 ms) at 700, not before.
        assert_eq!(h.expire(698).len(), HOLD_PER_LINK - 100);
        assert!(h.expire(699).is_empty());
        assert_eq!(h.expire(700).len(), 3 * 256);
        assert_eq!(h.total(), 0);
    }
}
