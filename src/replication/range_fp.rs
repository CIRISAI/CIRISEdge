//! **Range fingerprints, step A: the construction, the wire, and the passive
//! receiver half** (`docs/design/RANGE_FINGERPRINTS.md`, branch
//! `design/range-fingerprints`; the bytes are `FSD/REPLICATION_WIRE_FORMAT_V1.md`
//! §3.4.2).
//!
//! This module is PURE: no directory, no transport, no clock (every `now` is
//! passed in). The bridge owns one [`RfReceiver`] and feeds it what a Session
//! already computed.
//!
//! What step A ships, and nothing more:
//!
//! - the `"a":1` construction (`e(x) = SHA-256(tag‖salt‖x)`, summed mod 2^256
//!   with the count, closed by the node hash), with the FSD's known-answer
//!   vectors as tests;
//! - the nested, leniently parsed `rf` members of `Summary` and `Diff`
//!   ([`RfSummary`], [`RfDiff`]) and the compact `rh` / `wh` / `xh` / `eb`
//!   DECODE ([`decode_compact_hashes`], [`decode_compact_body`]);
//! - the receiver: the listed mirror `M_B(A)` per `(peer, plane)` (design
//!   §3.2), with settled-only insertion (R21), `lc` replacement ordered by `sid`,
//!   the public-plane holdings seed (R24), the salt acceptance rules and the
//!   rebuild bucket (§6.4, R16), the node caps, and the answers (`m` / `s` /
//!   `l` / `u`) bound to the Summary's `(sid, st)` (R10, R17).
//!
//! This node never SENDS a fingerprint in step A. It answers them, and it says
//! that it answers them (the marker, [`RfReceiver::marker_diff`]).
//!
//! ## The receiver's set, as built here
//!
//! `T_B(A) = settled_B ∩ M_B(A)` (design §2.4). An id enters the mirror only
//! when it is settled at this node: held (`held`), or not wanted for a reason
//! that ends (a refusal in backoff, a hash-first known hash), which enters as
//! PROVISIONAL with an expiry and leaves when it expires. A wanted id waits in
//! `pending` and enters when it is admitted from that peer. The safety rule
//! needs only `T_B ⊆ settled_B`; every rule here leans toward a smaller T_B
//! (a listing) rather than a larger one (a hidden row).

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use base64::Engine as _;
use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest, Sha256};

use super::protocol::{EnvelopeKind, EnvelopeRef};

/// The `rf` protocol version this build speaks.
pub const RF_VERSION: u8 = 1;
/// `"a":1`, the salted modular sum. `"a":2` is reserved (ristretto255).
pub const ALG_SALTED_SUM: u8 = 1;
/// The element tag, 16 bytes.
pub const ELEM_TAG: &[u8; 16] = b"CIRIS-RF-v1/elem";
/// The node tag, 16 bytes.
pub const NODE_TAG: &[u8; 16] = b"CIRIS-RF-v1/node";
/// The salt-tag tag, 15 bytes.
pub const SALT_TAG_TAG: &[u8; 15] = b"CIRIS-RF-v1/tag";

/// A range listed with at most this many rows is answered `list` (design §2.3).
pub const RF_LIST_ROWS: u32 = 16;
/// A receiver evaluates at most this many entries of `n` and `pk` together
/// (design §6.4, R24: `pk` counts against the node cap).
pub const RX_MAX_NODES: usize = 128;
/// A receiver evaluates at most this many split records (`c`); the 16
/// children inside each count only here (re-review N5).
pub const RX_MAX_SPLITS: usize = 16;
/// The longest prefix: 32 bytes in hex.
pub const MAX_PREFIX_LEN: usize = 64;
/// A new salt under the same `ep` is accepted only this long after the last.
pub const RF_SALT_MIN_AGE: Duration = Duration::from_mins(10);
/// Rebuild bucket: capacity.
pub const RF_REBUILD_TOKENS: f64 = 3.0;
/// Rebuild bucket: one token back per this long.
pub const RF_REBUILD_REFILL: Duration = Duration::from_mins(20);
/// Node-wide concurrent rebuilds (one per peer at most).
pub const RF_REBUILD_SLOTS: usize = 2;
/// Mirror cap per `(peer, plane)`.
pub const RF_MIRROR_CAP_PAIR: usize = 262_144;
/// Mirror cap node-wide, in ids. Each id is 32 B of payload in a `BTreeSet`
/// whose node overhead roughly doubles it, so 524,288 ids keep the mirrors
/// near the design's 32 MiB in real bytes, not only in payload. PENDING ids
/// count against this cap too.
pub const RF_MIRROR_CAP_NODE: usize = 524_288;
/// Pending (listed, wanted, not yet admitted) ids kept per `(peer, plane)`.
pub const RF_PENDING_CAP: usize = 4_096;
/// A provisional entry (a refusal in backoff, a hash-first known hash) is
/// re-judged after this long (design §3.2).
pub const RF_PROVISIONAL_TTL: Duration = Duration::from_mins(5);
/// `lc` ordering memory per `(peer, plane)`.
pub const RF_LC_MEMORY: usize = 4_096;

// ─── The construction ───────────────────────────────────────────────────

/// A 256-bit sum mod 2^256 and a count: what one range's fingerprint closes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Acc {
    limbs: [u64; 4],
    count: u64,
}

impl Acc {
    /// Add one element value (little-endian 256-bit).
    pub fn add(&mut self, e: &[u8; 32]) {
        let mut carry = 0u128;
        for i in 0..4 {
            let limb = u64::from_le_bytes(e[i * 8..i * 8 + 8].try_into().expect("8 bytes"));
            let s = u128::from(self.limbs[i]) + u128::from(limb) + carry;
            #[allow(clippy::cast_possible_truncation)]
            {
                self.limbs[i] = s as u64;
            }
            carry = s >> 64;
        }
        self.count = self.count.wrapping_add(1);
    }

    /// Subtract one element value.
    pub fn sub(&mut self, e: &[u8; 32]) {
        let mut borrow = 0u64;
        for i in 0..4 {
            let limb = u64::from_le_bytes(e[i * 8..i * 8 + 8].try_into().expect("8 bytes"));
            let (d1, b1) = self.limbs[i].overflowing_sub(limb);
            let (d2, b2) = d1.overflowing_sub(borrow);
            self.limbs[i] = d2;
            borrow = u64::from(b1 || b2);
        }
        self.count = self.count.wrapping_sub(1);
    }

    /// Fold another accumulator in.
    pub fn merge(&mut self, other: &Acc) {
        let mut carry = 0u128;
        for i in 0..4 {
            let s = u128::from(self.limbs[i]) + u128::from(other.limbs[i]) + carry;
            #[allow(clippy::cast_possible_truncation)]
            {
                self.limbs[i] = s as u64;
            }
            carry = s >> 64;
        }
        self.count = self.count.wrapping_add(other.count);
    }

    /// The sum, little-endian.
    #[must_use]
    pub fn sum_le(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for i in 0..4 {
            out[i * 8..i * 8 + 8].copy_from_slice(&self.limbs[i].to_le_bytes());
        }
        out
    }

    /// The count.
    #[must_use]
    pub const fn count(&self) -> u64 {
        self.count
    }
}

/// `e(x) = SHA-256(ELEM_TAG ‖ salt ‖ x)`.
#[must_use]
pub fn elem(salt: &[u8; 32], x: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(ELEM_TAG);
    h.update(salt);
    h.update(x);
    h.finalize().into()
}

/// The node fingerprint of one range (16 bytes).
#[must_use]
pub fn node_fp(plane: &str, prefix: &str, acc: &Acc) -> [u8; 16] {
    let mut h = Sha256::new();
    h.update(NODE_TAG);
    h.update([u8::try_from(plane.len()).unwrap_or(u8::MAX)]);
    h.update(plane.as_bytes());
    h.update([u8::try_from(prefix.len()).unwrap_or(u8::MAX)]);
    h.update(prefix.as_bytes());
    h.update(acc.sum_le());
    h.update(acc.count().to_be_bytes());
    let d: [u8; 32] = h.finalize().into();
    let mut out = [0u8; 16];
    out.copy_from_slice(&d[..16]);
    out
}

/// The salt tag `st`: `SHA-256(SALT_TAG_TAG ‖ salt)[0..4]`.
#[must_use]
pub fn salt_tag(salt: &[u8; 32]) -> [u8; 4] {
    let mut h = Sha256::new();
    h.update(SALT_TAG_TAG);
    h.update(salt);
    let d: [u8; 32] = h.finalize().into();
    [d[0], d[1], d[2], d[3]]
}

/// Is `prefix` a valid range name: lowercase hex, at most 64 characters.
#[must_use]
pub fn valid_prefix(prefix: &str) -> bool {
    prefix.len() <= MAX_PREFIX_LEN
        && prefix
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn nibble(x: &[u8; 32], i: usize) -> u8 {
    let b = x[i / 2];
    if i % 2 == 0 {
        b >> 4
    } else {
        b & 0x0f
    }
}

fn hex_val(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        _ => c - b'a' + 10,
    }
}

/// Does the hash `x` lie in the range `prefix` (its lowercase hex starts with it)?
#[must_use]
pub fn in_prefix(x: &[u8; 32], prefix: &str) -> bool {
    prefix
        .bytes()
        .enumerate()
        .all(|(i, c)| nibble(x, i) == hex_val(c))
}

/// The inclusive low bound and exclusive high bound (`None` = to the end) of
/// a prefix's range in hash order. `prefix` must be [`valid_prefix`].
#[must_use]
pub fn prefix_bounds(prefix: &str) -> ([u8; 32], Option<[u8; 32]>) {
    let nibbles: Vec<u8> = prefix.bytes().map(hex_val).collect();
    let pack = |nib: &[u8]| -> [u8; 32] {
        let mut out = [0u8; 32];
        for (i, v) in nib.iter().enumerate() {
            if i % 2 == 0 {
                out[i / 2] |= v << 4;
            } else {
                out[i / 2] |= v;
            }
        }
        out
    };
    let lo = pack(&nibbles);
    // hi = the prefix + 1 as a hex number of its own length; past "ff…f" the
    // range runs to the end.
    let mut inc = nibbles;
    let mut i = inc.len();
    loop {
        if i == 0 {
            return (lo, None);
        }
        i -= 1;
        if inc[i] == 0x0f {
            inc[i] = 0;
        } else {
            inc[i] += 1;
            return (lo, Some(pack(&inc)));
        }
    }
}

/// The range of `prefix` within a sorted set.
fn range_of<'a>(
    set: &'a BTreeSet<[u8; 32]>,
    prefix: &str,
) -> std::collections::btree_set::Range<'a, [u8; 32]> {
    use std::ops::Bound::{Excluded, Included, Unbounded};
    let (lo, hi) = prefix_bounds(prefix);
    match hi {
        Some(hi) => set.range((Included(lo), Excluded(hi))),
        None => set.range((Included(lo), Unbounded)),
    }
}

// ─── The wire ───────────────────────────────────────────────────────────

/// `rf` members a reader could not parse (design §2.5, `rf_parse_failed`).
pub static RF_PARSE_FAILED: AtomicU64 = AtomicU64::new(0);
/// Compact members a reader could not decode.
pub static RF_COMPACT_DECODE_FAILED: AtomicU64 = AtomicU64::new(0);

/// Lenient `rf` parsing: a shape this build does not understand reads as no
/// `rf`, counted, never as a failed message (design §2.5, re-review 14).
pub(crate) fn lenient<'de, D, T>(d: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: serde::de::DeserializeOwned,
{
    let v: Option<serde_json::Value> = Option::deserialize(d)?;
    Ok(v.and_then(|v| match serde_json::from_value::<T>(v) {
        Ok(t) => Some(t),
        Err(_) => {
            RF_PARSE_FAILED.fetch_add(1, Ordering::Relaxed);
            None
        }
    }))
}

/// One fingerprint node: `[prefix, count, fp_hex]`.
pub type WireNode = (String, u64, String);
/// One packed split record: `[parent, [16 counts], 16 × 32 hex]`.
pub type WireSplit = (String, Vec<u64>, String);

/// The `rf` member of a `Summary` (FSD §3.4.2).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RfSummary {
    pub v: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub a: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ep: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub e: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub salt: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sid: Option<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub n: Vec<WireNode>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub c: Vec<WireSplit>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lc: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pk: Vec<String>,
    /// Set by the receiving registry, never on the wire: this Summary arrived
    /// over a transport that is not confidential, so its salt is exposed and
    /// is never used (design §6.4, N7).
    #[serde(skip)]
    pub transport_refused: bool,
}

impl RfSummary {
    /// A marker: "I answer RF", with this node's epoch and, when `compact`,
    /// "I decode the compact encoding".
    #[must_use]
    pub fn marker(ep: &str, compact: bool) -> Self {
        Self {
            v: RF_VERSION,
            ep: Some(ep.to_owned()),
            e: compact.then_some(1),
            ..Self::default()
        }
    }

    /// Does this member carry fingerprints (a salt), not just a marker?
    #[must_use]
    pub fn is_fingerprinted(&self) -> bool {
        self.salt.is_some()
    }
}

/// The `rf` member of a `Diff` (FSD §3.4.2).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RfDiff {
    pub v: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ep: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub e: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub st: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub m: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub s: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub l: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub u: Option<String>,
}

impl RfDiff {
    /// A marker on a Diff.
    #[must_use]
    pub fn marker(ep: &str, compact: bool) -> Self {
        Self {
            v: RF_VERSION,
            ep: Some(ep.to_owned()),
            e: compact.then_some(1),
            ..Self::default()
        }
    }
}

/// The reasons a receiver answers `u` (design §2.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unable {
    /// The salt arrived over a non-confidential transport.
    Transport,
    /// A salt change refused (same `ep`, too soon).
    Salt,
    /// The Summary exceeds the node cap, or the mirror is at its cap.
    Cap,
    /// The rebuild bucket or the node-wide slots are exhausted.
    Busy,
    /// A malformed member (bad salt, bad prefix).
    Malformed,
}

impl Unable {
    /// The wire token.
    #[must_use]
    pub const fn token(self) -> &'static str {
        match self {
            Self::Transport => "transport",
            Self::Salt => "salt",
            Self::Cap => "cap",
            Self::Busy => "busy",
            Self::Malformed => "malformed",
        }
    }
}

/// base64url, no padding: the compact encoding's alphabet (design §12.3).
fn b64() -> base64::engine::GeneralPurpose {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
}

/// Decode a compact hash list (`rh` / `wh` / `xh`): base64url of n × 32
/// bytes. A malformed member decodes to nothing, counted.
#[must_use]
pub fn decode_compact_hashes(s: &str) -> Vec<[u8; 32]> {
    match b64().decode(s.as_bytes()) {
        Ok(bytes) if bytes.len() % 32 == 0 => bytes
            .chunks_exact(32)
            .map(|c| c.try_into().expect("32 bytes"))
            .collect(),
        _ => {
            RF_COMPACT_DECODE_FAILED.fetch_add(1, Ordering::Relaxed);
            Vec::new()
        }
    }
}

/// Encode a hash list in the compact form (tests and step B).
#[must_use]
pub fn encode_compact_hashes(hashes: &[[u8; 32]]) -> String {
    let flat: Vec<u8> = hashes.iter().flatten().copied().collect();
    b64().encode(flat)
}

/// Decode one compact body (`eb`).
#[must_use]
pub fn decode_compact_body(s: &str) -> Option<Vec<u8>> {
    let out = b64().decode(s.as_bytes()).ok();
    if out.is_none() {
        RF_COMPACT_DECODE_FAILED.fetch_add(1, Ordering::Relaxed);
    }
    out
}

/// Encode one body in the compact form (tests and step B).
#[must_use]
pub fn encode_compact_body(body: &[u8]) -> String {
    b64().encode(body)
}

/// Decode a 32-byte salt from its wire form.
#[must_use]
pub fn decode_salt(s: &str) -> Option<[u8; 32]> {
    let bytes = b64().decode(s.as_bytes()).ok()?;
    bytes.try_into().ok()
}

/// Encode a salt (tests and step B).
#[must_use]
pub fn encode_salt(salt: &[u8; 32]) -> String {
    b64().encode(salt)
}

/// This process's random 64-bit epoch, drawn once from the OS CSPRNG
/// (design §6.4).
#[must_use]
pub fn process_epoch() -> &'static str {
    static EP: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    EP.get_or_init(|| {
        use rand::RngCore as _;
        let mut b = [0u8; 8];
        rand::rngs::OsRng.fill_bytes(&mut b);
        b64().encode(b)
    })
}

/// Range fingerprints (design §6.4, R6, re-review N7, final review B1): is a
/// frame that arrived over `transport` confidential end to end, so its salt
/// may be used?
///
/// - Reticulum (`reticulum-rs`, `leviculum`): yes. Every frame on every lane
///   is E1-sealed.
/// - HTTP: only when the operator declares the listener confidential with
///   [`HTTP_LISTENER_CONFIDENTIAL_ENV`]. The inbound `TransportId` is `http`
///   for plain and TLS listeners alike, so a listener behind a TLS front end,
///   or one terminating TLS itself, is declared so; an undeclared one is
///   refused.
/// - Everything else (packet radio, serial, I2P, anything new): no. The
///   default is the refusal.
#[must_use]
pub fn inbound_is_confidential(transport: crate::transport::TransportId) -> bool {
    use crate::transport::TransportId;
    transport == TransportId::RETICULUM_RS
        || transport == TransportId::LEVICULUM
        || (transport == TransportId::HTTP && http_listener_confidential())
}

/// Mark an inbound message by the confidentiality of the transport it came
/// over (R6): a salted RF Summary that arrived over a non-confidential one is
/// flagged so its salt is never used, and the receiver answers
/// `u:"transport"`. Everything else is left exactly as it arrived.
pub fn mark_inbound_transport(msg: &mut super::protocol::ReplicationMessage, confidential: bool) {
    if confidential {
        return;
    }
    if let super::protocol::ReplicationMessage::Summary(sm) = msg {
        if let Some(rf) = sm.rf.as_mut() {
            rf.transport_refused = rf.is_fingerprinted();
        }
    }
}

/// The operator flag declaring this node's HTTP listener confidential (it sits
/// behind a TLS front end the operator runs, or terminates TLS itself). `1`,
/// `on` or `true` declares it; anything else, or unset, does not. Read once.
pub const HTTP_LISTENER_CONFIDENTIAL_ENV: &str = "CIRIS_EDGE_HTTP_LISTENER_CONFIDENTIAL";

fn http_listener_confidential() -> bool {
    static FLAG: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *FLAG.get_or_init(|| {
        std::env::var(HTTP_LISTENER_CONFIDENTIAL_ENV)
            .is_ok_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "on" | "true"))
    })
}

// ─── The receiver ───────────────────────────────────────────────────────

/// What the Session hands the receiver for one inbound fingerprinted Summary.
pub struct RxInput<'a> {
    pub peer: &'a str,
    pub kind: EnvelopeKind,
    pub rf: &'a RfSummary,
    pub refs: &'a [EnvelopeRef],
    /// The receive diff before refusal suppression and hash-first learning.
    pub raw_want: &'a HashSet<[u8; 32]>,
    /// The want this node actually sends.
    pub final_want: &'a HashSet<[u8; 32]>,
    /// Is a PROVISIONAL member still not wanted (its refusal still in
    /// backoff, its known hash still known)? Asked of every provisional
    /// member before any sum, so `T_B ⊆ settled_B` holds exactly at compare
    /// time, not only within the TTL.
    pub still_settled: &'a dyn Fn(&[u8; 32]) -> bool,
    /// The effective page (a `list` answer is never given above it).
    pub page: u64,
    pub now: Instant,
}

/// The receiver's answer, and the match feed's receiver-side events.
#[derive(Debug, Default)]
pub struct RxAnswer {
    pub diff: RfDiff,
    /// `(prefix, ids)` for each `match` this answer gave: the compared
    /// snapshot `T_B ∩ p − H` (design §5.7, R3).
    pub matched: Vec<(String, Vec<[u8; 32]>)>,
    /// Whether this answer accepted a new salt (counted).
    pub salt_changed: bool,
    /// Whether a rebuild was refused (counted).
    pub rebuild_refused: bool,
}

#[derive(Debug, Default)]
struct PlaneRx {
    /// `T_B(A)`: ids in the mirror, all settled when they entered.
    ids: BTreeSet<[u8; 32]>,
    /// Provisional members and when they are re-judged.
    provisional: HashMap<[u8; 32], Instant>,
    /// Listed and wanted, not yet admitted.
    pending: HashSet<[u8; 32]>,
    /// The `sid` of the last `lc` applied per prefix.
    lc_sids: HashMap<String, u32>,
    /// Level-2 bucket sums over `ids` under the accepted salt.
    sums: Option<([u8; 32], Box<[Acc; 256]>)>,
}

impl PlaneRx {
    fn bucket(x: &[u8; 32]) -> usize {
        usize::from(x[0])
    }

    fn insert(&mut self, x: [u8; 32]) -> bool {
        if !self.ids.insert(x) {
            return false;
        }
        if let Some((salt, b)) = self.sums.as_mut() {
            b[Self::bucket(&x)].add(&elem(salt, &x));
        }
        true
    }

    fn remove(&mut self, x: &[u8; 32]) -> bool {
        self.provisional.remove(x);
        if !self.ids.remove(x) {
            return false;
        }
        if let Some((salt, b)) = self.sums.as_mut() {
            b[Self::bucket(x)].sub(&elem(salt, x));
        }
        true
    }

    fn rebuild(&mut self, salt: [u8; 32]) {
        let mut b: Box<[Acc; 256]> = Box::new([Acc::default(); 256]);
        for x in &self.ids {
            b[Self::bucket(x)].add(&elem(&salt, x));
        }
        self.sums = Some((salt, b));
    }

    /// The accumulator of `ids ∩ prefix`, minus `exclude` and minus every
    /// parked range nested in `prefix`.
    fn acc(
        &self,
        salt: &[u8; 32],
        prefix: &str,
        exclude: &HashSet<[u8; 32]>,
        pk: &[String],
    ) -> Acc {
        let mut acc = Acc::default();
        match (prefix.len(), self.sums.as_ref()) {
            (0, Some((s, b))) if s == salt => b.iter().for_each(|a| acc.merge(a)),
            (1, Some((s, b))) if s == salt => {
                let (lo, _) = prefix_bounds(prefix);
                let first = usize::from(lo[0]);
                b[first..first + 16].iter().for_each(|a| acc.merge(a));
            }
            (2, Some((s, b))) if s == salt => {
                let (lo, _) = prefix_bounds(prefix);
                acc.merge(&b[usize::from(lo[0])]);
            }
            _ => range_of(&self.ids, prefix).for_each(|x| acc.add(&elem(salt, x))),
        }
        for x in exclude {
            if in_prefix(x, prefix) && self.ids.contains(x) {
                acc.sub(&elem(salt, x));
            }
        }
        for p in pk {
            if p.len() > prefix.len() && p.starts_with(prefix) {
                for x in range_of(&self.ids, p) {
                    if !exclude.contains(x) {
                        acc.sub(&elem(salt, x));
                    }
                }
            }
        }
        acc
    }

    fn ids_in(&self, prefix: &str, exclude: &HashSet<[u8; 32]>, pk: &[String]) -> Vec<[u8; 32]> {
        range_of(&self.ids, prefix)
            .filter(|x| !exclude.contains(*x))
            .filter(|x| {
                !pk.iter()
                    .any(|p| p.len() > prefix.len() && p.starts_with(prefix) && in_prefix(x, p))
            })
            .copied()
            .collect()
    }
}

#[derive(Debug)]
struct PeerRx {
    salt: Option<[u8; 32]>,
    ep: Option<String>,
    salt_at: Option<Instant>,
    tokens: f64,
    tokens_at: Option<Instant>,
    planes: HashMap<EnvelopeKind, PlaneRx>,
}

impl Default for PeerRx {
    fn default() -> Self {
        Self {
            salt: None,
            ep: None,
            salt_at: None,
            tokens: RF_REBUILD_TOKENS,
            tokens_at: None,
            planes: HashMap::new(),
        }
    }
}

impl PeerRx {
    fn refill(&mut self, now: Instant) {
        if let Some(at) = self.tokens_at {
            let gained =
                now.saturating_duration_since(at).as_secs_f64() / RF_REBUILD_REFILL.as_secs_f64();
            self.tokens = (self.tokens + gained).min(RF_REBUILD_TOKENS);
        }
        self.tokens_at = Some(now);
    }
}

/// The receiver half (design §3.2, §6.4). One per node, behind the bridge's
/// lock.
#[derive(Debug, Default)]
pub struct RfReceiver {
    peers: HashMap<String, PeerRx>,
    /// Ids held in every mirror together (the node-wide cap).
    mirror_total: usize,
    /// Peers holding one of the node-wide rebuild slots right now.
    rebuilding: HashSet<String>,
}

/// What happened to one `(peer, plane)` mirror, for gauges.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MirrorStats {
    pub ids: usize,
    pub provisional: usize,
    pub pending: usize,
}

impl RfReceiver {
    /// A receiver with nothing learned.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Ids held in every mirror (`rf_mirror_ids`).
    #[must_use]
    pub fn mirror_total(&self) -> usize {
        self.mirror_total
    }

    /// One `(peer, plane)` mirror's size (tests and gauges).
    #[must_use]
    pub fn mirror_stats(&self, peer: &str, kind: EnvelopeKind) -> MirrorStats {
        self.peers
            .get(peer)
            .and_then(|p| p.planes.get(&kind))
            .map_or_else(MirrorStats::default, |m| MirrorStats {
                ids: m.ids.len(),
                provisional: m.provisional.len(),
                pending: m.pending.len(),
            })
    }

    /// Does `(peer, plane)` hold `x` in its mirror (tests)?
    #[must_use]
    pub fn mirror_contains(&self, peer: &str, kind: EnvelopeKind, x: &[u8; 32]) -> bool {
        self.peers
            .get(peer)
            .and_then(|p| p.planes.get(&kind))
            .is_some_and(|m| m.ids.contains(x))
    }

    /// The public-plane holdings seed after a restart (design §3.2, R24):
    /// only when the mirror is empty, only on `Key` / `Revocation` /
    /// `IdentityOccurrenceRevocation`, only from HOLDINGS (never the wider
    /// settled set), and only when the sender's root count is at least half of
    /// them. Returns how many ids were seeded.
    pub fn seed_from_holdings(
        &mut self,
        peer: &str,
        kind: EnvelopeKind,
        holdings: &[[u8; 32]],
        sender_root_count: u64,
    ) -> usize {
        if !matches!(
            kind,
            EnvelopeKind::Key
                | EnvelopeKind::Revocation
                | EnvelopeKind::IdentityOccurrenceRevocation
        ) {
            return 0;
        }
        let half = u64::try_from(holdings.len() / 2).unwrap_or(u64::MAX);
        if sender_root_count < half {
            return 0;
        }
        let room_pair = RF_MIRROR_CAP_PAIR;
        let room_node = RF_MIRROR_CAP_NODE.saturating_sub(self.mirror_total);
        let plane = self
            .peers
            .entry(peer.to_owned())
            .or_default()
            .planes
            .entry(kind)
            .or_default();
        if !plane.ids.is_empty() {
            return 0;
        }
        let mut n = 0usize;
        for x in holdings.iter().take(room_pair.min(room_node)) {
            if plane.insert(*x) {
                n += 1;
            }
        }
        self.mirror_total += n;
        n
    }

    /// A row from `peer` on `kind` was admitted or found held: a pending id
    /// enters the mirror (R21).
    pub fn note_settled(&mut self, peer: &str, kind: EnvelopeKind, x: &[u8; 32]) {
        let Some(plane) = self
            .peers
            .get_mut(peer)
            .and_then(|p| p.planes.get_mut(&kind))
        else {
            return;
        };
        // A pending id already counts against the node cap: moving it into
        // the mirror changes nothing in the total.
        if plane.pending.remove(x) {
            if !(plane.ids.len() < RF_MIRROR_CAP_PAIR && plane.insert(*x)) {
                self.mirror_total = self.mirror_total.saturating_sub(1);
            }
        }
    }

    /// Forget a peer (its key was revoked or rotated, or it was evicted).
    pub fn forget_peer(&mut self, peer: &str) {
        if let Some(p) = self.peers.remove(peer) {
            let n: usize = p
                .planes
                .values()
                .map(|m| m.ids.len() + m.pending.len())
                .sum();
            self.mirror_total = self.mirror_total.saturating_sub(n);
        }
        self.rebuilding.remove(peer);
    }

    /// Answer one fingerprinted Summary (design §2.3-§2.6, §3.2, §6.4).
    #[allow(clippy::too_many_lines)] // one answer: guards, salt, mirror, nodes
    pub fn answer(&mut self, input: &RxInput<'_>) -> RxAnswer {
        let rf = input.rf;
        let mut out = RxAnswer {
            diff: RfDiff {
                v: RF_VERSION,
                ep: Some(process_epoch().to_owned()),
                e: Some(1),
                sid: rf.sid,
                ..RfDiff::default()
            },
            ..RxAnswer::default()
        };
        let unable = |out: &mut RxAnswer, why: Unable| {
            out.diff.u = Some(why.token().to_owned());
            out.diff.m.clear();
            out.diff.s.clear();
            out.diff.l.clear();
        };
        // The salt, and the transport it came over, first: a salt we may not
        // use is not looked at again.
        if rf.transport_refused {
            unable(&mut out, Unable::Transport);
            return out;
        }
        let Some(salt) = rf.salt.as_deref().and_then(decode_salt) else {
            unable(&mut out, Unable::Malformed);
            return out;
        };
        out.diff.st = Some(hex::encode(salt_tag(&salt)));
        if rf.n.len() + rf.pk.len() > RX_MAX_NODES || rf.c.len() > RX_MAX_SPLITS {
            unable(&mut out, Unable::Cap);
            return out;
        }
        let all_prefixes_valid = rf.n.iter().all(|(p, _, _)| valid_prefix(p))
            && rf.c.iter().all(|(p, counts, fps)| {
                valid_prefix(p)
                    && p.len() < MAX_PREFIX_LEN
                    && counts.len() == 16
                    && fps.len() == 16 * 32
                    && fps.bytes().all(|b| b.is_ascii_hexdigit())
            })
            && rf.lc.iter().all(|p| valid_prefix(p))
            && rf.pk.iter().all(|p| valid_prefix(p));
        if !all_prefixes_valid {
            unable(&mut out, Unable::Malformed);
            return out;
        }
        // ── Salt acceptance (design §6.4, R16).
        let now = input.now;
        let peer = self.peers.entry(input.peer.to_owned()).or_default();
        peer.refill(now);
        let fresh_salt = peer.salt != Some(salt);
        if fresh_salt {
            let accept = match (&peer.salt, &peer.ep, &rf.ep) {
                (None, _, _) => true,
                (Some(_), Some(old), Some(new)) if old != new => true,
                (Some(_), _, _) => peer
                    .salt_at
                    .is_some_and(|at| now.saturating_duration_since(at) >= RF_SALT_MIN_AGE),
            };
            if !accept {
                unable(&mut out, Unable::Salt);
                return out;
            }
            if peer.tokens < 1.0 {
                out.rebuild_refused = true;
                unable(&mut out, Unable::Busy);
                return out;
            }
            let slot_free = self.rebuilding.len() < RF_REBUILD_SLOTS;
            if !slot_free {
                out.rebuild_refused = true;
                unable(&mut out, Unable::Busy);
                return out;
            }
            peer.tokens -= 1.0;
            peer.salt = Some(salt);
            peer.ep.clone_from(&rf.ep);
            peer.salt_at = Some(now);
            out.salt_changed = true;
            // The rebuild runs inside this call: the slot is held for it.
            self.rebuilding.insert(input.peer.to_owned());
        }
        let peer = self.peers.get_mut(input.peer).expect("inserted above");
        let mirror_total = &mut self.mirror_total;
        let plane = peer.planes.entry(input.kind).or_default();
        // ── Provisional entries past their time leave (design §3.2).
        let expired: Vec<[u8; 32]> = plane
            .provisional
            .iter()
            .filter(|(x, at)| now >= **at || !(input.still_settled)(x))
            .map(|(x, _)| *x)
            .collect();
        for x in expired {
            if plane.remove(&x) {
                *mirror_total = mirror_total.saturating_sub(1);
            }
        }
        if plane.sums.as_ref().is_none_or(|(s, _)| *s != salt) {
            plane.rebuild(salt);
        }
        self.rebuilding.remove(input.peer);
        // ── Mirror maintenance (R21; `lc` ordered by `sid`).
        let sid = rf.sid.unwrap_or(0);
        let lc: Vec<&String> = rf
            .lc
            .iter()
            .filter(|p| {
                plane
                    .lc_sids
                    .get(p.as_str())
                    .is_none_or(|last| sid_newer(sid, *last))
            })
            .collect();
        let settle = |x: &[u8; 32]| -> Settle {
            if !input.raw_want.contains(x) {
                Settle::Held
            } else if !input.final_want.contains(x) {
                Settle::Provisional
            } else {
                Settle::Wanted
            }
        };
        let mut capped = false;
        for p in &lc {
            let listed: Vec<[u8; 32]> = input
                .refs
                .iter()
                .map(|r| r.envelope_hash)
                .filter(|x| in_prefix(x, p))
                .collect();
            let keep: HashSet<[u8; 32]> = listed
                .iter()
                .filter(|x| !matches!(settle(x), Settle::Wanted))
                .copied()
                .collect();
            let gone: Vec<[u8; 32]> = range_of(&plane.ids, p)
                .filter(|x| !keep.contains(*x))
                .copied()
                .collect();
            for x in gone {
                if plane.remove(&x) {
                    *mirror_total = mirror_total.saturating_sub(1);
                }
            }
            let before = plane.pending.len();
            plane.pending.retain(|x| !in_prefix(x, p));
            *mirror_total = mirror_total.saturating_sub(before - plane.pending.len());
            if plane.lc_sids.len() >= RF_LC_MEMORY {
                plane.lc_sids.clear();
            }
            plane.lc_sids.insert((*p).clone(), sid);
        }
        let stale_lc: Vec<&String> = rf.lc.iter().filter(|p| !lc.contains(p)).collect();
        for r in input.refs {
            let x = r.envelope_hash;
            // A listing older than one already applied to its range teaches
            // nothing: its ids could be ones A has since stopped offering.
            if stale_lc.iter().any(|p| in_prefix(&x, p)) {
                continue;
            }
            match settle(&x) {
                Settle::Wanted => {
                    if plane.pending.len() < RF_PENDING_CAP
                        && *mirror_total < RF_MIRROR_CAP_NODE
                        && plane.pending.insert(x)
                    {
                        *mirror_total += 1;
                    }
                }
                s => {
                    if plane.ids.contains(&x) {
                        continue;
                    }
                    if plane.ids.len() >= RF_MIRROR_CAP_PAIR || *mirror_total >= RF_MIRROR_CAP_NODE
                    {
                        capped = true;
                        continue;
                    }
                    if plane.insert(x) {
                        *mirror_total += 1;
                        if s == Settle::Provisional {
                            plane.provisional.insert(x, now + RF_PROVISIONAL_TTL);
                        }
                    }
                }
            }
        }
        if capped {
            unable(&mut out, Unable::Cap);
            return out;
        }
        // ── The answers. H = this Summary's head rows (refs under no `lc`).
        let head: HashSet<[u8; 32]> = input
            .refs
            .iter()
            .map(|r| r.envelope_hash)
            .filter(|x| !rf.lc.iter().any(|p| in_prefix(x, p)))
            .collect();
        let plane_name = input.kind.as_wire_str();
        let mut nodes: Vec<(String, u64, String)> = rf.n.clone();
        for (parent, counts, fps) in &rf.c {
            for (i, count) in counts.iter().enumerate() {
                let digit = char::from_digit(u32::try_from(i).unwrap_or(0), 16).unwrap_or('0');
                nodes.push((
                    format!("{parent}{digit}"),
                    *count,
                    fps[i * 32..i * 32 + 32].to_owned(),
                ));
            }
        }
        for (prefix, count_a, fp_a) in nodes {
            let acc = plane.acc(&salt, &prefix, &head, &rf.pk);
            let fp_b = hex::encode(node_fp(plane_name, &prefix, &acc));
            if fp_b == fp_a {
                out.matched
                    .push((prefix.clone(), plane.ids_in(&prefix, &head, &rf.pk)));
                out.diff.m.push(prefix);
            } else if count_a > input.page {
                out.diff.s.push(prefix);
            } else if count_a <= u64::from(RF_LIST_ROWS) || acc.count() <= count_a / 2 {
                out.diff.l.push(prefix);
            } else {
                out.diff.s.push(prefix);
            }
        }
        out
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Settle {
    Held,
    Provisional,
    Wanted,
}

/// `a` is newer than `b` in wrapping `u32` sequence order.
#[must_use]
pub fn sid_newer(a: u32, b: u32) -> bool {
    a != b && a.wrapping_sub(b) < (1u32 << 31)
}

#[cfg(test)]
mod tests;
