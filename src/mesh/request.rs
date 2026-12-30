//! The request door: the one opaque request a node may get from a stranger.
//!
//! A device that is not yet owned asks its owner's announced node to bind it.
//! The request (`Frame::Request`) carries the sender's own key record and a
//! proof signed by the sender's node key over `join_proof_preimage`: the
//! request's fields and the link's handshake transcript hash. The
//! host installs one handler. [`RequestDoor`] guards it on the receive side
//! and [`PendingRequests`] keeps the asker's table on the send side.
//!
//! This is a pure core. It does no I/O, is not async, never reads a clock
//! (time comes in as `now_ms`), and holds no signature code (a
//! [`ProofVerifier`] is passed in).
//!
//! The order of checks on receipt is fixed, cheap ones first so a flood never
//! reaches the expensive one: the per-link rate; for a repeated request id the
//! host's gate and then the repeat rule (the same kind, payload and key record,
//! else a duplicate); for a new id the node-wide ceiling on pending requests
//! and the host's gate; then the signature, the per-sender-key rate, and last
//! the one-pending-per-key rule (an orphaned request of the same key, left on
//! no live link, is replaced rather than refusing it). The key rate is charged on the key id the verifier
//! returned, never on bytes the sender merely claims: a key record is public,
//! so a rate charged before the signature would let anyone spend a victim's
//! budget with forged requests.

use std::collections::HashMap;
use std::hash::Hash;
use std::sync::Arc;

use sha2::{Digest, Sha256};
use thiserror::Error;

use super::frame::{EncodeError, Frame, Status};
use super::join_proof::{join_body, join_proof_preimage};

/// Refusal token: the sender's key is over its rate budget.
pub const TOKEN_RATE_KEY: &str = "mesh_request_rate_key";
/// Refusal token: the link is over its rate budget.
pub const TOKEN_RATE_LINK: &str = "mesh_request_rate_link";
/// Refusal token: the node already holds the most pending requests it allows.
pub const TOKEN_PENDING_FULL: &str = "mesh_request_pending_full";
/// Refusal token: a request with this id is already pending. No response.
pub const TOKEN_DUPLICATE_ID: &str = "mesh_request_duplicate_id";
/// Refusal token: this verified sender key already has a request pending.
pub const TOKEN_KEY_PENDING: &str = "mesh_request_key_pending";
/// Refusal token: the sender's key is over the person-lookup lane's budget.
pub const TOKEN_PERSON_ROWS_RATE_KEY: &str = "mesh_request_person_rows_rate_key";
/// Refusal token: the link is over the person-lookup lane's budget.
pub const TOKEN_PERSON_ROWS_RATE_LINK: &str = "mesh_request_person_rows_rate_link";
/// Refusal token: the person-lookup lane holds the most pending it allows.
pub const TOKEN_PERSON_ROWS_PENDING_FULL: &str = "mesh_request_person_rows_pending_full";
/// Refusal token: the sender's key is over the owner-rows lane's budget.
pub const TOKEN_OWNER_ROWS_RATE_KEY: &str = "mesh_request_owner_rows_rate_key";
/// Refusal token: the link is over the owner-rows lane's budget.
pub const TOKEN_OWNER_ROWS_RATE_LINK: &str = "mesh_request_owner_rows_rate_link";
/// Refusal token: the owner-rows lane holds the most pending it allows.
pub const TOKEN_OWNER_ROWS_PENDING_FULL: &str = "mesh_request_owner_rows_pending_full";
/// Refusal token: this sender key already has an owner-rows request pending.
pub const TOKEN_OWNER_ROWS_KEY_PENDING: &str = "mesh_request_owner_rows_key_pending";
/// Refusal token: the sender's key is over the device list lane's budget.
pub const TOKEN_DEVICE_LIST_RATE_KEY: &str = "mesh_request_device_list_rate_key";
/// Refusal token: the link is over the device list lane's budget.
pub const TOKEN_DEVICE_LIST_RATE_LINK: &str = "mesh_request_device_list_rate_link";
/// Refusal token: the device list lane holds the most pending it allows.
pub const TOKEN_DEVICE_LIST_PENDING_FULL: &str = "mesh_request_device_list_pending_full";
/// Refusal token: this key already has a device list ask pending.
pub const TOKEN_DEVICE_LIST_KEY_PENDING: &str = "mesh_request_device_list_key_pending";
/// Refusal token: the sender's key is over the device list notice lane's
/// budget.
pub const TOKEN_DEVICE_NOTICE_RATE_KEY: &str = "mesh_request_device_list_notice_rate_key";
/// Refusal token: the link is over the device list notice lane's budget.
pub const TOKEN_DEVICE_NOTICE_RATE_LINK: &str = "mesh_request_device_list_notice_rate_link";
/// Refusal token: the notice lane holds the most pending it allows.
pub const TOKEN_DEVICE_NOTICE_PENDING_FULL: &str = "mesh_request_device_list_notice_pending_full";
/// Refusal token: this key already has a device list notice pending.
pub const TOKEN_DEVICE_NOTICE_KEY_PENDING: &str = "mesh_request_device_list_notice_key_pending";
/// Refusal token: this key already has a person lookup pending.
pub const TOKEN_PERSON_ROWS_KEY_PENDING: &str = "mesh_request_person_rows_key_pending";
/// Refusal token: the proof did not verify. No response.
pub const TOKEN_BAD_PROOF: &str = "mesh_request_bad_proof";
/// A key made more streams statements in a window than its lane allows.
pub const TOKEN_STREAMS_RATE_KEY: &str = "mesh_request_streams_rate_key";
/// A link carried more streams statements in a window than its lane allows.
pub const TOKEN_STREAMS_RATE_LINK: &str = "mesh_request_streams_rate_link";
/// Too many streams statements are pending at once.
pub const TOKEN_STREAMS_PENDING_FULL: &str = "mesh_request_streams_pending_full";
/// A key's streams statement came while its last is being answered.
pub const TOKEN_STREAMS_KEY_PENDING: &str = "mesh_request_streams_key_pending";
/// Count: a pending request was proven again by its own sender on another
/// link (the asker's link to this node was folded or closed). Its answer goes
/// to every live link it was proven on. Not a refusal.
pub const TOKEN_REPROVEN: &str = "mesh_request_reproven";
/// Count: an answered request was proven again by its own sender (the first
/// answer went out on a link that closed under it): the same answer is sent
/// again, on the link the repeat came on. Not a refusal. The answer is
/// remembered for `pending_ttl_ms` from the request's arrival, and among as
/// many answers of the request's own lane (its kind's lane, or the shared
/// budget) as may be pending there, at least [`ANSWERS_KEPT`]; where they are
/// more, the key that has the most loses its oldest. Within both bounds a
/// re-proof is answered again and never run twice; past either, it is a new
/// request.
pub const TOKEN_ANSWER_AGAIN: &str = "mesh_request_answer_again";
/// Count: a link closed under a pending request that was proven on no other
/// live link. The request is kept until its ttl for its sender to prove it
/// again on another link; a new request from the same verified key replaces
/// it ([`TOKEN_ORPHAN_REPLACED`]).
pub const TOKEN_ORPHANED: &str = "mesh_request_orphaned";
/// Count: a new request from a verified key replaced that key's orphaned
/// request (pending on no live link), which no longer holds the key's one
/// pending slot. Not a refusal.
pub const TOKEN_ORPHAN_REPLACED: &str = "mesh_request_orphan_replaced";

/// Most links one pending request is remembered on.
const MAX_LINKS_PER_REQUEST: usize = 4;
/// Answers remembered in a lane, at least. Few requests are pending at once where each is
/// answered at once, but an answer has to be remembered for as long as its asker may not have
/// it: a link folded into another, or the seconds until it asks again. With as many as may be
/// pending, four for owner rows, a request came again as a new one, was run twice, and the
/// asker's next one was refused.
pub const ANSWERS_KEPT: usize = 16;
/// Refusal token: the frame was not a `Request`. No response.
pub const TOKEN_NOT_A_REQUEST: &str = "mesh_request_not_a_request";

/// Default requests per sender key per window.
pub const DEFAULT_PER_KEY_PER_WINDOW: u32 = 3;
/// Default requests per link per window.
pub const DEFAULT_PER_LINK_PER_WINDOW: u32 = 6;
/// Person lookups one sender key may make per window (its own lane).
pub const PERSON_ROWS_PER_KEY_PER_WINDOW: u32 = 6;
/// Person lookups one link may carry per window (its own lane).
pub const PERSON_ROWS_PER_LINK_PER_WINDOW: u32 = 12;
/// Owner-rows requests one sender key may make per window (its own lane):
/// one exchange is a request per part each way, up to
/// [`MAX_PARTS`](super::owner_rows::MAX_PARTS) each, and hybrid rows run to
/// about five parts a side, so two whole exchanges a window.
pub const OWNER_ROWS_PER_KEY_PER_WINDOW: u32 = 24;
/// Owner-rows requests one link may carry per window (its own lane).
pub const OWNER_ROWS_PER_LINK_PER_WINDOW: u32 = 24;
/// Owner-rows requests pending at once, node-wide (its own lane).
pub const OWNER_ROWS_MAX_PENDING: usize = 4;
/// Person lookups pending at once, node-wide (its own lane).
pub const PERSON_ROWS_MAX_PENDING: usize = 8;
/// Device list asks one sender key may make per window (its own lane): one
/// ask per answer of at most 7 KiB, so about 220 KiB of list a minute.
pub const DEVICE_LIST_PER_KEY_PER_WINDOW: u32 = 32;
/// Device list asks one link may carry per window (its own lane).
pub const DEVICE_LIST_PER_LINK_PER_WINDOW: u32 = 32;
/// Device list asks pending at once, node-wide (its own lane).
pub const DEVICE_LIST_MAX_PENDING: usize = 16;
/// Device list notices one sender key may make per window (its own lane).
pub const DEVICE_NOTICE_PER_KEY_PER_WINDOW: u32 = 6;
/// Device list notices one link may carry per window (its own lane).
pub const DEVICE_NOTICE_PER_LINK_PER_WINDOW: u32 = 6;
/// Device list notices pending at once, node-wide (its own lane).
pub const DEVICE_NOTICE_MAX_PENDING: usize = 16;
/// Default rate window, in milliseconds.
pub const DEFAULT_WINDOW_MS: u64 = 60_000;
/// Streams statements one key may make per window: one for each link it
/// opens, and links are opened again when one gives way to another.
pub const STREAMS_PER_KEY_PER_WINDOW: u32 = 16;
/// Streams statements one link may carry per window: the first and what is
/// asked again.
pub const STREAMS_PER_LINK_PER_WINDOW: u32 = 8;
/// Most streams statements pending at once, node-wide. Each is answered at
/// once.
pub const STREAMS_MAX_PENDING: usize = 64;
/// Default node-wide ceiling on pending requests.
pub const DEFAULT_MAX_PENDING: usize = 32;
/// Default time a pending request waits for the host, in milliseconds.
pub const DEFAULT_PENDING_TTL_MS: u64 = 30_000;
/// Default bound on tracked sender keys.
pub const DEFAULT_MAX_TRACKED_KEYS: usize = 4_096;
/// Default bound on tracked links.
pub const DEFAULT_MAX_TRACKED_LINKS: usize = 4_096;
/// Default time the asker waits for a response, in milliseconds.
pub const DEFAULT_ASK_TIMEOUT_MS: u64 = 30_000;
/// Default number of requests the asker may have outstanding.
pub const DEFAULT_ASK_MAX: usize = 16;

/// Limits for a [`RequestDoor`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestDoorConfig {
    /// Requests one sender key may make per window.
    pub per_key_per_window: u32,
    /// Requests one link may carry per window.
    pub per_link_per_window: u32,
    /// Length of a rate window, in milliseconds. A zero is treated as one.
    pub window_ms: u64,
    /// Most requests pending at once, node-wide.
    pub max_pending: usize,
    /// How long a pending request waits for the host, in milliseconds.
    pub pending_ttl_ms: u64,
    /// Most sender keys tracked at once.
    pub max_tracked_keys: usize,
    /// Most links tracked at once.
    pub max_tracked_links: usize,
    /// Kinds with a budget of their own. A kind with no lane uses the shared
    /// budget above, exactly as before.
    pub lanes: Vec<(u32, LaneBudget)>,
}

/// One kind's own budget in the door: it never spends the shared budget, and
/// the shared budget never spends it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LaneBudget {
    /// Requests one sender key may make per window in this lane.
    pub per_key_per_window: u32,
    /// Requests one link may carry per window in this lane.
    pub per_link_per_window: u32,
    /// Most requests of this kind pending at once, node-wide.
    pub max_pending: usize,
}

impl Default for RequestDoorConfig {
    fn default() -> Self {
        Self {
            per_key_per_window: DEFAULT_PER_KEY_PER_WINDOW,
            per_link_per_window: DEFAULT_PER_LINK_PER_WINDOW,
            window_ms: DEFAULT_WINDOW_MS,
            max_pending: DEFAULT_MAX_PENDING,
            pending_ttl_ms: DEFAULT_PENDING_TTL_MS,
            max_tracked_keys: DEFAULT_MAX_TRACKED_KEYS,
            max_tracked_links: DEFAULT_MAX_TRACKED_LINKS,
            lanes: vec![
                (
                    super::person_rows::PERSON_ROWS_KIND,
                    LaneBudget {
                        per_key_per_window: PERSON_ROWS_PER_KEY_PER_WINDOW,
                        per_link_per_window: PERSON_ROWS_PER_LINK_PER_WINDOW,
                        max_pending: PERSON_ROWS_MAX_PENDING,
                    },
                ),
                (
                    super::owner_rows::OWNER_ROWS_KIND,
                    LaneBudget {
                        per_key_per_window: OWNER_ROWS_PER_KEY_PER_WINDOW,
                        per_link_per_window: OWNER_ROWS_PER_LINK_PER_WINDOW,
                        max_pending: OWNER_ROWS_MAX_PENDING,
                    },
                ),
                (
                    super::device_list::DEVICE_LIST_KIND,
                    LaneBudget {
                        per_key_per_window: DEVICE_LIST_PER_KEY_PER_WINDOW,
                        per_link_per_window: DEVICE_LIST_PER_LINK_PER_WINDOW,
                        max_pending: DEVICE_LIST_MAX_PENDING,
                    },
                ),
                (
                    super::device_list::DEVICE_LIST_NOTICE_KIND,
                    LaneBudget {
                        per_key_per_window: DEVICE_NOTICE_PER_KEY_PER_WINDOW,
                        per_link_per_window: DEVICE_NOTICE_PER_LINK_PER_WINDOW,
                        max_pending: DEVICE_NOTICE_MAX_PENDING,
                    },
                ),
                (
                    super::streams::STREAMS_STATEMENT_KIND,
                    LaneBudget {
                        per_key_per_window: STREAMS_PER_KEY_PER_WINDOW,
                        per_link_per_window: STREAMS_PER_LINK_PER_WINDOW,
                        max_pending: STREAMS_MAX_PENDING,
                    },
                ),
            ],
        }
    }
}

pub use super::link::LinkHandle;

/// Checks a request's proof. The door holds no signature code.
pub trait ProofVerifier {
    /// Checks that the key record is self-consistent and that `proof` is its
    /// key's signature over `preimage`. Returns the sender's key id on
    /// success.
    fn verify(
        &self,
        key_record: &[u8],
        preimage: &[u8],
        proof: &[u8],
    ) -> Result<String, &'static str>;
}

/// What the door decided about one request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RequestDecision {
    /// Hand to the host handler. The request is now pending until the host
    /// calls [`RequestDoor::answer`].
    Deliver {
        /// The request id, to pass back to `answer`.
        request_id: [u8; 16],
        /// The kind of request.
        kind: u32,
        /// The key id the verifier returned for the sender.
        sender_key_id: String,
        /// The sender's key record statement.
        key_record: Arc<[u8]>,
        /// The opaque payload.
        payload: Vec<u8>,
    },
    /// Refused here.
    Refused {
        /// One of the `TOKEN_*` constants.
        token: &'static str,
        /// The frame to send back, if any. A stranger learns nothing from a
        /// forged or malformed request, so those get none.
        respond: Option<Frame>,
    },
    /// A request already pending, proven again by the same verified key on
    /// this link: nothing is delivered again, and its answer will go to this
    /// link too ([`TOKEN_REPROVEN`]).
    Reproven {
        /// The pending request.
        request_id: [u8; 16],
    },
    /// A request already answered, proven again by the same verified key:
    /// send this answer again on this link ([`TOKEN_ANSWER_AGAIN`]).
    AnswerAgain {
        /// The answer, as it was first sent.
        respond: Frame,
    },
}

#[derive(Debug, Clone)]
struct PendingEntry {
    /// The live links the request was proven on, oldest first. Empty when
    /// every one of them closed: the request is kept until its ttl for its
    /// sender to prove it again.
    links: Vec<LinkHandle>,
    at_ms: u64,
    /// The verified key that sent it: at most one pending per key.
    sender_key_id: String,
    /// The key record it came with: a repeat with another record is a
    /// duplicate, refused before any signature work.
    key_record: Arc<[u8]>,
    /// The lane's kind, or `None` for the shared budget.
    lane: Option<u32>,
    /// Its kind and the hash of its payload: a repeat naming another is not
    /// the same request, refused before any signature work.
    kind: u32,
    body: [u8; 32],
}

/// An answer remembered for its request's ttl, so a request its sender proves
/// again after the first answer was lost with its link is answered the same,
/// never run twice (within the bounds [`TOKEN_ANSWER_AGAIN`] states).
#[derive(Debug, Clone)]
struct AnsweredEntry {
    at_ms: u64,
    sender_key_id: String,
    key_record: Arc<[u8]>,
    lane: Option<u32>,
    kind: u32,
    body: [u8; 32],
    frame: Frame,
}

/// The hash a repeat's payload is compared by.
fn body_hash(payload: &[u8]) -> [u8; 32] {
    Sha256::digest(payload).into()
}

/// The rate charges of one budget: per key and per link.
#[derive(Debug, Default)]
struct Book {
    keys: HashMap<String, (u64, u32)>,
    links: HashMap<LinkHandle, (u64, u32)>,
}

/// The receive side of the request door.
#[derive(Debug)]
pub struct RequestDoor {
    cfg: RequestDoorConfig,
    own_kid: [u8; 32],
    shared: Book,
    lanes: HashMap<u32, (LaneBudget, Book)>,
    pending: HashMap<[u8; 16], PendingEntry>,
    answered: HashMap<[u8; 16], AnsweredEntry>,
    /// Orphans a new request from the same key replaced, for the host to
    /// release ([`Self::take_replaced`]).
    replaced: Vec<[u8; 16]>,
    /// Requests replaced because the same key proved a new one on another
    /// link while theirs were not yet known closed, since last taken.
    stale_replaced: u64,
    /// Why the last refused proof was refused, in the verifier's words.
    refused_for: Option<&'static str>,
}

/// Charge one request to `key` in `window`. Returns false when the key is
/// over `limit`, or when the map is full of other keys of this window.
fn charge<K: Hash + Eq + Clone>(
    map: &mut HashMap<K, (u64, u32)>,
    key: K,
    window: u64,
    limit: u32,
    cap: usize,
) -> bool {
    if !map.contains_key(&key) && map.len() >= cap {
        map.retain(|_, v| v.0 == window);
        if map.len() >= cap {
            return false;
        }
    }
    let entry = map.entry(key).or_insert((window, 0));
    if entry.0 != window {
        *entry = (window, 0);
    }
    entry.1 = entry.1.saturating_add(1);
    entry.1 <= limit
}

/// `Busy` for an attributed peer, nothing for a stranger (CC 5.4.6: a
/// stranger's refused request is answered with silence).
fn busy(attributed: bool, request_id: [u8; 16]) -> Option<Frame> {
    attributed.then(|| Frame::Response {
        request_id,
        status: Status::Busy,
        payload: Vec::new(),
    })
}

/// The answer to a host-gate refusal: the host's own token as a `Refused`
/// name to an attributed peer (`Busy` if the token is not a legal name),
/// nothing to a stranger.
fn gate_refusal(attributed: bool, request_id: [u8; 16], token: &str) -> Option<Frame> {
    if !attributed {
        return None;
    }
    let f = Frame::Response {
        request_id,
        status: Status::Refused(token.to_owned()),
        payload: Vec::new(),
    };
    if f.encode().is_ok() {
        Some(f)
    } else {
        busy(true, request_id)
    }
}

pub use super::gauge::GateVerdict;

/// The refusal tokens of a lane: the key's rate, the link's rate, the pending
/// ceiling, and one pending per key. A lane with no names of its own counts as
/// a person lookup.
fn lane_tokens(lane: Option<u32>) -> (&'static str, &'static str, &'static str, &'static str) {
    use super::device_list::{DEVICE_LIST_KIND, DEVICE_LIST_NOTICE_KIND};
    match lane {
        None => (
            TOKEN_RATE_KEY,
            TOKEN_RATE_LINK,
            TOKEN_PENDING_FULL,
            TOKEN_KEY_PENDING,
        ),
        Some(super::owner_rows::OWNER_ROWS_KIND) => (
            TOKEN_OWNER_ROWS_RATE_KEY,
            TOKEN_OWNER_ROWS_RATE_LINK,
            TOKEN_OWNER_ROWS_PENDING_FULL,
            TOKEN_OWNER_ROWS_KEY_PENDING,
        ),
        Some(DEVICE_LIST_KIND) => (
            TOKEN_DEVICE_LIST_RATE_KEY,
            TOKEN_DEVICE_LIST_RATE_LINK,
            TOKEN_DEVICE_LIST_PENDING_FULL,
            TOKEN_DEVICE_LIST_KEY_PENDING,
        ),
        Some(DEVICE_LIST_NOTICE_KIND) => (
            TOKEN_DEVICE_NOTICE_RATE_KEY,
            TOKEN_DEVICE_NOTICE_RATE_LINK,
            TOKEN_DEVICE_NOTICE_PENDING_FULL,
            TOKEN_DEVICE_NOTICE_KEY_PENDING,
        ),
        Some(super::streams::STREAMS_STATEMENT_KIND) => (
            TOKEN_STREAMS_RATE_KEY,
            TOKEN_STREAMS_RATE_LINK,
            TOKEN_STREAMS_PENDING_FULL,
            TOKEN_STREAMS_KEY_PENDING,
        ),
        Some(_) => (
            TOKEN_PERSON_ROWS_RATE_KEY,
            TOKEN_PERSON_ROWS_RATE_LINK,
            TOKEN_PERSON_ROWS_PENDING_FULL,
            TOKEN_PERSON_ROWS_KEY_PENDING,
        ),
    }
}

fn silent(token: &'static str) -> RequestDecision {
    RequestDecision::Refused {
        token,
        respond: None,
    }
}

impl RequestDoor {
    /// A door for the node whose own 32-byte key thumbprint is `own_kid`. A
    /// proof must have been made for that recipient.
    pub fn new(cfg: RequestDoorConfig, own_kid: [u8; 32]) -> Self {
        let lanes = cfg
            .lanes
            .iter()
            .map(|(k, b)| (*k, (*b, Book::default())))
            .collect();
        Self {
            cfg,
            own_kid,
            shared: Book::default(),
            lanes,
            pending: HashMap::new(),
            answered: HashMap::new(),
            replaced: Vec::new(),
            stale_replaced: 0,
            refused_for: None,
        }
    }

    /// A request arrived on `link`. `frame` must be a `Request`. `transcript`
    /// is THIS link's handshake transcript hash: the proof must cover it, so a
    /// request signed for another link verifies to nothing here. `attributed`
    /// is whether the link is attributed to a known peer: on an unattributed
    /// link a refusal of any kind answers NOTHING (its token is still
    /// returned, so it is counted). `gate` is the host's verdict, asked after
    /// the link-rate check (and, for a new id, the ceiling) and before any
    /// signature: a peer or link the host refuses can neither ask nor prove a
    /// request again.
    ///
    /// Before the signature only the per-link rate, the host's gate, the
    /// repeated-id check and the pending ceiling apply, and a refusal there
    /// may answer `Busy` (or the gate's name) and nothing else. A repeated id
    /// is a duplicate, refused with no signature work, unless it comes with
    /// the same key record, kind and payload as the request it repeats: then
    /// its proof is checked over THIS link's transcript, and when it verifies
    /// to the same key it is that request proven again on this link
    /// ([`RequestDecision::Reproven`] while it is pending,
    /// [`RequestDecision::AnswerAgain`] once answered). That is how a request
    /// survives the link it came on being folded into another: the asker
    /// re-signs it for its new link, and the answer follows. A failed signature answers nothing. Only a verified
    /// request is charged to its sender's key id, and over its budget it is
    /// refused with `Busy`. A request refused by any rate still costs its
    /// link's or key's budget.
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub fn on_request(
        &mut self,
        link: LinkHandle,
        frame: &Frame,
        transcripts: &[[u8; 32]],
        attributed: bool,
        gate: GateVerdict,
        now_ms: u64,
        verifier: &dyn ProofVerifier,
    ) -> RequestDecision {
        let Frame::Request {
            request_id,
            kind,
            key_record,
            payload,
            proof,
        } = frame
        else {
            return silent(TOKEN_NOT_A_REQUEST);
        };
        let window = now_ms / self.cfg.window_ms.max(1);
        // The kind is read before the signature: a forger who claims a lane's
        // kind spends only that lane's link budget.
        let lane = self.lanes.contains_key(kind).then_some(*kind);
        let (per_key, per_link, max_pending) = match lane.and_then(|k| self.lanes.get(&k)) {
            Some((b, _)) => (b.per_key_per_window, b.per_link_per_window, b.max_pending),
            None => (
                self.cfg.per_key_per_window,
                self.cfg.per_link_per_window,
                self.cfg.max_pending,
            ),
        };
        let (tk_rate_key, tk_rate_link, tk_full, tk_key_pending) = lane_tokens(lane);
        let (max_keys, max_links) = (self.cfg.max_tracked_keys, self.cfg.max_tracked_links);
        let book = match lane {
            Some(k) => &mut self.lanes.get_mut(&k).expect("a lane").1,
            None => &mut self.shared,
        };
        if !charge(&mut book.links, link, window, per_link, max_links) {
            return RequestDecision::Refused {
                token: tk_rate_link,
                respond: busy(attributed, *request_id),
            };
        }
        let link_count = book.links.get(&link).map_or(0, |e| e.1);
        self.expire(now_ms);
        // The host's verdict, as one refusal or none.
        let gated = || match gate {
            GateVerdict::Allow => None,
            // This link's allowance divided by the multiplier, at least one:
            // the request just charged already counts in its total.
            GateVerdict::Slow(mult) => (link_count > (per_link / u32::from(mult.max(1))).max(1))
                .then(|| RequestDecision::Refused {
                    token: tk_rate_link,
                    respond: busy(attributed, *request_id),
                }),
            GateVerdict::Refuse(token) => Some(RequestDecision::Refused {
                token,
                respond: gate_refusal(attributed, *request_id, token),
            }),
        };
        // A repeated id: the gate first, so a refused peer or link proves
        // nothing again and is answered nothing again.
        if self.pending.contains_key(request_id) || self.answered.contains_key(request_id) {
            if let Some(refused) = gated() {
                return refused;
            }
            if let Some(d) = self.repeat(link, frame, transcripts, verifier) {
                return d;
            }
        }
        if self.pending.values().filter(|e| e.lane == lane).count() >= max_pending {
            return RequestDecision::Refused {
                token: tk_full,
                respond: busy(attributed, *request_id),
            };
        }
        if let Some(refused) = gated() {
            return refused;
        }
        let sender_key_id = match verify_on_link(
            verifier,
            request_id,
            *kind,
            &self.own_kid,
            key_record,
            payload,
            proof,
            transcripts,
        ) {
            Ok(k) => k,
            Err(why) => {
                self.refused_for = Some(why);
                return silent(TOKEN_BAD_PROOF);
            }
        };
        let book = match lane {
            Some(k) => &mut self.lanes.get_mut(&k).expect("a lane").1,
            None => &mut self.shared,
        };
        if !charge(
            &mut book.keys,
            sender_key_id.clone(),
            window,
            per_key,
            max_keys,
        ) {
            return RequestDecision::Refused {
                token: tk_rate_key,
                respond: busy(attributed, *request_id),
            };
        }
        // One pending request per verified sender key in a lane: a second is
        // refused and does not replace the first, unless the first is an
        // orphan (every link it was proven on closed): an orphan never locks
        // its own key out, the new request replaces it. (The pending table is
        // bounded, so this scan is too.)
        // A pending JOIN proven only on other links than this one is replaced
        // too: a device makes one join at a time, so the same key's new join
        // on another link is a device that restarted while its old link is
        // not yet known closed (CIRISServer#996). Any other kind, and a
        // second join on the same link, still wait their turn.
        let same_key: Vec<([u8; 16], bool)> = self
            .pending
            .iter()
            .filter(|(_, e)| e.lane == lane && e.sender_key_id == sender_key_id)
            .map(|(id, e)| {
                let stale =
                    *kind == crate::mesh::node::JOIN_REQUEST_KIND && !e.links.contains(&link);
                (*id, e.links.is_empty() || stale)
            })
            .collect();
        if same_key.iter().any(|(id, replaceable)| {
            *replaceable && self.pending.get(id).is_some_and(|e| !e.links.is_empty())
        }) {
            self.stale_replaced = self.stale_replaced.saturating_add(1);
        }
        if same_key.iter().any(|(_, orphan)| !orphan) {
            return RequestDecision::Refused {
                token: tk_key_pending,
                respond: busy(attributed, *request_id),
            };
        }
        for (id, _) in &same_key {
            self.pending.remove(id);
            self.replaced.push(*id);
        }
        self.pending.insert(
            *request_id,
            PendingEntry {
                links: vec![link],
                at_ms: now_ms,
                sender_key_id: sender_key_id.clone(),
                key_record: Arc::clone(key_record),
                lane,
                kind: *kind,
                body: body_hash(payload),
            },
        );
        RequestDecision::Deliver {
            request_id: *request_id,
            kind: *kind,
            sender_key_id,
            key_record: Arc::clone(key_record),
            payload: payload.clone(),
        }
    }

    /// A repeated id: a duplicate, or the same request proven again. `None`
    /// when the id is new here.
    fn repeat(
        &mut self,
        link: LinkHandle,
        frame: &Frame,
        transcripts: &[[u8; 32]],
        verifier: &dyn ProofVerifier,
    ) -> Option<RequestDecision> {
        let Frame::Request {
            request_id,
            kind,
            key_record,
            payload,
            proof,
        } = frame
        else {
            return None;
        };
        let (record, sender, first_kind, first_body) = self
            .pending
            .get(request_id)
            .map(|e| {
                (
                    Arc::clone(&e.key_record),
                    e.sender_key_id.clone(),
                    e.kind,
                    e.body,
                )
            })
            .or_else(|| {
                self.answered.get(request_id).map(|a| {
                    (
                        Arc::clone(&a.key_record),
                        a.sender_key_id.clone(),
                        a.kind,
                        a.body,
                    )
                })
            })?;
        // Not the same request: another kind or payload under its id. A
        // duplicate, before any signature work.
        if first_kind != *kind || first_body != body_hash(payload) {
            return Some(silent(TOKEN_DUPLICATE_ID));
        }
        Some(self.reprove(
            link,
            request_id,
            *kind,
            key_record,
            payload,
            proof,
            transcripts,
            (&record, &sender),
            verifier,
        ))
    }

    #[allow(clippy::too_many_arguments)]
    fn reprove(
        &mut self,
        link: LinkHandle,
        request_id: &[u8; 16],
        kind: u32,
        key_record: &Arc<[u8]>,
        payload: &[u8],
        proof: &[u8],
        transcripts: &[[u8; 32]],
        first: (&Arc<[u8]>, &str),
        verifier: &dyn ProofVerifier,
    ) -> RequestDecision {
        let (record, sender) = first;
        // Another key record cannot be the same sender: a duplicate, refused
        // before any signature work, as before.
        if **record != **key_record {
            return silent(TOKEN_DUPLICATE_ID);
        }
        match verify_on_link(
            verifier,
            request_id,
            kind,
            &self.own_kid,
            key_record,
            payload,
            proof,
            transcripts,
        ) {
            Ok(k) if k == sender => {}
            // A replay over another link's transcript, or a forgery: nothing.
            _ => return silent(TOKEN_DUPLICATE_ID),
        }
        if let Some(e) = self.pending.get_mut(request_id) {
            if !e.links.contains(&link) {
                if e.links.len() >= MAX_LINKS_PER_REQUEST {
                    e.links.remove(0);
                }
                e.links.push(link);
            }
            return RequestDecision::Reproven {
                request_id: *request_id,
            };
        }
        match self.answered.get(request_id) {
            Some(a) => RequestDecision::AnswerAgain {
                respond: a.frame.clone(),
            },
            None => silent(TOKEN_DUPLICATE_ID),
        }
    }

    /// The host's answer for a pending request. Returns the `Response` to
    /// send on the request's newest live link, or `None` when the request
    /// expired or is unknown, or is pending on no live link (its answer is
    /// then kept, see [`Self::answer_on_links`]).
    ///
    /// An answer that breaks a frame limit is an error and the request stays
    /// pending, so the host can answer again with something shorter.
    pub fn answer(
        &mut self,
        request_id: &[u8; 16],
        status: Status,
        payload: Vec<u8>,
        now_ms: u64,
    ) -> Result<Option<(LinkHandle, Frame)>, EncodeError> {
        Ok(self
            .answer_on_links(request_id, status, payload, now_ms)?
            .and_then(|(links, f)| links.last().map(|l| (*l, f))))
    }

    /// The host's answer for a pending request, with every live link it was
    /// proven on (oldest first; empty when every one closed). The answer is
    /// remembered: a repeat of the request by its own sender is answered
    /// again from it ([`RequestDecision::AnswerAgain`]), never delivered
    /// twice, within the bounds [`TOKEN_ANSWER_AGAIN`] states. `None` when the
    /// request expired or is unknown.
    ///
    /// # Errors
    /// An answer that breaks a frame limit; the request stays pending.
    pub fn answer_on_links(
        &mut self,
        request_id: &[u8; 16],
        status: Status,
        payload: Vec<u8>,
        now_ms: u64,
    ) -> Result<Option<(Vec<LinkHandle>, Frame)>, EncodeError> {
        let Some(entry) = self.pending.get(request_id).cloned() else {
            return Ok(None);
        };
        if self.is_expired(&entry, now_ms) {
            self.pending.remove(request_id);
            return Ok(None);
        }
        let frame = Frame::Response {
            request_id: *request_id,
            status,
            payload,
        };
        frame.encode()?;
        self.pending.remove(request_id);
        self.make_room_for_answer(entry.lane);
        self.answered.insert(
            *request_id,
            AnsweredEntry {
                at_ms: entry.at_ms,
                sender_key_id: entry.sender_key_id.clone(),
                key_record: Arc::clone(&entry.key_record),
                lane: entry.lane,
                kind: entry.kind,
                body: entry.body,
                frame: frame.clone(),
            },
        );
        Ok(Some((entry.links, frame)))
    }

    /// Room for one more remembered answer in `lane`. Bounded per lane, so one lane's answers
    /// never push out another's; and in a lane it is the key with the most answers that loses
    /// its oldest, so one that asks much never pushes out the last answer of another.
    fn make_room_for_answer(&mut self, lane: Option<u32>) {
        let pending = lane
            .and_then(|k| self.lanes.get(&k))
            .map_or(self.cfg.max_pending, |(b, _)| b.max_pending);
        let mut held: HashMap<&str, usize> = HashMap::new();
        for a in self.answered.values().filter(|a| a.lane == lane) {
            *held.entry(&a.sender_key_id).or_default() += 1;
        }
        if held.values().sum::<usize>() < pending.max(ANSWERS_KEPT) {
            return;
        }
        let goes = self
            .answered
            .iter()
            .filter(|(_, a)| a.lane == lane)
            .min_by_key(|(id, a)| {
                let of_key = held.get(a.sender_key_id.as_str()).copied();
                (std::cmp::Reverse(of_key), a.at_ms, **id)
            })
            .map(|(id, _)| *id);
        if let Some(id) = goes {
            self.answered.remove(&id);
        }
    }

    /// A link closed: its rate entry goes, and it leaves every pending
    /// request it carried. A request still proven on another live link stays
    /// with that link; one left on no live link is kept until its ttl, for its
    /// sender to prove it again on another link ([`TOKEN_ORPHANED`]). Returns
    /// each request the link carried, with the newest live link it is left on
    /// (`None`: orphaned).
    pub fn on_link_closed(&mut self, link: LinkHandle) -> Vec<([u8; 16], Option<LinkHandle>)> {
        self.shared.links.remove(&link);
        for (_, b) in self.lanes.values_mut() {
            b.links.remove(&link);
        }
        let mut out: Vec<([u8; 16], Option<LinkHandle>)> = self
            .pending
            .iter_mut()
            .filter(|(_, e)| e.links.contains(&link))
            .map(|(id, e)| {
                e.links.retain(|l| *l != link);
                (*id, e.links.last().copied())
            })
            .collect();
        out.sort_unstable_by_key(|(id, _)| *id);
        out
    }

    /// The host dropped this request without an answer: it is no longer
    /// pending, so it holds no slot and its sender's next one is not told
    /// `Busy`. Proven again, it is delivered again.
    pub fn release(&mut self, request_id: &[u8; 16]) {
        self.pending.remove(request_id);
    }

    /// Drop pending requests (and remembered answers) older than
    /// `pending_ttl_ms`. Returns how many pending requests were dropped.
    /// Nothing is sent: the sender has its own timeout.
    pub fn expire(&mut self, now_ms: u64) -> usize {
        let before = self.pending.len();
        let ttl = self.cfg.pending_ttl_ms;
        self.pending
            .retain(|_, e| now_ms.saturating_sub(e.at_ms) <= ttl);
        self.answered
            .retain(|_, a| now_ms.saturating_sub(a.at_ms) <= ttl);
        before.saturating_sub(self.pending.len())
    }

    /// The orphaned requests replaced by a new request from the same key
    /// since the last call ([`TOKEN_ORPHAN_REPLACED`]): their answers will
    /// never be sent, and whatever the host holds for them is released.
    pub fn take_replaced(&mut self) -> Vec<[u8; 16]> {
        std::mem::take(&mut self.replaced)
    }

    /// Why the last refused proof was refused, in the verifier's words, once.
    pub fn take_refused_for(&mut self) -> Option<&'static str> {
        self.refused_for.take()
    }

    /// How many of those were replaced by the same key's request on another
    /// link (a restarted asker), since last asked.
    pub fn take_stale_replaced(&mut self) -> u64 {
        std::mem::take(&mut self.stale_replaced)
    }

    /// How many requests are pending.
    pub fn pending(&self) -> usize {
        self.pending.len()
    }

    fn is_expired(&self, entry: &PendingEntry, now_ms: u64) -> bool {
        now_ms.saturating_sub(entry.at_ms) > self.cfg.pending_ttl_ms
    }
}

// ------------------------------------------------------------- send side

/// Why `PendingRequests::start` refused.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum StartError {
    /// A request with this id is already outstanding.
    #[error("a request with this id is already outstanding")]
    DuplicateId,
    /// The table is full.
    #[error("too many requests are outstanding")]
    Full,
    /// The signer refused.
    #[error("the signer refused: {0}")]
    Sign(&'static str),
    /// The request would break a frame limit.
    #[error("the request breaks a frame limit: {0}")]
    Encode(#[from] EncodeError),
}

/// The answer to a request the asker sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    /// The id of the request this answers.
    pub request_id: [u8; 16],
    /// How the request ended.
    pub status: Status,
    /// The opaque payload.
    pub payload: Vec<u8>,
}

/// The asker's table of requests awaiting a response.
#[derive(Debug)]
pub struct PendingRequests {
    timeout_ms: u64,
    max: usize,
    table: HashMap<[u8; 16], u64>,
}

impl PendingRequests {
    /// A table whose entries time out after `timeout_ms` and which holds at
    /// most `max` entries.
    pub fn new(timeout_ms: u64, max: usize) -> Self {
        Self {
            timeout_ms,
            max,
            table: HashMap::new(),
        }
    }

    /// Build a `Request` frame and remember it. `sign` signs the preimage
    /// ([`join_proof_preimage`] over [`join_body`] and this link's
    /// `transcript`) with the node key. `payload` is the challenge. Nothing is
    /// remembered when this returns an error.
    #[allow(clippy::too_many_arguments)]
    pub fn start(
        &mut self,
        request_id: [u8; 16],
        kind: u32,
        recipient_kid: &[u8; 32],
        key_record: Arc<[u8]>,
        payload: Vec<u8>,
        transcript: &[u8; 32],
        now_ms: u64,
        sign: impl FnOnce(&[u8]) -> Result<Vec<u8>, &'static str>,
    ) -> Result<Frame, StartError> {
        self.has_room(&request_id, now_ms)?;
        let frame = Self::signed_again(
            request_id,
            kind,
            recipient_kid,
            key_record,
            payload,
            transcript,
            sign,
        )?;
        self.table.insert(request_id, now_ms);
        Ok(frame)
    }

    /// Remember a request signed outside the table ([`Self::signed_again`],
    /// so the signer runs under no lock): the checks [`Self::start`] makes,
    /// then the request is outstanding from `now_ms`.
    ///
    /// # Errors
    /// [`StartError::DuplicateId`] or [`StartError::Full`]; nothing is
    /// remembered.
    pub fn remember(&mut self, request_id: [u8; 16], now_ms: u64) -> Result<(), StartError> {
        self.has_room(&request_id, now_ms)?;
        self.table.insert(request_id, now_ms);
        Ok(())
    }

    fn has_room(&mut self, request_id: &[u8; 16], now_ms: u64) -> Result<(), StartError> {
        self.expire(now_ms);
        if self.table.contains_key(request_id) {
            return Err(StartError::DuplicateId);
        }
        if self.table.len() >= self.max {
            return Err(StartError::Full);
        }
        Ok(())
    }

    /// Sign an outstanding request again for another link: the link it went
    /// out on was folded or closed before its answer came, so the asker proves
    /// the SAME request (same id, kind, payload) over the new link's
    /// `transcript`. Its start time is kept, so it still times out when the
    /// first send would have. `None` when the id is not outstanding (answered
    /// or timed out): nothing is re-sent.
    ///
    /// # Errors
    /// As [`Self::start`]: the signer refused, or a frame limit.
    #[allow(clippy::too_many_arguments)]
    pub fn reissue(
        &mut self,
        request_id: [u8; 16],
        kind: u32,
        recipient_kid: &[u8; 32],
        key_record: Arc<[u8]>,
        payload: Vec<u8>,
        transcript: &[u8; 32],
        now_ms: u64,
        sign: impl FnOnce(&[u8]) -> Result<Vec<u8>, &'static str>,
    ) -> Result<Option<Frame>, StartError> {
        if !self.is_outstanding(&request_id, now_ms) {
            return Ok(None);
        }
        Self::signed_again(
            request_id,
            kind,
            recipient_kid,
            key_record,
            payload,
            transcript,
            sign,
        )
        .map(Some)
    }

    /// Whether `request_id` still waits for its answer (sent, not answered,
    /// not timed out).
    #[must_use]
    pub fn is_outstanding(&self, request_id: &[u8; 16], now_ms: u64) -> bool {
        self.table
            .get(request_id)
            .is_some_and(|started| now_ms.saturating_sub(*started) <= self.timeout_ms)
    }

    /// The request `request_id` signed over `transcript`: what
    /// [`Self::reissue`] sends, made with no table at hand, so a caller can
    /// sign without holding whatever guards the table.
    ///
    /// # Errors
    /// The signer refused, or a frame limit.
    pub fn signed_again(
        request_id: [u8; 16],
        kind: u32,
        recipient_kid: &[u8; 32],
        key_record: Arc<[u8]>,
        payload: Vec<u8>,
        transcript: &[u8; 32],
        sign: impl FnOnce(&[u8]) -> Result<Vec<u8>, &'static str>,
    ) -> Result<Frame, StartError> {
        let preimage = join_proof_preimage(
            &request_id,
            kind,
            recipient_kid,
            &join_body(&key_record, &payload),
            transcript,
        );
        let proof = sign(&preimage).map_err(StartError::Sign)?;
        let frame = Frame::Request {
            request_id,
            kind,
            key_record,
            payload,
            proof,
        };
        frame.encode()?;
        Ok(frame)
    }

    /// Forget an outstanding request (its waiter gave up).
    pub fn forget(&mut self, request_id: &[u8; 16]) {
        self.table.remove(request_id);
    }

    /// A frame arrived. Returns the outcome when it answers an outstanding
    /// request. A response for an unknown or expired id, a repeat response,
    /// and any frame that is not a `Response` are ignored.
    pub fn on_response(&mut self, frame: &Frame, now_ms: u64) -> Option<Outcome> {
        let Frame::Response {
            request_id,
            status,
            payload,
        } = frame
        else {
            return None;
        };
        let started = self.table.remove(request_id)?;
        if now_ms.saturating_sub(started) > self.timeout_ms {
            return None;
        }
        Some(Outcome {
            request_id: *request_id,
            status: status.clone(),
            payload: payload.clone(),
        })
    }

    /// Drop and return the ids that timed out, in id order.
    pub fn expire(&mut self, now_ms: u64) -> Vec<[u8; 16]> {
        let timeout = self.timeout_ms;
        let mut gone: Vec<[u8; 16]> = self
            .table
            .iter()
            .filter(|(_, &at)| now_ms.saturating_sub(at) > timeout)
            .map(|(id, _)| *id)
            .collect();
        gone.sort_unstable();
        for id in &gone {
            self.table.remove(id);
        }
        gone
    }

    /// How many requests are outstanding.
    pub fn outstanding(&self) -> usize {
        self.table.len()
    }
}

impl Default for PendingRequests {
    fn default() -> Self {
        Self::new(DEFAULT_ASK_TIMEOUT_MS, DEFAULT_ASK_MAX)
    }
}

// ------------------------------------------------------------------ tests

/// The sender key a request's proof verifies to over one of `transcripts`,
/// the link's transcripts newest first: its current one, then the one it had
/// before a first-contact link was promoted (CC: the promotion rewrites the
/// transcript hash, and the far end switches when it reads the promotion
/// message, so a request it signed just before arrives under the old hash).
/// Both name this one link, so no other link's proof verifies here. Where none
/// verifies, why: the asker's key record can be at fault as well (#1279).
#[allow(clippy::too_many_arguments)]
fn verify_on_link(
    verifier: &dyn ProofVerifier,
    request_id: &[u8; 16],
    kind: u32,
    own_kid: &[u8; 32],
    key_record: &Arc<[u8]>,
    payload: &[u8],
    proof: &[u8],
    transcripts: &[[u8; 32]],
) -> Result<String, &'static str> {
    let body = join_body(key_record, payload);
    let mut why = "no_transcript";
    for t in transcripts.iter().take(2) {
        let preimage = join_proof_preimage(request_id, kind, own_kid, &body, t);
        match verifier.verify(key_record, &preimage, proof) {
            Ok(k) => return Ok(k),
            Err(e) => why = e,
        }
    }
    Err(why)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::mesh::frame::MAX_OPAQUE_PAYLOAD;
    use std::cell::{Cell, RefCell};

    /// A verifier that counts calls, records preimages, and accepts only the
    /// proof `good` made over `expected` (when set).
    struct Fake {
        calls: Cell<u32>,
        expected: RefCell<Option<Vec<u8>>>,
    }

    impl Fake {
        fn new() -> Self {
            Self {
                calls: Cell::new(0),
                expected: RefCell::new(None),
            }
        }
    }

    impl ProofVerifier for Fake {
        fn verify(&self, kr: &[u8], preimage: &[u8], proof: &[u8]) -> Result<String, &'static str> {
            self.calls.set(self.calls.get() + 1);
            if proof != b"good" {
                return Err("bad");
            }
            if let Some(want) = self.expected.borrow().as_ref() {
                if want != preimage {
                    return Err("wrong preimage");
                }
            }
            Ok(format!("key-{}", kr.first().copied().unwrap_or(0)))
        }
    }

    fn req(id: u8, key: u8, proof: &[u8]) -> Frame {
        Frame::Request {
            request_id: [id; 16],
            kind: 7,
            key_record: Arc::from(&[key][..]),
            payload: vec![1, 2, 3],
            proof: proof.to_vec(),
        }
    }

    fn door(cfg: RequestDoorConfig) -> RequestDoor {
        RequestDoor::new(cfg, OWN)
    }

    fn big() -> RequestDoorConfig {
        RequestDoorConfig {
            per_key_per_window: 1000,
            per_link_per_window: 1000,
            max_pending: 1000,
            ..RequestDoorConfig::default()
        }
    }

    fn token(d: &RequestDecision) -> &'static str {
        match d {
            RequestDecision::Refused { token, .. } => token,
            RequestDecision::Deliver { .. } => "delivered",
            RequestDecision::Reproven { .. } => TOKEN_REPROVEN,
            RequestDecision::AnswerAgain { .. } => TOKEN_ANSWER_AGAIN,
        }
    }

    /// This node's key thumbprint, and the link's handshake transcript.
    const OWN: [u8; 32] = [0x77; 32];
    const T: [u8; 32] = [0x55; 32];

    /// The door's call with the fixed transcript.
    trait Go {
        fn go(
            &mut self,
            link: LinkHandle,
            frame: &Frame,
            now_ms: u64,
            v: &dyn ProofVerifier,
        ) -> RequestDecision;
    }

    impl Go for RequestDoor {
        fn go(
            &mut self,
            link: LinkHandle,
            frame: &Frame,
            now_ms: u64,
            v: &dyn ProofVerifier,
        ) -> RequestDecision {
            self.on_request(link, frame, &[T], true, GateVerdict::Allow, now_ms, v)
        }
    }

    const L1: LinkHandle = LinkHandle(1);
    const L2: LinkHandle = LinkHandle(2);

    /// Catches a door that runs the verifier before a cheap check, runs the
    /// checks in the wrong order, or charges the key before the signature.
    /// The order is link rate, pending ceiling, duplicate id, signature, key
    /// rate.
    #[test]
    fn the_checks_run_link_then_ceiling_then_id_then_signature_then_key() {
        let v = Fake::new();
        // Link rate: the verifier is not called for the refused request.
        let mut d = door(RequestDoorConfig {
            per_link_per_window: 1,
            ..big()
        });
        d.go(L1, &req(1, 1, b"good"), 0, &v);
        assert_eq!(v.calls.get(), 1);
        assert_eq!(
            token(&d.go(L1, &req(2, 2, b"good"), 0, &v)),
            TOKEN_RATE_LINK
        );
        assert_eq!(v.calls.get(), 1);
        // Pending ceiling: likewise.
        let mut d = door(RequestDoorConfig {
            max_pending: 1,
            ..big()
        });
        v.calls.set(0);
        d.go(L1, &req(1, 1, b"good"), 0, &v);
        assert_eq!(
            token(&d.go(L1, &req(2, 2, b"good"), 0, &v)),
            TOKEN_PENDING_FULL
        );
        assert_eq!(v.calls.get(), 1);
        // Duplicate id: likewise (ceiling not reached).
        let mut d = door(big());
        v.calls.set(0);
        d.go(L1, &req(1, 1, b"good"), 0, &v);
        assert_eq!(
            token(&d.go(L2, &req(1, 2, b"good"), 0, &v)),
            TOKEN_DUPLICATE_ID
        );
        assert_eq!(v.calls.get(), 1);
        // Key rate comes after the signature: the verifier IS called.
        let mut d = door(RequestDoorConfig {
            per_key_per_window: 1,
            ..big()
        });
        v.calls.set(0);
        d.go(L1, &req(1, 9, b"good"), 0, &v);
        assert_eq!(token(&d.go(L1, &req(2, 9, b"good"), 0, &v)), TOKEN_RATE_KEY);
        assert_eq!(
            v.calls.get(),
            2,
            "the key rate is judged after the signature"
        );
        // Everything exceeded at once: the link wins, then the ceiling, then
        // the key.
        let mut d = door(RequestDoorConfig {
            per_key_per_window: 1,
            per_link_per_window: 2,
            max_pending: 1,
            ..big()
        });
        d.go(L1, &req(1, 1, b"good"), 0, &v);
        assert_eq!(
            token(&d.go(L1, &req(2, 1, b"good"), 0, &v)),
            TOKEN_PENDING_FULL
        );
        assert_eq!(
            token(&d.go(L1, &req(3, 1, b"good"), 0, &v)),
            TOKEN_RATE_LINK
        );
    }

    /// Catches a door that lets anyone holding a victim's public key record
    /// spend the victim's budget: forged requests carrying the victim's key
    /// record, on another link, must not stop the victim's genuine request.
    #[test]
    fn forged_requests_with_a_victims_key_record_do_not_spend_the_victims_budget() {
        let v = Fake::new();
        let mut d = door(RequestDoorConfig {
            per_key_per_window: 3,
            per_link_per_window: 6,
            ..big()
        });
        let mut link_refused = 0;
        for i in 0..50u8 {
            // The victim's key record is [9]; the proof is forged.
            let t = token(&d.go(L2, &req(100 + i, 9, b"forged"), 0, &v));
            assert!(t == TOKEN_BAD_PROOF || t == TOKEN_RATE_LINK, "{t}");
            link_refused += usize::from(t == TOKEN_RATE_LINK);
        }
        assert_eq!(link_refused, 44, "the attacker's own link limit holds it");
        assert_eq!(
            v.calls.get(),
            6,
            "only the link's budget reaches the verifier"
        );
        // The victim's genuine request on its own link is delivered.
        assert_eq!(token(&d.go(L1, &req(1, 9, b"good"), 0, &v)), "delivered");
    }

    /// Catches a per-key limit that no longer binds a real sender: the fourth
    /// request in a window is refused, even across two links.
    #[test]
    fn the_key_limit_stops_a_real_senders_fourth_request_across_two_links() {
        let v = Fake::new();
        let mut d = door(big_with_key_limit(3));
        for (i, l) in [L1, L2, L1].into_iter().enumerate() {
            let id = u8::try_from(i).unwrap() + 1;
            assert_eq!(token(&d.go(l, &req(id, 9, b"good"), 0, &v)), "delivered");
            // One pending per key: the host answers before the next ask.
            d.answer(&[id; 16], Status::Ok, vec![], 0).unwrap().unwrap();
        }
        let r = d.go(L2, &req(4, 9, b"good"), 0, &v);
        assert_eq!(
            r,
            RequestDecision::Refused {
                token: TOKEN_RATE_KEY,
                respond: Some(Frame::Response {
                    request_id: [4; 16],
                    status: Status::Busy,
                    payload: vec![]
                })
            }
        );
        // A different real sender is untouched.
        assert_eq!(token(&d.go(L1, &req(5, 8, b"good"), 0, &v)), "delivered");
    }

    fn big_with_key_limit(n: u32) -> RequestDoorConfig {
        RequestDoorConfig {
            per_key_per_window: n,
            ..big()
        }
    }

    /// Catches a rate or ceiling refusal that says nothing, or one that leaks
    /// a reason, and a forged request that gets any answer at all.
    #[test]
    fn a_rate_refusal_answers_busy_and_a_forged_or_malformed_request_answers_nothing() {
        let v = Fake::new();
        let mut d = door(RequestDoorConfig {
            per_key_per_window: 1,
            ..big()
        });
        d.go(L1, &req(1, 1, b"good"), 0, &v);
        let r = d.go(L1, &req(2, 1, b"good"), 0, &v);
        assert_eq!(
            r,
            RequestDecision::Refused {
                token: TOKEN_RATE_KEY,
                respond: Some(Frame::Response {
                    request_id: [2; 16],
                    status: Status::Busy,
                    payload: vec![]
                })
            }
        );
        let r = d.go(L1, &req(3, 2, b"forged"), 0, &v);
        assert_eq!(
            r,
            RequestDecision::Refused {
                token: TOKEN_BAD_PROOF,
                respond: None
            }
        );
        let not_req = Frame::Want { ids: vec![] };
        assert_eq!(
            d.go(L1, &not_req, 0, &v),
            RequestDecision::Refused {
                token: TOKEN_NOT_A_REQUEST,
                respond: None
            }
        );
    }

    /// Catches a duplicate id that replaces the first pending request or that
    /// gets an answer.
    #[test]
    fn a_second_request_with_a_pending_id_is_refused_and_does_not_replace_the_first() {
        let v = Fake::new();
        let mut d = door(big());
        d.go(L1, &req(5, 1, b"good"), 0, &v);
        let r = d.go(L2, &req(5, 2, b"good"), 1, &v);
        assert_eq!(
            r,
            RequestDecision::Refused {
                token: TOKEN_DUPLICATE_ID,
                respond: None
            }
        );
        assert_eq!(d.pending(), 1);
        let (link, _) = d.answer(&[5; 16], Status::Ok, vec![], 2).unwrap().unwrap();
        assert_eq!(link, L1);
    }

    /// Catches a refused request that does not cost its budget, and a window
    /// that never rolls over.
    #[test]
    fn a_refused_request_still_costs_budget_and_a_new_window_resets_it() {
        let v = Fake::new();
        // The link's budget: a refused request still counts against it.
        let mut d = door(RequestDoorConfig {
            per_link_per_window: 1,
            window_ms: 100,
            ..big()
        });
        assert_eq!(token(&d.go(L1, &req(1, 1, b"good"), 0, &v)), "delivered");
        assert_eq!(
            token(&d.go(L1, &req(2, 1, b"good"), 1, &v)),
            TOKEN_RATE_LINK
        );
        assert_eq!(
            token(&d.go(L1, &req(3, 1, b"good"), 99, &v)),
            TOKEN_RATE_LINK
        );
        d.answer(&[1; 16], Status::Ok, vec![], 99).unwrap().unwrap();
        assert_eq!(token(&d.go(L1, &req(4, 1, b"good"), 100, &v)), "delivered");
        // The key's budget: the over-budget request is itself counted, and a
        // new window resets it.
        let mut d = door(RequestDoorConfig {
            per_key_per_window: 2,
            window_ms: 100,
            ..big()
        });
        assert_eq!(token(&d.go(L1, &req(1, 1, b"good"), 0, &v)), "delivered");
        d.answer(&[1; 16], Status::Ok, vec![], 0).unwrap().unwrap();
        assert_eq!(token(&d.go(L1, &req(2, 1, b"good"), 1, &v)), "delivered");
        d.answer(&[2; 16], Status::Ok, vec![], 1).unwrap().unwrap();
        assert_eq!(token(&d.go(L2, &req(3, 1, b"good"), 2, &v)), TOKEN_RATE_KEY);
        assert_eq!(
            token(&d.go(L2, &req(4, 1, b"good"), 99, &v)),
            TOKEN_RATE_KEY
        );
        assert_eq!(token(&d.go(L1, &req(5, 1, b"good"), 100, &v)), "delivered");
    }

    /// Catches a tracking map that grows without bound, or one that refuses a
    /// new key forever once it has filled.
    #[test]
    fn the_tracking_maps_are_bounded_and_drop_past_windows_first() {
        let v = Fake::new();
        let mut d = door(RequestDoorConfig {
            max_tracked_keys: 2,
            window_ms: 100,
            ..big()
        });
        assert_eq!(token(&d.go(L1, &req(1, 1, b"good"), 0, &v)), "delivered");
        assert_eq!(token(&d.go(L1, &req(2, 2, b"good"), 0, &v)), "delivered");
        assert_eq!(token(&d.go(L1, &req(3, 3, b"good"), 0, &v)), TOKEN_RATE_KEY);
        assert_eq!(d.shared.keys.len(), 2);
        // A later window drops the old entries, so a new key fits.
        assert_eq!(token(&d.go(L1, &req(4, 3, b"good"), 100, &v)), "delivered");
        assert!(d.shared.keys.len() <= 2);

        let mut d = door(RequestDoorConfig {
            max_tracked_links: 1,
            window_ms: 100,
            ..big()
        });
        assert_eq!(token(&d.go(L1, &req(1, 1, b"good"), 0, &v)), "delivered");
        assert_eq!(
            token(&d.go(L2, &req(2, 2, b"good"), 0, &v)),
            TOKEN_RATE_LINK
        );
        assert_eq!(token(&d.go(L2, &req(3, 3, b"good"), 100, &v)), "delivered");
        assert!(d.shared.links.len() <= 1);
    }

    /// Catches an expiry that fires early or never, an answer to an expired
    /// request, and a closed link that takes a pending request with it (its
    /// sender may still prove it on another link: it is kept, orphaned, until
    /// the ttl, and its answer is remembered, not sent on the dead link).
    #[test]
    fn pending_requests_expire_after_the_ttl_and_a_closed_link_orphans_its_own() {
        let v = Fake::new();
        let mut d = door(RequestDoorConfig {
            pending_ttl_ms: 1000,
            ..big()
        });
        d.go(L1, &req(1, 1, b"good"), 0, &v);
        assert_eq!(d.expire(1000), 0);
        assert_eq!(d.pending(), 1);
        assert_eq!(d.expire(1001), 1);
        assert_eq!(d.pending(), 0);
        assert_eq!(d.answer(&[1; 16], Status::Ok, vec![], 1001), Ok(None));

        // An answer after the ttl is None even if expire never ran.
        d.go(L1, &req(2, 2, b"good"), 5000, &v);
        assert_eq!(d.answer(&[2; 16], Status::Ok, vec![], 6001), Ok(None));
        assert_eq!(d.pending(), 0);
        assert_eq!(d.answer(&[9; 16], Status::Ok, vec![], 0), Ok(None));

        d.go(L1, &req(3, 3, b"good"), 7000, &v);
        d.go(L2, &req(4, 4, b"good"), 7000, &v);
        assert_eq!(d.on_link_closed(L1), vec![([3; 16], None)]);
        // Orphaned, not dropped: it waits for its sender until the ttl.
        assert_eq!(d.pending(), 2);
        // Answered while orphaned: no live link to send on (`answer` names
        // none), the answer is kept for a repeat.
        let (links, _) = d
            .answer_on_links(&[3; 16], Status::Ok, vec![], 7001)
            .unwrap()
            .unwrap();
        assert!(links.is_empty());
        assert!(d
            .answer(&[4; 16], Status::Ok, vec![], 7001)
            .unwrap()
            .is_some());
        // An orphan nobody proves again expires with the ttl.
        d.go(L1, &req(5, 5, b"good"), 9000, &v);
        d.on_link_closed(L1);
        assert_eq!(d.pending(), 1);
        assert_eq!(d.expire(10_001), 1);
        assert_eq!(d.pending(), 0);
    }

    /// The fold class, at the door: a request whose link is folded into
    /// another is proven again there by its sender (the same request signed
    /// over the new link's transcript). Catches a door that delivers it twice,
    /// answers on the dead link only, or lets anyone else's repeat move it.
    #[test]
    fn a_request_proven_again_on_another_link_is_answered_there_and_delivered_once() {
        let v = Fake::new();
        let mut d = door(big());
        assert_eq!(token(&d.go(L1, &req(1, 9, b"good"), 0, &v)), "delivered");
        // The same request, the same key, on L2: proven again, not delivered.
        assert_eq!(
            d.go(L2, &req(1, 9, b"good"), 1, &v),
            RequestDecision::Reproven {
                request_id: [1; 16]
            }
        );
        assert_eq!(d.pending(), 1);
        // A repeat with another key record is a duplicate, before any
        // signature work; one whose proof fails is a duplicate too.
        let calls = v.calls.get();
        assert_eq!(
            token(&d.go(L2, &req(1, 8, b"good"), 2, &v)),
            TOKEN_DUPLICATE_ID
        );
        assert_eq!(v.calls.get(), calls, "no signature work for another key");
        assert_eq!(
            token(&d.go(L2, &req(1, 9, b"forged"), 2, &v)),
            TOKEN_DUPLICATE_ID
        );
        // The first link closes: the request stays on L2.
        assert_eq!(d.on_link_closed(L1), vec![([1; 16], Some(L2))]);
        let (links, frame) = d
            .answer_on_links(&[1; 16], Status::Ok, vec![7], 3)
            .unwrap()
            .unwrap();
        assert_eq!(links, vec![L2]);
        // Its sender proves it again after the answer (the answer was lost
        // with a link): the same answer again, never a second delivery.
        assert_eq!(
            d.go(LinkHandle(3), &req(1, 9, b"good"), 4, &v),
            RequestDecision::AnswerAgain { respond: frame }
        );
        assert_eq!(d.pending(), 0);
        // The answer is remembered for the ttl only.
        d.expire(4 + DEFAULT_PENDING_TTL_MS + 1);
        assert_eq!(
            token(&d.go(
                LinkHandle(3),
                &req(1, 9, b"good"),
                4 + DEFAULT_PENDING_TTL_MS + 1,
                &v
            )),
            "delivered"
        );
    }

    /// F1. Catches a re-proof that slips past the host's gate: a peer or link
    /// the server has refused may not prove a request again (no signature
    /// work, no `Reproven`, no answer sent again), and a slowed link's repeat
    /// is held to the slowed allowance like a new request.
    #[test]
    fn a_refused_peer_cannot_prove_a_request_again_or_be_answered_again() {
        let v = Fake::new();
        let refuse = GateVerdict::Refuse("host_gate_closed");
        let mut d = door(big());
        assert_eq!(token(&d.go(L1, &req(1, 9, b"good"), 0, &v)), "delivered");
        let calls = v.calls.get();
        assert_eq!(
            token(&on(&mut d, L2, &req(1, 9, b"good"), true, refuse, 1, &v)),
            "host_gate_closed"
        );
        assert_eq!(v.calls.get(), calls, "no signature work for a refused peer");
        // Still pending on L1 only: the refused link was not added.
        let (links, _) = d
            .answer_on_links(&[1; 16], Status::Ok, vec![7], 2)
            .unwrap()
            .unwrap();
        assert_eq!(links, vec![L1]);
        // Answered: a refused link is not answered again either.
        assert_eq!(
            token(&on(&mut d, L2, &req(1, 9, b"good"), true, refuse, 3, &v)),
            "host_gate_closed"
        );
        assert_eq!(v.calls.get(), calls);
        // A slowed link past its slowed allowance is refused before the verify.
        let mut d = door(RequestDoorConfig {
            per_link_per_window: 4,
            ..big()
        });
        assert_eq!(token(&d.go(L1, &req(2, 9, b"good"), 0, &v)), "delivered");
        let calls = v.calls.get();
        on(
            &mut d,
            L2,
            &req(9, 1, b"forged"),
            true,
            GateVerdict::Allow,
            0,
            &v,
        );
        let slow = GateVerdict::Slow(4);
        assert_eq!(
            token(&on(&mut d, L2, &req(2, 9, b"good"), true, slow, 0, &v)),
            TOKEN_RATE_LINK
        );
        assert_eq!(v.calls.get(), calls + 1, "only the forged one was verified");
    }

    /// F4. Catches a re-proof that is not the same request: its kind or its
    /// payload differs from the one first delivered. A duplicate, refused
    /// before any signature work, pending or answered.
    #[test]
    fn a_re_proof_with_another_kind_or_payload_is_a_duplicate_before_the_verify() {
        let v = Fake::new();
        let mut d = door(big());
        assert_eq!(token(&d.go(L1, &req(1, 9, b"good"), 0, &v)), "delivered");
        let calls = v.calls.get();
        let other_payload = Frame::Request {
            request_id: [1; 16],
            kind: 7,
            key_record: Arc::from(&[9u8][..]),
            payload: vec![9, 9, 9],
            proof: b"good".to_vec(),
        };
        let other_kind = Frame::Request {
            request_id: [1; 16],
            kind: 8,
            key_record: Arc::from(&[9u8][..]),
            payload: vec![1, 2, 3],
            proof: b"good".to_vec(),
        };
        for f in [&other_payload, &other_kind] {
            assert_eq!(token(&d.go(L2, f, 1, &v)), TOKEN_DUPLICATE_ID);
        }
        assert_eq!(v.calls.get(), calls, "no signature work");
        d.answer(&[1; 16], Status::Ok, vec![], 2).unwrap();
        for f in [&other_payload, &other_kind] {
            assert_eq!(token(&d.go(L2, f, 3, &v)), TOKEN_DUPLICATE_ID);
        }
        assert_eq!(v.calls.get(), calls, "no signature work once answered");
        // The same request is still proven again.
        assert_eq!(
            token(&d.go(L2, &req(1, 9, b"good"), 4, &v)),
            TOKEN_ANSWER_AGAIN
        );
    }

    /// F2, at the door. Catches an orphan that locks its own key out: a
    /// request whose every link closed still holds the one-pending-per-key
    /// slot, so the same key's new request on its new link is refused
    /// `KEY_PENDING` until the orphan's ttl. A new request from the orphan's
    /// own verified key replaces it; a live pending request still refuses.
    #[test]
    fn an_orphaned_request_does_not_lock_out_its_own_key() {
        let v = Fake::new();
        let mut d = door(big());
        assert_eq!(token(&d.go(L1, &req(1, 9, b"good"), 0, &v)), "delivered");
        assert_eq!(d.on_link_closed(L1), vec![([1; 16], None)]);
        assert_eq!(token(&d.go(L2, &req(2, 9, b"good"), 1, &v)), "delivered");
        assert_eq!(d.pending(), 1, "the orphan was replaced");
        assert_eq!(d.answer(&[1; 16], Status::Ok, vec![], 2), Ok(None));
        // The new one is live on L2: a third from the key still waits.
        assert_eq!(
            token(&d.go(L2, &req(3, 9, b"good"), 3, &v)),
            TOKEN_KEY_PENDING
        );
        // Another key's orphan is not this key's to replace.
        assert_eq!(token(&d.go(L1, &req(4, 8, b"good"), 4, &v)), "delivered");
        d.on_link_closed(L1);
        assert_eq!(
            token(&d.go(L2, &req(5, 9, b"good"), 5, &v)),
            TOKEN_KEY_PENDING
        );
        assert_eq!(d.pending(), 2);
    }

    /// F3. Catches one lane's answers evicting another's: the door remembers
    /// up to its lane's own ceiling of answers, so a burst of person lookups
    /// never makes a join's re-proof run the join a second time.
    #[test]
    fn a_burst_of_lane_answers_never_evicts_another_lanes_answer() {
        use crate::mesh::person_rows::PERSON_ROWS_KIND;
        let v = Fake::new();
        let mut d = door(RequestDoorConfig {
            max_pending: 2,
            ..RequestDoorConfig::default()
        });
        assert_eq!(token(&d.go(L1, &req(1, 9, b"good"), 0, &v)), "delivered");
        let (_, first) = d.answer(&[1; 16], Status::Ok, vec![7], 0).unwrap().unwrap();
        for i in 0..20u8 {
            let id = 100 + i;
            let f = Frame::Request {
                request_id: [id; 16],
                kind: PERSON_ROWS_KIND,
                key_record: Arc::from(&[id][..]),
                payload: vec![1, 2, 3],
                proof: b"good".to_vec(),
            };
            assert_eq!(
                token(&d.go(LinkHandle(u64::from(id)), &f, 0, &v)),
                "delivered"
            );
            d.answer(&[id; 16], Status::Ok, vec![], 0).unwrap();
        }
        assert_eq!(
            d.go(L2, &req(1, 9, b"good"), 1, &v),
            RequestDecision::AnswerAgain { respond: first }
        );
    }

    /// Five peers ask for owner rows, part by part, while a sixth has not got its answer yet and
    /// asks for it again. Would catch: a door that has forgotten that answer, runs the request
    /// a second time and refuses the sixth's next one because of it. And one that remembers
    /// without a bound.
    #[test]
    fn peers_that_ask_much_do_not_push_out_the_answer_another_still_waits_for() {
        use crate::mesh::owner_rows::OWNER_ROWS_KIND;
        let v = Fake::new();
        let mut d = door(big());
        let ask = |id: u8, key: u8| Frame::Request {
            request_id: [id; 16],
            kind: OWNER_ROWS_KIND,
            key_record: Arc::from(&[key][..]),
            payload: vec![1, 2, 3],
            proof: b"good".to_vec(),
        };
        let answered = |d: &mut RequestDoor, id: u8, key: u8| {
            let link = LinkHandle(u64::from(key));
            assert_eq!(token(&d.go(link, &ask(id, key), 0, &v)), "delivered");
            let answer = d.answer(&[id; 16], Status::Ok, vec![id], 0);
            answer.unwrap().unwrap().1
        };
        let first = answered(&mut d, 1, 9);
        for n in 0..20u8 {
            answered(&mut d, 100 + n, 10 + n % 5);
        }
        assert_eq!(
            d.go(L2, &ask(1, 9), 1, &v),
            RequestDecision::AnswerAgain { respond: first }
        );
        for key in 30..80u8 {
            answered(&mut d, 150 + key, key);
        }
        assert_eq!(d.answered.len(), ANSWERS_KEPT);
    }

    /// Catches a proof made for one link accepted as a re-proof on another:
    /// the repeat is checked over the transcript of the link it came on.
    #[test]
    fn a_repeat_signed_for_another_link_is_a_duplicate() {
        let v = Fake::new();
        let mut d = door(big());
        let r = req(1, 9, b"good");
        assert_eq!(token(&d.go(L1, &r, 0, &v)), "delivered");
        let Frame::Request {
            kind,
            key_record,
            payload,
            ..
        } = &r
        else {
            unreachable!()
        };
        let other: [u8; 32] = [0x66; 32];
        *v.expected.borrow_mut() = Some(join_proof_preimage(
            &[1; 16],
            *kind,
            &OWN,
            &join_body(key_record, payload),
            &other,
        ));
        // Signed over `other`, arriving on a link whose transcript is `T`.
        assert_eq!(token(&d.go(L2, &r, 1, &v)), TOKEN_DUPLICATE_ID);
        assert_eq!(
            d.on_request(L2, &r, &[other], true, GateVerdict::Allow, 1, &v),
            RequestDecision::Reproven {
                request_id: [1; 16]
            }
        );
    }

    /// Catches a re-signed request that is not the same request, or one sent
    /// after its answer or its timeout.
    #[test]
    fn the_asker_reissues_only_an_outstanding_request_with_its_id_and_a_new_proof() {
        use sha2::{Digest, Sha256};
        let mut p = PendingRequests::new(1_000, 4);
        let rec: Arc<[u8]> = Arc::from(&b"kr"[..]);
        // The proof names the preimage it was made over.
        let sign = |pre: &[u8]| Ok::<_, &'static str>(Sha256::digest(pre).to_vec());
        let first = p
            .start([1; 16], 2, &OWN, Arc::clone(&rec), vec![5], &T, 0, sign)
            .unwrap();
        let other: [u8; 32] = [0x66; 32];
        let again = p
            .reissue(
                [1; 16],
                2,
                &OWN,
                Arc::clone(&rec),
                vec![5],
                &other,
                10,
                sign,
            )
            .unwrap()
            .unwrap();
        let over_other = Sha256::digest(join_proof_preimage(
            &[1; 16],
            2,
            &OWN,
            &join_body(&rec, &[5]),
            &other,
        ))
        .to_vec();
        match (&first, &again) {
            (
                Frame::Request {
                    request_id: a,
                    proof: pa,
                    ..
                },
                Frame::Request {
                    request_id: b,
                    proof: pb,
                    ..
                },
            ) => {
                assert_eq!(a, b, "the same request id");
                assert_ne!(pa, pb, "a proof over the new link");
                assert_eq!(pb, &over_other, "signed over the new transcript");
            }
            _ => panic!("not requests"),
        }
        assert_eq!(p.outstanding(), 1, "still one request");
        // Past its timeout, or once answered: nothing is re-sent.
        assert_eq!(
            p.reissue(
                [1; 16],
                2,
                &OWN,
                Arc::clone(&rec),
                vec![5],
                &other,
                1_001,
                sign
            ),
            Ok(None)
        );
        p.on_response(
            &Frame::Response {
                request_id: [1; 16],
                status: Status::Ok,
                payload: vec![],
            },
            20,
        );
        assert_eq!(
            p.reissue([1; 16], 2, &OWN, rec, vec![5], &other, 30, sign),
            Ok(None)
        );
    }

    /// Catches a pending ceiling that stays full after its entries expired.
    #[test]
    fn expired_pendings_free_the_ceiling_without_an_explicit_expire() {
        let v = Fake::new();
        let mut d = door(RequestDoorConfig {
            max_pending: 1,
            pending_ttl_ms: 10,
            ..big()
        });
        d.go(L1, &req(1, 1, b"good"), 0, &v);
        assert_eq!(
            token(&d.go(L1, &req(2, 2, b"good"), 5, &v)),
            TOKEN_PENDING_FULL
        );
        assert_eq!(token(&d.go(L1, &req(3, 3, b"good"), 11, &v)), "delivered");
    }

    /// Catches a door that builds the preimage for the wrong recipient, from
    /// the wrong frame fields, or without the key record in the body.
    #[test]
    fn the_door_builds_the_preimage_for_its_own_kid_from_the_frame() {
        let v = Fake::new();
        let want = join_proof_preimage(&[1; 16], 7, &OWN, &join_body(&[1], &[1, 2, 3]), &T);
        *v.expected.borrow_mut() = Some(want);
        let mut d = door(big());
        assert_eq!(token(&d.go(L1, &req(1, 1, b"good"), 0, &v)), "delivered");
        let mut other = RequestDoor::new(big(), [0x88; 32]);
        assert_eq!(
            token(&other.go(L1, &req(1, 1, b"good"), 0, &v)),
            TOKEN_BAD_PROOF
        );
        // A different kind in the frame is a different preimage.
        let mut f = req(1, 1, b"good");
        if let Frame::Request { kind, .. } = &mut f {
            *kind = 8;
        }
        let mut d = door(big());
        assert_eq!(token(&d.go(L1, &f, 0, &v)), TOKEN_BAD_PROOF);
        // A different key record (same challenge) is a different body.
        let mut d = door(big());
        assert_eq!(
            token(&d.go(L1, &req(1, 2, b"good"), 0, &v)),
            TOKEN_BAD_PROOF
        );
    }

    /// Catches a door that accepts a request signed for another link: a valid
    /// request (its proof made over this link's transcript) replayed on a link
    /// with a different transcript is dropped with no answer.
    #[test]
    fn a_valid_request_replayed_on_a_link_with_another_transcript_is_dropped() {
        let v = Fake::new();
        let want = join_proof_preimage(&[1; 16], 7, &OWN, &join_body(&[1], &[1, 2, 3]), &T);
        *v.expected.borrow_mut() = Some(want);
        let mut d = door(big());
        let other = [0x56; 32];
        assert_eq!(
            d.on_request(
                L1,
                &req(1, 1, b"good"),
                &[other],
                true,
                GateVerdict::Allow,
                0,
                &v
            ),
            RequestDecision::Refused {
                token: TOKEN_BAD_PROOF,
                respond: None
            }
        );
        assert_eq!(d.pending(), 0);
        // On its own link's transcript the same request is delivered.
        assert_eq!(
            token(&d.on_request(
                L1,
                &req(1, 1, b"good"),
                &[T],
                true,
                GateVerdict::Allow,
                1,
                &v
            )),
            "delivered"
        );
    }

    /// Catches a door that refuses a request signed over the link's transcript
    /// from before its promotion (#1175: the owner promotes a first-contact
    /// link as the new device's route lands, and the device's join request,
    /// signed just before it read the promotion message, arrives under the
    /// old hash), and one that takes a transcript no list of this link names.
    #[test]
    fn a_request_signed_before_its_links_promotion_is_delivered_and_proven_again() {
        let v = Fake::new();
        let before: [u8; 32] = [0x71; 32];
        let promoted: [u8; 32] = [0x72; 32];
        *v.expected.borrow_mut() = Some(join_proof_preimage(
            &[1; 16],
            7,
            &OWN,
            &join_body(&[1], &[1, 2, 3]),
            &before,
        ));
        // Only the promoted transcript: refused, as before the fix.
        let mut d = door(big());
        assert_eq!(
            token(&d.on_request(
                L1,
                &req(1, 1, b"good"),
                &[promoted],
                true,
                GateVerdict::Allow,
                0,
                &v
            )),
            TOKEN_BAD_PROOF
        );
        // The link's transcripts, newest first: delivered.
        let mut d = door(big());
        assert_eq!(
            token(&d.on_request(
                L1,
                &req(1, 1, b"good"),
                &[promoted, before],
                true,
                GateVerdict::Allow,
                0,
                &v
            )),
            "delivered"
        );
        // The same request on another promoted link, signed over that
        // link's earlier transcript: proven again there, so the answer follows.
        assert_eq!(
            d.on_request(
                L2,
                &req(1, 1, b"good"),
                &[[0x73; 32], before],
                true,
                GateVerdict::Allow,
                1,
                &v
            ),
            RequestDecision::Reproven {
                request_id: [1; 16]
            }
        );
        // A transcript neither link has: nothing.
        let mut d = door(big());
        assert_eq!(
            token(&d.on_request(
                L1,
                &req(1, 1, b"good"),
                &[promoted, [0x74; 32]],
                true,
                GateVerdict::Allow,
                0,
                &v
            )),
            TOKEN_BAD_PROOF
        );
    }

    /// Catches a restarted device locked out of its own join (CIRISServer#996):
    /// the same key's new join on another link replaces the pending one (its
    /// old link is not yet known closed), and is counted; a second join on
    /// the same link, and another kind on another link, still wait.
    #[test]
    fn a_join_from_the_same_key_on_another_link_replaces_the_stale_one() {
        let v = Fake::new();
        let join = crate::mesh::node::JOIN_REQUEST_KIND;
        let mk = |id: u8| match req(id, 9, b"good") {
            Frame::Request {
                request_id,
                key_record,
                payload,
                proof,
                ..
            } => Frame::Request {
                request_id,
                kind: join,
                key_record,
                payload,
                proof,
            },
            _ => unreachable!(),
        };
        let mut d = door(big());
        *v.expected.borrow_mut() = None;
        assert_eq!(token(&d.go(L1, &mk(1), 0, &v)), "delivered");
        // A second join on the same link waits its turn.
        assert_eq!(token(&d.go(L1, &mk(2), 1, &v)), TOKEN_KEY_PENDING);
        // On another link: the old one is replaced, the new one delivered.
        assert_eq!(token(&d.go(L2, &mk(3), 2, &v)), "delivered");
        assert_eq!(d.take_replaced(), vec![[1; 16]]);
        assert_eq!(d.take_stale_replaced(), 1);
        assert_eq!(d.pending(), 1);
        // Another kind keeps the old rule: refused, the first stays.
        let mut d = door(big());
        assert_eq!(token(&d.go(L1, &req(1, 9, b"good"), 0, &v)), "delivered");
        assert_eq!(
            token(&d.go(L2, &req(2, 9, b"good"), 1, &v)),
            TOKEN_KEY_PENDING
        );
        assert_eq!(d.take_stale_replaced(), 0);
    }

    /// Catches a door that lets one verified sender key hold two pending
    /// requests, that replaces the first with the second, that lets a forged
    /// request carrying the key's public record trip the rule, or that holds
    /// the key after its request was answered or expired.
    #[test]
    fn a_second_pending_request_from_one_verified_key_is_refused_and_the_first_stays() {
        let v = Fake::new();
        let mut d = door(RequestDoorConfig {
            pending_ttl_ms: 1000,
            ..big()
        });
        assert_eq!(token(&d.go(L1, &req(1, 9, b"good"), 0, &v)), "delivered");
        assert_eq!(
            d.go(L2, &req(2, 9, b"good"), 1, &v),
            RequestDecision::Refused {
                token: TOKEN_KEY_PENDING,
                respond: Some(Frame::Response {
                    request_id: [2; 16],
                    status: Status::Busy,
                    payload: vec![]
                })
            }
        );
        assert_eq!(d.pending(), 1);
        // A forged request with the same public key record is a bad proof,
        // not a key-pending refusal.
        assert_eq!(
            token(&d.go(L2, &req(3, 9, b"forged"), 2, &v)),
            TOKEN_BAD_PROOF
        );
        // Another key is untouched.
        assert_eq!(token(&d.go(L2, &req(4, 8, b"good"), 3, &v)), "delivered");
        // The first is still the one pending, on its own link.
        let (link, _) = d.answer(&[1; 16], Status::Ok, vec![], 4).unwrap().unwrap();
        assert_eq!(link, L1);
        // Answered: the key may ask again.
        assert_eq!(token(&d.go(L1, &req(5, 9, b"good"), 5, &v)), "delivered");
        // Expired: likewise.
        assert_eq!(
            token(&d.go(L1, &req(6, 9, b"good"), 6, &v)),
            TOKEN_KEY_PENDING
        );
        assert_eq!(token(&d.go(L1, &req(7, 9, b"good"), 2000, &v)), "delivered");
    }

    fn on(
        d: &mut RequestDoor,
        link: LinkHandle,
        f: &Frame,
        attributed: bool,
        gate: GateVerdict,
        now: u64,
        v: &dyn ProofVerifier,
    ) -> RequestDecision {
        d.on_request(link, f, &[T], attributed, gate, now, v)
    }

    /// Catches a door that answers a stranger's refused request: on an
    /// unattributed link every refusal that used to answer `Busy` (link rate,
    /// pending ceiling, key rate, key pending) answers nothing, and the token
    /// is still returned so it is counted. An attributed peer still gets
    /// `Busy`.
    #[test]
    fn a_stranger_gets_silence_for_every_refusal_and_an_attributed_peer_gets_busy() {
        let v = Fake::new();
        for attributed in [false, true] {
            let want = |id: u8| {
                attributed.then(|| Frame::Response {
                    request_id: [id; 16],
                    status: Status::Busy,
                    payload: vec![],
                })
            };
            let allow = GateVerdict::Allow;
            // Link rate.
            let mut d = door(RequestDoorConfig {
                per_link_per_window: 1,
                ..big()
            });
            on(&mut d, L1, &req(1, 1, b"good"), attributed, allow, 0, &v);
            assert_eq!(
                on(&mut d, L1, &req(2, 2, b"good"), attributed, allow, 0, &v),
                RequestDecision::Refused {
                    token: TOKEN_RATE_LINK,
                    respond: want(2)
                }
            );
            // Pending ceiling.
            let mut d = door(RequestDoorConfig {
                max_pending: 1,
                ..big()
            });
            on(&mut d, L1, &req(1, 1, b"good"), attributed, allow, 0, &v);
            assert_eq!(
                on(&mut d, L1, &req(2, 2, b"good"), attributed, allow, 0, &v),
                RequestDecision::Refused {
                    token: TOKEN_PENDING_FULL,
                    respond: want(2)
                }
            );
            // Key rate.
            let mut d = door(RequestDoorConfig {
                per_key_per_window: 1,
                ..big()
            });
            on(&mut d, L1, &req(1, 1, b"good"), attributed, allow, 0, &v);
            d.answer(&[1; 16], Status::Ok, vec![], 0).unwrap();
            assert_eq!(
                on(&mut d, L1, &req(2, 1, b"good"), attributed, allow, 0, &v),
                RequestDecision::Refused {
                    token: TOKEN_RATE_KEY,
                    respond: want(2)
                }
            );
            // Key pending.
            let mut d = door(big());
            on(&mut d, L1, &req(1, 1, b"good"), attributed, allow, 0, &v);
            assert_eq!(
                on(&mut d, L1, &req(2, 1, b"good"), attributed, allow, 0, &v),
                RequestDecision::Refused {
                    token: TOKEN_KEY_PENDING,
                    respond: want(2)
                }
            );
        }
    }

    /// Catches a stranger's request that is refused for lack of an
    /// attribution rather than served: a stranger's verified request IS
    /// delivered (the door gates on proof, the host decides the rest).
    #[test]
    fn a_strangers_verified_request_is_still_delivered() {
        let v = Fake::new();
        let mut d = door(big());
        assert_eq!(
            token(&on(
                &mut d,
                L1,
                &req(1, 1, b"good"),
                false,
                GateVerdict::Allow,
                0,
                &v
            )),
            "delivered"
        );
    }

    /// The gate: asked after the link rate and the ceiling, before the
    /// signature. `Refuse` counts its token, answers a stranger nothing and
    /// an attributed peer with `Refused(token)`, and never reaches the
    /// verifier.
    #[test]
    fn the_gate_refuses_after_the_cheap_checks_and_before_the_signature() {
        let v = Fake::new();
        let refuse = GateVerdict::Refuse("host_gate_closed");
        let mut d = door(big());
        assert_eq!(
            on(&mut d, L1, &req(1, 1, b"good"), false, refuse, 0, &v),
            RequestDecision::Refused {
                token: "host_gate_closed",
                respond: None
            }
        );
        assert_eq!(
            on(&mut d, L1, &req(2, 1, b"good"), true, refuse, 0, &v),
            RequestDecision::Refused {
                token: "host_gate_closed",
                respond: Some(Frame::Response {
                    request_id: [2; 16],
                    status: Status::Refused("host_gate_closed".into()),
                    payload: vec![]
                })
            }
        );
        assert_eq!(v.calls.get(), 0, "the signature is never checked");
        assert_eq!(d.pending(), 0);
        // After the link rate and the ceiling: those tokens win.
        let mut d = door(RequestDoorConfig {
            per_link_per_window: 1,
            ..big()
        });
        on(
            &mut d,
            L1,
            &req(1, 1, b"good"),
            true,
            GateVerdict::Allow,
            0,
            &v,
        );
        assert_eq!(
            token(&on(&mut d, L1, &req(2, 2, b"good"), true, refuse, 0, &v)),
            TOKEN_RATE_LINK
        );
        let mut d = door(RequestDoorConfig {
            max_pending: 1,
            ..big()
        });
        on(
            &mut d,
            L1,
            &req(1, 1, b"good"),
            true,
            GateVerdict::Allow,
            0,
            &v,
        );
        assert_eq!(
            token(&on(&mut d, L1, &req(2, 2, b"good"), true, refuse, 0, &v)),
            TOKEN_PENDING_FULL
        );
        // A token that is not a legal refusal name answers Busy, never a
        // frame that cannot be sent.
        let mut d = door(big());
        assert!(matches!(
            on(
                &mut d,
                L1,
                &req(1, 1, b"good"),
                true,
                GateVerdict::Refuse("Bad Token"),
                0,
                &v
            ),
            RequestDecision::Refused {
                respond: Some(Frame::Response {
                    status: Status::Busy,
                    ..
                }),
                ..
            }
        ));
    }

    /// `Slow(m)` divides this link's per-window allowance by `m` (at least
    /// one request still fits), and never reaches the verifier for the
    /// refused ones.
    #[test]
    fn slow_divides_the_links_allowance() {
        let v = Fake::new();
        let mut d = door(RequestDoorConfig {
            per_link_per_window: 6,
            ..big()
        });
        let mut outcomes = Vec::new();
        for i in 0..6u8 {
            // Distinct keys: only the link allowance is in play.
            let dec = on(
                &mut d,
                L1,
                &req(i + 1, i + 1, b"good"),
                true,
                GateVerdict::Slow(3),
                0,
                &v,
            );
            outcomes.push(token(&dec));
        }
        assert_eq!(
            outcomes,
            [
                "delivered",
                "delivered",
                TOKEN_RATE_LINK,
                TOKEN_RATE_LINK,
                TOKEN_RATE_LINK,
                TOKEN_RATE_LINK
            ],
            "6 / 3 = 2 allowed"
        );
        assert_eq!(v.calls.get(), 2);
        // Slow(255) still lets one through; another link is unaffected.
        let mut d = door(big());
        assert_eq!(
            token(&on(
                &mut d,
                L1,
                &req(1, 1, b"good"),
                true,
                GateVerdict::Slow(255),
                0,
                &v
            )),
            "delivered"
        );
        assert_eq!(
            token(&on(
                &mut d,
                L2,
                &req(2, 2, b"good"),
                true,
                GateVerdict::Allow,
                0,
                &v
            )),
            "delivered"
        );
    }

    /// The gate table's verdicts, given to the door, behave as the door's
    /// own tests say: `Refuse` on a link drops a stranger's request with no
    /// answer before the verifier is called; `Slow` tightens the link's
    /// allowance; `UnknownLink` set to refuse silences a new stranger and
    /// leaves an attributed peer's traffic alone.
    #[test]
    fn verdicts_from_the_gate_table_round_trip_through_the_door() {
        use crate::mesh::gauge::{GateTable, Scope};
        use crate::store_port::PeerRef;
        let v = Fake::new();
        let peer = PeerRef::new("urn:peer:host");
        let mut gt = GateTable::new();
        let mut d = door(big());
        // Refuse on a link: silence to a stranger, verifier untouched.
        gt.set(Scope::Link(L1), GateVerdict::Refuse("host_probe"), 1_000)
            .unwrap();
        let verdict = gt.verdict_for(L1, None, false, 0);
        assert_eq!(
            d.on_request(L1, &req(1, 1, b"good"), &[T], false, verdict, 0, &v),
            RequestDecision::Refused {
                token: "host_probe",
                respond: None
            }
        );
        assert_eq!(v.calls.get(), 0);
        // Slow on the node: tightens the link's allowance (6 / 3 = 2).
        gt.clear(&Scope::Link(L1));
        gt.set(Scope::Node, GateVerdict::Slow(3), 1_000).unwrap();
        let mut d = door(RequestDoorConfig {
            per_link_per_window: 6,
            ..big()
        });
        let mut out = Vec::new();
        for i in 0..4u8 {
            let verdict = gt.verdict_for(L2, None, false, 0);
            out.push(token(&d.on_request(
                L2,
                &req(i + 1, i + 1, b"good"),
                &[T],
                false,
                verdict,
                0,
                &v,
            )));
        }
        assert_eq!(
            out,
            ["delivered", "delivered", TOKEN_RATE_LINK, TOKEN_RATE_LINK]
        );
        // UnknownLink refuse: a new stranger gets silence, the verifier is
        // not called, and an attributed peer's request is delivered.
        let v = Fake::new();
        let mut gt = GateTable::new();
        gt.set(
            Scope::UnknownLink,
            GateVerdict::Refuse("host_new_link"),
            1_000,
        )
        .unwrap();
        let mut d = door(big());
        let stranger = gt.verdict_for(L1, None, false, 0);
        assert_eq!(
            d.on_request(L1, &req(1, 1, b"good"), &[T], false, stranger, 0, &v),
            RequestDecision::Refused {
                token: "host_new_link",
                respond: None
            }
        );
        assert_eq!(v.calls.get(), 0);
        let known = gt.verdict_for(L2, Some(&peer), true, 0);
        assert_eq!(known, GateVerdict::Allow);
        assert_eq!(
            token(&d.on_request(L2, &req(2, 2, b"good"), &[T], true, known, 0, &v)),
            "delivered"
        );
        // An expired verdict no longer refuses.
        let expired = gt.verdict_for(L1, None, false, 1_000);
        assert_eq!(expired, GateVerdict::Allow);
    }

    /// Catches an answer that silently drops an over-long payload, or one that
    /// loses the pending request when the payload is refused.
    #[test]
    fn an_over_long_answer_is_an_error_and_the_request_stays_pending() {
        let v = Fake::new();
        let mut d = door(big());
        d.go(L1, &req(1, 1, b"good"), 0, &v);
        let r = d.answer(&[1; 16], Status::Ok, vec![0; MAX_OPAQUE_PAYLOAD + 1], 1);
        assert!(matches!(r, Err(EncodeError::OverLimit { .. })));
        assert_eq!(d.pending(), 1);
        let r = d.answer(&[1; 16], Status::Refused("Bad Name".into()), vec![], 1);
        assert_eq!(r, Err(EncodeError::BadName));
        let (link, frame) = d.answer(&[1; 16], Status::Ok, vec![4], 1).unwrap().unwrap();
        assert_eq!(link, L1);
        assert_eq!(
            frame,
            Frame::Response {
                request_id: [1; 16],
                status: Status::Ok,
                payload: vec![4]
            }
        );
        assert_eq!(d.pending(), 0);
    }

    /// Catches a door that panics or divides by zero on a zero window.
    #[test]
    fn a_zero_window_does_not_panic() {
        let v = Fake::new();
        let mut d = door(RequestDoorConfig {
            window_ms: 0,
            ..big()
        });
        d.go(L1, &req(1, 1, b"good"), u64::MAX, &v);
    }

    #[allow(clippy::unnecessary_wraps)]
    fn sign_ok(_: &[u8]) -> Result<Vec<u8>, &'static str> {
        Ok(vec![0xAB])
    }

    fn start(p: &mut PendingRequests, id: u8, now: u64) -> Result<Frame, StartError> {
        p.start(
            [id; 16],
            7,
            &OWN,
            Arc::from(&[1u8][..]),
            vec![2],
            &T,
            now,
            sign_ok,
        )
    }

    /// Catches a sender that signs anything but the shared preimage.
    #[test]
    fn start_signs_the_shared_preimage_and_builds_the_request() {
        let mut p = PendingRequests::default();
        let want = join_proof_preimage(&[3; 16], 7, &OWN, &join_body(&[1], &[2]), &T);
        let f = p
            .start(
                [3; 16],
                7,
                &OWN,
                Arc::from(&[1u8][..]),
                vec![2],
                &T,
                0,
                |pre| {
                    assert_eq!(pre, &want[..]);
                    Ok(vec![0xCD])
                },
            )
            .unwrap();
        assert_eq!(
            f,
            Frame::Request {
                request_id: [3; 16],
                kind: 7,
                key_record: Arc::from(&[1u8][..]),
                payload: vec![2],
                proof: vec![0xCD]
            }
        );
        assert_eq!(p.outstanding(), 1);
    }

    /// Catches a table that accepts a duplicate id or grows past its bound,
    /// or remembers a request that failed to build.
    #[test]
    fn start_refuses_a_duplicate_a_full_table_a_bad_signer_and_an_over_long_payload() {
        let mut p = PendingRequests::new(1000, 2);
        start(&mut p, 1, 0).unwrap();
        assert_eq!(start(&mut p, 1, 0), Err(StartError::DuplicateId));
        start(&mut p, 2, 0).unwrap();
        assert_eq!(start(&mut p, 3, 0), Err(StartError::Full));
        let mut q = PendingRequests::new(1000, 4);
        let r = q.start(
            [1; 16],
            0,
            &OWN,
            Arc::from(&[1u8][..]),
            vec![],
            &T,
            0,
            |_| Err("no key"),
        );
        assert_eq!(r, Err(StartError::Sign("no key")));
        let r = q.start(
            [1; 16],
            0,
            &OWN,
            Arc::from(&[1u8][..]),
            vec![],
            &T,
            0,
            |_| Ok(vec![]),
        );
        assert!(matches!(
            r,
            Err(StartError::Encode(EncodeError::EmptyField { .. }))
        ));
        let r = q.start(
            [1; 16],
            0,
            &OWN,
            Arc::from(&[1u8][..]),
            vec![0; MAX_OPAQUE_PAYLOAD + 1],
            &T,
            0,
            sign_ok,
        );
        assert!(matches!(
            r,
            Err(StartError::Encode(EncodeError::OverLimit { .. }))
        ));
        assert_eq!(q.outstanding(), 0);
    }

    fn resp(id: u8, status: Status, payload: Vec<u8>) -> Frame {
        Frame::Response {
            request_id: [id; 16],
            status,
            payload,
        }
    }

    /// Catches a table that answers twice, answers a stranger's id, answers
    /// after the timeout, or answers a frame that is not a response.
    #[test]
    fn a_response_is_taken_once_and_only_for_a_live_id() {
        let mut p = PendingRequests::new(1000, 4);
        start(&mut p, 1, 0).unwrap();
        start(&mut p, 2, 0).unwrap();
        assert_eq!(p.on_response(&resp(9, Status::Ok, vec![]), 1), None);
        assert_eq!(p.on_response(&Frame::Want { ids: vec![] }, 1), None);
        let out = p.on_response(&resp(1, Status::Busy, vec![5]), 10).unwrap();
        assert_eq!(
            out,
            Outcome {
                request_id: [1; 16],
                status: Status::Busy,
                payload: vec![5]
            }
        );
        assert_eq!(p.on_response(&resp(1, Status::Ok, vec![]), 11), None);
        assert_eq!(p.on_response(&resp(2, Status::Ok, vec![]), 1001), None);
        assert_eq!(p.outstanding(), 0);
    }

    /// Catches an expiry that fires early, never fires, or returns ids out of
    /// order.
    #[test]
    fn expire_returns_the_timed_out_ids_in_order_and_keeps_the_rest() {
        let mut p = PendingRequests::new(100, 8);
        start(&mut p, 3, 0).unwrap();
        start(&mut p, 1, 0).unwrap();
        start(&mut p, 2, 50).unwrap();
        assert!(p.expire(100).is_empty());
        assert_eq!(p.expire(101), vec![[1; 16], [3; 16]]);
        assert_eq!(p.outstanding(), 1);
        assert_eq!(p.expire(151), vec![[2; 16]]);
    }

    // ---------------------------------------------------------- lanes

    use crate::mesh::bulk::BULK_STATEMENT_KIND;
    use crate::mesh::node::JOIN_REQUEST_KIND;
    use crate::mesh::person_rows::PERSON_ROWS_KIND;

    fn reqk(id: u8, key: u8, kind: u32, proof: &[u8]) -> Frame {
        Frame::Request {
            request_id: [id; 16],
            kind,
            key_record: Arc::from(&[key][..]),
            payload: vec![1, 2, 3],
            proof: proof.to_vec(),
        }
    }

    fn answer_ok(d: &mut RequestDoor, id: u8) {
        d.answer(&[id; 16], Status::Ok, Vec::new(), 0).unwrap();
    }

    /// The shared budget is wide open, the lanes are the defaults.
    fn laned() -> RequestDoorConfig {
        big()
    }

    #[test]
    fn a_burst_of_person_lookups_leaves_a_bulk_request_admitted() {
        let v = Fake::new();
        let mut d = door(laned());
        for i in 0..20u8 {
            d.go(L1, &reqk(i, 1, PERSON_ROWS_KIND, b"good"), 0, &v);
            answer_ok(&mut d, i);
        }
        let r = d.go(L1, &reqk(100, 1, BULK_STATEMENT_KIND, b"good"), 0, &v);
        assert_eq!(token(&r), "delivered");
    }

    #[test]
    fn a_burst_of_person_lookups_leaves_a_join_request_admitted() {
        let v = Fake::new();
        let mut d = door(laned());
        for i in 0..20u8 {
            d.go(L1, &reqk(i, 1, PERSON_ROWS_KIND, b"good"), 0, &v);
            answer_ok(&mut d, i);
        }
        let r = d.go(L1, &reqk(100, 1, JOIN_REQUEST_KIND, b"good"), 0, &v);
        assert_eq!(token(&r), "delivered");
    }

    #[test]
    fn a_pending_person_lookup_does_not_refuse_a_bulk_request_from_the_same_key() {
        let v = Fake::new();
        let mut d = door(laned());
        assert_eq!(
            token(&d.go(L1, &reqk(1, 1, PERSON_ROWS_KIND, b"good"), 0, &v)),
            "delivered"
        );
        // The reverse holds too: a pending bulk request does not refuse a
        // person lookup from the same key.
        assert_eq!(
            token(&d.go(L1, &reqk(2, 1, BULK_STATEMENT_KIND, b"good"), 0, &v)),
            "delivered"
        );
        assert_eq!(
            token(&d.go(L1, &reqk(3, 1, PERSON_ROWS_KIND, b"good"), 0, &v)),
            TOKEN_PERSON_ROWS_KEY_PENDING,
            "a second pending lookup from one key is the lane's own refusal"
        );
        let mut d = door(laned());
        d.go(L1, &reqk(1, 1, BULK_STATEMENT_KIND, b"good"), 0, &v);
        assert_eq!(
            token(&d.go(L1, &reqk(2, 1, PERSON_ROWS_KIND, b"good"), 0, &v)),
            "delivered"
        );
    }

    #[test]
    fn person_lookups_past_their_lane_are_refused_by_the_lanes_own_token() {
        let v = Fake::new();
        let lane = |k, l, p| RequestDoorConfig {
            lanes: vec![(
                PERSON_ROWS_KIND,
                LaneBudget {
                    per_key_per_window: k,
                    per_link_per_window: l,
                    max_pending: p,
                },
            )],
            ..big()
        };
        // Per key.
        let mut d = door(lane(2, 100, 100));
        for i in 0..2u8 {
            d.go(L1, &reqk(i, 1, PERSON_ROWS_KIND, b"good"), 0, &v);
            answer_ok(&mut d, i);
        }
        assert_eq!(
            token(&d.go(L1, &reqk(9, 1, PERSON_ROWS_KIND, b"good"), 0, &v)),
            TOKEN_PERSON_ROWS_RATE_KEY
        );
        // Per link.
        let mut d = door(lane(100, 2, 100));
        for i in 0..2u8 {
            d.go(L1, &reqk(i, i + 1, PERSON_ROWS_KIND, b"good"), 0, &v);
        }
        assert_eq!(
            token(&d.go(L1, &reqk(9, 9, PERSON_ROWS_KIND, b"good"), 0, &v)),
            TOKEN_PERSON_ROWS_RATE_LINK
        );
        // Pending ceiling.
        let mut d = door(lane(100, 100, 1));
        d.go(L1, &reqk(1, 1, PERSON_ROWS_KIND, b"good"), 0, &v);
        assert_eq!(
            token(&d.go(L2, &reqk(2, 2, PERSON_ROWS_KIND, b"good"), 0, &v)),
            TOKEN_PERSON_ROWS_PENDING_FULL
        );
        // The shared tokens keep meaning the shared budget.
        assert_ne!(TOKEN_PERSON_ROWS_RATE_KEY, TOKEN_RATE_KEY);
        assert_ne!(TOKEN_PERSON_ROWS_KEY_PENDING, TOKEN_KEY_PENDING);
    }

    #[test]
    fn a_flood_of_join_requests_does_not_spend_the_person_rows_lane() {
        let v = Fake::new();
        let mut d = door(laned());
        for i in 0..20u8 {
            d.go(L1, &reqk(i, 1, JOIN_REQUEST_KIND, b"good"), 0, &v);
            answer_ok(&mut d, i);
        }
        assert_eq!(
            token(&d.go(L1, &reqk(100, 1, PERSON_ROWS_KIND, b"good"), 0, &v)),
            "delivered"
        );
    }

    #[test]
    fn person_rows_pending_does_not_count_toward_the_shared_ceiling() {
        let v = Fake::new();
        let mut d = door(RequestDoorConfig {
            max_pending: 1,
            ..laned()
        });
        for i in 0..u8::try_from(PERSON_ROWS_MAX_PENDING).unwrap() {
            assert_eq!(
                token(&d.go(L1, &reqk(i, i + 1, PERSON_ROWS_KIND, b"good"), 0, &v)),
                "delivered",
                "person lookup {i}"
            );
        }
        assert_eq!(
            token(&d.go(L2, &reqk(50, 50, JOIN_REQUEST_KIND, b"good"), 0, &v)),
            "delivered",
            "the shared ceiling of one is untouched"
        );
        assert_eq!(
            token(&d.go(L2, &reqk(51, 51, PERSON_ROWS_KIND, b"good"), 0, &v)),
            TOKEN_PERSON_ROWS_PENDING_FULL
        );
    }

    #[test]
    fn a_forged_person_rows_request_spends_only_the_person_lanes_link_budget() {
        let v = Fake::new();
        let mut d = door(laned());
        for i in 0..5u8 {
            assert_eq!(
                token(&d.go(L1, &reqk(i, 1, PERSON_ROWS_KIND, b"forged"), 0, &v)),
                TOKEN_BAD_PROOF
            );
        }
        assert!(
            d.shared.links.is_empty(),
            "the shared link budget is untouched"
        );
        assert!(d.shared.keys.is_empty(), "and no key was charged");
        let lane = &d.lanes.get(&PERSON_ROWS_KIND).unwrap().1;
        assert_eq!(lane.links.get(&L1).map(|e| e.1), Some(5));
        assert!(
            lane.keys.is_empty(),
            "the key is charged after the signature"
        );
        assert_eq!(
            token(&d.go(L1, &reqk(9, 1, BULK_STATEMENT_KIND, b"good"), 0, &v)),
            "delivered"
        );
    }

    #[test]
    fn a_kind_without_a_lane_behaves_as_before() {
        let v = Fake::new();
        // With no lanes, a person rows request is charged to the shared
        // budget and refused by the shared tokens.
        let mut d = door(RequestDoorConfig {
            lanes: Vec::new(),
            per_link_per_window: 1,
            ..big()
        });
        d.go(L1, &reqk(1, 1, PERSON_ROWS_KIND, b"good"), 0, &v);
        assert_eq!(
            token(&d.go(L1, &reqk(2, 2, PERSON_ROWS_KIND, b"good"), 0, &v)),
            TOKEN_RATE_LINK
        );
        // And the defaults hold five lanes: PERSON_ROWS_KIND, then
        // OWNER_ROWS_KIND, then the device list's ask and its notice, then
        // the streams statement, each with its own budget and its own
        // refusal names.
        let c = RequestDoorConfig::default();
        assert_eq!(c.lanes.len(), 5);
        let names: std::collections::HashSet<&str> = std::iter::once(None)
            .chain(c.lanes.iter().map(|(k, _)| Some(*k)))
            .flat_map(|l| <[&str; 4]>::from(lane_tokens(l)))
            .collect();
        assert_eq!(names.len(), 6 * 4);
        assert_eq!(
            c.lanes[2],
            (
                crate::mesh::device_list::DEVICE_LIST_KIND,
                LaneBudget {
                    per_key_per_window: DEVICE_LIST_PER_KEY_PER_WINDOW,
                    per_link_per_window: DEVICE_LIST_PER_LINK_PER_WINDOW,
                    max_pending: DEVICE_LIST_MAX_PENDING,
                }
            )
        );
        assert_eq!(
            c.lanes[3],
            (
                crate::mesh::device_list::DEVICE_LIST_NOTICE_KIND,
                LaneBudget {
                    per_key_per_window: DEVICE_NOTICE_PER_KEY_PER_WINDOW,
                    per_link_per_window: DEVICE_NOTICE_PER_LINK_PER_WINDOW,
                    max_pending: DEVICE_NOTICE_MAX_PENDING,
                }
            )
        );
        assert_eq!(
            c.lanes[1],
            (
                crate::mesh::owner_rows::OWNER_ROWS_KIND,
                LaneBudget {
                    per_key_per_window: OWNER_ROWS_PER_KEY_PER_WINDOW,
                    per_link_per_window: OWNER_ROWS_PER_LINK_PER_WINDOW,
                    max_pending: OWNER_ROWS_MAX_PENDING,
                }
            )
        );
        assert_eq!(c.lanes[0].0, PERSON_ROWS_KIND);
        assert_eq!(
            c.lanes[0].1.per_key_per_window,
            PERSON_ROWS_PER_KEY_PER_WINDOW
        );
        assert_eq!(
            c.lanes[0].1.per_link_per_window,
            PERSON_ROWS_PER_LINK_PER_WINDOW
        );
        assert_eq!(c.lanes[0].1.max_pending, PERSON_ROWS_MAX_PENDING);
    }

    /// Catches owner rows spending the shared budget: a whole exchange (five
    /// parts each way, twice) on one freshly dialled link is let in, and the
    /// shared budget is untouched by it.
    #[test]
    fn an_owner_rows_exchange_has_a_lane_of_its_own() {
        let cfg = RequestDoorConfig::default();
        let lane = cfg
            .lanes
            .iter()
            .find(|(k, _)| *k == super::super::owner_rows::OWNER_ROWS_KIND)
            .map(|(_, b)| *b)
            .expect("an owner-rows lane");
        let exchange = 2 * 5;
        assert!(lane.per_key_per_window >= 2 * exchange);
        assert!(lane.per_link_per_window >= 2 * exchange);
        assert!(
            cfg.per_key_per_window < exchange,
            "the shared budget alone would refuse it"
        );
    }
}
