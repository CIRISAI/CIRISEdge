//! PERSON_ROWS: fetch the rows held about a person, by identity.
//!
//! Adding a contact by a V4 code or a bare federation id needs the person's
//! key record, owner bindings, occurrences and routes. The asker sends one
//! request of kind [`PERSON_ROWS_KIND`] per page to the serving node. The
//! answer carries statement ids and classes only, never row bytes: the asker
//! offers the ids it does not hold to the peer's replication session, which
//! wants them as it wants any listed id (has, may receive, want, lowest class
//! first), so every row enters the store's door through `apply` with the peer
//! as presenter. An answer is never trusted as content.
//!
//! # Wire
//!
//! Request payload: `CDE([identity, cursor])`. `identity` is an identity
//! reference. `cursor` is `null` on the first page, otherwise the wire cursor
//! `[row_cursor, last_sid]`: `row_cursor` is the store's row cursor (a 32-byte
//! string or `null`), `last_sid` the last statement id sent from a lone
//! oversize row (32 bytes) or `null`. Any other shape is
//! `Refused("person_rows_malformed")`.
//!
//! Answer on `Ok`: `CDE([entries, next])`, `entries` being
//! `[[statement id (32 bytes), class (uint)], ...]` and `next` the next wire
//! cursor or `null` when done.
//!
//! # Pages
//!
//! The handler always asks the store for [`PERSON_ROWS_PAGE`] statement ids,
//! whatever the asker wants. A row carries one statement per signer, so a
//! counted row can have hundreds; a lone row over the page is sent over
//! several answers, each starting strictly after the last id of the answer
//! before ([`answer_of`]). A cosigner admitted while a fetch is under way is
//! sent once if its id is above the last id sent; if it is below, this fetch
//! has passed its place and does not send it. It reaches the asker by
//! ordinary replication, a row the asker now holds, so it is neither repeated
//! nor lost, but PERSON_ROWS alone does not carry it: the fetch guarantees no
//! repeat, and no loss only together with ordinary replication.
//!
//! # What a stranger learns
//!
//! An identity the store has never seen, and one whose rows no stranger may
//! receive, get the same answer: `Ok` with no entries and `next` null, from
//! the same store work (persist does equal work for both). Edge adds no
//! delay of its own and no answer floor. A first page whose rows carry no
//! owner binding or no occurrence (a route) is answered the same empty way:
//! a key record is never paged alone to a requester who cannot reach the
//! person.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use async_trait::async_trait;
use ciris_verify_core::cde::{self, Value};
use tokio::sync::watch;

use super::frame::Status;
use super::node::{IncomingRequest, RequestHandler};
use crate::store_port::{
    peer_thumbprint, PeerRef, PersonPage, PersonRowOut, PortError, RowId, StatementId, StorePort,
};

/// The request kind ("PROW").
pub const PERSON_ROWS_KIND: u32 = 0x5052_4f57;

/// Statement ids asked of the store per page, and sent per answer. An entry is
/// 36 bytes of CDE and an answer 73 bytes of frame besides, so this leaves
/// margin under the 8 KiB opaque payload.
pub const PERSON_ROWS_PAGE: usize = 192;

/// Answers one fetch may take, pages and chunks of a lone row together.
pub const PERSON_ROWS_MAX_PAGES: u32 = 32;

/// How long a completed identity is not fetched again from one target, in
/// milliseconds.
pub const PERSON_ROWS_REASK_MS: u64 = 60_000;

/// How long offered ids wait for a session to start, in milliseconds.
pub const OFFER_OWED_MS: u64 = 60_000;

/// Paced retries one fetch makes before it gives up.
pub const PERSON_ROWS_MAX_PACED: u32 = 8;

/// How long a paced fetch waits before it asks again, in milliseconds (the
/// door's window).
pub const PERSON_ROWS_PACE_MS: u64 = 60_000;

/// Counter: a page was answered.
pub const TOKEN_SERVED: &str = "mesh_person_rows_served";
/// Counter: a first page ended the fetch with nothing to fetch.
pub const TOKEN_NOT_REACHABLE: &str = "mesh_person_not_reachable_without_code";
/// Counter: a request was not a person rows request.
pub const TOKEN_MALFORMED: &str = "mesh_person_rows_malformed";
/// Counter: statement ids offered to a session.
pub const TOKEN_OFFERED: &str = "mesh_person_rows_offered";
/// Counter: a fetch stopped at the answer cap with more to come.
pub const TOKEN_PAGE_CAP: &str = "mesh_person_rows_page_cap";
/// Counter: an answer's cursor repeated the request's.
pub const TOKEN_CURSOR_STUCK: &str = "mesh_person_rows_cursor_stuck";
/// Counter: a page was refused or busy and asked again after the window.
pub const TOKEN_PACED: &str = "mesh_person_rows_paced";
/// Counter: no session ran to the peer, so nothing was offered.
pub const TOKEN_NO_SESSION: &str = "mesh_person_rows_no_session";
/// Counter: a fetch was not made, one for the same identity being under way or
/// just done.
pub const TOKEN_REASK_SUPPRESSED: &str = "mesh_person_rows_reask_suppressed";
/// The refusal name of a request that is not a person rows request.
pub const REFUSED_MALFORMED: &str = "person_rows_malformed";

/// Most peers with offers kept.
pub const OFFER_BOOK_PEERS: usize = 1_024;
/// Most offered ids kept per peer.
pub const OFFER_QUEUE_MAX: usize = 8_192;

/// Where a fetch stands: `[row_cursor, last_sid]`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WireCursor {
    /// The store's row cursor, `None` for the start.
    pub row: Option<[u8; 32]>,
    /// The last statement id sent from a lone oversize row.
    pub last_sid: Option<[u8; 32]>,
}

fn opt_bytes(b: Option<[u8; 32]>) -> Value {
    b.map_or(Value::Null, |b| Value::Bytes(b.to_vec()))
}

fn cursor_value(c: Option<&WireCursor>) -> Value {
    match c {
        None => Value::Null,
        Some(c) => Value::Array(vec![opt_bytes(c.row), opt_bytes(c.last_sid)]),
    }
}

/// A cursor field that is not what the wire says it is.
struct Malformed;

fn read_opt32(v: &Value) -> Result<Option<[u8; 32]>, Malformed> {
    match v {
        Value::Null => Ok(None),
        Value::Bytes(b) => <[u8; 32]>::try_from(b.as_slice())
            .map(Some)
            .map_err(|_| Malformed),
        _ => Err(Malformed),
    }
}

fn read_cursor(v: &Value) -> Result<Option<WireCursor>, Malformed> {
    match v {
        Value::Null => Ok(None),
        Value::Array(a) => match a.as_slice() {
            [r, l] => Ok(Some(WireCursor {
                row: read_opt32(r)?,
                last_sid: read_opt32(l)?,
            })),
            _ => Err(Malformed),
        },
        _ => Err(Malformed),
    }
}

/// The request payload: `CDE([identity, cursor])`.
#[must_use]
pub fn encode_request(identity: &str, cursor: Option<&WireCursor>) -> Vec<u8> {
    cde::encode(&Value::Array(vec![
        Value::Text(identity.to_owned()),
        cursor_value(cursor),
    ]))
}

/// The identity and cursor of a request payload. `None` for any other shape,
/// and for an identity that is not an identity reference.
#[must_use]
pub fn decode_request(payload: &[u8]) -> Option<(String, Option<WireCursor>)> {
    let Value::Array(a) = cde::decode(payload).ok()? else {
        return None;
    };
    let [Value::Text(identity), c] = a.as_slice() else {
        return None;
    };
    peer_thumbprint(&PeerRef::new(identity))?;
    Some((identity.clone(), read_cursor(c).ok()?))
}

/// One answer: statement ids with their classes, and where the next page is.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Answer {
    /// `(statement id, class)`.
    pub entries: Vec<(StatementId, u8)>,
    /// The next wire cursor, `None` when done.
    pub next: Option<WireCursor>,
}

/// The answer payload: `CDE([entries, next])`.
#[must_use]
pub fn encode_answer(a: &Answer) -> Vec<u8> {
    let entries = a
        .entries
        .iter()
        .map(|(id, class)| {
            Value::Array(vec![
                Value::Bytes(id.0.to_vec()),
                Value::Uint(u64::from(*class)),
            ])
        })
        .collect();
    cde::encode(&Value::Array(vec![
        Value::Array(entries),
        cursor_value(a.next.as_ref()),
    ]))
}

/// An answer payload read back. `None` for any other shape.
#[must_use]
pub fn decode_answer(payload: &[u8]) -> Option<Answer> {
    let Value::Array(a) = cde::decode(payload).ok()? else {
        return None;
    };
    let [Value::Array(es), c] = a.as_slice() else {
        return None;
    };
    let mut entries = Vec::with_capacity(es.len());
    for e in es {
        let Value::Array(p) = e else { return None };
        let [Value::Bytes(id), Value::Uint(class)] = p.as_slice() else {
            return None;
        };
        entries.push((
            StatementId(<[u8; 32]>::try_from(id.as_slice()).ok()?),
            u8::try_from(*class).ok()?,
        ));
    }
    Some(Answer {
        entries,
        next: read_cursor(c).ok()?,
    })
}

fn flat(row: &PersonRowOut) -> impl Iterator<Item = (StatementId, u8)> + '_ {
    row.statements.iter().map(|s| (*s, row.class))
}

/// The answer for the store's `page`, asked with `asked`.
///
/// * An ordinary page sends every entry and `next = [page.next, null]`.
/// * A lone row over [`PERSON_ROWS_PAGE`] ids sends the first
///   [`PERSON_ROWS_PAGE`] ids above `asked.last_sid` (all when it is null) in
///   ascending order. While ids above the last one sent remain,
///   `next = [the same row cursor, the last id sent]`, so the store is asked
///   for the same row again; once none remain, `next = [page.next, null]`.
/// * With a `last_sid`, the first row sends only ids above it and later rows
///   are sent whole. A `last_sid` at or past the row's greatest id sends
///   nothing and moves to `page.next`.
#[must_use]
pub fn answer_of(page: &PersonPage, asked: Option<&WireCursor>) -> Answer {
    let after_page = || {
        page.next.map(|r| WireCursor {
            row: Some(r.0),
            last_sid: None,
        })
    };
    let last_sid = asked.and_then(|c| c.last_sid);
    let Some(first) = page.rows.first() else {
        return Answer {
            entries: Vec::new(),
            next: after_page(),
        };
    };
    let first_ids: Vec<(StatementId, u8)> = flat(first)
        .filter(|(id, _)| last_sid.is_none_or(|s| id.0 > s))
        .collect();
    let lone = page.rows.len() == 1;
    if lone && first_ids.len() > PERSON_ROWS_PAGE {
        let sent: Vec<(StatementId, u8)> = first_ids[..PERSON_ROWS_PAGE].to_vec();
        let last = sent.last().map(|(id, _)| id.0);
        return Answer {
            entries: sent,
            next: Some(WireCursor {
                row: asked.and_then(|c| c.row),
                last_sid: last,
            }),
        };
    }
    let mut entries = first_ids;
    for row in page.rows.iter().skip(1) {
        entries.extend(flat(row));
    }
    Answer {
        entries,
        next: after_page(),
    }
}

/// Whether the rows paged so far show the person reachable: an owner binding
/// and an occurrence (the route).
#[derive(Debug, Default, Clone, Copy)]
struct Reach {
    owner: bool,
    occurrence: bool,
}

impl Reach {
    fn note(&mut self, rows: &[PersonRowOut]) {
        for r in rows {
            if r.family.starts_with("ownership:") {
                self.owner = true;
            }
            if &*r.family == "identity:occurrence" {
                self.occurrence = true;
            }
        }
    }

    fn reachable(self) -> bool {
        self.owner && self.occurrence
    }
}

/// Counts a token somewhere.
pub type CountFn = Arc<dyn Fn(&'static str) + Send + Sync>;

/// Serves PERSON_ROWS: the host installs it with
/// `MeshHandle::on_request(PERSON_ROWS_KIND, …)`, or takes the node's own
/// from `MeshHandle::person_rows_handler`.
pub struct PersonRowsHandler {
    store: Arc<dyn StorePort>,
    count: CountFn,
}

impl PersonRowsHandler {
    /// A handler over `store`, counting through `count`.
    #[must_use]
    pub fn new(store: Arc<dyn StorePort>, count: CountFn) -> Self {
        Self { store, count }
    }

    /// Answer one request from `peer` (the attributed peer, or on a stranger
    /// link the requester's verified key id: never claimed bytes).
    pub async fn serve(&self, peer: &PeerRef, payload: &[u8]) -> (Status, Vec<u8>) {
        let Some((identity, cursor)) = decode_request(payload) else {
            (self.count)(TOKEN_MALFORMED);
            return (Status::Refused(REFUSED_MALFORMED.to_owned()), Vec::new());
        };
        let row_cursor = cursor.and_then(|c| c.row).map(RowId);
        let page = match self
            .store
            .person_rows(&identity, peer, page_limit(), row_cursor.as_ref())
            .await
        {
            Ok(p) => p,
            Err(PortError::Unavailable(_) | PortError::Corrupt(_)) => {
                return (Status::Busy, Vec::new());
            }
        };
        if cursor.is_none() {
            // Reachability first: look at every page the peer may receive,
            // bounded, before any entry leaves. An unknown identity and a
            // self-only one end here at the first, empty page.
            let mut reach = Reach::default();
            reach.note(&page.rows);
            let mut next = page.next;
            let mut scanned = 1u32;
            while !reach.reachable() && scanned < PERSON_ROWS_MAX_PAGES {
                let Some(after) = next else { break };
                match self
                    .store
                    .person_rows(&identity, peer, page_limit(), Some(&after))
                    .await
                {
                    Ok(p) => {
                        reach.note(&p.rows);
                        next = p.next;
                        scanned += 1;
                    }
                    Err(_) => return (Status::Busy, Vec::new()),
                }
            }
            if !reach.reachable() {
                (self.count)(TOKEN_SERVED);
                return (Status::Ok, encode_answer(&Answer::default()));
            }
        }
        let answer = answer_of(&page, cursor.as_ref());
        (self.count)(TOKEN_SERVED);
        (Status::Ok, encode_answer(&answer))
    }
}

fn page_limit() -> u32 {
    u32::try_from(PERSON_ROWS_PAGE).unwrap_or(u32::MAX)
}

#[async_trait]
impl RequestHandler for PersonRowsHandler {
    async fn handle(&self, req: IncomingRequest) -> (Status, Vec<u8>) {
        let peer = req
            .peer
            .clone()
            .unwrap_or_else(|| PeerRef::new(&req.sender_key_id));
        self.serve(&peer, &req.payload).await
    }
}

/// How a fetch ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PersonFetch {
    /// Pages were answered and their ids offered.
    Fetched {
        /// Answers taken (pages and chunks of a lone row together).
        pages: u32,
        /// Statement ids handed to the peer's session.
        offered: u32,
        /// Statement ids the asker already held.
        already_held: u32,
        /// Whether the last answer's cursor was null.
        complete: bool,
        /// Where to resume when it was not.
        resume: Option<WireCursor>,
    },
    /// The first page was empty with no next: the person is not reachable
    /// without a V4 code (or does not exist: the asker cannot tell).
    NotReachableWithoutCode,
    /// No replication session runs, or can start, to the peer.
    NoSession,
}

/// Where offered ids can go.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Offerable {
    /// A replication session runs to the peer: the ids go to it now.
    Running,
    /// A link is keyed but no session runs yet (it is not attributed): the
    /// ids are kept and offered when the session starts.
    Owed,
    /// Neither: nobody to want the ids from.
    Nowhere,
}

/// Where ids offered to a peer can go, given whether a session runs to it and
/// whether a keyed link to its target exists.
#[must_use]
pub fn offerable(session_running: bool, keyed_link: bool) -> Offerable {
    match (session_running, keyed_link) {
        (true, _) => Offerable::Running,
        (false, true) => Offerable::Owed,
        (false, false) => Offerable::Nowhere,
    }
}

// ------------------------------------------------------------ offers

#[derive(Debug)]
struct Slot {
    live: u32,
    queue: Vec<(u64, StatementId, u8)>,
    wake: watch::Sender<u64>,
}

/// Most statement ids a node remembers as offered by its own fetches.
pub const ASKED_IDS_MAX: usize = 16_384;

/// Most identities a node remembers having asked about.
pub const ASKED_PEOPLE_MAX: usize = 4_096;

/// What this node asked for, remembered for as long as it runs (bounded,
/// oldest out): the statement ids its fetches offered, and the identities
/// it fetched. A row asked for is requested (CC 5.2), whichever session it
/// arrives on and however late: a link that drops between the offer and the
/// row keeps no session memory, and a voice admitted at the peer after the
/// fetch passed its place comes by ordinary replication.
#[derive(Debug, Default)]
struct Asked {
    ids: std::collections::HashSet<StatementId>,
    id_order: std::collections::VecDeque<StatementId>,
    people: std::collections::HashSet<Arc<str>>,
    people_order: std::collections::VecDeque<Arc<str>>,
}

/// The ids a fetch offers a peer's replication session, kept for
/// [`OFFER_OWED_MS`] when no session runs yet.
#[derive(Debug, Default)]
pub struct OfferBook {
    inner: Mutex<HashMap<PeerRef, Slot>>,
    asked: Mutex<Asked>,
}

impl OfferBook {
    /// A new book.
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<PeerRef, Slot>> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn asked(&self) -> std::sync::MutexGuard<'_, Asked> {
        self.asked.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// This node fetched the rows held about `identity`: rows naming it are
    /// requested from now on.
    pub fn ask_about(&self, identity: &str) {
        if identity.is_empty() {
            return;
        }
        let mut g = self.asked();
        if g.people.contains(identity) {
            return;
        }
        let name: Arc<str> = Arc::from(identity);
        g.people.insert(Arc::clone(&name));
        g.people_order.push_back(name);
        while g.people_order.len() > ASKED_PEOPLE_MAX {
            if let Some(old) = g.people_order.pop_front() {
                g.people.remove(&old);
            }
        }
    }

    /// Whether this node fetched the rows held about `identity`.
    #[must_use]
    pub fn asked_about(&self, identity: &str) -> bool {
        self.asked().people.contains(identity)
    }

    /// Whether one of this node's fetches offered `id`.
    #[must_use]
    pub fn was_offered(&self, id: &StatementId) -> bool {
        self.asked().ids.contains(id)
    }

    fn remember(&self, entries: &[(StatementId, u8)]) {
        let mut g = self.asked();
        for (id, _) in entries {
            if g.ids.insert(*id) {
                g.id_order.push_back(*id);
            }
        }
        while g.id_order.len() > ASKED_IDS_MAX {
            if let Some(old) = g.id_order.pop_front() {
                g.ids.remove(&old);
            }
        }
    }

    /// A session to `peer` started. The receiver fires when ids are offered.
    pub fn session_up(&self, peer: &PeerRef) -> watch::Receiver<u64> {
        let mut g = self.lock();
        let slot = g.entry(peer.clone()).or_insert_with(|| Slot {
            live: 0,
            queue: Vec::new(),
            wake: watch::channel(0).0,
        });
        slot.live += 1;
        slot.wake.subscribe()
    }

    /// A session to `peer` ended.
    pub fn session_down(&self, peer: &PeerRef) {
        let mut g = self.lock();
        if let Some(s) = g.get_mut(peer) {
            s.live = s.live.saturating_sub(1);
            if s.live == 0 && s.queue.is_empty() {
                g.remove(peer);
            }
        }
    }

    /// Whether a session runs to `peer`.
    #[must_use]
    pub fn has_session(&self, peer: &PeerRef) -> bool {
        self.lock().get(peer).is_some_and(|s| s.live > 0)
    }

    /// Offer `entries` to `peer`'s session, or keep them for the one that
    /// starts. Returns how many were kept (the book is bounded).
    pub fn offer(&self, peer: &PeerRef, entries: &[(StatementId, u8)], now_ms: u64) -> usize {
        self.remember(entries);
        let mut g = self.lock();
        if !g.contains_key(peer) && g.len() >= OFFER_BOOK_PEERS {
            return 0;
        }
        let slot = g.entry(peer.clone()).or_insert_with(|| Slot {
            live: 0,
            queue: Vec::new(),
            wake: watch::channel(0).0,
        });
        let room = OFFER_QUEUE_MAX.saturating_sub(slot.queue.len());
        let kept = entries.len().min(room);
        slot.queue
            .extend(entries[..kept].iter().map(|(i, c)| (now_ms, *i, *c)));
        slot.wake.send_modify(|n| *n = n.wrapping_add(1));
        kept
    }

    /// The ids waiting for `peer`'s session, oldest first, leaving out what
    /// waited past [`OFFER_OWED_MS`].
    pub fn take(&self, peer: &PeerRef, now_ms: u64) -> Vec<(StatementId, u8)> {
        let mut g = self.lock();
        let Some(slot) = g.get_mut(peer) else {
            return Vec::new();
        };
        let q = std::mem::take(&mut slot.queue);
        let waited = q
            .iter()
            .map(|(at, _, _)| now_ms.saturating_sub(*at))
            .max()
            .unwrap_or(0);
        let offered = q.len();
        let out: Vec<(StatementId, u8)> = q
            .into_iter()
            .filter(|(at, _, _)| now_ms.saturating_sub(*at) <= OFFER_OWED_MS)
            .map(|(_, i, c)| (i, c))
            .collect();
        if slot.live == 0 {
            g.remove(peer);
        }
        if offered > 0 {
            let n = peer.0.chars().count();
            let short: String = peer.0.chars().skip(n.saturating_sub(8)).collect();
            tracing::info!(
                peer = %short,
                taken = out.len(),
                late = offered - out.len(),
                waited_ms = waited,
                "person rows: offered ids taken into the session"
            );
        }
        out
    }
}

/// What a session reads its offers from.
#[derive(Debug, Clone)]
pub struct OfferFeed {
    /// The book.
    pub book: Arc<OfferBook>,
    /// Fires when ids are offered.
    pub wake: watch::Receiver<u64>,
}

#[cfg(test)]
mod tests;
