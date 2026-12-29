//! The device list in the running node (`mesh::device_list`): the two
//! handlers, the task that asks for lists other people's nodes owe this one,
//! and the task that tells contacts this node's person has a list to ask for.
//!
//! Both tasks sleep until a link, a store change, a notice or the end of a run
//! wakes them, and arm a timer only while something is owed: an idle node
//! reads nothing from the store.
//!
//! # What many links cost
//!
//! The store is read per linked peer in batches of `READ_BATCH` every
//! `READ_PACE_MS`, never in one burst, so link-ups and list changes leave
//! the store free for ordinary sync. For a node with 1,000 links:
//!
//! * a change of its person's list costs one `own_device_list` and 1,000
//!   `device_list_owed` reads, spread over 12.5 s. The last contact is told
//!   that much later than the first. Every peer owed the list is then sent one
//!   signed notice, `NOTICES_RUNNING` at a time, and asks once: two reads,
//!   and the reads of the list itself. A change that is not of the list costs
//!   the one `own_device_list` read, at most every `READ_GAP_MS`;
//! * a restart, with 1,000 links coming up, costs the same;
//! * rows lacking here cost two reads per linked peer (who it is, and whether
//!   it is a contact's), 12.5 s again, to find the nodes of the persons
//!   concerned: when somebody is lacking rows whom no linked node is asked
//!   about, at a doubling gap, and only after store changes.
//!
//! What is lacking (`device_lists_missing`) is a dear read that strangers can
//! make longer: it is made after a store change, at most every
//! `LACKING_GAP_MS`, and the book keeps a bounded part of it, contacts first.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use tokio::sync::{mpsc, watch};
use tokio::time::Instant;

use super::{
    signer_is_claimed, thumbprint_of, IncomingRequest, MeshError, MeshHandle, RequestHandler,
    Shared, NO_HANDLER,
};
use crate::mesh::device_list::book::{AskBook, BookConfig, End, Resume, Start};
use crate::mesh::device_list::{self as dl, After, Took};
use crate::mesh::frame::Status;
use crate::mesh::gauge::Scope;
use crate::mesh::link::LinkHandle;
use crate::mesh::peer::LinkState;
use crate::mesh::strangers::{LinkGate, Why};
use crate::store_port::{MayShow, OwnDeviceList, PeerRef, PutOutcome, RowId};

/// The least time between two readings after store changes, in milliseconds.
const READ_GAP_MS: u64 = 2_000;
/// The least time between two re-readings, after store changes, of what the
/// linked peers owed nothing so far are owed, in milliseconds: a contact
/// accepted after its link came up is owed the list from then on.
const OWED_REREAD_GAP_MS: u64 = 15_000;
/// The least time between two readings of what is lacking, in milliseconds.
const LACKING_GAP_MS: u64 = 30_000;
/// Linked peers read before a pause.
const READ_BATCH: usize = 8;
/// That pause, in milliseconds.
const READ_PACE_MS: u64 = 100;
/// The longest gap between two searches for a lacking person's nodes.
const TIES_GAP_MAX_MS: u64 = 15 * 60 * 1_000;
/// Answers one run takes before it lets go and goes on at its next turn.
const ANSWERS_PER_RUN: u32 = 64;
/// How long one ask or notice waits for its answer.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(10);
/// Most bytes of statements a run holds that the store could not keep yet.
const UNKEPT_BYTES: usize = 256 * 1024;
/// Most notices under way at once. With the asks they stay well under the 16
/// requests a node may have outstanding.
const NOTICES_RUNNING: usize = 4;
/// How often one notice is sent when it is not answered.
const NOTICE_TRIES: u32 = 5;
/// Notices received that wait for the asking task.
pub(super) const NOTICES_WAITING: usize = 256;
/// Owed reads in a row the store could not answer before they are given up
/// until the next change or link.
const OWED_FAILS: u32 = 5;

/// Count: an ask went out.
pub const TOKEN_ASKED: &str = "mesh_device_list_asked";
/// Count: an ask to a node the store does not tie to the person.
pub const TOKEN_ASKED_UNTIED: &str = "mesh_device_list_asked_untied";
/// Count: a list was taken to its end.
pub const TOKEN_TAKEN: &str = "mesh_device_list_taken";
/// Count: a statement of a list was admitted.
pub const TOKEN_ADMITTED: &str = "mesh_device_list_admitted";
/// Count: a statement of a list was refused for good.
pub const TOKEN_REFUSED: &str = "mesh_device_list_refused";
/// Count: a run stopped before the list's end and goes on later.
pub const TOKEN_SHORT: &str = "mesh_device_list_short";
/// Count: an answer was not the shape, or a row not what its hash says.
pub const TOKEN_BAD_ANSWER: &str = "mesh_device_list_bad_answer";
/// Count: the far end knows neither kind; left alone on that link.
pub const TOKEN_NO_HANDLER: &str = "mesh_device_list_no_handler";
/// Count: a notice went out.
pub const TOKEN_NOTICE_SENT: &str = "mesh_device_list_notice_sent";
/// Count: a notice was not answered after every try.
pub const TOKEN_NOTICE_LOST: &str = "mesh_device_list_notice_lost";
/// Count: a notice came in from a proven peer.
pub const TOKEN_NOTICE_GOT: &str = "mesh_device_list_notice_got";
/// Count: a notice was dropped, too many waiting.
pub const TOKEN_NOTICE_DROPPED: &str = "mesh_device_list_notice_dropped";

/// A notice as the asking task gets it.
pub(super) struct Notice {
    peer: PeerRef,
    person: PeerRef,
    /// The hash of the list it is of, where the sender said.
    list: Option<[u8; 32]>,
}

/// The link's peer, when its key also signed the request.
fn proven(req: &IncomingRequest) -> Option<&PeerRef> {
    req.peer
        .as_ref()
        .filter(|p| signer_is_claimed(&req.sender_key_id, p))
}

/// Answers asks (`mesh::device_list::serve`).
pub(super) struct AskHandler {
    pub(super) sh: std::sync::Weak<Shared>,
}

#[async_trait]
impl RequestHandler for AskHandler {
    async fn handle(&self, req: IncomingRequest) -> (Status, Vec<u8>) {
        let Some(sh) = self.sh.upgrade() else {
            return (Status::Busy, Vec::new());
        };
        let (status, body, token) = dl::serve(sh.store.as_ref(), proven(&req), &req.payload).await;
        sh.rec.count(token, Scope::Node);
        (status, body)
    }
}

/// Takes notices. The answer is `Ok` with nothing whoever sent it and
/// whatever is done about it.
pub(super) struct NoticeHandler {
    pub(super) sh: std::sync::Weak<Shared>,
    pub(super) to: mpsc::Sender<Notice>,
}

#[async_trait]
impl RequestHandler for NoticeHandler {
    async fn handle(&self, req: IncomingRequest) -> (Status, Vec<u8>) {
        let Some(sh) = self.sh.upgrade() else {
            return (Status::Busy, Vec::new());
        };
        let Some((person, list)) = dl::decode_notice(&req.payload) else {
            sh.rec.count(dl::TOKEN_MALFORMED, Scope::Node);
            return (
                Status::Refused(dl::REFUSED_MALFORMED.to_owned()),
                Vec::new(),
            );
        };
        if let Some(peer) = proven(&req).cloned() {
            sh.rec.count(TOKEN_NOTICE_GOT, Scope::Node);
            if self.to.try_send(Notice { peer, person, list }).is_err() {
                sh.rec.count(TOKEN_NOTICE_DROPPED, Scope::Node);
            }
        }
        (Status::Ok, Vec::new())
    }
}

/// The newest attributed identity link to each peer.
/// The last eight characters of a reference: enough to match log lines.
pub(super) fn short(p: &PeerRef) -> String {
    let n = p.0.chars().count();
    p.0.chars().skip(n.saturating_sub(8)).collect()
}

fn linked(sh: &Shared) -> HashMap<PeerRef, LinkHandle> {
    let g = sh.lock();
    let mut out: HashMap<PeerRef, (u64, LinkHandle)> = HashMap::new();
    for (h, i) in &g.links {
        if let (LinkState::Attributed { peer }, Some(_), 0) = (&i.state, i.destination, i.plane) {
            let at = out.entry(peer.clone()).or_insert((i.keyed_at, *h));
            if i.keyed_at > at.0 {
                *at = (i.keyed_at, *h);
            }
        }
    }
    out.into_iter().map(|(p, (_, h))| (p, h)).collect()
}

/// Send one request of `kind` on `link` (or the link it was folded into).
/// Never dials.
async fn request_to(
    sh: &Arc<Shared>,
    link: LinkHandle,
    peer: &PeerRef,
    kind: u32,
    payload: Vec<u8>,
) -> Result<(Status, Vec<u8>), MeshError> {
    let me = MeshHandle {
        sh: Arc::clone(sh),
        destination: sh.layer.own_destination(),
    };
    let dest = me
        .current_link(link)
        .and_then(|l| sh.lock().links.get(&l).and_then(|i| i.destination));
    let (Some(dest), Some(thumb)) = (dest, thumbprint_of(peer)) else {
        return Err(MeshError::NoLink);
    };
    me.request_on(link, dest, &thumb, kind, payload, ANSWER_TIMEOUT)
        .await
}

/// Statements of a run, put to the store's door.
struct Intake<'a> {
    sh: &'a Shared,
    from: &'a PeerRef,
    /// The limit on what strangers leave in the store, for the run's link.
    limit: LinkGate,
    r: Resume,
}

impl Intake<'_> {
    /// Put one statement. `true`: it is settled (kept, or refused for good).
    /// `false`: not yet. The store waits for something, or the limit on
    /// strangers' rows is reached (counted there, and no refusal).
    async fn put(&self, row: RowId, bytes: &Arc<[u8]>, admitted: &mut bool) -> bool {
        // The far end chose these rows, so they count as offered, not as
        // asked for by id.
        let Some(permit) = self.limit.admit(bytes, Why::Offered).await else {
            return false;
        };
        let outcome = self.sh.store.apply(self.from, Arc::clone(bytes), row).await;
        if let Ok(o) = &outcome {
            permit.settle(o);
        }
        match outcome {
            Ok(PutOutcome::Admitted) => {
                *admitted = true;
                self.sh.rec.count(TOKEN_ADMITTED, Scope::Node);
                true
            }
            Ok(PutOutcome::AlreadyHeld | PutOutcome::Held { .. }) => true,
            Ok(PutOutcome::Refused {
                retryable: false, ..
            }) => {
                self.sh.rec.count(TOKEN_REFUSED, Scope::Node);
                true
            }
            Ok(PutOutcome::Waiting { .. } | PutOutcome::Refused { .. }) | Err(_) => false,
        }
    }

    async fn row(&mut self, row: RowId, voices: Vec<Arc<[u8]>>, admitted: &mut bool) {
        for v in voices {
            if self.put(row, &v, admitted).await {
                continue;
            }
            let held: usize = self.r.unkept.iter().map(|(_, b)| b.len()).sum();
            if held + v.len() <= UNKEPT_BYTES {
                self.r.unkept.push((row, v));
            } else {
                self.r.lossy = true;
            }
        }
    }

    /// The list is whole: what waited for a later row of it goes again, until
    /// a pass settles nothing.
    async fn finish(&mut self, admitted: &mut bool) -> bool {
        loop {
            let before = self.r.unkept.len();
            for (row, v) in std::mem::take(&mut self.r.unkept) {
                if !self.put(row, &v, admitted).await {
                    self.r.unkept.push((row, v));
                }
            }
            if self.r.unkept.is_empty() || self.r.unkept.len() == before {
                return self.r.unkept.is_empty() && !self.r.lossy;
            }
        }
    }
}

/// One run: ask `s.peer` for `s.person`'s list, answer by answer.
async fn run_ask(sh: &Arc<Shared>, s: Start) -> End {
    let mut t = Intake {
        sh,
        from: &s.peer,
        limit: sh.strangers.for_link(s.link, Some(s.peer.clone())),
        r: s.resume,
    };
    let mut got = false;
    for _ in 0..ANSWERS_PER_RUN {
        sh.rec.count(TOKEN_ASKED, Scope::Node);
        if !s.tied {
            sh.rec.count(TOKEN_ASKED_UNTIED, Scope::Node);
        }
        let ask = dl::encode_ask(&dl::Ask {
            person: s.person.clone(),
            seen: s.seen,
            after: t.r.after,
        });
        let answer = request_to(sh, s.link, &s.peer, dl::DEVICE_LIST_KIND, ask).await;
        tracing::debug!(
            peer = %short(&s.peer),
            person = %short(&s.person),
            answered = matches!(answer, Ok((Status::Ok, _))),
            "device list: asked for a list"
        );
        let body = match answer {
            Ok((Status::Ok, body)) => body,
            Ok((Status::Refused(name), _)) if name == NO_HANDLER => {
                sh.rec.count(TOKEN_NO_HANDLER, Scope::Node);
                return End::NoHandler;
            }
            _ => break,
        };
        let Some(a) = dl::decode_answer(&body) else {
            sh.rec.count(TOKEN_BAD_ANSWER, Scope::Node);
            break;
        };
        got = true;
        if a.list.is_some() {
            t.r.list = a.list;
        }
        t.r.after = a.next;
        let mut admitted = false;
        for p in a.pieces {
            match t.r.asm.take(p) {
                Took::Row(row, voices) => t.row(row, voices, &mut admitted).await,
                Took::More => {}
                Took::Again(row) => {
                    t.r.after = Some(After { row, offset: 0 });
                    break;
                }
                Took::Bad => {
                    sh.rec.count(TOKEN_BAD_ANSWER, Scope::Node);
                    t.r.lossy = true;
                }
            }
        }
        let kept = if t.r.after.is_none() {
            Some(t.finish(&mut admitted).await)
        } else {
            None
        };
        if admitted {
            sh.admitted.bump();
        }
        if let Some(kept) = kept {
            sh.rec.count(TOKEN_TAKEN, Scope::Node);
            tracing::info!(
                peer = %short(&s.peer),
                person = %short(&s.person),
                "device list: a person's list was taken"
            );
            return End::Done {
                list: t.r.list,
                kept,
            };
        }
    }
    sh.rec.count(TOKEN_SHORT, Scope::Node);
    End::Short {
        resume: Box::new(t.r),
        got,
    }
}

/// Read who the linked `peer` is, for the book. The names; none when the store
/// cannot say.
async fn tie(sh: &Shared, book: &mut AskBook, peer: &PeerRef, now_ms: u64) -> Vec<Arc<str>> {
    let Ok(ids) = sh.store.node_identities(Some(peer)).await else {
        return Vec::new();
    };
    let me = PeerRef::new(&ciris_verify_core::edition2::identity_ref(&sh.own_kid));
    let contact = matches!(sh.store.may_go_direct(&me, peer).await, Ok(MayShow::Yes));
    book.tie(peer, &ids.names, contact, now_ms);
    ids.names
}

/// Waits for `at_ms` after `zero`, for ever when there is none.
async fn until(zero: Instant, at_ms: Option<u64>) {
    match at_ms {
        Some(ms) => tokio::time::sleep_until(zero + Duration::from_millis(ms)).await,
        None => std::future::pending().await,
    }
}

fn since(zero: Instant) -> u64 {
    u64::try_from(zero.elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// Returns at once unless the node is suspended; then when it resumes (or is
/// shut down). `false`: shut down.
async fn awake(quiet: &mut watch::Receiver<bool>, shutdown: &mut watch::Receiver<bool>) -> bool {
    if *shutdown.borrow() {
        return false;
    }
    if !*quiet.borrow_and_update() {
        return true;
    }
    tokio::select! {
        r = quiet.wait_for(|q| !*q) => r.is_ok(),
        _ = shutdown.wait_for(|s| *s) => false,
    }
}

/// Asks linked nodes for the device lists their persons owe this node.
#[allow(clippy::too_many_lines)] // one event loop with its arms
pub(super) async fn ask_loop(
    sh: Arc<Shared>,
    mut notices: mpsc::Receiver<Notice>,
    mut shutdown: watch::Receiver<bool>,
) {
    let zero = Instant::now();
    let mut quiet = sh.life.quiet.subscribe();
    let mut links = sh.links_changed.subscribe();
    let mut changed = sh.changed.subscribe();
    let (done_tx, mut done) = mpsc::channel::<(u64, End)>(16);
    let mut book = AskBook::new(BookConfig::default());
    // The reading of what is lacking: wanted, and no sooner than.
    let (mut dirty, mut read_at) = (true, 0u64);
    // Linked nodes whose names are to be read, and no sooner than.
    let (mut unnamed, mut names_at) = (VecDeque::<PeerRef>::new(), 0u64);
    // When a search for the nodes of a person nobody is asked about may be
    // made again, and the gap after it.
    let (mut search_at, mut search_gap) = (0u64, LACKING_GAP_MS);
    book.linked(&linked(&sh));
    loop {
        if !awake(&mut quiet, &mut shutdown).await {
            return;
        }
        let now = since(zero);
        if dirty && now >= read_at {
            (dirty, read_at) = (false, now + LACKING_GAP_MS);
            match sh.store.device_lists_missing().await {
                Ok(missing) => {
                    tracing::debug!(
                        persons = missing.len(),
                        rows = missing.iter().map(|m| m.rows.len()).sum::<usize>(),
                        "device list: what this node lacks, read"
                    );
                    book.set_missing(&missing, now);
                    if !book.lacks() {
                        unnamed.clear();
                    } else if now >= search_at && book.unasked() {
                        unnamed = book.peers().into();
                        search_at = now + search_gap;
                        search_gap = (2 * search_gap).min(TIES_GAP_MAX_MS);
                    }
                }
                Err(_) => sh.rec.count(dl::TOKEN_UNAVAILABLE, Scope::Node),
            }
        }
        if !unnamed.is_empty() && now >= names_at {
            for _ in 0..READ_BATCH {
                let Some(peer) = unnamed.pop_front() else {
                    break;
                };
                tie(&sh, &mut book, &peer, now).await;
            }
            names_at = now + READ_PACE_MS;
            // Who is a contact's may change who of too many is kept.
            dirty |= unnamed.is_empty() && book.cut();
        }
        while let Some(start) = book.start(now) {
            let (sh2, done_tx) = (Arc::clone(&sh), done_tx.clone());
            sh.spawn(async move {
                let id = start.id;
                let end = run_ask(&sh2, start).await;
                let _ = done_tx.send((id, end)).await;
            });
        }
        let due = [
            dirty.then_some(read_at),
            (!unnamed.is_empty()).then_some(names_at),
            book.next_due(),
        ];
        tokio::select! {
            r = shutdown.changed() => if r.is_err() { return },
            r = quiet.changed() => if r.is_err() { return },
            r = links.changed() => {
                if r.is_err() { return }
                links.borrow_and_update();
                let fresh = book.linked(&linked(&sh));
                if book.lacks() {
                    unnamed.extend(fresh);
                }
            }
            r = changed.changed() => {
                if r.is_err() { return }
                changed.borrow_and_update();
                dirty = true;
            }
            Some(n) = notices.recv() => {
                // The link may be newer than this task's last look.
                let fresh = book.linked(&linked(&sh));
                if book.lacks() {
                    unnamed.extend(fresh);
                }
                // The same reads for a person this node knows and for one it
                // does not.
                let names = tie(&sh, &mut book, &n.peer, since(zero)).await;
                let tied = names.contains(&n.person.0);
                tracing::debug!(
                    peer = %short(&n.peer),
                    person = %short(&n.person),
                    tied,
                    "device list: a notice came"
                );
                book.notice_of(&n.peer, &n.person, tied, n.list, since(zero));
            }
            Some((id, end)) = done.recv() => book.end(id, end, since(zero)),
            () = until(zero, due.into_iter().flatten().min()) => {}
        }
    }
}

/// What a linked peer is owed in notices.
struct Told {
    link: LinkHandle,
    /// The hash of the list last owed to the peer, said in the notice.
    list: Option<[u8; 32]>,
    /// The far end does not know notices.
    stopped: bool,
    due_ms: Option<u64>,
    tries: u32,
    running: bool,
}

/// How a notice ended.
enum Sent {
    Ok,
    NoHandler,
    Lost,
}

/// Tells linked peers that are owed this node's person's list to ask for it:
/// when their link comes up, and when the list changed.
#[allow(clippy::too_many_lines)] // one event loop with its arms
pub(super) async fn notice_loop(sh: Arc<Shared>, mut shutdown: watch::Receiver<bool>) {
    let zero = Instant::now();
    let mut quiet = sh.life.quiet.subscribe();
    let mut links = sh.links_changed.subscribe();
    let mut changed = sh.changed.subscribe();
    let (done_tx, mut done) = mpsc::channel::<(PeerRef, LinkHandle, Sent)>(16);
    let mut own: Option<OwnDeviceList> = None;
    let (mut dirty, mut read_at) = (true, 0u64);
    let mut peers: HashMap<PeerRef, Told> = HashMap::new();
    // Peers whose `device_list_owed` is to be read, and no sooner than.
    let (mut to_read, mut owed_at, mut fails) = (VecDeque::<PeerRef>::new(), 0u64, 0u32);
    let mut relink = true;
    // A re-read of the peers owed nothing so far: wanted after a store change,
    // and no sooner than `reread_at`.
    let (mut reread_wanted, mut reread_at) = (false, 0u64);
    loop {
        if !awake(&mut quiet, &mut shutdown).await {
            return;
        }
        let now = since(zero);
        if dirty && now >= read_at {
            (dirty, read_at) = (false, now + READ_GAP_MS);
            match sh.store.own_device_list().await {
                Ok(new) => {
                    // The list may be the same while what a peer is owed is
                    // not (a contact accepted): read again, at the gap.
                    reread_wanted |= new == own && own.is_some();
                    if new != own {
                        tracing::debug!(
                            person = %new.as_ref().map_or_else(|| "none".into(), |o| short(&o.person)),
                            "device list: this node's person and list read anew"
                        );
                        own = new;
                        to_read.clear();
                        if own.is_some() {
                            to_read.extend(peers.keys().cloned());
                        } else {
                            for p in peers.values_mut() {
                                p.due_ms = None;
                            }
                        }
                    }
                }
                Err(_) => sh.rec.count(dl::TOKEN_UNAVAILABLE, Scope::Node),
            }
        }
        if reread_wanted && own.is_some() && now >= reread_at {
            (reread_wanted, reread_at) = (false, now + OWED_REREAD_GAP_MS);
            let waiting: HashSet<PeerRef> = to_read.iter().cloned().collect();
            for (p, t) in &peers {
                if t.list.is_none() && !t.stopped && !t.running && !waiting.contains(p) {
                    to_read.push_back(p.clone());
                }
            }
        }
        if std::mem::take(&mut relink) {
            let up = linked(&sh);
            peers.retain(|p, _| up.contains_key(p));
            let waiting: HashSet<PeerRef> = to_read.iter().cloned().collect();
            for (peer, link) in up {
                let known = peers.get(&peer).is_some_and(|t| t.link == link);
                if known {
                    continue;
                }
                if own.is_some() && !waiting.contains(&peer) {
                    to_read.push_back(peer.clone());
                }
                peers.insert(
                    peer,
                    Told {
                        link,
                        list: None,
                        stopped: false,
                        due_ms: None,
                        tries: 0,
                        running: false,
                    },
                );
            }
        }
        if let (false, true, Some(o)) = (to_read.is_empty(), now >= owed_at, &own) {
            owed_at = now + READ_PACE_MS;
            for _ in 0..READ_BATCH {
                let Some(peer) = to_read.pop_front() else {
                    break;
                };
                let Some(t) = peers.get_mut(&peer).filter(|t| !t.stopped) else {
                    continue;
                };
                let Ok(rows) = sh.store.device_list_owed(&o.person, &peer).await else {
                    sh.rec.count(dl::TOKEN_UNAVAILABLE, Scope::Node);
                    fails += 1;
                    if fails >= OWED_FAILS {
                        fails = 0;
                        to_read.clear();
                    } else {
                        to_read.push_back(peer);
                        owed_at = now + READ_GAP_MS;
                    }
                    break;
                };
                fails = 0;
                tracing::debug!(
                    peer = %short(&peer),
                    owed = rows.len(),
                    "device list: what a linked peer is owed, read"
                );
                if !rows.is_empty() {
                    (t.due_ms, t.tries) = (Some(now), 0);
                    t.list = dl::list_hash(sh.store.as_ref(), &rows).await.ok();
                }
            }
        }
        let mut running = peers.values().filter(|t| t.running).count();
        if let Some(o) = &own {
            for (peer, t) in &mut peers {
                if running >= NOTICES_RUNNING {
                    break;
                }
                if t.running || t.due_ms.is_none_or(|d| d > now) {
                    continue;
                }
                (t.due_ms, t.running) = (None, true);
                t.tries += 1;
                running += 1;
                sh.rec.count(TOKEN_NOTICE_SENT, Scope::Node);
                tracing::debug!(peer = %short(peer), "device list: a notice is sent");
                let (sh2, done_tx) = (Arc::clone(&sh), done_tx.clone());
                let (peer, link, body) =
                    (peer.clone(), t.link, dl::encode_notice(&o.person, t.list));
                sh.spawn(async move {
                    let r = request_to(&sh2, link, &peer, dl::DEVICE_LIST_NOTICE_KIND, body).await;
                    let sent = match r {
                        Ok((Status::Ok, _)) => Sent::Ok,
                        Ok((Status::Refused(name), _)) if name == NO_HANDLER => Sent::NoHandler,
                        _ => Sent::Lost,
                    };
                    let _ = done_tx.send((peer, link, sent)).await;
                });
            }
        }
        let next = (running < NOTICES_RUNNING)
            .then(|| {
                peers
                    .values()
                    .filter(|t| !t.running)
                    .filter_map(|t| t.due_ms)
                    .min()
            })
            .flatten();
        let due = [
            dirty.then_some(read_at),
            (own.is_some() && !to_read.is_empty()).then_some(owed_at),
            next,
            reread_wanted.then_some(reread_at),
        ];
        tokio::select! {
            r = shutdown.changed() => if r.is_err() { return },
            r = quiet.changed() => if r.is_err() { return },
            r = links.changed() => {
                if r.is_err() { return }
                links.borrow_and_update();
                relink = true;
            }
            r = changed.changed() => {
                if r.is_err() { return }
                changed.borrow_and_update();
                dirty = true;
            }
            Some((peer, link, sent)) = done.recv() => {
                let now = since(zero);
                if let Some(t) = peers.get_mut(&peer).filter(|t| t.link == link) {
                    t.running = false;
                    match sent {
                        Sent::Ok => {}
                        Sent::NoHandler => {
                            sh.rec.count(TOKEN_NO_HANDLER, Scope::Node);
                            (t.stopped, t.due_ms) = (true, None);
                        }
                        // A newer change made it due already: that one goes.
                        Sent::Lost if t.due_ms.is_some() => {}
                        Sent::Lost if t.tries < NOTICE_TRIES => {
                            t.due_ms = Some(now + (READ_GAP_MS << (t.tries - 1)));
                        }
                        Sent::Lost => sh.rec.count(TOKEN_NOTICE_LOST, Scope::Node),
                    }
                }
            }
            () = until(zero, due.into_iter().flatten().min()) => {}
        }
    }
}
