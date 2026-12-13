//! HOOKUP relief (CIRISEdge#1108): the runtime's hands for
//! [`crate::mesh::relief`]. The design is
//! `docs/design/SEAT_RELIEF_REFERRALS.md`.
//!
//! - Peers' `CSHC` reports, out of the shaping task, go into the node's one
//!   [`Referrer`].
//! - A refusal that may refer (a `Busy` throttle on the request plane, a
//!   replication `Miss` the relief lever shed, a shaping `off`) gets a `CSRI`
//!   built here. Each named node needs a usable route in the store, and its
//!   rows are kept only where the store's `may_receive` lets the asker have
//!   them. A stranger is never referred.
//! - A `CSRI` that arrives in a `Busy` is read here: the ids this node does
//!   not hold go to the referring peer's replication session.
//! - The relief task refreshes the relay candidates from the store every
//!   minute, drops stale reports, and runs the two-source revocation check.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use async_trait::async_trait;
use tokio::sync::watch;

use super::{
    send_on, wait_true, IncomingRequest, LinkState, MeshHandle, RequestHandler, Scope, Shared,
};
use crate::mesh::frame::{Frame, Status};
use crate::mesh::link::LinkHandle;
use crate::mesh::relief::{
    decode_rev_answer, decode_rev_request, encode_rev_answer, encode_rev_request, CheckPlan,
    RefEntry, ReferralRefs, Referrer, ReliefConfig, RevAnswer, RevocationCheck, REFERRAL_ID,
    REVOCATION_IDS_KIND, REVOCATION_IDS_MAX_PAGES, REVOCATION_IDS_PAGE, SUPPLY_FLOOR_MILLI,
    TOKEN_CANDIDATES_UNAVAILABLE, TOKEN_REFERRAL_EMPTY, TOKEN_REFERRAL_MALFORMED,
    TOKEN_REFERRAL_RECEIVED, TOKEN_REFERRAL_REPEAT_HELD, TOKEN_REFERRAL_ROWS_OFFERED,
    TOKEN_REFERRED, TOKEN_REVOCATION_CHECK, TOKEN_REVOCATION_IDS_OFFERED,
    TOKEN_REVOCATION_MALFORMED, TOKEN_REVOCATION_NO_SOURCE, TOKEN_REVOCATION_ONE_SOURCE,
    TOKEN_REVOCATION_SERVED, TOKEN_REVOCATION_SOURCE_REFUSED, TOKEN_REVOCATION_SOURCE_UNANSWERED,
    TOKEN_SLOT_REPORT, TOKEN_SLOT_STALE, TOKEN_SUPPLY_SHORT,
};
use crate::mesh::shape::{MAX_ENTRY_ROWS, MAX_REFERRALS};
use crate::store_port::{
    peer_thumbprint, MayReceive, PeerRef, PortError, RouteAnswer, StatementId, StorePort,
};

/// How often the relief task runs: candidates, stale reports, the check.
pub(super) const RELIEF_TICK: Duration = Duration::from_mins(1);
/// Most relay candidate pages read per refresh.
const CANDIDATE_PAGES: usize = 16;
/// Candidates per page.
const CANDIDATE_PAGE: usize = 256;
/// Most referring peers whose last referral is kept for the host.
const RECEIVED_MAX: usize = 256;
/// How long one source of a revocation check has to answer one page.
const CHECK_ASK_TIMEOUT: Duration = Duration::from_secs(30);

/// The node's relief state, in [`Shared`].
pub(super) struct ReliefState {
    pub(super) referrer: Mutex<Referrer>,
    pub(super) shed: watch::Sender<bool>,
    pub(super) check: Mutex<RevocationCheck>,
    pub(super) received: Mutex<HashMap<PeerRef, ReferralRefs>>,
}

impl ReliefState {
    pub(super) fn new(cfg: ReliefConfig, seed: [u8; 32]) -> Self {
        Self {
            referrer: Mutex::new(Referrer::new(seed)),
            shed: watch::channel(cfg.shed_pulls).0,
            check: Mutex::new(RevocationCheck::new(cfg.revocation_check_interval_ms)),
            received: Mutex::new(HashMap::new()),
        }
    }

    fn referrer(&self) -> std::sync::MutexGuard<'_, Referrer> {
        self.referrer.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// A peer's `CSHC`, from the shaping task.
pub(super) fn note_slots(sh: &Shared, peer: PeerRef, free_slots: u8, inbound_dials: u16) {
    let now = sh.clock.now_ms();
    sh.relief
        .referrer()
        .record(peer, free_slots, inbound_dials, now);
    sh.rec.count(TOKEN_SLOT_REPORT, Scope::Node);
}

/// The attributed peer of `link`, if it is attributed.
fn attributed_peer(sh: &Shared, link: LinkHandle) -> Option<PeerRef> {
    sh.lock().links.get(&link).and_then(|i| match &i.state {
        LinkState::Attributed { peer } => Some(peer.clone()),
        _ => None,
    })
}

/// The referral to send `asker` now, or `None` (counted): one was sent
/// inside the window, or no node is eligible with a usable route. Booked as
/// sent when it is returned.
pub(super) async fn build_refs(sh: &Shared, asker: &PeerRef) -> Option<ReferralRefs> {
    let now = sh.clock.now_ms();
    let pick = {
        let mut r = sh.relief.referrer();
        if r.referred_recently(asker, now) {
            drop(r);
            sh.rec.count(TOKEN_REFERRAL_REPEAT_HELD, Scope::Node);
            return None;
        }
        if r.supply_milli(now).is_some_and(|m| m < SUPPLY_FLOOR_MILLI) {
            sh.rec.count(TOKEN_SUPPLY_SHORT, Scope::Node);
        }
        r.pick(Some(asker), &sh.me, now)
    };
    let mut entries = Vec::with_capacity(MAX_REFERRALS);
    for named in pick.named {
        if entries.len() >= MAX_REFERRALS {
            break;
        }
        let Ok(RouteAnswer::Usable { route, .. }) =
            sh.store.node_route(&named.node, sh.clock.wall_ms()).await
        else {
            continue;
        };
        let rows: Vec<(StatementId, crate::store_port::RowId)> = route
            .statements
            .iter()
            .map(|s| (s.statement_id, s.row_id))
            .collect();
        let Ok(may) = sh.store.may_receive_rows(asker, &rows).await else {
            continue;
        };
        let kept: Vec<_> = rows
            .iter()
            .zip(may.iter())
            .filter(|(_, m)| matches!(m, MayReceive::Yes))
            .map(|((id, row), _)| (*row, *id))
            .take(MAX_ENTRY_ROWS)
            .collect();
        if kept.is_empty() {
            continue;
        }
        entries.push(RefEntry {
            free_slots: named.slots.free_slots,
            inbound_dials: named.slots.inbound_dials,
            rows: kept,
        });
    }
    if entries.is_empty() {
        sh.rec.count(TOKEN_REFERRAL_EMPTY, Scope::Node);
        return None;
    }
    sh.relief.referrer().book_referral(asker, sh.clock.now_ms());
    Some(ReferralRefs { entries })
}

/// After a `Miss` the relief lever shed (or a shaping `off`): send `peer` a
/// referral on `link`, in a `Busy` under [`REFERRAL_ID`], off the caller's
/// task. An old peer drops it as answering none of its requests.
pub(super) fn refer_on(sh: &Arc<Shared>, link: LinkHandle, peer: PeerRef) {
    let sh2 = Arc::clone(sh);
    sh.spawn(async move {
        let Some(refs) = build_refs(&sh2, &peer).await else {
            return;
        };
        let Ok(payload) = refs.encode() else { return };
        sh2.rec.count(TOKEN_REFERRED, Scope::Peer(peer));
        send_on(
            &sh2,
            link,
            Frame::Response {
                request_id: REFERRAL_ID,
                status: Status::Busy,
                payload,
            },
        );
    });
}

/// A request-plane refusal to an attributed peer: a `Busy` gets the
/// referral as its payload; any other answer goes as it is. Off the caller's
/// task, so the store reads never hold the door.
pub(super) fn respond_refused(sh: &Arc<Shared>, link: LinkHandle, peer: Option<PeerRef>, f: Frame) {
    let busy =
        matches!(&f, Frame::Response { status: Status::Busy, payload, .. } if payload.is_empty());
    let Some(peer) = peer.filter(|_| busy) else {
        send_on(sh, link, f);
        return;
    };
    let sh2 = Arc::clone(sh);
    sh.spawn(async move {
        let mut f = f;
        if let Some(refs) = build_refs(&sh2, &peer).await {
            if let (Ok(bytes), Frame::Response { payload, .. }) = (refs.encode(), &mut f) {
                *payload = bytes;
                sh2.rec.count(TOKEN_REFERRED, Scope::Peer(peer));
            }
        }
        send_on(&sh2, link, f);
    });
}

/// A `Response` arrived. A `Busy` whose payload is a `CSRI` is a referral
/// from the peer that refused this node: kept for the host, and the row ids
/// this node lacks go to that peer's replication session. Returns whether it
/// was one (a `REFERRAL_ID` response is never anyone's answer).
pub(super) fn note_response(sh: &Arc<Shared>, link: LinkHandle, frame: &Frame) -> bool {
    let Frame::Response {
        request_id,
        status: Status::Busy,
        payload,
    } = frame
    else {
        return false;
    };
    if !ReferralRefs::is_refs(payload) {
        return false;
    }
    let ours = *request_id == REFERRAL_ID;
    let Some(peer) = attributed_peer(sh, link) else {
        return ours;
    };
    let Ok(refs) = ReferralRefs::decode(payload) else {
        sh.rec.count(TOKEN_REFERRAL_MALFORMED, Scope::Peer(peer));
        return ours;
    };
    sh.rec
        .count(TOKEN_REFERRAL_RECEIVED, Scope::Peer(peer.clone()));
    {
        let mut m = sh
            .relief
            .received
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if !m.contains_key(&peer) && m.len() >= RECEIVED_MAX {
            m.clear();
        }
        m.insert(peer.clone(), refs.clone());
    }
    let sh2 = Arc::clone(sh);
    sh.spawn(async move {
        let mut fresh = Vec::new();
        for e in &refs.entries {
            for (_, id) in &e.rows {
                if matches!(sh2.store.has(id).await, Ok(false))
                    && !fresh.iter().any(|(f, _)| f == id)
                {
                    fresh.push((*id, 0u8));
                }
            }
        }
        if fresh.is_empty() {
            return;
        }
        let kept = sh2.offers.offer(&peer, &fresh, sh2.clock.now_ms());
        sh2.rec
            .count_by(TOKEN_REFERRAL_ROWS_OFFERED, Scope::Peer(peer), kept as u64);
    });
    ours
}

// ------------------------------------------------------------ the task

/// The relief task: every [`RELIEF_TICK`] refresh the relay candidates, drop
/// stale reports, and run the revocation check when it is due.
pub(super) async fn relief_task(sh: Arc<Shared>, mut shutdown: watch::Receiver<bool>) {
    // A suspended node owns no timer: the tick parks while quiet.
    let quiet = sh.life.quiet.subscribe();
    loop {
        refresh_candidates(&sh).await;
        let now = sh.clock.now_ms();
        let stale = sh.relief.referrer().prune(now);
        if stale > 0 {
            sh.rec.count_by(TOKEN_SLOT_STALE, Scope::Node, stale as u64);
        }
        let due = sh
            .relief
            .check
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .due(now);
        if due {
            check_revocations(&sh).await;
        }
        tokio::select! {
            () = crate::mesh::pressure::sleep_unless_quiet(RELIEF_TICK, &quiet) => {}
            () = wait_true(&mut shutdown) => return,
        }
    }
}

/// Read the store's relay candidates into the referrer (all pages, bounded);
/// an answer of `Unavailable` leaves only the roster's seats.
pub(super) async fn refresh_candidates(sh: &Shared) {
    let mut all = Vec::new();
    let mut cursor = None;
    for _ in 0..CANDIDATE_PAGES {
        let Ok(page) = sh.store.relay_candidates(cursor, CANDIDATE_PAGE).await else {
            sh.rec.count(TOKEN_CANDIDATES_UNAVAILABLE, Scope::Node);
            sh.relief.referrer().set_candidates(None);
            return;
        };
        all.extend(page.candidates);
        match page.next {
            Some(n) if Some(n) != cursor => cursor = Some(n),
            _ => {
                sh.relief.referrer().set_candidates(Some(all));
                return;
            }
        }
    }
    sh.relief.referrer().set_candidates(Some(all));
}

/// The attributed peers with their link's destination, in no order.
fn attributed(sh: &Shared) -> Vec<(PeerRef, [u8; 16])> {
    let g = sh.lock();
    let mut v: Vec<(PeerRef, [u8; 16])> = g
        .links
        .values()
        .filter_map(|i| match (&i.state, i.destination) {
            (LinkState::Attributed { peer }, Some(d)) if i.plane == 0 => Some((peer.clone(), d)),
            _ => None,
        })
        .collect();
    v.sort();
    v.dedup_by(|a, b| a.0 == b.0);
    v
}

/// One check: two sources, each asked for the revocations it holds.
pub(super) async fn check_revocations(sh: &Arc<Shared>) -> CheckPlan {
    let up = attributed(sh);
    let peers: Vec<PeerRef> = up.iter().map(|(p, _)| p.clone()).collect();
    let seats: Vec<PeerRef> = {
        let r = sh.relief.referrer();
        peers.iter().filter(|p| r.is_seat(p)).cloned().collect()
    };
    let plan = sh
        .relief
        .check
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .plan(sh.clock.now_ms(), &seats, &peers);
    match plan.sources.len() {
        0 => {
            sh.rec.count(TOKEN_REVOCATION_NO_SOURCE, Scope::Node);
            return plan;
        }
        1 => sh.rec.count(TOKEN_REVOCATION_ONE_SOURCE, Scope::Node),
        _ => {}
    }
    sh.rec.count(TOKEN_REVOCATION_CHECK, Scope::Node);
    let me = MeshHandle {
        sh: Arc::clone(sh),
        destination: sh.own_destination,
    };
    for source in &plan.sources {
        let Some(dest) = up.iter().find(|(p, _)| p == source).map(|(_, d)| *d) else {
            continue;
        };
        let Some(kid) = peer_thumbprint(source) else {
            continue;
        };
        ask_source(&me, source, dest, &kid).await;
    }
    plan
}

async fn ask_source(me: &MeshHandle, source: &PeerRef, dest: [u8; 16], kid: &[u8; 32]) {
    let sh = &me.sh;
    let mut cursor = None;
    for _ in 0..REVOCATION_IDS_MAX_PAGES {
        let payload = encode_rev_request(cursor.as_ref());
        let answer = me
            .request(dest, kid, REVOCATION_IDS_KIND, payload, CHECK_ASK_TIMEOUT)
            .await;
        let body = match answer {
            Ok((Status::Ok, body)) => body,
            Ok((Status::Refused(_), _)) => {
                sh.rec
                    .count(TOKEN_REVOCATION_SOURCE_REFUSED, Scope::Peer(source.clone()));
                return;
            }
            Ok((Status::Busy, _)) | Err(_) => {
                sh.rec.count(
                    TOKEN_REVOCATION_SOURCE_UNANSWERED,
                    Scope::Peer(source.clone()),
                );
                return;
            }
        };
        let Some(page) = decode_rev_answer(&body) else {
            sh.rec
                .count(TOKEN_REVOCATION_MALFORMED, Scope::Peer(source.clone()));
            return;
        };
        let mut fresh = Vec::new();
        for (id, class) in &page.ids {
            if matches!(sh.store.has(id).await, Ok(false)) {
                fresh.push((*id, *class));
            }
        }
        if !fresh.is_empty() {
            let kept = sh.offers.offer(source, &fresh, sh.clock.now_ms());
            sh.rec.count_by(
                TOKEN_REVOCATION_IDS_OFFERED,
                Scope::Peer(source.clone()),
                kept as u64,
            );
        }
        match page.next {
            Some(n) if Some(n) != cursor => cursor = Some(n),
            _ => return,
        }
    }
}

/// Serves `REVOCATION_IDS`: the ids and classes of the revocations the store
/// holds, a page at a time.
pub(super) struct RevocationIdsHandler {
    pub(super) store: Arc<dyn StorePort>,
    pub(super) rec: Arc<crate::mesh::metrics::Recorder>,
}

#[async_trait]
impl RequestHandler for RevocationIdsHandler {
    async fn handle(&self, req: IncomingRequest) -> (Status, Vec<u8>) {
        let Ok(after) = decode_rev_request(&req.payload) else {
            self.rec.count(TOKEN_REVOCATION_MALFORMED, Scope::Node);
            return (
                Status::Refused("revocation_ids_malformed".to_owned()),
                Vec::new(),
            );
        };
        match self
            .store
            .revocations_since(after, REVOCATION_IDS_PAGE)
            .await
        {
            Ok(page) => {
                let next = if page.more {
                    page.items.last().map(|i| i.cursor)
                } else {
                    None
                };
                let ids = page
                    .items
                    .iter()
                    .map(|i| (i.statement_id, i.class))
                    .collect();
                self.rec.count(TOKEN_REVOCATION_SERVED, Scope::Node);
                (Status::Ok, encode_rev_answer(&RevAnswer { ids, next }))
            }
            Err(PortError::Unavailable(_) | PortError::Corrupt(_)) => (Status::Busy, Vec::new()),
        }
    }
}

impl MeshHandle {
    /// Pull or release the relief lever (CIRISEdge#1108). While it is on, a
    /// class 2 `Want` from a peer that is not a serve seat is answered `Miss`
    /// and a referral; classes 0 and 1 are always served. Sessions read it at
    /// each frame.
    pub fn set_seat_relief(&self, on: bool) {
        self.sh.relief.shed.send_replace(on);
    }

    /// Whether the relief lever is on.
    #[must_use]
    pub fn seat_relief(&self) -> bool {
        *self.sh.relief.shed.borrow()
    }

    /// The serve seats on the roster in force: they are referral candidates
    /// while the store cannot list relay candidates, a revocation check asks
    /// one first, and their sessions never shed.
    pub fn set_serve_seats(&self, seats: Vec<PeerRef>) {
        self.sh.relief.referrer().set_seats(seats);
    }

    /// The last referral each refusing peer sent this node, by peer.
    #[must_use]
    pub fn referrals_received(&self) -> Vec<(PeerRef, ReferralRefs)> {
        let m = self
            .sh
            .relief
            .received
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut v: Vec<_> = m.iter().map(|(p, r)| (p.clone(), r.clone())).collect();
        v.sort_by(|a, b| a.0.cmp(&b.0));
        v
    }

    /// The share, in thousandths, of eligible free slots on homes and
    /// servers (informative: CC 5.4.3 asks one in three); `None` when no slot
    /// is eligible.
    #[must_use]
    pub fn relief_supply_milli(&self) -> Option<u32> {
        let now = self.sh.clock.now_ms();
        self.sh.relief.referrer().supply_milli(now)
    }

    /// Run one revocation check now, whether or not it is due, and return
    /// the sources it asked.
    pub async fn check_revocations_now(&self) -> Vec<PeerRef> {
        check_revocations(&self.sh).await.sources
    }
}
