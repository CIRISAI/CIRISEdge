//! What a link carried for its peer, when the link closes and another live
//! link to the same peer carries on.
//!
//! The dial policy keeps one link per peer (rule 1 of [`super::super::dialer`]):
//! when a second link to a peer is attributed, both ends close the same one,
//! `mesh_dial_duplicate_link`. A contact-code dial to a peer that already has a
//! link, or two ends dialling at once, makes such a pair. Some state is keyed
//! by the link handle but belongs to the PEER: a join request held for the
//! owner, a request pending at the door, a request this node sent and waits
//! on, the host's handle. When the link it is keyed by closes, that state must
//! carry on on the live link, never be dropped or reported as a refusal.
//!
//! The one rule, applied when any attributed or keyed link closes (a fold, or
//! the peer's fold reaching this end as a plain close, in either order):
//!
//! - **This node's own requests** that went out on the link are signed again
//!   for the live link to the same destination and sent there
//!   ([`TOKEN_REISSUED`]). The same request id, kind and payload; a new proof
//!   over the new link's transcript. The asker's re-proof is what moves the
//!   other end's state, so nothing moves on a claim alone. With no live link
//!   at the close (a plain drop), the request is proven again the moment a
//!   link to its destination or its peer is attributed ([`link_up`]). The
//!   signature is made off the node's lock and off the closing link's
//!   teardown: a re-issue runs on its own task.
//! - **At the door**, a request proven again by its own verified key is the
//!   same request: its answer goes to every live link it was proven on, it is
//!   never delivered twice, and an answer lost with a link is sent again from
//!   the door's memory ([`super::super::request`]). A request whose links all
//!   closed is kept, orphaned, until its ttl.
//! - **A held join** follows its request: to the live link the door still has
//!   it on when its link closes, or to the link its asker proves it on. The
//!   new link's handshake must name the same peer key, so the code the owner
//!   compared is unchanged. The host is told ([`PairingEvent::Moved`]).
//! - **The host's handles** are remembered closed-to-live ([`Superseded`]):
//!   `frame_sender` and `current_link` take a handle that was folded away and
//!   act on the live link; a contact-code dial whose link was folded is told
//!   `CodeDialStatus::Superseded`.
//! - **A pairing decision binds the request it was shown for.**
//!   `confirm_pairing`, `deny_pairing` and `pairing_code` on a closed handle
//!   act only on the join request that handle's code was shown for, wherever
//!   it moved ([`Moves`]); never on whatever a later request from the same
//!   key holds on the survivor (`mesh_pairing_unknown_link`).
//!
//! The replication hook: a layer that keys state by link and wants to follow a
//! fold reads `Inner::superseded` (or [`current`]) when its link goes down.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

use super::{
    pairing_act, show_pairing_code, thumbprint_of, LinkState, PeerRef, Scope, Shared,
    JOIN_REQUEST_KIND,
};
use crate::mesh::link::LinkHandle;
use crate::mesh::wire::pairing::{PairingBook, PairingError, PairingEvent};

/// Count: a closed link's peer carries on on another live link (the survivor
/// of a fold). Handles naming the closed link now name the live one.
pub const TOKEN_SUPERSEDED: &str = "mesh_link_superseded";
/// Count: a code dial had lost its link before another to the peer stood, and goes on here.
pub const TOKEN_CODE_DIAL_TAKEN_OVER: &str = "mesh_code_dial_taken_over";
/// Count: a request this node sent was signed again for the live link to its
/// destination, because the link it went out on closed before its answer.
pub const TOKEN_REISSUED: &str = "mesh_request_reissued";
/// A request with no answer yet was signed again for the live link to its
/// target and sent again with its id: an answer the far end gave on a link
/// that is gone at its end comes back on this one (the door answers a repeat
/// of an answered request with its answer).
pub const TOKEN_ASKED_AGAIN: &str = "mesh_request_asked_again";
/// The first wait before a request with no answer is asked again, in
/// milliseconds; each later wait doubles, up to [`ASK_AGAIN_MAX_MS`].
pub const ASK_AGAIN_FIRST_MS: u64 = 3_000;
/// The longest wait between two asks of one request, in milliseconds.
pub const ASK_AGAIN_MAX_MS: u64 = 24_000;

/// Ask the outstanding request `id` again: re-signed for the live link to its
/// target (the one it went on, if that is still the one) and sent with its id.
pub(super) async fn ask_again(sh: &Arc<Shared>, id: [u8; 16]) {
    let Some(a) = sh.lock().asked.get(&id).cloned() else {
        return;
    };
    reissue_one(sh, a.link, None, id, &a, true).await;
}
/// Count: a request's link closed before its answer and no live link to its
/// destination was keyed: it waits for its own deadline.
pub const TOKEN_REISSUE_NO_LINK: &str = "mesh_request_reissue_no_link";
/// Count: a request could not be signed again for the live link (the signer
/// refused, or a frame limit); it waits for its own deadline.
pub const TOKEN_REISSUE_FAILED: &str = "mesh_request_reissue_failed";
/// Count: an answer was made while its request was proven on no live link;
/// the door keeps it for the asker's re-proof.
pub const TOKEN_ANSWER_KEPT: &str = "mesh_request_answer_kept";

/// Most closed handles remembered.
const SUPERSEDED_CAP: usize = 1_024;
/// Most hops followed from a closed handle.
const MAX_HOPS: usize = 8;

/// A request this node sent and waits on.
#[derive(Debug, Clone)]
pub(super) struct Asked {
    /// The link it went out on, last.
    pub link: LinkHandle,
    /// The destination it was sent to.
    pub target: [u8; 16],
    /// The peer that link was attributed to when it went out, if it was: a
    /// link attributed to that peer later (dialled by either end) carries it
    /// on.
    pub peer: Option<PeerRef>,
    /// Its kind.
    pub kind: u32,
    /// The recipient's key thumbprint the proof names.
    pub recipient_kid: [u8; 32],
    /// Its payload.
    pub payload: Vec<u8>,
}

/// Closed links and the live link that carries on for each, bounded.
#[derive(Debug, Default)]
pub(super) struct Superseded {
    next: HashMap<LinkHandle, LinkHandle>,
    order: VecDeque<LinkHandle>,
}

impl Superseded {
    /// `from` closed; `to` carries on for it.
    pub fn record(&mut self, from: LinkHandle, to: LinkHandle) {
        if from == to {
            return;
        }
        if self.next.insert(from, to).is_none() {
            self.order.push_back(from);
        }
        while self.order.len() > SUPERSEDED_CAP {
            if let Some(old) = self.order.pop_front() {
                self.next.remove(&old);
            }
        }
    }

    /// The handles that carried on for `link`, nearest first.
    pub fn chain(&self, link: LinkHandle) -> Vec<LinkHandle> {
        let mut out = Vec::new();
        let mut at = link;
        while let Some(n) = self.next.get(&at).copied() {
            if out.len() >= MAX_HOPS || n == link || out.contains(&n) {
                break;
            }
            out.push(n);
            at = n;
        }
        out
    }
}

/// Closed links whose code moved with its held join request, and that
/// request: a host decision naming the closed link binds that request only.
#[derive(Debug, Default)]
pub(super) struct Moves {
    held: HashMap<LinkHandle, [u8; 16]>,
    order: VecDeque<LinkHandle>,
}

impl Moves {
    /// `from`'s code moved holding `request_id`.
    pub fn record(&mut self, from: LinkHandle, request_id: [u8; 16]) {
        if self.held.insert(from, request_id).is_none() {
            self.order.push_back(from);
        }
        while self.order.len() > SUPERSEDED_CAP {
            if let Some(old) = self.order.pop_front() {
                self.held.remove(&old);
            }
        }
    }

    /// The request `link`'s code was shown for, if it moved.
    pub fn request_of(&self, link: LinkHandle) -> Option<[u8; 16]> {
        self.held.get(&link).copied()
    }
}

/// The live link `link` names now (see `MeshHandle::current_link`).
pub(super) fn current(sh: &Shared, link: LinkHandle) -> Option<LinkHandle> {
    let g = sh.lock();
    if g.links.contains_key(&link) {
        return Some(link);
    }
    g.superseded
        .chain(link)
        .into_iter()
        .find(|l| g.links.contains_key(l))
}

/// The other live identity link attributed to `peer`, if one is up.
fn heir_by_peer(sh: &Shared, link: LinkHandle, peer: &PeerRef) -> Option<LinkHandle> {
    let g = sh.lock();
    g.links
        .iter()
        .filter(|(h, i)| {
            **h != link
                && i.plane == 0
                && matches!(&i.state, LinkState::Attributed { peer: p } if p == peer)
        })
        .map(|(h, _)| *h)
        .min_by_key(|h| h.0)
}

/// `link` closed (its entry is already out of the link table). `peer` is its
/// attribution, if it had one; `door_left` is what the door said of the
/// requests it carried.
pub(super) fn link_closed(
    sh: &Arc<Shared>,
    link: LinkHandle,
    peer: Option<&PeerRef>,
    door_left: &[([u8; 16], Option<LinkHandle>)],
) {
    if let Some(h) = peer.and_then(|p| heir_by_peer(sh, link, p)) {
        sh.lock().superseded.record(link, h);
        sh.rec.count(TOKEN_SUPERSEDED, Scope::Link(link));
        if sh.anchors.on_superseded(link, h) {
            // The person's rows were still to be asked for.
            sh.spawn(super::code_owner_rows(Arc::clone(sh), h));
        }
    }
    for (id, left) in door_left {
        match left {
            Some(to) => {
                let holder = sh
                    .pairing
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .holder_of(id);
                if holder == Some(link) {
                    follow(sh, link, *to, id);
                }
            }
            None => sh
                .rec
                .count(crate::mesh::request::TOKEN_ORPHANED, Scope::Link(link)),
        }
    }
    let mine: Vec<([u8; 16], Asked)> = sh
        .lock()
        .asked
        .iter()
        .filter(|(_, a)| a.link == link)
        .map(|(id, a)| (*id, a.clone()))
        .collect();
    spawn_reissue(sh, link, None, mine);
}

/// This node's request `id` could not go out on `link` (it closed first):
/// carried on as at a close, on the live link to its destination.
pub(super) fn carry_on(sh: &Arc<Shared>, link: LinkHandle, id: [u8; 16]) {
    let mine: Vec<([u8; 16], Asked)> = sh
        .lock()
        .asked
        .get(&id)
        .filter(|a| a.link == link)
        .map(|a| vec![(id, a.clone())])
        .unwrap_or_default();
    spawn_reissue(sh, link, None, mine);
}

/// A code dial of `peer`'s that lost its own link goes on over `link`, which stands.
fn code_dial_goes_on(sh: &Arc<Shared>, link: LinkHandle, peer: &PeerRef) {
    if sh.anchors.take_over(link, peer) {
        sh.rec.count(TOKEN_CODE_DIAL_TAKEN_OVER, Scope::Link(link));
        sh.spawn(super::code_owner_rows(Arc::clone(sh), link));
    }
}

/// A link this node dialled to `destination` closed before it was keyed. Where another
/// stands there, a code dial goes on over it.
pub(super) fn dial_lost(sh: &Arc<Shared>, destination: [u8; 16]) {
    let stands = {
        let g = sh.lock();
        let to = g
            .links
            .iter()
            .filter(|(_, i)| i.plane == 0 && i.destination == Some(destination));
        to.filter_map(|(h, i)| match &i.state {
            LinkState::Attributed { peer } => Some((*h, peer.clone())),
            _ => None,
        })
        .min_by_key(|(h, _)| h.0)
    };
    if let Some((link, peer)) = stands {
        code_dial_goes_on(sh, link, &peer);
    }
}

/// `link` is attributed to `peer` (at `destination`, where known): every
/// request this node sent that waits on a link now closed, to that
/// destination or that peer, is proven again here. A plain drop (no other
/// link at the close) is carried on when a link comes back, whichever end
/// dials it.
pub(super) fn link_up(
    sh: &Arc<Shared>,
    link: LinkHandle,
    peer: &PeerRef,
    destination: Option<[u8; 16]>,
) {
    code_dial_goes_on(sh, link, peer);
    let waiting: Vec<([u8; 16], Asked)> = {
        let g = sh.lock();
        g.asked
            .iter()
            .filter(|(_, a)| {
                a.link != link
                    && !g.links.contains_key(&a.link)
                    && (Some(a.target) == destination || a.peer.as_ref() == Some(peer))
            })
            .map(|(id, a)| (*id, a.clone()))
            .collect()
    };
    spawn_reissue(sh, link, Some(link), waiting);
}

/// The door says an answered request was proven again by its sender on
/// `link` (the first answer was lost with its link): send it again here.
pub(super) fn answer_again(sh: &Arc<Shared>, link: LinkHandle, respond: crate::mesh::frame::Frame) {
    sh.rec
        .count(crate::mesh::request::TOKEN_ANSWER_AGAIN, sh.scope_of(link));
    super::send_on(sh, link, respond);
}

/// The door says `request_id` was proven again on `link`. A held join whose
/// own link is gone follows it here.
pub(super) fn reproven(sh: &Arc<Shared>, link: LinkHandle, request_id: &[u8; 16]) {
    sh.rec
        .count(crate::mesh::request::TOKEN_REPROVEN, sh.scope_of(link));
    let holder = sh
        .pairing
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .holder_of(request_id);
    if let Some(from) = holder {
        let gone = !sh.lock().links.contains_key(&from);
        if from != link && gone {
            follow(sh, from, link, request_id);
        }
    }
}

/// Move the held join `request_id` from `from` to `to`, where its asker is.
fn follow(sh: &Arc<Shared>, from: LinkHandle, to: LinkHandle, request_id: &[u8; 16]) {
    let to_peer = sh
        .lock()
        .links
        .get(&to)
        .and_then(|i| i.claimed.clone())
        .as_ref()
        .and_then(thumbprint_of);
    let moved = sh
        .pairing
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .move_link(from, to, to_peer.as_ref());
    match moved {
        Ok(ev) => {
            {
                let mut g = sh.lock();
                if let Some(r) = g.held_requests.get_mut(request_id) {
                    r.link = to;
                }
                g.moves.record(from, *request_id);
            }
            pairing_act(sh, ev, None);
        }
        Err(e) => sh.rec.refused(e.token(), Scope::Link(to)),
    }
}

/// Prove `asked` again, on `to` or else on the live link to each request's
/// destination, on a task of its own: the closing link's teardown never waits
/// on another link's queue, and the signature is made under no lock (a
/// hardware signer may take its time). `origin` scopes the counts.
fn spawn_reissue(
    sh: &Arc<Shared>,
    origin: LinkHandle,
    to: Option<LinkHandle>,
    asked: Vec<([u8; 16], Asked)>,
) {
    if asked.is_empty() {
        return;
    }
    let sh2 = Arc::clone(sh);
    sh.spawn(async move {
        for (id, a) in asked {
            reissue_one(&sh2, origin, to, id, &a, false).await;
        }
    });
}

async fn reissue_one(
    sh: &Arc<Shared>,
    origin: LinkHandle,
    to: Option<LinkHandle>,
    id: [u8; 16],
    a: &Asked,
    again: bool,
) {
    let heir = match to {
        Some(on) => {
            let g = sh.lock();
            g.links
                .get(&on)
                .and_then(|i| Some((on, i.out.clone(), (*i.transcript.borrow())?)))
        }
        None => super::keyed_link_in(sh, &a.target),
    };
    let Some((heir_link, out, transcript)) = heir else {
        sh.rec.count(TOKEN_REISSUE_NO_LINK, Scope::Link(origin));
        return;
    };
    let now = sh.clock.now_ms();
    if !sh.lock().pending.is_outstanding(&id, now) {
        // Answered or timed out meanwhile: nothing to send.
        return;
    }
    let (kid, payload) = (a.recipient_kid, a.payload.clone());
    let signed = super::signed_apart(sh, id, a.kind, kid, payload, transcript).await;
    // The signer refused, or a frame limit: named, the waiter keeps its
    // deadline.
    let Ok(frame) = signed else {
        sh.rec.count(TOKEN_REISSUE_FAILED, Scope::Link(origin));
        return;
    };
    {
        let mut g = sh.lock();
        // Answered or timed out while it was signed, or already carried on
        // to this link by another re-issue: nothing to send.
        if !g.pending.is_outstanding(&id, sh.clock.now_ms()) {
            return;
        }
        match g.asked.get_mut(&id) {
            Some(e) if e.link != heir_link => e.link = heir_link,
            // Asked again with no answer: the same link is sent to again.
            Some(_) if again => {}
            _ => return,
        }
    }
    if a.kind == JOIN_REQUEST_KIND {
        // HOOKUP pairing: the device end shows the code on the link it now
        // asks on.
        show_pairing_code(sh, heir_link);
    }
    if out.send(frame).await.is_ok() {
        sh.rec.count(
            if again {
                TOKEN_ASKED_AGAIN
            } else {
                TOKEN_REISSUED
            },
            Scope::Link(heir_link),
        );
        if again {
            tracing::debug!(link = heir_link.0, "request: no answer yet; asked again");
        }
    } else {
        sh.rec.count(TOKEN_REISSUE_NO_LINK, Scope::Link(origin));
    }
}

/// A host decision on `link`, or, when `link` is closed and its code moved
/// holding a join request, on that request wherever it is now: a decision
/// binds the request it was shown for, never a later one from the same key.
pub(super) fn decide(
    sh: &Shared,
    link: LinkHandle,
    f: impl Fn(&mut PairingBook, LinkHandle) -> Result<Vec<PairingEvent>, PairingError>,
) -> Result<Vec<PairingEvent>, PairingError> {
    let first = f(
        &mut sh
            .pairing
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
        link,
    );
    if !matches!(first, Err(PairingError::UnknownLink)) {
        return first;
    }
    match shown_for(sh, link) {
        Some(at) => f(
            &mut sh
                .pairing
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            at,
        ),
        None => first,
    }
}

/// Where the join request `link`'s code was shown for is held now, when
/// `link` closed and its code moved: the link that holds that same request.
pub(super) fn shown_for(sh: &Shared, link: LinkHandle) -> Option<LinkHandle> {
    let id = sh.lock().moves.request_of(link)?;
    sh.pairing
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .holder_of(&id)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const fn h(n: u64) -> LinkHandle {
        LinkHandle(n)
    }

    /// Catches a closed handle that names nothing, a chain that loops, and a
    /// table that grows without bound.
    #[test]
    fn a_closed_handle_names_its_heirs_in_order_bounded_and_without_loops() {
        let mut s = Superseded::default();
        s.record(h(1), h(3));
        s.record(h(3), h(5));
        s.record(h(7), h(7));
        assert_eq!(s.chain(h(1)), vec![h(3), h(5)]);
        assert_eq!(s.chain(h(3)), vec![h(5)]);
        assert!(s.chain(h(7)).is_empty(), "no self-heir");
        assert!(s.chain(h(9)).is_empty());
        // A loop is cut, never followed for ever.
        s.record(h(5), h(1));
        assert_eq!(s.chain(h(1)), vec![h(3), h(5)]);
        // Bounded: the oldest goes first.
        let mut s = Superseded::default();
        let cap = u64::try_from(SUPERSEDED_CAP).unwrap();
        for i in 0..cap + 10 {
            s.record(h(10_000 + i), h(i));
        }
        assert_eq!(s.next.len(), SUPERSEDED_CAP);
        assert!(s.chain(h(10_000)).is_empty());
        assert_eq!(s.chain(h(10_000 + cap + 9)), vec![h(cap + 9)]);
    }
}
