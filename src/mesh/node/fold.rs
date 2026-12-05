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
//!   other end's state, so nothing moves on a claim alone.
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
//!   `confirm_pairing`, `deny_pairing`, `pairing_code`, `frame_sender` and
//!   `current_link` take a handle that was folded away and act on the live
//!   link; a contact-code dial whose link was folded is told
//!   `CodeDialStatus::Superseded`.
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
/// Count: a request this node sent was signed again for the live link to its
/// destination, because the link it went out on closed before its answer.
pub const TOKEN_REISSUED: &str = "mesh_request_reissued";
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
pub(super) async fn link_closed(
    sh: &Arc<Shared>,
    link: LinkHandle,
    peer: Option<&PeerRef>,
    door_left: &[([u8; 16], Option<LinkHandle>)],
) {
    if let Some(h) = peer.and_then(|p| heir_by_peer(sh, link, p)) {
        sh.lock().superseded.record(link, h);
        sh.rec.count(TOKEN_SUPERSEDED, Scope::Link(link));
        sh.anchors.on_superseded(link, h);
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
    reissue(sh, link).await;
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
            if let Some(r) = sh.lock().held_requests.get_mut(request_id) {
                r.link = to;
            }
            pairing_act(sh, ev, None);
        }
        Err(e) => sh.rec.refused(e.token(), Scope::Link(to)),
    }
}

/// Sign again, for a live link to the same destination, every request this
/// node sent on `link` that is still waiting for its answer.
async fn reissue(sh: &Arc<Shared>, link: LinkHandle) {
    let mine: Vec<([u8; 16], Asked)> = sh
        .lock()
        .asked
        .iter()
        .filter(|(_, a)| a.link == link)
        .map(|(id, a)| (*id, a.clone()))
        .collect();
    for (id, a) in mine {
        let heir = super::keyed_link_in(sh, &a.target);
        let Some((h, out, transcript)) = heir.and_then(|(h, out, tr)| {
            let t = *tr.borrow();
            t.map(|t| (h, out, t))
        }) else {
            sh.rec.count(TOKEN_REISSUE_NO_LINK, Scope::Link(link));
            continue;
        };
        let now = sh.clock.now_ms();
        let frame = {
            let mut g = sh.lock();
            let f = g.pending.reissue(
                id,
                a.kind,
                &a.recipient_kid,
                Arc::clone(&sh.own_key_record),
                a.payload.clone(),
                &transcript,
                now,
                |pre| sh.signer.sign(pre),
            );
            if matches!(f, Ok(Some(_))) {
                if let Some(e) = g.asked.get_mut(&id) {
                    e.link = h;
                }
            }
            f
        };
        match frame {
            Ok(Some(f)) => {
                if a.kind == JOIN_REQUEST_KIND {
                    // HOOKUP pairing: the device end shows the code on the
                    // link it now asks on.
                    show_pairing_code(sh, h);
                }
                if out.send(f).await.is_ok() {
                    sh.rec.count(TOKEN_REISSUED, Scope::Link(h));
                } else {
                    sh.rec.count(TOKEN_REISSUE_NO_LINK, Scope::Link(link));
                }
            }
            // Answered or timed out meanwhile: nothing to send.
            Ok(None) => {}
            // The signer refused, or a frame limit: named, the waiter keeps
            // its deadline.
            Err(_) => sh.rec.count(TOKEN_REISSUE_FAILED, Scope::Link(link)),
        }
    }
}

/// A host decision on `link`, or, when its code moved, on the link it moved
/// to.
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
    let chain = sh.lock().superseded.chain(link);
    let mut book = sh
        .pairing
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    for l in chain {
        match f(&mut book, l) {
            Err(PairingError::UnknownLink) => {}
            r => return r,
        }
    }
    first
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
