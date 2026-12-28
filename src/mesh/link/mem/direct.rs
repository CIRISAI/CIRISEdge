//! A scripted direct-path mode for the in-memory network.
//!
//! The real upgrade is a punch between two NATs, which a test cannot make. A
//! test scripts what an upgrade on a pair of nodes ends in, and the layer
//! plays it through the same calls and events the real one uses:
//! [`DirectScript::Accept`] moves both ends at once, [`DirectScript::Fail`]
//! fails both, [`DirectScript::Ask`] raises `DirectRequested` at the peer and
//! waits for `answer_direct`. Events travel in the link's own queue, so they
//! stay ordered with `Up`, `Data` and `Closed`.

use std::collections::{HashMap, HashSet};

use super::super::{
    DirectAnswer, DirectFailure, LinkError, LinkEvent, LinkHandle, PathKind, REJECT_NOT_YET,
};
use super::{lock, pair, Dest, Item, Key, Shared};

/// What a scripted upgrade ends in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirectScript {
    /// The peer accepts at once and both ends move.
    Accept,
    /// The upgrade fails at both ends with this failure.
    Fail(DirectFailure),
    /// The peer is asked (`DirectRequested`) and answers by `answer_direct`.
    Ask,
}

/// The reject reason a scripted refusal carries.
pub const SCRIPTED_REJECT: u8 = 0x10;

/// One scripted direct event, carried in a link's queue.
#[derive(Debug, Clone, Copy)]
pub(super) enum DirectItem {
    Requested,
    Up {
        proposed: bool,
        part_size: usize,
    },
    Failed {
        failure: DirectFailure,
        proposed: bool,
    },
    Down,
}

impl DirectItem {
    pub(super) fn into_event(self, link: LinkHandle) -> LinkEvent {
        match self {
            Self::Requested => LinkEvent::DirectRequested { link },
            Self::Up {
                proposed,
                part_size,
            } => LinkEvent::DirectUp {
                link,
                proposed,
                part_size,
                punch: super::super::PunchStats::default(),
            },
            Self::Failed { failure, proposed } => LinkEvent::DirectFailed {
                link,
                failure,
                proposed,
                punch: super::super::PunchStats::default(),
            },
            Self::Down => LinkEvent::DirectDown { link },
        }
    }
}

#[derive(Default)]
struct PairState {
    script: Option<DirectScript>,
    /// The two ends of the link an upgrade moved, while the pair is direct.
    moved: Option<(Key, Key)>,
    /// Links dialled while the pair was direct: they travel the punched path
    /// as well, and die with it.
    born: HashSet<Key>,
    /// The part size after the move, if the test sets one.
    part_size_after: Option<usize>,
    /// The hop count the relayed path reads as.
    relayed_hops: Option<u8>,
}

/// The direct-mode state of a whole network.
#[derive(Default)]
pub(super) struct DirectState {
    pairs: HashMap<(Dest, Dest), PairState>,
    /// Endpoints with a request waiting for the host's answer.
    asked: HashSet<Key>,
    /// The ends that dialled their link.
    diallers: HashSet<Key>,
    /// Endpoints whose own proposal gave way to one that was on its way to them: their
    /// answer to that one's first word is not heard, for they said it as one that proposes.
    gave_way: HashSet<Key>,
    guard: HashSet<Key>,
    escalation: HashMap<Key, bool>,
    /// Sends to fail with `PathChanged`, per sending node.
    path_changed: HashMap<Dest, u64>,
    /// Links whose path is gone: what is sent on them is lost.
    dark: HashSet<Key>,
    /// Pairs whose direct path is gone and nobody knows yet.
    unnoticed: HashSet<(Dest, Dest)>,
}

/// A punched path is gone: the links that were dialled over it go dark.
fn path_gone(p: &mut PairState, dark: &mut HashSet<Key>) -> Option<(Key, Key)> {
    dark.extend(p.born.drain());
    p.moved.take()
}

impl DirectState {
    pub(super) fn script(
        &mut self,
        a: Dest,
        b: Dest,
        s: DirectScript,
        part_size_after: Option<usize>,
    ) {
        let p = self.pairs.entry(pair(a, b)).or_default();
        p.script = Some(s);
        p.part_size_after = part_size_after;
    }

    pub(super) fn set_relayed(&mut self, a: Dest, b: Dest, hops: u8) {
        self.pairs.entry(pair(a, b)).or_default().relayed_hops = Some(hops);
    }

    pub(super) fn is_direct(&self, a: Dest, b: Dest) -> bool {
        self.pairs
            .get(&pair(a, b))
            .is_some_and(|p| p.moved.is_some())
    }

    /// The path of the one link `k`, not of the pair: a link dialled before the
    /// pair went direct stays relayed unless it is the one that was moved.
    pub(super) fn path(&self, k: Key, b: Dest) -> PathKind {
        match self.pairs.get(&pair(k.0, b)) {
            Some(p) if p.born.contains(&k) || p.moved.is_some_and(|(x, y)| x == k || y == k) => {
                PathKind::Direct
            }
            Some(PairState {
                relayed_hops: Some(hops),
                ..
            }) => PathKind::Forwarded { hops: *hops },
            _ => PathKind::Unknown,
        }
    }

    /// The part size of a link between `a` and `b` now, if the pair is direct
    /// and a size was scripted.
    pub(super) fn part_size(&self, a: Dest, b: Dest) -> Option<usize> {
        self.pairs
            .get(&pair(a, b))
            .filter(|p| p.moved.is_some())
            .and_then(|p| p.part_size_after)
    }

    /// A link was dialled: over the punched path if the pair has one.
    pub(super) fn dialled(&mut self, a: Key, b: Key) {
        self.diallers.insert(a);
        if let Some(p) = self
            .pairs
            .get_mut(&pair(a.0, b.0))
            .filter(|p| p.moved.is_some())
        {
            p.born.extend([a, b]);
            if self.unnoticed.contains(&pair(a.0, b.0)) {
                self.dark.extend([a, b]);
            }
        }
    }

    /// The direct path of the pair is gone, and neither end is told.
    pub(super) fn lose(&mut self, a: Dest, b: Dest) {
        if let Some(p) = self.pairs.get(&pair(a, b)).filter(|p| p.moved.is_some()) {
            self.dark.extend(p.born.iter());
            self.unnoticed.insert(pair(a, b));
        }
    }

    /// Whether a message on `k` goes out over a path that is gone and will be missed: it is
    /// the link that was moved there.
    pub(super) fn will_notice(&self, k: Key, peer: Dest) -> bool {
        let key = pair(k.0, peer);
        self.unnoticed.contains(&key)
            && self
                .pairs
                .get(&key)
                .and_then(|p| p.moved)
                .is_some_and(|(x, y)| x == k || y == k)
    }

    /// A link closed. The punched path is the moved link's: it goes with it.
    pub(super) fn closed(&mut self, k: Key) {
        self.dark.remove(&k);
        self.diallers.remove(&k);
        self.asked.remove(&k);
        self.gave_way.remove(&k);
        for p in self.pairs.values_mut() {
            p.born.remove(&k);
            if p.moved.is_some_and(|(x, y)| x == k || y == k) {
                path_gone(p, &mut self.dark);
            }
        }
    }

    /// What is sent on these link ends is lost from here on.
    pub(super) fn darken(&mut self, ends: &[Key]) {
        self.dark.extend(ends);
    }

    pub(super) fn is_dark(&self, k: &Key) -> bool {
        self.dark.contains(k)
    }

    /// One end of the link the pair was moved on.
    pub(super) fn moved(&self, a: Dest, b: Dest) -> Option<Key> {
        self.pairs.get(&pair(a, b))?.moved.map(|(k, _)| k)
    }

    pub(super) fn set_guard(&mut self, k: Key, on: bool) {
        if on {
            self.guard.insert(k);
        } else {
            self.guard.remove(&k);
        }
    }

    pub(super) fn guard_on(&self, k: &Key) -> bool {
        self.guard.contains(k)
    }

    pub(super) fn set_escalation(&mut self, k: Key, allowed: bool) {
        self.escalation.insert(k, allowed);
    }

    pub(super) fn escalation(&self, k: &Key) -> Option<bool> {
        self.escalation.get(k).copied()
    }

    pub(super) fn fail_sends_with_path_changed(&mut self, node: Dest, n: u64) {
        self.path_changed.insert(node, n);
    }

    /// Whether this send is to fail with `PathChanged`.
    pub(super) fn take_path_changed(&mut self, node: Dest) -> bool {
        match self.path_changed.get_mut(&node) {
            Some(n) if *n > 0 => {
                *n -= 1;
                true
            }
            _ => false,
        }
    }
}

fn send_item(shared: &Shared, key: Key, item: DirectItem) {
    let inbox = lock(&shared.state).links.get(&key).map(|e| e.inbox.clone());
    if let Some(i) = inbox {
        let _ = i.send(Item::Direct(item));
    }
}

fn peer_of(shared: &Shared, key: Key) -> Option<Key> {
    lock(&shared.state).links.get(&key).map(|e| e.peer)
}

/// Move the pair onto the direct path and tell both ends.
fn go_direct(shared: &Shared, proposer: Key, other: Key) {
    let part_size = {
        let mut d = lock(&shared.direct);
        let p = d.pairs.entry(pair(proposer.0, other.0)).or_default();
        p.moved = Some((proposer, other));
        p.part_size_after.unwrap_or(super::MEM_PART_SIZE)
    };
    send_item(
        shared,
        proposer,
        DirectItem::Up {
            proposed: true,
            part_size,
        },
    );
    send_item(
        shared,
        other,
        DirectItem::Up {
            proposed: false,
            part_size,
        },
    );
}

pub(super) fn propose(shared: &Shared, me: Key) -> Result<(), LinkError> {
    let peer = peer_of(shared, me).ok_or(LinkError::Closed)?;
    let script = {
        let d = lock(&shared.direct);
        if d.is_direct(me.0, peer.0) {
            return Err(LinkError::Layer("already direct".to_owned()));
        }
        d.pairs.get(&pair(me.0, peer.0)).and_then(|p| p.script)
    };
    match script {
        None => Err(LinkError::Unsupported),
        Some(DirectScript::Accept) => {
            go_direct(shared, me, peer);
            Ok(())
        }
        Some(DirectScript::Fail(failure)) => {
            send_item(
                shared,
                me,
                DirectItem::Failed {
                    failure,
                    proposed: true,
                },
            );
            send_item(
                shared,
                peer,
                DirectItem::Failed {
                    failure,
                    proposed: false,
                },
            );
            Ok(())
        }
        Some(DirectScript::Ask) => {
            // Two proposals that cross on one link, as leviculum has it: that of the end
            // that dialled the link stands, and the other gives way, and is asked.
            let (asks, gives_way) = {
                let mut d = lock(&shared.direct);
                let crossed = d.asked.contains(&me);
                let asks = !crossed || d.diallers.contains(&me);
                let other = if asks { peer } else { me };
                if crossed {
                    d.asked.remove(&me);
                    if !asks {
                        d.gave_way.insert(me);
                    }
                }
                d.asked.insert(other);
                (asks, crossed.then_some(other))
            };
            if let Some(end) = gives_way {
                let failure = DirectFailure::Glare;
                let proposed = true;
                send_item(shared, end, DirectItem::Failed { failure, proposed });
            }
            send_item(shared, if asks { peer } else { me }, DirectItem::Requested);
            Ok(())
        }
    }
}

pub(super) fn answer(shared: &Shared, me: Key, answer: DirectAnswer) -> Result<(), LinkError> {
    if lock(&shared.direct).gave_way.remove(&me) {
        return Ok(());
    }
    if !lock(&shared.direct).asked.remove(&me) {
        return Err(LinkError::Layer("no request is waiting".to_owned()));
    }
    let proposer = peer_of(shared, me).ok_or(LinkError::Closed)?;
    match answer {
        DirectAnswer::Accept => go_direct(shared, proposer, me),
        DirectAnswer::Reject | DirectAnswer::NotYet => {
            let reason = if answer == DirectAnswer::NotYet {
                REJECT_NOT_YET
            } else {
                SCRIPTED_REJECT
            };
            send_item(
                shared,
                proposer,
                DirectItem::Failed {
                    failure: DirectFailure::Rejected(reason),
                    proposed: true,
                },
            );
        }
    }
    Ok(())
}

pub(super) fn retire(shared: &Shared, me: Key) -> Result<(), LinkError> {
    let peer = peer_of(shared, me).ok_or(LinkError::Closed)?;
    let ends = {
        let mut d = lock(&shared.direct);
        d.unnoticed.remove(&pair(me.0, peer.0));
        let DirectState { pairs, dark, .. } = &mut *d;
        pairs
            .get_mut(&pair(me.0, peer.0))
            .and_then(|p| path_gone(p, dark))
    };
    let Some((x, y)) = ends else {
        return Err(LinkError::Layer("not direct".to_owned()));
    };
    send_item(shared, x, DirectItem::Down);
    send_item(shared, y, DirectItem::Down);
    Ok(())
}
