//! A call's own MLS group (CC 5.1, "Call groups"), driven by the same runtime
//! as the room's chat group.
//!
//! A call group is founded by whoever made the call id
//! ([`MlsWire::start_call_group`]) and joined from a Welcome by everyone else
//! ([`MlsWire::enter_call`]). Members are added from the same room-scope
//! KeyPackages a chat Add takes, with the same two checks at use. The room's
//! roster rules both groups: a member the roster removes is owed a removal in
//! each call group of the room, and what applies the Commits, reads the forks
//! and places the rows is the code the chat group runs.
//!
//! Four things differ from the chat group:
//!
//! * **Who commits.** A chat Commit waits for the proposer of the roster head.
//!   In a call the members that can be reached commit in leaf order, for a
//!   removal with that proposer first: the first at once, each later one
//!   [`MLS_CALL_HOLD_BACK_MS`] after the one before.
//! * **Whoever hears of a Commit waits for it.** A Commit's row takes seconds to
//!   arrive; the hello on a call's live link says at once which epoch its sender
//!   holds the key of, and that it is making the next one. A member that hears of
//!   a later one than its own, or of one being made, begins none for
//!   [`MLS_CALL_HEARD_MS`]: it would fork the call (#1245). Making one takes
//!   seconds too, so who has begun looks once more before it makes it, and gives
//!   way to one that is made and to a member before it in the tree that has begun
//!   ([`gives_way`]). Who moves up a place because somebody before it is gone
//!   waits anew from there, and an attendee before it without a link yet is waited
//!   for [`MLS_CALL_COMING_MS`]. The rule was checked in two small models
//!   (`rules_479_joinfork`): a wait alone forked wherever a Commit took longer.
//! * **A removal does not wait.** It is committed the moment it is held, or
//!   [`MlsWireConfig::call_spacing_ms`] (T) after the last Commit that realised
//!   one, whichever is later, and that Commit takes every removal held by then.
//!   A further removal never moves the time. Nobody listens for longer by the
//!   others' waiting: a producer uses the epoch before for at most T from holding
//!   the removal, whoever commits (CC 5.1).
//! * **One Commit.** Everything owed at once (joins, removals, ended leaves)
//!   goes into one Commit. One made for a join alone comes no sooner than T
//!   after the Commit before it.
//! * **A fork ends by itself.** Two members that committed at once leave two
//!   branches, and no media key comes from either until one stands. A further
//!   Commit names both, each by its head at that time. Whoever made the branch
//!   head with the lowest row id makes it at once: everybody who holds both heads
//!   reads the same one, whomever else it can reach. That says only who acts,
//!   never which branch stands. The rest wait long enough for that Commit to
//!   arrive ([`MLS_CALL_FORK_PATIENCE_MS`]) and follow in order if it does not;
//!   a fork that comes back doubles the wait, so any delay of the rows is
//!   outwaited in the end.
//! * **Leaving is not a Commit.** A member that leaves a call keeps its leaf and
//!   comes back by applying the Commits it missed. Only a removal from the room
//!   or an ended vouch takes a leaf out.
//!
//! The call's media side reads the group through a [`CallGroupView`].

use tokio::sync::watch;
use zeroize::Zeroizing;

use super::*;
use crate::call::group::{CallGroupState, CallGroupView, CallSeed, GroupLeaf};
use crate::rooms::mls::LeafWho;

/// Call groups this device founded.
pub const MLS_CALL_GROUP_STARTED: &str = "mls_call_group_started";
/// Devices asked for at a call group and not added: the device holds no seat in
/// the room, or a removal of its member is owed.
pub const MLS_CALL_ADD_REFUSED: &str = "mls_call_add_refused";
/// Commits this device made to decide a call group's fork.
pub const MLS_CALL_FORK_DECIDED: &str = "mls_call_fork_decided";
/// Owed removals whose leaf is gone from a call group.
pub const MLS_CALL_REMOVAL_REALISED: &str = "mls_call_removal_realised";
/// Commits this device had begun in a call and left to another member.
pub const MLS_CALL_GAVE_WAY: &str = "mls_call_gave_way";
/// How long a member holds back with its Commit for each one before it in turn.
/// It has to outlast the first one's hello, not its Commit: that took 5.8 s
/// between nodes on one machine (CIRISServer#1120).
pub const MLS_CALL_HOLD_BACK_MS: u64 = 4_000;
/// The most times the first step doubles after forks in the call (to 16 s).
const MLS_CALL_HOLD_BACK_DOUBLINGS: u32 = 2;
/// The longest a member waits for a Commit it heard of and does not hold, ms.
pub const MLS_CALL_HEARD_MS: u64 = 12_000;
/// How long a member waits where an attendee before it in turn has no link to it
/// yet, ms: that one may commit, and is not heard.
pub const MLS_CALL_COMING_MS: u64 = 12_000;

/// How long the member with `behind` others before it holds back, after `forks`
/// forks in this call: here the word of a Commit takes longer than was waited.
pub(super) fn hold_back(behind: u64, forks: u32) -> u64 {
    if behind == 0 {
        return 0;
    }
    (MLS_CALL_HOLD_BACK_MS << forks.min(MLS_CALL_HOLD_BACK_DOUBLINGS))
        .saturating_add(MLS_CALL_HOLD_BACK_MS.saturating_mul(behind - 1))
}

/// The devices of the members being removed.
fn going<'a>(leaves: &'a [LeafWho], removals: &BTreeSet<String>) -> HashSet<&'a str> {
    leaves
        .iter()
        .filter(|l| removals.contains(&l.member))
        .map(|l| l.device.as_str())
        .collect()
}

/// Whether this device, `me`, leaves the Commit after `epoch` that it has begun to
/// another: one is made that it does not hold, or a member before it in the tree
/// has begun one as well. `going`: devices of members that are being removed.
fn gives_way(
    leaves: &[LeafWho],
    going: &HashSet<&str>,
    reach: &CallReach,
    me: Option<&str>,
    epoch: u64,
) -> bool {
    let place = |d: &str| leaves.iter().position(|l| l.device == d);
    let mine = me.and_then(place);
    reach
        .linked
        .iter()
        .filter(|(d, _)| !going.contains(d.as_str()))
        .any(|(d, said)| {
            let before = place(d).zip(mine).is_some_and(|(other, me)| other < me);
            said.epoch > epoch || (said.making && said.epoch == epoch && before)
        })
}

/// Where this device stands in an order of committing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Place {
    /// How many devices it reaches come before it.
    behind: u64,
    /// Whether an attendee without a link yet comes before it.
    coming: bool,
}

impl Place {
    /// `leaves` in their order, those of the member `first` before the rest. A
    /// member that is being removed commits nothing.
    fn of(
        leaves: &[LeafWho],
        removals: &BTreeSet<String>,
        reach: Option<&CallReach>,
        me: Option<&str>,
        first: Option<&str>,
    ) -> Self {
        let mut order: Vec<&LeafWho> = leaves
            .iter()
            .filter(|l| !removals.contains(&l.member))
            .collect();
        order.sort_by_key(|l| Some(l.member.as_str()) != first);
        let Some(at) = order.iter().position(|l| Some(l.device.as_str()) == me) else {
            return Self {
                behind: u64::MAX,
                coming: false,
            };
        };
        let before = &order[..at];
        let linked = |l: &&&LeafWho| reach.is_none_or(|w| w.linked.contains_key(&l.device));
        Self {
            behind: u64::try_from(before.iter().filter(linked).count()).unwrap_or(u64::MAX),
            coming: reach.is_some_and(|w| before.iter().any(|l| w.coming.contains(&l.device))),
        }
    }

    fn wait(self, forks: u32) -> u64 {
        hold_back(self.behind, forks).saturating_add(if self.coming {
            MLS_CALL_COMING_MS
        } else {
            0
        })
    }
}
/// How long a member that does not decide a fork waits for the one that does,
/// before its own turn, ms. It was the 2 s of a join: a Commit that took longer
/// to arrive was answered by a second one, which forked the call again, and the
/// two went on deciding each other's decisions while nobody heard anybody.
pub const MLS_CALL_FORK_PATIENCE_MS: u64 = 8_000;
/// The most times that wait doubles (to 64 s).
const MLS_CALL_FORK_DOUBLINGS: u32 = 3;
/// A fork that opens this soon after the last one was open is the same quarrel.
const MLS_CALL_FORK_AGAIN_MS: u64 = 120_000;
/// A standing read of the call's head that came back a wait is asked again
/// this long after, on the call's own clock (CIRISEdge#1180): a store that
/// was busy for that read may change nothing after it.
pub const MLS_CALL_STANDING_RETRY_MS: u64 = 1_000;
/// Call groups no longer kept: the call ended, or the group was idle too long.
pub const MLS_CALL_GROUP_FORGOTTEN: &str = "mls_call_group_forgotten";

/// The call groups this node keeps, by room and call id (hex), valued with the
/// world instant it last entered or founded the call.
pub(super) const NS_CALL: &str = "mls/__wire__/call";
/// The most idle call groups kept per room.
const MLS_CALLS_IDLE_MAX: usize = 16;
/// How long an idle call group is kept, ms: a day.
const MLS_CALL_IDLE_MS: u64 = 24 * 60 * 60 * 1000;
/// The instant this device was last in a call of a room (world clock), by room. It
/// outlives the call groups kept.
pub(super) const NS_LAST_CALL: &str = "mls/__wire__/last_call";
/// How long after a call a room keeps the full KeyPackage pool, ms: a week.
const MLS_POOL_FULL_FOR_MS: u64 = 7 * 24 * 60 * 60 * 1000;
/// The ordinary packages kept in a room with no call that lately.
const MLS_POOL_IDLE: usize = 1;
/// The rooms whose pool is looked at in a second: a first fill is a vouch and two
/// packages, so six rows.
const MLS_POOL_ROOMS_PER_S: usize = 2;
/// After a pool that could not be filled, ms.
const MLS_POOL_RETRY_MS: u64 = 5_000;
/// The epochs whose stream key seed is kept: the current one and the two before
/// it. A removal's Commit may come right after a join's, while a sender is still
/// at the epoch before both.
const CALL_SEEDS: usize = 3;

/// The duties one group owes: what [`RoomRt`] holds for the chat group and a
/// [`CallRt`] for its own, changed over while the call's group is driven.
#[derive(Default)]
pub(super) struct Duty {
    held: bool,
    told_waits: HashSet<&'static str>,
    told_left_out: BTreeSet<String>,
    ends: EndsRt,
    removal: Option<Window>,
    removals: BTreeSet<String>,
    joins: BTreeMap<String, PendingJoin>,
    readds: BTreeMap<String, PendingReadd>,
    left: bool,
}

impl CallRt {
    /// Note the heads of the fork that is open now; none: no fork is.
    fn see_fork(&mut self, heads: Vec<GRowId>, now: u64) {
        if let Some(f) = &self.fork {
            if f.heads == heads {
                return;
            }
            self.fork_before = Some((now, f.round));
        } else if !heads.is_empty() {
            self.forks = self.forks.saturating_add(1);
        }
        self.fork = (!heads.is_empty()).then(|| OpenFork {
            heads,
            since: now,
            round: match self.fork_before {
                Some((at, n)) if now.saturating_sub(at) < MLS_CALL_FORK_AGAIN_MS => {
                    n.saturating_add(1)
                }
                _ => 0,
            },
        });
    }
}

/// A device asked for at the call group.
struct CallAdd {
    member: String,
    /// When it was asked for (patience clock).
    since: u64,
    /// The last pick found no package to use now: only a store change helps.
    waited: bool,
    told: bool,
}

/// A fork of a call's group as this device sees it.
#[derive(Clone, Debug, PartialEq, Eq)]
struct OpenFork {
    /// The head of every branch, sorted.
    heads: Vec<GRowId>,
    /// Since when they are these (patience).
    since: u64,
    /// How many forks came right before it, and branches that moved in it.
    round: u32,
}

impl OpenFork {
    /// How long a member waits for the one that decides, before its own turn.
    /// `apart`: how long the second Commit may have held back. The one that
    /// decides sees the fork that much later than this one.
    fn patience(&self, apart: u64) -> u64 {
        (MLS_CALL_FORK_PATIENCE_MS << self.round.min(MLS_CALL_FORK_DOUBLINGS)).saturating_add(apart)
    }
}

/// One call group's runtime state.
#[derive(Default)]
pub(super) struct CallRt {
    duty: Duty,
    /// Whether this device is in the call now. A group kept from a call it left
    /// is only read for what its Commits spent.
    running: bool,
    /// When it last entered the call (world clock).
    used: u64,
    adds: BTreeMap<String, CallAdd>,
    /// The devices this one can reach now, as the call says; `None`: every leaf.
    reach: Option<CallReach>,
    /// How many came before this device when last looked, for a join and for a
    /// removal, and when either last fell (patience).
    behind: Option<(u64, u64)>,
    up: u64,
    /// This device's epoch and since when (patience) somebody it reaches holds
    /// the key of a later one.
    heard: Option<(u64, u64)>,
    /// The group's head Commit as last seen, and when it last moved (patience).
    head: Option<GRowId>,
    moved: Option<u64>,
    /// The devices in the tree as last seen, and when a Commit last took one out
    /// (patience).
    devices: BTreeSet<String>,
    removed: Option<u64>,
    /// The last Commit this device made here.
    mine: Option<GRowId>,
    /// The fork this device sees open, if any.
    fork: Option<OpenFork>,
    /// The fork before it, for how long to wait: when it was last open
    /// (patience), and how many came one after another.
    fork_before: Option<(u64, u32)>,
    /// How many forks this device saw open in the call.
    forks: u32,
    /// The (group head, roster heads) the leaves' seats were last checked at.
    checked: Option<(Option<GRowId>, Option<Vec<RowId>>)>,
    /// When a timer round next has something to do (patience).
    wake: Option<u64>,
    /// When a standing read of the head that waited is asked again (patience).
    standing_retry: Option<u64>,
    view: watch::Sender<CallGroupView>,
}

impl CallRt {
    /// Note this device's places. When it last moved up one.
    fn moved_up(&mut self, join: Place, removal: Place, now: u64) -> u64 {
        let at = (join.behind, removal.behind);
        if self.behind.is_some_and(|b| at.0 < b.0 || at.1 < b.1) {
            self.up = now;
        }
        self.behind = Some(at);
        self.up
    }

    /// Note whether somebody holds a later epoch than `epoch`, this device's, or is
    /// making the next one: that Commit is on its way. A member being removed is
    /// not listened to.
    fn note_heard(&mut self, epoch: u64, going: &HashSet<&str>, now: u64) {
        let ahead = self.reach.as_ref().is_some_and(|w| {
            w.linked.iter().any(|(d, said)| {
                (said.epoch > epoch || (said.making && said.epoch == epoch))
                    && !going.contains(d.as_str())
            })
        });
        self.heard = match self.heard {
            _ if !ahead => None,
            Some((at, since)) if at == epoch => Some((at, since)),
            _ => Some((epoch, now)),
        };
    }

    /// Whether this device has waited long enough for the Commit it heard of.
    fn waited_out(&self, epoch: u64, now: u64) -> bool {
        self.heard.is_some_and(|(at, _)| at == epoch) && now >= self.heard_until()
    }

    /// Say whether this device is making a Commit of the call.
    fn say_making(&self, making: bool) {
        self.view.send_if_modified(|v| {
            let news = v.making != making;
            v.making = making;
            news
        });
    }

    /// Until when this device waits for a Commit it heard of; 0: for none.
    fn heard_until(&self) -> u64 {
        self.heard
            .map_or(0, |(_, since)| since.saturating_add(MLS_CALL_HEARD_MS))
    }

    /// Whether a timer round has something to do here.
    pub(super) fn due(&self, now_patience: u64, now_world: u64) -> bool {
        self.running
            && !self.duty.held
            && !self.duty.left
            && (self.wake.is_some_and(|w| w <= now_patience)
                || self.duty.ends.due(now_patience, now_world))
    }

    /// The store changed: what waited on it is tried again.
    pub(super) fn read_again(&mut self) {
        self.duty.held = false;
        for a in self.adds.values_mut() {
            a.waited = false;
        }
    }

    /// The room's roster has other heads: whoever the old ones did not seat is
    /// tried again at once.
    pub(super) fn heads_changed(&mut self, now: u64) {
        self.read_again();
        self.duty.told_left_out.clear();
        if !self.adds.is_empty() {
            self.wake = Some(now);
        }
    }

    /// The roster removed `member`. The media side hears of it at once.
    pub(super) fn note_removed(&mut self, member: &str, now: u64) {
        self.duty.removals.insert(member.to_owned());
        self.duty.removal.get_or_insert(Window {
            due: now,
            deferred: false,
        });
        self.adds.retain(|_, a| a.member != member);
        self.wake = Some(now);
        self.tell_removal(member);
    }

    fn tell_removal(&self, member: &str) {
        self.view.send_if_modified(|v| {
            v.leaves.iter().any(|l| &*l.member == member) && v.removing.insert(Arc::from(member))
        });
    }
}

impl RoomRt {
    /// Change the room's duty fields with those of the call `id`.
    fn swap_duty(&mut self, id: &CallId) {
        let Some(c) = self.calls.get_mut(id) else {
            return;
        };
        let d = &mut c.duty;
        std::mem::swap(&mut self.held, &mut d.held);
        std::mem::swap(&mut self.told_waits, &mut d.told_waits);
        std::mem::swap(&mut self.told_left_out, &mut d.told_left_out);
        std::mem::swap(&mut self.ends, &mut d.ends);
        std::mem::swap(&mut self.removal, &mut d.removal);
        std::mem::swap(&mut self.removals, &mut d.removals);
        std::mem::swap(&mut self.joins, &mut d.joins);
        std::mem::swap(&mut self.readds, &mut d.readds);
        std::mem::swap(&mut self.left, &mut d.left);
    }

    /// Put the call `id`'s duties in the room's fields.
    fn drive(&mut self, id: CallId) {
        self.undrive();
        self.swap_duty(&id);
        self.driving = Some(id);
    }

    /// Put the chat group's duties back. Nothing to do where they are in
    /// place, so a round that was dropped half way is put right by the next.
    pub(super) fn undrive(&mut self) {
        if let Some(id) = self.driving.take() {
            self.swap_duty(&id);
        }
    }

    /// Say whether this device has left the group of `call` (`None`: the
    /// chat group), wherever its duties are now.
    pub(super) fn set_left(&mut self, call: Option<&CallId>, left: bool) {
        if self.driving.as_ref() == call {
            self.left = left;
        } else if let Some(c) = call.and_then(|c| self.calls.get_mut(c)) {
            c.duty.left = left;
        }
    }
}

fn call_key(room: &str, call: &CallId) -> Vec<u8> {
    ends::room_key(room, &hex::encode(call.0))
}

impl MlsWire {
    // ---- the host's and the call's verbs -----------------------------------

    /// Found the group of the call `call` in `room` with this device as its
    /// first leaf: for whoever made the call id, and nobody else. A group this
    /// device holds already (the app restarted) is gone on with.
    ///
    /// # Errors
    /// No seat; the own leaf; the group.
    pub async fn start_call_group(
        &self,
        room: &str,
        call: CallId,
        now_world: u64,
    ) -> Result<watch::Receiver<CallGroupView>, MlsWireError> {
        let mut rt = self.rt.lock().await;
        let gref = GroupRef::Call {
            room: room.to_owned(),
            call,
        };
        if self.groups.open_existing(&gref).await?.is_none() {
            let leaf = self.leaf_in_term(&mut rt, room, now_world).await?;
            let g = self.open_primed(&gref, &leaf).await?;
            g.set_standing(Arc::clone(&self.standing) as _).await;
            self.bump(MLS_CALL_GROUP_STARTED);
        }
        self.run_call(&mut rt, room, call, now_world).await
    }

    /// This device takes part in the call `call` of `room`: the group it holds
    /// is gone on with, and where it holds none it waits for a Welcome.
    ///
    /// # Errors
    /// No seat; the sealed state.
    pub async fn enter_call(
        &self,
        room: &str,
        call: CallId,
        now_world: u64,
    ) -> Result<watch::Receiver<CallGroupView>, MlsWireError> {
        let mut rt = self.rt.lock().await;
        // A Welcome read while the call was not entered was nobody's here.
        rt.welcomes_seen.clear();
        self.run_call(&mut rt, room, call, now_world).await
    }

    async fn run_call(
        &self,
        rt: &mut Rt,
        room: &str,
        call: CallId,
        now_world: u64,
    ) -> Result<watch::Receiver<CallGroupView>, MlsWireError> {
        let gref = GroupRef::Call {
            room: room.to_owned(),
            call,
        };
        let group = self.groups.open_existing(&gref).await?;
        // What was said in it before is of another stay.
        self.reaches().remove(&(room.to_owned(), call));
        let r = rt
            .rooms
            .get_mut(room)
            .filter(|r| r.seat.is_some())
            .ok_or(MlsWireError::NoSeat)?;
        r.undrive();
        self.kv
            .put(NS_CALL, &call_key(room, &call), &now_world.to_be_bytes())
            .await
            .map_err(|e| MlsWireError::State(e.to_string()))?;
        self.kv
            .put(NS_LAST_CALL, room.as_bytes(), &now_world.to_be_bytes())
            .await
            .map_err(|e| MlsWireError::State(e.to_string()))?;
        r.last_call = Some(now_world);
        r.pool_full = None;
        let c = r.calls.entry(call).or_default();
        c.running = true;
        c.used = now_world;
        // The seats are checked again: the roster may have moved meanwhile.
        c.checked = None;
        let view = c.view.subscribe();
        if let Some(g) = group {
            g.set_standing(Arc::clone(&self.standing) as _).await;
            self.tell_view(rt, &g).await?;
        }
        self.forget_idle_calls(rt, room, now_world).await;
        Ok(view)
    }

    /// This device is no longer in the call. Its leaf stays and no Commit is
    /// made, so it can come back ([`Self::enter_call`]).
    pub async fn leave_call(&self, room: &str, call: &CallId) {
        let mut rt = self.rt.lock().await;
        self.reaches().remove(&(room.to_owned(), *call));
        if let Some(r) = rt.rooms.get_mut(room) {
            r.undrive();
            if let Some(c) = r.calls.get_mut(call) {
                c.running = false;
                c.adds.clear();
                c.reach = None;
                // A key this device does not use is not kept.
                c.view.send_modify(|v| {
                    v.seeds.clear();
                    v.making = false;
                });
            }
        }
    }

    /// The call ended for good: its group and its keys are dropped.
    pub async fn forget_call(&self, room: &str, call: &CallId) {
        let mut rt = self.rt.lock().await;
        self.reaches().remove(&(room.to_owned(), *call));
        self.drop_call(&mut rt, room, *call).await;
    }

    /// `device`, a device of `member`, asks to be let into the call: it is added
    /// from its member's room KeyPackages by whichever reachable member's turn it
    /// is. `member` is who its vouch is made by, as the host's roster names it (a
    /// private room: the voice); the package is refused where its signer does not
    /// speak for that member. Asking for a
    /// device already in the group, or already asked for, does nothing.
    ///
    /// # Errors
    /// This device does not run the call; the store.
    pub async fn call_add(
        &self,
        room: &str,
        call: &CallId,
        member: &str,
        device: &str,
        now: u64,
    ) -> Result<(), MlsWireError> {
        let mut rt = self.rt.lock().await;
        let running = |rt: &Rt| {
            rt.rooms
                .get(room)
                .and_then(|r| r.calls.get(call))
                .is_some_and(|c| c.running)
        };
        if !running(&rt) {
            return Err(MlsWireError::State("the call is not run here".into()));
        }
        if rt.rooms[room].calls[call].adds.contains_key(device) {
            return Ok(());
        }
        let seated = matches!(
            self.store.mls_device_seated(room, device).await?,
            MlsRead::Answer(true)
        );
        let Some(r) = rt.rooms.get_mut(room) else {
            return Ok(());
        };
        r.undrive();
        let Some(c) = r.calls.get_mut(call) else {
            return Ok(());
        };
        if !seated || c.duty.removals.contains(member) {
            self.bump(MLS_CALL_ADD_REFUSED);
            return Ok(());
        }
        if c.view.borrow().leaves.iter().any(|l| &*l.device == device) {
            return Ok(());
        }
        c.adds.insert(
            device.to_owned(),
            CallAdd {
                member: member.to_owned(),
                since: now,
                waited: false,
                told: false,
            },
        );
        c.wake = Some(now);
        Ok(())
    }

    /// The devices this one can reach in the call now: the order of committing
    /// passes over the rest.
    pub async fn call_reach(&self, room: &str, call: &CallId, reach: CallReach, now: u64) {
        // At once, for a round that is under way and holds the runtime.
        {
            let mut all = self.reaches();
            let last = all.entry((room.to_owned(), *call)).or_default();
            if last.at > reach.at {
                return;
            }
            last.clone_from(&reach);
        }
        let mut rt = self.rt.lock().await;
        if let Some(c) = rt.rooms.get_mut(room).and_then(|r| r.calls.get_mut(call)) {
            if c.reach.as_ref().is_none_or(|last| last.at <= reach.at) {
                c.reach = Some(reach);
            }
            c.wake = Some(now);
        }
    }

    fn reaches(&self) -> std::sync::MutexGuard<'_, HashMap<(String, CallId), CallReach>> {
        self.reaches.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) fn call_says_making(rt: &mut Rt, room: &str, call: &CallId) {
        if let Some(c) = Self::call_rt(rt, room, call) {
            c.say_making(true);
        }
    }

    /// Whether the Commit this device has begun is another's to make, by what the
    /// members say now ([`gives_way`]). One that was waited for long enough holds
    /// up nobody.
    pub(super) fn call_gives_way(
        &self,
        rt: &Rt,
        room: &str,
        call: &CallId,
        leaves: &[LeafWho],
        epoch: u64,
        now: u64,
    ) -> bool {
        let Some((r, c)) = rt
            .rooms
            .get(room)
            .and_then(|r| r.calls.get(call).map(|c| (r, c)))
        else {
            return false;
        };
        if c.waited_out(epoch, now) {
            return false;
        }
        let going = going(leaves, &r.removals);
        let me = seat_device(rt, room);
        let way = self
            .reaches()
            .get(&(room.to_owned(), *call))
            .is_some_and(|reach| gives_way(leaves, &going, reach, me.as_deref(), epoch));
        if way {
            self.bump(MLS_CALL_GAVE_WAY);
            tracing::debug!(epoch, "call: a Commit that was begun is left to another");
        }
        way
    }

    /// Whether this node holds a KeyPackage of `member`'s `device` for `room`: without one
    /// nobody here can let it into a call. `None` where the store cannot say yet.
    /// A device that runs a version with calls puts its packages as soon as its
    /// host seats it in the room, and one is always left to use.
    pub async fn can_be_let_in(&self, room: &str, member: &str, device: &str) -> Option<bool> {
        let mut rt = self.rt.lock().await;
        let state = self.room_state(&mut rt, room).await;
        match self
            .store
            .mls_unspent_key_packages(room, member, MlsTrees::Stated(&state))
            .await
        {
            Ok(MlsRead::Answer(v)) => Some(v.iter().any(|k| k.device == device)),
            _ => None,
        }
    }

    // ---- kept calls --------------------------------------------------------

    /// What a restart knows of `room`'s calls: none runs until its host enters
    /// it again.
    pub(super) async fn load_calls(
        &self,
        rt: &mut Rt,
        room: &str,
        now_world: u64,
    ) -> Result<(), MlsWireError> {
        let kept = self
            .kv
            .list(NS_CALL, &ends::room_key(room, ""))
            .await
            .map_err(|e| MlsWireError::State(e.to_string()))?;
        let last = self
            .kv
            .get(NS_LAST_CALL, room.as_bytes())
            .await
            .map_err(|e| MlsWireError::State(e.to_string()))?
            .and_then(|v| <[u8; 8]>::try_from(v.as_slice()).ok())
            .map(u64::from_be_bytes);
        if let Some(r) = rt.rooms.get_mut(room) {
            r.last_call = r.last_call.max(last);
            for (k, v) in kept {
                let id = hex::decode(&k[room.len() + 1..])
                    .ok()
                    .and_then(|b| <[u8; 32]>::try_from(b).ok());
                let used = <[u8; 8]>::try_from(v.as_slice()).map_or(0, u64::from_be_bytes);
                if let Some(id) = id {
                    r.calls.entry(CallId(id)).or_insert_with(|| CallRt {
                        used,
                        ..CallRt::default()
                    });
                }
            }
        }
        self.forget_idle_calls(rt, room, now_world).await;
        Ok(())
    }

    /// Drop the groups of calls this device left long ago, and the oldest past
    /// the bound.
    async fn forget_idle_calls(&self, rt: &mut Rt, room: &str, now_world: u64) {
        let Some(r) = rt.rooms.get(room) else {
            return;
        };
        let mut idle: Vec<(u64, CallId)> = r
            .calls
            .iter()
            .filter(|(_, c)| !c.running)
            .map(|(id, c)| (c.used, *id))
            .collect();
        idle.sort_by(|a, b| b.cmp(a));
        for (n, (used, id)) in idle.into_iter().enumerate() {
            if n >= MLS_CALLS_IDLE_MAX || now_world.saturating_sub(used) > MLS_CALL_IDLE_MS {
                self.drop_call(rt, room, id).await;
            }
        }
    }

    async fn drop_call(&self, rt: &mut Rt, room: &str, call: CallId) {
        let gref = GroupRef::Call {
            room: room.to_owned(),
            call,
        };
        let Ok(slot) = gref.slot() else { return };
        if let Some(r) = rt.rooms.get_mut(room) {
            r.undrive();
            r.calls.remove(&call);
        }
        rt.seen.remove(&slot);
        self.groups.evict(&gref).await;
        let mut lost = self.groups.store().forget_room(&slot).await.is_err();
        for ns in [NS_JOIN_OWED, NS_START, NS_FORK_TOLD] {
            lost |= self.kv.delete(ns, slot.as_bytes()).await.is_err();
        }
        match self.kv.list(NS_INTENT, slot.as_bytes()).await {
            Ok(owed) => {
                for (k, _) in owed {
                    lost |= self.kv.delete(NS_INTENT, &k).await.is_err();
                }
            }
            Err(_) => lost = true,
        }
        // The record goes last: a drop that failed is made again after a
        // restart.
        if lost
            || self
                .kv
                .delete(NS_CALL, &call_key(room, &call))
                .await
                .is_err()
        {
            self.bump(MLS_WIRE_STORE_UNAVAILABLE);
        }
        self.bump(MLS_CALL_GROUP_FORGOTTEN);
    }

    /// The call groups of `room` this node holds, run or kept.
    pub(super) async fn call_groups(&self, rt: &Rt, room: &str) -> Vec<RoomGroup> {
        let mut out = Vec::new();
        for call in rt.rooms.get(room).into_iter().flat_map(|r| r.calls.keys()) {
            let gref = GroupRef::Call {
                room: room.to_owned(),
                call: *call,
            };
            if let Ok(Some(g)) = self.groups.open_existing(&gref).await {
                out.push(g);
            }
        }
        out
    }

    /// The groups a Welcome is read for: each room's chat group and the calls
    /// this device is in.
    pub(super) fn welcome_targets(rt: &Rt, rooms: &[String]) -> Vec<GroupRef> {
        let mut out = Vec::new();
        for room in rooms {
            out.push(GroupRef::Chat { room: room.clone() });
            let calls = rt.rooms.get(room).into_iter().flat_map(|r| r.calls.iter());
            out.extend(
                calls
                    .filter(|(_, c)| c.running)
                    .map(|(call, _)| GroupRef::Call {
                        room: room.clone(),
                        call: *call,
                    }),
            );
        }
        out
    }

    /// The own leaf, for a group founded or joined now. Where the device holds a
    /// chat group that group's renewal keeps it in term; where it holds none,
    /// a leaf past half its term is replaced here.
    pub(super) async fn leaf_in_term(
        &self,
        rt: &mut Rt,
        room: &str,
        now_world: u64,
    ) -> Result<SeatLeaf, MlsWireError> {
        let leaf = self.ensure_leaf(rt, room, now_world).await?;
        let chat = GroupRef::Chat {
            room: room.to_owned(),
        };
        if now_world < leaf.half() || self.groups.open_existing(&chat).await?.is_some() {
            return Ok(leaf);
        }
        if let Some(r) = rt.rooms.get_mut(room) {
            r.leaf = None;
        }
        match self.ensure_leaf(rt, room, now_world).await {
            Ok(l) => Ok(l),
            Err(e) => {
                if let Some(r) = rt.rooms.get_mut(room) {
                    r.leaf = Some(leaf);
                }
                Err(e)
            }
        }
    }

    /// Keep the leaf and the KeyPackages of a room with no chat group, so a call
    /// can let this device in. A node may be seated in many rooms: a pool found
    /// full is not read again before something used or ended a package of it, and
    /// of the others [`MLS_POOL_ROOMS_PER_S`] have their turn each second. A room
    /// whose call runs waits for no turn.
    pub(super) async fn pool_in_turn(
        &self,
        rt: &mut Rt,
        room: &str,
        now: u64,
        now_world: u64,
        reads: bool,
    ) -> Result<(), MlsWireError> {
        let Some(r) = rt.rooms.get_mut(room) else {
            return Ok(());
        };
        let lately = r
            .last_call
            .is_some_and(|at| now_world.saturating_sub(at) < MLS_POOL_FULL_FOR_MS);
        let target = if lately {
            self.cfg.kp_pool_target
        } else {
            self.cfg.kp_pool_target.min(MLS_POOL_IDLE)
        };
        let leaf = r.leaf.as_ref().filter(|l| now_world < l.half());
        // A pool that is to hold fewer now keeps what it has until it is used.
        if let (Some((vouch, held)), Some(l)) = (r.pool_full, leaf) {
            if vouch == l.vouch_row && held >= target {
                r.pool_due = None;
                return Ok(());
            }
        }
        let busy = r.calls.values().any(|c| c.running);
        if !busy {
            if !reads && r.pool_due.is_some_and(|at| at > now) {
                return Ok(());
            }
            let (since, n) = &mut rt.pool_turns;
            if now.saturating_sub(*since) >= 1_000 {
                (*since, *n) = (now, 0);
            }
            let next = since.saturating_add(1_000);
            if *n >= MLS_POOL_ROOMS_PER_S {
                if let Some(r) = rt.rooms.get_mut(room) {
                    r.pool_due = Some(next);
                }
                return Ok(());
            }
            *n += 1;
        }
        let filled = match self.leaf_in_term(rt, room, now_world).await {
            Ok(l) => self
                .fill_pool(rt, room, target, now_world)
                .await
                .map(|full| full.then_some((l.vouch_row, target))),
            Err(e) => Err(e),
        };
        if let Some(r) = rt.rooms.get_mut(room) {
            r.pool_full = *filled.as_ref().unwrap_or(&None);
            // What the store could not say ends with a store change.
            r.pool_due = filled
                .is_err()
                .then(|| now.saturating_add(MLS_POOL_RETRY_MS));
        }
        filled.map(|_| ())
    }

    // ---- the round ---------------------------------------------------------

    /// Drive every call of `room` this device is in. One call's error ends its
    /// own round only.
    pub(super) async fn calls_tick(
        &self,
        rt: &mut Rt,
        room: &str,
        now: u64,
        now_world: u64,
        reads: bool,
    ) {
        let due: Vec<CallId> = rt
            .rooms
            .get(room)
            .into_iter()
            .flat_map(|r| r.calls.iter())
            .filter(|(_, c)| c.running && (reads || c.due(now, now_world)))
            .map(|(id, _)| *id)
            .collect();
        for call in due {
            if let Some(r) = rt.rooms.get_mut(room) {
                r.drive(call);
            }
            let done = self.call_tick(rt, room, call, now, now_world, reads).await;
            if let Some(r) = rt.rooms.get_mut(room) {
                r.undrive();
            }
            if let Err(e) = done {
                self.bump(MLS_ROOM_ROUND_FAILED);
                tracing::debug!(
                    token = MLS_ROOM_ROUND_FAILED,
                    error = %e,
                    "a call group's round did not finish; run again next round"
                );
            }
        }
    }

    async fn call_tick(
        &self,
        rt: &mut Rt,
        room: &str,
        call: CallId,
        now: u64,
        now_world: u64,
        reads: bool,
    ) -> Result<(), MlsWireError> {
        let gref = GroupRef::Call {
            room: room.to_owned(),
            call,
        };
        let Some(g) = self.groups.open_existing(&gref).await? else {
            // No Welcome yet. There is nothing to time here.
            if let Some(c) = Self::call_rt(rt, room, &call) {
                c.wake = None;
            }
            return Ok(());
        };
        let done = self.drive_call(rt, &g, &call, now, now_world, reads).await;
        // What the media side reads is told whatever the round came to.
        let told = self.tell_view(rt, &g).await;
        if told.is_err() {
            if let Some(c) = Self::call_rt(rt, room, &call) {
                c.say_making(false);
            }
        }
        told.and(done)
    }

    async fn drive_call(
        &self,
        rt: &mut Rt,
        g: &RoomGroup,
        call: &CallId,
        now: u64,
        now_world: u64,
        reads: bool,
    ) -> Result<(), MlsWireError> {
        let room = g.room_id().to_owned();
        let left = |rt: &Rt| rt.rooms.get(&room).is_some_and(|r| r.left);
        if left(rt) {
            return Ok(());
        }
        self.place_join_row(rt, &room, g, now_world).await;
        g.set_standing(Arc::clone(&self.standing) as _).await;
        if reads {
            let rows = self.ingest_commits(rt, g).await?;
            self.check_foreign_line(rt, g, &rows).await?;
        }
        if !g.is_active().await {
            return self
                .out_of_the_tree(rt, g.group_ref().clone(), now_world)
                .await;
        }
        if reads {
            self.settle_forks(rt, g, now_world).await?;
            if left(rt) {
                return Ok(());
            }
            self.tell_moved_on(rt, g).await;
        }
        let head = g.head_row().await;
        let mut heads = g.fork_tips().await;
        if !heads.is_empty() {
            heads.extend(head);
            heads.sort_unstable();
        }
        let devices: BTreeSet<String> = g.leaves().await.into_iter().map(|l| l.device).collect();
        if let Some(c) = Self::call_rt(rt, &room, call) {
            if c.head != head {
                c.head = head;
                c.moved = Some(now);
            }
            if !c.devices.is_subset(&devices) {
                c.removed = Some(now);
            }
            c.devices = devices;
            c.see_fork(heads, now);
        }
        self.check_seats(rt, g, call, now).await;
        if g.sends_held().await.is_none() && !self.owes_join_row(g).await {
            if reads {
                self.replay(rt, g, now_world).await;
            }
            let asking = rt.rooms.get(&room).is_some_and(|r| r.ask.is_some());
            if !asking {
                self.commit_call(rt, g, call, now, now_world).await?;
                self.ends_if_due(rt, g, now, now_world, reads).await?;
            }
        }
        self.read_standing(rt, g, call, now, reads).await;
        Ok(())
    }

    fn call_rt<'a>(rt: &'a mut Rt, room: &str, call: &CallId) -> Option<&'a mut CallRt> {
        rt.rooms.get_mut(room).and_then(|r| r.calls.get_mut(call))
    }

    /// Check that each leaf's device is seated in the room, whenever the tree or
    /// the roster's heads changed: a removal the host told of while the call was
    /// not run, or one that a fork's other branch had not made, is owed here.
    ///
    /// A device whose member still holds its seat through another is left to the
    /// end of its vouch.
    async fn check_seats(&self, rt: &mut Rt, g: &RoomGroup, call: &CallId, now: u64) {
        let room = g.room_id().to_owned();
        let at = {
            let Some(r) = rt.rooms.get(&room) else { return };
            (
                g.head_row().await,
                r.roster.as_ref().map(|(h, _)| h.clone()),
            )
        };
        if Self::call_rt(rt, &room, call).is_none_or(|c| c.checked.as_ref() == Some(&at)) {
            return;
        }
        let me = rt
            .rooms
            .get(&room)
            .and_then(|r| r.seat.as_ref())
            .map(|s| s.signer.pen().iss);
        let mut seated: BTreeMap<String, bool> = BTreeMap::new();
        for l in g.leaves().await {
            match self.store.mls_device_seated(&room, &l.device).await {
                Ok(MlsRead::Answer(is)) => *seated.entry(l.member).or_default() |= is,
                // Not known now: asked again on the next round.
                Ok(MlsRead::Waits(_)) => return,
                Err(_) => {
                    self.bump(MLS_WIRE_STORE_UNAVAILABLE);
                    return;
                }
            }
        }
        let Some(r) = rt.rooms.get_mut(&room) else {
            return;
        };
        for (member, _) in seated.into_iter().filter(|(_, is)| !is) {
            if Some(&member) == me.as_ref() {
                continue;
            }
            r.removals.insert(member);
            r.removal.get_or_insert(Window {
                due: now,
                deferred: false,
            });
        }
        if let Some(c) = r.calls.get_mut(call) {
            c.checked = Some(at);
        }
    }

    /// How long this device holds back with a Commit of the call that no roster
    /// change asks for, and until when it waits for one it heard of.
    pub(super) async fn call_wait(rt: &Rt, g: &RoomGroup, room: &str, call: &CallId) -> (u64, u64) {
        let leaves = g.leaves().await;
        let me = seat_device(rt, room);
        let Some((r, c)) = rt
            .rooms
            .get(room)
            .and_then(|r| r.calls.get(call).map(|c| (r, c)))
        else {
            return (u64::MAX, 0);
        };
        let at = Place::of(&leaves, &r.removals, c.reach.as_ref(), me.as_deref(), None);
        (at.wait(c.forks), c.heard_until())
    }

    /// Make the one Commit the call's group is owed, where it is this device's
    /// turn: the removals, every device asked for, and where there is nothing
    /// else, the Commit that decides a fork.
    ///
    /// A call is gated: a removal ends the epoch and every stream of the call
    /// moves to the next one, which the removed member never holds. Whether a
    /// public community's stream, which anybody may hear, moves on a removal too
    /// is asked in CIRISConstitution#280; such a stream is no call and does not
    /// come this way.
    #[allow(clippy::too_many_lines)] // one decision, read top to bottom
    async fn commit_call(
        &self,
        rt: &mut Rt,
        g: &RoomGroup,
        call: &CallId,
        now: u64,
        now_world: u64,
    ) -> Result<(), MlsWireError> {
        let room = g.room_id().to_owned();
        let leaves = g.leaves().await;
        let epoch = g.epoch().await;
        let me = seat_device(rt, &room);
        let mut realised = 0usize;
        let owed = {
            let Some(r) = rt.rooms.get_mut(&room) else {
                return Ok(());
            };
            let was = r.removals.len();
            r.removals.retain(|m| leaves.iter().any(|l| l.member == *m));
            realised += was - r.removals.len();
            if r.removals.is_empty() {
                r.removal = None;
            }
            let held = r.removal.map(|w| w.due);
            let Some(c) = r.calls.get_mut(call) else {
                return Ok(());
            };
            let place = |first| {
                let reach = c.reach.as_ref();
                Place::of(&leaves, &r.removals, reach, me.as_deref(), first)
            };
            let joining = place(None);
            // The proposer of the roster head has a removal first.
            let removing = place(r.roster.as_ref().map(|(_, p)| p.as_str()));
            let up = c.moved_up(joining, removing, now);
            c.note_heard(epoch, &going(&leaves, &r.removals), now);
            // T after the last Commit that realised a removal, however many are
            // held by then.
            let spaced = c
                .removed
                .map_or(0, |at| at.saturating_add(self.cfg.call_spacing_ms));
            let removal = held.map(|at| {
                at.max(spaced)
                    .max(up)
                    .saturating_add(removing.wait(c.forks))
            });
            c.adds.retain(|d, _| !leaves.iter().any(|l| l.device == *d));
            let join = c.adds.values().filter(|a| !a.waited).map(|a| a.since).min();
            // A join waits for the spacing: the epoch in use is good meanwhile.
            let floor = c
                .moved
                .map_or(0, |m| m.saturating_add(self.cfg.call_spacing_ms));
            let join = join.map(|at| at.max(floor).max(up).saturating_add(joining.wait(c.forks)));
            // An open fork gives nobody a key, so whoever made its lowest head
            // decides it at once. The others wait for that Commit to arrive.
            let fork = c.fork.as_ref().map(|f| {
                if f.heads.first() == c.mine.as_ref() {
                    f.since
                } else {
                    let apart = hold_back(1, c.forks.saturating_sub(1));
                    let turn = MLS_CALL_HOLD_BACK_MS.saturating_mul(joining.behind);
                    f.since
                        .saturating_add(f.patience(apart))
                        .max(up)
                        .saturating_add(turn)
                }
            });
            // A Commit that is on its way comes first, whatever this one is for.
            let due = [removal, join, fork].into_iter().flatten().min();
            c.wake = due.map(|at| at.max(c.heard_until()));
            c.wake
        };
        for _ in 0..realised {
            self.bump(MLS_CALL_REMOVAL_REALISED);
        }
        if owed.is_none_or(|at| now < at) || rt.rooms.get(&room).is_some_and(|r| r.held) {
            return Ok(());
        }
        if !self.knows_roster(rt, &room) || !g.head_placed().await {
            // Both end with a store change or a host verb.
            Self::sleep_call(rt, &room, call);
            return Ok(());
        }
        // Making it takes seconds on a busy node: the others hear of it now, not
        // when it is made.
        Self::call_says_making(rt, &room, call);
        let began = std::time::Instant::now();
        let adds = self.pick_call_adds(rt, g, call).await;
        let picked_ms = began.elapsed().as_millis();
        let mut added: Vec<String> = adds.iter().map(|a| a.k.device.clone()).collect();
        let Some(plan) = self.plan_commit(rt, g, adds, true, now, now_world).await? else {
            return Ok(());
        };
        let planned_ms = began.elapsed().as_millis();
        // No head seats these beside the rest: only a roster change helps.
        added.retain(|d| !plan.left_out.contains(d));
        if let Some(c) = Self::call_rt(rt, &room, call) {
            for d in &plan.left_out {
                if let Some(a) = c.adds.get_mut(d) {
                    a.waited = true;
                }
            }
        }
        let members: Vec<String> = rt
            .rooms
            .get(&room)
            .map(|r| r.removals.iter().cloned().collect())
            .unwrap_or_default();
        let forked = !g.fork_heads().await.is_empty();
        // A Commit made for anything else decides the fork too: it names both
        // branches. With nothing else to make, an Update of the own leaf does.
        let renew = if forked && members.is_empty() && plan.is_empty() {
            rt.rooms.get(&room).and_then(|r| r.leaf.clone())
        } else {
            None
        };
        let removing = members.len();
        if self.call_gives_way(rt, &room, call, &leaves, epoch, now) {
            return Ok(());
        }
        let made = self
            .commit_planned(rt, g, Want { members, renew }, plan, now_world)
            .await?;
        tracing::debug!(
            call = %hex::encode(&call.0[..6]),
            epoch,
            made,
            adds = added.len(),
            removals = removing,
            forked,
            picked_ms,
            planned_ms,
            made_ms = began.elapsed().as_millis(),
            "call: a Commit, and how long it took"
        );
        if !made {
            if removing == 0 && added.is_empty() && !forked {
                Self::sleep_call(rt, &room, call);
            }
            return Ok(());
        }
        if forked {
            self.bump(MLS_CALL_FORK_DECIDED);
        }
        for _ in 0..removing {
            self.bump(MLS_REMOVAL_COALESCED);
            self.bump(MLS_CALL_REMOVAL_REALISED);
        }
        let Some(r) = rt.rooms.get_mut(&room) else {
            return Ok(());
        };
        r.removals.clear();
        r.removal = None;
        if let Some(c) = r.calls.get_mut(call) {
            c.adds.retain(|d, _| !added.contains(d));
            c.moved = Some(now);
            c.head = g.head_row().await;
            c.mine = c.head;
            if removing > 0 {
                c.removed = Some(now);
            }
            c.devices = g.leaves().await.into_iter().map(|l| l.device).collect();
            c.wake = c.adds.values().any(|a| !a.waited).then_some(now);
        }
        Ok(())
    }

    /// Nothing more to time for the call before the store or the host changes
    /// something.
    fn sleep_call(rt: &mut Rt, room: &str, call: &CallId) {
        if let Some(c) = Self::call_rt(rt, room, call) {
            c.wake = None;
        }
    }

    /// A KeyPackage for each device asked for, with both checks at use. A device
    /// with none to use now waits for the store.
    async fn pick_call_adds(&self, rt: &mut Rt, g: &RoomGroup, call: &CallId) -> Vec<Added> {
        let room = g.room_id().to_owned();
        let asked: Vec<(String, String)> = Self::call_rt(rt, &room, call)
            .map(|c| {
                c.adds
                    .iter()
                    .filter(|(_, a)| !a.waited)
                    .map(|(d, a)| (d.clone(), a.member.clone()))
                    .collect()
            })
            .unwrap_or_default();
        let mut out = Vec::with_capacity(asked.len());
        for (device, member) in asked {
            let pick = self.pick_package(rt, g, &member, Some(&device)).await;
            let none = matches!(pick, Pick::NoneUsable);
            if let Pick::Use(used) = pick {
                let (k, kp, key) = *used;
                out.push(Added { member, k, kp, key });
                continue;
            }
            let Some(a) = Self::call_rt(rt, &room, call).and_then(|c| c.adds.get_mut(&device))
            else {
                continue;
            };
            a.waited = true;
            if none && !std::mem::replace(&mut a.told, true) {
                self.bump(MLS_ADD_NO_USABLE_KEY_PACKAGE);
                rt.events.push(MlsOut::KeyPackagesWanted {
                    room: room.clone(),
                    member,
                });
            }
        }
        out
    }

    /// Read whether the group's head stands, where it moved or the store did,
    /// and keep whether a removal is owed at it. With siblings held the answer
    /// is the fork reading's ([`Self::settle_forks`]), which leaves both
    /// branches waiting until one is decided for.
    async fn read_standing(
        &self,
        rt: &mut Rt,
        g: &RoomGroup,
        call: &CallId,
        now: u64,
        reads: bool,
    ) {
        let Some(head) = g.head_row().await else {
            return;
        };
        let room = g.room_id().to_owned();
        let owed = rt
            .rooms
            .get(&room)
            .is_some_and(|r| !r.removals.is_empty() || r.ends.owes());
        self.standing.note_removal(&head, owed);
        let moved = Self::call_rt(rt, &room, call).is_some_and(|c| c.moved == Some(now));
        let retry = Self::call_rt(rt, &room, call)
            .is_some_and(|c| c.standing_retry.is_some_and(|at| at <= now));
        if !(reads || moved || retry) || !g.fork_heads().await.is_empty() {
            return;
        }
        let mut state = self.room_state(rt, &room).await;
        // A decided fork's other line is in the head's past: its trees stay
        // stated, as the fork reading stated them.
        if let Some(seen) = rt.seen.get(g.slot()) {
            for (r, m) in &seen.line_trees {
                state.trees.entry(RowId(*r)).or_insert_with(|| m.clone());
            }
            state.vouches.extend(seen.line_vouches.iter().copied());
        }
        if self
            .standing
            .refresh_branch(
                self.store.as_ref(),
                g.group_ref(),
                &head,
                MlsTrees::Stated(&state),
            )
            .await
            .is_err()
        {
            self.bump(MLS_WIRE_STORE_UNAVAILABLE);
        }
        // A wait, or a store that could not answer, is asked again on the
        // call's clock: nothing in the store may change to ask it again.
        let waits = matches!(
            self.standing_of(g.group_ref(), &head),
            StandingAnswer::Waits(_)
        );
        if let Some(c) = Self::call_rt(rt, &room, call) {
            if waits {
                let at = now.saturating_add(MLS_CALL_STANDING_RETRY_MS);
                c.standing_retry = Some(at);
                c.wake = Some(c.wake.map_or(at, |w| w.min(at)));
            } else {
                c.standing_retry = None;
            }
        }
    }

    /// Tell the media side what the group is now, where that changed.
    async fn tell_view(&self, rt: &mut Rt, g: &RoomGroup) -> Result<(), MlsWireError> {
        let room = g.room_id().to_owned();
        let Some(call) = g.group_ref().call().copied() else {
            return Ok(());
        };
        let active = g.is_active().await;
        let behind = rt.seen.get(g.slot()).is_some_and(|s| s.stranded_told);
        let state = if g.stranded().await {
            CallGroupState::Stranded
        } else if active {
            CallGroupState::In
        } else {
            CallGroupState::Out
        };
        let epoch = g.epoch().await;
        let head = g.head_row().await;
        let leaves: Vec<GroupLeaf> = g
            .leaves()
            .await
            .into_iter()
            .map(|l| GroupLeaf {
                device: l.device.into(),
                member: l.member.into(),
            })
            .collect();
        let seed = if state == CallGroupState::In {
            g.standing_stream_seed().await?
        } else {
            None
        };
        let Some(r) = rt.rooms.get_mut(&room) else {
            return Ok(());
        };
        let driven = r.driving == Some(call);
        let owed = if driven {
            r.removals.clone()
        } else {
            r.calls
                .get(&call)
                .map(|c| c.duty.removals.clone())
                .unwrap_or_default()
        };
        let Some(c) = r.calls.get_mut(&call) else {
            return Ok(());
        };
        let removing: BTreeSet<Arc<str>> = leaves
            .iter()
            .filter(|l| owed.contains(&*l.member))
            .map(|l| Arc::clone(&l.member))
            .collect();
        // What the call's key set was and became (epochs only, never a key),
        // logged when it changes: the media side opens a frame only with a seed
        // of the epoch and commit it was sealed at (CIRISEdge#1180).
        let mut seeds_moved: Option<(Vec<u64>, Vec<u64>, bool)> = None;
        let unread = c.mine.is_some() && c.mine == head;
        c.view.send_if_modified(|v| {
            let before: Vec<u64> = v.seeds.iter().map(|s| s.epoch).collect();
            // Until the key of the Commit this device made stands, it says that it
            // is making it: the epoch it names is the one before.
            let making = state == CallGroupState::In && seed.is_none() && unread;
            let mut news = v.state != state
                || v.making != making
                || v.behind != behind
                || v.epoch != epoch
                || *v.leaves != *leaves
                || v.removing != removing;
            v.state = state;
            v.making = making;
            v.behind = behind;
            v.epoch = epoch;
            v.leaves = leaves.into();
            v.removing = removing;
            // A branch that lost keeps no key: what is held for this epoch
            // number or a later one, and is not this branch's, goes.
            // Nor does a branch that no longer stands: a seed given while this
            // head stood alone goes once a sibling opens a fork, until the fork
            // is decided for it (CC 5.1: a media key only from a standing branch).
            let stands = seed.is_some();
            let kept = v.seeds.len();
            v.seeds
                .retain(|s| s.epoch < epoch || (stands && s.epoch == epoch && s.commit == head));
            news |= v.seeds.len() != kept;
            if state != CallGroupState::In {
                news |= !v.seeds.is_empty();
                v.seeds.clear();
            }
            if let Some((at, seed)) = seed.filter(|(at, _)| !v.seeds.iter().any(|s| s.epoch == *at))
            {
                v.seeds.insert(
                    0,
                    CallSeed {
                        epoch: at,
                        commit: head,
                        seed: Arc::new(Zeroizing::new(*seed.as_bytes())),
                    },
                );
                v.seeds.truncate(CALL_SEEDS);
                news = true;
            }
            let after: Vec<u64> = v.seeds.iter().map(|s| s.epoch).collect();
            if after != before {
                seeds_moved = Some((before, after, stands));
            }
            news
        });
        if let Some(moved) = seeds_moved {
            log_seeds_moved(&call, epoch, head, moved);
        }
        Ok(())
    }
}

/// The info line for a call whose key seeds changed (epochs only, never a key).
fn log_seeds_moved(
    call: &CallId,
    epoch: u64,
    head: Option<[u8; 32]>,
    (before, after, stands): (Vec<u64>, Vec<u64>, bool),
) {
    tracing::info!(
        call = %hex::encode(&call.0[..6]),
        epoch,
        head = %head.map(|h| hex::encode(&h[..6])).unwrap_or_default(),
        stands,
        seeds_before = ?before,
        seeds_after = ?after,
        "mls call: the call's key seeds changed"
    );
}
