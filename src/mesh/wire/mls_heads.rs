//! Which heads of the room's roster a Commit names (CC 5.1).
//!
//! Two changes of a roster made at once leave it two heads until a later change
//! names both. A Commit names every head, and stands only where the roster at them,
//! taken together, seats every member in its tree. The order is one for every
//! committer:
//!
//! 1. The heads that state the room's MLS group themselves, the highest
//!    generation first, then the smallest row id.
//! 2. The heads that only admit or remove a member, the smallest row id first.
//! 3. Two versions made at once that state different groups: no Commit is made
//!    until a version names both, as the store waits there too.
//!
//! The first goes under `refs.head`, the others under `refs.further_heads`. A
//! device the heads do not seat (one change admits its member, the other removes
//! it) is left out of the Commit, so that nobody else's place and no removal waits
//! for it. Whatever waits is told to the host by name ([`MlsOut::CommitWaits`]).

use super::*;
use crate::store_port::mls::{MlsHeadsDraft, MlsRosterHeads};

/// Devices a Commit left out, since the heads of the room's roster, taken
/// together, do not seat them. Counted once a device until the heads change.
pub const MLS_ADD_WAITS_ROSTER_HEADS: &str = "mls_add_waits_roster_heads";
/// Commits not made because the heads of the room's roster, taken together, do not
/// seat everybody in the group, counted once until they do.
pub const MLS_COMMIT_WAITS_ROSTER_HEADS: &str = "mls_commit_waits_roster_heads";
/// Commits not made because two versions of the room's roster made at once state
/// different MLS groups, counted once until a later version names both.
pub const MLS_COMMIT_WAITS_ROSTER_VERSIONS: &str = "mls_commit_waits_roster_versions";
/// Commits not made because the store could not read the heads of the room's
/// roster yet, counted once until it can.
pub const MLS_COMMIT_WAITS_ROSTER_READ: &str = "mls_commit_waits_roster_read";

/// Why a Commit waits for the room's roster ([`MlsOut::CommitWaits`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CommitWaitCause {
    /// Two changes of the roster made at once do not seat this device together: one
    /// admits its member, the other removes it. The rest go on.
    DeviceNotSeated {
        /// The member it is a device of.
        member: String,
        /// The device.
        device: String,
    },
    /// The same for members already in the group: no Commit is made at all.
    MembersNotSeated,
    /// Two versions made at once state different MLS groups: no Commit is made
    /// until a version names both.
    VersionsDiffer,
    /// The store does not hold, or has not concluded, a head it was told of or
    /// another row the Commit is to name.
    HeadsNotRead,
}

impl CommitWaitCause {
    /// The count it is told under.
    #[must_use]
    pub const fn token(&self) -> &'static str {
        match self {
            Self::DeviceNotSeated { .. } => MLS_ADD_WAITS_ROSTER_HEADS,
            Self::MembersNotSeated => MLS_COMMIT_WAITS_ROSTER_HEADS,
            Self::VersionsDiffer => MLS_COMMIT_WAITS_ROSTER_VERSIONS,
            Self::HeadsNotRead => MLS_COMMIT_WAITS_ROSTER_READ,
        }
    }
}

/// The heads a Commit of the group names, the one under `refs.head` first, where
/// they seat everybody in `staying`.
pub(super) fn name_heads(
    read: &MlsRosterHeads,
    staying: &BTreeSet<String>,
) -> Result<Vec<RowId>, CommitWaitCause> {
    let mut pairs = read.versions.iter().map(|v| (v.gen, v.suite));
    let first = pairs.next();
    if pairs.any(|p| Some(p) != first) {
        return Err(CommitWaitCause::VersionsDiffer);
    }
    if !staying.is_subset(&read.seats) {
        return Err(CommitWaitCause::MembersNotSeated);
    }
    let mut heads: Vec<_> = read.heads.iter().collect();
    heads.sort_by_key(|h| (std::cmp::Reverse(h.gen), h.row.0));
    Ok(heads.into_iter().map(|h| h.row).collect())
}

impl MlsWire {
    /// Name the heads of the planned Commit, and leave out the devices they do
    /// not seat. `extends` are the Commits it names, `voice` the row its signer's
    /// voice stands on. `owed`: a Commit is to be made for a reason the plan does not
    /// show; without one nothing waits, and nothing is told. `None`: no Commit this
    /// round.
    ///
    /// The heads are read over exactly the rows the Commit will name. A device left
    /// out takes its package with it, and a package can have in its past what seats
    /// another member, so the heads are read again without it until nobody more is
    /// left out.
    pub(super) async fn plan_heads(
        &self,
        rt: &mut Rt,
        g: &RoomGroup,
        extends: &[RowId],
        voice: Option<RowId>,
        plan: &mut Plan,
        owed: bool,
    ) -> Option<()> {
        let room = g.room_id().to_owned();
        let r = rt.rooms.get(&room)?;
        let heads = r.roster.as_ref()?.0.clone();
        if heads.len() == 1 {
            plan.heads = heads;
            return Some(());
        }
        let me = r.seat.as_ref()?.signer.pen().iss;
        let removals = r.removals.clone();
        let staying: BTreeSet<String> = g
            .leaves()
            .await
            .into_iter()
            .map(|l| l.member)
            .filter(|m| *m == me || !removals.contains(m))
            .collect();
        let group = g.group_ref().clone();
        let mut out: Vec<Added> = Vec::new();
        loop {
            let joining: BTreeSet<String> = plan.adds.iter().map(|a| a.member.clone()).collect();
            let members: Vec<String> = staying.union(&joining).cloned().collect();
            let mut past = extends.to_vec();
            past.extend(voice);
            past.extend(plan.adds.iter().map(|a| a.k.row));
            past.extend(&plan.follows);
            let ask = MlsHeadsDraft {
                heads: &heads,
                past: &past,
                members: &members,
            };
            let named = match self.store.mls_roster_heads(&room, ask).await {
                Ok(MlsRead::Answer(read)) => name_heads(&read, &staying).map(|h| (h, read.seats)),
                Ok(MlsRead::Waits(_)) => Err(CommitWaitCause::HeadsNotRead),
                Err(e) => {
                    tracing::debug!(error = %e, "the roster's heads were not read");
                    self.bump(MLS_WIRE_STORE_UNAVAILABLE);
                    Err(CommitWaitCause::HeadsNotRead)
                }
            };
            let (named, seats) = match named {
                Ok(n) => n,
                Err(cause) => {
                    let owed = owed
                        || !plan.adds.is_empty()
                        || !plan.follows.is_empty()
                        || !removals.is_empty();
                    if owed && self.hold_commits(rt, &room, cause.token()) {
                        rt.events.push(MlsOut::CommitWaits { group, cause });
                    }
                    return None;
                }
            };
            plan.heads = named;
            let (adds, unseated): (Vec<Added>, Vec<Added>) = std::mem::take(&mut plan.adds)
                .into_iter()
                .partition(|a| seats.contains(&a.member));
            plan.adds = adds;
            if unseated.is_empty() {
                break;
            }
            out.extend(unseated);
        }
        let r = rt.rooms.get_mut(&room)?;
        for token in [
            MLS_COMMIT_WAITS_ROSTER_HEADS,
            MLS_COMMIT_WAITS_ROSTER_VERSIONS,
            MLS_COMMIT_WAITS_ROSTER_READ,
        ] {
            r.told_waits.remove(token);
        }
        for Added { member, k, .. } in out {
            let device = k.device;
            plan.answers.remove(&device);
            plan.left_out.insert(device.clone());
            let r = rt.rooms.get_mut(&room)?;
            if r.told_left_out.insert(device.clone()) {
                let cause = CommitWaitCause::DeviceNotSeated { member, device };
                self.bump(cause.token());
                rt.events.push(MlsOut::CommitWaits {
                    group: group.clone(),
                    cause,
                });
            }
        }
        Some(())
    }
}

impl RoomRt {
    /// The room's roster has other heads than before: what waited on the old ones
    /// is tried again.
    pub(super) fn heads_changed(&mut self, now: u64) {
        self.held = false;
        self.told_left_out.clear();
        for j in self.joins.values_mut() {
            j.waited = false;
        }
        for c in self.calls.values_mut() {
            c.heads_changed(now);
        }
    }
}
