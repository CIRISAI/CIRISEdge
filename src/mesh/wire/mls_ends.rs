//! The end of a leaf's vouch (CC 5.1, "What a committer removes" and "Asking
//! to be added again"), both sides of it.
//!
//! *The committer.* Every Commit this node places is planned first
//! ([`MlsWire::plan_commit`]): the withdrawals it names, every leaf whose vouch
//! is at its end for it (read through the store's one reading,
//! [`StorePort::mls_draft_ends`], over the rows the Commit will name), and the
//! devices that asked and are added again from a fresh KeyPackage. Where
//! nothing else makes a Commit, the ends are committed on their own
//! ([`MlsWire::ends_if_due`]), the roster head's proposer first and every other
//! member one window later each.
//!
//! *The device.* A device whose leaf was removed while it holds its seat, whose
//! host asks, or which cannot follow its group's line, asks to be added again
//! ([`MlsWire::drive_ask`]): a fresh vouch, a fresh KeyPackage, then the
//! withdrawal of its earlier vouch. Each step is kept before the next, so a
//! restart goes on from where it stopped and signs no second withdrawal.

use super::*;

/// Commits held because the store could not yet read which vouches have ended
/// for them, counted once until it can.
pub const MLS_COMMIT_WAITS_ENDS: &str = "mls_commit_waits_ends";
/// Commits not made because this device's own vouch has ended: it signs none,
/// and asks to be added again or has left. Counted once until that changes.
pub const MLS_COMMIT_OWN_LEAF_ENDED: &str = "mls_commit_own_leaf_ended";
/// Leaves removed because their vouch had ended.
pub const MLS_ENDED_LEAF_REMOVED: &str = "mls_ended_leaf_removed";
/// Devices added again in the Commit that names their withdrawal, or in one
/// after it.
pub const MLS_ASK_ANSWERED: &str = "mls_ask_answered";
/// Asks whose device had no usable fresh KeyPackage for a whole window: its
/// leaf is removed and not added.
pub const MLS_ASK_NO_KEY_PACKAGE: &str = "mls_ask_no_key_package";
/// This device's own asks placed (its withdrawal row kept by the store).
pub const MLS_ASK_PLACED: &str = "mls_ask_placed";
/// Rounds in which this device wanted to ask and the store could not say
/// whether it holds its seat, counted once until it can.
pub const MLS_ASK_WAITS_SEAT: &str = "mls_ask_waits_seat";
/// Asks not made because the device's earlier withdrawal is unanswered (CC 5.1:
/// at most one), counted once until it is.
pub const MLS_ASK_WAITS_ANSWER: &str = "mls_ask_waits_answer";
/// Withdrawals the store did not keep.
pub const MLS_ASK_PUT_NOT_KEPT: &str = "mls_ask_put_not_kept";

/// This device's ask in a room, from before its first step until a Welcome
/// answers it.
pub(super) const NS_ASK: &str = "mls/__wire__/ask";
/// A device that asked and is not back in the tree, by room and device: its
/// withdrawn vouch row and its member.
pub(super) const NS_ASKED: &str = "mls/__wire__/asked";
/// The rooms whose group's kept state did not read, until this device is back
/// in the group: a [`LostRec`] each.
pub(super) const NS_LOST: &str = "mls/__wire__/lost";

/// A KeyPackage that passed both checks at use, for an Add.
pub(super) struct Added {
    pub(super) member: String,
    pub(super) k: KeyPackageRow,
    pub(super) kp: KeyPackage,
    pub(super) key: XWingPublicKey,
}

/// What a Commit is made for; the plan adds what it must also do.
#[derive(Default)]
pub(super) struct Want {
    /// Members whose every leaf it removes.
    pub(super) members: Vec<String>,
    /// This device's fresh leaf.
    pub(super) renew: Option<SeatLeaf>,
}

/// What a Commit placed now names, removes and adds.
pub(super) struct Plan {
    /// The roster heads, the one under `refs.head` first.
    pub(super) heads: Vec<RowId>,
    pub(super) follows: Vec<RowId>,
    /// Devices whose leaf's vouch is at its end.
    gone: BTreeSet<String>,
    pub(super) adds: Vec<Added>,
    /// The devices among `adds` that asked.
    pub(super) answers: BTreeSet<String>,
    /// Devices it was also to add that the heads do not seat.
    pub(super) left_out: BTreeSet<String>,
    /// This device's own vouch, where it is at its end.
    mine: Option<MlsEndHow>,
    /// A package the Commit was to be made for fell out (its vouch is at its
    /// end for this Commit).
    pub(super) dropped: bool,
}

/// The standing ends of one room's group, as this member last read them.
#[derive(Default)]
pub(super) struct EndsRt {
    /// An ask is due: the device is out of the tree, cannot follow the group's
    /// line, or its host asked.
    pub(super) ask_wanted: bool,
    /// When this member commits them itself (patience clock).
    window: Option<u64>,
    /// When the oldest ask with no package stops being waited for (patience).
    ask_due: Option<u64>,
    /// The earliest end of a leaf's term still to come (world clock).
    next_end: Option<u64>,
    /// The end of each leaf's term, by its presentation: a vouch's term does
    /// not change.
    terms: HashMap<[u8; 32], u64>,
    /// When each unnamed withdrawal was first seen (patience).
    seen: BTreeMap<RowId, u64>,
    /// Devices that asked and are not back yet: withdrawn vouch, member.
    asked: BTreeMap<String, (RowId, String)>,
}

impl Plan {
    /// Whether the plan itself adds and removes nothing.
    pub(super) fn is_empty(&self) -> bool {
        self.gone.is_empty() && self.adds.is_empty()
    }
}

impl EndsRt {
    /// Whether an ended leaf or an answered ask waits for its Commit.
    pub(super) fn owes(&self) -> bool {
        self.window.is_some()
    }

    /// Whether a timer round has something to do here.
    pub(super) fn due(&self, now_patience: u64, now_world: u64) -> bool {
        self.window.is_some_and(|w| w <= now_patience)
            || self.ask_due.is_some_and(|w| w <= now_patience)
            || self.next_end.is_some_and(|w| w <= now_world)
    }
}

/// This device's ask, as kept.
#[derive(Serialize, Deserialize, Clone, Default)]
pub(super) struct AskRec {
    /// The device asking: the key that signed the vouch, which alone
    /// withdraws it.
    device: String,
    /// The vouch it withdraws.
    old: String,
    /// The fresh KeyPackage's row.
    package: Option<String>,
    /// The signed withdrawal.
    withdrawal: Option<String>,
    /// Whether the store keeps the withdrawal.
    pub(super) placed: bool,
}

/// The place this device has in a group whose state it lost.
#[derive(Serialize, Deserialize, Clone, Default)]
pub(super) struct LostRec {
    /// The device that was in it.
    device: String,
    /// The vouch its leaf has there, where it is known: the one to withdraw,
    /// whatever leaf the device takes for a call meanwhile.
    old: Option<String>,
}

/// One leaf of the tree a Commit is planned over.
struct Leaf {
    device: String,
    presentation: Vec<u8>,
    vouch: Option<RowId>,
}

impl MlsWire {
    // ---- the committer ---------------------------------------------------

    /// No Commit is made in `room` until the store changes; `token` is counted
    /// once until then.
    /// Whether it was counted now.
    pub(super) fn hold_commits(&self, rt: &mut Rt, room: &str, token: &'static str) -> bool {
        let Some(r) = rt.rooms.get_mut(room) else {
            return false;
        };
        r.held = true;
        let first = r.told_waits.insert(token);
        if first {
            self.bump(token);
        }
        first
    }

    /// A read that the store could not answer holds the room's Commits.
    fn ended_read<T>(
        &self,
        rt: &mut Rt,
        room: &str,
        read: Result<MlsRead<T>, PortError>,
    ) -> Option<T> {
        match read {
            Ok(MlsRead::Answer(a)) => Some(a),
            Ok(MlsRead::Waits(_)) => {
                self.hold_commits(rt, room, MLS_COMMIT_WAITS_ENDS);
                None
            }
            Err(e) => {
                tracing::debug!(error = %e, "the ends of a Commit were not read");
                self.bump(MLS_WIRE_STORE_UNAVAILABLE);
                self.hold_commits(rt, room, MLS_COMMIT_WAITS_ENDS);
                None
            }
        }
    }

    /// Plan a Commit of `g` placed now, adding `adds`. `None`: no Commit can
    /// be made this round (no roster head, or the store waits).
    ///
    /// # Errors
    /// The head Commit has no known row yet.
    pub(super) async fn plan_commit(
        &self,
        rt: &mut Rt,
        g: &RoomGroup,
        adds: Vec<Added>,
        owed: bool,
        now: u64,
        now_world: u64,
    ) -> Result<Option<Plan>, MlsWireError> {
        let room = g.room_id().to_owned();
        if rt.rooms.get(&room).is_some_and(|r| r.held) {
            return Ok(None);
        }
        if !self.knows_roster(rt, &room) {
            return Ok(None);
        }
        let (prev, further) = g
            .next_parents()
            .await
            .ok_or(RoomGroupError::HeadNotPlaced)?;
        let mut tree = Vec::new();
        for (who, p) in g.presented_leaves().await {
            let Some(p) = p else { continue };
            let vouch = self.vouch_row_of(rt, &p).await;
            tree.push(Leaf {
                device: who.device,
                presentation: p.as_bytes().to_vec(),
                vouch,
            });
        }
        let mut plan = Plan {
            heads: Vec::new(),
            follows: Vec::new(),
            gone: BTreeSet::new(),
            adds,
            answers: BTreeSet::new(),
            left_out: BTreeSet::new(),
            mine: None,
            dropped: false,
        };
        let on = prev.map(RowId);
        if self
            .plan_asks(rt, g, on, &tree, &mut plan, now)
            .await
            .is_none()
        {
            return Ok(None);
        }
        if self.plan_key_ends(rt, g, &mut plan).await.is_none() {
            return Ok(None);
        }
        let Some(voice) = self.plan_voice(rt, &room).await else {
            return Ok(None);
        };
        let voice = voice.row();
        let extends: Vec<RowId> = prev.iter().chain(&further).copied().map(RowId).collect();
        // The heads are read over every row the Commit names, and the ends may
        // change those: read again until they do not. It ends, since the adds only
        // shrink and the withdrawals followed only grow.
        loop {
            if self
                .plan_heads(rt, g, &extends, voice, &mut plan, owed)
                .await
                .is_none()
            {
                return Ok(None);
            }
            let read_over = (plan.adds.len(), plan.follows.len());
            let mut parents = plan.heads.clone();
            parents.extend(&extends);
            if self
                .plan_ends(rt, &room, &tree, (&parents, voice), &mut plan, now_world)
                .await
                .is_none()
            {
                return Ok(None);
            }
            if plan.heads.len() == 1 || read_over == (plan.adds.len(), plan.follows.len()) {
                break;
            }
        }
        if let Some(r) = rt.rooms.get_mut(&room) {
            r.told_waits.remove(MLS_COMMIT_WAITS_ENDS);
            if plan.mine.is_none() {
                r.told_waits.remove(MLS_COMMIT_OWN_LEAF_ENDED);
            }
        }
        self.note_next_end(rt, &room, &tree, now_world);
        Ok(Some(plan))
    }

    /// The voice the Commit's row will name, as [`MlsRows`] signs it: the seat's in
    /// a private room, else the newest head of this device's person's key roster
    /// (none for a key in no roster). `None`: the store waits.
    async fn plan_voice(&self, rt: &mut Rt, room: &str) -> Option<MlsVoice> {
        let seat = rt.rooms.get(room)?.seat.clone()?;
        if matches!(seat.voice, MlsVoice::Private(_)) {
            return Some(seat.voice);
        }
        let device = seat.signer.pen().device;
        let read = self.store.mls_signer_seat(&device).await;
        let seat = self.ended_read(rt, room, read.map(MlsRead::Answer))?;
        Some(seat.head.map_or(MlsVoice::Public, MlsVoice::Roster))
    }

    /// The withdrawals the Commit names, and the devices it adds again. `on`
    /// is the Commit it extends: an ask that only a Commit of another branch
    /// has is owed again. `None`: the store waits.
    async fn plan_asks(
        &self,
        rt: &mut Rt,
        g: &RoomGroup,
        on: Option<RowId>,
        tree: &[Leaf],
        plan: &mut Plan,
        now: u64,
    ) -> Option<()> {
        let room = g.room_id().to_owned();
        let me = seat_device(rt, &room)?;
        let state = self.room_state(rt, &room).await;
        // Devices outside the tree that may have asked: those it once held,
        // and those this Commit adds.
        let in_tree: HashSet<&str> = tree.iter().map(|l| l.device.as_str()).collect();
        let mut out: BTreeSet<String> = if g.group_ref().call().is_some() {
            // A call's own trees only: a device of the chat group is not in the
            // call because it asked.
            g.stated_trees().await.into_values().flatten().collect()
        } else {
            state.trees.values().flatten().cloned().collect()
        };
        out.extend(plan.adds.iter().map(|a| a.k.device.clone()));
        out.retain(|d| !in_tree.contains(d.as_str()));
        let out: Vec<String> = out.into_iter().collect();
        let sel = g
            .group_ref()
            .persist_selector()
            .map_or(MlsGroupSel::Chat, MlsGroupSel::from);
        let read = self
            .store
            .mls_uncited_withdrawals(&room, sel, on, &out, MlsTrees::Stated(&state))
            .await;
        let unnamed = self.ended_read(rt, &room, read)?;
        self.forget_settled_asks(rt, &room, tree, &unnamed).await;
        let wait = self.cfg.coalesce_ms;
        let mut later: Option<u64> = None;
        for w in &unnamed {
            if w.device == me {
                continue;
            }
            let leaf = tree.iter().find(|l| l.device == w.device);
            let wanted = plan.adds.iter().any(|a| a.k.device == w.device);
            if wanted {
                plan.follows.push(w.row);
                plan.answers.insert(w.device.clone());
                continue;
            }
            // The leaf may present another vouch than the one withdrawn: the
            // device took a newer one on a branch that does not stand, or is
            // back already.
            let presents_it = leaf.is_none_or(|l| l.vouch == Some(w.vouch));
            if presents_it {
                self.note_asked(rt, &room, w).await;
            }
            let since = *rt
                .rooms
                .get_mut(&room)?
                .ends
                .seen
                .entry(w.row)
                .or_insert(now);
            let until = since.saturating_add(wait);
            match self.answer(rt, g, &w.device, &w.member).await {
                Answer::Add(a) => {
                    plan.follows.push(w.row);
                    let back = presentation_of(a.kp.leaf_node().credential())
                        .is_some_and(|p| leaf.is_some_and(|l| l.presentation == p.as_bytes()));
                    if !back {
                        plan.answers.insert(w.device.clone());
                        plan.adds.push(*a);
                    }
                }
                Answer::NotSeated if leaf.is_some() => plan.follows.push(w.row),
                Answer::NoPackage if leaf.is_some() && now >= until => {
                    if presents_it {
                        self.bump(MLS_ASK_NO_KEY_PACKAGE);
                    }
                    plan.follows.push(w.row);
                }
                Answer::NoPackage if leaf.is_some() => {
                    later = Some(later.map_or(until, |l| l.min(until)));
                }
                Answer::NotSeated | Answer::NoPackage => {}
            }
        }
        // Devices whose withdrawal an earlier Commit named and whose leaf it
        // removed: added once a fresh package of theirs is held. Their
        // withdrawal is in this Commit's past already.
        let before: Vec<(String, String)> = rt
            .rooms
            .get(&room)?
            .ends
            .asked
            .iter()
            .filter(|(d, _)| !in_tree.contains(d.as_str()) && !plan.answers.contains(*d))
            .filter(|(d, _)| !unnamed.iter().any(|w| w.device == **d))
            .map(|(d, (_, m))| (d.clone(), m.clone()))
            .collect();
        for (device, member) in before {
            if plan.adds.iter().any(|a| a.k.device == device) {
                plan.answers.insert(device);
                continue;
            }
            match self.answer(rt, g, &device, &member).await {
                Answer::Add(a) => {
                    plan.answers.insert(device);
                    plan.adds.push(*a);
                }
                Answer::NotSeated => self.forget_asked(rt, &room, &device).await,
                Answer::NoPackage => {}
            }
        }
        rt.rooms.get_mut(&room)?.ends.ask_due = later;
        Some(())
    }

    /// Name what ended a key of the tree or of an Add, where this branch does not
    /// have it yet: without it the Commit stands over that leaf as before.
    /// `None`: the store waits.
    async fn plan_key_ends(&self, rt: &mut Rt, g: &RoomGroup, plan: &mut Plan) -> Option<()> {
        let room = g.room_id().to_owned();
        let state = self.room_state(rt, &room).await;
        let sel = g
            .group_ref()
            .persist_selector()
            .map_or(MlsGroupSel::Chat, MlsGroupSel::from);
        let adds: Vec<String> = plan.adds.iter().map(|a| a.k.device.clone()).collect();
        let read = self
            .store
            .mls_uncited_key_endings(&room, sel, &adds, MlsTrees::Stated(&state))
            .await;
        for row in self.ended_read(rt, &room, read)? {
            if !plan.follows.contains(&row) {
                plan.follows.push(row);
            }
        }
        Some(())
    }

    /// What the device `device`, which asked, can be given.
    async fn answer(&self, rt: &mut Rt, g: &RoomGroup, device: &str, member: &str) -> Answer {
        let room = g.room_id().to_owned();
        if rt
            .rooms
            .get(&room)
            .is_some_and(|r| r.removals.contains(member))
        {
            return Answer::NotSeated;
        }
        match self.store.mls_device_seated(&room, device).await {
            Ok(MlsRead::Answer(true)) => {}
            Ok(MlsRead::Answer(false)) => return Answer::NotSeated,
            Ok(MlsRead::Waits(_)) => return Answer::NoPackage,
            Err(_) => {
                self.bump(MLS_WIRE_STORE_UNAVAILABLE);
                return Answer::NoPackage;
            }
        }
        match self.pick_package(rt, g, member, Some(device)).await {
            Pick::Use(used) => {
                let (k, kp, key) = *used;
                Answer::Add(Box::new(Added {
                    member: member.to_owned(),
                    k,
                    kp,
                    key,
                }))
            }
            Pick::Wait | Pick::NoneUsable => Answer::NoPackage,
        }
    }

    /// Which vouches are at their end for the planned Commit, by the store's
    /// one reading; read again while the answer adds a row to its past.
    /// `named`: its roster heads and the Commits it extends, and the row its
    /// signer's voice stands on. `None`: the store waits.
    async fn plan_ends(
        &self,
        rt: &mut Rt,
        room: &str,
        tree: &[Leaf],
        (parents, voice): (&[RowId], Option<RowId>),
        plan: &mut Plan,
        now_world: u64,
    ) -> Option<()> {
        let me = seat_device(rt, room)?;
        loop {
            // Only what the last reading says holds for the Commit.
            plan.gone.clear();
            plan.mine = None;
            let mut named = parents.to_vec();
            named.extend(plan.adds.iter().map(|a| a.k.row));
            named.extend(&plan.follows);
            let mut presented: Vec<Vec<u8>> = tree.iter().map(|l| l.presentation.clone()).collect();
            let mut add_vouch = Vec::with_capacity(plan.adds.len());
            for a in &plan.adds {
                let p = presentation_of(a.kp.leaf_node().credential());
                let vouch = match &p {
                    Some(p) => self.vouch_row_of(rt, p).await,
                    None => None,
                };
                add_vouch.push(vouch);
                if let Some(p) = p.filter(|p| !presented.iter().any(|b| b == p.as_bytes())) {
                    presented.push(p.as_bytes().to_vec());
                }
            }
            let read = self
                .store
                .mls_draft_ends(
                    room,
                    MlsEndsDraft {
                        parents: &named,
                        voice,
                        at_ms: now_world,
                        presented: &presented,
                    },
                )
                .await;
            let ends = self.ended_read(rt, room, read)?;
            let mut again = false;
            for e in &ends {
                if let Some(by) = e.by.filter(|b| !plan.follows.contains(b)) {
                    plan.follows.push(by);
                    again = true;
                }
                for l in tree.iter().filter(|l| l.vouch == Some(e.vouch)) {
                    if l.device == me {
                        plan.mine = Some(e.how);
                    } else {
                        plan.gone.insert(l.device.clone());
                    }
                }
            }
            let mut kept = Vec::with_capacity(plan.adds.len());
            for (a, v) in std::mem::take(&mut plan.adds).into_iter().zip(add_vouch) {
                if v.is_some_and(|v| ends.iter().any(|e| e.vouch == v)) {
                    self.fail_package(rt, room, a.k.row, MLS_KEY_PACKAGE_VOUCH_ABSENT);
                    plan.dropped |= !plan.answers.remove(&a.k.device);
                    again = true;
                } else {
                    kept.push(a);
                }
            }
            plan.adds = kept;
            if !again {
                return Some(());
            }
        }
    }

    /// Whether this device may not sign the planned Commit, its own vouch being
    /// at its end: a lapsed leaf signs exactly the Update that replaces it
    /// (`renews`), and one withdrawn or under an ended key signs nothing.
    pub(super) fn own_leaf_over(&self, rt: &mut Rt, room: &str, plan: &Plan, renews: bool) -> bool {
        match plan.mine {
            None => return false,
            Some(MlsEndHow::Lapsed) if renews => return false,
            Some(_) => {}
        }
        self.hold_commits(rt, room, MLS_COMMIT_OWN_LEAF_ENDED);
        true
    }

    /// Make the planned Commit and place it: `want`, every ended leaf out, and
    /// every device that asked back in. `false`: none was made.
    pub(super) async fn commit_planned(
        &self,
        rt: &mut Rt,
        g: &RoomGroup,
        want: Want,
        plan: Plan,
        now_world: u64,
    ) -> Result<bool, MlsWireError> {
        let room = g.room_id().to_owned();
        if self.own_leaf_over(rt, &room, &plan, want.renew.is_some()) {
            return Ok(false);
        }
        // A lapsed leaf signs exactly the Update that replaces it (CC 5.1):
        // nothing else rides on it. What else is owed is this device's next
        // Commit, made with the renewed leaf.
        let mut plan = plan;
        let update_alone = plan.mine == Some(MlsEndHow::Lapsed) && want.renew.is_some();
        if update_alone {
            plan.gone.clear();
            plan.adds.clear();
            plan.answers.clear();
            plan.follows.clear();
        }
        let me = seat_device(rt, &room);
        let mut remove = plan.gone.clone();
        // A Commit stands only where it realises every removal in its roster
        // head's past, so one made for another reason takes them with it.
        let owed = rt
            .rooms
            .get(&room)
            .map(|r| r.removals.clone())
            .unwrap_or_default();
        for l in g.leaves().await {
            if want.members.contains(&l.member)
                || owed.contains(&l.member)
                || plan.adds.iter().any(|a| a.k.device == l.device)
            {
                remove.insert(l.device);
            }
        }
        remove.retain(|d| me.as_ref() != Some(d));
        if update_alone {
            remove.clear();
        }
        if plan.dropped || (remove.is_empty() && plan.adds.is_empty() && want.renew.is_none()) {
            return Ok(false);
        }
        let intent = Intent {
            room: room.clone(),
            call: g.group_ref().call().map(|c| hex::encode(c.0)),
            epoch: g.epoch().await.saturating_add(1),
            head: plan.heads.first().map(row_hex).unwrap_or_default(),
            further_heads: plan.heads.iter().skip(1).map(row_hex).collect(),
            spends: plan.adds.iter().map(|a| row_hex(&a.k.row)).collect(),
            follows: plan.follows.iter().map(row_hex).collect(),
            at: now_world,
            welcomes: plan
                .adds
                .iter()
                .map(|a| IntentWelcome {
                    joiner: a.member.clone(),
                    key: b64(a.key.as_bytes()),
                    sent: false,
                })
                .collect(),
            ..Intent::default()
        };
        self.write_intent(g.slot(), &intent).await?;
        let change = GroupChange {
            remove: remove.into_iter().collect(),
            add: plan.adds.into_iter().map(|a| (a.member, a.kp)).collect(),
            renew: want
                .renew
                .as_ref()
                .map(|l| (l.signer.clone(), l.presentation.clone())),
        };
        let rc = match g.change(change).await {
            Ok(rc) => rc,
            Err(e) => {
                self.drop_intent(g.slot(), intent.epoch).await;
                return Err(e.into());
            }
        };
        for _ in &plan.gone {
            self.bump(MLS_ENDED_LEAF_REMOVED);
        }
        for d in &plan.answers {
            self.bump(MLS_ASK_ANSWERED);
            self.forget_asked(rt, &room, d).await;
        }
        if let Some(r) = rt.rooms.get_mut(&room) {
            r.ends.window = None;
        }
        if let Some(fresh) = want.renew {
            let saved = self.save_leaf(&room, &fresh).await;
            if let Some(r) = rt.rooms.get_mut(&room) {
                r.leaf = Some(fresh);
            }
            saved?;
        }
        self.place(rt, g, intent, Some(&rc), now_world).await;
        Ok(true)
    }

    /// Commit the ends no other Commit of this round took: a leaf whose vouch
    /// ended, and a device that asked. The proposer of the roster head commits
    /// first; every member after it in the one order all members read waits a
    /// window longer than the one before.
    pub(super) async fn ends_if_due(
        &self,
        rt: &mut Rt,
        g: &RoomGroup,
        now: u64,
        now_world: u64,
        reads: bool,
    ) -> Result<(), MlsWireError> {
        let room = g.room_id().to_owned();
        let Some(r) = rt.rooms.get_mut(&room) else {
            return Ok(());
        };
        if r.roster.is_none() || r.held || !(reads || r.ends.due(now, now_world)) {
            return Ok(());
        }
        if !g.head_placed().await {
            // The head Commit is placed on a full round.
            return Ok(());
        }
        let owed = rt
            .rooms
            .get(&room)
            .is_some_and(|r| r.ends.due(now, now_world));
        let Some(plan) = self
            .plan_commit(rt, g, Vec::new(), owed, now, now_world)
            .await?
        else {
            return Ok(());
        };
        if plan.gone.is_empty() && plan.adds.is_empty() {
            if let Some(r) = rt.rooms.get_mut(&room) {
                r.ends.window = None;
            }
            return Ok(());
        }
        // A call has an order and a wait of its own.
        let (wait, heard) = if let Some(call) = g.group_ref().call() {
            Self::call_wait(rt, g, &room, call).await
        } else {
            let turn = Self::my_turn(rt, g, &room, &plan).await;
            (self.cfg.coalesce_ms.saturating_mul(turn), 0)
        };
        let Some(r) = rt.rooms.get_mut(&room) else {
            return Ok(());
        };
        let due = *r.ends.window.get_or_insert(now.saturating_add(wait));
        if now < due.max(heard) {
            return Ok(());
        }
        if let Some(call) = g.group_ref().call().copied() {
            let (leaves, epoch) = (g.leaves().await, g.epoch().await);
            if self.call_gives_way(rt, &room, &call, &leaves, epoch, now) {
                return Ok(());
            }
            Self::call_says_making(rt, &room, &call);
        }
        self.commit_planned(rt, g, Want::default(), plan, now_world)
            .await?;
        Ok(())
    }

    /// This device's place among the leaves that may commit the ends: the
    /// roster head's proposer's first, then by device.
    async fn my_turn(rt: &Rt, g: &RoomGroup, room: &str, plan: &Plan) -> u64 {
        let proposer = rt
            .rooms
            .get(room)
            .and_then(|r| r.roster.as_ref())
            .map(|(_, p)| p.clone());
        let mut order: Vec<(bool, String)> = g
            .leaves()
            .await
            .into_iter()
            .filter(|l| !plan.gone.contains(&l.device))
            .map(|l| (Some(&l.member) != proposer.as_ref(), l.device))
            .collect();
        order.sort();
        let me = seat_device(rt, room);
        let at = order.iter().position(|(_, d)| Some(d) == me.as_ref());
        u64::try_from(at.unwrap_or(order.len())).unwrap_or(u64::MAX)
    }

    /// Keep when the next leaf's term ends. It only says when to look: what
    /// has ended is the store's reading.
    fn note_next_end(&self, rt: &mut Rt, room: &str, tree: &[Leaf], now_world: u64) {
        let Some(r) = rt.rooms.get_mut(room) else {
            return;
        };
        let mut terms = HashMap::with_capacity(tree.len());
        for l in tree {
            let d = sha(&l.presentation);
            let end = r.ends.terms.get(&d).copied().or_else(|| {
                let (row, _, _) = self.door.verified(&l.presentation, DoorAt::Now).ok()?;
                row.payload.get_text("valid_until")?.as_u64()
            });
            if let Some(end) = end {
                terms.insert(d, end);
            }
        }
        r.ends.next_end = terms.values().copied().filter(|e| *e > now_world).min();
        r.ends.terms = terms;
    }

    /// Remember a device that asked, so it is added once its package is held
    /// even where a Commit named its withdrawal before that.
    async fn note_asked(&self, rt: &mut Rt, room: &str, w: &MlsWithdrawal) {
        let Some(r) = rt.rooms.get_mut(room) else {
            return;
        };
        let entry = (w.vouch, w.member.clone());
        if r.ends.asked.get(&w.device) == Some(&entry) {
            return;
        }
        r.ends.asked.insert(w.device.clone(), entry);
        // The kept record is the chat group's; a call reads its own again from
        // the rows.
        if r.driving.is_some() {
            return;
        }
        let kept = serde_json::to_vec(&(row_hex(&w.vouch), &w.member)).unwrap_or_default();
        if self
            .kv
            .put(NS_ASKED, &room_key(room, &w.device), &kept)
            .await
            .is_err()
        {
            self.bump(MLS_WIRE_STORE_UNAVAILABLE);
        }
    }

    async fn forget_asked(&self, rt: &mut Rt, room: &str, device: &str) {
        let held = rt.rooms.get_mut(room).and_then(|r| {
            let held = r.ends.asked.remove(device);
            held.filter(|_| r.driving.is_none())
        });
        if held.is_some()
            && self
                .kv
                .delete(NS_ASKED, &room_key(room, device))
                .await
                .is_err()
        {
            self.bump(MLS_WIRE_STORE_UNAVAILABLE);
        }
    }

    /// Drop what is settled: a withdrawal a Commit named, and an ask whose
    /// device is back in the tree under another vouch.
    async fn forget_settled_asks(
        &self,
        rt: &mut Rt,
        room: &str,
        tree: &[Leaf],
        unnamed: &[MlsWithdrawal],
    ) {
        let Some(r) = rt.rooms.get_mut(room) else {
            return;
        };
        r.ends
            .seen
            .retain(|row, _| unnamed.iter().any(|w| w.row == *row));
        let back: Vec<String> = r
            .ends
            .asked
            .iter()
            .filter(|(d, (vouch, _))| {
                tree.iter()
                    .any(|l| l.device == **d && l.vouch.is_some_and(|v| v != *vouch))
            })
            .map(|(d, _)| d.clone())
            .collect();
        for d in back {
            self.forget_asked(rt, room, &d).await;
        }
    }

    // ---- the device ------------------------------------------------------

    /// What a restart needs of the room's asks: this device's own, and the
    /// devices this member still owes an Add.
    pub(super) async fn load_asks(&self, rt: &mut Rt, room: &str) -> Result<(), MlsWireError> {
        let state = |e: crate::rooms::store::StoreFault| MlsWireError::State(e.to_string());
        let own = self.kv.get(NS_ASK, room.as_bytes()).await.map_err(state)?;
        let asked = self
            .kv
            .list(NS_ASKED, &room_key(room, ""))
            .await
            .map_err(state)?;
        let lost = self.kv.get(NS_LOST, room.as_bytes()).await.map_err(state)?;
        let own = match own {
            Some(v) => {
                let rec = serde_json::from_slice::<AskRec>(&v).ok();
                if rec.is_none() {
                    self.bump(MLS_LEAF_STATE_UNREADABLE);
                    self.keep_unread(NS_ASK, room.as_bytes(), &v).await?;
                }
                rec
            }
            None => None,
        };
        let Some(r) = rt.rooms.get_mut(room) else {
            return Ok(());
        };
        let me = r.seat.as_ref().map(|s| s.signer.pen().device);
        r.lost = lost.map(|v| {
            serde_json::from_slice::<LostRec>(&v)
                .ok()
                .filter(|l| me.as_ref() == Some(&l.device))
                .unwrap_or_default()
        });
        if r.ask.is_none() {
            r.ask = own.filter(|a| me.as_ref() == Some(&a.device));
        }
        for (k, v) in asked {
            let device = String::from_utf8_lossy(&k[room.len() + 1..]).into_owned();
            if let Ok((vouch, member)) = serde_json::from_slice::<(String, String)>(&v) {
                if let Ok(vouch) = row_of_hex(&vouch) {
                    r.ends.asked.entry(device).or_insert((vouch, member));
                }
            }
        }
        Ok(())
    }

    async fn save_ask(&self, rt: &mut Rt, room: &str, rec: &AskRec) -> Result<(), MlsWireError> {
        let v = serde_json::to_vec(rec).map_err(|e| MlsWireError::State(e.to_string()))?;
        self.kv
            .put(NS_ASK, room.as_bytes(), &v)
            .await
            .map_err(|e| MlsWireError::State(e.to_string()))?;
        if let Some(r) = rt.rooms.get_mut(room) {
            r.ask = Some(rec.clone());
        }
        Ok(())
    }

    /// A Welcome answered this device's ask (or made it needless).
    pub(super) async fn ask_over(&self, rt: &mut Rt, room: &str) {
        if let Some(r) = rt.rooms.get_mut(room) {
            r.ends.ask_wanted = false;
            r.ask_welcome_failed.clear();
            if r.ask.take().is_none() {
                return;
            }
        }
        if self.kv.delete(NS_ASK, room.as_bytes()).await.is_err() {
            self.bump(MLS_WIRE_STORE_UNAVAILABLE);
        }
    }

    /// The host asks for this device to be added to `room`'s chat group again
    /// (CC 5.1): on the next full round it places a fresh vouch, a fresh
    /// KeyPackage and the withdrawal of its earlier vouch, and the next
    /// committer replaces its leaf.
    ///
    /// # Errors
    /// No seat in `room`.
    pub async fn ask_again(&self, room: &str) -> Result<(), MlsWireError> {
        let mut rt = self.rt.lock().await;
        let r = rt.rooms.get_mut(room).ok_or(MlsWireError::NoSeat)?;
        if r.seat.is_none() {
            return Err(MlsWireError::NoSeat);
        }
        r.ends.ask_wanted = true;
        Ok(())
    }

    /// Take this device's ask in `room` as far as it goes this round, where
    /// one is wanted or begun. Whether the device is asking: then it makes no
    /// Commit, and a Welcome may replace the group it holds.
    pub(super) async fn drive_ask(
        &self,
        rt: &mut Rt,
        room: &str,
        now_world: u64,
    ) -> Result<bool, MlsWireError> {
        let Some(seat) = rt.rooms.get(room).and_then(|r| r.seat.clone()) else {
            return Ok(false);
        };
        let failed = self.answer_failed(rt, room).await;
        let held = rt.rooms.get(room).and_then(|r| r.ask.clone());
        let mut rec = match held {
            Some(rec) if !(rec.placed && failed) => rec,
            held => match self.start_ask(rt, room, &seat, failed, now_world).await? {
                Some(rec) => rec,
                None => return Ok(held.is_some()),
            },
        };
        let old = LeafPresentation::new(unb64(&rec.old)?);
        self.fresh_leaf_for_ask(rt, room, &seat, &old, now_world)
            .await?;
        if rec.placed {
            return Ok(true);
        }
        if rec.package.is_none() {
            let kp = self.mint_package(rt, room, false, now_world, None).await?;
            rec.package = Some(row_hex(&kp.row));
            self.save_ask(rt, room, &rec).await?;
        }
        let statement: Arc<[u8]> = if let Some(s) = &rec.withdrawal {
            Arc::from(unb64(s)?)
        } else {
            let at = MlsRoomRef {
                kind: seat.kind,
                group: room.to_owned(),
            };
            match self
                .rows
                .sign_withdrawal(
                    seat.signer.as_ref(),
                    seat.voice,
                    old.as_bytes(),
                    &at,
                    now_world,
                )
                .await?
            {
                SignedWithdrawal::Signed(st) => {
                    rec.withdrawal = Some(b64(&st));
                    self.save_ask(rt, room, &rec).await?;
                    st
                }
                SignedWithdrawal::Unanswered(_) => {
                    self.tell_wait(rt, room, MLS_ASK_WAITS_ANSWER);
                    return Ok(true);
                }
            }
        };
        let put = self.rows.put_signed(statement, Vec::new()).await?;
        self.kept(&put.outcome, MLS_ASK_PUT_NOT_KEPT)?;
        rec.placed = true;
        self.save_ask(rt, room, &rec).await?;
        self.bump(MLS_ASK_PLACED);
        rt.events.push(MlsOut::AskPlaced {
            group: GroupRef::Chat {
                room: room.to_owned(),
            },
        });
        Ok(true)
    }

    fn tell_wait(&self, rt: &mut Rt, room: &str, token: &'static str) {
        if rt
            .rooms
            .get_mut(room)
            .is_some_and(|r| r.told_waits.insert(token))
        {
            self.bump(token);
        }
    }

    /// Begin an ask, where one is wanted, the device holds its seat and no
    /// earlier withdrawal of its is unanswered. `None`: not now.
    async fn start_ask(
        &self,
        rt: &mut Rt,
        room: &str,
        seat: &MlsSeat,
        failed: bool,
        now_world: u64,
    ) -> Result<Option<AskRec>, MlsWireError> {
        let Some(r) = rt.rooms.get(room).filter(|r| r.ends.ask_wanted || failed) else {
            return Ok(None);
        };
        // A device that lost the group withdraws the vouch its leaf has there.
        // After an answer it could not open, its leaf is the one it offered.
        let old = match r.lost.as_ref().filter(|_| !failed) {
            Some(l) => l
                .old
                .as_deref()
                .map(unb64)
                .transpose()?
                .map(LeafPresentation::new),
            None => r.leaf.as_ref().map(|l| l.presentation.clone()),
        };
        let Some(old) = old else {
            return Ok(None);
        };
        let pen = seat.signer.pen();
        match self.store.mls_device_seated(room, &pen.device).await {
            Ok(MlsRead::Answer(true)) => {}
            Ok(MlsRead::Answer(false)) => {
                if let Some(r) = rt.rooms.get_mut(room) {
                    r.ends.ask_wanted = false;
                }
                return Ok(None);
            }
            Ok(MlsRead::Waits(_)) | Err(_) => {
                self.tell_wait(rt, room, MLS_ASK_WAITS_SEAT);
                return Ok(None);
            }
        }
        let at = MlsRoomRef {
            kind: seat.kind,
            group: room.to_owned(),
        };
        if let MlsWithdrawalDraft::Unanswered(_) = self
            .store
            .mls_draft_vouch_withdrawal(&pen, old.as_bytes(), &at, now_world)
            .await?
        {
            self.tell_wait(rt, room, MLS_ASK_WAITS_ANSWER);
            return Ok(None);
        }
        let rec = AskRec {
            device: pen.device.clone(),
            old: b64(old.as_bytes()),
            ..AskRec::default()
        };
        self.save_ask(rt, room, &rec).await?;
        if let Some(r) = rt.rooms.get_mut(room) {
            r.ends.ask_wanted = false;
            r.told_waits.remove(MLS_ASK_WAITS_SEAT);
            r.told_waits.remove(MLS_ASK_WAITS_ANSWER);
        }
        Ok(Some(rec))
    }

    /// The leaf the asking device comes back with: one under another vouch
    /// than `old`, and not past half its term (an ask may wait for days).
    async fn fresh_leaf_for_ask(
        &self,
        rt: &mut Rt,
        room: &str,
        seat: &MlsSeat,
        old: &LeafPresentation,
        now_world: u64,
    ) -> Result<(), MlsWireError> {
        let Some(r) = rt.rooms.get_mut(room) else {
            return Ok(());
        };
        if r.leaf
            .as_ref()
            .is_some_and(|l| l.presentation.as_bytes() != old.as_bytes() && now_world < l.half())
        {
            return Ok(());
        }
        let fresh = match r.fresh_leaf.take().filter(|l| now_world < l.half()) {
            Some(f) => f,
            None => self.mint_leaf(rt, room, seat, now_world).await?,
        };
        self.save_leaf(room, &fresh).await?;
        if let Some(r) = rt.rooms.get_mut(room) {
            r.leaf = Some(fresh);
        }
        Ok(())
    }

    /// Whether the Commit that answered this device's ask is lost to it: a
    /// Welcome that Commit's committer sent was read and not joined, and the
    /// Commit spends a KeyPackage this device still holds the material of. A
    /// Welcome to another device of the member spends none of this one's.
    async fn answer_failed(&self, rt: &mut Rt, room: &str) -> bool {
        let unjoined = rt
            .rooms
            .get_mut(room)
            .map(|r| std::mem::take(&mut r.ask_welcome_failed))
            .unwrap_or_default();
        let gref = GroupRef::Chat {
            room: room.to_owned(),
        };
        for commit in unjoined {
            let Cited::Row(c, _, _) = self.cited_commit(&gref, &commit).await else {
                continue;
            };
            for k in &c.spends {
                if matches!(self.kv.get(NS_KP, &kp_key(room, k)).await, Ok(Some(_))) {
                    return true;
                }
            }
        }
        false
    }

    // ---- a group whose kept state does not read ---------------------------

    /// The room's chat group as held. A kept state this build cannot read
    /// counts as none ([`Self::lose_group`]); a store that does not answer, and
    /// a leaf the door has not read, stay errors and are asked again.
    pub(super) async fn held_chat(
        &self,
        rt: &mut Rt,
        room: &str,
    ) -> Result<Option<RoomGroup>, MlsWireError> {
        let chat = GroupRef::Chat {
            room: room.to_owned(),
        };
        match self.groups.open_existing(&chat).await {
            Err(e) if e.is_unreadable_state() => {
                self.lose_group(rt, room, &e.to_string()).await?;
                Ok(None)
            }
            read => Ok(read?),
        }
    }

    /// Hold the room's kept group no longer; its state stays at rest as it is. The
    /// mark is written first: a stop in between finds the state unreadable again.
    pub(super) async fn lose_group(
        &self,
        rt: &mut Rt,
        room: &str,
        why: &str,
    ) -> Result<(), MlsWireError> {
        let rec = rt
            .rooms
            .get(room)
            .map(|r| {
                let device = r
                    .seat
                    .as_ref()
                    .map(|s| s.signer.pen().device)
                    .unwrap_or_default();
                let old = match (&r.lost, &r.ask) {
                    (Some(l), _) => l.old.clone(),
                    (None, Some(a)) => Some(a.old.clone()),
                    (None, None) => r.leaf.as_ref().map(|l| b64(l.presentation.as_bytes())),
                };
                LostRec { device, old }
            })
            .unwrap_or_default();
        let v = serde_json::to_vec(&rec).map_err(|e| MlsWireError::State(e.to_string()))?;
        self.kv
            .put(NS_LOST, room.as_bytes(), &v)
            .await
            .map_err(|e| MlsWireError::State(e.to_string()))?;
        self.groups
            .discard(&GroupRef::Chat {
                room: room.to_owned(),
            })
            .await?;
        if let Some(r) = rt.rooms.get_mut(room) {
            r.lost = Some(rec);
        }
        self.bump(MLS_GROUP_STATE_UNREADABLE);
        tracing::warn!(
            token = MLS_GROUP_STATE_UNREADABLE,
            error = %why,
            "the kept state of a room's group does not read; it counts as none and \
             this device asks to be added again"
        );
        Ok(())
    }

    /// This device holds the room's group again.
    pub(super) async fn not_lost(&self, rt: &mut Rt, room: &str) {
        let Some(r) = rt.rooms.get_mut(room).filter(|r| r.lost.is_some()) else {
            return;
        };
        r.lost = None;
        if self.kv.delete(NS_LOST, room.as_bytes()).await.is_err() {
            self.bump(MLS_WIRE_STORE_UNAVAILABLE);
        }
    }

    /// Whether the store holds a Commit of the room's chat group: then the
    /// group has, or had, another member.
    pub(super) async fn has_commits(&self, room: &str) -> Result<bool, MlsWireError> {
        let page = self
            .store
            .mls_commits_after(room, MlsGroupSel::Chat, None)
            .await?;
        Ok(!page.items.is_empty())
    }

    /// Bring this device back into a group whose state it lost: it asks to be
    /// added again under the vouch its leaf has. A group with no Commit was
    /// this device's alone, with nobody to ask: it is founded again.
    ///
    /// A device that kept neither its leaf nor a KeyPackage's material cannot
    /// say which vouch it withdraws. It offers fresh packages and comes back
    /// when a member adds it, at the latest after that vouch lapsed.
    pub(super) async fn back_from_lost(
        &self,
        rt: &mut Rt,
        room: &str,
        now_world: u64,
    ) -> Result<(), MlsWireError> {
        let Some(lost) = rt.rooms.get(room).and_then(|r| r.lost.clone()) else {
            return Ok(());
        };
        if !self.has_commits(room).await? {
            let leaf = self.ensure_leaf(rt, room, now_world).await?;
            let chat = GroupRef::Chat {
                room: room.to_owned(),
            };
            let g = self
                .groups
                .open(&chat, &leaf.presentation, &leaf.signer)
                .await?;
            g.set_standing(Arc::clone(&self.standing) as _).await;
            let epoch = g.epoch().await;
            self.not_lost(rt, room).await;
            rt.events.push(MlsOut::Epoch { group: chat, epoch });
            return Ok(());
        }
        if let Some(r) = rt.rooms.get_mut(room) {
            r.ends.ask_wanted = r.ask.is_none();
        }
        if self.drive_ask(rt, room, now_world).await? || lost.old.is_none() {
            self.keep_pool(rt, room, now_world).await?;
        }
        Ok(())
    }

    /// This device's leaf is out of `gref`: it asks to be added again where it
    /// holds its seat (CC 5.1), and has left where it does not.
    pub(super) async fn out_of_the_tree(
        &self,
        rt: &mut Rt,
        gref: GroupRef,
        now_world: u64,
    ) -> Result<(), MlsWireError> {
        let room = gref.room().to_owned();
        if gref.call().is_some() {
            // Its host ends or leaves the call: an ask would withdraw the
            // vouch the room's chat group rests on too.
            if let Some(r) = rt.rooms.get_mut(&room).filter(|r| !r.left) {
                r.left = true;
                self.bump(MLS_GROUP_LEFT);
                rt.events.push(MlsOut::Left { group: gref });
            }
            return Ok(());
        }
        if let Some(r) = rt.rooms.get_mut(&room) {
            if r.left {
                return Ok(());
            }
            r.ends.ask_wanted = r.ask.is_none();
        }
        if self.drive_ask(rt, &room, now_world).await? {
            return Ok(());
        }
        if let Some(r) = rt.rooms.get_mut(&room) {
            r.left = true;
        }
        self.bump(MLS_GROUP_LEFT);
        rt.events.push(MlsOut::Left { group: gref });
        Ok(())
    }
}

/// What a device that asked can be given now.
enum Answer {
    /// A fresh KeyPackage of it passed both checks at use.
    Add(Box<Added>),
    /// It holds no seat: its leaf is removed, and it is not added.
    NotSeated,
    /// It holds its seat and no usable package of it is held yet.
    NoPackage,
}

/// The sealed-state key of `name` in `room`.
pub(super) fn room_key(room: &str, name: &str) -> Vec<u8> {
    let mut k = room.as_bytes().to_vec();
    k.push(b'/');
    k.extend_from_slice(name.as_bytes());
    k
}
