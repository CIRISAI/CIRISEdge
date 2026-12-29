//! A call's own MLS group, as the call reads it (CC 5.1, "Call groups").
//!
//! The group is run by the node's MLS runtime. The call sees a
//! [`CallGroupView`], which changes as Commits are applied, and asks for two
//! things through [`CallGroups`]: to be let in, and to let another device in.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use async_trait::async_trait;
use ciris_crypto::stream_dek::STREAM_DEK_LEN;
use tokio::sync::watch;
use zeroize::Zeroizing;

use super::types::{CallId, RoomRef};

/// Where this device is with a call's group.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CallGroupState {
    /// It holds no group yet: it waits for a Welcome.
    #[default]
    Waiting,
    /// It is a member.
    In,
    /// Its leaf is out of the group.
    Out,
    /// It cannot follow the line the group decided for.
    Stranded,
}

/// One leaf of the group.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupLeaf {
    /// The device: the reference of the key its leaf's vouch is signed by.
    pub device: Arc<str>,
    /// The member of the room it is a device of.
    pub member: Arc<str>,
}

/// One epoch's stream key seed: the group's exporter secret under Verify's
/// stream label.
#[derive(Clone)]
pub struct CallSeed {
    /// The epoch.
    pub epoch: u64,
    /// The row of the Commit that made it, none for the founder's first. Two
    /// branches of a fork share an epoch number and no key.
    pub commit: Option<[u8; 32]>,
    /// The seed.
    pub seed: Arc<Zeroizing<[u8; STREAM_DEK_LEN]>>,
}

impl std::fmt::Debug for CallSeed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CallSeed")
            .field("epoch", &self.epoch)
            .finish_non_exhaustive()
    }
}

/// What the call reads of its group.
#[derive(Clone, Debug, Default)]
pub struct CallGroupView {
    /// Where this device is with the group.
    pub state: CallGroupState,
    /// Rows held say the group's line moved on without this device. It is a
    /// reading of rows any member can write, so it takes nothing away here: a
    /// host that hears no one in the call reads why from it.
    pub behind: bool,
    /// The current epoch.
    pub epoch: u64,
    /// The leaves at the current epoch.
    pub leaves: Arc<[GroupLeaf]>,
    /// The seeds of the last three epochs on a standing branch, newest first. The
    /// current epoch's is absent while its branch does not stand.
    pub seeds: Vec<CallSeed>,
    /// Members removed from the room whose leaf is still in the group.
    pub removing: BTreeSet<Arc<str>>,
    /// This device is making the group's next Commit, or has made it and holds no
    /// key of it yet. The call says so to every member it reaches, and they make
    /// none meanwhile (#1245).
    pub making: bool,
}

impl CallGroupView {
    /// Whether this device is a member and `device` is one too, with no removal
    /// of its member owed.
    #[must_use]
    pub fn admits(&self, device: &str) -> bool {
        self.state == CallGroupState::In
            && self
                .leaves
                .iter()
                .any(|l| &*l.device == device && !self.removing.contains(&l.member))
    }

    /// The newest epoch this device holds a key for.
    #[must_use]
    pub fn keyed_epoch(&self) -> Option<u64> {
        self.seeds.first().map(|s| s.epoch)
    }
}

/// What a device last said of how far it is in the call's group.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct CallSaid {
    /// The newest epoch it holds the key of (0: of none).
    pub epoch: u64,
    /// It is making the Commit after that one.
    pub making: bool,
}

/// Whom this device reaches in a call: it says whose turn it is to commit.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CallReach {
    /// Which word this is: a later one counts, whichever arrives last.
    pub at: u64,
    /// The devices with a live link in the call, each with what it said.
    pub linked: BTreeMap<String, CallSaid>,
    /// The devices of attendees that never had a link here in this call: one may
    /// be on its way.
    pub coming: BTreeSet<String>,
}

/// Why the node's MLS runtime did not take a call's request.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum CallGroupError {
    /// This device has no MLS seat in the room.
    #[error("no MLS seat in the room")]
    NoSeat,
    /// The store or the sealed state did not answer.
    #[error("the group did not open: {0}")]
    Unavailable(String),
}

/// What a call has of its group from the start.
pub struct EnteredGroup {
    /// The group's id, which the call hello names.
    pub group: [u8; 32],
    /// The group as it changes.
    pub view: watch::Receiver<CallGroupView>,
}

/// The node's MLS runtime, as the call asks it.
#[async_trait]
pub trait CallGroups: Send + Sync + 'static {
    /// Take part in `call`: found its group where `opened` (this device made the
    /// call id), else go on with the group held or wait for a Welcome.
    ///
    /// # Errors
    /// [`CallGroupError`].
    async fn enter(
        &self,
        room: &RoomRef,
        call: CallId,
        opened: bool,
    ) -> Result<EnteredGroup, CallGroupError>;
    /// Let `member`'s `device` in: whichever member's turn it is adds it. Asking twice does
    /// nothing more.
    async fn let_in(&self, room: &RoomRef, call: CallId, member: &str, device: &str);
    /// The devices this one reaches in the call now.
    async fn reach(&self, room: &RoomRef, call: CallId, reach: CallReach);
    /// Whether `member`'s `device` left a KeyPackage for the room that reached this node, so
    /// that it can be let in; `None` where that cannot be read yet.
    async fn can_be_let_in(&self, room: &RoomRef, member: &str, device: &str) -> Option<bool>;
    /// This device is no longer in the call. Its leaf stays.
    async fn leave(&self, room: &RoomRef, call: CallId);
}

/// A call group without MLS: one table of leaves and random seeds the nodes of a
/// test share. A test double, in test builds and the `mesh-harness` feature
/// only; the real group's witnesses are the MLS runtime's.
#[cfg(any(test, feature = "mesh-harness"))]
pub mod doubles {
    use std::collections::{HashMap, HashSet};
    use std::sync::{Mutex, MutexGuard, PoisonError};

    #[allow(clippy::wildcard_imports)] // the doubles implement this whole file
    use super::*;

    /// The first epoch of a group here.
    pub const FIRST_EPOCH: u64 = 1;

    #[derive(Default)]
    struct Sim {
        epoch: u64,
        leaves: Vec<GroupLeaf>,
        removing: BTreeSet<Arc<str>>,
        /// Two branches of the next epoch, none of which stands.
        forked: bool,
        /// Each device's seeds, newest first: the epochs it was a leaf at.
        held: HashMap<String, Vec<CallSeed>>,
        views: HashMap<String, watch::Sender<CallGroupView>>,
    }

    impl Sim {
        fn commit(&mut self) {
            self.forked = false;
            self.epoch = if self.epoch == 0 {
                FIRST_EPOCH
            } else {
                self.epoch + 1
            };
            let seed = CallSeed {
                epoch: self.epoch,
                commit: None,
                seed: Arc::new(Zeroizing::new(rand::random())),
            };
            for l in &self.leaves {
                let h = self.held.entry(l.device.to_string()).or_default();
                h.insert(0, seed.clone());
                h.truncate(3);
            }
        }

        fn tell(&self) {
            for (device, tx) in &self.views {
                let leaf = self.leaves.iter().any(|l| *l.device == **device);
                let was = self.held.contains_key(device);
                tx.send_replace(CallGroupView {
                    state: match (leaf, was) {
                        (true, _) => CallGroupState::In,
                        (false, true) => CallGroupState::Out,
                        (false, false) => CallGroupState::Waiting,
                    },
                    behind: false,
                    epoch: self.epoch + u64::from(self.forked),
                    leaves: self.leaves.clone().into(),
                    seeds: if leaf {
                        self.held.get(device).cloned().unwrap_or_default()
                    } else {
                        Vec::new()
                    },
                    removing: self.removing.clone(),
                    making: false,
                });
            }
        }
    }

    /// The groups of a test, by call. A device's member has the device's name.
    #[derive(Clone, Default)]
    pub struct GroupHub {
        sims: Arc<Mutex<HashMap<CallId, Sim>>>,
        founded_with: Arc<Vec<String>>,
        without_package: Arc<Mutex<HashSet<String>>>,
        without_seat: Arc<Mutex<HashSet<String>>>,
        reached: Arc<Mutex<HashMap<String, CallReach>>>,
        shut: Arc<std::sync::atomic::AtomicBool>,
    }

    impl GroupHub {
        /// Groups that start as the real ones do: founded by whoever opened the
        /// call, everybody else let in.
        #[must_use]
        pub fn new() -> Self {
            Self::default()
        }

        /// Groups that hold `devices` from their first epoch on: for a test of
        /// something other than how a group forms.
        #[must_use]
        pub fn founded_with(devices: &[&str]) -> Self {
            Self {
                sims: Arc::default(),
                founded_with: Arc::new(devices.iter().map(|d| (*d).to_owned()).collect()),
                without_package: Arc::default(),
                without_seat: Arc::default(),
                reached: Arc::default(),
                shut: Arc::default(),
            }
        }

        /// `device` left no KeyPackage.
        pub fn without_package(&self, device: &str) {
            self.without_package
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(device.to_owned());
        }

        /// `device` has no seat in the room.
        pub fn without_seat(&self, device: &str) {
            self.without_seat
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(device.to_owned());
        }

        /// `device` says whether it is making the group's next Commit.
        pub fn making(&self, call: CallId, device: &str, making: bool) {
            if let Some(tx) = self.lock().get(&call).and_then(|s| s.views.get(device)) {
                tx.send_modify(|v| v.making = making);
            }
        }

        /// Whether no member lets anybody in now.
        pub fn shut(&self, shut: bool) {
            self.shut.store(shut, std::sync::atomic::Ordering::SeqCst);
        }

        /// Whom `device` last said it reaches.
        #[must_use]
        pub fn reached(&self, device: &str) -> Option<CallReach> {
            let all = self.reached.lock().unwrap_or_else(PoisonError::into_inner);
            // Which word it is is for the group, not for who looks here.
            let last = all.get(device).cloned();
            last.map(|r| CallReach { at: 0, ..r })
        }

        fn lock(&self) -> MutexGuard<'_, HashMap<CallId, Sim>> {
            self.sims.lock().unwrap_or_else(PoisonError::into_inner)
        }

        /// The groups as `device` sees them.
        #[must_use]
        pub fn node(&self, device: &str) -> Arc<dyn CallGroups> {
            Arc::new(HubNode {
                hub: self.clone(),
                device: device.to_owned(),
            })
        }

        /// Every node holds the removal of `member`; no Commit realises it yet.
        pub fn hold_removal(&self, call: CallId, member: &str) {
            if let Some(s) = self.lock().get_mut(&call) {
                s.removing.insert(Arc::from(member));
                s.tell();
            }
        }

        /// The group's next epoch, with the same leaves. The device `unseen_by`
        /// does not get the Commit.
        pub fn advance(&self, call: CallId, unseen_by: Option<&str>) {
            if let Some(s) = self.lock().get_mut(&call) {
                let kept = unseen_by.and_then(|d| Some((d, s.held.get(d)?.clone(), s.epoch)));
                s.commit();
                let Some((device, held, epoch)) = kept else {
                    s.tell();
                    return;
                };
                s.held.insert(device.to_owned(), held);
                s.tell();
                if let Some(tx) = s.views.get(device) {
                    tx.send_modify(|v| v.epoch = epoch);
                }
            }
        }

        /// Two members committed at once: every node is at the next epoch and has
        /// no key of it, until a Commit settles it.
        pub fn fork(&self, call: CallId) {
            if let Some(s) = self.lock().get_mut(&call) {
                s.forked = true;
                s.tell();
            }
        }

        /// The branch `device` is on was decided against: the rows it holds say
        /// so, and it has nothing else of the group's line.
        pub fn went_on_without(&self, call: CallId, device: &str) {
            if let Some(s) = self.lock().get(&call) {
                if let Some(tx) = s.views.get(device) {
                    tx.send_modify(|v| v.behind = true);
                }
            }
        }

        /// A Commit without `member` is applied everywhere.
        pub fn remove(&self, call: CallId, member: &str) {
            if let Some(s) = self.lock().get_mut(&call) {
                s.leaves.retain(|l| *l.member != *member);
                s.removing.retain(|m| **m != *member);
                s.commit();
                s.tell();
            }
        }

        /// The seed `device` holds of `epoch`.
        #[must_use]
        pub fn seed(&self, call: CallId, device: &str, epoch: u64) -> Option<CallSeed> {
            self.lock()
                .get(&call)?
                .held
                .get(device)?
                .iter()
                .find(|s| s.epoch == epoch)
                .cloned()
        }

        /// The group's epoch.
        #[must_use]
        pub fn epoch(&self, call: CallId) -> u64 {
            self.lock().get(&call).map_or(0, |s| s.epoch)
        }
    }

    struct HubNode {
        hub: GroupHub,
        device: String,
    }

    fn leaf(device: &str) -> GroupLeaf {
        GroupLeaf {
            device: Arc::from(device),
            member: Arc::from(device),
        }
    }

    #[async_trait]
    impl CallGroups for HubNode {
        async fn enter(
            &self,
            _room: &RoomRef,
            call: CallId,
            opened: bool,
        ) -> Result<EnteredGroup, CallGroupError> {
            let no_seat = self
                .hub
                .without_seat
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .contains(&self.device);
            if no_seat {
                return Err(CallGroupError::NoSeat);
            }
            let mut g = self.hub.lock();
            let s = g.entry(call).or_default();
            if s.epoch == 0 {
                if !self.hub.founded_with.is_empty() {
                    s.leaves = self.hub.founded_with.iter().map(|d| leaf(d)).collect();
                    s.commit();
                } else if opened {
                    s.leaves = vec![leaf(&self.device)];
                    s.commit();
                }
            }
            let view = s
                .views
                .entry(self.device.clone())
                .or_insert_with(|| watch::channel(CallGroupView::default()).0)
                .subscribe();
            s.tell();
            Ok(EnteredGroup {
                group: call.0,
                view,
            })
        }

        async fn let_in(&self, room: &RoomRef, call: CallId, member: &str, device: &str) {
            let shut = self.hub.shut.load(std::sync::atomic::Ordering::SeqCst);
            if shut || self.can_be_let_in(room, member, device).await == Some(false) {
                return;
            }
            if let Some(s) = self.hub.lock().get_mut(&call) {
                let has = |d: &str| s.leaves.iter().any(|l| *l.device == *d);
                if has(&self.device) && !has(device) {
                    s.leaves.push(leaf(device));
                    s.commit();
                    s.tell();
                }
            }
        }

        async fn reach(&self, _room: &RoomRef, _call: CallId, reach: CallReach) {
            self.hub
                .reached
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(self.device.clone(), reach);
        }

        async fn can_be_let_in(
            &self,
            _room: &RoomRef,
            _member: &str,
            device: &str,
        ) -> Option<bool> {
            let none = self
                .hub
                .without_package
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            Some(!none.contains(device))
        }

        async fn leave(&self, _room: &RoomRef, call: CallId) {
            if let Some(s) = self.hub.lock().get_mut(&call) {
                s.views.remove(&self.device);
            }
        }
    }
}
