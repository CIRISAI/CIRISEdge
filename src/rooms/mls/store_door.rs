//! The production leaf door (CC 5.1): [`LeafDoorPort`] over the store.
//!
//! A presented vouch is read by the store ([`StorePort::mls_door_read`]):
//! Verify's statement reader under persist's held key records, the key the
//! row verified under, whether that key is a room key, and the vouch's end
//! read at the door's anchor (a withdrawal in a Commit's causal past, or held
//! now; its term at the Commit's instant, or at this node's clock). Edge ships
//! it, so a host supplies none of the door.
//!
//! The door is called inside a group operation, which is synchronous; the
//! store's reads are not. So the door answers from what it has read: a
//! presentation not read yet at an anchor is [`DoorRead::Waiting`] and is
//! noted, and [`LeafDoorPort::prime`] reads every noted one. The runtime
//! primes after a round and runs the round again when anything new was read
//! (`MlsWire`), so a wait costs one pass, not one tick.
//!
//! What is kept:
//! * at a Commit, an answer is that Commit's for good (its causal past and
//!   instant do not change), up to [`FIXED_MAX`] answers, oldest dropped;
//! * now, an answer is kept for [`NOW_TTL_MS`] of this node's clock, and its
//!   term is read at the clock each time it is asked (a held withdrawal that
//!   arrives inside the window is read at the next refresh);
//! * a wait is never kept: the next ask notes it again.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::{Arc, Mutex, PoisonError};

use ciris_verify_core::edition2::leaf_vouch::LeafVouchRefusal;
use ciris_verify_core::edition2::VerifiedRow;
use sha2::{Digest as _, Sha256};

use super::leaf::{DoorAt, DoorRead, LeafDoorPort, VouchEnd, VouchSigner};
use crate::store_port::mls::{MlsDoorAt, MlsDoorRead};
use crate::store_port::{RowId, StorePort};

/// How long an answer read now is kept, ms of this node's clock.
pub const NOW_TTL_MS: u64 = 30_000;
/// The most answers at a Commit kept (oldest dropped).
pub const FIXED_MAX: usize = 4096;
/// The most presentations noted unread at once; past it a miss is still a
/// wait, and is noted on a later ask.
pub const MISSES_MAX: usize = 1024;

/// A presentation the store could not read now (its error is logged).
pub const MLS_DOOR_READ_UNAVAILABLE: &str = "mls_door_read_unavailable";

/// The door's read of one presentation at one anchor.
#[derive(Clone)]
enum Answer {
    Read(Box<(VerifiedRow, VouchSigner)>, bool),
    Refused(LeafVouchRefusal),
}

type Anchor = Option<[u8; 32]>;

#[derive(Default)]
struct Inner {
    fixed: HashMap<([u8; 32], [u8; 32]), (Answer, u64)>,
    fixed_order: VecDeque<([u8; 32], [u8; 32])>,
    now: HashMap<[u8; 32], (Answer, u64)>,
    misses: BTreeMap<([u8; 32], Anchor), Arc<[u8]>>,
    /// Who each presentation read was, at whichever anchor (bounded as the
    /// fixed answers are).
    who: HashMap<[u8; 32], (VerifiedRow, VouchSigner)>,
    who_order: VecDeque<[u8; 32]>,
}

/// The production [`LeafDoorPort`].
pub struct StoreDoor {
    store: Arc<dyn StorePort>,
    clock: Arc<dyn Fn() -> u64 + Send + Sync>,
    counter: Arc<dyn Fn(&'static str) + Send + Sync>,
    inner: Mutex<Inner>,
}

impl std::fmt::Debug for StoreDoor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoreDoor").finish_non_exhaustive()
    }
}

fn digest(p: &[u8]) -> [u8; 32] {
    Sha256::digest(p).into()
}

impl StoreDoor {
    /// The door over `store`. `clock` is the host's world clock (POSIX ms),
    /// the one it ticks the runtime with; `counter` counts the door's
    /// refusals under their tokens, as the runtime counts its own.
    #[must_use]
    pub fn new(
        store: Arc<dyn StorePort>,
        clock: Arc<dyn Fn() -> u64 + Send + Sync>,
        counter: Arc<dyn Fn(&'static str) + Send + Sync>,
    ) -> Self {
        Self {
            store,
            clock,
            counter,
            inner: Mutex::new(Inner::default()),
        }
    }

    fn inner(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// How many presentations are noted unread (tests and gauges).
    #[must_use]
    pub fn unread(&self) -> usize {
        self.inner().misses.len()
    }

    fn answer(a: &Answer, at_ms: u64) -> Result<(VerifiedRow, VouchEnd, VouchSigner), DoorRead> {
        match a {
            Answer::Read(rs, ended) => Ok((
                rs.0.clone(),
                VouchEnd {
                    ended: *ended,
                    at_ms,
                },
                rs.1.clone(),
            )),
            Answer::Refused(r) => Err(DoorRead::Refused(*r)),
        }
    }
}

#[async_trait::async_trait]
impl LeafDoorPort for StoreDoor {
    fn verified(
        &self,
        presentation: &[u8],
        at: DoorAt,
    ) -> Result<(VerifiedRow, VouchEnd, VouchSigner), DoorRead> {
        let h = digest(presentation);
        let now = (self.clock)();
        let mut inner = self.inner();
        let anchor = match at {
            DoorAt::Commit(c) => {
                if let Some((a, at_ms)) = inner.fixed.get(&(h, c)) {
                    return Self::answer(a, *at_ms);
                }
                Some(c)
            }
            DoorAt::Now => {
                if let Some((a, read)) = inner.now.get(&h) {
                    if now.saturating_sub(*read) < NOW_TTL_MS {
                        return Self::answer(a, now);
                    }
                }
                None
            }
        };
        if inner.misses.len() < MISSES_MAX {
            inner
                .misses
                .entry((h, anchor))
                .or_insert_with(|| Arc::from(presentation));
        }
        Err(DoorRead::Waiting)
    }

    fn known(&self, presentation: &[u8]) -> Option<(VerifiedRow, VouchSigner)> {
        self.inner().who.get(&digest(presentation)).cloned()
    }

    fn count(&self, token: &'static str) {
        (self.counter)(token);
    }

    async fn prime(&self) -> bool {
        let misses = std::mem::take(&mut self.inner().misses);
        let mut read_any = false;
        for ((h, anchor), p) in misses {
            let now = (self.clock)();
            let at = anchor.map_or(MlsDoorAt::Now(now), |c| MlsDoorAt::Commit(RowId(c)));
            let read = match self.store.mls_door_read(&p, at).await {
                Ok(r) => r,
                Err(e) => {
                    (self.counter)(MLS_DOOR_READ_UNAVAILABLE);
                    tracing::debug!(
                        token = MLS_DOOR_READ_UNAVAILABLE,
                        error = %e,
                        "the store did not read a presented vouch; asked again on the next miss"
                    );
                    continue;
                }
            };
            let (answer, at_ms) = match read {
                MlsDoorRead::Waits => continue,
                MlsDoorRead::Refused(r) => (Answer::Refused(r), now),
                MlsDoorRead::Read(d) => {
                    let at_ms = d.at_ms;
                    (
                        Answer::Read(
                            Box::new((
                                d.row,
                                VouchSigner {
                                    key: d.signer,
                                    device: d.device,
                                    room_key: d.room_key,
                                },
                            )),
                            d.withdrawn,
                        ),
                        at_ms,
                    )
                }
            };
            let mut inner = self.inner();
            if let Answer::Read(rs, _) = &answer {
                if inner.who.insert(h, (rs.0.clone(), rs.1.clone())).is_none() {
                    inner.who_order.push_back(h);
                }
                while inner.who_order.len() > FIXED_MAX {
                    if let Some(old) = inner.who_order.pop_front() {
                        inner.who.remove(&old);
                    }
                }
            }
            if let Some(c) = anchor {
                if inner.fixed.insert((h, c), (answer, at_ms)).is_none() {
                    inner.fixed_order.push_back((h, c));
                }
                while inner.fixed_order.len() > FIXED_MAX {
                    if let Some(old) = inner.fixed_order.pop_front() {
                        inner.fixed.remove(&old);
                    }
                }
            } else {
                inner.now.insert(h, (answer, now));
                // Expired answers go as new ones come.
                inner
                    .now
                    .retain(|_, (_, read)| now.saturating_sub(*read) < NOW_TTL_MS);
            }
            read_any = true;
        }
        read_any
    }
}
