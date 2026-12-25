//! A device that leaves a room for good (CIRISEdge#1202).
//!
//! What it held of the room goes, at once and at rest: the seat, the groups of
//! the chat and of every call with all their epochs, the leaf key, the
//! KeyPackages' secrets, and the records that would place owed rows after a
//! restart. No round reads a Welcome or a Commit of a room without a seat. Kept
//! are only the marks of KeyPackages used up, row ids and times: a device that
//! comes back must not offer one again.
//!
//! The others learn of it by a row they know already: the withdrawal of the
//! vouch the device's leaf stands on (CC 5.1). The next Commit removes the
//! leaf, and no KeyPackage made under that vouch passes the check at use, so
//! none has to be withdrawn by itself. An MLS Remove proposal is not used:
//! nothing carries one. The room's own reading (a resignation, a removal) is
//! the host's row and does the same for a device that cannot place its own.

use super::*;

/// This device left a room: it holds no seat, group or secret of it.
pub const MLS_SEAT_LEFT: &str = "mls_seat_left";
/// It could not place the withdrawal of its vouch (the store, the signer): the
/// others remove its leaf when the room's roster says so.
pub const MLS_LEAVE_NOT_TOLD: &str = "mls_leave_not_told";

impl MlsWire {
    /// This device leaves `room`: it withdraws its vouch there, and drops its
    /// seat, every group of the room and every secret of them, also at rest.
    /// The host leaves a running call first, and installs the seat no more. A
    /// room this device has no seat in is cleared the same way; a call that
    /// failed is made again.
    ///
    /// # Errors
    /// The sealed state: something of the room may still be there.
    pub async fn leave_seat(&self, room: &str, now_world: u64) -> Result<(), MlsWireError> {
        let mut rt = self.rt.lock().await;
        self.leave_room(&mut rt, room, now_world).await
    }

    /// Leave the rooms whose roster said that this member is out, where the
    /// store reads it so too: a head the host read may be one of several, and a
    /// device drops nothing on a word that another head takes back.
    pub(super) async fn leave_where_out(&self, rt: &mut Rt, rooms: &[String], now_world: u64) {
        for room in rooms {
            let Some(device) = rt
                .rooms
                .get(room)
                .filter(|r| r.leave_due)
                .and_then(|r| r.seat.as_ref())
                .map(|s| s.signer.pen().device)
            else {
                continue;
            };
            match self.store.mls_device_seated(room, &device).await {
                Ok(MlsRead::Answer(false)) => {
                    if let Err(e) = self.leave_room(rt, room, now_world).await {
                        self.bump(MLS_WIRE_STORE_UNAVAILABLE);
                        tracing::debug!(error = %e, "a room left is not cleared yet; tried again");
                    }
                }
                Ok(MlsRead::Answer(true)) => {
                    if let Some(r) = rt.rooms.get_mut(room) {
                        r.leave_due = false;
                    }
                }
                // Not known yet: asked again on the next full round.
                Ok(MlsRead::Waits(_)) | Err(_) => {}
            }
        }
    }

    async fn leave_room(
        &self,
        rt: &mut Rt,
        room: &str,
        now_world: u64,
    ) -> Result<(), MlsWireError> {
        let held = self.held_groups(rt, room).await?;
        self.withdraw_own_vouch(rt, room, now_world).await;
        let state = |e: crate::rooms::store::StoreFault| MlsWireError::State(e.to_string());
        // The groups first and the leaf last: a call that failed half way
        // still finds the rest.
        for gref in &held {
            let slot = gref.slot()?;
            rt.seen.remove(&slot);
            self.groups.evict(gref).await;
            self.groups
                .store()
                .forget_every_place(&slot)
                .await
                .map_err(|e| MlsWireError::State(e.to_string()))?;
            for ns in [NS_JOIN_OWED, NS_START, NS_FORK_TOLD] {
                self.kv.delete(ns, &mark_key(gref)?).await.map_err(state)?;
            }
            self.delete_under(NS_INTENT, slot.as_bytes()).await?;
        }
        let under = ends::room_key(room, "");
        for ns in [NS_KP, ends::NS_ASKED, calls::NS_CALL] {
            self.delete_under(ns, &under).await?;
        }
        let mut names = vec![room.to_owned()];
        for gref in &held {
            names.push(gref.slot()?);
        }
        for (k, _) in self.kv.list(NS_UNREAD, b"").await.map_err(state)? {
            if names.iter().any(|n| unread_of(&k, n)) {
                self.kv.delete(NS_UNREAD, &k).await.map_err(state)?;
            }
        }
        for ns in [ends::NS_ASK, ends::NS_LOST, calls::NS_LAST_CALL, NS_LEAF] {
            self.kv.delete(ns, room.as_bytes()).await.map_err(state)?;
        }
        // Dropped last: the member's signer and the secret its Welcomes open
        // with, and each call's keys.
        if let Some(r) = rt.rooms.remove(room) {
            self.bump(MLS_SEAT_LEFT);
            if !r.left {
                rt.events.push(MlsOut::Left {
                    group: GroupRef::Chat {
                        room: room.to_owned(),
                    },
                });
            }
        }
        Ok(())
    }

    /// The chat group and the groups of the calls this device knows in `room`,
    /// held or not.
    async fn held_groups(&self, rt: &Rt, room: &str) -> Result<Vec<GroupRef>, MlsWireError> {
        let kept = self
            .kv
            .list(calls::NS_CALL, &ends::room_key(room, ""))
            .await
            .map_err(|e| MlsWireError::State(e.to_string()))?;
        let mut ids: BTreeSet<CallId> = kept
            .iter()
            .filter_map(|(k, _)| hex::decode(&k[room.len() + 1..]).ok())
            .filter_map(|b| <[u8; 32]>::try_from(b).ok())
            .map(CallId)
            .collect();
        ids.extend(rt.rooms.get(room).into_iter().flat_map(|r| r.calls.keys()));
        let mut out = vec![GroupRef::Chat {
            room: room.to_owned(),
        }];
        out.extend(ids.into_iter().map(|call| GroupRef::Call {
            room: room.to_owned(),
            call,
        }));
        Ok(out)
    }

    /// Withdraw the vouch this device's leaf has in `room`. Leaving does not
    /// wait for it: a person can always leave.
    async fn withdraw_own_vouch(&self, rt: &mut Rt, room: &str, now_world: u64) {
        let Some((seat, leaf)) = rt
            .rooms
            .get(room)
            .and_then(|r| Some((r.seat.clone()?, r.leaf.as_ref()?.presentation.clone())))
        else {
            return;
        };
        let at = MlsRoomRef {
            kind: seat.kind,
            group: room.to_owned(),
        };
        let signed = self
            .rows
            .sign_withdrawal(
                seat.signer.as_ref(),
                seat.voice,
                leaf.as_bytes(),
                &at,
                now_world,
            )
            .await;
        match signed {
            Ok(SignedWithdrawal::Signed(st)) => match self.rows.put_signed(st, Vec::new()).await {
                // Counts a row the store did not keep.
                Ok(put) => drop(self.kept(&put.outcome, MLS_LEAVE_NOT_TOLD)),
                Err(_) => self.bump(MLS_LEAVE_NOT_TOLD),
            },
            // It asked to be added again and is not back: that withdrawal ends
            // its old leaf, and nothing of the new one is left here.
            Ok(SignedWithdrawal::Unanswered(_)) => {}
            Err(_) => self.bump(MLS_LEAVE_NOT_TOLD),
        }
    }

    async fn delete_under(&self, ns: &str, prefix: &[u8]) -> Result<(), MlsWireError> {
        let state = |e: crate::rooms::store::StoreFault| MlsWireError::State(e.to_string());
        for (k, _) in self.kv.list(ns, prefix).await.map_err(state)? {
            self.kv.delete(ns, &k).await.map_err(state)?;
        }
        Ok(())
    }
}

/// Whether the unread record at `k` ([`NS_UNREAD`]) is one of `name`'s, a room
/// or a group's slot: its key is the name, or begins with it and a slash.
fn unread_of(k: &[u8], name: &str) -> bool {
    let Some(at) = k.iter().position(|b| *b == 0) else {
        return false;
    };
    k[at + 1..]
        .strip_prefix(name.as_bytes())
        .is_some_and(|rest| matches!(rest.first(), Some(0 | b'/')))
}
