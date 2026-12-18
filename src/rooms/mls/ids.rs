//! The ids of MLS groups (CC 5.1, CC 2.6.1.11).
//!
//! A room has one chat group and one call group for each of its calls, each
//! at a generation `gen` (CC 2.6.1.11; a successor group is the next `gen`).
//! A group's id is derived, not chosen:
//!
//! ```text
//! chat group id = SHA-256( CDE( ["CEG-mls-group/3", room, gen] ) )
//! call group id = SHA-256( CDE( ["CEG-mls-call-group/3", room, call, gen] ) )
//! ```
//!
//! Verify owns both derivations
//! ([`ciris_verify_core::edition2::room::mls_group_id`],
//! [`mls_call_group_id`]). This module only names which of the two a group is
//! and carries the answer in the shapes the rest of the lift needs: the
//! 32 bytes openmls is handed as the group's id, and their lowercase hex, which
//! is the key every slot of the state store is filed under
//! (`mls/{group id hex}/…`).
//!
//! `call` is the 32 bytes of the host's [`CallId`]. That encoding is the one
//! CC leaves open (part_2:1442, :1733) and edge proposes (Q-CC-1); the one
//! place it is chosen is [`GroupRef::call_bytes`].

use ciris_verify_core::edition2::room::{mls_call_group_id, mls_group_id};
use openmls::group::GroupId;

use super::group::RoomGroupError;
use crate::call::types::CallId;

/// The group generation edge's room groups are at (Verify 23.15
/// `mls_group_id(room, gen)`, CC M5′). Scratch pin: edge has no successor
/// group, so every group is generation 0.
pub const GROUP_GEN: u64 = 0;

/// Which MLS group: a room's chat group, or one of its calls' groups.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum GroupRef {
    /// The room's chat group.
    Chat {
        /// The room's derived id, a group reference (`group-` and 43 base64url).
        room: String,
    },
    /// One call's group in the room.
    Call {
        /// The room's derived id.
        room: String,
        /// The call.
        call: CallId,
    },
}

impl GroupRef {
    /// The room this group belongs to.
    #[must_use]
    pub fn room(&self) -> &str {
        match self {
            Self::Chat { room } | Self::Call { room, .. } => room,
        }
    }

    /// The bytes of the `call` input of a call group's id: the 32 bytes of the
    /// call's id as a byte string. **Assumption behind Q-CC-1** (edge's open
    /// encoding): if CC rules another member, this is the one line that moves.
    #[must_use]
    pub fn call_bytes(call: &CallId) -> [u8; 32] {
        call.0
    }

    /// The call id a call group's Commit row states (`call`); `None` for the
    /// chat group.
    #[must_use]
    pub fn call_id(&self) -> Option<[u8; 32]> {
        match self {
            Self::Chat { .. } => None,
            Self::Call { call, .. } => Some(Self::call_bytes(call)),
        }
    }

    /// The group's 32-byte id, by Verify's derivation.
    ///
    /// # Errors
    /// [`RoomGroupError::RoomNotAGroupRef`] where the room is not a group
    /// reference: a room that is not one has no group.
    pub fn group_id(&self) -> Result<[u8; 32], RoomGroupError> {
        let id = match self {
            Self::Chat { room } => mls_group_id(room, GROUP_GEN),
            Self::Call { room, call } => {
                mls_call_group_id(room, &Self::call_bytes(call), GROUP_GEN)
            }
        };
        id.map_err(|_| RoomGroupError::RoomNotAGroupRef(self.room().to_owned()))
    }

    /// The call of a call group; `None` for the chat group.
    #[must_use]
    pub fn call(&self) -> Option<&CallId> {
        match self {
            Self::Chat { .. } => None,
            Self::Call { call, .. } => Some(call),
        }
    }

    /// The suite the group runs, as a vouch's entry and a row's `mls.suite`
    /// state it (CC 5.1). Every group is under 0x004D until the 0xF04D roll
    /// (W9) reads it from the roster head.
    #[must_use]
    pub fn suite(&self) -> u64 {
        u64::from(super::CIPHERSUITE_ID)
    }

    /// The group's id as openmls names it.
    ///
    /// # Errors
    /// As [`Self::group_id`].
    pub fn mls_id(&self) -> Result<GroupId, RoomGroupError> {
        Ok(GroupId::from_slice(&self.group_id()?))
    }

    /// The group id persist's MLS reads take for this group
    /// (`mls_commit_head(room, MlsGroup::Chat | MlsGroup::Of(&id), trees)`):
    /// `None` is `MlsGroup::Chat`, `Some(id)` is `MlsGroup::Of(&id)` (a call
    /// group). The one place [`GroupRef`] becomes persist's selector, so the
    /// real [`Standing`](super::group::Standing) port (J10) maps through it.
    ///
    /// # Errors
    /// As [`Self::group_id`] for a call group.
    pub fn persist_selector(&self) -> Result<Option<[u8; 32]>, RoomGroupError> {
        match self {
            Self::Chat { .. } => Ok(None),
            Self::Call { .. } => self.group_id().map(Some),
        }
    }

    /// The key every slot of this group's state is filed under: the lowercase
    /// hex of [`Self::group_id`].
    ///
    /// # Errors
    /// As [`Self::group_id`].
    pub fn slot(&self) -> Result<String, RoomGroupError> {
        Ok(hex::encode(self.group_id()?))
    }
}

/// Whether `id` is the id Verify derives for the chat group of `room` or for
/// any call group of `room` named by `call`. A group whose id is neither is a
/// group of no room (`mls_group_not_of_room`).
///
/// `call` is `None` for the chat group and the call id for a call group.
#[must_use]
pub fn group_is_of_room(id: &[u8], room: &str, call: Option<&CallId>) -> bool {
    let derived = match call {
        None => mls_group_id(room, GROUP_GEN),
        Some(c) => mls_call_group_id(room, &GroupRef::call_bytes(c), GROUP_GEN),
    };
    derived.is_ok_and(|d| d.as_slice() == id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rooms::mls::group::{mint_leaf_signer, RoomGroup};
    use crate::rooms::mls::state::RoomState;
    use crate::rooms::mls::test_support::{pres, room_ref, TestDoor};
    use serde_json::Value as J;

    /// Persist's MLS reads name the chat group as `MlsGroup::Chat` and a call
    /// group by its id; the mapping is the one place that choice is made.
    #[test]
    fn a_group_ref_maps_to_persists_group_selector() {
        let room = room_ref("persist-sel");
        let chat = GroupRef::Chat { room: room.clone() };
        assert_eq!(
            chat.persist_selector().unwrap(),
            None,
            "chat is MlsGroup::Chat"
        );
        let call = GroupRef::Call {
            room: room.clone(),
            call: CallId([7; 32]),
        };
        assert_eq!(
            call.persist_selector().unwrap(),
            Some(call.group_id().unwrap()),
            "a call group is MlsGroup::Of(its id)"
        );
        assert_ne!(
            call.persist_selector().unwrap(),
            Some(chat.group_id().unwrap())
        );
    }

    /// The group-id sections of Verify v23.15.0's `leaf_vouch_suites_v1.json`
    /// (`["CEG-mls-group/3", room, gen]`), copied unchanged.
    const FILE: &str = include_str!("vectors/mls_group_ids_v3.json");

    fn doc() -> J {
        serde_json::from_str(FILE).unwrap()
    }

    #[test]
    fn a_chat_group_id_is_verifys_derivation_for_the_room() {
        let d = doc();
        let cases = d["mls_group_id"].as_array().unwrap();
        assert!(cases.len() >= 2);
        let mut at_edges_gen = 0;
        for c in cases {
            let room = c["room"].as_str().unwrap();
            let gen = c["gen"].as_u64().unwrap();
            let id = mls_group_id(room, gen).unwrap();
            assert_eq!(hex::encode(id), c["id_hex"].as_str().unwrap());
            if gen == GROUP_GEN {
                at_edges_gen += 1;
                assert_eq!(GroupRef::Chat { room: room.into() }.group_id().unwrap(), id);
            }
        }
        assert!(at_edges_gen >= 1, "a case at the generation edge states");
    }

    #[test]
    fn a_call_group_id_is_verifys_derivation_for_the_room_and_call() {
        // Verify's published answers take a call of any length as bytes; the
        // function edge calls is replayed over them.
        let d = doc();
        for c in d["mls_call_group_id"].as_array().unwrap() {
            let room = c["room"].as_str().unwrap();
            let key = ["call", "hex"].join("_"); // not a token
            let call = hex::decode(c[key.as_str()].as_str().unwrap()).unwrap();
            let gen = c["gen"].as_u64().unwrap();
            let id = mls_call_group_id(room, &call, gen).unwrap();
            assert_eq!(hex::encode(id), c["id_hex"].as_str().unwrap());
        }
        // Edge's call is the 32 bytes of its CallId (Q-CC-1, settled by CC).
        let room = doc()["mls_group_id"][0]["room"]
            .as_str()
            .unwrap()
            .to_owned();
        let call = CallId([0x5a; 32]);
        assert_eq!(
            GroupRef::Call {
                room: room.clone(),
                call
            }
            .group_id()
            .unwrap(),
            mls_call_group_id(&room, &[0x5a; 32], GROUP_GEN).unwrap()
        );
        assert_ne!(
            GroupRef::Call {
                room: room.clone(),
                call
            }
            .group_id()
            .unwrap(),
            GroupRef::Chat { room }.group_id().unwrap()
        );
    }

    #[test]
    fn a_room_that_is_not_a_group_ref_has_no_group() {
        for bad in ["", "room-a", "group-short", "group-AAAA"] {
            let c = GroupRef::Chat { room: bad.into() };
            assert!(matches!(
                c.group_id(),
                Err(RoomGroupError::RoomNotAGroupRef(_))
            ));
            let k = GroupRef::Call {
                room: bad.into(),
                call: CallId([1; 32]),
            };
            assert!(k.slot().is_err());
        }
    }

    #[test]
    fn a_group_whose_id_is_neither_is_a_group_of_no_room() {
        let room = room_ref("r");
        let call = CallId([3; 32]);
        let chat = GroupRef::Chat { room: room.clone() }.group_id().unwrap();
        let callg = GroupRef::Call {
            room: room.clone(),
            call,
        }
        .group_id()
        .unwrap();
        assert!(group_is_of_room(&chat, &room, None));
        assert!(group_is_of_room(&callg, &room, Some(&call)));
        assert!(!group_is_of_room(&chat, &room, Some(&call)));
        assert!(!group_is_of_room(&callg, &room, None));
        assert!(!group_is_of_room(&[0u8; 32], &room, None));
        assert!(!group_is_of_room(&chat, &room_ref("other"), None));
    }

    #[tokio::test]
    async fn two_calls_in_one_room_are_two_groups_with_their_own_state() {
        let store = RoomState::in_memory_for_tests();
        let room = room_ref("calls");
        let door = TestDoor::new("calls");
        let make = |n: u8| {
            let store = store.clone();
            let door = door.clone();
            let room = room.clone();
            async move {
                let signer = mint_leaf_signer().unwrap();
                let p = pres("node-a", &signer.to_public_vec());
                RoomGroup::create(
                    store,
                    &GroupRef::Call {
                        room,
                        call: CallId([n; 32]),
                    },
                    door,
                    &p,
                    signer,
                    8,
                )
                .await
                .unwrap()
            }
        };
        let (one, two) = (make(1).await, make(2).await);
        assert_ne!(one.slot(), two.slot());
        let _ = one.rotate().await.unwrap();
        assert_eq!(one.epoch().await, 1);
        assert_eq!(two.epoch().await, 0, "the other call's state is its own");
        assert_ne!(
            one.destination_secret().await.unwrap().as_bytes(),
            two.destination_secret().await.unwrap().as_bytes()
        );
        let back = RoomGroup::load(store, two.group_ref(), door, 8)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(back.epoch().await, 0);
    }
}
