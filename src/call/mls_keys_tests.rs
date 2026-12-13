//! Calls on the call group's exporter (J9): two and three in-process call
//! groups exchange their handshake bytes directly; no store, no wire.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::too_many_lines
)]

use std::sync::Arc;

use super::*;
use crate::call::auth::{CodecMap, CodecToken, Framing, StreamKeyBinding, StreamKind};
use crate::call::core::{
    CallCore, CallEvent, CallStart, CoreIn, CoreOut, HostCmd, Roster, RosterMember,
};
use crate::call::inner::seal_inner;
use crate::call::keys::{open_chunk, KeyError, OwnKeys};
use crate::call::testkit::composite;
use crate::call::types::{CallId, LayerPolicy};
use crate::rooms::mls::group::{MemStanding, RoomCommit, RoomGroup, RowId, StandingAnswer};
use crate::rooms::mls::ids::GroupRef;
use crate::rooms::mls::state::RoomState;
use crate::rooms::mls::stream_key::stream_dek as group_stream_dek;
use crate::rooms::mls::test_support::{apply, joined, leaf, rid, room_ref, t_mint, TestDoor};

/// One call: its call group at each member, each member's key table, and the
/// standing reading every member shares.
struct Call {
    room: RoomRef,
    groups: Vec<RoomGroup>,
    keys: Vec<MlsCallKeys>,
    std: Arc<MemStanding>,
    /// The row every member is at.
    head: RowId,
}

fn me(name: &str) -> PeerRef {
    PeerRef::new(name)
}

fn sid(n: u8) -> StreamId {
    StreamId([n; 32])
}

/// `members[0]` founds the call group of a room and adds the others one by one;
/// every member applies every Add; the last Add stands.
async fn call_of(name: &str, members: &[&str]) -> Call {
    let text = room_ref(name);
    let gref = GroupRef::Call {
        room: text.clone(),
        call: CallId([7; 32]),
    };
    let door = TestDoor::new_in(&text);
    let (signer, p) = leaf(members[0]);
    let founder = RoomGroup::create(
        RoomState::in_memory_for_tests(),
        &gref,
        door.clone(),
        &p,
        signer,
        8,
    )
    .await
    .unwrap();
    let mut groups = vec![founder];
    let mut last: Option<RoomCommit> = None;
    for m in &members[1..] {
        let (material, kp) = t_mint(m).unwrap();
        let add = groups[0].add_member(m, kp).await.unwrap();
        for g in &groups[1..] {
            let _ = apply(g, &add).await.unwrap();
        }
        let j = RoomGroup::join(
            RoomState::in_memory_for_tests(),
            &gref,
            door.clone(),
            material,
            add.welcome().unwrap(),
            8,
        )
        .await
        .unwrap();
        joined(&j, &add).await;
        groups.push(j);
        last = Some(add);
    }
    let std = MemStanding::new();
    for g in &groups {
        g.set_standing(std.clone()).await;
    }
    let head = rid(last.as_ref().expect("at least two members"));
    std.set(head, StandingAnswer::Stands);
    Call {
        room: Arc::from(text.as_str()),
        keys: members.iter().map(|_| MlsCallKeys::new()).collect(),
        groups,
        std,
        head,
    }
}

impl Call {
    /// Member `i` refreshes its table from its group.
    async fn refresh(&self, i: usize) -> Refresh {
        self.keys[i].refresh(&self.groups[i]).await.unwrap()
    }

    /// Member `i` seals chunk `seq` of `stream` at `epoch`.
    fn seal(&self, i: usize, name: &str, stream: StreamId, epoch: u64, text: &str) -> Vec<u8> {
        let key = KeyName {
            room: self.room.clone(),
            minter: me(name),
            epoch,
        };
        let dek = self.keys[i].stream_dek(&key, &stream).unwrap();
        seal_inner(&dek, stream, epoch, 0, false, text.as_bytes()).unwrap()
    }

    /// Member `i` opens `publisher`'s chunk.
    fn open(
        &self,
        i: usize,
        publisher: &str,
        stream: StreamId,
        epoch: u64,
        ct: &[u8],
    ) -> Result<Vec<u8>, KeyError> {
        open_chunk(
            &self.keys[i],
            &self.room,
            &me(publisher),
            stream,
            epoch,
            0,
            ct,
        )
        .map(|o| o.plaintext)
    }

    fn held(&self, i: usize, epoch: u64) -> bool {
        self.keys[i].holds(&KeyName {
            room: self.room.clone(),
            minter: me("anyone"),
            epoch,
        })
    }
}

fn rolled(r: Refresh) -> EpochRoll {
    match r {
        Refresh::Roll(roll) => roll,
        other => panic!("expected a roll, got {other:?}"),
    }
}

#[tokio::test]
async fn two_members_open_each_others_chunks_under_the_call_groups_dek() {
    let c = call_of("j9-two", &["node-a", "node-b"]).await;
    let (ra, rb) = (rolled(c.refresh(0).await), rolled(c.refresh(1).await));
    let epoch = c.groups[0].epoch().await;
    assert_eq!((ra.epoch, rb.epoch), (epoch, epoch));
    assert_eq!(ra.members, vec![me("node-a"), me("node-b")]);
    let (sa, sb) = (sid(0xa1), sid(0xb2));
    let from_a = c.seal(0, "node-a", sa, epoch, "from a");
    let from_b = c.seal(1, "node-b", sb, epoch, "from b");
    assert_eq!(c.open(1, "node-a", sa, epoch, &from_a).unwrap(), b"from a");
    assert_eq!(c.open(0, "node-b", sb, epoch, &from_b).unwrap(), b"from b");
    // The DEK is Verify's derivation over the group's exporter: what the group
    // itself derives for the stream at this epoch.
    let (e, dek) = group_stream_dek(&c.groups[0], sa).await.unwrap().unwrap();
    assert_eq!(e, epoch);
    let ours = c.keys[0]
        .stream_dek(&ra.key_name(&me("node-a")), &sa)
        .unwrap();
    assert_eq!(
        seal_inner(&ours, sa, epoch, 0, false, b"probe").unwrap(),
        seal_inner(&StreamDek::new(*dek), sa, epoch, 0, false, b"probe").unwrap()
    );
    // The minter names no key: one DEK per stream and epoch, whoever asks.
    assert_eq!(
        c.open(1, "someone-else", sa, epoch, &from_a).unwrap(),
        b"from a"
    );
    assert_eq!(c.keys[0].count(token::SEED_INSTALLED), 1);
}

#[tokio::test]
async fn a_member_removed_at_the_next_epoch_cannot_open_its_chunks() {
    let c = call_of("j9-removed", &["node-a", "node-b", "node-c"]).await;
    for i in 0..3 {
        let _ = rolled(c.refresh(i).await);
    }
    let before = c.groups[0].epoch().await;
    let s = sid(0x33);
    let old = c.seal(0, "node-a", s, before, "before");
    assert_eq!(c.open(2, "node-a", s, before, &old).unwrap(), b"before");
    // A removes C; B applies it; the removal stands.
    let rem = c.groups[0].remove_member("node-c").await.unwrap();
    let _ = apply(&c.groups[1], &rem).await.unwrap();
    c.std.set(rid(&rem), StandingAnswer::Stands);
    let (ra, rb) = (rolled(c.refresh(0).await), rolled(c.refresh(1).await));
    assert_eq!(ra.epoch, before + 1);
    assert_eq!(rb.epoch, before + 1);
    assert_eq!(ra.members, vec![me("node-a"), me("node-b")]);
    // C's table is where it was: it never applies its own removal.
    assert_eq!(c.refresh(2).await, Refresh::Held);
    let after = c.seal(0, "node-a", s, before + 1, "after");
    assert_eq!(
        c.open(1, "node-a", s, before + 1, &after).unwrap(),
        b"after"
    );
    assert_eq!(
        c.open(2, "node-a", s, before + 1, &after).unwrap_err(),
        KeyError::EpochNotHeld
    );
    // Its old epoch's key does not open the new epoch's chunk either.
    assert!(c.open(2, "node-a", s, before, &after).is_err());
}

/// CC part_5:490 (Q-CC-3): a stream binding's `epoch` is the call group's
/// epoch, at publish and at every roll the group drives.
#[tokio::test]
async fn the_binding_epoch_is_the_call_groups_epoch() {
    let c = call_of("j9-binding", &["node-a", "node-b"]).await;
    let roll = rolled(c.refresh(0).await);
    let roster = Roster {
        version: 1,
        members: ["node-a", "node-b"]
            .iter()
            .enumerate()
            .map(|(i, n)| RosterMember {
                peer: me(n),
                thumbprint: [u8::try_from(i + 1).unwrap(); 32],
                key: Box::new(composite(u8::try_from(i + 1).unwrap()).public_key().clone()),
            })
            .collect(),
    };
    let mut core = CallCore::new(
        CallStart {
            room: c.room.clone(),
            call_id: CallId([7; 32]),
            me: me("node-a"),
            signer: Arc::new(composite(1)),
            key: roll.key_name(&me("node-a")),
            roster,
            attendees: vec![me("node-a"), me("node-b")],
            relay: true,
            layers: LayerPolicy::UNCAPPED,
        },
        0x9,
    )
    .unwrap();
    let mut out = Vec::new();
    core.handle(
        1_000,
        CoreIn::Host(HostCmd::Publish {
            codecs: CodecMap::new([CodecToken::Opus]).unwrap(),
            framing: Framing::None,
            kind: StreamKind::Media,
        }),
        &c.keys[0],
        &mut out,
    );
    let stream = out
        .iter()
        .find_map(|o| match o {
            CoreOut::Event(CallEvent::TrackPublished { stream }) => Some(*stream),
            _ => None,
        })
        .expect("published");
    let epoch_of = |core: &CallCore| {
        StreamKeyBinding::parse(core.own_binding(stream).unwrap())
            .unwrap()
            .binding
            .epoch
    };
    assert_eq!(epoch_of(&core), c.groups[0].epoch().await);

    // The group's epoch changes: the roll it drives carries the new epoch.
    let rot = c.groups[0].rotate().await.unwrap();
    c.std.set(rid(&rot), StandingAnswer::Stands);
    let next = rolled(c.refresh(0).await);
    assert_eq!(next.epoch, c.groups[0].epoch().await);
    let mut out = Vec::new();
    core.handle(
        1_010,
        CoreIn::Host(HostCmd::RollEpoch {
            key: next.key_name(&me("node-a")),
            members: next.members.clone(),
        }),
        &c.keys[0],
        &mut out,
    );
    assert_eq!(epoch_of(&core), c.groups[0].epoch().await);
    assert!(out.iter().any(|o| matches!(
        o,
        CoreOut::Event(CallEvent::KeyRolled { epoch }) if *epoch == next.epoch
    )));
}

#[tokio::test]
async fn an_older_epoch_binding_is_accepted_while_both_epochs_are_held_and_no_removal_is_pending() {
    let c = call_of("j9-older", &["node-a", "node-b"]).await;
    let _ = rolled(c.refresh(0).await);
    let _ = rolled(c.refresh(1).await);
    let e0 = c.groups[0].epoch().await;
    let s = sid(0x44);
    let old = c.seal(0, "node-a", s, e0, "in flight");
    // B rotates; A applies; it stands: both roll to the next epoch.
    let rot = c.groups[1].rotate().await.unwrap();
    let _ = apply(&c.groups[0], &rot).await.unwrap();
    c.std.set(rid(&rot), StandingAnswer::Stands);
    let _ = rolled(c.refresh(0).await);
    let _ = rolled(c.refresh(1).await);
    // Both epochs are held: a chunk of the older one still opens.
    assert!(c.held(1, e0) && c.held(1, e0 + 1));
    assert_eq!(c.open(1, "node-a", s, e0, &old).unwrap(), b"in flight");
    // A third epoch: the oldest seed goes, counted.
    let rot2 = c.groups[1].rotate().await.unwrap();
    c.std.set(rid(&rot2), StandingAnswer::Stands);
    let _ = rolled(c.refresh(1).await);
    assert!(!c.held(1, e0) && c.held(1, e0 + 1) && c.held(1, e0 + 2));
    assert_eq!(
        c.open(1, "node-a", s, e0, &old).unwrap_err(),
        KeyError::EpochNotHeld
    );
    assert_eq!(c.keys[1].count(token::SEED_EVICTED), 1);
}

/// K-3, the kernel's strict reading: from the moment a removal is pending at
/// the current epoch's head until a Commit stands at the new head, no epoch's
/// key is used: nothing is sealed, nothing opens, and the previous epoch's key
/// is not a fallback. The pause is counted once, when it starts.
#[tokio::test]
async fn no_epochs_key_is_used_to_seal_or_open_while_a_removal_is_pending_from_its_head() {
    let c = call_of("j9-pause", &["node-a", "node-b", "node-c"]).await;
    let _ = rolled(c.refresh(1).await);
    let rot = c.groups[0].rotate().await.unwrap();
    let _ = apply(&c.groups[1], &rot).await.unwrap();
    c.std.set(rid(&rot), StandingAnswer::Stands);
    let roll = rolled(c.refresh(1).await);
    let (e0, e1) = (roll.epoch - 1, roll.epoch);
    assert!(c.held(1, e0) && c.held(1, e1), "two epochs held");
    let s = sid(0x55);
    let name = roll.key_name(&me("node-b"));
    let sealed_before = c.seal(1, "node-b", s, e1, "before the pause");

    // The roster's head moves past a removal of C: pending at this epoch's head.
    c.std.set_removal_pending(rid(&rot), true);
    assert_eq!(c.refresh(1).await, Refresh::Paused(Pause::RemovalPending));
    assert!(
        !c.held(1, e1) && !c.held(1, e0),
        "no epoch's key, none older"
    );
    assert!(c.keys[1].stream_dek(&name, &s).is_none());
    assert!(OwnKeys::new(name.clone())
        .seal_key(&c.keys[1], &s)
        .is_none());
    assert_eq!(
        c.open(1, "node-b", s, e1, &sealed_before).unwrap_err(),
        KeyError::EpochNotHeld
    );
    assert_eq!(c.keys[1].key_name(&c.room, &me("node-b")), None);
    assert_eq!(c.keys[1].count(token::PAUSED_REMOVAL_PENDING), 1);
    // Still pending: still paused, not counted again.
    assert_eq!(c.refresh(1).await, Refresh::Paused(Pause::RemovalPending));
    assert_eq!(c.keys[1].count(token::PAUSED_REMOVAL_PENDING), 1);
    // The pause is its own token, never the per-chunk miss.
    assert_eq!(c.keys[1].count("call_key_not_held"), 0);

    // The Commit that realises the removal stands at the new head: the call
    // resumes at the new epoch, without C, and the old epochs stay gone.
    let rem = c.groups[0].remove_member("node-c").await.unwrap();
    let _ = apply(&c.groups[1], &rem).await.unwrap();
    c.std.set(rid(&rem), StandingAnswer::Stands);
    let back = rolled(c.refresh(1).await);
    assert_eq!(back.epoch, e1 + 1);
    assert_eq!(back.members, vec![me("node-a"), me("node-b")]);
    assert!(c.held(1, e1 + 1) && !c.held(1, e1) && !c.held(1, e0));
    // A second removal pending is a second pause.
    c.std.set_removal_pending(rid(&rem), true);
    assert_eq!(c.refresh(1).await, Refresh::Paused(Pause::RemovalPending));
    assert_eq!(c.keys[1].count(token::PAUSED_REMOVAL_PENDING), 2);
}

/// A pause lifted at the epoch the call is already at resumes the key without
/// a roll: a roll would restart the stream's chunk numbers under the same key.
#[tokio::test]
async fn a_pause_lifted_at_the_same_epoch_resumes_without_a_roll() {
    let c = call_of("j9-resume", &["node-a", "node-b"]).await;
    let roll = rolled(c.refresh(0).await);
    c.std.set_removal_pending(c.head, true);
    assert_eq!(c.refresh(0).await, Refresh::Paused(Pause::RemovalPending));
    assert!(!c.held(0, roll.epoch));
    c.std.set_removal_pending(c.head, false);
    assert_eq!(c.refresh(0).await, Refresh::Resumed);
    assert!(c.held(0, roll.epoch));
    assert_eq!(c.refresh(0).await, Refresh::Held);
}

/// CC 5.1 R20: a call's media key is derived only from a standing branch.
#[tokio::test]
async fn a_call_key_is_not_held_on_a_branch_that_does_not_stand() {
    let c = call_of("j9-branch", &["node-a", "node-b"]).await;
    c.std.set(c.head, StandingAnswer::DoesNot);
    assert_eq!(c.refresh(0).await, Refresh::Paused(Pause::NotStanding));
    let epoch = c.groups[0].epoch().await;
    assert!(!c.held(0, epoch));
    assert_eq!(c.keys[0].key_name(&c.room, &me("node-a")), None);
    assert_eq!(c.keys[0].call_members(&c.room), CallMembers::Waiting);
    assert_eq!(c.keys[0].count(token::PAUSED_NOT_STANDING), 1);
    // It stands: the key is held.
    c.std.set(c.head, StandingAnswer::Stands);
    let _ = rolled(c.refresh(0).await);
    assert!(c.held(0, epoch));
    assert_eq!(
        c.keys[0].call_members(&c.room),
        CallMembers::Of(vec![me("node-a"), me("node-b")])
    );
    // It waits on a row: no key again, the members still known.
    c.std.set(c.head, StandingAnswer::Waits([9; 32]));
    assert_eq!(c.refresh(0).await, Refresh::Paused(Pause::NotStanding));
    assert!(!c.held(0, epoch));
    assert!(matches!(
        c.keys[0].call_members(&c.room),
        CallMembers::Of(_)
    ));
}

/// A call is keyed by its call group only: a room's chat group fills nothing.
#[tokio::test]
async fn a_chat_group_keys_no_call() {
    let text = room_ref("j9-chat");
    let gref = GroupRef::Chat { room: text.clone() };
    let (signer, p) = leaf("node-a");
    let chat = RoomGroup::create(
        RoomState::in_memory_for_tests(),
        &gref,
        TestDoor::new_in(&text),
        &p,
        signer,
        8,
    )
    .await
    .unwrap();
    let keys = MlsCallKeys::new();
    assert_eq!(keys.refresh(&chat).await.unwrap(), Refresh::NotACallGroup);
    assert_eq!(keys.count(token::NOT_A_CALL_GROUP), 1);
    let room: RoomRef = Arc::from(text.as_str());
    assert_eq!(keys.call_members(&room), CallMembers::Waiting);
    assert_eq!(keys.key_name(&room, &me("node-a")), None);
}

/// A new call in the room (another call group) replaces the old call's seeds,
/// and the end of a call drops its own.
#[test]
fn a_new_call_in_the_room_replaces_the_old_calls_seeds() {
    let keys = MlsCallKeys::new();
    let room: RoomRef = Arc::from("group-x");
    let name = |epoch| KeyName {
        room: room.clone(),
        minter: me("m"),
        epoch,
    };
    let _ = keys.install(&room, [1; 32], 4, &[4; 32], vec![me("m")]);
    let _ = keys.install(&room, [1; 32], 5, &[5; 32], vec![me("m")]);
    assert!(keys.holds(&name(4)) && keys.holds(&name(5)));
    // An epoch older than the newest is not installed.
    assert_eq!(
        keys.install(&room, [1; 32], 3, &[3; 32], vec![me("m")]),
        Refresh::Held
    );
    assert!(!keys.holds(&name(3)));
    assert!(matches!(
        keys.install(&room, [2; 32], 0, &[9; 32], vec![me("m")]),
        Refresh::Roll(EpochRoll { epoch: 0, .. })
    ));
    assert!(keys.holds(&name(0)) && !keys.holds(&name(4)) && !keys.holds(&name(5)));
    assert_eq!(keys.count(token::SEED_EVICTED), 2);
    keys.forget(&room);
    assert!(!keys.holds(&name(0)));
    assert_eq!(keys.count(token::SEED_EVICTED), 3);
    assert_eq!(keys.call_members(&room), CallMembers::Waiting);
}
