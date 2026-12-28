//! The leaf of an MLS group and its door (CC 5.1, CC 5.1 part_5:80-84).
//!
//! A leaf is one per device. Its signature key is a fresh Ed25519 key the
//! device's MLS library holds, separate from every federation key. The
//! member's device key signs one `mls:leaf_vouch` row naming that leaf key and
//! the rooms it is vouched for, and signs no MLS message. A node key is never a
//! leaf and never vouches.
//!
//! # The credential
//!
//! A LeafNode's credential carries the vouching row and that room's one
//! disclosure: the **presented statement** (COSE_Sign1 with exactly one
//! disclosure in `sd_claims`). It rides as the identity bytes of an RFC 9420
//! `basic` credential ([`LeafPresentation`]).
//!
//! **Assumption behind Q-CC-4** (the credential's encoding is not stated by CC):
//! `basic` credential, identity = the presented statement. A vouch statement
//! with a composite signature is about 5 KB, so a Welcome's ratchet tree weighs
//! about 5 KB a leaf. If CC rules a new credential type, [`LeafPresentation`]
//! and the two functions that build and read the credential
//! ([`credential_for`], [`presentation_of`]) are the whole seam.
//!
//! # The door
//!
//! Every Add (each new leaf), every Update and every Commit (the committer's
//! leaf) passes [`check_leaf`] before it is merged. The refusals, in CC's
//! order: `leaf_vouch_presentation_invalid`, `leaf_vouch_absent`, `_ended`,
//! `_other_room`, `_other_leaf`, `_not_by_member`; the term is half-open; a
//! vouch for a room covers the room's chat group and its call groups. Then the
//! group's id is recomputed from the room the vouch names and compared with the
//! group's own (`mls_group_not_of_room`).
//!
//! # Who turns a presented statement into a `VerifiedRow` (Q-P-4 / Q-V-3)
//!
//! [`LeafDoorPort::verified`] is the one seam. Its reading of the statement is
//! [`crate::store_port::mls::read_vouch`]: Verify's `verify_row_statement`
//! under a key directory, and the key the row verified under. Edge ships the production port
//! ([`super::store_door::StoreDoor`]) over the store, which supplies the
//! directory (persist's held key records) and the vouch's end read at the
//! door's anchor; a host supplies none of it. Nothing in this module checks a
//! signature itself.

use ciris_crypto::composite::CompositePublicKey;
use ciris_verify_core::edition2::leaf_vouch::{check_leaf_at_door, LeafDoor, LeafVouchRefusal};
use ciris_verify_core::edition2::VerifiedRow;
use openmls::prelude::{BasicCredential, Credential, CredentialType};

use super::group::RoomGroupError;
use super::ids::group_is_of_room;
use crate::call::types::CallId;

/// CC's `leaf_vouch_presentation_invalid`, as Verify's door names it.
pub const MLS_LEAF_VOUCH_PRESENTATION_INVALID: &str = "leaf_vouch_presentation_invalid";
/// CC's `leaf_vouch_absent`, as Verify's door names it.
pub const MLS_LEAF_VOUCH_ABSENT: &str = "leaf_vouch_absent";
/// CC's `leaf_vouch_ended`, as Verify's door names it.
pub const MLS_LEAF_VOUCH_ENDED: &str = "leaf_vouch_ended";
/// CC's `leaf_vouch_other_room`, as Verify's door names it.
pub const MLS_LEAF_VOUCH_OTHER_ROOM: &str = "leaf_vouch_other_room";
/// CC's `leaf_vouch_other_leaf`, as Verify's door names it.
pub const MLS_LEAF_VOUCH_OTHER_LEAF: &str = "leaf_vouch_other_leaf";
/// CC's `leaf_vouch_not_by_member`, as Verify's door names it.
pub const MLS_LEAF_VOUCH_NOT_BY_MEMBER: &str = "leaf_vouch_not_by_member";
/// The aggregate counted beside each refusal above.
pub const MLS_LEAF_REFUSED: &str = "mls_leaf_refused";
/// A group whose id is neither the room's chat group nor one of its call groups.
pub const MLS_GROUP_NOT_OF_ROOM: &str = "mls_group_not_of_room";

/// Edge's counter token for one of CC's leaf refusals.
#[must_use]
pub const fn leaf_refusal_token(r: LeafVouchRefusal) -> &'static str {
    match r {
        LeafVouchRefusal::PresentationInvalid => MLS_LEAF_VOUCH_PRESENTATION_INVALID,
        LeafVouchRefusal::Ended => MLS_LEAF_VOUCH_ENDED,
        LeafVouchRefusal::OtherRoom => MLS_LEAF_VOUCH_OTHER_ROOM,
        LeafVouchRefusal::OtherLeaf => MLS_LEAF_VOUCH_OTHER_LEAF,
        LeafVouchRefusal::NotByMember => MLS_LEAF_VOUCH_NOT_BY_MEMBER,
        // `Absent`, and any refusal Verify adds: the first of CC's is the
        // safe name for a vouch that is not in force.
        _ => MLS_LEAF_VOUCH_ABSENT,
    }
}

/// The presented vouching statement a leaf carries as its credential: COSE_Sign1
/// bytes with exactly one disclosure in `sd_claims` (Q-CC-4, see the module
/// docs). Opaque here: only [`LeafDoorPort::verified`] reads it.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct LeafPresentation(Vec<u8>);

impl LeafPresentation {
    /// Wrap the presented statement.
    #[must_use]
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// The statement's bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl std::fmt::Debug for LeafPresentation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "LeafPresentation({} bytes)", self.0.len())
    }
}

/// The MLS credential for a presentation: `basic`, identity = the statement.
#[must_use]
pub fn credential_for(presentation: &LeafPresentation) -> Credential {
    BasicCredential::new(presentation.0.clone()).into()
}

/// The presentation a credential carries, or `None` where it is not a `basic`
/// credential.
#[must_use]
pub fn presentation_of(credential: &Credential) -> Option<LeafPresentation> {
    (credential.credential_type() == CredentialType::Basic)
        .then(|| LeafPresentation(credential.serialized_content().to_vec()))
}

/// Why a presented statement was not read into a row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DoorRead {
    /// The statement earns this refusal.
    Refused(LeafVouchRefusal),
    /// A link of the signer's key chain is not held: the leaf is not admitted
    /// yet and is not refused either (Verify's three-way verdict).
    Waiting,
}

/// Where the door reads a leaf's vouch (CC M11″; FSD section 10, "The end
/// of a vouch is read in a Commit's past").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DoorAt {
    /// This node's own act, now: an Add, a re-add or a renewal it makes, a
    /// KeyPackage at use, its own leaf. The withdrawals it holds, at its
    /// clock.
    Now,
    /// The Commit row being applied, or the one a Welcome cites: a vouch's
    /// end (its withdrawal, or a vouch that replaces it) counts only where it
    /// is in that row's causal past, and its term is read at the row's own
    /// asserted instant.
    Commit([u8; 32]),
}

/// A vouch's end as read at a [`DoorAt`]: the two inputs Verify's door takes
/// besides the row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VouchEnd {
    /// Its withdrawal, or a vouch that replaces it, is read there.
    pub ended: bool,
    /// The instant its term is read at, POSIX milliseconds.
    pub at_ms: u64,
}

/// Who signed a vouching row, as the host resolved it (Verify 23.15's
/// `LeafDoor.signer` / `signer_is_room_key`, CC M9 and CC 5.1): the composite
/// key the row verified under (its thumbprint is the row's `kid`), and whether
/// that key's record names a room (a room key, which vouches for one room).
#[derive(Clone, Debug)]
pub struct VouchSigner {
    /// The signer's composite public key.
    pub key: CompositePublicKey,
    /// That key's own reference: the device the leaf is. The row's `iss` is
    /// the member it is a device of (CC 2.6.1.7).
    pub device: String,
    /// The signer's key record carries `room`.
    pub room_key: bool,
}

/// The host's reading of a presented statement, at a point.
///
/// **The seam behind Q-P-4 and Q-V-3.** Persist or verify must turn a presented
/// statement into a [`VerifiedRow`] with the signer's key resolved and the
/// disclosure opened; until one does, the host supplies this. An implementation
/// that cannot read the statement returns the refusal that says why
/// ([`LeafVouchRefusal::PresentationInvalid`] where it is not a presentation of
/// one entry, [`LeafVouchRefusal::Absent`] where it is not a vouching row). The
/// row must state its placement (one room: `community` and the room id; several:
/// `self`); that is the reader's.
///
/// **The vouch's end** is read at `at` ([`DoorAt`]): the vouch itself as held
/// (one not held is [`LeafVouchRefusal::Absent`], and the door runs again when
/// it arrives), its end only in the past of the Commit at `at`, its term at
/// that Commit's instant. At the pin this is persist's
/// `mls_leaf_vouches(room, leaf_key, at)`: the entry for this vouch's row,
/// `NotLive` being `ended`, and the row's asserted instant `at_ms`.
#[async_trait::async_trait]
pub trait LeafDoorPort: Send + Sync {
    /// The vouching row of `presentation` as the statement reader verified it,
    /// its end as read at `at`, and the key it verified under.
    ///
    /// A host builds this over Verify's `verify_row_statement(statement, keys)`
    /// with a `KeyDirectory` it supplies (the self-case thumbprint map, or a
    /// `KeyRecordDirectory` for a rotated or occurrence key); that function is in
    /// v23.10.0. A `Waiting` verdict is [`DoorRead::Waiting`], never a refusal;
    /// so is a Commit at `at` whose instant the reader does not hold, and so
    /// is one whose causal past names any row the reader does not hold, by
    /// any ref, `also.cites` included (CC v1.0-rc23-pre17: a row waits for
    /// every row its refs name). An unheld withdrawal is never read as "no
    /// end". At the pin this is persist's `MlsError::Waiting(row)`.
    ///
    /// # Errors
    /// [`DoorRead::Refused`] with the refusal the statement earns before the
    /// door's own checks, or [`DoorRead::Waiting`] where a key it needs is not
    /// held yet.
    fn verified(
        &self,
        presentation: &[u8],
        at: DoorAt,
    ) -> Result<(VerifiedRow, VouchEnd, VouchSigner), DoorRead>;

    /// Who `presentation` was read as at any anchor before: the vouching row
    /// and the key it verified under. Who signed a vouch and for whom does not
    /// depend on where it is read, so a tree is named by it while the door has
    /// not read the same presentation now. `None` by default.
    fn known(&self, _presentation: &[u8]) -> Option<(VerifiedRow, VouchSigner)> {
        None
    }

    /// Count one refusal under its token. Nothing by default.
    fn count(&self, _token: &'static str) {}

    /// Read what [`Self::verified`] answered [`DoorRead::Waiting`] for because
    /// it was not read yet: a port whose reads are asynchronous (the store's)
    /// answers a sync miss with a wait, notes it, and reads it here. `true`
    /// where an answer was read that was not held before, so the caller runs
    /// its round again; a port that reads synchronously has nothing to read.
    async fn prime(&self) -> bool {
        false
    }

    /// Tests: how many times `token` was counted, where the port keeps count.
    #[cfg(test)]
    fn counted(&self, _token: &str) -> usize {
        0
    }
}

/// Who a leaf is: the member its vouch speaks for, and that member's device.
/// A roster seats members; a tree, and the store's readings of one, hold
/// devices (CC 5.1: "A member's leaf is one per device").
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeafWho {
    /// The device: the reference of the key that signed the vouch.
    pub device: String,
    /// The member: the party that key speaks for.
    pub member: String,
}

/// The group a leaf is being admitted to.
#[derive(Debug, Clone, Copy)]
pub struct DoorGroup<'a> {
    /// The room the group claims to be of.
    pub room: &'a str,
    /// The call, for a call group.
    pub call: Option<&'a CallId>,
    /// The group's own id.
    pub group_id: &'a [u8],
    /// The group's suite, as its roster head states it (`mls.suite`): a leaf
    /// signs under it, and a vouch for another suite is `leaf_vouch_other_leaf`.
    pub suite: u64,
    /// The classical suite's stop the release states (CC 5.1), or none.
    pub classical_stop_ms: Option<u64>,
}

/// The classical suite's stop this release states (CC 5.1: "The release
/// states the instant"; Verify's `classical_leaf_stop_ms(roll)`). `None`: no
/// stop yet. The 47.5 release states it with the 0xF04D roll (W9).
pub const CLASSICAL_STOP_MS: Option<u64> = None;

/// Check one leaf at the room's door.
///
/// `member` is who the leaf is said to be (the one that published a
/// KeyPackage, the committer a row names); `None` reads it from the vouch's own
/// signer, which leaves `leaf_vouch_not_by_member` unreachable for that leaf.
/// Returns who the leaf is. `at` is where the vouch's end and term
/// are read ([`DoorAt`]).
///
/// Refusals are counted on `port` under their tokens (and under
/// [`MLS_LEAF_REFUSED`]) and merge nothing.
///
/// # Errors
/// [`RoomGroupError::LeafRefused`], or [`RoomGroupError::GroupNotOfRoom`] where
/// the group's id is not the one derived for the room the vouch names.
pub fn check_leaf(
    port: &dyn LeafDoorPort,
    group: &DoorGroup<'_>,
    presentation: Option<&LeafPresentation>,
    leaf_key: &[u8],
    member: Option<&str>,
    at: DoorAt,
) -> Result<LeafWho, RoomGroupError> {
    let refuse = |r: LeafVouchRefusal| {
        port.count(leaf_refusal_token(r));
        port.count(MLS_LEAF_REFUSED);
        RoomGroupError::LeafRefused(r)
    };
    let Some(presentation) = presentation else {
        return Err(refuse(LeafVouchRefusal::Absent));
    };
    let (row, end, signer) = match port.verified(presentation.as_bytes(), at) {
        Ok(v) => v,
        Err(DoorRead::Waiting) => return Err(RoomGroupError::LeafWaiting),
        Err(DoorRead::Refused(r)) => return Err(refuse(r)),
    };
    let who = member.unwrap_or(&row.iss).to_owned();
    // The leaf key goes to Verify's door at its own width: 32 bytes under
    // 0x004D, 1984 under 0xF04D; the door tells another width apart.
    let entry = check_leaf_at_door(
        Some(&row),
        &LeafDoor {
            room: group.room,
            leaf_key,
            suite: group.suite,
            signer: &signer.key,
            signer_is_room_key: signer.room_key,
            member: &who,
            now_ms: end.at_ms,
            withdrawn: end.ended,
            classical_stop_ms: group.classical_stop_ms,
        },
    )
    .map_err(refuse)?;
    // The door recomputes the group's id from the room the vouch names.
    if !group_is_of_room(group.group_id, &entry.room, group.call) {
        port.count(MLS_GROUP_NOT_OF_ROOM);
        return Err(RoomGroupError::GroupNotOfRoom);
    }
    Ok(LeafWho {
        device: signer.device,
        member: who,
    })
}

#[cfg(test)]
mod tests {

    /// Would catch: edge counting a leaf refusal under a name of its own
    /// instead of the one Verify's door (CC) gives it.
    #[test]
    fn a_leaf_refusal_is_counted_under_verifys_token() {
        for r in [
            LeafVouchRefusal::Absent,
            LeafVouchRefusal::PresentationInvalid,
            LeafVouchRefusal::Ended,
            LeafVouchRefusal::OtherRoom,
            LeafVouchRefusal::OtherLeaf,
            LeafVouchRefusal::NotByMember,
        ] {
            assert_eq!(leaf_refusal_token(r), r.token());
        }
    }
    use super::*;
    use crate::rooms::mls::group::{
        mint_leaf_signer, mint_room_key_material, CommitApplyOutcome, RoomGroup,
    };
    use crate::rooms::mls::ids::GroupRef;
    use crate::rooms::mls::state::RoomState;
    use crate::rooms::mls::test_support::*;
    use std::sync::Arc;

    const ROOM: &str = "door";

    async fn founder() -> (RoomGroup, Arc<TestDoor>) {
        let door = TestDoor::new(ROOM);
        let (signer, p) = leaf("alice");
        let a = RoomGroup::create(
            RoomState::in_memory_for_tests(),
            &g(ROOM),
            door.clone(),
            &p,
            signer,
            8,
        )
        .await
        .unwrap();
        (a, door)
    }

    /// A KeyPackage whose leaf carries `spec` as its (registered) vouch.
    fn joiner(door: &TestDoor, tweak: impl FnOnce(&mut Spec)) -> openmls::prelude::KeyPackage {
        let signer = mint_leaf_signer().unwrap();
        let key: [u8; 32] = signer.to_public_vec().try_into().unwrap();
        let mut s = spec("bob", &room_ref(ROOM), key);
        tweak(&mut s);
        let p = LeafPresentation::new(b"custom-presentation".to_vec());
        door.register(&p, s);
        mint_room_key_material(&p, signer).unwrap().1
    }

    async fn refused(tweak: impl FnOnce(&mut Spec), want: LeafVouchRefusal) {
        let (a, door) = founder().await;
        let kp = joiner(&door, tweak);
        let err = a.add_member("bob", kp).await.unwrap_err();
        assert!(
            matches!(err, RoomGroupError::LeafRefused(r) if r == want),
            "{err:?}"
        );
        assert_eq!(a.epoch().await, 0, "nothing merged");
        assert_eq!(a.member_key_ids().await, vec!["alice".to_owned()]);
        assert_eq!(door.counted(leaf_refusal_token(want)), 1);
        assert_eq!(door.counted(MLS_LEAF_REFUSED), 1);
        assert_eq!(err.token(), Some(leaf_refusal_token(want)));
    }

    #[tokio::test]
    async fn an_add_without_a_vouch_is_leaf_vouch_absent() {
        let (a, door) = founder().await;
        let signer = mint_leaf_signer().unwrap();
        // A presentation the door cannot read as a vouching row.
        let p = LeafPresentation::new(b"not a statement".to_vec());
        let kp = mint_room_key_material(&p, signer).unwrap().1;
        let err = a.add_member("bob", kp).await.unwrap_err();
        assert!(matches!(
            err,
            RoomGroupError::LeafRefused(LeafVouchRefusal::Absent)
        ));
        assert_eq!(door.counted(MLS_LEAF_VOUCH_ABSENT), 1);
        // And a row of another family is no vouch either.
        refused(|s| s.family = "mls:key_package", LeafVouchRefusal::Absent).await;
    }
    #[tokio::test]
    async fn an_add_with_a_presentation_of_two_entries_is_leaf_vouch_presentation_invalid() {
        refused(|s| s.disclosures = 2, LeafVouchRefusal::PresentationInvalid).await;
        refused(|s| s.disclosures = 0, LeafVouchRefusal::PresentationInvalid).await;
    }
    #[tokio::test]
    async fn an_add_with_an_ended_vouch_is_leaf_vouch_ended() {
        refused(|s| s.until = NOW, LeafVouchRefusal::Ended).await; // half-open
        refused(|s| s.until = NOW - 1, LeafVouchRefusal::Ended).await;
    }
    #[tokio::test]
    async fn a_withdrawn_vouch_has_ended() {
        let (a, door) = founder().await;
        let kp = joiner(&door, |_| {});
        door.withdraw(&LeafPresentation::new(b"custom-presentation".to_vec()));
        assert!(matches!(
            a.add_member("bob", kp).await,
            Err(RoomGroupError::LeafRefused(LeafVouchRefusal::Ended))
        ));
    }
    #[tokio::test]
    async fn an_add_with_a_vouch_for_another_room_is_leaf_vouch_other_room() {
        refused(
            |s| s.room = room_ref("elsewhere"),
            LeafVouchRefusal::OtherRoom,
        )
        .await;
    }
    #[tokio::test]
    async fn an_add_with_a_vouch_for_another_leaf_is_leaf_vouch_other_leaf() {
        refused(|s| s.leaf_key = [9; 32], LeafVouchRefusal::OtherLeaf).await;
    }
    #[tokio::test]
    async fn an_add_with_a_vouch_not_by_the_member_is_leaf_vouch_not_by_member() {
        refused(
            |s| s.author = Some("mallory".into()),
            LeafVouchRefusal::NotByMember,
        )
        .await;
        refused(|s| s.iss = "mallory".into(), LeafVouchRefusal::NotByMember).await;
    }
    #[tokio::test]
    async fn a_vouch_before_its_valid_from_is_absent() {
        refused(|s| s.from = NOW + 1, LeafVouchRefusal::Absent).await;
        // At valid_from exactly the vouch is in force.
        let (a, door) = founder().await;
        let kp = joiner(&door, |s| s.from = NOW);
        let _ = a.add_member("bob", kp).await.unwrap();
    }

    #[tokio::test]
    async fn the_refusals_come_in_ccs_order() {
        // Ended is told before other_room, and presentation_invalid before ended.
        refused(
            |s| {
                s.until = NOW - 1;
                s.room = room_ref("elsewhere");
            },
            LeafVouchRefusal::Ended,
        )
        .await;
        refused(
            |s| {
                s.disclosures = 2;
                s.until = NOW - 1;
            },
            LeafVouchRefusal::PresentationInvalid,
        )
        .await;
        refused(
            |s| {
                s.room = room_ref("elsewhere");
                s.leaf_key = [9; 32];
            },
            LeafVouchRefusal::OtherRoom,
        )
        .await;
    }

    #[tokio::test]
    async fn a_vouch_for_the_room_covers_its_call_groups() {
        let door = TestDoor::new(ROOM);
        let (signer, p) = leaf("alice");
        let gref = GroupRef::Call {
            room: room_ref(ROOM),
            call: crate::call::types::CallId([4; 32]),
        };
        let a = RoomGroup::create(
            RoomState::in_memory_for_tests(),
            &gref,
            door.clone(),
            &p,
            signer,
            8,
        )
        .await
        .unwrap();
        let kp = joiner(&door, |_| {});
        let _ = a.add_member("bob", kp).await.unwrap();
        // A vouch for another room does not.
        let kp = joiner(&door, |s| s.room = room_ref("elsewhere"));
        assert!(matches!(
            a.add_member("bob", kp).await,
            Err(RoomGroupError::LeafRefused(LeafVouchRefusal::OtherRoom))
        ));
    }

    #[tokio::test]
    async fn a_vouch_not_yet_readable_is_waiting_not_refused() {
        let (a, door) = founder().await;
        let kp = joiner(&door, |_| {});
        door.wait_on(&LeafPresentation::new(b"custom-presentation".to_vec()));
        assert!(matches!(
            a.add_member("bob", kp).await,
            Err(RoomGroupError::LeafWaiting)
        ));
        assert_eq!(door.counted(MLS_LEAF_REFUSED), 0);
    }

    #[test]
    fn a_group_whose_id_is_not_the_vouched_rooms_is_refused_as_of_no_room() {
        let door = TestDoor::new(ROOM);
        let signer = mint_leaf_signer().unwrap();
        let key = signer.to_public_vec();
        let p = pres("alice", &key);
        let room = room_ref(ROOM);
        let right = g(ROOM).group_id().unwrap();
        check_leaf(
            door.as_ref(),
            &DoorGroup {
                room: &room,
                call: None,
                group_id: &right,
                suite: u64::from(crate::rooms::mls::CIPHERSUITE_ID),
                classical_stop_ms: None,
            },
            Some(&p),
            &key,
            None,
            DoorAt::Now,
        )
        .unwrap();
        let err = check_leaf(
            door.as_ref(),
            &DoorGroup {
                room: &room,
                call: None,
                group_id: &[0u8; 32],
                suite: u64::from(crate::rooms::mls::CIPHERSUITE_ID),
                classical_stop_ms: None,
            },
            Some(&p),
            &key,
            None,
            DoorAt::Now,
        )
        .unwrap_err();
        assert!(matches!(err, RoomGroupError::GroupNotOfRoom));
        assert_eq!(door.counted(MLS_GROUP_NOT_OF_ROOM), 1);
    }

    #[tokio::test]
    async fn a_node_key_is_never_a_leaf_credential() {
        // A group is created with a leaf signer and the vouch for it; nothing
        // takes a node key id. A leaf signer that is not the key the vouch names
        // (a node key standing in) is refused at the founder's own door.
        let door = TestDoor::new(ROOM);
        let node_key = mint_leaf_signer().unwrap();
        let vouched = mint_leaf_signer().unwrap();
        let p = pres("alice", &vouched.to_public_vec());
        let err = RoomGroup::create(
            RoomState::in_memory_for_tests(),
            &g(ROOM),
            door,
            &p,
            node_key,
            8,
        )
        .await
        .unwrap_err();
        assert!(matches!(
            err,
            RoomGroupError::LeafRefused(LeafVouchRefusal::OtherLeaf)
        ));
        // And the credential of an honest leaf is the presentation, byte for byte.
        let (a, _) = founder().await;
        let own = a.own_credential_bytes().await;
        assert!(own.starts_with(b"pres|alice|"));
    }

    /// A Commit that brings in a leaf one member's door refuses merges nothing
    /// there, leaves the group usable, and applies once the door admits it.
    #[tokio::test]
    async fn a_remote_commit_with_a_refused_leaf_merges_nothing() {
        let (a, door_a) = founder().await;
        let (mat_b, kp_b) = t_mint("bob").unwrap();
        let add_b = a.add_member("bob", kp_b).await.unwrap();
        let door_b = TestDoor::new(ROOM);
        let b = RoomGroup::join(
            RoomState::in_memory_for_tests(),
            &g(ROOM),
            door_b.clone(),
            mat_b,
            add_b.welcome().unwrap(),
            8,
        )
        .await
        .unwrap();
        // Carol's vouch is good at A's door and ended at B's.
        let signer = mint_leaf_signer().unwrap();
        let key: [u8; 32] = signer.to_public_vec().try_into().unwrap();
        let p = LeafPresentation::new(b"carol-presentation".to_vec());
        door_a.register(&p, spec("carol", &room_ref(ROOM), key));
        let mut ended = spec("carol", &room_ref(ROOM), key);
        ended.until = NOW - 1;
        door_b.register(&p, ended);
        let kp_c = mint_room_key_material(&p, signer).unwrap().1;
        let add_c = a.add_member("carol", kp_c).await.unwrap();

        joined(&b, &add_b).await;
        let epoch = b.epoch().await;
        let err = apply(&b, &add_c).await.unwrap_err();
        assert!(
            matches!(err, RoomGroupError::LeafRefused(LeafVouchRefusal::Ended)),
            "{err:?}"
        );
        assert_eq!(b.epoch().await, epoch);
        assert_eq!(door_b.counted(MLS_LEAF_VOUCH_ENDED), 1);
        // The refusal did not spend the commit: with the vouch in force it applies.
        door_b.register(&p, spec("carol", &room_ref(ROOM), key));
        let _ = apply(&b, &add_c).await.unwrap();
        assert_eq!(b.epoch().await, a.epoch().await);
        assert_eq!(
            b.destination_secret().await.unwrap().as_bytes(),
            a.destination_secret().await.unwrap().as_bytes()
        );
    }

    /// A committer whose own vouch has lapsed is refused on a Commit that keeps
    /// its leaf. (The accepted case is the renewal commit, below.)
    #[tokio::test]
    async fn a_lapsed_committers_plain_commit_is_refused() {
        let (a, door_a) = founder().await;
        let (mat_b, kp_b) = t_mint("bob").unwrap();
        let add_b = a.add_member("bob", kp_b).await.unwrap();
        let door_b = TestDoor::new(ROOM);
        let b = RoomGroup::join(
            RoomState::in_memory_for_tests(),
            &g(ROOM),
            door_b.clone(),
            mat_b,
            add_b.welcome().unwrap(),
            8,
        )
        .await
        .unwrap();
        // Alice's vouch ends at B's door; she commits a plain rotation (same leaf).
        door_b
            .now
            .store(NOW + 2_000_000, std::sync::atomic::Ordering::SeqCst);
        joined(&b, &add_b).await;
        let _ = door_a;
        let rot = a.rotate().await.unwrap();
        let err = apply(&b, &rot).await.unwrap_err();
        assert!(
            matches!(err, RoomGroupError::LeafRefused(LeafVouchRefusal::Ended)),
            "{err:?}"
        );
    }

    /// CC 5.1 (R11): a committer whose vouch has lapsed is accepted on exactly a
    /// Commit that replaces its own leaf, under a fresh vouch: the path's new leaf
    /// is what the door checks then, not the old leaf. The renewal commit makes it.
    #[tokio::test]
    async fn a_lapsed_leaf_that_renews_its_leaf_is_accepted() {
        let (a, door_a) = founder().await;
        let (mat_b, kp_b) = t_mint("bob").unwrap();
        let p_b = presentation_of(kp_b.leaf_node().credential()).unwrap();
        let key_b: [u8; 32] = kp_b
            .leaf_node()
            .signature_key()
            .as_slice()
            .try_into()
            .unwrap();
        let add_b = a.add_member("bob", kp_b).await.unwrap();
        let door_b = TestDoor::new(ROOM);
        let b = RoomGroup::join(
            RoomState::in_memory_for_tests(),
            &g(ROOM),
            door_b.clone(),
            mat_b,
            add_b.welcome().unwrap(),
            8,
        )
        .await
        .unwrap();
        joined(&b, &add_b).await;
        // Bob's own vouch runs on: a Commit that kept his ended leaf is refused.
        let mut runs_on = spec("bob", &room_ref(ROOM), key_b);
        runs_on.until = NOW + 5_000_000;
        door_b.register(&p_b, runs_on);
        // Alice's vouch has lapsed at B's door; she holds a fresh one for a new leaf key.
        door_b
            .now
            .store(NOW + 2_000_000, std::sync::atomic::Ordering::SeqCst);
        let new_signer = mint_leaf_signer().unwrap();
        let new_key: [u8; 32] = new_signer.to_public_vec().try_into().unwrap();
        let fresh = LeafPresentation::new(b"alice-renewed".to_vec());
        let mut renewed = spec("alice", &room_ref(ROOM), new_key);
        renewed.until = NOW + 5_000_000;
        door_a.register(&fresh, renewed.clone());
        door_b.register(&fresh, renewed);

        let renew = a.renew_leaf(new_signer, &fresh).await.unwrap();
        let epoch = b.epoch().await;
        let out = apply(&b, &renew).await.unwrap();
        assert_eq!(out, CommitApplyOutcome::Applied(epoch + 1));
        assert_eq!(
            b.destination_secret().await.unwrap().as_bytes(),
            a.destination_secret().await.unwrap().as_bytes()
        );
        // The renewed leaf commits again, now in force at B's door.
        let rot = a.rotate().await.unwrap();
        assert!(matches!(
            apply(&b, &rot).await.unwrap(),
            CommitApplyOutcome::Applied(_)
        ));
    }

    // ---- Verify's leaf door cases, through edge's door ------------------

    /// Verify's `leaf_vouch_suites_v1.json` (sha256 pinned), copied whole.
    const SUITES: &str = include_str!("vectors/leaf_vouch_suites_v1.json");
    const SUITES_SHA256: &str = "5496b0a36637a26c517d65df1f0abec17454e4f7b7e691269c84642076abaa90";

    /// A port that reads the case's statement as the production door does
    /// ([`crate::store_port::mls::read_vouch`] under the held keys) and takes
    /// the vouch's end and instant from the case.
    struct VectorPort {
        held: std::collections::BTreeMap<
            ciris_verify_core::edition2::Digest32,
            ciris_crypto::composite::CompositePublicKey,
        >,
        room_key: bool,
        end: VouchEnd,
    }

    impl LeafDoorPort for VectorPort {
        fn verified(
            &self,
            presentation: &[u8],
            _at: DoorAt,
        ) -> Result<(VerifiedRow, VouchEnd, VouchSigner), DoorRead> {
            use crate::store_port::mls::{read_vouch, MlsDoorRead};
            match read_vouch(presentation, &self.held) {
                Ok((row, key)) => Ok((
                    row,
                    self.end,
                    VouchSigner {
                        device: ciris_verify_core::edition2::identity_ref(
                            &ciris_verify_core::edition2::thumbprint(&key),
                        ),
                        key,
                        room_key: self.room_key,
                    },
                )),
                Err(MlsDoorRead::Refused(r)) => Err(DoorRead::Refused(r)),
                Err(_) => Err(DoorRead::Waiting),
            }
        }
    }

    /// W1: every one of Verify's 30 leaf-door cases, 0x004D and 0xF04D, read
    /// through edge's statement reader and [`check_leaf`], gives Verify's
    /// answer. Would catch: edge's door narrowing a leaf key to 32 bytes, a
    /// suite or a stop fixed in edge instead of the group's, or the reader
    /// that turns a presentation into a row disagreeing with Verify's.
    #[test]
    fn verifys_leaf_door_cases_pass_edges_door() {
        use ciris_crypto::composite::CompositeSigningKey;
        use ciris_verify_core::edition2::room::mls_group_id;
        use serde_json::Value as J;
        use sha2::{Digest, Sha256};
        assert_eq!(
            hex::encode(Sha256::digest(SUITES.as_bytes())),
            SUITES_SHA256
        );
        let f: J = serde_json::from_str(SUITES).unwrap();
        let cases = f["leaf_door"].as_array().unwrap();
        assert_eq!(cases.len(), 30);
        for c in cases {
            let id = c["id"].as_str().unwrap();
            let held = c["held_key_seeds"]
                .as_array()
                .unwrap()
                .iter()
                .map(|n| {
                    let n = u8::try_from(n.as_u64().unwrap()).unwrap();
                    let k = CompositeSigningKey::from_seeds(&[n; 32], &[n.wrapping_add(100); 32]);
                    (
                        ciris_verify_core::edition2::thumbprint(k.public_key()),
                        k.public_key().clone(),
                    )
                })
                .collect();
            let port = VectorPort {
                held,
                room_key: c["signer_is_room_key"].as_bool().unwrap(),
                end: VouchEnd {
                    ended: c["withdrawn"].as_bool().unwrap(),
                    at_ms: c["now_ms"].as_u64().unwrap(),
                },
            };
            let room = c["room"].as_str().unwrap();
            let gid = mls_group_id(room, 0).unwrap();
            let presentation = c["statement_hex"]
                .as_str()
                .map(|h| LeafPresentation::new(hex::decode(h).unwrap()));
            let leaf_key = hex::decode(c["leaf_key_hex"].as_str().unwrap()).unwrap();
            let got = match check_leaf(
                &port,
                &DoorGroup {
                    room,
                    call: None,
                    group_id: &gid,
                    suite: c["suite"].as_u64().unwrap(),
                    classical_stop_ms: c["classical_stop_ms"].as_u64(),
                },
                presentation.as_ref(),
                &leaf_key,
                Some(c["member"].as_str().unwrap()),
                DoorAt::Now,
            ) {
                Ok(_) => "ok",
                Err(RoomGroupError::LeafRefused(r)) => r.token(),
                Err(e) => panic!("{id}: {e:?}"),
            };
            assert_eq!(got, c["expect"].as_str().unwrap(), "{id}");
        }
    }
}
