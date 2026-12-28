//! Test doubles for the MLS lift: a leaf door that reads presentations the tests
//! mint, rooms with valid group references, and wrappers that keep the old
//! group tests' call shapes (a room name, a member name) over the new API.
#![allow(clippy::missing_panics_doc, clippy::must_use_candidate)]

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use ciris_verify_core::cde::Value;
use ciris_verify_core::edition2::disclosure::Disclosed;
use ciris_verify_core::edition2::family_shapes::LEAF_VOUCH_FAMILY;
use ciris_verify_core::edition2::leaf_vouch::{leaf_vouch_entry_value, LeafVouchRefusal};
use ciris_verify_core::edition2::VerifiedRow;
use openmls::prelude::KeyPackage;
use openmls_basic_credential::SignatureKeyPair;
use sha2::{Digest, Sha256};

use super::group::{
    mint_leaf_signer, mint_room_key_material, CommitApplyOutcome, RoomCommit, RoomGroup,
    RoomGroupError, RoomGroups, RoomKeyMaterial, RowId,
};
use super::ids::GroupRef;
use super::leaf::{DoorAt, DoorRead, LeafDoorPort, LeafPresentation, VouchEnd, VouchSigner};
use super::state::RoomState;

/// The door's instant in tests, POSIX ms.
pub const NOW: u64 = 1_000_000;

/// A valid group reference for a test room name.
pub fn room_ref(name: &str) -> String {
    use base64::Engine as _;
    format!(
        "group-{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(Sha256::digest(name.as_bytes()))
    )
}

/// The chat group of a test room.
pub fn g(name: &str) -> GroupRef {
    GroupRef::Chat {
        room: room_ref(name),
    }
}

/// The key a test room's group state is filed under.
pub fn slot(name: &str) -> String {
    g(name).slot().unwrap()
}

/// What a test vouch says, for the cases the door refuses.
#[derive(Clone)]
pub struct Spec {
    /// The device that signed the vouch.
    pub device: String,
    /// The member it signed as.
    pub iss: String,
    pub author: Option<String>,
    pub room: String,
    pub leaf_key: [u8; 32],
    pub from: u64,
    pub until: u64,
    pub family: &'static str,
    pub disclosures: usize,
}

/// The member a test device is of: a device named `alice#2` is alice's second,
/// a name with no `#` is a member's one device, named as the member is.
pub fn member_of(device: &str) -> &str {
    device.split('#').next().unwrap_or(device)
}

/// The one key every test vouch is signed under (scratch pin: Verify 23.15's
/// door checks the row's `kid` is this key's thumbprint), as `device`'s.
pub fn vouch_signer(device: &str) -> VouchSigner {
    static K: std::sync::OnceLock<ciris_crypto::composite::CompositeSigningKey> =
        std::sync::OnceLock::new();
    let k = K.get_or_init(|| {
        ciris_crypto::composite::CompositeSigningKey::from_seeds(&[0x33; 32], &[0x44; 32])
    });
    VouchSigner {
        key: k.public_key().clone(),
        device: device.to_owned(),
        room_key: false,
    }
}

/// The suite every test vouch states: the room groups' one suite.
const SUITE: u64 = super::CIPHERSUITE_ID as u64;

impl Spec {
    fn row(&self) -> VerifiedRow {
        let disclosure = || Disclosed {
            digest: [0; 32],
            key: None,
            value: leaf_vouch_entry_value(&self.leaf_key, &self.room, SUITE),
        };
        VerifiedRow {
            row_id: [1; 32],
            statement_id: [2; 32],
            kid: ciris_verify_core::edition2::thumbprint(&vouch_signer(&self.device).key),
            iss: self.iss.clone(),
            sub: self.iss.clone(),
            row_type: "scores".into(),
            family: self.family.into(),
            author: self.author.clone(),
            asserted_at: self.from,
            payload: Value::Map(vec![
                (Value::Text("valid_from".into()), Value::Uint(self.from)),
                (Value::Text("valid_until".into()), Value::Uint(self.until)),
                (Value::Text("suite".into()), Value::Uint(SUITE)),
            ]),
            disclosures: (0..self.disclosures).map(|_| disclosure()).collect(),
        }
    }
}

/// A leaf door over presentations the tests mint. A presentation made by
/// [`pres`] vouches for its leaf key in this door's `room`; any other
/// presentation is read from the spec registered for it.
pub struct TestDoor {
    room: Mutex<String>,
    pub now: AtomicU64,
    counts: Mutex<Vec<&'static str>>,
    withdrawn: Mutex<HashSet<Vec<u8>>>,
    waiting: Mutex<HashSet<Vec<u8>>>,
    specs: Mutex<HashMap<Vec<u8>, Spec>>,
    late: Mutex<Option<Late>>,
}

/// What a door has read that reads only between two passes, as the store's does.
struct Late {
    known: HashSet<Vec<u8>>,
    missed: HashSet<Vec<u8>>,
    on_read: Box<dyn Fn() + Send + Sync>,
}

impl TestDoor {
    pub fn new(room_name: &str) -> Arc<Self> {
        Arc::new(Self {
            room: Mutex::new(room_ref(room_name)),
            now: AtomicU64::new(NOW),
            counts: Mutex::new(Vec::new()),
            withdrawn: Mutex::default(),
            waiting: Mutex::default(),
            specs: Mutex::default(),
            late: Mutex::default(),
        })
    }
    /// A door whose room is the group reference `room_text` itself (a room
    /// the engine founded, whose text is not derived from a name).
    pub fn new_in(room_text: &str) -> Arc<Self> {
        let d = Self::new("");
        *d.room.lock().unwrap() = room_text.to_owned();
        d
    }
    pub fn set_room(&self, room_name: &str) {
        *self.room.lock().unwrap() = room_ref(room_name);
    }
    pub fn register(&self, presentation: &LeafPresentation, spec: Spec) {
        self.specs
            .lock()
            .unwrap()
            .insert(presentation.as_bytes().to_vec(), spec);
    }
    /// Whether `presentation` was registered (a row's vouch, or a test's).
    pub fn registered(&self, presentation: &[u8]) -> bool {
        self.specs.lock().unwrap().contains_key(presentation)
    }
    pub fn withdraw(&self, presentation: &LeafPresentation) {
        self.withdrawn
            .lock()
            .unwrap()
            .insert(presentation.as_bytes().to_vec());
    }
    /// Whether a test withdrew `presentation` through [`Self::withdraw`].
    pub fn withdrawn_directly(&self, presentation: &[u8]) -> bool {
        self.withdrawn.lock().unwrap().contains(presentation)
    }
    pub fn wait_on(&self, presentation: &LeafPresentation) {
        self.waiting
            .lock()
            .unwrap()
            .insert(presentation.as_bytes().to_vec());
    }
    /// The key `presentation` waited on arrived: the door reads it again.
    pub fn unwait(&self, presentation: &LeafPresentation) {
        self.waiting.lock().unwrap().remove(presentation.as_bytes());
    }
    /// From here on a presentation is read between two passes and not when it is asked for;
    /// `on_read` is run whenever some are.
    pub fn read_late(&self, on_read: impl Fn() + Send + Sync + 'static) {
        *self.late.lock().unwrap() = Some(Late {
            known: HashSet::new(),
            missed: HashSet::new(),
            on_read: Box::new(on_read),
        });
    }
    /// How many times `token` was counted.
    pub fn counted(&self, token: &str) -> usize {
        self.counts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter(|t| **t == token)
            .count()
    }
    /// The member a default presentation names.
    pub fn member_of(presentation: &[u8]) -> Option<String> {
        parse(presentation).map(|(m, _)| m)
    }
}

fn parse(bytes: &[u8]) -> Option<(String, [u8; 32])> {
    let s = std::str::from_utf8(bytes).ok()?;
    let mut it = s.strip_prefix("pres|")?.split('|');
    let m = it.next()?.to_owned();
    let k = hex::decode(it.next()?).ok()?.try_into().ok()?;
    Some((m, k))
}

/// The default presentation of `member` for the leaf key `leaf_pub`.
pub fn pres(member: &str, leaf_pub: &[u8]) -> LeafPresentation {
    LeafPresentation::new(format!("pres|{member}|{}", hex::encode(leaf_pub)).into_bytes())
}

/// A default spec: `device` vouched for `leaf_key` in `room` as its member, in
/// force at [`NOW`].
pub fn spec(device: &str, room: &str, leaf_key: [u8; 32]) -> Spec {
    Spec {
        device: device.into(),
        iss: member_of(device).into(),
        author: Some(member_of(device).into()),
        room: room.into(),
        leaf_key,
        from: NOW - 10,
        until: NOW + 1_000_000,
        family: LEAF_VOUCH_FAMILY,
        disclosures: 1,
    }
}

/// The door of the group-level tests holds no rows: a withdrawal it was told
/// of is in every Commit's past, and every Commit is read at its clock. The
/// wire's double (`NodeDoor`) reads both from the rows a node holds.
#[async_trait::async_trait]
impl LeafDoorPort for TestDoor {
    fn verified(
        &self,
        presentation: &[u8],
        _at: DoorAt,
    ) -> Result<(VerifiedRow, VouchEnd, VouchSigner), DoorRead> {
        if self.waiting.lock().unwrap().contains(presentation) {
            return Err(DoorRead::Waiting);
        }
        if let Some(l) = self.late.lock().unwrap().as_mut() {
            if !l.known.contains(presentation) {
                l.missed.insert(presentation.to_vec());
                return Err(DoorRead::Waiting);
            }
        }
        let end = VouchEnd {
            ended: self.withdrawn.lock().unwrap().contains(presentation),
            at_ms: self.now.load(Ordering::SeqCst),
        };
        if let Some(s) = self.specs.lock().unwrap().get(presentation) {
            return Ok((s.row(), end, vouch_signer(&s.device)));
        }
        let (member, key) =
            parse(presentation).ok_or(DoorRead::Refused(LeafVouchRefusal::Absent))?;
        let room = self.room.lock().unwrap().clone();
        Ok((spec(&member, &room, key).row(), end, vouch_signer(&member)))
    }
    fn count(&self, token: &'static str) {
        self.counts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(token);
    }
    fn counted(&self, token: &str) -> usize {
        TestDoor::counted(self, token)
    }
    async fn prime(&self) -> bool {
        let mut late = self.late.lock().unwrap();
        let Some(l) = late.as_mut().filter(|l| !l.missed.is_empty()) else {
            return false;
        };
        l.known.extend(l.missed.drain());
        (l.on_read)();
        true
    }
}

/// A fresh leaf for `member`: its signer and its default presentation.
pub fn leaf(member: &str) -> (SignatureKeyPair, LeafPresentation) {
    let signer = mint_leaf_signer().unwrap();
    let p = pres(member, &signer.to_public_vec());
    (signer, p)
}

/// A joiner's key material and KeyPackage, vouched as `member`.
pub fn t_mint(member: &str) -> Result<(RoomKeyMaterial, KeyPackage), RoomGroupError> {
    let (signer, p) = leaf(member);
    mint_room_key_material(&p, signer)
}

pub async fn t_create(
    store: RoomState,
    room: &str,
    member: &str,
    retained: u64,
) -> Result<RoomGroup, RoomGroupError> {
    let (signer, p) = leaf(member);
    RoomGroup::create(store, &g(room), TestDoor::new(room), &p, signer, retained).await
}

pub async fn t_join(
    store: RoomState,
    room: &str,
    material: RoomKeyMaterial,
    welcome: &[u8],
    retained: u64,
) -> Result<RoomGroup, RoomGroupError> {
    RoomGroup::join(
        store,
        &g(room),
        TestDoor::new(room),
        material,
        welcome,
        retained,
    )
    .await
}

pub async fn t_load(
    store: RoomState,
    room: &str,
    retained: u64,
) -> Result<Option<RoomGroup>, RoomGroupError> {
    RoomGroup::load(store, &g(room), TestDoor::new(room), retained).await
}

/// A registry with a test door, whose methods take room names.
pub struct TReg {
    pub groups: RoomGroups,
    pub door: Arc<TestDoor>,
    member: String,
}

impl TReg {
    pub fn new(store: RoomState, member: &str) -> Self {
        Self::with_retention(store, member, super::group::DEFAULT_RETAINED_EPOCHS)
    }
    pub fn with_retention(store: RoomState, member: &str, n: u64) -> Self {
        let door = TestDoor::new("none");
        Self {
            groups: RoomGroups::with_retention(store, door.clone(), n),
            door,
            member: member.to_owned(),
        }
    }
    pub async fn open(&self, room: &str) -> Result<RoomGroup, RoomGroupError> {
        self.door.set_room(room);
        let (signer, p) = leaf(&self.member);
        self.groups.open(&g(room), &p, &signer).await
    }
    pub async fn open_existing(&self, room: &str) -> Result<Option<RoomGroup>, RoomGroupError> {
        self.door.set_room(room);
        self.groups.open_existing(&g(room)).await
    }
    pub async fn join(
        &self,
        room: &str,
        material: RoomKeyMaterial,
        welcome: &[u8],
    ) -> Result<RoomGroup, RoomGroupError> {
        self.door.set_room(room);
        self.groups.join(&g(room), material, welcome).await
    }
    pub async fn evict(&self, room: &str) -> bool {
        self.groups.evict(&g(room)).await
    }
    pub async fn stash_key_material(
        &self,
        room: &str,
        m: &RoomKeyMaterial,
    ) -> Result<(), RoomGroupError> {
        self.groups.stash_key_material(&g(room), m).await
    }
    pub async fn restore_key_material(
        &self,
        room: &str,
    ) -> Result<Option<RoomKeyMaterial>, RoomGroupError> {
        self.groups.restore_key_material(&g(room)).await
    }
}

/// The row id tests give a Commit: sha256 of its bytes.
pub fn rid(c: &RoomCommit) -> RowId {
    Sha256::digest(c.commit()).into()
}

/// Apply `c` at `g` as the row [`rid`] extending the row `c` names.
pub async fn apply(g: &RoomGroup, c: &RoomCommit) -> Result<CommitApplyOutcome, RoomGroupError> {
    g.apply_remote_commit(c.commit(), rid(c), c.prev()).await
}

/// Tell `g` it joined at the Commit `c`.
pub async fn joined(g: &RoomGroup, c: &RoomCommit) {
    g.joined_at(rid(c)).await.unwrap();
}

/// Tell `joiner` it joined at the head row of `founder` (which has not moved on).
pub async fn joined_like(joiner: &RoomGroup, founder: &RoomGroup) {
    let row = founder
        .head_row()
        .await
        .expect("the founder placed a commit");
    joiner.joined_at(row).await.unwrap();
}

/// A group of `gref` (a chat group or a call group of a room named by its
/// group reference text) founded by `member`, over a door for that room.
pub async fn t_create_ref(
    gref: &GroupRef,
    member: &str,
    retained: u64,
) -> Result<RoomGroup, RoomGroupError> {
    let (signer, p) = leaf(member);
    RoomGroup::create(
        RoomState::in_memory_for_tests(),
        gref,
        TestDoor::new_in(gref.room()),
        &p,
        signer,
        retained,
    )
    .await
}
