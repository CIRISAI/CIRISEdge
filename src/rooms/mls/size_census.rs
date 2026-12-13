//! MLS size census: the bytes a room group's KeyPackage, Commits, Welcome and
//! ratchet tree weigh at N leaves, measured through edge's own group code with
//! credentials of the production shape.
//!
//! Every leaf's credential is a real presented `mls:leaf_vouch` statement: the
//! persist producer drafts it (`ask::produce::mls::leaf_vouch`), a composite
//! (ML-DSA-65 + Ed25519) device signer signs it, and it is assembled with the
//! one disclosure that names the room, which is what a member presents. Only
//! the leaf door is the test double (it reads the registered spec instead of
//! verifying the statement); it does not change any byte that is measured.
//!
//! What the census measures, per N, and how:
//! - a KeyPackage: `key_package_to_bytes` (the `MlsMessage` wire form);
//! - the Commit adding the N-th member and the Commit removing one member at
//!   N: `RoomGroup::add_member` / `remove_member`, `RoomCommit::commit()`;
//! - the Welcome with the ratchet tree extension: `RoomCommit::welcome()`;
//! - the ratchet tree it carries: read out of that Welcome's GroupInfo by the
//!   joiner (`ProcessedWelcome`), TLS length;
//! - the Welcome without the tree: a parallel group built with raw openmls,
//!   the same ciphersuite and credentials, `use_ratchet_tree_extension(false)`
//!   (production configuration is not touched), at the same N;
//! - the rows around the MLS bytes: the persist drafts for `mls:key_package`,
//!   `mls:commit` and `mls:welcome` (the Welcome sealed by `wrap_welcome`),
//!   composite-signed and assembled.
//!
//! The composite-leaf table is COMPUTED from these measured parts.
#![allow(
    clippy::too_many_lines,
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_possible_wrap,
    clippy::similar_names,
    clippy::many_single_char_names
)]

use std::sync::Arc;
use std::time::Instant;

use ciris_crypto::xwing::{XWingPublicKey, XWingSecretKey};
use ciris_persist::ask::produce::mls::{
    self as pm, CommitFacts, KeyPackageFacts, LeafVouchFacts, MlsRoom, VouchPlacement, WelcomeFacts,
};
use ciris_persist::ask::produce::{GroupKind, Pen, RoomVoice};
use ciris_persist::federation::edition2::produce::signer_identity;
use ciris_persist::federation::erasable::{BlindDraft, DisclosureSet};
use ciris_persist::signing::{LocalSigner, LocalSignerConfig};
use ciris_verify_core::cde::{self, Value};
use ciris_verify_core::edition2::leaf_vouch::read_leaf_vouch_entry;
use openmls::prelude::{
    CredentialWithKey, GroupId, KeyPackage, MlsGroup, MlsGroupCreateConfig, MlsGroupJoinConfig,
    MlsMessageBodyIn, MlsMessageIn, ProcessedWelcome, RatchetTreeIn, Welcome,
};
use openmls_basic_credential::SignatureKeyPair;
use openmls_libcrux_crypto::Provider as LibcruxProvider;
use openmls_traits::OpenMlsProvider as _;
use sha2::{Digest, Sha256};
use tls_codec::{Deserialize as _, Serialize as _, Size as _};

use super::group::{
    key_package_to_bytes, mint_leaf_signer, mint_room_key_material, MarkPlaced, RoomCommit,
    RoomGroup, RoomKeyMaterial, DEFAULT_RETAINED_EPOCHS,
};
use super::leaf::{credential_for, LeafPresentation};
use super::state::RoomState;
use super::test_support::{g, room_ref, spec, TestDoor};
use super::welcome_wrap::wrap_welcome;
use super::CIPHERSUITE;

/// The statement cap (CC): 1 MiB.
const CAP: usize = 1_048_576;
/// The leaf counts the census measures.
const SIZES: [usize; 4] = [8, 32, 64, 130];
/// The largest N whose Welcome (tree inside) fits [`CAP`], measured: every
/// census size does (see the 130-leaf assertion).
const MEASURED_MAX_N: usize = 130;
/// One statement: 1 MiB plus 16 KiB.
const STATEMENT_CAP: usize = CAP + 16 * 1024;
/// One blob: 1 MiB plus 4,096.
const BLOB_CAP: usize = CAP + 4096;
/// The largest N whose ratchet tree fits [`BLOB_CAP`], measured by the probe.
const TREE_FITS_BLOB_N: usize = 192;
/// The largest N whose `mls:welcome` row (Welcome with tree, sealed, signed)
/// fits [`STATEMENT_CAP`], measured by the probe.
const WELCOME_ROW_FITS_N: usize = 194;
/// The largest N whose `mls:welcome` row fits persist's door at this pin
/// (`door::MAX_STATEMENT_BYTES`, 1 MiB), measured by the probe.
const WELCOME_ROW_FITS_DOOR_N: usize = 190;
/// The slot edge's group files its commit ledger under (`group.rs`
/// `LEDGER_SLOT`, private there): read only to report the bytes written.
const LEDGER_SLOT_FOR_CENSUS: u64 = u64::MAX - 1;
/// The leaf counts whose per-Add time the census prints.
const TIMED: [usize; 4] = [8, 32, 64, 130];

/// One Add through edge's group, timed: the Commit, the seconds
/// `add_member` took, and the bytes the store then holds for the ledger and
/// for the new epoch's snapshot.
async fn timed_add(
    group: &RoomGroup,
    store: &RoomState,
    slot: &str,
    name: &str,
    kp: KeyPackage,
) -> (RoomCommit, f64, usize, usize) {
    let t = Instant::now();
    let c = group.add_member(name, kp).await.unwrap();
    let secs = t.elapsed().as_secs_f64();
    let len = |v: Option<Vec<u8>>| v.map_or(0, |v| v.len());
    let ledger = len(store
        .group_state_get(slot, LEDGER_SLOT_FOR_CENSUS)
        .await
        .unwrap());
    let snap = len(store.group_state_get(slot, c.epoch()).await.unwrap());
    (c, secs, ledger, snap)
}

/// One timed Add, printed: which group, N after it, seconds, stored bytes.
fn print_add(kind: &str, n: usize, secs: f64, ledger: usize, snap: usize) {
    println!("CENSUS-ADD {kind} n={n} secs={secs:.4} ledger={ledger} snapshot={snap}");
}

/// Composite leaf, from the move's stated sizes: signature 3,373 bytes instead
/// of 64, public key 1,984 instead of 32.
const D_SIG: usize = 3373 - 64;
const D_KEY: usize = 1984 - 32;

/// The length of a TLS / QUIC variable-length vector prefix for `n` bytes
/// (RFC 9420 2.1.2).
fn vlen(n: usize) -> usize {
    if n < 64 {
        1
    } else if n < 16_384 {
        2
    } else {
        4
    }
}

/// How much a vector field grows when its content grows by `d`, prefix
/// included.
fn grown(content: usize, d: usize) -> usize {
    d + vlen(content + d) - vlen(content)
}

fn now_ms() -> u64 {
    u64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap()
}

/// A member's composite device key: signs leaf vouches and the MLS rows.
struct Device {
    signer: Arc<LocalSigner>,
    pen: Pen,
    _dir: tempfile::TempDir,
}

impl Device {
    async fn new(seed: u8) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let ed = dir.path().join("seed.bin");
        let pqc = dir.path().join("pqc.bin");
        std::fs::write(&ed, [seed; 32]).unwrap();
        std::fs::write(&pqc, [seed.wrapping_add(100); 32]).unwrap();
        let signer = Arc::new(
            LocalSigner::from_config(&LocalSignerConfig {
                key_id: format!("census-{seed}"),
                key_path: ed,
                pqc_key_id: Some(format!("census-pqc-{seed}")),
                pqc_key_path: Some(pqc),
            })
            .unwrap(),
        );
        let (kid, iss) = signer_identity(&signer).await.unwrap();
        Self {
            signer,
            pen: Pen { kid, iss },
            _dir: dir,
        }
    }

    async fn sign(&self, sig_structure: &[u8]) -> Vec<u8> {
        self.signer.sign_composite(sig_structure).await.unwrap()
    }

    /// The presented vouch for `leaf_key`: a vouch over `rooms` (the first is
    /// the one presented), assembled with exactly that room's disclosure.
    async fn presentation(&self, leaf_key: [u8; 32], rooms: &[String]) -> LeafPresentation {
        let entries: Vec<([u8; 32], &str)> = rooms.iter().map(|r| (leaf_key, r.as_str())).collect();
        let t = now_ms();
        let b = pm::leaf_vouch(
            &self.pen,
            &LeafVouchFacts {
                rooms: &entries,
                valid_from_ms: t,
                valid_until_ms: t + 24 * 60 * 60 * 1000,
                placement: VouchPlacement::SelfCollective,
                voice: RoomVoice::Public,
                asserted_at_ms: t,
            },
        )
        .unwrap();
        let sig = self.sign(&b.draft.sig_structure).await;
        let one: Vec<Vec<u8>> = b
            .disclosures
            .disclosures
            .iter()
            .filter(|d| match cde::decode(d) {
                Ok(Value::Array(a)) => a
                    .get(1)
                    .and_then(read_leaf_vouch_entry)
                    .is_some_and(|e| e.room == rooms[0]),
                _ => false,
            })
            .cloned()
            .collect();
        assert_eq!(one.len(), 1, "exactly the presented room's disclosure");
        LeafPresentation::new(
            BlindDraft {
                draft: b.draft,
                disclosures: DisclosureSet { disclosures: one },
            }
            .assemble(sig),
        )
    }
}

fn leaf_key(signer: &SignatureKeyPair) -> [u8; 32] {
    signer.to_public_vec().try_into().unwrap()
}

/// A vouched joiner of `room`: registered at `door`, its key material and
/// KeyPackage.
async fn member(
    dev: &Device,
    door: &TestDoor,
    room: &str,
    name: &str,
) -> (RoomKeyMaterial, KeyPackage) {
    let signer = mint_leaf_signer().unwrap();
    let k = leaf_key(&signer);
    let p = dev.presentation(k, &[room.to_owned()]).await;
    door.register(&p, spec(name, room, k));
    mint_room_key_material(&p, signer).unwrap()
}

fn welcome_of(bytes: &[u8]) -> Welcome {
    let MlsMessageBodyIn::Welcome(w) = MlsMessageIn::tls_deserialize(&mut &*bytes)
        .unwrap()
        .extract()
    else {
        panic!("not a Welcome");
    };
    w
}

/// One measured row of the census.
#[derive(Clone, Debug, Default)]
struct Row {
    n: usize,
    key_package: usize,
    add_commit: usize,
    remove_commit: usize,
    welcome_tree: usize,
    group_info_tree: usize,
    tree: usize,
    welcome_no_tree: usize,
    group_info_no_tree: usize,
    tree_raw: usize,
    nonblank_leaves: usize,
    kp_row: usize,
    commit_row: usize,
    remove_row: usize,
    sealed_welcome: usize,
    welcome_row: usize,
    secs_edge: f64,
    secs_raw: f64,
}

/// The parts of one leaf, measured on a KeyPackage's LeafNode.
#[derive(Debug, Default)]
struct LeafParts {
    leaf_node: usize,
    credential: usize,
    identity: usize,
    encryption_key: usize,
    signature_key: usize,
    signature: usize,
    init_key: usize,
    key_package_tls: usize,
}

fn leaf_parts(kp: &KeyPackage) -> LeafParts {
    let ln = kp.leaf_node();
    LeafParts {
        leaf_node: ln.tls_serialized_len(),
        credential: ln.credential().tls_serialized_len(),
        identity: ln.credential().serialized_content().len(),
        encryption_key: ln.encryption_key().tls_serialized_len(),
        signature_key: ln.signature_key().tls_serialized_len(),
        signature: ln.signature().tls_serialized_len(),
        init_key: kp.hpke_init_key().tls_serialized_len(),
        key_package_tls: kp.tls_serialized_len(),
    }
}

/// The raw-openmls twin with the tree extension OFF: same suite, same kind of
/// credential, members added in batches up to N-1, then one joiner.
struct RawTwin {
    provider: LibcruxProvider,
    signer: SignatureKeyPair,
    group: MlsGroup,
    used: usize,
}

impl RawTwin {
    async fn new(dev: &Device, room: &str) -> Self {
        let provider = LibcruxProvider::default();
        let signer = mint_leaf_signer().unwrap();
        signer.store(provider.storage()).unwrap();
        let p = dev
            .presentation(leaf_key(&signer), &[room.to_owned()])
            .await;
        let config = MlsGroupCreateConfig::builder()
            .ciphersuite(CIPHERSUITE)
            .use_ratchet_tree_extension(false)
            .build();
        let group = MlsGroup::new_with_group_id(
            &provider,
            &signer,
            &config,
            GroupId::from_slice(b"census-raw-twin"),
            CredentialWithKey {
                credential: credential_for(&p),
                signature_key: signer.to_public_vec().into(),
            },
        )
        .unwrap();
        Self {
            provider,
            signer,
            group,
            used: 0,
        }
    }

    fn add(&mut self, kps: &[KeyPackage]) -> Vec<u8> {
        let (_c, w, _gi) = self
            .group
            .add_members(&self.provider, &self.signer, kps)
            .unwrap();
        self.group.merge_pending_commit(&self.provider).unwrap();
        w.tls_serialize_detached().unwrap()
    }

    /// Grow to `n - 1` from `pool` (public KeyPackages; the twin never needs
    /// their private halves), then add `joiner`: its Welcome.
    fn welcome_at(&mut self, n: usize, pool: &[KeyPackage], joiner: KeyPackage) -> (Vec<u8>, f64) {
        let have = self.group.members().count();
        let need = n - 1 - have;
        if need > 0 {
            self.add(&pool[self.used..self.used + need]);
            self.used += need;
        }
        assert_eq!(self.group.members().count(), n - 1);
        let t = Instant::now();
        let w = self.add(&[joiner]);
        (w, t.elapsed().as_secs_f64())
    }

    fn tree_bytes(&self) -> Vec<u8> {
        self.group
            .export_ratchet_tree()
            .tls_serialize_detached()
            .unwrap()
    }
}

/// A joiner the twin can add: its own provider holds the private half.
fn raw_joiner(p: &LeafPresentation) -> (LibcruxProvider, KeyPackage) {
    let provider = LibcruxProvider::default();
    let signer = mint_leaf_signer().unwrap();
    signer.store(provider.storage()).unwrap();
    let kp = KeyPackage::builder()
        .build(
            CIPHERSUITE,
            &provider,
            &signer,
            CredentialWithKey {
                credential: credential_for(p),
                signature_key: signer.to_public_vec().into(),
            },
        )
        .unwrap()
        .key_package()
        .clone();
    (provider, kp)
}

/// The rows around the MLS bytes, composite-signed and assembled.
struct Rows<'a> {
    dev: &'a Device,
    room: &'a str,
    xwing: XWingPublicKey,
    gid: [u8; 32],
}

impl Rows<'_> {
    fn room(&self) -> MlsRoom<'_> {
        MlsRoom {
            kind: GroupKind::Community,
            group: self.room,
        }
    }

    async fn key_package(&self, message: &[u8]) -> usize {
        let d = pm::key_package(
            &self.dev.pen,
            &KeyPackageFacts {
                room: self.room(),
                message,
                voice: RoomVoice::Public,
                kem_xwing_pubkey: Some(self.xwing.as_bytes()),
                asserted_at_ms: now_ms(),
            },
        )
        .unwrap();
        d.assemble(self.dev.sign(&d.sig_structure).await).len()
    }

    async fn commit(&self, message: &[u8]) -> usize {
        let (head, prev, spend) = ([1u8; 32], [2u8; 32], [3u8; 32]);
        let d = pm::commit(
            &self.dev.pen,
            &CommitFacts {
                room: self.room(),
                message,
                head: &head,
                prev: Some(&prev),
                further_prev: &[],
                spends: &[spend],
                group: Some(&self.gid),
                asserted_at_ms: now_ms(),
            },
        )
        .unwrap();
        d.assemble(self.dev.sign(&d.sig_structure).await).len()
    }

    /// The sealed Welcome's length (`CDE([enc, ct])`) and its row.
    async fn welcome(&self, welcome: &[u8]) -> (usize, Vec<u8>) {
        let commit: [u8; 32] = Sha256::digest(welcome).into();
        let sealed = wrap_welcome(&self.xwing, &self.gid, &self.dev.pen.iss, &commit, welcome)
            .expect("sealed");
        let d = pm::welcome(
            &self.dev.pen,
            &WelcomeFacts {
                joiner: &self.dev.pen.iss,
                message: &sealed,
                commit: &commit,
                asserted_at_ms: now_ms(),
            },
        )
        .unwrap();
        let row = d.assemble(self.dev.sign(&d.sig_structure).await);
        (sealed.len(), row)
    }
}

/// The composite-leaf figures, computed from a measured row.
struct Composite {
    key_package: usize,
    add_commit: usize,
    remove_commit: usize,
    tree: usize,
    welcome_tree: usize,
    welcome_no_tree: usize,
    welcome_row: usize,
}

/// The content length of a TLS vector whose whole length (prefix included)
/// is `total`.
fn content_of(total: usize) -> usize {
    [1usize, 2, 4]
        .into_iter()
        .find(|p| total >= *p && vlen(total - p) == *p)
        .map(|p| total - p)
        .unwrap()
}

/// One leaf's growth: its signature key and its signature, prefixes included.
fn d_leaf(p: &LeafParts) -> usize {
    grown(content_of(p.signature_key), D_KEY) + grown(content_of(p.signature), D_SIG)
}

fn composite(r: &Row, p: &LeafParts) -> Composite {
    let leaf = d_leaf(p);
    // KeyPackage: its leaf, and its own signature (an Ed25519 signature
    // today, 64 bytes of content).
    let kp = leaf + grown(64, D_SIG);
    // Add Commit (openmls `add_members` forces a path): the proposals vector
    // holds one Add (the KeyPackage, a 2-byte proposal type, a 1-byte
    // ProposalOrRef tag); the UpdatePath carries the committer's new leaf; the
    // FramedContent signature.
    let add = grown(p.key_package_tls + 3, kp) + leaf + grown(64, D_SIG);
    // Remove Commit: the committer's leaf in the UpdatePath and the signature.
    let remove = leaf + grown(64, D_SIG);
    // The tree: every non-blank leaf grows; parent nodes carry no signature.
    let d_tree = grown(content_of(r.tree), r.nonblank_leaves * leaf);
    // GroupInfo with the tree: the tree sits in an extension's data vector
    // (content = the tree's TLS bytes) inside the extensions vector (content
    // taken as that one extension: 2-byte type + data vector); plus the
    // GroupInfo's own signature.
    let ext_data = grown(r.tree, d_tree);
    let exts = grown(2 + vlen(r.tree) + r.tree, ext_data);
    let d_gi_tree = exts + grown(64, D_SIG);
    // The Welcome's encrypted GroupInfo is the GroupInfo plus a 16-byte tag.
    let welcome_tree = r.welcome_tree + grown(r.group_info_tree + 16, d_gi_tree);
    let welcome_no_tree = r.welcome_no_tree + grown(r.group_info_no_tree + 16, grown(64, D_SIG));
    // The row grows by what its sealed message grows by, plus any CBOR
    // byte-string header that crosses a size class (3 bytes below 64 KiB, 5
    // from 64 KiB to 4 GiB).
    let cbor = |n: usize| {
        if n < 24 {
            1
        } else if n < 256 {
            2
        } else if n < 65_536 {
            3
        } else {
            5
        }
    };
    let d_w = welcome_tree - r.welcome_tree;
    // Three byte-string headers wrap it: the HPKE ciphertext, the row's
    // `message`, and the COSE payload (taken at the sealed message's length).
    let welcome_row = r.welcome_row + d_w + 2 * cbor(r.sealed_welcome + d_w)
        - 2 * cbor(r.sealed_welcome)
        + cbor(r.welcome_tree + 16 + d_w)
        - cbor(r.welcome_tree + 16);
    Composite {
        key_package: r.key_package + kp,
        add_commit: r.add_commit + add,
        remove_commit: r.remove_commit + remove,
        tree: r.tree + d_tree,
        welcome_tree,
        welcome_no_tree,
        welcome_row,
    }
}

/// The census: real groups at N = 8, 32 and 130, measured.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mls_size_census() {
    let t0 = Instant::now();
    let name = "census-room";
    let room = room_ref(name);
    let dev = Device::new(0x47).await;
    let door = TestDoor::new(name);
    let xwing = XWingSecretKey::generate().unwrap().public_key();
    let gid = g(name).group_id().unwrap();
    let rows = Rows {
        dev: &dev,
        room: &room,
        xwing,
        gid,
    };

    // The founder.
    let fsigner = mint_leaf_signer().unwrap();
    let fk = leaf_key(&fsigner);
    let fp = dev.presentation(fk, &[room.clone()]).await;
    door.register(&fp, spec("m0", &room, fk));
    let store = RoomState::in_memory_for_tests();
    let slot = g(name).slot().unwrap();
    let group = RoomGroup::create(
        store.clone(),
        &g(name),
        door.clone(),
        &fp,
        fsigner,
        DEFAULT_RETAINED_EPOCHS,
    )
    .await
    .unwrap();

    // One presentation's size, and a 32-room vouch's (the most a vouch names).
    let p1 = fp.as_bytes().len();
    let many: Vec<String> = (0..32).map(|i| room_ref(&format!("r{i}"))).collect();
    let mut many_rooms = vec![room.clone()];
    many_rooms.extend(many.into_iter().take(31));
    let p32 = dev.presentation(fk, &many_rooms).await.as_bytes().len();

    let mut twin = RawTwin::new(&dev, &room).await;
    let mut pool: Vec<KeyPackage> = Vec::new();
    let mut next = 1usize;
    let mut out: Vec<(Row, LeafParts)> = Vec::new();
    let mut t_stage = Instant::now();

    for &n in &SIZES {
        // Grow to N - 1.
        while group.member_count().await < n - 1 {
            let nm = format!("m{next}");
            next += 1;
            let (_m, kp) = member(&dev, &door, &room, &nm).await;
            pool.push(kp.clone());
            let (_c, secs, ledger, snap) = timed_add(&group, &store, &slot, &nm, kp).await;
            let have = group.member_count().await;
            if TIMED.contains(&have) {
                print_add("edge-unplaced", have, secs, ledger, snap);
            }
        }
        // The measured add: N - 1 -> N.
        let nm = format!("m{next}");
        next += 1;
        let (material, kp) = member(&dev, &door, &room, &nm).await;
        let parts = leaf_parts(&kp);
        let kp_bytes = key_package_to_bytes(kp.clone()).unwrap();
        pool.push(kp.clone());
        let (add, secs, ledger, snap) = timed_add(&group, &store, &slot, &nm, kp).await;
        assert_eq!(group.member_count().await, n);
        print_add("edge-unplaced", n, secs, ledger, snap);
        let welcome = add.welcome().expect("an Add has a Welcome").to_vec();

        // The joiner reads the tree out of the Welcome, and joins from it.
        let processed = ProcessedWelcome::new_from_welcome(
            material.provider.as_ref(),
            &MlsGroupJoinConfig::builder()
                .use_ratchet_tree_extension(true)
                .build(),
            welcome_of(&welcome),
        )
        .unwrap();
        let gi = processed.unverified_group_info();
        let group_info_tree = gi.tls_serialized_len();
        let tree_in: &RatchetTreeIn = gi
            .extensions()
            .ratchet_tree()
            .expect("edge's Welcome carries the tree")
            .ratchet_tree();
        let tree = tree_in.tls_serialized_len();
        let joined = processed
            .into_staged_welcome(material.provider.as_ref(), None)
            .unwrap()
            .into_group(material.provider.as_ref())
            .unwrap();
        assert_eq!(joined.members().count(), n);

        // The measured remove at N (a member near the left, not the joiner).
        let victim = group.member_key_ids().await[1].clone();
        let remove = group.remove_member(&victim).await.unwrap();
        assert_eq!(group.member_count().await, n - 1);
        let secs_edge = t_stage.elapsed().as_secs_f64();

        // The rows.
        let kp_row = rows.key_package(&kp_bytes).await;
        let commit_row = rows.commit(add.commit()).await;
        let remove_row = rows.commit(remove.commit()).await;
        let (sealed_welcome, welcome_row) = rows.welcome(&welcome).await;
        let welcome_row = welcome_row.len();

        // The twin without the tree extension, at the same N.
        let t_raw = Instant::now();
        let jp = dev.presentation([0x99; 32], &[room.clone()]).await;
        let (jprov, jkp) = raw_joiner(&jp);
        let (w_no_tree, twin_secs) = twin.welcome_at(n, &pool, jkp);
        print_add("twin", n, twin_secs, 0, 0);
        let tree_raw_bytes = twin.tree_bytes();
        let processed = ProcessedWelcome::new_from_welcome(
            &jprov,
            &MlsGroupJoinConfig::builder().build(),
            welcome_of(&w_no_tree),
        )
        .unwrap();
        let gi = processed.unverified_group_info();
        assert!(gi.extensions().ratchet_tree().is_none());
        let group_info_no_tree = gi.tls_serialized_len();
        // ... and the joiner joins with the tree delivered apart.
        let apart = RatchetTreeIn::tls_deserialize(&mut &*tree_raw_bytes).unwrap();
        let j = processed
            .into_staged_welcome(&jprov, Some(apart))
            .unwrap()
            .into_group(&jprov)
            .unwrap();
        assert_eq!(j.members().count(), n);
        assert_eq!(j.epoch(), twin.group.epoch());
        let secs_raw = t_raw.elapsed().as_secs_f64();

        let row = Row {
            n,
            key_package: kp_bytes.len(),
            add_commit: add.commit().len(),
            remove_commit: remove.commit().len(),
            welcome_tree: welcome.len(),
            group_info_tree,
            tree,
            welcome_no_tree: w_no_tree.len(),
            group_info_no_tree,
            tree_raw: tree_raw_bytes.len(),
            nonblank_leaves: n,
            kp_row,
            commit_row,
            remove_row,
            sealed_welcome,
            welcome_row,
            secs_edge,
            secs_raw,
        };
        println!("CENSUS-ROW {row:?}");
        println!("CENSUS-LEAF n={n} {parts:?}");
        out.push((row, parts));

        // Back to N for the next stage's growth (the remove left N - 1).
        t_stage = Instant::now();
    }

    // The fit probe: keep adding one member past the last census size and
    // measure each Add's Welcome, its tree and its row, until both caps are
    // passed.
    // The fit probe: keep adding one member past the last census size and
    // measure each Add's Welcome, its tree, its row and its Commit's row,
    // until the tree and the Welcome row have both passed their caps. The twin
    // takes one Add per step too, for the per-Add time.
    let t_probe = Instant::now();
    let (mut tree_fits, mut row_fits, mut door_fits) = (0usize, 0usize, 0usize);
    let (mut tree_fail, mut row_fail, mut door_fail) = (None, None, None);
    let mut commit_row_max = 0usize;
    let jp = dev.presentation([0x98; 32], &[room.clone()]).await;
    loop {
        let nm = format!("m{next}");
        next += 1;
        let (material, kp) = member(&dev, &door, &room, &nm).await;
        let (add, secs, ledger, snap) = timed_add(&group, &store, &slot, &nm, kp).await;
        let n = group.member_count().await;
        print_add("edge-unplaced", n, secs, ledger, snap);
        let (_, jkp) = raw_joiner(&jp);
        let t = Instant::now();
        twin.add(&[jkp]);
        print_add(
            "twin",
            twin.group.members().count(),
            t.elapsed().as_secs_f64(),
            0,
            0,
        );
        let welcome = add.welcome().expect("an Add has a Welcome").to_vec();
        let processed = ProcessedWelcome::new_from_welcome(
            material.provider.as_ref(),
            &MlsGroupJoinConfig::builder()
                .use_ratchet_tree_extension(true)
                .build(),
            welcome_of(&welcome),
        )
        .unwrap();
        let tree = processed
            .unverified_group_info()
            .extensions()
            .ratchet_tree()
            .expect("edge's Welcome carries the tree")
            .ratchet_tree()
            .tls_serialized_len();
        let (_, row) = rows.welcome(&welcome).await;
        let commit_row = rows.commit(add.commit()).await;
        commit_row_max = commit_row_max.max(commit_row);
        println!(
            "CENSUS-PROBE n={n} welcome={} tree={tree} welcome_row={} add_commit={} add_commit_row={commit_row}",
            welcome.len(),
            row.len(),
            add.commit().len()
        );
        if tree <= BLOB_CAP {
            tree_fits = n;
        } else if tree_fail.is_none() {
            tree_fail = Some(n);
        }
        if row.len() <= STATEMENT_CAP {
            row_fits = n;
        } else if row_fail.is_none() {
            row_fail = Some(n);
        }
        // Persist's door at this pin: the statement's pure gates (size before
        // any key is read), on the row as it would be put.
        let keys: std::collections::BTreeMap<
            [u8; 32],
            ciris_crypto::composite::CompositePublicKey,
        > = std::collections::BTreeMap::new();
        match ciris_persist::federation::edition2::door::pure_statement_gates(&row, &keys) {
            Err(e @ ciris_persist::federation::Error::EnvelopeTooLarge { .. }) => {
                if door_fail.is_none() {
                    door_fail = Some(n);
                    println!("CENSUS door refuses n={n}: {e} ({e:?})");
                }
            }
            _ => door_fits = n,
        }
        if tree > BLOB_CAP && row.len() > STATEMENT_CAP && door_fail.is_some() {
            break;
        }
    }
    println!(
        "CENSUS fit: tree <= {BLOB_CAP} up to N={tree_fits} (first over: {tree_fail:?}); \
         mls:welcome row <= {STATEMENT_CAP} up to N={row_fits} (first over: {row_fail:?}); \
         mls:welcome row through persist's door (MAX_STATEMENT_BYTES) up to N={door_fits} \
         (first refused: {door_fail:?}); largest Add Commit row seen {commit_row_max} \
         ({:.1}s)",
        t_probe.elapsed().as_secs_f64()
    );

    // The same growth with the host placing every Commit (`mark_placed`,
    // as production does once the row is put): a second group, to 130.
    let pstore = RoomState::in_memory_for_tests();
    let psigner = mint_leaf_signer().unwrap();
    let pk = leaf_key(&psigner);
    let pp = dev.presentation(pk, &[room.clone()]).await;
    door.register(&pp, spec("p0", &room, pk));
    let placed = RoomGroup::create(
        pstore.clone(),
        &g(name),
        door.clone(),
        &pp,
        psigner,
        DEFAULT_RETAINED_EPOCHS,
    )
    .await
    .unwrap();
    let t_placed = Instant::now();
    for i in 1..130usize {
        let nm = format!("p{i}");
        let (_m, kp) = member(&dev, &door, &room, &nm).await;
        let (c, secs, _, snap) = timed_add(&placed, &pstore, &slot, &nm, kp).await;
        let t = Instant::now();
        let row: [u8; 32] = Sha256::digest(c.commit()).into();
        assert_eq!(
            placed.mark_placed(&c, row).await.unwrap(),
            MarkPlaced::Removed
        );
        let mark = t.elapsed().as_secs_f64();
        let have = placed.member_count().await;
        if TIMED.contains(&have) {
            let ledger = pstore
                .group_state_get(&slot, LEDGER_SLOT_FOR_CENSUS)
                .await
                .unwrap()
                .map_or(0, |v| v.len());
            print_add("edge-placed", have, secs, ledger, snap);
            println!("CENSUS-ADD edge-placed-mark n={have} secs={mark:.4}");
        }
    }
    println!(
        "CENSUS placed growth to 130: {:.1}s",
        t_placed.elapsed().as_secs_f64()
    );

    println!("CENSUS presentation 1-room={p1} 32-room={p32}");
    println!(
        "CENSUS measured (bytes; edge group code, production-shaped credential)\n\
         | N | KeyPackage | Add Commit | Remove Commit | Welcome (tree in) | tree | Welcome (no tree, twin) | twin tree | GroupInfo in Welcome | sealed Welcome | mls:welcome row | KP row | Add Commit row | Remove Commit row | s (edge) | s (twin) |"
    );
    for (r, _) in &out {
        println!(
            "| {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {:.1} | {:.1} |",
            r.n,
            r.key_package,
            r.add_commit,
            r.remove_commit,
            r.welcome_tree,
            r.tree,
            r.welcome_no_tree,
            r.tree_raw,
            r.group_info_tree,
            r.sealed_welcome,
            r.welcome_row,
            r.kp_row,
            r.commit_row,
            r.remove_row,
            r.secs_edge,
            r.secs_raw
        );
    }
    println!(
        "CENSUS computed from measured parts (composite leaf)\n\
         | N | KeyPackage | Add Commit | Remove Commit | tree | Welcome (tree in) | Welcome (no tree) | mls:welcome row |"
    );
    for (r, p) in &out {
        let c = composite(r, p);
        println!(
            "| {} | {} | {} | {} | {} | {} | {} | {} |",
            r.n,
            c.key_package,
            c.add_commit,
            c.remove_commit,
            c.tree,
            c.welcome_tree,
            c.welcome_no_tree,
            c.welcome_row
        );
    }
    println!("CENSUS total {:.1}s", t0.elapsed().as_secs_f64());

    // The stable claims.
    let at = |n: usize| &out.iter().find(|(r, _)| r.n == n).unwrap().0;
    assert!(
        at(MEASURED_MAX_N).welcome_tree < CAP,
        "the {MEASURED_MAX_N}-leaf Welcome fits 1 MiB today"
    );
    assert_eq!(
        (tree_fits, row_fits, door_fits),
        (
            TREE_FITS_BLOB_N,
            WELCOME_ROW_FITS_N,
            WELCOME_ROW_FITS_DOOR_N
        ),
        "the largest N under the blob cap, the statement cap and persist's door"
    );
    for (r, _) in &out {
        assert!(r.tree < r.welcome_tree, "the Welcome carries the tree");
        assert!(r.welcome_no_tree < r.welcome_tree);
    }
}

/// openmls 0.8.1 binds a tree delivered apart from the Welcome by the tree
/// hash in the GroupInfo's group context: a stale tree is refused
/// (`TreeHashMismatch`), no tree is refused (`MissingRatchetTree`), the right
/// tree joins with the same tree.
#[tokio::test]
async fn mls_size_census_tree_apart_binds_by_tree_hash() {
    let name = "census-apart";
    let room = room_ref(name);
    let dev = Device::new(0x48).await;
    let mut twin = RawTwin::new(&dev, &room).await;
    let mut pool = Vec::new();
    for i in 0..6u8 {
        let p = dev.presentation([i; 32], &[room.clone()]).await;
        pool.push(raw_joiner(&p).1);
    }
    twin.add(&pool);

    // Stale: the tree before the joiner's Add.
    let stale = twin.tree_bytes();
    let p = dev.presentation([0x51; 32], &[room.clone()]).await;
    let (prov, kp) = raw_joiner(&p);
    let w = twin.add(&[kp]);
    let err = StagedWelcomeTry::run(&prov, &w, Some(&stale)).unwrap_err();
    println!("CENSUS stale tree: {err}");
    assert!(err.contains("TreeHashMismatch"), "{err}");

    // None: the Welcome has no tree and none is given.
    let p = dev.presentation([0x52; 32], &[room.clone()]).await;
    let (prov, kp) = raw_joiner(&p);
    let w = twin.add(&[kp]);
    let err = StagedWelcomeTry::run(&prov, &w, None).unwrap_err();
    println!("CENSUS no tree: {err}");
    assert!(err.contains("MissingRatchetTree"), "{err}");

    // The right tree joins at the committer's epoch, same tree hash.
    let p = dev.presentation([0x53; 32], &[room.clone()]).await;
    let (prov, kp) = raw_joiner(&p);
    let w = twin.add(&[kp]);
    let right = twin.tree_bytes();
    let j = StagedWelcomeTry::run(&prov, &w, Some(&right)).unwrap();
    assert_eq!(j.epoch(), twin.group.epoch());
    assert_eq!(j.export_ratchet_tree(), twin.group.export_ratchet_tree());
    assert_eq!(j.members().count(), twin.group.members().count());
}

struct StagedWelcomeTry;

impl StagedWelcomeTry {
    fn run(
        prov: &LibcruxProvider,
        welcome: &[u8],
        tree: Option<&[u8]>,
    ) -> Result<MlsGroup, String> {
        let tree = tree.map(|b| RatchetTreeIn::tls_deserialize(&mut &*b).unwrap());
        openmls::prelude::StagedWelcome::new_from_welcome(
            prov,
            &MlsGroupJoinConfig::builder().build(),
            welcome_of(welcome),
            tree,
        )
        .map_err(|e| format!("{e:?}"))?
        .into_group(prov)
        .map_err(|e| format!("{e:?}"))
    }
}
