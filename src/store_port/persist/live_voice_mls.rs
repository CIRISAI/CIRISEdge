//! A call's group in a private room over a REAL engine: the room existed before
//! any of its members knew of MLS, so no host says who joined and no host hands
//! over a key. What a Welcome is sealed to is read from the joining device's own
//! room key record.

use std::collections::BTreeSet;

use super::*;
use crate::call::group::{CallGroupState, CallGroupView};
use crate::call::types::CallId;
use crate::mesh::wire::mls::{MlsSeat, MlsWire, MlsWireConfig, RosterNote};
use crate::rooms::mls::ids::GroupRef;
use crate::rooms::mls::rows::{LocalMlsSigner, MlsRowSigner as _};
use crate::rooms::mls::welcome_wrap::unwrap_welcome;
use crate::store_port::mls::{
    CommitDraft, MlsHeadsDraft, MlsRead, MlsRoomKind, MlsRoomRef, MlsVoice, WelcomeRow,
};
use crate::store_port::RowId;

const CALL: CallId = CallId([0x3c; 32]);

type View = tokio::sync::watch::Receiver<CallGroupView>;

/// One device's runtime over the one store, and its view of the call.
struct Device {
    wire: MlsWire,
    view: View,
    secret: Arc<XWingSecretKey>,
}

/// Alice's first device has opened a call and let in Bob and her own phone, by one
/// Commit. The room key of each device is a key of its person's voice.
struct Call {
    store: Arc<dyn StorePort>,
    group: String,
    alice: Device,
    bob: Device,
    phone: Device,
    va: String,
    vb: String,
    nodes: (RealNode, RealNode, RealNode),
    /// The room keys of Alice's first device and of her phone, and the row that made the
    /// phone's one of her voice.
    keys: (RoomKey, RoomKey, EngineRow),
}

/// A device's runtime over the store, seated in the room.
async fn runtime(
    store: &Arc<dyn StorePort>,
    group: &str,
    key: &RoomKey,
    voice: &str,
    seated_at: RowId,
    secret: XWingSecretKey,
    roster_head: RowId,
) -> (MlsWire, Arc<XWingSecretKey>) {
    let secret = Arc::new(secret);
    let cfg = MlsWireConfig::with_store_door(Arc::clone(store), Arc::new(now_ms), Arc::new(|_| {}));
    let wire = MlsWire::open(
        Arc::clone(store),
        Arc::new(MemoryRoomStateStore::new()),
        cfg,
        Arc::new(|_| {}),
    )
    .await
    .expect("the runtime opens");
    let signer = LocalMlsSigner::seated(Arc::clone(&key.signer), store.as_ref())
        .await
        .expect("the room key signs as its voice");
    assert_eq!(signer.pen().iss, voice, "the key speaks for its voice");
    wire.install_seat(
        group,
        MlsSeat {
            kind: MlsRoomKind::Community,
            voice: MlsVoice::Private(seated_at),
            signer: Arc::new(signer),
            welcome_secret: Arc::clone(&secret),
        },
        now_ms(),
    )
    .await
    .expect("seated");
    wire.note_roster(
        group,
        RosterNote {
            heads: vec![roster_head],
            proposer: voice.to_owned(),
            joined: Vec::new(),
            removed: Vec::new(),
        },
        0,
    )
    .await
    .expect("the roster head is told");
    wire.on_tick(0, now_ms()).await;
    (wire, secret)
}

#[allow(clippy::too_many_arguments)]
async fn device(
    store: &Arc<dyn StorePort>,
    group: &str,
    key: &RoomKey,
    voice: &str,
    seated_at: RowId,
    secret: XWingSecretKey,
    roster_head: RowId,
    opens: bool,
) -> Device {
    let (wire, secret) = runtime(store, group, key, voice, seated_at, secret, roster_head).await;
    let view = if opens {
        wire.start_call_group(group, CALL, now_ms()).await
    } else {
        wire.enter_call(group, CALL, now_ms()).await
    }
    .expect("in the call, or waiting for a Welcome");
    Device { wire, view, secret }
}

async fn call(seeds: [u8; 8]) -> Call {
    let Seated { s, add_rk, .. } = Box::pin(seated(seeds, false)).await;
    let Scene {
        na,
        nbob,
        np,
        ra,
        rbob,
        rk,
        va,
        vb,
        xa,
        xbob,
        xk,
        group,
        head_a,
        head_bob,
        roster_head,
        ..
    } = s;
    let store: Arc<dyn StorePort> = na.store.clone();
    let head = RowId(roster_head.0);
    let alice = device(&store, &group, &ra, &va, RowId(head_a.0), xa, head, true).await;
    let bob = device(
        &store,
        &group,
        &rbob,
        &vb,
        RowId(head_bob.0),
        xbob,
        head,
        false,
    )
    .await;
    let phone = device(&store, &group, &rk, &va, RowId(add_rk.0), xk, head, false).await;
    for (member, device) in [(&vb, &vb), (&va, &rk.pen.iss)] {
        alice
            .wire
            .call_add(&group, &CALL, member, device, 1)
            .await
            .expect("asked for");
    }
    alice.wire.on_tick(1, now_ms()).await;
    Call {
        store,
        group,
        alice,
        bob,
        phone,
        va,
        vb,
        nodes: (na, nbob, np),
        keys: (ra, rk, add_rk),
    }
}

/// Each Welcome of the call is sealed to the key the joining device's own record
/// states: Bob's to his, the phone's to the phone's and not to the first key of the
/// voice it speaks as.
///
/// Would catch: a joiner kept out because nobody handed over a key; a key looked up
/// by the member, which seals the phone's Welcome to the other device.
#[tokio::test(flavor = "multi_thread")]
async fn voice_key_a_private_rooms_call_seals_each_welcome_to_the_devices_own_record() {
    let c = Box::pin(call([0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18])).await;
    let gid = GroupRef::Call {
        room: c.group.clone(),
        call: CALL,
    }
    .group_id()
    .expect("a group");
    let welcome = |joiner: String| {
        let (store, counts) = (Arc::clone(&c.store), c.alice.wire.counts());
        async move {
            let mut w: Vec<WelcomeRow> = store.mls_welcomes_for(&joiner, None).await.unwrap().items;
            assert_eq!(w.len(), 1, "one Welcome to {joiner}: {counts:?}");
            w.remove(0)
        }
    };
    let opens = |by: &Device, joiner: &str, w: &WelcomeRow| {
        unwrap_welcome(&by.secret, &gid, joiner, &w.commit.0, &w.message).is_ok()
    };
    let to_bob = welcome(c.vb.clone()).await;
    assert!(opens(&c.bob, &c.vb, &to_bob));
    let to_phone = welcome(c.va.clone()).await;
    assert!(opens(&c.phone, &c.va, &to_phone));
    assert!(!opens(&c.alice, &c.va, &to_phone), "not the first device's");
    print_sizes(&c).await;
}

/// What the rows of this call and of the three devices' pools take, by family: the
/// signed statements as the store keeps them, without its indexes.
async fn print_sizes(c: &Call) {
    use ciris_persist::present::mls::{P_COMMIT, P_KEY_PACKAGE, P_LEAF_VOUCH, P_WELCOME};
    use ciris_verify_core::namespace_match::family_id;
    let dir = c.nodes.0.store.dir();
    for (what, family) in [
        ("vouch", P_LEAF_VOUCH),
        ("KeyPackage", P_KEY_PACKAGE),
        ("Commit", P_COMMIT),
        ("Welcome", P_WELCOME),
    ] {
        let mut sizes = Vec::new();
        for member in [&c.va, &c.vb] {
            let held = dir
                .edition2_statements_about(&family_id(family), member)
                .await
                .unwrap();
            sizes.extend(held.iter().map(Vec::len));
        }
        println!(
            "{what}: {} rows, {} bytes in all, one by one {sizes:?}",
            sizes.len(),
            sizes.iter().sum::<usize>()
        );
    }
}

/// The same call on the real store to its end: both joiners are in, and the three
/// devices read one key.
#[tokio::test(flavor = "multi_thread")]
async fn voice_key_a_private_rooms_call_takes_in_a_member_and_a_second_device() {
    let c = Box::pin(call([0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28])).await;
    for d in [&c.alice, &c.bob, &c.phone] {
        d.wire.on_tick(2, now_ms()).await;
    }
    let mut want = vec![c.va.clone(), c.va.clone(), c.vb.clone()];
    want.sort();
    let mut keys = Vec::new();
    for d in [&c.alice, &c.bob, &c.phone] {
        let v = d.view.borrow();
        assert_eq!(v.state, CallGroupState::In, "{:?}", d.wire.counts());
        let mut members: Vec<String> = v.leaves.iter().map(|l| l.member.to_string()).collect();
        members.sort();
        assert_eq!(members, want);
        let seed = v.seeds.iter().find(|s| s.epoch == v.epoch);
        keys.push(seed.map(|s| **s.seed));
    }
    assert!(keys[0].is_some() && keys.iter().all(|k| *k == keys[0]));
}

/// The members of the call by its view, and the key of its epoch.
fn heard(d: &Device) -> (Vec<String>, Option<[u8; 32]>) {
    let v = d.view.borrow();
    let mut members: Vec<String> = v.leaves.iter().map(|l| l.device.to_string()).collect();
    members.sort();
    let seed = v.seeds.iter().find(|s| s.epoch == v.epoch);
    (members, seed.map(|s| **s.seed))
}

/// Alice's phone is taken out of her voice in a private room while a call runs: the row that
/// ends its room key is placed in the room (`identity:occurrence_revocation`), signed by her
/// first device, and lands once more than half of the voice's keys have signed it.
///
/// Would catch: a phone that goes on hearing the calls of a room its person has taken it out
/// of, for its leaf is vouched for by its room key and not by the key on the person's list; a
/// host that has to tell the call; and a leaf that goes before the row has landed, by the
/// word of one key alone (CIRISServer#1157).
///
/// The row names what is held good of the phone, its leaf's vouch first
/// (`Engine::trusted_through_of`).
#[tokio::test(flavor = "multi_thread")]
async fn voice_key_a_devices_leaf_leaves_the_call_once_its_room_key_has_ended() {
    Box::pin(ends_a_room_key_in_a_call(
        [0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38],
        true,
    ))
    .await;
}

/// The same where the row names nothing of the phone, as of a stolen one: the call has to have
/// a key all the same.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "kernel 0.12.3 to 0.15.0 end the vouch for the Commits before the end as well: the call has no key, ever (CIRISKernel#172)"]
async fn voice_key_a_call_goes_on_after_a_room_key_that_nothing_is_kept_of() {
    Box::pin(ends_a_room_key_in_a_call(
        [0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48],
        false,
    ))
    .await;
}

async fn ends_a_room_key_in_a_call(seeds: [u8; 8], keeps: bool) {
    use ciris_persist::ask::produce::{evict_device, Eviction, GrantPlacement};
    use ciris_verify_core::edition2::keys::KEY_RECORD_FAMILY;
    let c = Box::pin(call(seeds)).await;
    let (ra, rk, add_rk) = &c.keys;
    let all = [&c.alice, &c.bob, &c.phone];
    let tick = async |at: u64| {
        for _ in 0..2 {
            for d in all {
                d.wire.on_tick(at, now_ms()).await;
            }
        }
    };
    tick(2).await;
    let mut three = vec![c.va.clone(), rk.pen.iss.clone(), c.vb.clone()];
    three.sort();
    let (members, before) = heard(&c.alice);
    assert_eq!(members, three);
    assert!(before.is_some() && all.iter().all(|d| heard(d).1 == before));

    let dir = c.nodes.0.store.dir();
    let mut cites = vec![add_rk.0];
    for iss in [&ra.pen.iss, &rk.pen.iss] {
        let of = dir.edition2_statements_about(KEY_RECORD_FAMILY, iss).await;
        cites.push(row(&of.unwrap()[0]).0);
    }
    let kept: Vec<[u8; 32]> = if keeps {
        let tips = c.nodes.0.store.engine.trusted_through_of(&rk.pen.iss);
        tips.await.unwrap().iter().map(|r| r.0).collect()
    } else {
        Vec::new()
    };
    let at = now_ms();
    let draft = evict_device(
        &ra.pen,
        &Eviction {
            placement: GrantPlacement::Group(GroupKind::Community, &c.group),
            identity_key_id: &c.va,
            occurrence_key_id: &rk.pen.iss,
            author: None,
            for_key_id: None,
            revoked_at_ms: at,
            effective_at_ms: at,
            head: &add_rk.0,
            further_heads: &[],
            cites: &cites,
            trusted_through: &kept,
            asserted_at_ms: at,
        },
    );
    let by_first = ra.sign(&draft.expect("the draft")).await;
    let gid = crate::store_port::room_group_id(&c.group).expect("the room");
    put_kept(&c.nodes.0, "one key's word", &by_first).await;
    tick(60_000).await;
    let keys = voice_keys(&c.nodes.0, &gid, &c.va).await;
    assert_eq!(keys.len(), 2, "one of two: it has not landed");
    assert_eq!(
        heard(&c.alice),
        (three.clone(), before),
        "and nobody leaves"
    );

    // The second of two is the phone's own here; of three keys it could be any other.
    let second = rk.sign(&further_voice(&by_first, &rk.pen).unwrap()).await;
    put_kept(&c.nodes.0, "more than half", &second).await;
    assert_eq!(
        voice_keys(&c.nodes.0, &gid, &c.va).await,
        std::slice::from_ref(&c.va)
    );
    for at in [61_000, 62_000, 70_000, 80_000, 100_000] {
        tick(at).await;
    }
    let mut two = vec![c.va.clone(), c.vb.clone()];
    two.sort();
    let (members, after) = heard(&c.alice);
    assert_eq!(members, two, "{:?}", c.alice.wire.counts());
    assert!(after.is_some() && after != before, "a new key");
    assert_eq!(heard(&c.bob), (two, after), "{:?}", c.bob.wire.counts());
    let phone = c.phone.view.borrow();
    assert_ne!(phone.state, CallGroupState::In);
    let has = phone.seeds.iter().any(|s| Some(**s.seed) == after);
    assert!(!has, "the phone has no key of what is said now");
}

/// Dave, admitted by Alice at the moment Bob was: her voice counts him in over the
/// founding too, so the room has two roster heads.
struct Dave {
    key: RoomKey,
    secret: XWingSecretKey,
    seated_at: RowId,
    /// The row that counts him in.
    head: RowId,
}

async fn admit_dave(s: &Scene, seed: u8) -> Dave {
    let person = room_key(seed).await;
    let key = room_key(seed.wrapping_add(1)).await;
    let secret = XWingSecretKey::generate().unwrap();
    let rec_person = person
        .sign(&key_record_draft(&person.key, &["user"], s.base, None, None).unwrap())
        .await;
    let rec = room_record(&key, &secret, &s.group, &person.pen.iss, None, s.base).await;
    let seated_at = row(&rec);
    let member = key.pen.iss.clone();
    let invited =
        s.ra.sign(
            &propose_member(
                &s.ra.pen,
                &member,
                &Proposal {
                    kind: GroupKind::Community,
                    group: &s.group,
                    head: &s.founding.0,
                    role: None,
                    asserted_at_ms: s.base + 210,
                    expires_at_ms: s.base + 9_000_000,
                    voice: RoomVoice::Private(&s.head_a.0),
                    voice_entries: ciris_persist::ask::produce::VoiceEntries::NoneCited,
                },
            )
            .expect("proposal"),
        )
        .await;
    let accepted = key
        .sign(
            &accept_invitation(
                &key.pen,
                GroupKind::Community,
                &s.group,
                &row(&invited).0,
                None,
                &RoomVoice::Private(&seated_at.0),
                s.base + 310,
            )
            .expect("acceptance"),
        )
        .await;
    let counted =
        s.ra.sign(
            &counted_widening(
                &s.ra.pen,
                &Change {
                    kind: GroupKind::Community,
                    group: &s.group,
                    member: &member,
                    head: &s.founding.0,
                    further_heads: &[],
                    effective_at_ms: s.base + 410,
                    asserted_at_ms: s.base + 410,
                    voice: RoomVoice::Private(&s.head_a.0),
                    voice_entries: ciris_persist::ask::produce::VoiceEntries::NoneCited,
                },
                &row(&accepted).0,
                None,
                s.base + 410,
            )
            .expect("widening"),
        )
        .await;
    put_all(
        &s.na,
        "Dave's admission",
        &[&rec_person, &rec, &invited, &accepted, &counted],
    )
    .await;
    Dave {
        key,
        secret,
        seated_at: RowId(seated_at.0),
        head: RowId(row(&counted).0),
    }
}

/// Two admissions at once, read as a Commit that names both heads reads them: both
/// newcomers are seated beside Alice, neither head states the room's MLS group, and the
/// founding under both does. One head alone does not seat the other's newcomer. The row
/// the store drafts names both.
///
/// Would catch: several heads read as what they have in common, which keeps both out; a
/// membership row taken for a version; a Commit row that drops a head.
#[tokio::test(flavor = "multi_thread")]
async fn voice_key_two_admissions_at_once_are_read_together() {
    fn ask<'a>(heads: &'a [RowId], members: &'a [String]) -> MlsHeadsDraft<'a> {
        MlsHeadsDraft {
            heads,
            past: &[],
            members,
        }
    }
    let s = Box::pin(scene([0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38])).await;
    let dave = admit_dave(&s, 0x39).await;
    let vd = dave.key.pen.iss.clone();
    let bobs = RowId(s.roster_head.0);
    let mut heads = vec![bobs, dave.head];
    heads.sort();
    let dir = s.na.store.dir();
    let held = ciris_persist::ask::seats::roster_heads(&*dir, &s.gid)
        .await
        .expect("the room's heads");
    let mut held: Vec<RowId> = held.heads.iter().map(|h| RowId(h.0)).collect();
    held.sort();
    assert_eq!(held, heads, "the store has both heads");

    let store: Arc<dyn StorePort> = s.na.store.clone();
    let members = [s.va.clone(), s.vb.clone(), vd.clone()];
    let seated = |of: &[&String]| of.iter().map(|m| (*m).clone()).collect::<BTreeSet<_>>();
    let read = match store
        .mls_roster_heads(&s.group, ask(&heads, &members))
        .await
    {
        Ok(MlsRead::Answer(r)) => r,
        other => panic!("the heads are read: {other:?}"),
    };
    assert_eq!(read.seats, seated(&[&s.va, &s.vb, &vd]));
    assert!(read.heads.iter().all(|h| h.gen.is_none()));
    let founding = RowId(s.founding.0);
    let versions: Vec<RowId> = read.versions.iter().map(|v| v.row).collect();
    assert_eq!(versions, [founding], "one version under both");
    for (head, newcomer) in [(bobs, &s.vb), (dave.head, &vd)] {
        let alone = store
            .mls_roster_heads(&s.group, ask(&[head], &members))
            .await;
        assert!(
            matches!(&alone, Ok(MlsRead::Answer(r)) if r.seats == seated(&[&s.va, newcomer])),
            "{alone:?}"
        );
    }

    let signer = LocalMlsSigner::seated(Arc::clone(&s.ra.signer), store.as_ref())
        .await
        .expect("the room key signs as its voice");
    let draft = CommitDraft {
        room: MlsRoomRef {
            kind: MlsRoomKind::Community,
            group: s.group.clone(),
        },
        message: vec![0xC0; 8],
        head: heads[0],
        further_heads: vec![heads[1]],
        prev: None,
        further_prev: Vec::new(),
        spends: Vec::new(),
        follows: Vec::new(),
        group: [7; 32],
        call: Some(CALL.0),
        voice: MlsVoice::Private(RowId(s.head_a.0)),
        asserted_at_ms: now_ms(),
    };
    let d = store
        .mls_draft_commit(&signer.pen(), &draft)
        .await
        .expect("a Commit of two heads is drafted");
    for h in &heads {
        assert!(
            d.payload.windows(32).any(|w| w == h.0),
            "the row names both heads"
        );
    }
}

/// Bob and Dave are admitted at the same moment and join the call Alice has opened: one
/// Commit lets both in, and the three read one key.
///
/// Waits on the Kernel: both heads are rows that count somebody in, at which no
/// Commit stands before 0.7.4 (`version_below`).
#[tokio::test(flavor = "multi_thread")]
#[ignore = "waits on Kernel 0.7.4: a Commit at a membership head"]
async fn voice_key_two_members_admitted_at_once_hear_each_other_in_the_call() {
    let s = Box::pin(scene([0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58])).await;
    let store: Arc<dyn StorePort> = s.na.store.clone();
    let dave = admit_dave(&s, 0x59).await;
    let vd = dave.key.pen.iss.clone();
    let heads = vec![RowId(s.roster_head.0), dave.head];
    let (at_a, at_b) = (RowId(s.head_a.0), RowId(s.head_bob.0));
    let head = heads[0];
    let alice = device(&store, &s.group, &s.ra, &s.va, at_a, s.xa, head, true).await;
    let bob = device(&store, &s.group, &s.rbob, &s.vb, at_b, s.xbob, head, false).await;
    let at_d = dave.seated_at;
    let newcomer = device(
        &store,
        &s.group,
        &dave.key,
        &vd,
        at_d,
        dave.secret,
        head,
        false,
    )
    .await;
    for d in [&alice, &bob, &newcomer] {
        let note = RosterNote {
            heads: heads.clone(),
            proposer: s.va.clone(),
            joined: Vec::new(),
            removed: Vec::new(),
        };
        d.wire.note_roster(&s.group, note, 1).await.unwrap();
    }
    for member in [&s.vb, &vd] {
        let ask = alice
            .wire
            .call_add(&s.group, &CALL, member, member, 1)
            .await;
        ask.expect("asked for");
    }
    for d in [&alice, &bob, &newcomer] {
        d.wire.on_tick(1, now_ms()).await;
    }
    one_key(&[&alice, &bob, &newcomer], &[&s.va, &s.vb, &vd]);
}

/// Each of `devices` is in the call with exactly `members`, and they read one key.
fn one_key(devices: &[&Device], members: &[&String]) {
    let mut want: Vec<&str> = members.iter().map(|m| m.as_str()).collect();
    want.sort_unstable();
    let mut keys = Vec::new();
    for d in devices {
        let v = d.view.borrow();
        assert_eq!(v.state, CallGroupState::In, "{:?}", d.wire.counts());
        let mut has: Vec<&str> = v.leaves.iter().map(|l| &*l.member).collect();
        has.sort_unstable();
        assert_eq!(has, want);
        let seed = v.seeds.iter().find(|s| s.epoch == v.epoch);
        keys.push(seed.map(|s| **s.seed));
    }
    assert!(keys[0].is_some() && keys.iter().all(|k| *k == keys[0]));
}

/// Dave is admitted while Bob, who is in the call, leaves the room: Dave hears and is
/// heard, and Bob's leaf is gone.
///
/// Waits on the Kernel: both heads are rows that count somebody in, at which no
/// Commit stands before 0.7.4 (`version_below`).
#[tokio::test(flavor = "multi_thread")]
#[ignore = "waits on Kernel 0.7.4: a Commit at a membership head"]
async fn voice_key_a_member_admitted_while_another_leaves_hears_the_call() {
    let s = Box::pin(scene([0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48])).await;
    let store: Arc<dyn StorePort> = s.na.store.clone();
    let dave = admit_dave(&s, 0x49).await;
    let left = s
        .rbob
        .sign(
            &ciris_persist::ask::produce::claim_withdraw(
                &s.rbob.pen,
                &s.accepted,
                None,
                s.base + 420,
            )
            .expect("Bob takes his acceptance back"),
        )
        .await;
    let Scene {
        ra,
        rbob,
        va,
        vb,
        xa,
        xbob,
        group,
        head_a,
        head_bob,
        roster_head,
        na,
        ..
    } = s;
    let vd = dave.key.pen.iss.clone();
    let bobs = RowId(roster_head.0);
    let alice = device(&store, &group, &ra, &va, RowId(head_a.0), xa, bobs, true).await;
    let seat_b = RowId(head_bob.0);
    let bob = device(&store, &group, &rbob, &vb, seat_b, xbob, bobs, false).await;
    let ask = alice.wire.call_add(&group, &CALL, &vb, &vb, 1).await;
    ask.expect("asked for");
    alice.wire.on_tick(1, now_ms()).await;
    bob.wire.on_tick(1, now_ms()).await;
    assert_eq!(bob.view.borrow().state, CallGroupState::In);

    put_all(&na, "Bob's leaving", &[&left]).await;
    let Dave {
        key,
        secret,
        seated_at,
        head,
    } = dave;
    let newcomer = device(&store, &group, &key, &vd, seated_at, secret, head, false).await;
    let note = RosterNote {
        heads: vec![bobs, head],
        proposer: va.clone(),
        joined: Vec::new(),
        removed: vec![vb.clone()],
    };
    alice.wire.note_roster(&group, note, 5_000).await.unwrap();
    let ask = alice.wire.call_add(&group, &CALL, &vd, &vd, 5_000).await;
    ask.expect("asked for");
    for now in [5_000, 10_000] {
        alice.wire.on_tick(now, now_ms()).await;
        newcomer.wire.on_tick(now, now_ms()).await;
    }
    one_key(&[&alice, &newcomer], &[&va, &vd]);
}

/// One call after another in one chat, each to its end: no call asks the store which
/// KeyPackages the calls before it used up, and the rest of what it asks does not grow.
/// Each such question reads all the MLS rows held.
///
/// Would catch: a call that gets slower with every call its chat has had.
#[tokio::test(flavor = "multi_thread")]
async fn voice_key_a_call_asks_no_more_for_the_calls_before_it() {
    let seeds = [0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58];
    let Seated { s, .. } = Box::pin(seated(seeds, false)).await;
    let store: Arc<dyn StorePort> = s.na.store.clone();
    let head = RowId(s.roster_head.0);
    let (va, vb, group) = (s.va, s.vb, s.group);
    let (alice, _) = runtime(&store, &group, &s.ra, &va, RowId(s.head_a.0), s.xa, head).await;
    let at = RowId(s.head_bob.0);
    let (bob, _) = runtime(&store, &group, &s.rbob, &vb, at, s.xbob, head).await;
    let calls = std::env::var("CALLS").map_or(8, |n| n.parse().expect("a number"));
    let mut asked = Vec::new();
    let mut now = 1;
    for n in 0..calls {
        let call = CallId([n; 32]);
        s.na.store.mls_asked.lock().unwrap().clear();
        let began = std::time::Instant::now();
        let a = alice.start_call_group(&group, call, now_ms()).await;
        let b = bob.enter_call(&group, call, now_ms()).await;
        let (a, b) = (a.expect("opened"), b.expect("waiting for a Welcome"));
        let added = alice.call_add(&group, &call, &vb, &vb, now).await;
        added.expect("asked for");
        let in_it = |v: &View| {
            let v = v.borrow();
            v.state == CallGroupState::In && v.leaves.len() == 2
        };
        let until = now + 60_000;
        while !(in_it(&a) && in_it(&b)) {
            assert!(
                now < until,
                "call {n}: {:?} {:?}",
                alice.counts(),
                bob.counts()
            );
            now += 250;
            alice.on_tick(now, now_ms()).await;
            bob.on_tick(now, now_ms()).await;
        }
        let took = began.elapsed().as_millis();
        alice.leave_call(&group, &call).await;
        bob.leave_call(&group, &call).await;
        now += 5_000;
        alice.on_tick(now, now_ms()).await;
        bob.on_tick(now, now_ms()).await;
        let by = s.na.store.mls_asked.lock().unwrap().clone();
        let all: u64 = by.values().sum();
        println!("call {n}: {took} ms, {all} questions: {by:?}");
        assert_eq!(by.get("key_package_spent"), None, "call {n}: {by:?}");
        asked.push(all);
    }
    // A call may take one round more than another: the shortest of each half.
    let (early, late) = asked.split_at(asked.len() / 2);
    let (early, late) = (early.iter().min(), late.iter().min());
    assert!(late <= early, "a later call asks more: {asked:?}");
}
