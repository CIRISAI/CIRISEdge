//! A call's group in a private room over a REAL engine: the room existed before
//! any of its members knew of MLS, so no host says who joined and no host hands
//! over a key. What a Welcome is sealed to is read from the joining device's own
//! room key record.

use super::*;
use crate::call::group::{CallGroupState, CallGroupView};
use crate::call::types::CallId;
use crate::mesh::wire::mls::{MlsSeat, MlsWire, MlsWireConfig, RosterNote};
use crate::rooms::mls::ids::GroupRef;
use crate::rooms::mls::rows::{LocalMlsSigner, MlsRowSigner as _};
use crate::rooms::mls::welcome_wrap::unwrap_welcome;
use crate::store_port::mls::{MlsRoomKind, MlsVoice, WelcomeRow};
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
///
/// Waits on the Kernel: the room's head is the row that counted Bob in, and before
/// 0.7.4 (`version_below`) a Commit stands only at a head that itself states the
/// room's MLS group. The phone's Welcome waits on `mls::welcome_counts` and
/// `mls::welcome_starts` of the same version.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "waits on Kernel 0.7.4: a Commit at a membership head, a Welcome to a second device"]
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
