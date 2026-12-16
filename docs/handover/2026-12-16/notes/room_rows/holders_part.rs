
// ---- who may receive, and who holds a copy ---------------------------------

/// One person, two devices, in a private room: Alice's first device (node NA,
/// room key RA, the first key of her voice VA) and her phone (node NP, room
/// key RK, a further key of VA). Each node's in-room owner binding is signed
/// by that device's own room key, speaking as the voice. Who MAY RECEIVE a
/// file goes by the voice: any node one of its live keys binds. Who HOLDS a
/// copy goes by the key: the node whose binding the receipt's own signing key
/// signed, and no other.
///
/// Everything is read at Bob's store, through `Engine::received_by` and
/// `may_receive`. `here` says which of the two devices signed a receipt.
/// Returns the file's holders by name.
async fn holders_by_key(seeds: [u8; 8], here: [bool; 2]) -> Vec<&'static str> {
    use crate::store_port::{MayReceive, PeerRef, StatementId};
    use ciris_persist::ask::blobs::own_receipt;
    use ciris_persist::ask::chunks::Holders;
    use ciris_persist::ask::produce::{file_row, ContentFacts, FileAddress, FileBody};
    use ciris_persist::federation::custody_ack::CustodyState;
    use ciris_persist::federation::edition2::receipts::statement_id_of;
    use sha2::{Digest, Sha256};

    let s = Box::pin(scene(seeds)).await;
    let at = &s.nbob;
    // `scene` bound NA by RA as VA. The phone's key joins the voice and binds
    // NP the same way: signed by RK, stating VA.
    for st in &phone_add(&s.p, &s.ra, &s.rk, &s.xk, &s.group, &s.head_a, s.base).await {
        put_kept(at, "RK's record and add", st).await;
    }
    let (bind, bind_node) = in_room_binding(&s.rk, &s.va, &s.np, &s.group, now_ms()).await;
    for st in [&bind, &bind_node] {
        put_kept(at, "the phone's in-room binding", st).await;
    }
    let add_rk = roster_of(at, &s.gid, &s.va, &s.rk.pen.iss).await[0];

    let digest: [u8; 32] = Sha256::digest(seeds).into();
    let named = format!("sha256:{}", hex::encode(digest));
    let blind = file_row(
        &s.rbob.pen,
        FileAddress::Digest(&named),
        20_000,
        None,
        &FileBody::Private {
            epoch: 0,
            minter: &s.vb,
            sealed: b"sealed descriptor",
        },
        &ContentFacts {
            kind: GroupKind::Community,
            group: &s.group,
            head: &s.roster_head.0,
            prev: None,
            further_prev: &[],
            answers: None,
            voice: RoomVoice::Private(&s.head_bob.0),
            asserted_at_ms: now_ms(),
        },
    )
    .expect("a private file row");
    let file = blind.assemble(
        s.rbob
            .signer
            .sign_composite(blind.sig_structure())
            .await
            .unwrap(),
    );
    put_all(at, "the file row", &[&file]).await;
    for (signed, key, head) in [(here[0], &s.ra, &s.head_a), (here[1], &s.rk, &add_rk)] {
        if !signed {
            continue;
        }
        let draft = own_receipt(
            at.store.engine.federation_directory().as_ref(),
            &key.as_voice(&s.va),
            &row(&file),
            CustodyState::Here,
            RoomVoice::Private(&head.0),
            now_ms(),
        )
        .await
        .expect("a receipt draft");
        put_all(at, "a receipt", &[&key.sign(&draft).await]).await;
    }

    let nodes = [
        ("first", &s.na.key),
        ("phone", &s.np.key),
        ("bob", &s.nbob.key),
    ];
    let sid = StatementId(statement_id_of(&file).unwrap());
    for (who, node) in &nodes[..2] {
        let may = at.store.may_receive(&PeerRef::new(node), &sid).await;
        println!("  may the {who} device's node receive the file row: {may:?}");
        assert_eq!(may.unwrap(), MayReceive::Yes, "{who}");
    }
    let got = at.store.engine.received_by(&row(&file)).await.unwrap();
    let Holders::Nodes(got) = got else {
        panic!("the holders read: {got:?}")
    };
    let got = got
        .iter()
        .map(|k| nodes.iter().find(|(_, n)| *n == k).map_or("?", |(w, _)| w))
        .collect();
    println!("  receipts first={} phone={}: holders {got:?}", here[0], here[1]);
    got
}

#[tokio::test(flavor = "multi_thread")]
async fn voice_holders_a_receipt_from_each_device_names_both_nodes() {
    let mut got = holders_by_key([0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48], [true, true]).await;
    got.sort_unstable();
    assert_eq!(got, ["first", "phone"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn voice_holders_a_receipt_from_the_first_device_names_its_node_only() {
    let got = holders_by_key([0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58], [true, false]).await;
    assert_eq!(got, ["first"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn voice_holders_a_receipt_from_the_phone_names_its_node_only() {
    let got = holders_by_key([0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68], [false, true]).await;
    assert_eq!(got, ["phone"]);
}
