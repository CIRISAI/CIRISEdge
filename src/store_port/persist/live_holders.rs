//! Who may receive a private room's file, and who holds a copy of it, when one
//! person has two devices in the room.
//!
//! Who MAY RECEIVE goes by person: any node a live key of a member's voice
//! binds. Who HOLDS A COPY goes by the key that confirmed it: the node bound
//! in the room by the very key that signed the receipt, and no other node of
//! the same person.
//!
//! Everything here is persist's public API on one in-memory store; nothing of
//! this crate is used, so the file can be copied as it is.

use std::collections::BTreeSet;
use std::sync::Arc;

use ciris_crypto::composite::CompositePublicKey;
use ciris_persist::ask::audience::{may_receive, MayReceive};
use ciris_persist::ask::blobs::own_receipt;
use ciris_persist::ask::chunks::Holders;
use ciris_persist::ask::produce::{
    accept_invitation, counted_widening, file_row, found_room, further_voice, key_record,
    occurrence, owner_binding, propose_member, BindingScope, Change, ContentFacts, FileAddress,
    FileBody, Founder, Founding, GroupKind, KeyRecord, Occurrence, OccurrenceKind, Pen, Proposal,
    RoomKeyFacts, RoomVoice,
};
use ciris_persist::federation::custody_ack::CustodyState;
use ciris_persist::federation::edition2::emit::{key_record_draft, Draft};
use ciris_persist::federation::edition2::group_id::derive_group_id;
use ciris_persist::federation::edition2::ingest::StatementOutcome;
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::signing::{LocalSigner, LocalSignerConfig};
use ciris_persist::Engine;
use sha2::{Digest, Sha256};

pub(crate) const ROOM: GroupKind = GroupKind::Community;

/// A key with no store of its own: a person's, a node's or a room key.
pub(crate) struct Key {
    pub(crate) signer: Arc<LocalSigner>,
    public: CompositePublicKey,
    pub(crate) pen: Pen,
}

impl Key {
    pub(crate) async fn new(seed: u8) -> Self {
        // The seed files are read once, here.
        let dir = tempfile::tempdir().expect("temp dir");
        let (ed, pq) = (dir.path().join("ed.bin"), dir.path().join("pq.bin"));
        std::fs::write(&ed, [seed; 32]).expect("seed file");
        std::fs::write(&pq, [seed.wrapping_add(100); 32]).expect("seed file");
        let signer = Arc::new(
            LocalSigner::from_config(&LocalSignerConfig {
                key_id: format!("holders-{seed}"),
                key_path: ed,
                pqc_key_id: Some(format!("holders-pq-{seed}")),
                pqc_key_path: Some(pq),
            })
            .expect("signer"),
        );
        let (kid, iss) = signer_identity(&signer).await.expect("identity");
        let public = composite_public_key(&signer).await.expect("public key");
        Self {
            signer,
            public,
            pen: Pen { kid, iss },
        }
    }

    /// This key speaking as `voice`: `iss` the voice, `kid` its own.
    pub(crate) fn speaking_as(&self, voice: &str) -> Pen {
        Pen {
            kid: self.pen.kid,
            iss: voice.to_owned(),
        }
    }

    pub(crate) async fn sign(&self, d: &Draft) -> Vec<u8> {
        let sig = self.signer.sign_composite(&d.sig_structure).await;
        d.assemble(sig.expect("a software key signs"))
    }

    /// This key's own record, not of a room.
    async fn record(&self, ty: &str) -> Vec<u8> {
        let d = key_record_draft(&self.public, &[ty], 0, None, None).expect("record draft");
        self.sign(&d).await
    }

    /// This key's record as a key of `group` for `person`: the first key of a
    /// voice, or a further key of `voice`.
    async fn room_record(
        &self,
        group: &str,
        person: &Key,
        voice: Option<&str>,
        at: u64,
    ) -> Vec<u8> {
        let nonce = [self.pen.kid[0]; 32];
        let commitment = ciris_verify_core::edition2::room::seat_commitment(
            group,
            &self.pen.kid,
            &person.pen.iss,
            &nonce,
        )
        .expect("commitment");
        let d = key_record(&KeyRecord {
            key: &self.public,
            identity_types: &["user"],
            asserted_at_ms: at,
            valid_until_ms: None,
            evidence: None,
            room: Some(RoomKeyFacts {
                room: group,
                kind: ROOM,
                kem_xwing_pubkey: &[0x42; 1216],
                seat_commitment: &commitment,
                voice,
            }),
            issuer: None,
        })
        .expect("room key record");
        self.sign(&d).await
    }
}

pub(crate) fn row(st: &[u8]) -> RowId {
    RowId::of_statement(st).expect("a row")
}

async fn keep(store: &Engine, kept: &mut Vec<Vec<u8>>, what: &str, sts: &[&Vec<u8>]) {
    for st in sts {
        kept.push((*st).clone());
        let out = store.put_edition2_statement(st, None).await;
        out.unwrap_or_else(|e| panic!("{what} is kept: {e}"));
    }
}

/// `node` bound in the room `group` by the room key `by`, which signs it
/// speaking as its voice, as Server's node signs it; the node voices it too.
async fn bind_in_room(by: &Key, voice: &str, node: &Key, group: &str, at: u64) -> [Vec<u8>; 2] {
    let d = owner_binding(
        &by.speaking_as(voice),
        &node.pen.iss,
        &["infra:serve".to_owned()],
        &BindingScope::Community(group),
        at,
    )
    .expect("in-room binding");
    let by_owner = by.sign(&d).await;
    let by_node = further_voice(&by_owner, &node.pen).expect("the node's voice");
    let by_node = node.sign(&by_node).await;
    [by_owner, by_node]
}

/// A private room of Alice and Bob, Alice with two devices, and a file Bob
/// posted in it. Device one has room key `ra` (the first key of Alice's voice)
/// and node `na`; device two has room key `rk` (a further key of the same
/// voice) and node `np`. Bob has room key `rb` and node `nb`.
pub(crate) struct Room {
    store: Engine,
    /// Every statement the room is made of, in the order it was kept.
    pub(crate) statements: Vec<Vec<u8>>,
    pub(crate) group: String,
    pub(crate) ra: Key,
    pub(crate) rk: Key,
    /// Bob's room key, the first key of his voice, and its head.
    pub(crate) rb: Key,
    pub(crate) bob_head: RowId,
    pub(crate) na: Key,
    pub(crate) np: Key,
    pub(crate) nb: Key,
    /// The roster head a content row of the room names.
    pub(crate) head: RowId,
    /// The roster heads that seat `ra` and `rk` in Alice's voice.
    pub(crate) first_head: RowId,
    pub(crate) second_head: RowId,
    file: RowId,
}

impl Room {
    /// `s` is the first of nine seeds no other test uses.
    #[allow(clippy::too_many_lines)] // one room, read top to bottom
    pub(crate) async fn new(s: u8) -> Self {
        let mut kept = Vec::new();
        let store_key = Key::new(s).await;
        let store = Engine::with_signer_pre_genesis(store_key.signer.clone(), "sqlite::memory:")
            .await
            .expect("a store");
        let (alice, bob) = (Key::new(s + 1).await, Key::new(s + 2).await);
        let (ra, rk, rb) = (
            Key::new(s + 3).await,
            Key::new(s + 4).await,
            Key::new(s + 5).await,
        );
        let (na, np, nb) = (
            Key::new(s + 6).await,
            Key::new(s + 7).await,
            Key::new(s + 8).await,
        );
        let (va, vb) = (ra.pen.iss.as_str(), rb.pen.iss.as_str());
        let nonce = [s; 32];
        let group = derive_group_id("community", &[va], 1_000, &nonce);
        for (k, ty) in [
            (&alice, "user"),
            (&bob, "user"),
            (&na, "node"),
            (&np, "node"),
            (&nb, "node"),
        ] {
            keep(&store, &mut kept, "a key record", &[&k.record(ty).await]).await;
        }
        let first_record = ra.room_record(&group, &alice, None, 900).await;
        let bob_record = rb.room_record(&group, &bob, None, 900).await;
        let (first_head, bob_head) = (row(&first_record), row(&bob_record));

        // Alice founds the room, invites Bob, and counts him in.
        let holders = [va];
        let duties: [(&str, &[&str]); 2] = [("founding", &holders), ("moderate", &holders)];
        let founding = found_room(
            &ra.pen,
            &Founding {
                kind: ROOM,
                name: "two devices",
                founders: &[Founder {
                    key: va.to_owned(),
                    role: Some("founder".into()),
                }],
                duty_holders: &duties,
                consensus_protocol: "majority",
                founded_at_ms: 1_000,
                nonce: &nonce,
                membership: Some("private"),
                cites: &[first_head.0],
                voice: Some(&first_head.0),
            },
        )
        .expect("a private founding");
        let founding = ra.sign(&founding.draft).await;
        let invite = propose_member(
            &ra.pen,
            vb,
            &Proposal {
                kind: ROOM,
                group: &group,
                head: &row(&founding).0,
                role: None,
                asserted_at_ms: 1_200,
                expires_at_ms: 9_000_000,
                voice: RoomVoice::Private(&first_head.0),
                voice_entries: ciris_persist::ask::produce::VoiceEntries::NoneCited,
            },
        )
        .expect("proposal");
        let invite = ra.sign(&invite).await;
        let accept = accept_invitation(
            &rb.pen,
            ROOM,
            &group,
            &row(&invite).0,
            None,
            &RoomVoice::Private(&bob_head.0),
            &[bob_head.0],
            1_300,
        )
        .expect("acceptance");
        let accept = rb.sign(&accept).await;
        let seated = counted_widening(
            &ra.pen,
            &Change {
                kind: ROOM,
                group: &group,
                member: vb,
                head: &row(&founding).0,
                further_heads: &[],
                effective_at_ms: 1_400,
                asserted_at_ms: 1_400,
                voice: RoomVoice::Private(&first_head.0),
                voice_entries: ciris_persist::ask::produce::VoiceEntries::NoneCited,
            },
            &row(&accept).0,
            None,
            1_400,
        )
        .expect("widening");
        let seated = ra.sign(&seated).await;
        keep(
            &store,
            &mut kept,
            "the room",
            &[
                &first_record,
                &bob_record,
                &founding,
                &invite,
                &accept,
                &seated,
            ],
        )
        .await;

        // Alice's second device: its key joins her voice.
        let second_record = rk.room_record(&group, &alice, Some(va), 2_000).await;
        let add = occurrence(
            &ra.pen,
            &Occurrence {
                kind: OccurrenceKind::DeviceUnderPerson {
                    bound_key_types: &["user"],
                },
                identity_key_id: va,
                occurrence_key_id: &rk.pen.iss,
                device_class: "phone",
                asserted_at_ms: 2_100,
                valid_until_ms: None,
                hardware_attestation: None,
                encryption_pubkeys: None,
                transport: None,
                dial_hints: &[],
                head: &first_head.0,
                further_heads: &[],
                cites: &[row(&second_record).0],
                room_binding_xwing_pubkey: None,
                for_key_id: None,
                at: BindingScope::Community(&group),
            },
        )
        .expect("the voice adds the key");
        let added = ra.sign(&add).await;
        let joined = further_voice(&added, &rk.pen).expect("the key's voice");
        let joined = rk.sign(&joined).await;
        keep(
            &store,
            &mut kept,
            "the second key",
            &[&second_record, &added, &joined],
        )
        .await;

        // Each device's node, bound in the room by that device's own room key.
        for (by, voice, node) in [(&ra, va, &na), (&rk, va, &np), (&rb, vb, &nb)] {
            let [o, n] = bind_in_room(by, voice, node, &group, 2_200).await;
            keep(&store, &mut kept, "an in-room binding", &[&o, &n]).await;
        }

        let digest = format!("sha256:{}", hex::encode(Sha256::digest([s; 64])));
        let blind = file_row(
            &rb.pen,
            FileAddress::Digest(&digest),
            20_000,
            None,
            &FileBody::Private {
                epoch: 0,
                minter: vb,
                sealed: b"sealed descriptor",
            },
            &ContentFacts {
                kind: ROOM,
                group: &group,
                head: &row(&seated).0,
                prev: None,
                further_prev: &[],
                answers: None,
                voice: RoomVoice::Private(&bob_head.0),
                asserted_at_ms: 3_000,
            },
        )
        .expect("a private file row");
        let sig = rb.signer.sign_composite(blind.sig_structure()).await;
        let file = blind.assemble(sig.expect("a software key signs"));
        keep(&store, &mut kept, "the file row", &[&file]).await;
        let (file, second_head) = (row(&file), row(&added));
        Self {
            store,
            statements: kept,
            group,
            head: row(&seated),
            ra,
            rk,
            rb,
            bob_head,
            na,
            np,
            nb,
            first_head,
            second_head,
            file,
        }
    }

    /// `by`, a key of Alice's voice seated by `head`, confirms it has the file.
    async fn receipt(&self, by: &Key, head: &RowId) {
        let d = own_receipt(
            self.store.federation_directory().as_ref(),
            &by.speaking_as(&self.ra.pen.iss),
            &self.file,
            CustodyState::Here,
            RoomVoice::Private(&head.0),
            4_000,
        )
        .await
        .expect("a receipt draft");
        let st = by.sign(&d).await;
        let out = self.store.put_edition2_statement(&st, None).await;
        assert!(
            matches!(out, Ok(StatementOutcome::Row { new: true, .. })),
            "the receipt is kept as a row: {out:?}"
        );
    }

    fn name_of(&self, node: &str) -> &'static str {
        [(&self.na, "first"), (&self.np, "second"), (&self.nb, "bob")]
            .into_iter()
            .find(|(k, _)| k.pen.iss == node)
            .map_or("unknown", |(_, n)| n)
    }

    /// Both of Alice's nodes may receive the file, whichever confirmed it.
    async fn both_may_receive(&self) {
        let dir = self.store.federation_directory();
        for node in [&self.na, &self.np] {
            let may = may_receive(dir.as_ref(), &self.file, &node.pen.iss).await;
            let who = self.name_of(&node.pen.iss);
            assert_eq!(may.expect("the audience reads"), MayReceive::Yes, "{who}");
        }
    }

    /// The nodes that hold a copy, by both of the store's reads. Bob's node is
    /// the asker of `file_holders`, which leaves the asker out; he signed no
    /// receipt, so the two reads must agree.
    async fn holders(&self) -> BTreeSet<&'static str> {
        let names = |h: Holders| match h {
            Holders::Nodes(n) => n.iter().map(|k| self.name_of(k)).collect::<BTreeSet<_>>(),
            other => panic!("the file's holders: {other:?}"),
        };
        let received = self.store.file_received_by(&self.file).await;
        let received = names(received.expect("file_received_by"));
        let holders = self.store.file_holders(&self.nb.pen.iss, &self.file).await;
        let holders = names(holders.expect("file_holders"));
        println!(
            "room {}: received by {received:?}, held by {holders:?}",
            self.group
        );
        assert_eq!(received, holders, "the two reads agree");
        received
    }
}

/// Would catch a receipt that names no node, or the wrong one, where both
/// devices confirmed: both nodes hold a copy, and nobody else does.
#[tokio::test(flavor = "multi_thread")]
async fn holders_a_receipt_from_each_device_names_both_nodes() {
    let r = Box::pin(Room::new(0x10)).await;
    r.receipt(&r.ra, &r.first_head).await;
    r.receipt(&r.rk, &r.second_head).await;
    r.both_may_receive().await;
    assert_eq!(r.holders().await, BTreeSet::from(["first", "second"]));
}

/// Would catch a person's second node counted as a holder because the first
/// device confirmed: it may receive the file, and it has not.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "persist nodes_of_room_keys matches a binding by its author, the voice both devices share: it names the second node too"]
async fn holders_a_receipt_from_the_first_device_names_only_its_node() {
    let r = Box::pin(Room::new(0x20)).await;
    r.receipt(&r.ra, &r.first_head).await;
    r.both_may_receive().await;
    assert_eq!(r.holders().await, BTreeSet::from(["first"]));
}

/// The same from the other side: the second device confirmed, the first did
/// not.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "persist room_keys_of and nodes_of_room_keys match a binding by its author, and the receipt is held under its signer, the further key: it names no node"]
async fn holders_a_receipt_from_the_second_device_names_only_its_node() {
    let r = Box::pin(Room::new(0x30)).await;
    r.receipt(&r.rk, &r.second_head).await;
    r.both_may_receive().await;
    assert_eq!(r.holders().await, BTreeSet::from(["second"]));
}
