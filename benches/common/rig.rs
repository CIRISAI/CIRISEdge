//! Two real persist engines and a founded public room.
//!
//! Mirrors `src/store_port/persist/live_blobs.rs`'s fixture (which is
//! crate-private): `A` founds a public room and produces file rows with the
//! store's own producer, signed by the store's own signer; `B` holds the
//! room's founding and key record, so every fresh row `A` signs is admitted
//! by `B` through `StorePort::apply`, the replicated door.

use std::sync::Arc;

use ciris_edge::store_port::persist::PersistStore;
use ciris_edge::store_port::{PeerRef, PutOutcome, RowId, StatementId, StorePort};
use ciris_persist::ask::produce::{
    file_row, ContentFacts, FileAddress, FileBody, GroupKind, Pen, RoomVoice,
};
use ciris_persist::engine::Engine;
use ciris_persist::federation::edition2::group::CommunityFounding;
use ciris_persist::federation::edition2::ingest::StatementOutcome;
use ciris_persist::federation::edition2::produce::signer_identity;
use ciris_persist::federation::types::{identity_type, CommunityMember};
use ciris_persist::signing::{LocalSigner, LocalSignerConfig};
use sha2::{Digest, Sha256};

pub struct Rig {
    pub a: PersistStore,
    pub b: PersistStore,
    pub engine_a: Arc<Engine>,
    /// The peer the statements arrive from.
    pub from: PeerRef,
    pen: Pen,
    group: String,
    head: [u8; 32],
    counter: u64,
    _dirs: (tempfile::TempDir, tempfile::TempDir),
}

async fn open(seed_byte: u8) -> (Arc<Engine>, Arc<LocalSigner>, tempfile::TempDir) {
    let dir = tempfile::tempdir().expect("temp dir");
    let seed = dir.path().join("seed.bin");
    let pqc = dir.path().join("pqc.bin");
    std::fs::write(&seed, [seed_byte; 32]).expect("seed");
    std::fs::write(&pqc, [seed_byte.wrapping_add(100); 32]).expect("pqc seed");
    let signer = Arc::new(
        LocalSigner::from_config(&LocalSignerConfig {
            key_id: format!("bench-{seed_byte}"),
            key_path: seed,
            pqc_key_id: Some(format!("bench-pqc-{seed_byte}")),
            pqc_key_path: Some(pqc),
        })
        .expect("composite signer"),
    );
    let dsn = format!("sqlite:///{}", dir.path().join("store.db").display());
    let engine = Engine::with_signer(signer.clone(), &dsn)
        .await
        .expect("engine opens");
    (Arc::new(engine), signer, dir)
}

fn now_ms() -> u64 {
    u64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_millis(),
    )
    .expect("fits")
}

impl Rig {
    /// Found the room on `A`, then copy `A`'s whole feed to `B` (three passes,
    /// so a row that waited on another lands).
    pub async fn new() -> Self {
        let (engine_a, signer, dir_a) = open(0xA1).await;
        let (engine_b, _signer_b, dir_b) = open(0xB2).await;
        let node = engine_a
            .register_self_federation_key(identity_type::PRIMITIVE, None, None)
            .await
            .expect("key record");
        let at = chrono::Utc::now();
        let founded = engine_a
            .state_community_founding(CommunityFounding {
                name: "bench room".into(),
                members: vec![CommunityMember {
                    key_id: node,
                    joined_at: at,
                    role: Some(ciris_persist::federation::admission::MEMBER_ROLE_FOUNDER.into()),
                }],
                founded_at: at,
                consensus_protocol: "majority".into(),
                policy_blob: None,
                charter_digest: String::new(),
            })
            .await
            .expect("the room is founded");
        let StatementOutcome::Row { row_id, .. } = founded.outcome else {
            panic!("the sole founder's voice lands the room");
        };
        let (kid, iss) = signer_identity(&signer).await.expect("identity");
        let a = PersistStore::new(engine_a.clone());
        let b = PersistStore::new(engine_b);
        let from = PeerRef::new("urn:bench:peer-a");
        for _ in 0..3 {
            let mut cur = None;
            loop {
                let page = a.since(cur, 500).await.expect("since");
                for it in &page.items {
                    let st = a.get(&it.statement_id).await.expect("get").expect("held");
                    let _ = b.apply(&from, st.bytes, it.row_id).await;
                }
                cur = page.items.last().map(|i| i.cursor);
                if !page.more {
                    break;
                }
            }
        }
        Self {
            a,
            b,
            engine_a,
            from,
            pen: Pen { kid, iss },
            group: founded.group_id,
            head: row_id.0,
            counter: 0,
            _dirs: (dir_a, dir_b),
        }
    }

    /// One fresh, signed public inline file row of `size` bytes (at most 16
    /// KiB) not yet held by `B`: `(statement bytes, statement id, row id)`.
    pub async fn fresh_statement(&mut self, size: usize) -> (Arc<[u8]>, StatementId, RowId) {
        self.counter += 1;
        let mut bytes = vec![0xABu8; size];
        // Make every row's digest distinct.
        for (i, b) in self.counter.to_be_bytes().iter().enumerate() {
            if i < bytes.len() {
                bytes[i] = *b;
            }
        }
        let digest = format!("sha256:{}", hex::encode(Sha256::digest(&bytes)));
        let facts = ContentFacts {
            kind: GroupKind::Community,
            group: &self.group,
            head: &self.head,
            prev: None,
            further_prev: &[],
            answers: None,
            voice: RoomVoice::Public,
            asserted_at_ms: now_ms(),
        };
        let body = FileBody::Public {
            format: "application/octet-stream",
            name: "blob.bin",
            codec: None,
        };
        let draft = file_row(
            &self.pen,
            FileAddress::Digest(&digest),
            size as u64,
            Some(bytes.as_slice()),
            &body,
            &facts,
        )
        .expect("a file row");
        let statement: Arc<[u8]> = Arc::from(
            self.engine_a
                .sign_blind_draft(&draft)
                .await
                .expect("signed")
                .as_slice(),
        );
        let (sid, row) = self
            .a
            .id_of(&statement)
            .await
            .expect("id_of")
            .expect("a row statement");
        (statement, sid, row)
    }

    /// `n` fresh statements of `size` bytes.
    pub async fn fresh_batch(
        &mut self,
        n: usize,
        size: usize,
    ) -> Vec<(Arc<[u8]>, StatementId, RowId)> {
        let mut v = Vec::with_capacity(n);
        for _ in 0..n {
            v.push(self.fresh_statement(size).await);
        }
        v
    }

    /// Apply to `B`.
    pub async fn admit(&self, st: &Arc<[u8]>, row: RowId) -> PutOutcome {
        self.b
            .apply(&self.from, st.clone(), row)
            .await
            .expect("apply")
    }
}
