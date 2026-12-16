//! The field run of CIRISEdge#1153 on three real stores: a private room, its
//! sender with a second device, and another member. The sender posts a
//! chunked file and signs its receipts with its room key; the other two stores
//! hold the room and the file row, and nothing of the file. What each store
//! answers to "who holds this file" is read as it is ([`TwoDevices::answer`]).

use sha2::Digest as _;

use ciris_persist::ask::blobs::own_receipt;
use ciris_persist::ask::chunks::{
    plan_file, Holders as EngineHolders, StreamKey, DEFAULT_CHUNK_BYTES,
};
use ciris_persist::ask::produce::{
    file_row, ContentFacts, FileAddress as ProduceAddress, FileBody, RoomVoice,
};
use ciris_persist::federation::custody_ack::CustodyState;

use super::live_holders::{row as row_of, Key, Room, ROOM};
use super::*;

/// The nodes' names, as [`TwoDevices::stores`] orders them.
pub(crate) const NAMES: [&str; 3] = ["sender", "second device", "other member"];

/// How the sender keeps the file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kept {
    /// One blob, named by its digest.
    OneBlob,
    /// A manifest and its chunks.
    Chunks,
}

/// The three nodes' stores, the file's row and the sender's receipts.
pub(crate) struct TwoDevices {
    room: Room,
    /// The sender's first device, which holds the file.
    pub(crate) sender: Arc<PersistStore>,
    /// The sender's second device.
    pub(crate) second: Arc<PersistStore>,
    /// The other member.
    pub(crate) other: Arc<PersistStore>,
    pub(crate) row: RowId,
    /// The file row's statement.
    file: Vec<u8>,
    kept: Kept,
    /// The size the row declares.
    size: u64,
    /// The digests a receipt is signed for.
    digests: Vec<[u8; 32]>,
    /// The sender's `here` for the manifest and each chunk, in that order.
    pub(crate) receipts: Vec<Vec<u8>>,
    /// The file's blobs as the wire names them (the manifest first).
    pub(crate) blobs: Vec<BlobId>,
}

async fn store_of(node: &Key, statements: &[Vec<u8>]) -> Arc<PersistStore> {
    let engine = Engine::with_signer_pre_genesis(node.signer.clone(), "sqlite::memory:")
        .await
        .expect("a store");
    let store = PersistStore::new(Arc::new(engine));
    assert_eq!(store.own_key().await.unwrap(), node.pen.iss);
    for st in statements {
        let out = store.engine.put_edition2_statement(st, None).await;
        out.unwrap_or_else(|e| panic!("the room is kept: {e}"));
    }
    Arc::new(store)
}

impl TwoDevices {
    /// The sender has posted the file and signed its receipts; neither the
    /// file row nor a receipt has reached the other two. `seed` is the first
    /// of nine seeds no other test uses.
    #[allow(clippy::too_many_lines)] // one post, read top to bottom
    pub(crate) async fn new(seed: u8, len: usize, kept: Kept) -> Self {
        let room = Box::pin(Room::new(seed)).await;
        let voice = room.ra.pen.iss.clone();
        let sid = format!("file-{}", hex::encode(sha2::Sha256::digest([seed; 8])));
        let bytes = super::live_files::file_bytes(len, u32::from(seed));
        let key = StreamKey {
            dek: [seed; 32],
            epoch: 0,
        };
        let plan = plan_file(&sid, &bytes, DEFAULT_CHUNK_BYTES, Some(&key)).expect("a plan");
        let whole: [u8; 32] = sha2::Sha256::digest(&bytes).into();
        let digest = format!("sha256:{}", hex::encode(whole));
        let blind = file_row(
            &room.ra.pen,
            match kept {
                Kept::OneBlob => ProduceAddress::Digest(&digest),
                Kept::Chunks => ProduceAddress::Stream(&sid),
            },
            plan.size,
            None,
            &FileBody::Private {
                epoch: 0,
                minter: &voice,
                sealed: b"sealed descriptor",
            },
            &ContentFacts {
                kind: ROOM,
                group: &room.group,
                head: &room.head.0,
                prev: None,
                further_prev: &[],
                answers: None,
                voice: RoomVoice::Private(&room.first_head.0),
                asserted_at_ms: 5_000,
            },
        )
        .expect("a private file row");
        let sig = room.ra.signer.sign_composite(blind.sig_structure()).await;
        let file = blind.assemble(sig.expect("a software key signs"));
        let engine_row = row_of(&file);
        let row = RowId(engine_row.0);
        let sender = store_of(&room.na, &room.statements).await;
        let second = store_of(&room.np, &room.statements).await;
        let other = store_of(&room.nb, &room.statements).await;
        sender
            .engine
            .put_edition2_statement(&file, None)
            .await
            .expect("the sender keeps the file row");
        let (digests, blobs) = match kept {
            Kept::OneBlob => {
                let out = sender.engine.put_file_bytes(&engine_row, &bytes).await;
                out.expect("the sender keeps its file");
                (vec![whole], vec![BlobId(whole)])
            }
            Kept::Chunks => {
                let out = sender.keep_planned(&row, &sid, &plan).await;
                out.expect("the sender keeps its file");
                let mut digests = vec![plan.manifest_sha256];
                digests.extend(plan.leaves());
                let mut blobs = vec![super::live_files::stream_blob(&sid)];
                blobs.extend(plan.leaves().into_iter().map(BlobId));
                (digests, blobs)
            }
        };
        let mut posted = Self {
            file,
            kept,
            size: plan.size,
            digests,
            receipts: Vec::new(),
            room,
            sender,
            second,
            other,
            row,
            blobs,
        };
        for sha in posted.digests.clone() {
            let st = posted.signs(0, &sha).await.expect("the sender signs");
            posted.receipt_reaches(&posted.sender, &st).await;
            posted.receipts.push(st);
        }
        posted
    }

    /// The three stores: the sender's, its second device's, the other
    /// member's.
    pub(crate) fn stores(&self) -> [&Arc<PersistStore>; 3] {
        [&self.sender, &self.second, &self.other]
    }

    /// The `here` of device `at` (as [`Self::stores`] orders them) for the
    /// stored object `sha`, signed by its room key as its voice. The manifest
    /// may be named by its digest or by its wire address. `Err`: what the
    /// store said instead.
    pub(crate) async fn signs(&self, at: usize, sha: &[u8; 32]) -> Result<Vec<u8>, String> {
        let r = &self.room;
        let (key, voice, head) = [
            (&r.ra, &r.ra, &r.first_head),
            (&r.rk, &r.ra, &r.second_head),
            (&r.rb, &r.rb, &r.bob_head),
        ][at];
        let pen = key.speaking_as(&voice.pen.iss);
        let (row, here) = (EngineRowId(self.row.0), CustodyState::Here);
        let voice = RoomVoice::Private(&head.0);
        let sha = if *sha == self.blobs[0].0 {
            &self.digests[0]
        } else {
            sha
        };
        let engine = &self.stores()[at].engine;
        let d = match self.kept {
            Kept::OneBlob => {
                let dir = engine.federation_directory();
                own_receipt(dir.as_ref(), &pen, &row, here, voice, 6_000)
                    .await
                    .map_err(|e| e.to_string())?
            }
            Kept::Chunks => engine
                .own_file_blob_receipt(&pen, &row, sha, here, voice, 6_000)
                .await
                .map_err(|e| e.to_string())?,
        };
        Ok(key.sign(&d).await)
    }

    /// Which stored object of the file `id` is: `manifest`, `chunk 0` ...
    pub(crate) fn part(&self, id: &BlobId) -> String {
        match self.blobs.iter().position(|b| b == id) {
            Some(0) if self.kept == Kept::OneBlob => "the blob".to_owned(),
            Some(0) => "manifest".to_owned(),
            Some(n) => format!("chunk {}", n - 1),
            None if id.0 == self.digests[0] => "manifest".to_owned(),
            None => "unknown".to_owned(),
        }
    }

    /// What the receive gate of device `at` says of each other node, for
    /// each stored object of the file.
    pub(crate) async fn gates(&self, at: usize) -> String {
        let link = crate::store_port::BlobLink {
            shaped: false,
            whole_size: self.size,
        };
        let mut out = String::new();
        for (n, peer) in self.peers().iter().enumerate().filter(|(n, _)| *n != at) {
            let mut words = Vec::new();
            for id in &self.blobs {
                let v = self.stores()[at].may_receive_blob(peer, id, &link).await;
                words.push(format!("{v:?}"));
            }
            out += &format!("from {}: {words:?}; ", NAMES[n]);
        }
        out
    }

    /// The file row reaches `store`.
    pub(crate) async fn row_reaches(&self, store: &PersistStore) {
        store
            .engine
            .put_edition2_statement(&self.file, None)
            .await
            .expect("the file row is kept");
    }

    /// The node keys: the sender's, its second device's, the other member's.
    pub(crate) fn peers(&self) -> [PeerRef; 3] {
        [&self.room.na, &self.room.np, &self.room.nb].map(|k| PeerRef::new(&k.pen.iss))
    }

    /// A receipt reaches `store`.
    pub(crate) async fn receipt_reaches(&self, store: &PersistStore, st: &[u8]) {
        store
            .engine
            .put_edition2_statement(st, None)
            .await
            .expect("the receipt is kept");
    }

    /// `Engine::file_holders` at `store`, word for word, the nodes by name.
    pub(crate) async fn answer(&self, store: &PersistStore) -> String {
        let me = store.own_key().await.unwrap();
        let row = EngineRowId(self.row.0);
        match store.engine.file_holders(&me, &row).await {
            Ok(EngineHolders::Nodes(n)) => {
                let name = |k: &String| {
                    let at = self.peers().iter().position(|p| *p.0 == **k);
                    at.map_or("unknown", |n| NAMES[n])
                };
                format!("Nodes{:?}", n.iter().map(name).collect::<BTreeSet<_>>())
            }
            Ok(other) => format!("{other:?}"),
            Err(e) => format!("Err({e})"),
        }
    }
}
