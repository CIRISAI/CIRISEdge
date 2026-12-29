//! The field runs of CIRISEdge#1153 on three real stores: a private room, a
//! person with two devices in it, and another member with one. One device
//! posts a file and signs its receipts with its room key; the other two stores
//! hold the room, and nothing of the file. What each store answers to "who
//! holds this file" is read as it is ([`TwoDevices::answer`]).

use sha2::Digest as _;

use ciris_persist::ask::blobs::own_receipt;
use ciris_persist::ask::chunks::{
    plan_file, ChunkOutcome, Holders as EngineHolders, ManifestOutcome, StreamKey,
    DEFAULT_CHUNK_BYTES,
};
use ciris_persist::ask::produce::{
    file_row, ContentFacts, FileAddress as ProduceAddress, FileBody, RoomVoice,
};
use ciris_persist::federation::custody_ack::CustodyState;
use ciris_persist::federation::stream_sth::produce_stream_sth;

use super::live_holders::{row as row_of, Key, Room, ROOM};
use super::*;

/// The nodes' names, as [`TwoDevices::stores`] orders them.
pub(crate) const NAMES: [&str; 3] = ["first device", "second device", "other member"];

/// Who posts the file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Poster {
    /// The person with two devices, from the first: a writer with two.
    FirstDevice,
    /// The member with one device: both devices of the other are readers.
    OtherMember,
}

impl Poster {
    /// Its place in [`NAMES`].
    pub(crate) fn at(self) -> usize {
        match self {
            Self::FirstDevice => 0,
            Self::OtherMember => 2,
        }
    }
}

/// How the poster keeps the file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kept {
    /// One blob, named by its digest.
    OneBlob,
    /// A manifest and its chunks.
    Chunks,
}

/// The three nodes' stores, the file's row and its poster's receipts.
pub(crate) struct TwoDevices {
    room: Room,
    /// The nodes' stores, as [`NAMES`] orders them.
    stores: [Arc<PersistStore>; 3],
    pub(crate) row: RowId,
    /// The file row's statement.
    file: Vec<u8>,
    kept: Kept,
    /// The size the row declares.
    size: u64,
    /// The digests a receipt is signed for.
    digests: Vec<[u8; 32]>,
    /// The poster's `here` for the manifest and each chunk, in that order.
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
    /// `poster` has posted the file and signed its receipts; neither the
    /// file row nor a receipt has reached the other two. `seed` is the first
    /// of nine seeds no other test uses.
    #[allow(clippy::too_many_lines)] // one post, read top to bottom
    pub(crate) async fn new(seed: u8, len: usize, kept: Kept, poster: Poster) -> Self {
        let room = Box::pin(Room::new(seed)).await;
        let (by, voice_head) = match poster {
            Poster::FirstDevice => (&room.ra, &room.first_head),
            Poster::OtherMember => (&room.rb, &room.bob_head),
        };
        let voice = by.pen.iss.clone();
        let sid = format!("file-{}", hex::encode(sha2::Sha256::digest([seed; 8])));
        let bytes = super::live_files::file_bytes(len, u32::from(seed));
        let key = StreamKey {
            dek: [seed; 32],
            epoch: 0,
        };
        let plan = plan_file(&sid, &bytes, DEFAULT_CHUNK_BYTES, Some(&key)).expect("a plan");
        let whole: [u8; 32] = sha2::Sha256::digest(&bytes).into();
        let digest = format!("sha256:{}", hex::encode(whole));
        // The size the row states is the size of what is stored at its
        // address: one blob is the bytes themselves; a stream is the plan's.
        let size = match kept {
            Kept::OneBlob => bytes.len() as u64,
            Kept::Chunks => plan.size,
        };
        let blind = file_row(
            &by.pen,
            match kept {
                Kept::OneBlob => ProduceAddress::Digest(&digest),
                Kept::Chunks => ProduceAddress::Stream(&sid),
            },
            size,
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
                voice: RoomVoice::Private(&voice_head.0),
                asserted_at_ms: 5_000,
            },
        )
        .expect("a private file row");
        let sig = by.signer.sign_composite(blind.sig_structure()).await;
        let file = blind.assemble(sig.expect("a software key signs"));
        let engine_row = row_of(&file);
        let row = RowId(engine_row.0);
        let stores = [
            store_of(&room.na, &room.statements).await,
            store_of(&room.np, &room.statements).await,
            store_of(&room.nb, &room.statements).await,
        ];
        let engine = Arc::clone(&stores[poster.at()].engine);
        engine
            .put_edition2_statement(&file, None)
            .await
            .expect("the poster keeps the file row");
        let (digests, blobs) = match kept {
            Kept::OneBlob => {
                let out = engine.put_file_bytes(&engine_row, &bytes).await;
                out.expect("the poster keeps its file");
                (vec![whole], vec![BlobId(whole)])
            }
            Kept::Chunks => {
                // The head is signed by the key that signed the file row.
                let leaves = plan.leaves();
                let head = produce_stream_sth(
                    &by.signer,
                    &sid,
                    &leaves,
                    leaves.len() as u64,
                    chrono::Utc::now(),
                )
                .await
                .expect("the poster's head");
                let out = engine
                    .put_file_manifest(&engine_row, &plan.manifest, &head)
                    .await
                    .expect("the poster's manifest");
                assert!(matches!(out, ManifestOutcome::Stored(_)), "{out:?}");
                for (seq, c) in plan.chunks.iter().enumerate() {
                    let out = engine.put_file_chunk(&engine_row, seq as u64, c).await;
                    let out = out.expect("the poster's chunk");
                    assert!(matches!(out, ChunkOutcome::Stored(_)), "{out:?}");
                }
                let mut digests = vec![plan.manifest_sha256];
                digests.extend(plan.leaves());
                let mut blobs = vec![super::live_files::stream_blob(&sid)];
                blobs.extend(plan.leaves().into_iter().map(BlobId));
                (digests, blobs)
            }
        };
        let mut made = Self {
            file,
            kept,
            size,
            digests,
            receipts: Vec::new(),
            room,
            stores,
            row,
            blobs,
        };
        for sha in made.digests.clone() {
            let st = made
                .signs(poster.at(), &sha)
                .await
                .expect("the poster signs");
            made.receipt_reaches(poster.at(), &st).await;
            made.receipts.push(st);
        }
        made
    }

    /// The store of device `at`, as [`NAMES`] orders them.
    pub(crate) fn store(&self, at: usize) -> &Arc<PersistStore> {
        &self.stores[at]
    }

    /// The `here` of device `at` (as [`NAMES`] orders them) for the
    /// stored object with digest `sha`, signed by its room key as its voice.
    /// The store takes the manifest by its digest alone, never by its wire
    /// address. `Err`: what the store said instead.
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
        let engine = &self.stores[at].engine;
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
                let v = self.stores[at]
                    .may_receive_blob(peer, &self.row, id, &link)
                    .await;
                words.push(format!("{v:?}"));
            }
            let _ = std::fmt::Write::write_fmt(
                &mut out,
                format_args!("from {}: {words:?}; ", NAMES[n]),
            );
        }
        out
    }

    /// The file row reaches device `at`.
    pub(crate) async fn row_reaches(&self, at: usize) {
        self.stores[at]
            .engine
            .put_edition2_statement(&self.file, None)
            .await
            .expect("the file row is kept");
    }

    /// The node keys, as [`NAMES`] orders them.
    pub(crate) fn peers(&self) -> [PeerRef; 3] {
        [&self.room.na, &self.room.np, &self.room.nb].map(|k| PeerRef::new(&k.pen.iss))
    }

    /// A receipt reaches device `at`.
    pub(crate) async fn receipt_reaches(&self, at: usize, st: &[u8]) {
        self.stores[at]
            .engine
            .put_edition2_statement(st, None)
            .await
            .expect("the receipt is kept");
    }

    /// `Engine::file_holders` at device `at`, word for word, nodes by name.
    pub(crate) async fn answer(&self, at: usize) -> String {
        let store = &self.stores[at];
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
