//! The accord set on a link's first frames (CIRISEdge#1039, owed item 2).
//!
//! The accord's rows ride the first frames after the handshake of every link,
//! to attributed and unattributed peers alike, so a node outside the root
//! carries them once it has checked the seated holder's signature. Carrying is
//! not obeying: edge only moves the bytes. The STORE decides what the set is,
//! its order (rank 0, bundles and halts, first) and where it is cut to meet
//! the bounds edge hands it; edge derives and reorders nothing. What arrives is
//! applied at the store's door by the replication session.
//!
//! # Contract for the runtime owner
//!
//! 1. After the handshake, on EVERY new link and at BOTH ends (this code does
//!    not know a dialler from a dialled node), ask the store
//!    `accord_set(MAX_ACCORD_STATEMENTS, MAX_ACCORD_BYTES)`, run it through
//!    [`guard_accord`], count `plan.counts`, and send [`accord_first_frames`]
//!    in order, before any `Have`.
//! 2. Then feed `Event::LinkUp` to the link's replication session. It accepts
//!    the peer's accord `Row` frames until the peer's first `Have`, `Want` or
//!    `Miss`, and applies them through the store's door.
//! 3. The `Hello` carries none of this and stays at `MAX_HELLO_STATEMENTS`.
//!
//! `driver::accord_frames_to_send_first` does the asking, guarding and
//! counting of step 1 for a link run by `run_peer`.

use std::collections::BTreeMap;
use std::sync::Arc;

use super::frame::{Frame, RowId as WireRow, StatementId as WireStmt};
use crate::store_port::{AccordItem, AccordSet};

/// Most accord statements on a link's first frames.
pub const MAX_ACCORD_STATEMENTS: usize = 64;
/// Most statement bytes of the accord set on a link's first frames.
pub const MAX_ACCORD_BYTES: usize = 256 * 1024;
/// Count (by amount): items the STORE left out to meet the bounds, as it said.
pub const TOKEN_ACCORD_TRUNCATED: &str = "mesh_accord_truncated";
/// Count (by amount): items the store gave beyond the bounds it was handed.
/// A store fault: edge cut the tail of the store's order.
pub const TOKEN_ACCORD_STORE_OVER_BOUND: &str = "mesh_accord_store_over_bound";
/// Count (by amount): empty statements the store gave; never sent.
pub const TOKEN_ACCORD_STORE_EMPTY: &str = "mesh_accord_store_empty";
/// Count (by amount): rows a bundle cites that the node does not hold.
pub const TOKEN_ACCORD_LACKS: &str = "mesh_accord_lacks";
/// Count (by amount): rows a bundle cites that belong to another node.
pub const TOKEN_ACCORD_CITED_OTHER: &str = "mesh_accord_cited_other";
/// Count: the store has no accord read; nothing was sent.
pub const TOKEN_ACCORD_UNAVAILABLE: &str = "mesh_accord_unavailable";

/// What rides, and the numbers to count.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccordPlan {
    /// The items to send, in the store's order, unchanged.
    pub items: Vec<AccordItem>,
    /// Statement bytes in `items`.
    pub bytes: usize,
    /// `(token, amount)` pairs to count. Amounts of zero are left out.
    pub counts: Vec<(&'static str, u64)>,
    /// How many items of each opaque `kind` ride, for telemetry only.
    pub kinds: BTreeMap<Arc<str>, u64>,
}

/// Check the store's answer against the bounds as a frame limit. Items go
/// out exactly as given. If the store exceeded the bounds, the tail is cut in
/// the given order and counted as a store fault. An empty statement is never
/// sent. Nothing is derived, reordered or branched on (`rank` and `kind` are
/// the store's).
#[must_use]
pub fn guard_accord(set: AccordSet, max_statements: usize, max_bytes: usize) -> AccordPlan {
    let mut items = Vec::new();
    let mut bytes = 0usize;
    let mut cut = false;
    let mut over = 0u64;
    let mut empty = 0u64;
    for item in set.items {
        if item.bytes.is_empty() {
            empty += 1;
            continue;
        }
        if cut
            || items.len() >= max_statements
            || bytes.saturating_add(item.bytes.len()) > max_bytes
        {
            cut = true;
            over += 1;
            continue;
        }
        bytes += item.bytes.len();
        items.push(item);
    }
    let said = if set.truncated {
        (set.not_included_count as u64).max(1)
    } else {
        0
    };
    let mut kinds: BTreeMap<Arc<str>, u64> = BTreeMap::new();
    for i in &items {
        *kinds.entry(Arc::clone(&i.kind)).or_insert(0) += 1;
    }
    let counts = [
        (TOKEN_ACCORD_TRUNCATED, said),
        (TOKEN_ACCORD_STORE_OVER_BOUND, over),
        (TOKEN_ACCORD_STORE_EMPTY, empty),
        (TOKEN_ACCORD_LACKS, set.lacks as u64),
        (TOKEN_ACCORD_CITED_OTHER, set.cited_other as u64),
    ]
    .into_iter()
    .filter(|(_, n)| *n > 0)
    .collect();
    AccordPlan {
        items,
        bytes,
        counts,
        kinds,
    }
}

/// The frames to send first on a new link, in order: one `Row` frame per
/// item. A bundle has no row; its statement id stands in as the row id it
/// offers, and the receiving store's door decides what it is. Direction
/// neutral: the same call at a dialler and at a dialled node.
#[must_use]
pub fn accord_first_frames(plan: &AccordPlan) -> Vec<Frame> {
    plan.items
        .iter()
        .map(|i| Frame::Row {
            row_id: WireRow(i.row_id.map_or(i.statement_id.0, |r| r.0)),
            statement_id: WireStmt(i.statement_id.0),
            statement: Arc::clone(&i.bytes),
        })
        .collect()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::store_port::mem::{IdRule, MemStore};
    use crate::store_port::{RowId, StatementId, StorePort};

    fn item(n: u8, rank: u8, len: usize) -> AccordItem {
        AccordItem {
            statement_id: StatementId([n; 32]),
            row_id: Some(RowId([n; 32])),
            bytes: Arc::from(vec![n; len]),
            rank,
            kind: Arc::from("k"),
        }
    }

    fn set(items: Vec<AccordItem>) -> AccordSet {
        AccordSet {
            items,
            ..AccordSet::default()
        }
    }

    fn ids(p: &AccordPlan) -> Vec<u8> {
        p.items.iter().map(|i| i.statement_id.0[0]).collect()
    }

    /// Catches a guard that reorders what the store ordered.
    #[test]
    fn items_go_out_in_the_stores_order_unchanged() {
        let plan = guard_accord(
            set(vec![item(3, 1, 10), item(1, 0, 10), item(2, 1, 10)]),
            64,
            1 << 20,
        );
        assert_eq!(ids(&plan), vec![3, 1, 2], "no sort, no rank branch");
        assert!(plan.counts.is_empty());
        let frames = accord_first_frames(&plan);
        assert_eq!(frames.len(), 3);
        assert!(matches!(&frames[0], Frame::Row { statement_id, .. } if statement_id.0[0] == 3));
    }

    /// Catches the store's own truncation (and its lacks) not reaching
    /// telemetry.
    #[test]
    fn the_stores_truncated_flag_count_and_lacks_reach_the_counts() {
        let mut s = set(vec![item(1, 0, 10)]);
        s.truncated = true;
        s.not_included_count = 6;
        s.lacks = 2;
        s.cited_other = 1;
        let plan = guard_accord(s, 64, 1 << 20);
        assert!(plan.counts.contains(&(TOKEN_ACCORD_TRUNCATED, 6)));
        assert!(plan.counts.contains(&(TOKEN_ACCORD_LACKS, 2)));
        assert!(plan.counts.contains(&(TOKEN_ACCORD_CITED_OTHER, 1)));
        assert_eq!(plan.kinds.get("k"), Some(&1));
    }

    /// Catches a store that gave more than the bounds and was believed: the
    /// tail is cut in the given order and counted as a fault, never skipping
    /// past a statement that did not fit.
    #[test]
    fn a_store_answer_over_the_bound_is_cut_in_order_and_counted_as_a_fault() {
        let items: Vec<AccordItem> = (0..70u8).map(|n| item(n, 0, 10)).collect();
        let plan = guard_accord(set(items), 64, 1 << 20);
        assert_eq!(plan.items.len(), 64);
        assert_eq!(ids(&plan)[..3], [0, 1, 2]);
        assert!(plan.counts.contains(&(TOKEN_ACCORD_STORE_OVER_BOUND, 6)));
        let big = vec![
            item(1, 0, 100 * 1024),
            item(2, 0, 100 * 1024),
            item(3, 0, 100 * 1024),
            item(4, 0, 10),
        ];
        let plan = guard_accord(set(big), 64, MAX_ACCORD_BYTES);
        assert_eq!(ids(&plan), vec![1, 2], "the fourth waits behind the third");
        assert!(plan.counts.contains(&(TOKEN_ACCORD_STORE_OVER_BOUND, 2)));
    }

    /// Catches an empty statement being sent (a frame refuses it).
    #[test]
    fn an_empty_statement_is_never_sent_and_is_counted() {
        let plan = guard_accord(set(vec![item(1, 0, 10), item(2, 0, 0)]), 64, 1 << 20);
        assert_eq!(ids(&plan), vec![1]);
        assert!(plan.counts.contains(&(TOKEN_ACCORD_STORE_EMPTY, 1)));
    }

    /// Catches a bundle (no row id) getting a made-up row id other than its
    /// statement id, and a frame that does not encode.
    #[test]
    fn a_bundle_offers_its_statement_id_as_its_row_id_and_the_frames_encode() {
        let mut b = item(5, 0, 10);
        b.row_id = None;
        let plan = guard_accord(set(vec![b]), 64, 1 << 20);
        let frames = accord_first_frames(&plan);
        let Frame::Row {
            row_id,
            statement_id,
            ..
        } = &frames[0]
        else {
            panic!("not a row")
        };
        assert_eq!(row_id.0, statement_id.0);
        assert!(frames[0].encode().is_ok());
    }

    /// MemStore with 70 held and 3 rank 0 at the end of insertion order
    /// returns those 3 first, and cuts in rank order to the bounds passed.
    #[tokio::test]
    async fn mem_store_returns_rank_0_first_and_cuts_in_rank_order() {
        let m = MemStore::new(IdRule::Sha256);
        let bodies: Vec<Vec<u8>> = (0..70u8).map(|i| vec![b'a', i]).collect();
        let mut rows: Vec<(u8, &[u8])> = bodies[..67].iter().map(|b| (1, b.as_slice())).collect();
        rows.extend(bodies[67..].iter().map(|b| (0, b.as_slice())));
        m.set_accord_items(&rows);
        let got = m.accord_set(64, 1 << 20).await.unwrap();
        assert_eq!(got.items.len(), 64);
        assert!(got.truncated);
        assert_eq!(got.not_included_count, 6);
        assert!(
            got.items[..3].iter().all(|i| i.rank == 0),
            "the 3 rank 0 items first"
        );
        assert_eq!(got.items[0].bytes[1], 67);
        // A store that is not asked for the bound's worth answers whole.
        let all = m.accord_set(100, 1 << 20).await.unwrap();
        assert_eq!(all.items.len(), 70);
        assert!(!all.truncated);
    }

    /// A row with several statements goes whole or not at all: with a
    /// 3-statement rank 0 row and a statement bound of 2 the answer has no
    /// rank 0 item (and no rank 1 item behind it), and says so.
    #[tokio::test]
    async fn a_multi_statement_row_goes_whole_or_not_at_all() {
        let m = MemStore::new(IdRule::RowPrefix(4));
        m.set_accord_items(&[
            (0, b"ROW1 statement one"),
            (0, b"ROW1 statement two"),
            (0, b"ROW1 statement three"),
            (1, b"ROW2 only statement"),
        ]);
        let got = m.accord_set(2, 1 << 20).await.unwrap();
        assert!(got.items.is_empty(), "{:?}", got.items.len());
        assert!(got.truncated);
        assert_eq!(got.not_included_count, 4);
        let all = m.accord_set(3, 1 << 20).await.unwrap();
        assert_eq!(all.items.len(), 3, "the whole row, nothing behind it");
        assert!(all.items.iter().all(|i| i.rank == 0));
        let plan = guard_accord(got, 2, 1 << 20);
        assert!(plan.counts.contains(&(TOKEN_ACCORD_TRUNCATED, 4)));
    }
}
