//! The accord set on a link's first frames (CIRISEdge#1039, owed item 2).
//!
//! The accord's rows ride the first frame set of every link, to attributed and
//! unattributed peers alike, so a node outside the root carries them once it
//! has checked the seated holder's signature. Carrying is not obeying: this
//! module only chooses WHICH statements ride, in the order the store gave,
//! bounded to [`MAX_ACCORD_STATEMENTS`] statements and [`MAX_ACCORD_BYTES`]
//! bytes, truncated in order and counted. It never looks inside a statement.
//! What arrives is applied at the store's door by the layer above.

use super::frame::{HelloStatement, RowId};
use crate::store_port::AccordItem;

/// Most accord statements on a link's first frames.
pub const MAX_ACCORD_STATEMENTS: usize = 64;
/// Most statement bytes of the accord set on a link's first frames.
pub const MAX_ACCORD_BYTES: usize = 256 * 1024;
/// Count: the accord set was cut at its bound. Add the number left out.
pub const TOKEN_ACCORD_TRUNCATED: &str = "mesh_accord_truncated";

/// The part of the accord set that rides, and what was left out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccordSelection {
    /// The statements that ride, in the store's order.
    pub statements: Vec<HelloStatement>,
    /// Statement bytes in `statements`.
    pub bytes: usize,
    /// How many items were left out (over a bound, or empty).
    pub truncated: usize,
}

/// Choose what rides: the items in order, until the next one would break a
/// bound. Order matters (the records needed to verify come first), so the cut
/// is a prefix: nothing later is let past a statement that did not fit. An
/// empty statement is never sent and is counted as left out.
#[must_use]
pub fn select_accord(items: &[AccordItem]) -> AccordSelection {
    let mut statements = Vec::new();
    let mut bytes = 0usize;
    let mut cut = false;
    let mut left_out = 0usize;
    for item in items {
        if item.bytes.is_empty() {
            left_out += 1;
            continue;
        }
        let fits = statements.len() < MAX_ACCORD_STATEMENTS
            && bytes.saturating_add(item.bytes.len()) <= MAX_ACCORD_BYTES;
        if cut || !fits {
            cut = true;
            left_out += 1;
            continue;
        }
        bytes += item.bytes.len();
        statements.push(HelloStatement {
            row_id: RowId(item.row_id.0),
            statement: item.bytes.clone(),
        });
    }
    AccordSelection {
        statements,
        bytes,
        truncated: left_out,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::store_port::{RowId as PRow, StatementId};
    use std::sync::Arc;

    fn item(n: u8, len: usize) -> AccordItem {
        AccordItem {
            row_id: PRow([n; 32]),
            statement_id: StatementId([n; 32]),
            bytes: Arc::from(vec![n; len]),
        }
    }

    /// Catches a selection that reorders or drops statements under the bounds.
    /// Open under #1039: the accord set's first-frame carriage.
    #[test]
    fn a_small_accord_set_rides_whole_and_in_order() {
        let items: Vec<AccordItem> = (1..=5).map(|n| item(n, 100)).collect();
        let sel = select_accord(&items);
        assert_eq!(sel.truncated, 0);
        assert_eq!(sel.bytes, 500);
        let order: Vec<u8> = sel.statements.iter().map(|s| s.row_id.0[0]).collect();
        assert_eq!(order, vec![1, 2, 3, 4, 5]);
    }

    /// Catches a count bound that is off by one or is not counted.
    #[test]
    fn the_65th_statement_is_left_out_and_counted() {
        let items: Vec<AccordItem> = (0..65u8).map(|n| item(n, 10)).collect();
        let sel = select_accord(&items);
        assert_eq!(sel.statements.len(), MAX_ACCORD_STATEMENTS);
        assert_eq!(sel.truncated, 1);
    }

    /// Catches a byte bound that lets a later, smaller statement past one that
    /// did not fit: the cut is a prefix, in order.
    #[test]
    fn the_byte_bound_cuts_a_prefix_and_never_skips_ahead() {
        let items = vec![
            item(1, 100 * 1024),
            item(2, 100 * 1024),
            item(3, 100 * 1024),
            item(4, 10),
        ];
        let sel = select_accord(&items);
        let order: Vec<u8> = sel.statements.iter().map(|s| s.row_id.0[0]).collect();
        assert_eq!(order, vec![1, 2]);
        assert_eq!(
            sel.truncated, 2,
            "the third did not fit, the fourth waits behind it"
        );
        assert!(sel.bytes <= MAX_ACCORD_BYTES);
    }

    /// Catches an empty statement being sent (a Hello refuses it).
    #[test]
    fn an_empty_statement_is_left_out_and_counted() {
        let items = vec![item(1, 10), item(2, 0), item(3, 10)];
        let sel = select_accord(&items);
        assert_eq!(sel.statements.len(), 2);
        assert_eq!(sel.truncated, 1);
    }

    /// Catches a store port whose default `accord_set` is not `Unavailable`,
    /// and a `MemStore` accord set that is not its class 0 statements in
    /// order.
    #[tokio::test]
    async fn the_port_default_is_unavailable_and_the_mem_store_answers_its_class_0_rows() {
        use crate::store_port::mem::{IdRule, MemStore};
        use crate::store_port::{PortError, StorePort};
        struct Bare;
        #[async_trait::async_trait]
        impl StorePort for Bare {
            async fn put(
                &self,
                _: Arc<[u8]>,
                _: Option<PRow>,
            ) -> Result<crate::store_port::PutOutcome, PortError> {
                Err(PortError::Unavailable("x".into()))
            }
            async fn apply(
                &self,
                _: &crate::store_port::PeerRef,
                _: Arc<[u8]>,
                _: PRow,
            ) -> Result<crate::store_port::PutOutcome, PortError> {
                Err(PortError::Unavailable("x".into()))
            }
            async fn get(
                &self,
                _: &StatementId,
            ) -> Result<Option<crate::store_port::Statement>, PortError> {
                Ok(None)
            }
            async fn has(&self, _: &StatementId) -> Result<bool, PortError> {
                Ok(false)
            }
            async fn statements_of(&self, _: &PRow) -> Result<Vec<StatementId>, PortError> {
                Ok(vec![])
            }
            async fn since(
                &self,
                _: Option<crate::store_port::Cursor>,
                _: usize,
            ) -> Result<crate::store_port::Page, PortError> {
                Err(PortError::Unavailable("x".into()))
            }
            async fn held_reason(
                &self,
                _: &PRow,
            ) -> Result<Option<crate::store_port::WaitKind>, PortError> {
                Ok(None)
            }
            async fn may_receive(
                &self,
                _: &crate::store_port::PeerRef,
                _: &StatementId,
            ) -> Result<crate::store_port::MayReceive, PortError> {
                Err(PortError::Unavailable("x".into()))
            }
            async fn audience(
                &self,
                _: &StatementId,
            ) -> Result<Option<crate::store_port::Audience>, PortError> {
                Ok(None)
            }
            async fn id_of(&self, _: &[u8]) -> Result<Option<(StatementId, PRow)>, PortError> {
                Ok(None)
            }
            async fn node_route(
                &self,
                _: &crate::store_port::PeerRef,
            ) -> Result<Option<crate::store_port::NodeRoute>, PortError> {
                Ok(None)
            }
            async fn routes_changed_since(
                &self,
                _: Option<crate::store_port::Cursor>,
                _: usize,
            ) -> Result<
                (
                    Vec<crate::store_port::PeerRef>,
                    Option<crate::store_port::Cursor>,
                ),
                PortError,
            > {
                Ok((vec![], None))
            }
        }
        assert!(matches!(
            Bare.accord_set().await,
            Err(PortError::Unavailable(_))
        ));

        let m = MemStore::new(IdRule::Sha256);
        for (i, class) in [(1u8, 2u8), (2, 0), (3, 1), (4, 0)] {
            let bytes = [b'a', i, 9];
            let (_, row) = m.ids_for(&bytes).unwrap();
            m.set_class_of_row(row, class);
            m.put(Arc::from(&bytes[..]), None).await.unwrap();
        }
        let set = m.accord_set().await.unwrap();
        let firsts: Vec<u8> = set.iter().map(|a| a.bytes[1]).collect();
        assert_eq!(firsts, vec![2, 4], "class 0 statements, in feed order");
    }
}
