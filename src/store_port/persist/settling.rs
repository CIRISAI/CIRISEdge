//! Statements whose content is still being stored.
//!
//! The engine stores a statement first and the disclosure set it carried in a
//! step after that. In between the statement is held and its content is not:
//! another session that serves it then sends it bare, and the reader, holding
//! the row, asks nobody for it again for a while (#1230). So a statement that
//! carries a set is named here from before the engine is given it until the
//! engine is done, and whoever serves it or looks for missing content waits.

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use tokio::sync::Notify;

use crate::store_port::{RowId, StatementId};

/// The longest wait for one statement's content. The engine's own step is a
/// few store writes; past this the statement is served as it is.
pub(super) const SETTLE_MAX: Duration = Duration::from_secs(5);

/// The statements being stored with their content now.
#[derive(Debug, Default)]
pub(super) struct Settling {
    /// Each with its row, and how many calls are storing it.
    ids: Mutex<HashMap<StatementId, (RowId, usize)>>,
    done: Notify,
}

/// One statement named in [`Settling`] until this is dropped.
#[derive(Debug)]
pub(super) struct Settle<'a> {
    of: &'a Settling,
    id: StatementId,
}

impl Settling {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<StatementId, (RowId, usize)>> {
        self.ids.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Name `id` until the answer is dropped.
    pub(super) fn begin(&self, id: StatementId, row: RowId) -> Settle<'_> {
        self.lock().entry(id).or_insert((row, 0)).1 += 1;
        Settle { of: self, id }
    }

    /// Whether a statement of `row` is being stored with its content.
    pub(super) fn has_row(&self, row: &RowId) -> bool {
        self.lock().values().any(|(r, _)| r == row)
    }

    /// Wait until `id` is not being stored, at most [`SETTLE_MAX`]. Answers at
    /// once for a statement that is not.
    pub(super) async fn settled(&self, id: &StatementId) {
        let wait = async {
            loop {
                let done = self.done.notified();
                tokio::pin!(done);
                // Listening before looking: a statement done in between is
                // not missed.
                done.as_mut().enable();
                if !self.lock().contains_key(id) {
                    return;
                }
                done.await;
            }
        };
        let _ = tokio::time::timeout(SETTLE_MAX, wait).await;
    }
}

impl Drop for Settle<'_> {
    fn drop(&mut self) {
        let mut ids = self.of.lock();
        if let Some((_, n)) = ids.get_mut(&self.id) {
            *n -= 1;
            if *n == 0 {
                ids.remove(&self.id);
            }
        }
        drop(ids);
        self.of.done.notify_waiters();
    }
}
