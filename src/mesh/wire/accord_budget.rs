//! The node-wide accord budget, as the runtime holds it.
//!
//! RUNTIME HOOKUP
//!
//! The core is `mesh::accord::AccordBudget` and `PeerSession::set_accord_budget`.
//! Everything the runtime must do:
//!
//! 1. **Config.** Add to `MeshConfig` one field,
//!    `accord_budget: AccordBudgetConfig` (default `AccordBudgetConfig::default()`:
//!    128 statements per 10 s, 4 MiB). No other config.
//! 2. **Construct once.** In `Mesh::start` build ONE `AccordBudgetHook::new(cfg.accord_budget)`
//!    and keep it in `Shared` (node-wide, shared by every session; it is `Clone`).
//! 3. **Pass to each session.** Where a replication session is created for a link
//!    (`node.rs` `start_replication`, and wherever the accord-only session for an
//!    unattributed link is started), call
//!    `session.set_accord_budget(hook.for_link(attributed))` BEFORE `Event::LinkUp`.
//!    An attributed link gets `None`; an unattributed link gets the shared budget.
//!    A resumed session (`run_peer(.., resume: Some(session), ..)`) must be given
//!    the right value again if the link changed from unattributed to attributed:
//!    call `set_accord_budget(None)` when a link is promoted.
//! 4. **Store verbs.** None new. The held check uses `StorePort::id_of` (the ids the
//!    store computes for the bytes, a hash) and `StorePort::has`; the door is
//!    `apply` and `apply_object`. The adapter must make `id_of` answer for a bundle
//!    statement too (a statement id for a statement that is not a row), or the held
//!    check cannot see an already-held bundle and it goes to the door every time.
//! 5. **Telemetry (optional).** `MeshHandle::accord_budget_bytes() -> usize` returning
//!    `hook.bytes_in_use()`.
//!
//! Worst case with the defaults, from strangers together: 12.8 door calls per
//! second (128 per 10 s) and 4 MiB buffered. See `AccordBudget`.

use std::sync::Arc;

use crate::mesh::accord::{AccordBudget, AccordBudgetConfig};

/// The node's one accord budget, cheap to clone.
#[derive(Debug, Clone)]
pub struct AccordBudgetHook {
    budget: Arc<AccordBudget>,
}

impl AccordBudgetHook {
    /// A budget with nothing spent.
    #[must_use]
    pub fn new(cfg: AccordBudgetConfig) -> Self {
        Self {
            budget: Arc::new(AccordBudget::new(cfg)),
        }
    }

    /// What to pass to `PeerSession::set_accord_budget` for a link: `None` when
    /// the link is attributed (a proven key, its own admission accounting),
    /// the shared budget when it is not.
    #[must_use]
    pub fn for_link(&self, attributed: bool) -> Option<Arc<AccordBudget>> {
        if attributed {
            None
        } else {
            Some(Arc::clone(&self.budget))
        }
    }

    /// Accord bytes held by unattributed sessions now.
    #[must_use]
    pub fn bytes_in_use(&self) -> usize {
        self.budget.bytes_in_use()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An attributed link is not charged; an unattributed one shares one budget.
    /// Property: AccordIntakeBounded.
    #[test]
    fn only_an_unattributed_link_gets_the_shared_budget() {
        let hook = AccordBudgetHook::new(AccordBudgetConfig::default());
        assert!(hook.for_link(true).is_none());
        let (a, b) = (hook.for_link(false).unwrap(), hook.for_link(false).unwrap());
        assert!(Arc::ptr_eq(&a, &b));
        assert!(a.try_reserve_bytes(10));
        assert_eq!(hook.bytes_in_use(), 10);
    }
}
