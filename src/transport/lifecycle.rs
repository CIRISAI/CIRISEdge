//! **Suspend and resume in-process** — the mobile-background lifecycle's
//! counting core (`MeshHandle::suspend` / `MeshHandle::resume`).
//!
//! # Why
//!
//! Phones run edge. When the app is backgrounded the operating system forbids
//! relying on persistent background sockets:
//!
//! - Android Doze and App Standby defer network access and jobs for idle apps
//!   (<https://developer.android.com/training/monitoring-device-state/doze-standby>);
//! - Android 12+ refuses to start a foreground service from the background
//!   (<https://developer.android.com/develop/background-work/services/fgs/restrictions-bg-start>);
//! - iOS throttles background updates and suspends the process
//!   (<https://developer.apple.com/documentation/usernotifications/pushing-background-updates-to-your-app>).
//!
//! So the host calls `suspend(deadline)` when the app is backgrounded and
//! `resume()` on foreground. While suspended the node holds no link, runs no
//! dial and starts no replication round; the session (keys, the peer table,
//! room grants, each peer's replication cursor) stays in memory.
//!
//! # What this module is
//!
//! [`Lifecycle`] is one node's gate and its counters, and nothing else:
//!
//! 1. **The send gate.** Every send, dial and announce the node asks of its
//!    link layer goes through [`Lifecycle::guard`]: refused while the gate is
//!    closed, and cancelled (its future dropped; sends are cancel-safe) if the
//!    gate closes while it runs. It is counted in flight either way.
//! 2. **The task counts.** A dial task, a replication session and a link task
//!    each hold a [`CountGuard`] for as long as they run; `suspend` is
//!    quiescent when every count is zero.
//! 3. **[`settle`]**: poll a condition to a deadline. It runs only inside a
//!    suspend call, so its timer ends with the call.
//!
//! The drivers (`mesh::node`) decide what to stop and in what order; the
//! order and the why live there.

use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use tokio::sync::watch;

/// What `suspend` left behind, measured when it returned (quiescent, or at
/// its deadline).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SuspendReport {
    /// The node was already suspended; nothing was done but the measurement.
    pub already_suspended: bool,
    /// No link, send, dial, session or link task remained. `false` means the
    /// deadline was hit first (what was left was then cancelled).
    pub quiescent: bool,
    /// Links still open at the node.
    pub links_open: usize,
    /// Sends (and dial and announce calls) still in flight.
    pub sends_in_flight: usize,
    /// Dial tasks still running.
    pub dials_running: usize,
    /// Replication sessions still running.
    pub sessions_running: usize,
    /// Link tasks still running.
    pub link_tasks_running: usize,
}

/// One node's send gate and counters.
pub(crate) struct Lifecycle {
    /// `true` while draining or suspended — the send gate, read on every send:
    /// new work is refused.
    suspended: AtomicBool,
    /// `true` once the gate is closed hard (after the drain): in-flight sends
    /// and dial tasks race against it and are cancelled when it turns `true`.
    suspended_tx: watch::Sender<bool>,
    /// Serializes suspend and resume.
    op: tokio::sync::Mutex<()>,
    sends_in_flight: AtomicUsize,
    dials: AtomicUsize,
    sessions: AtomicUsize,
    link_tasks: AtomicUsize,
}

impl Default for Lifecycle {
    fn default() -> Self {
        Self {
            suspended: AtomicBool::new(false),
            suspended_tx: watch::Sender::new(false),
            op: tokio::sync::Mutex::new(()),
            sends_in_flight: AtomicUsize::new(0),
            dials: AtomicUsize::new(0),
            sessions: AtomicUsize::new(0),
            link_tasks: AtomicUsize::new(0),
        }
    }
}

/// Decrements its counter on drop — every exit, cancellation included.
pub(crate) struct CountGuard<'a>(&'a AtomicUsize);

impl Drop for CountGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Which task count a [`OwnedCount`] holds.
#[derive(Clone, Copy)]
pub(crate) enum Task {
    /// A dial task.
    Dial,
    /// A replication session.
    Session,
    /// A link task.
    Link,
}

/// A task's count, held by the task itself (it owns an `Arc<Lifecycle>`).
pub(crate) struct OwnedCount(std::sync::Arc<Lifecycle>, Task);

impl Drop for OwnedCount {
    fn drop(&mut self) {
        self.0.counter(self.1).fetch_sub(1, Ordering::AcqRel);
    }
}

impl Lifecycle {
    fn counter(&self, t: Task) -> &AtomicUsize {
        match t {
            Task::Dial => &self.dials,
            Task::Session => &self.sessions,
            Task::Link => &self.link_tasks,
        }
    }

    pub(crate) fn is_suspended(&self) -> bool {
        self.suspended.load(Ordering::Acquire)
    }

    pub(crate) async fn lock_op(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.op.lock().await
    }

    /// Refuse every NEW send and task, and let the ones in flight finish. The
    /// first stage of a suspend: in-flight work drains while nothing new
    /// starts.
    pub(crate) fn drain(&self) {
        self.suspended.store(true, Ordering::Release);
    }

    /// Close the send gate and cancel every in-flight send and dial. Returns
    /// whether it was already closed (draining counts as not closed: the
    /// cancel still happens).
    pub(crate) fn close_gate(&self) -> bool {
        let was = self.suspended_tx.send_replace(true);
        self.suspended.store(true, Ordering::Release);
        was
    }

    /// Reopen the send gate.
    pub(crate) fn open_gate(&self) {
        self.suspended.store(false, Ordering::Release);
        self.suspended_tx.send_replace(false);
    }

    /// Resolves once the gate closes.
    async fn suspended_signal(&self) {
        let mut rx = self.suspended_tx.subscribe();
        let _ = rx.wait_for(|s| *s).await;
    }

    /// Run a send through the gate: `refused` while suspended, cancelled (and
    /// `refused`) if a suspend lands while it runs, counted in flight either
    /// way.
    pub(crate) async fn guard<T, E, F>(&self, send: F, refused: impl Fn() -> E) -> Result<T, E>
    where
        F: Future<Output = Result<T, E>>,
    {
        if self.is_suspended() {
            return Err(refused());
        }
        self.sends_in_flight.fetch_add(1, Ordering::AcqRel);
        let _in_flight = CountGuard(&self.sends_in_flight);
        tokio::select! {
            biased;
            () = self.suspended_signal() => Err(refused()),
            r = send => r,
        }
    }

    /// Count a task for as long as the returned guard lives.
    pub(crate) fn task(self: &std::sync::Arc<Self>, t: Task) -> OwnedCount {
        self.counter(t).fetch_add(1, Ordering::AcqRel);
        OwnedCount(std::sync::Arc::clone(self), t)
    }

    /// Run `task` counted as `t`, cancelled if the gate closes. `None` when
    /// it was cancelled (or the gate was already closed).
    pub(crate) async fn run_task<T>(
        self: std::sync::Arc<Self>,
        t: Task,
        task: impl Future<Output = T>,
    ) -> Option<T> {
        if self.is_suspended() {
            return None;
        }
        let _count = self.task(t);
        tokio::select! {
            biased;
            () = self.suspended_signal() => None,
            r = task => Some(r),
        }
    }

    pub(crate) fn sends_in_flight(&self) -> usize {
        self.sends_in_flight.load(Ordering::Acquire)
    }

    pub(crate) fn dials(&self) -> usize {
        self.dials.load(Ordering::Acquire)
    }

    pub(crate) fn sessions(&self) -> usize {
        self.sessions.load(Ordering::Acquire)
    }

    pub(crate) fn link_tasks(&self) -> usize {
        self.link_tasks.load(Ordering::Acquire)
    }
}

/// Poll `done` every 10 ms until it holds or `deadline` passes. Runs only
/// inside a suspend call, so its timer ends with the call.
pub(crate) async fn settle<F, Fut>(deadline: tokio::time::Instant, mut done: F) -> bool
where
    F: FnMut() -> Fut,
    Fut: Future<Output = bool>,
{
    loop {
        if done().await {
            return true;
        }
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[derive(Debug, PartialEq)]
    struct Refused;

    #[tokio::test(start_paused = true)]
    async fn a_guarded_send_is_refused_and_an_in_flight_one_cancelled() {
        let lc = Arc::new(Lifecycle::default());
        let held = {
            let lc = Arc::clone(&lc);
            tokio::spawn(async move {
                lc.guard(
                    async {
                        tokio::time::sleep(Duration::from_hours(1)).await;
                        Ok::<_, Refused>(())
                    },
                    || Refused,
                )
                .await
            })
        };
        let up = settle(tokio::time::Instant::now() + Duration::from_secs(5), || {
            let n = lc.sends_in_flight();
            async move { n == 1 }
        })
        .await;
        assert!(up, "the send is in flight");
        assert!(!lc.close_gate(), "the gate was open");
        let r = tokio::time::timeout(Duration::from_secs(5), held)
            .await
            .expect("the in-flight send is cancelled, not left to run")
            .expect("join");
        assert_eq!(r, Err(Refused));
        assert_eq!(lc.sends_in_flight(), 0);
        let r = lc.guard(async { Ok::<_, Refused>(()) }, || Refused).await;
        assert_eq!(r, Err(Refused));
        assert!(lc.close_gate(), "closing twice reports it was closed");
        lc.open_gate();
        lc.drain();
        let r = lc.guard(async { Ok::<_, Refused>(()) }, || Refused).await;
        assert_eq!(r, Err(Refused), "a draining gate refuses new work");
        lc.open_gate();
        assert!(lc
            .guard(async { Ok::<_, Refused>(()) }, || Refused)
            .await
            .is_ok());
    }

    #[tokio::test(start_paused = true)]
    async fn a_counted_task_is_cancelled_by_the_gate_and_counts_to_zero() {
        let lc = Arc::new(Lifecycle::default());
        let t = {
            let lc = Arc::clone(&lc);
            tokio::spawn(lc.run_task(Task::Dial, async {
                tokio::time::sleep(Duration::from_hours(1)).await;
            }))
        };
        tokio::task::yield_now().await;
        assert_eq!(lc.dials(), 1);
        lc.close_gate();
        assert_eq!(t.await.expect("join"), None, "cancelled, not finished");
        assert_eq!(lc.dials(), 0);
        let none = Arc::clone(&lc).run_task(Task::Dial, async {}).await;
        assert_eq!(none, None, "refused while the gate is closed");
    }
}
