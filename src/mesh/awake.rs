//! The node's awake-time clock: time spent suspended is not time.
//!
//! A suspended node owns no timers (see [`node::lifecycle`](super::node)), so
//! every deadline stamped before a suspend is read, after the resume, against
//! a clock that kept running. A backoff, a patience window, a "not asked
//! again for ten minutes" bar would all be found already expired, by a
//! sleep that was not theirs to count. [`AwakeClock`] is the one place that
//! is fixed: it wraps the host's clock, FREEZES when the node has stopped and
//! THAWS when it resumes, and so a deadline stamped before and read after
//! sees only the time the node was awake.
//!
//! Two readings, both awake:
//! - [`Clock::now_ms`], the monotonic ms every pure core is driven with;
//! - [`AwakeClock::instant`] and [`AwakeClock::since`], a `tokio` instant that
//!   excludes the same time, for the runtime-side deadlines that are held as
//!   instants.
//!
//! [`Clock::wall_ms`] is NOT adjusted: a wall-clock expiry (a mailbox
//! envelope's ttl, a row's expiry) is the world's time, and the world kept
//! going while the node slept.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::time::Instant;

use super::driver::Clock;

#[derive(Debug, Default)]
struct Asleep {
    /// The host's reading, and the instant, when the node froze.
    frozen: Option<(u64, Instant)>,
    /// Every frozen span so far, on the host's clock.
    slept_ms: u64,
    /// Every frozen span so far, on tokio's.
    slept: Duration,
}

/// A [`Clock`] that does not count the time the node was suspended.
#[derive(Debug)]
pub struct AwakeClock {
    inner: Arc<dyn Clock>,
    asleep: Mutex<Asleep>,
}

impl AwakeClock {
    /// Wrap the host's clock. Awake until [`Self::freeze`].
    #[must_use]
    pub fn new(inner: Arc<dyn Clock>) -> Arc<Self> {
        Arc::new(Self {
            inner,
            asleep: Mutex::new(Asleep::default()),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Asleep> {
        self.asleep
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The node has stopped: time stops counting. Idempotent.
    pub fn freeze(&self) {
        let mut a = self.lock();
        if a.frozen.is_none() {
            a.frozen = Some((self.inner.now_ms(), Instant::now()));
        }
    }

    /// The node runs again: the span since [`Self::freeze`] is dropped from
    /// every reading, past and future. Idempotent.
    pub fn thaw(&self) {
        let mut a = self.lock();
        if let Some((ms, at)) = a.frozen.take() {
            a.slept_ms = a
                .slept_ms
                .saturating_add(self.inner.now_ms().saturating_sub(ms));
            a.slept = a.slept.saturating_add(at.elapsed());
        }
    }

    /// The host's own clock, which counts the time asleep. For the deadlines
    /// that are the world's time (see the module docs).
    #[must_use]
    pub fn host(&self) -> Arc<dyn Clock> {
        Arc::clone(&self.inner)
    }

    /// Whether the clock is frozen now.
    #[must_use]
    #[cfg(test)]
    pub fn is_frozen(&self) -> bool {
        self.lock().frozen.is_some()
    }

    /// An awake instant: compare it only with another awake instant, and
    /// measure it only with [`Self::since`]. Never hand it to a timer.
    #[must_use]
    pub fn instant(&self) -> Instant {
        let a = self.lock();
        let raw = a.frozen.map_or_else(Instant::now, |(_, at)| at);
        raw.checked_sub(a.slept).unwrap_or(raw)
    }

    /// Awake time since `t`, an instant from [`Self::instant`].
    #[must_use]
    pub fn since(&self, t: Instant) -> Duration {
        self.instant().saturating_duration_since(t)
    }

    /// Whether `t` (from [`Self::instant`]) is in the past.
    #[must_use]
    pub fn passed(&self, t: Instant) -> bool {
        self.instant() >= t
    }
}

impl Clock for AwakeClock {
    fn now_ms(&self) -> u64 {
        let a = self.lock();
        let raw = a.frozen.map_or_else(|| self.inner.now_ms(), |(ms, _)| ms);
        raw.saturating_sub(a.slept_ms)
    }

    fn wall_ms(&self) -> i64 {
        self.inner.wall_ms()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mesh::driver::ManualClock;

    #[tokio::test(start_paused = true)]
    async fn a_frozen_span_is_in_no_awake_reading_and_all_of_the_wall_one() {
        let host = Arc::new(ManualClock::with_wall(1_000, 50_000));
        let awake = AwakeClock::new(host.clone());
        let stamped_ms = awake.now_ms();
        let stamped = awake.instant();
        host.advance(2_000);
        tokio::time::advance(Duration::from_secs(2)).await;
        awake.freeze();
        assert!(awake.is_frozen());
        // An hour asleep.
        host.advance(3_600_000);
        tokio::time::advance(Duration::from_hours(1)).await;
        assert_eq!(awake.now_ms(), 3_000, "frozen: it reads the freeze");
        awake.thaw();
        assert!(!awake.is_frozen());
        assert_eq!(awake.now_ms(), 3_000, "thawed: the hour is gone");
        assert_eq!(awake.now_ms() - stamped_ms, 2_000);
        assert_eq!(awake.since(stamped), Duration::from_secs(2));
        assert_eq!(awake.wall_ms(), 50_000 + 2_000 + 3_600_000);
        host.advance(500);
        tokio::time::advance(Duration::from_millis(500)).await;
        assert_eq!(awake.now_ms(), 3_500);
        assert_eq!(awake.since(stamped), Duration::from_millis(2_500));
    }

    #[tokio::test(start_paused = true)]
    async fn freeze_and_thaw_are_idempotent_and_spans_add() {
        let host = Arc::new(ManualClock::new(0));
        let awake = AwakeClock::new(host.clone());
        awake.thaw();
        awake.freeze();
        host.advance(10);
        awake.freeze();
        host.advance(10);
        awake.thaw();
        awake.thaw();
        host.advance(5);
        awake.freeze();
        host.advance(100);
        awake.thaw();
        assert_eq!(awake.now_ms(), 5);
    }
}
