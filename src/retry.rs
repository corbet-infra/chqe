//! The retry rule as a pure policy: an event is a hint, the state is the
//! truth.
//!
//! The rule, as settled and recorded in the events cut: a sender
//! knows the state it announced and retries, bounded and with a growing
//! pause, until the receiver reports that state. The receiver converges on
//! the newest pointer, never on the payload — so what is retried is the
//! poke, not the data, and what ends the retry is the receiver's reported
//! state, not an acknowledgement of one message.
//!
//! This module is the decision part only. It owns no clock, sleeps never
//! and sends nothing: given elapsed time and attempt numbers from the
//! caller, it answers whether to poke again, how long to wait, and when the
//! bound is reached. [`RetryPolicy::relay`] carries the numbers the webhook
//! relay landed with (first wait 2 s, doubling to 64 s, 300 s bound) so the
//! next sender shares them instead of re-deriving them.

use std::fmt;
use std::time::Duration;

use serde::{Deserialize, Serialize};

/// Why a retry policy cannot be built as stated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RetryError {
    /// A zero first wait, a wait above the cap, or a cap below the first.
    InvalidWait {
        /// The first wait, in milliseconds.
        initial_ms: u64,
        /// The cap a single wait may reach, in milliseconds.
        max_wait_ms: u64,
    },
    /// A zero bound: nothing may be retried at all.
    ZeroBound,
}

impl fmt::Display for RetryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidWait {
                initial_ms,
                max_wait_ms,
            } => write!(
                f,
                "invalid waits: first {initial_ms} ms, cap {max_wait_ms} ms \
                 (first must be positive and no larger than the cap)"
            ),
            Self::ZeroBound => write!(f, "invalid bound: a positive bound is required"),
        }
    }
}

impl std::error::Error for RetryError {}

/// What a sender does next, decided from elapsed time and attempts alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// Wait this long, then poke again.
    Wait(Duration),
    /// The bound is reached: report failure once and stop.
    GiveUp,
    /// The receiver reported the announced state: stop, success.
    Done,
}

/// A bounded, growing pause between pokes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetryPolicy {
    initial: Duration,
    max_wait: Duration,
    bound: Duration,
}

impl RetryPolicy {
    /// A policy from its three numbers: the first wait, the most one wait
    /// may grow to, and the total bound. Growth doubles each time.
    pub fn new(initial: Duration, max_wait: Duration, bound: Duration) -> Result<Self, RetryError> {
        if bound.is_zero() {
            return Err(RetryError::ZeroBound);
        }
        if initial.is_zero() || initial > max_wait {
            return Err(RetryError::InvalidWait {
                initial_ms: u64::try_from(initial.as_millis()).unwrap_or(u64::MAX),
                max_wait_ms: u64::try_from(max_wait.as_millis()).unwrap_or(u64::MAX),
            });
        }
        Ok(Self {
            initial,
            max_wait,
            bound,
        })
    }

    /// The webhook relay's landed numbers: first check after 2 s, doubling
    /// to 64 s, 300 s in all.
    #[must_use]
    pub fn relay() -> Self {
        Self {
            initial: Duration::from_secs(2),
            max_wait: Duration::from_secs(64),
            bound: Duration::from_secs(300),
        }
    }

    /// The first wait between pokes.
    #[must_use]
    pub const fn initial(&self) -> Duration {
        self.initial
    }

    /// The most one wait may grow to.
    #[must_use]
    pub const fn max_wait(&self) -> Duration {
        self.max_wait
    }

    /// The total bound: waits stop once elapsed time reaches it.
    #[must_use]
    pub const fn bound(&self) -> Duration {
        self.bound
    }

    /// The wait before attempt `n` (0-based: `wait_for(0)` is the first
    /// pause, after the first poke missed). Doubles from `initial`, capped
    /// at `max_wait`.
    #[must_use]
    pub fn wait_for(&self, attempt: u32) -> Duration {
        let mut wait = self.initial;
        for _ in 0..attempt {
            wait = wait.saturating_mul(2);
            if wait >= self.max_wait {
                return self.max_wait;
            }
        }
        wait.min(self.max_wait)
    }

    /// The whole schedule: waits until the bound, the last one cut to land
    /// exactly on it. For [`Self::relay`] this is 2, 4, 8, 16, 32, 64, 64,
    /// 64, 46 — nine waits summing to the 300 s bound.
    pub fn waits(&self) -> impl Iterator<Item = Duration> + '_ {
        let mut attempt = 0u32;
        let mut elapsed = Duration::ZERO;
        std::iter::from_fn(move || {
            if elapsed >= self.bound {
                return None;
            }
            let wait = self.wait_for(attempt).min(self.bound - elapsed);
            attempt = attempt.saturating_add(1);
            elapsed += wait;
            Some(wait)
        })
    }

    /// The wait before attempt `n`, cut so the schedule never passes the
    /// bound: with `elapsed` already spent, the longest next wait is the
    /// smaller of [`Self::wait_for`] and what remains.
    #[must_use]
    pub fn next_wait(&self, attempt: u32, elapsed: Duration) -> Option<Duration> {
        if elapsed >= self.bound {
            return None;
        }
        Some(self.wait_for(attempt).min(self.bound - elapsed))
    }

    /// Decide from the receiver's reported state, the attempts spent and
    /// the elapsed time. `reported` is the truth; when it says the
    /// announced state is present the answer is [`Decision::Done`] however
    /// much time is left, and once elapsed reaches the bound the answer is
    /// [`Decision::GiveUp`] whatever it says — a newer announcement
    /// supersedes from the caller, never by extending this bound silently.
    #[must_use]
    pub fn decide(&self, attempt: u32, elapsed: Duration, reported: bool) -> Decision {
        if reported {
            return Decision::Done;
        }
        match self.next_wait(attempt, elapsed) {
            Some(wait) => Decision::Wait(wait),
            None => Decision::GiveUp,
        }
    }

    /// The wait before attempt `n`, scaled by a deterministic jitter.
    ///
    /// `unit_sample` is the caller's sample in `0.0..=1.0` (NaN counts as
    /// `0.5`, i.e. no offset). It maps linearly to `-pct..=+pct` of the base
    /// wait, where `pct` is `max_jitter_pct` clamped to `0..=50`. The
    /// result is clamped to at least 1 ms (or the base wait, when the base
    /// is smaller) and at most what remains of the bound, so it never
    /// spins at zero and never passes the bound. When what remains is
    /// smaller than that floor, the remainder itself wins. Returns `None`
    /// once `elapsed` reaches the bound.
    #[must_use]
    pub fn jittered_wait(
        &self,
        attempt: u32,
        elapsed: Duration,
        max_jitter_pct: u8,
        unit_sample: f64,
    ) -> Option<Duration> {
        if elapsed >= self.bound {
            return None;
        }
        let base = self.wait_for(attempt);
        let pct = f64::from(max_jitter_pct.min(50));
        let sample = if unit_sample.is_nan() {
            0.5
        } else {
            unit_sample.clamp(0.0, 1.0)
        };
        let factor = 1.0 + (sample * 2.0 - 1.0) * pct / 100.0;
        let base_ns = base.as_nanos();
        #[allow(clippy::cast_precision_loss, clippy::cast_possible_truncation)]
        let jittered_ns = (base_ns as f64 * factor).round() as u128;
        let remaining = self.bound - elapsed;
        let floor = base.min(Duration::from_millis(1));
        Some(
            Duration::from_nanos(u64::try_from(jittered_ns).unwrap_or(u64::MAX))
                .clamp(floor.min(remaining), remaining),
        )
    }
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self::relay()
    }
}

/// Clock and wait boundary for [`run_until_confirmed`].
pub trait RetryClock {
    /// Time elapsed since the confirmation wait started.
    fn elapsed(&self) -> Duration;
    /// Advance / pause for `duration`.
    fn sleep(&mut self, duration: Duration);
}

/// Work whose retry bound expired before the receiver reported the announced state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Exhausted<T> {
    /// The state the sender announced and waited for.
    pub announced: T,
    /// The last state the receiver reported, if any read succeeded.
    pub last_reported: Option<T>,
    /// How many re-pokes were sent after the initial announcement.
    pub attempts: u32,
    /// Total elapsed milliseconds when the bound expired.
    pub elapsed_ms: u64,
}

/// Outcome of [`run_until_confirmed`].
///
/// The `Duration` fields serialise as whole seconds with sub-second
/// nanoseconds (`secs`/`nanos` fields, via serde's `Duration` support)
/// when `T` implements `Serialize`/`Deserialize`, so a caller can log or
/// expose any variant, not only [`RunOutcome::Exhausted`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RunOutcome<T> {
    /// Receiver reported the announced state.
    Confirmed {
        /// How many re-pokes were sent before confirmation.
        attempts: u32,
        /// Total elapsed time when confirmed.
        elapsed: Duration,
    },
    /// A newer announcement superseded this wait; caller stopped cleanly.
    Superseded {
        /// Attempts spent before supersession.
        attempts: u32,
        /// Elapsed time when superseded.
        elapsed: Duration,
    },
    /// Bound expired; exhausted work is returned so the caller keeps and exposes it.
    Exhausted(Exhausted<T>),
}

/// What the state reader saw on one check in [`run_until_confirmed`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CheckState<T> {
    /// The receiver reported state `T`; confirmed when it equals the announced state.
    Reported(T),
    /// Transient read miss; keep retrying until the bound.
    Unavailable,
    /// A newer announcement took over; stop immediately.
    Superseded,
}

/// Wait until the receiver reports `announced`, poking again between reads.
///
/// The loop sleeps for each wait from `policy`, reads the reported state,
/// and pokes again when it does not match. It stops cleanly when a newer
/// announcement supersedes this one, and returns the [`Exhausted`] work
/// (never dropped silently) when the policy's bound expires.
pub fn run_until_confirmed<T, C, R, P>(
    policy: &RetryPolicy,
    announced: T,
    clock: &mut C,
    mut read_state: R,
    mut poke: P,
) -> RunOutcome<T>
where
    T: PartialEq,
    C: RetryClock,
    R: FnMut() -> CheckState<T>,
    P: FnMut(u32),
{
    let mut attempts = 0u32;
    let mut last_reported: Option<T> = None;
    loop {
        let elapsed = clock.elapsed();
        let Some(wait) = policy.next_wait(attempts, elapsed) else {
            return RunOutcome::Exhausted(Exhausted {
                announced,
                last_reported,
                attempts,
                elapsed_ms: u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX),
            });
        };
        clock.sleep(wait);
        match read_state() {
            CheckState::Superseded => {
                return RunOutcome::Superseded {
                    attempts,
                    elapsed: clock.elapsed(),
                };
            }
            CheckState::Reported(state) if state == announced => {
                return RunOutcome::Confirmed {
                    attempts,
                    elapsed: clock.elapsed(),
                };
            }
            CheckState::Reported(state) => last_reported = Some(state),
            CheckState::Unavailable => {}
        }
        if clock.elapsed() >= policy.bound() {
            let elapsed = clock.elapsed();
            return RunOutcome::Exhausted(Exhausted {
                announced,
                last_reported,
                attempts,
                elapsed_ms: u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX),
            });
        }
        attempts = attempts.saturating_add(1);
        poke(attempts);
    }
}
