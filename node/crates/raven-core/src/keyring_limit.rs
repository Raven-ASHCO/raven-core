//! A limit on every wait for the desktop keyring (Secret Service, GNU/Linux).
//!
//! The D-Bus client below it (zbus 1.9.3) waits for a reply without a limit.
//! A keyring that keeps its name on the session bus and no longer answers
//! (stopped, stuck, or cut off from the bus: RUSTSEC-2026-0724 does that to a
//! keyring built on zbus) would hold the caller for good, some callers inside
//! an open database transaction. So every keyring call runs on a helper
//! thread, and the caller waits for it at most [`ANSWER_WITHIN`]. Until
//! 2026-12 only the first probe did (`keystore_select`).
//!
//! No answer is an error, never "no such key": each store maps [`NoAnswer`]
//! to its own "unavailable".
//!
//! A D-Bus call cannot be cancelled, so a thread whose caller gave up stays
//! behind until its call ends (the bus ends it when the keyring's process
//! does). Two rules keep that harmless:
//! - While one is left, the next call fails at once ([`NoAnswer::StillOwed`]):
//!   threads do not pile up, and no newer value is written while an older
//!   write may still land.
//! - The work asks [`Call::step`] right before it changes anything: once its
//!   caller has gone, it changes nothing any more.
//!
//! LIMITATION: zbus 1.9.3 reads a closed socket in a loop. If the bus itself
//! goes away during a call, the caller gets its error after the limit, but
//! that thread keeps one processor busy, and the keyring stays refused, until
//! Raven is started again.

use std::fmt;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// How long the keyring may take for one answer: what libdbus and GDBus give
/// a call by default. A dialog the keyring shows counts too: answered later,
/// it takes effect, and the next call finds it.
#[cfg(all(target_os = "linux", target_env = "gnu"))]
pub(crate) const ANSWER_WITHIN: Duration = Duration::from_secs(if cfg!(test) { 5 } else { 25 });

/// The desktop keyring gave no answer. Says nothing about the key asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NoAnswer {
    /// Not within the limit. A change that was already sent may still land.
    Late,
    /// An earlier call still waits; this one was not made.
    StillOwed,
    /// The helper thread could not start, or ended without a result.
    Failed,
}

impl fmt::Display for NoAnswer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Late => "the desktop keyring did not answer in time",
            Self::StillOwed => "the desktop keyring still owes the answer to an earlier call",
            Self::Failed => "the call to the desktop keyring ended without a result",
        })
    }
}

#[derive(Default)]
struct Progress {
    steps: u64,
    given_up: bool,
    ended: bool,
}

/// One call, as its work on the helper thread sees it.
#[derive(Default)]
pub(crate) struct Call {
    progress: Mutex<Progress>,
    changed: Condvar,
}

impl Call {
    fn progress(&self) -> MutexGuard<'_, Progress> {
        self.progress.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The keyring has answered so far and the next request is a new wait.
    /// An error once the caller has given up: then change nothing any more.
    pub(crate) fn step(&self) -> Result<(), NoAnswer> {
        let mut progress = self.progress();
        if progress.given_up {
            return Err(NoAnswer::Late);
        }
        progress.steps += 1;
        self.changed.notify_one();
        Ok(())
    }
}

/// The calls to one keyring, and how many of them were given up and still run.
pub(crate) struct Lane {
    owed: AtomicUsize,
}

/// Marks the call ended however its work ends, a panic included.
struct End {
    call: Arc<Call>,
    lane: &'static Lane,
}

impl Drop for End {
    fn drop(&mut self) {
        let mut progress = self.call.progress();
        progress.ended = true;
        if progress.given_up {
            self.lane.owed.fetch_sub(1, Ordering::AcqRel);
        }
        self.call.changed.notify_one();
    }
}

impl Lane {
    pub(crate) const fn new() -> Self {
        Self {
            owed: AtomicUsize::new(0),
        }
    }

    /// Runs `work` on a helper thread and waits up to `within` for it, again
    /// after each of its [`Call::step`]s. A late result is dropped there: work
    /// that reads a secret returns it zeroizing.
    pub(crate) fn ask<T, F>(&'static self, within: Duration, work: F) -> Result<T, NoAnswer>
    where
        T: Send + 'static,
        F: FnOnce(&Call) -> T + Send + 'static,
    {
        if self.owed.load(Ordering::Acquire) > 0 {
            return Err(NoAnswer::StillOwed);
        }
        let call = Arc::new(Call::default());
        let end = End {
            call: Arc::clone(&call),
            lane: self,
        };
        let thread = std::thread::Builder::new()
            .name("raven-keyring".into())
            .spawn(move || {
                let end = end;
                work(&end.call)
            })
            .map_err(|_| NoAnswer::Failed)?;
        let mut progress = call.progress();
        let (mut seen, mut since) = (progress.steps, Instant::now());
        loop {
            if progress.ended {
                drop(progress);
                return thread.join().map_err(|_| NoAnswer::Failed);
            }
            if progress.steps != seen {
                (seen, since) = (progress.steps, Instant::now());
            }
            let left = within.saturating_sub(since.elapsed());
            if left.is_zero() {
                progress.given_up = true;
                self.owed.fetch_add(1, Ordering::AcqRel);
                return Err(NoAnswer::Late);
            }
            progress = call
                .changed
                .wait_timeout(progress, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }
}

/// This process's calls to the desktop keyring.
#[cfg(all(target_os = "linux", target_env = "gnu"))]
pub(crate) static KEYRING: Lane = Lane::new();

/// [`Lane::ask`] of the desktop keyring, within [`ANSWER_WITHIN`].
#[cfg(all(target_os = "linux", target_env = "gnu"))]
pub(crate) fn ask<T, F>(work: F) -> Result<T, NoAnswer>
where
    T: Send + 'static,
    F: FnOnce(&Call) -> T + Send + 'static,
{
    KEYRING.ask(ANSWER_WITHIN, work)
}

#[cfg(test)]
mod tests;
