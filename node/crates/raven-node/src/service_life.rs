//! One life of the service ([`crate::run_service`]: from its start to its
//! stop), as the work it runs on tokio's blocking pool sees it: the custody
//! fetch and forward passes, the outbox's attempts, the attachment and
//! update passes. Each drives its dials on the service's runtime with
//! [`ServiceRuntime::block_on`].
//!
//! Tokio cannot cancel a closure on its blocking pool: aborting the task
//! that started one drops only its join handle. A pass that was dialling a
//! mail friend that takes the connection and never answers (45 s for a
//! dial, 80 s over Tor) went on dialling after the service stopped, and an
//! embedded node's runtime shut down under it ([`crate::embedded`]): the
//! timeout around the dial was polled once the runtime's timers were gone
//! and panicked on the node's worker thread ("A Tokio 1.x context was
//! found, but it is being shutdown"). Tokio caught it, so the app lived;
//! under `panic = "abort"` it would have ended the app, and what the pass
//! held (the friend's fetch state) was lost with it.
//!
//! So the service's stop ends every such dial while the runtime still runs,
//! in two steps ([`ServiceRuntime::block_on`]):
//! - as soon as the service ends ([`Life::stop`]), no new call runs
//!   ([`STOPPED_FIRST`]), and a call in progress that fails from then on
//!   failed because of the stop ([`STOPPED`]: a link the stop closed, say),
//!   not because of the other side (a dial that lost a race to another
//!   path too). One that succeeds meanwhile keeps what it got (an ACK,
//!   held mail), as before;
//! - once the service's own shutdown is done and its tasks are aborted
//!   ([`Life::cut`]), every call still in progress is dropped where it
//!   waits, never polled again ([`STOPPED`]), and the service waits until
//!   none is left ([`Life::drain`]) before it returns (an embedded node's
//!   runtime shuts down next).
//!
//! None of the passes takes the stop for the other side's answer, and once
//! the life has stopped none begins:
//! - the custody passes count no failure of the mail friend's and leave it
//!   due at once; a mail check does not take a fetch the stop ended for a
//!   finished one (custody.rs);
//! - an outbox attempt records what its finished dials brought back (their
//!   ACKs, the owed ACKs they carried) and leaves what a dial the stop ended
//!   may have carried as a node that ended there leaves it, never called
//!   unsent again; its schedule counts nothing against it (outbox.rs,
//!   `PeerReport::stopped`);
//! - the attachment and update passes leave the friend as it was: no
//!   backoff, no park, no catch-up spent, and its notices are asked for
//!   again at once;
//! - session renewal counts no failure, and a round whose PairInit was never
//!   created goes back (raven-core's session_renewal.rs);
//! - the session reset and long message horizon steps end as a crash ends
//!   them: a round counted before its PairInit stays counted, as their own
//!   design takes it.
//!
//! The drain counts the calls in [`ServiceRuntime::block_on`] only. Local
//! work a dial hands to a blocking-pool thread of its own (reading the
//! identity, caching the contact's offer) is not counted: it is short, uses
//! no timer, and may end after the service returned, as before.
//!
//! Only [`ServiceRuntime::block_on`] says a call stopped: an error of the
//! call's own that carries the stop's word ([`raven_core::outbox::NODE_STOPPING`])
//! while the life runs (a text from far away, say) comes back without it,
//! so that no other side can pass its failure off as the stop.

use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

/// The error of a call the service's stop ended on the way, or that failed
/// once the stop had come: what it does may be partly done (a dial may have
/// written its frames).
pub(crate) const STOPPED: &str = "NODE_STOPPING: the node is stopping";

/// The error of a call made once the stop had come: nothing of it ran.
pub(crate) const STOPPED_FIRST: &str = "NODE_STOPPING: the node stopped first";

/// Whether `error` is (or carries) [`STOPPED`] or [`STOPPED_FIRST`]
/// ([`raven_core::outbox::NODE_STOPPING`], which raven-core's steps know).
pub(crate) fn is_stopped(error: &str) -> bool {
    raven_core::outbox::node_stopping(error)
}

/// Whether `error` is [`STOPPED_FIRST`]: the call ran nothing.
pub(crate) fn ran_nothing(error: &str) -> bool {
    error.contains(STOPPED_FIRST)
}

/// One life of the service.
#[derive(Default)]
pub(crate) struct Life {
    /// The stop came ([`Self::stop`]).
    stopping: AtomicBool,
    /// The calls still in progress end now ([`Self::cut`]).
    cut: AtomicBool,
    /// Wakes the calls waiting in [`ServiceRuntime::block_on`] at the cut.
    wake: tokio::sync::Notify,
    /// Calls in progress in [`ServiceRuntime::block_on`].
    busy: Mutex<usize>,
    idle: Condvar,
}

impl Life {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// The service is stopping: no new call runs, and a call in progress
    /// that fails from now on failed because of the stop. One that succeeds
    /// meanwhile keeps what it got. Once is enough; again does nothing more.
    pub(crate) fn stop(&self) {
        self.stopping.store(true, Ordering::SeqCst);
    }

    /// The stop's last step ([`Self::stop`] with it): every call still in
    /// progress ends at once. Once is enough; again does nothing more.
    pub(crate) fn cut(&self) {
        self.stop();
        self.cut.store(true, Ordering::SeqCst);
        self.wake.notify_waiters();
    }

    pub(crate) fn stopping(&self) -> bool {
        self.stopping.load(Ordering::SeqCst)
    }

    /// After [`Self::cut`]: waits at most `limit` until no call is in
    /// progress. How many still are (0: none).
    pub(crate) fn drain(&self, limit: Duration) -> usize {
        let (busy, _) = self
            .idle
            .wait_timeout_while(self.busy(), limit, |n| *n > 0)
            .unwrap_or_else(PoisonError::into_inner);
        *busy
    }

    fn busy(&self) -> MutexGuard<'_, usize> {
        self.busy.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// One more call in progress, unless the life has stopped. The look is
    /// made under the count's lock, so a [`Self::drain`] that found none in
    /// progress never misses one that starts after it.
    fn enter(&self) -> Option<Busy<'_>> {
        let mut busy = self.busy();
        if self.stopping() {
            return None;
        }
        *busy += 1;
        Some(Busy(self))
    }

    /// Resolves at the cut ([`Self::cut`]).
    async fn cut_off(&self) {
        loop {
            let notified = self.wake.notified();
            tokio::pin!(notified);
            // Registered before the look, so a cut between the two still
            // wakes it.
            notified.as_mut().enable();
            if self.cut.load(Ordering::SeqCst) {
                return;
            }
            notified.await;
        }
    }
}

/// A call in progress ([`Life::enter`]).
struct Busy<'a>(&'a Life);

impl Drop for Busy<'_> {
    fn drop(&mut self) {
        let mut busy = self.0.busy();
        *busy -= 1;
        if *busy == 0 {
            self.0.idle.notify_all();
        }
    }
}

/// Cuts its life when dropped ([`Life::cut`]): the service ended, however
/// it ended (an unwind too).
pub(crate) struct StopOnDrop(pub(crate) Arc<Life>);

impl Drop for StopOnDrop {
    fn drop(&mut self) {
        self.0.cut();
    }
}

/// The service's runtime and life, for its work on the blocking pool: what
/// `tokio::runtime::Handle::current()` was for it.
#[derive(Clone)]
pub(crate) struct ServiceRuntime {
    handle: tokio::runtime::Handle,
    life: Arc<Life>,
}

impl ServiceRuntime {
    /// The runtime this is called on (outside one it panics, as
    /// `Handle::current()` does), in `life`.
    pub(crate) fn current(life: &Arc<Life>) -> Self {
        Self {
            handle: tokio::runtime::Handle::current(),
            life: Arc::clone(life),
        }
    }

    /// Whether the service is stopping.
    pub(crate) fn stopping(&self) -> bool {
        self.life.stopping()
    }

    /// `work` on the service's runtime from a blocking-pool thread (as
    /// `Handle::block_on`), in the service's life. Once the stop has come
    /// nothing runs ([`STOPPED_FIRST`]); `work` that fails after it failed
    /// because of it ([`STOPPED`]); at the cut `work` is dropped where it
    /// waits, never polled again ([`STOPPED`]).
    pub(crate) fn block_on<T>(
        &self,
        work: impl Future<Output = Result<T, String>>,
    ) -> Result<T, String> {
        let Some(_busy) = self.life.enter() else {
            return Err(STOPPED_FIRST.into());
        };
        self.handle.block_on(async {
            tokio::select! {
                // The cut first: once it has come, `work` is polled no more.
                biased;
                () = self.life.cut_off() => Err(STOPPED.into()),
                done = work => match done {
                    // The stop's doing (a link it closed, say), not the
                    // other side's answer. A dial that lost a race too:
                    // after the stop no caller takes it for the friend's
                    // failure, and "maybe written" is the safe side.
                    Err(_) if self.life.stopping() => Err(STOPPED.into()),
                    // Not the stop (it has not come): its word is taken out.
                    Err(e) if is_stopped(&e) => Err(e.replace(
                        raven_core::outbox::NODE_STOPPING,
                        "NODE-STOPPING",
                    )),
                    done => done,
                },
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap()
    }

    /// A blocking-pool call that waits on the runtime's timer when the
    /// service stops: the stop lets it go on, the cut ends it at once, the
    /// drain finds it done, and the runtime then shuts down with nothing of
    /// it left. Without the cut, the runtime's shutdown fired the timer and
    /// the call's next poll panicked ("being shutdown").
    #[test]
    fn the_cut_ends_a_blocking_call_before_the_runtime_goes() {
        let rt = runtime();
        let life = Life::new();
        let srt = rt.block_on(async { ServiceRuntime::current(&life) });
        let (tx, rx) = std::sync::mpsc::channel();
        let began = Instant::now();
        let _call = rt.spawn_blocking(move || {
            let got = srt.block_on(async {
                tokio::time::sleep(Duration::from_secs(60)).await;
                Ok::<(), String>(())
            });
            let _ = tx.send(got);
        });
        // In progress: counted.
        while *life.busy() == 0 {
            assert!(began.elapsed() < Duration::from_secs(10), "never began");
            std::thread::sleep(Duration::from_millis(5));
        }
        life.stop();
        assert_eq!(life.drain(Duration::from_millis(50)), 1, "the stop cut it");
        life.cut();
        assert_eq!(life.drain(Duration::from_secs(5)), 0, "still in progress");
        let got = rx.recv_timeout(Duration::from_secs(5)).expect("it ended");
        assert_eq!(got, Err(STOPPED.to_string()));
        let error = got.unwrap_err();
        assert!(is_stopped(&error) && !ran_nothing(&error));
        assert!(began.elapsed() < Duration::from_secs(30), "it was not cut");
        rt.shutdown_timeout(Duration::from_secs(2));
    }

    /// Calls in progress when the stop comes go on until the cut: one that
    /// succeeds meanwhile keeps what it got (an ACK, say), and one that
    /// fails meanwhile failed because of the stop (a link the stop closed),
    /// not because of the other side. So is a dial that lost a race
    /// meanwhile: no caller then takes it for the other side's answer
    /// (custody's race of Tor and a nearby pipe, say).
    #[test]
    fn a_call_in_progress_at_the_stop_keeps_what_it_gets() {
        let rt = runtime();
        let life = Life::new();
        let srt = rt.block_on(async { ServiceRuntime::current(&life) });
        let call = |answer: Result<u8, String>| {
            let (go, wait) = tokio::sync::oneshot::channel::<()>();
            let srt = srt.clone();
            let done = rt.spawn_blocking(move || {
                srt.block_on(async move {
                    let _ = wait.await;
                    answer
                })
            });
            (go, done)
        };
        let (answer, answered) = call(Ok(7));
        let (closed, failed) = call(Err("lan dial: the peer closed the link".into()));
        let (beaten, lost) = call(Err(crate::onion::race::RACE_LOST.into()));
        let began = Instant::now();
        while *life.busy() < 3 {
            assert!(began.elapsed() < Duration::from_secs(10), "never began");
            std::thread::sleep(Duration::from_millis(5));
        }
        life.stop();
        let _ = (answer.send(()), closed.send(()), beaten.send(()));
        assert_eq!(rt.block_on(answered).unwrap(), Ok(7));
        assert_eq!(rt.block_on(failed).unwrap(), Err(STOPPED.to_string()));
        assert_eq!(rt.block_on(lost).unwrap(), Err(STOPPED.to_string()));
        assert_eq!(life.drain(Duration::ZERO), 0);
        rt.shutdown_timeout(Duration::from_secs(2));
    }

    /// After the stop a call runs nothing: its future is never polled, and
    /// it holds up no drain.
    #[test]
    fn a_call_after_the_stop_runs_nothing() {
        let rt = runtime();
        let life = Life::new();
        let srt = rt.block_on(async { ServiceRuntime::current(&life) });
        life.stop();
        let polled = Arc::new(AtomicBool::new(false));
        let seen = Arc::clone(&polled);
        let got = rt
            .block_on(rt.spawn_blocking(move || {
                srt.block_on(async move {
                    seen.store(true, Ordering::SeqCst);
                    Ok::<u8, String>(1)
                })
            }))
            .unwrap();
        assert_eq!(got, Err(STOPPED_FIRST.to_string()));
        assert!(!polled.load(Ordering::SeqCst), "the future was polled");
        assert_eq!(life.drain(Duration::ZERO), 0);
        let error = got.unwrap_err();
        assert!(is_stopped(&error) && ran_nothing(&error));
        rt.shutdown_timeout(Duration::from_secs(2));
    }

    /// Until the stop a call is the runtime's `block_on`: its result as it
    /// came, and nothing left in progress after it.
    #[test]
    fn a_call_before_the_stop_gives_its_own_result() {
        let rt = runtime();
        let life = Life::new();
        let srt = rt.block_on(async { ServiceRuntime::current(&life) });
        let got = rt
            .block_on(rt.spawn_blocking(move || {
                srt.block_on(async {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    Err::<u8, String>("custody dial deadline".into())
                })
            }))
            .unwrap();
        assert_eq!(got, Err("custody dial deadline".to_string()));
        let error = got.unwrap_err();
        assert!(!is_stopped(&error) && !ran_nothing(&error));
        // An error of its own that carries the stop's word (a text from far
        // away, say) is not taken for the stop.
        let srt = rt.block_on(async { ServiceRuntime::current(&life) });
        let got = rt
            .block_on(rt.spawn_blocking(move || {
                srt.block_on(async { Err::<u8, String>(format!("they said: {STOPPED_FIRST}")) })
            }))
            .unwrap();
        let error = got.unwrap_err();
        assert!(!is_stopped(&error) && !ran_nothing(&error), "{error}");
        assert!(error.starts_with("they said: "), "{error}");
        // Neither stop error reads as a refusal or a failed route.
        for stopped in [STOPPED, STOPPED_FIRST] {
            assert_eq!(
                crate::outbox::dial_error_code(stopped),
                crate::outbox::code::DIAL_FAILED
            );
        }
        assert!(!life.stopping());
        assert_eq!(life.drain(Duration::ZERO), 0);
        rt.shutdown_timeout(Duration::from_secs(2));
    }

    /// The service's end stops and cuts its life, however it ended: its
    /// guard, dropped.
    #[test]
    fn the_service_end_stops_its_life() {
        let life = Life::new();
        let ends = StopOnDrop(Arc::clone(&life));
        assert!(!life.stopping());
        drop(ends);
        assert!(life.stopping() && life.cut.load(Ordering::SeqCst));
    }
}
