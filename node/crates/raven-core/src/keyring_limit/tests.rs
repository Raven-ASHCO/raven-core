//! The rules of [`Lane`], on every system. `bus` (GNU/Linux) runs the real
//! keyring code against a session bus of its own.

use super::*;
use std::sync::mpsc::channel;

#[cfg(all(target_os = "linux", target_env = "gnu"))]
mod bus;

/// Long enough for a thread to be scheduled on a busy computer.
const PLENTY: Duration = Duration::from_secs(60);
const SHORT: Duration = Duration::from_millis(200);

fn lane() -> &'static Lane {
    Box::leak(Box::new(Lane::new()))
}

/// Waits until no given-up call is left.
fn settled(lane: &Lane) {
    let start = Instant::now();
    while lane.owed.load(Ordering::Acquire) > 0 {
        assert!(start.elapsed() < PLENTY, "a given-up call never ended");
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn an_answer_comes_back_as_it_is() {
    let lane = lane();
    assert_eq!(lane.ask(PLENTY, |_| 7), Ok(7));
    assert_eq!(lane.ask(PLENTY, |_| Err::<(), _>("no")), Ok(Err("no")));
}

#[test]
fn no_answer_is_an_error_and_the_next_call_is_not_made_until_it_ends() {
    let lane = lane();
    let (answer, silent) = channel::<()>();
    let asked = Instant::now();
    assert_eq!(
        lane.ask(SHORT, move |_| silent.recv().is_ok()),
        Err(NoAnswer::Late)
    );
    assert!(asked.elapsed() >= SHORT);
    let (made, calls) = channel();
    let again = made.clone();
    assert_eq!(
        lane.ask(PLENTY, move |_| again.send(()).is_ok()),
        Err(NoAnswer::StillOwed)
    );
    assert!(calls.try_recv().is_err(), "the refused call was made");
    // The keyring answers at last: the next call is made again.
    answer.send(()).unwrap();
    settled(lane);
    assert_eq!(lane.ask(PLENTY, move |_| made.send(()).is_ok()), Ok(true));
    assert!(calls.try_recv().is_ok());
}

#[test]
fn work_whose_caller_gave_up_changes_nothing_any_more() {
    let lane = lane();
    let (answer, silent) = channel::<()>();
    let (changed, changes) = channel();
    let late = lane.ask(SHORT, move |call| {
        let _ = silent.recv();
        let step = call.step();
        let _ = changed.send(step);
        step
    });
    assert_eq!(late, Err(NoAnswer::Late));
    answer.send(()).unwrap();
    assert_eq!(changes.recv_timeout(PLENTY), Ok(Err(NoAnswer::Late)));
    settled(lane);
}

#[test]
fn every_step_is_a_new_wait() {
    let limit = Duration::from_secs(5);
    let (steps, pause) = (8, Duration::from_secs(1));
    assert!(pause * steps > limit);
    let sum = lane().ask(limit, move |call| {
        for _ in 0..steps {
            std::thread::sleep(pause);
            call.step()?;
        }
        Ok::<_, NoAnswer>(steps)
    });
    assert_eq!(sum, Ok(Ok(steps)));
}

#[test]
fn a_call_that_panics_is_an_error_and_closes_nothing() {
    let lane = lane();
    assert_eq!(
        lane.ask(PLENTY, |_| -> u8 { panic!("the call ends here") }),
        Err(NoAnswer::Failed)
    );
    assert_eq!(lane.ask(PLENTY, |_| 1), Ok(1));
}
