// Copyright (c) 2019-2026 Provable Inc.
// This file is part of the snarkOS library.

// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at:

// http://www.apache.org/licenses/LICENSE-2.0

// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! The runner of the tests of a `--cfg shuttle` build; see [`crate::locks`].

use crate::time::virtual_clock::IdleClock;

use ::shuttle::{
    Config,
    Runner,
    scheduler::{
        DataSource,
        PctScheduler,
        RandomDataSource,
        RandomScheduler,
        ReplayScheduler,
        Schedule,
        Scheduler,
        Task,
        TaskId,
    },
};
use std::{
    future::Future,
    hash::{BuildHasher, RandomState},
    sync::{Arc, OnceLock, atomic::Ordering},
};

/// The depth of the PCT scheduler, which changes the priorities of the threads at
/// `PCT_DEPTH - 1` points.
const PCT_DEPTH: usize = 3;

/// The stack size of each thread and task of a test, which is the one of the threads of the node.
/// Shuttle's default of 60 KiB is too small for the test fixtures that build a transaction.
const STACK_SIZE: usize = 8 * 1024 * 1024;

/// The environment variable that names a file with the schedule of a failure. [`check`] then
/// runs that schedule only.
const REPLAY_FILE: &str = "SHUTTLE_REPLAY_FILE";

/// The environment variable from which shuttle takes the seed of its schedulers. A failure of the
/// random scheduler prints the seed that repeats it.
const RANDOM_SEED: &str = "SHUTTLE_RANDOM_SEED";

/// The environment variable that holds the seed of the inputs of the tests; see [`input_seed`].
/// `TestRng::default()` of snarkVM reads the same variable.
const INPUT_SEED: &str = "TEST_SEED";

/// The environment variable that holds the factor by which [`check`] multiplies its number of
/// iterations.
const ITERATIONS_SCALE: &str = "SHUTTLE_ITERATIONS_SCALE";

/// Returns the seed from which the tests of this process sample their inputs, such as keys and
/// transmissions. It is the value of `TEST_SEED`, or a random one. A failure prints it, and a
/// replay needs it: a schedule holds the order of the steps of a test, and not its inputs.
///
/// Hazard: an input that does not start at this seed is not the same in a replay. Without
/// `TEST_SEED`, each `TestRng::default()` of snarkVM takes another seed.
pub fn input_seed() -> u64 {
    static SEED: OnceLock<u64> = OnceLock::new();
    *SEED.get_or_init(|| match std::env::var(INPUT_SEED) {
        Ok(seed) => seed.parse().unwrap_or_else(|_| panic!("{INPUT_SEED} must be a u64, found '{seed}'")),
        // The keys of each new `RandomState` are random.
        Err(_) => RandomState::new().hash_one(0u8),
    })
}

/// Returns the value of `SHUTTLE_ITERATIONS_SCALE`, which is 1 if not set.
fn iterations_scale() -> usize {
    static SCALE: OnceLock<usize> = OnceLock::new();
    *SCALE.get_or_init(|| match std::env::var(ITERATIONS_SCALE) {
        Ok(scale) => match scale.parse() {
            Ok(scale) if scale > 0 => scale,
            _ => panic!("{ITERATIONS_SCALE} must be a positive integer, found '{scale}'"),
        },
        Err(_) => 1,
    })
}

/// Prints how to replay a failure when the test that holds it panics. The message of shuttle
/// names `shuttle::replay`, which runs neither the clock of [`crate::time`] nor [`STACK_SIZE`].
struct ReplayHint {
    input_seed: u64,
    iterations_scale: usize,
}

impl Drop for ReplayHint {
    fn drop(&mut self) {
        if std::thread::panicking() {
            eprintln!(
                "to replay the failure: save the schedule in a file, and run this test with `--exact`, with the absolute path of the file in {REPLAY_FILE}, and with {INPUT_SEED}={}",
                self.input_seed
            );
            if self.iterations_scale > 1 {
                eprintln!("the run had {ITERATIONS_SCALE}={}, which a replay does not need", self.iterations_scale);
            }
        }
    }
}

/// Runs `test` under two schedulers, each with new seeds and for `iterations` orders of the
/// steps of its threads and tasks. `SHUTTLE_ITERATIONS_SCALE` multiplies `iterations`.
///
/// A failure prints the schedule that replays it, and the seed of the inputs; see [`input_seed`].
/// To replay it, save the schedule in a file, put the absolute path of the file in
/// `SHUTTLE_REPLAY_FILE` and the seed in `TEST_SEED`, and run that test only. If the failure
/// prints two schedules, the last one is the full one. The random scheduler also prints its seed,
/// which `SHUTTLE_RANDOM_SEED` takes. A run with that variable needs `TEST_SEED` too.
///
/// Hazard: cargo runs a test in the directory of its package, so a relative path does not start
/// at the directory in which cargo ran.
///
/// Hazard: every test that runs takes the schedule in the file, and the filter of `cargo test`
/// is a part of a name. Give the full path of the test, with `--exact`.
///
/// Hazard: a schedule fits the steps of the code that made it. After a change to those steps,
/// such as the correction of the failure, the replay does not pass: it panics in shuttle with
/// "schedule ended early" or "scheduled task is not runnable".
///
/// A replay has the inputs of the failure if the test samples them from [`input_seed`] and takes
/// the time from [`crate::time`], whose clock starts at the same time in each execution. Hazard:
/// a replay does not repeat these:
/// - The random numbers that the code under test takes from the OS, such as the nonce of a
///   signature, or the choice of the peers that a request goes to. The IDs of batches and
///   certificates do not depend on them.
/// - The order of a `HashMap` or `HashSet` of `std`.
/// - The time that a test helper of snarkVM reads from the system, such as the timestamp of
///   `sample_batch_certificate_for_round`. That time is also later than the one of the clock
///   of [`crate::time`], by more than the BFT accepts: it refuses the timestamp as too far in
///   the future.
/// - A fixture of the `test_fixture` module, which is the one that a test process of the same
///   binary stored on the same machine.
///
/// The PCT scheduler runs one thread until a random point, and then prefers another one. It
/// finds the orders in which one thread stops between two particular steps while another one
/// runs to its end. The random scheduler picks a thread at every step, so its threads advance
/// together, and it almost never produces those orders.
///
/// Both run the clock of [`crate::time`] only when no thread can run.
///
/// A test in which no two threads can run at the same time, and that takes no random data from
/// shuttle, has one order. It runs once. A `tokio::select!` takes random data: it starts at a
/// random branch. Hazard: a test that samples its inputs from `shuttle::rand` takes random data,
/// so it runs `iterations` times with each scheduler, also if it has one order.
pub fn check(iterations: usize, test: impl Fn() + Send + Sync + 'static) {
    let test = Arc::new(test);
    let run = |scheduler: IdleClock<Box<dyn Scheduler + Send>>| {
        let (test, had_choice, took_random_data) = (test.clone(), scheduler.had_choice(), scheduler.took_random_data());
        let mut config = Config::new();
        config.stack_size = STACK_SIZE;
        // The one warning of shuttle is for a `lazy_static` that an execution drops at its end.
        // The clock is one.
        config.silence_warnings = true;
        Runner::new(scheduler, config).run(move || test());
        (had_choice.load(Ordering::Relaxed), took_random_data.load(Ordering::Relaxed))
    };

    let is_replay = std::env::var_os(REPLAY_FILE).is_some() || std::env::var_os(RANDOM_SEED).is_some();
    assert!(
        !is_replay || std::env::var_os(INPUT_SEED).is_some(),
        "a replay needs the inputs of the failure: put the seed that the failure printed in {INPUT_SEED}"
    );

    if let Ok(path) = std::env::var(REPLAY_FILE) {
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|error| panic!("could not read the schedule in '{path}' (give an absolute path): {error}"));
        // Shuttle prints the schedule between two lines that hold a quotation mark.
        let schedule: String = text.chars().filter(|c| !c.is_whitespace() && *c != '"').collect();
        assert!(
            !schedule.is_empty() && schedule.chars().all(|c| c.is_ascii_hexdigit()),
            "'{path}' does not hold a schedule that shuttle printed"
        );
        run(IdleClock::new(Box::new(ReplayScheduler::new_from_encoded(&schedule))));
        return;
    }
    let _replay_hint = ReplayHint { input_seed: input_seed(), iterations_scale: iterations_scale() };
    let iterations = iterations.saturating_mul(iterations_scale());

    let (had_choice, took_random_data) = run(IdleClock::new(Box::new(Pct::new(iterations))));
    if had_choice || took_random_data {
        run(IdleClock::new(Box::new(RandomScheduler::new(iterations))));
    }
}

/// Runs the future that `test` makes; see [`check`].
pub fn check_async<F: Future<Output = ()>>(iterations: usize, test: impl Fn() -> F + Send + Sync + 'static) {
    check(iterations, move || ::shuttle::future::block_on(test()));
}

/// Panics with `message` if `num_executions` is zero. A test calls it after [`check`], with the
/// number of executions that took one of the paths that the test must cover.
///
/// A replay has one execution, which takes one path, so a replay skips the check.
///
/// Hazard: shuttle prints a "failing schedule" at each panic of the test. At this panic, that
/// schedule is the one of the last execution, which passed.
#[track_caller]
pub fn assert_occurred(num_executions: usize, message: &str) {
    if std::env::var_os(REPLAY_FILE).is_some() {
        return;
    }
    assert!(
        num_executions > 0,
        "{message}. No execution failed: the schedule that shuttle printed is the one of the last execution"
    );
}

/// The PCT scheduler, for a test that does not give it a choice of threads in each execution.
///
/// Hazard: `PctScheduler` counts the steps of its first execution, and panics at its second one
/// if the first one gave it no choice. Another scheduler cannot tell what that first execution
/// holds: a test can take random data to decide whether it spawns a thread.
struct Pct {
    scheduler: PctScheduler,
    /// The random data of the test, which starts at the seed of the first `scheduler`.
    ///
    /// Hazard: the random data of a `PctScheduler` starts at its seed, and `SHUTTLE_RANDOM_SEED`
    /// sets the seed of each one. A test that took the data of each new `scheduler` would
    /// repeat one execution for as long as that execution has no choice.
    data_source: Option<RandomDataSource>,
    /// The number of executions of the test that the run has.
    iterations: usize,
    /// The number of executions so far.
    num_executions: usize,
    /// Whether an execution gave `scheduler` more than one thread to choose from.
    had_choice: bool,
    /// Whether an execution took random data.
    took_random_data: bool,
}

impl Pct {
    fn new(iterations: usize) -> Self {
        Self {
            scheduler: PctScheduler::new(PCT_DEPTH, iterations),
            data_source: None,
            iterations,
            num_executions: 0,
            had_choice: false,
            took_random_data: false,
        }
    }
}

impl Scheduler for Pct {
    fn new_execution(&mut self) -> Option<Schedule> {
        if self.num_executions > 0 && !self.had_choice {
            // A test with no choice and no random data has that one execution only.
            if !self.took_random_data {
                return None;
            }
            // Random data can give a later execution a choice. Each execution is the first one
            // of a new scheduler, until one has a choice.
            self.scheduler = PctScheduler::new(PCT_DEPTH, self.iterations - self.num_executions);
        }
        self.num_executions += 1;
        let schedule = self.scheduler.new_execution()?;
        let data_source = self.data_source.get_or_insert_with(|| RandomDataSource::initialize(schedule.seed));
        Some(Schedule::new(data_source.reinitialize()))
    }

    fn next_task(
        &mut self,
        runnable_tasks: &[&Task],
        current_task: Option<TaskId>,
        is_yielding: bool,
    ) -> Option<TaskId> {
        self.had_choice |= runnable_tasks.len() > 1;
        self.scheduler.next_task(runnable_tasks, current_task, is_yielding)
    }

    fn next_u64(&mut self) -> u64 {
        self.took_random_data = true;
        // A test takes random data in an execution, and `new_execution` makes the data source.
        self.data_source.as_mut().expect("random data outside of an execution").next_u64()
    }
}

#[cfg(test)]
mod shuttle_tests {
    use super::*;
    use crate::time::{Instant, num_timers_at, sleep, sleep_until};

    use ::shuttle::rand::{RngCore, thread_rng};
    use std::{sync::atomic::AtomicUsize, time::Duration};

    const ITERATIONS: usize = 100;

    /// One task waits in a `select!` for two timers with the same deadline. No two tasks can run
    /// at the same time, and each branch must still occur.
    #[test]
    fn select_in_one_task_takes_each_branch() {
        let counts = Arc::new((AtomicUsize::new(0), AtomicUsize::new(0)));

        let test_counts = counts.clone();
        check_async(ITERATIONS, move || {
            let counts = test_counts.clone();
            async move {
                let (num_runs, num_first) = &*counts;
                num_runs.fetch_add(1, Ordering::Relaxed);
                tokio::select! {
                    _ = sleep(Duration::from_secs(1)) => { num_first.fetch_add(1, Ordering::Relaxed); }
                    _ = sleep(Duration::from_secs(1)) => {}
                }
            }
        });

        let (num_runs, num_first) = (counts.0.load(Ordering::Relaxed), counts.1.load(Ordering::Relaxed));
        assert!(0 < num_first && num_first < num_runs, "the first branch won {num_first} of {num_runs} runs");
    }

    /// A test spawns a thread in about half of its executions. Each scheduler runs all of its
    /// executions, whether its first one has that thread or not.
    #[test]
    fn choice_that_depends_on_random_data() {
        const NUM_CHECKS: usize = 16;

        let counts = Arc::new((AtomicUsize::new(0), AtomicUsize::new(0)));
        for _ in 0..NUM_CHECKS {
            let counts = counts.clone();
            check(ITERATIONS, move || {
                let (num_runs, num_spawns) = &*counts;
                num_runs.fetch_add(1, Ordering::Relaxed);
                if thread_rng().next_u64().is_multiple_of(2) {
                    num_spawns.fetch_add(1, Ordering::Relaxed);
                    let thread = ::shuttle::thread::spawn(|| {});
                    // Both threads can run here.
                    ::shuttle::thread::yield_now();
                    thread.join().unwrap();
                }
            });
        }

        let (num_runs, num_spawns) = (counts.0.load(Ordering::Relaxed), counts.1.load(Ordering::Relaxed));
        assert_eq!(num_runs, NUM_CHECKS * 2 * ITERATIONS * iterations_scale());
        assert!(0 < num_spawns && num_spawns < num_runs, "{num_spawns} of {num_runs} runs spawned a thread");
    }

    /// While no execution has a choice, the random data of the PCT scheduler goes on from one
    /// execution to the next, as the data of one `PctScheduler` does.
    #[test]
    fn random_data_goes_on_without_a_choice() {
        let mut scheduler = Pct::new(ITERATIONS);
        let schedule = scheduler.new_execution().unwrap();
        let mut data_source = RandomDataSource::initialize(schedule.seed);
        assert_eq!(schedule.seed, data_source.reinitialize());

        for _ in 1..ITERATIONS {
            assert_eq!(scheduler.next_u64(), data_source.next_u64());
            let schedule = scheduler.new_execution().unwrap();
            assert_eq!(schedule.seed, data_source.reinitialize());
        }
        assert!(scheduler.new_execution().is_none());
    }

    /// Two tasks wait for one deadline. A third timer for that deadline is dropped, so it does
    /// not count.
    #[test]
    fn num_timers_at_counts_the_timers_that_wait() {
        check_async(ITERATIONS, || async {
            let deadline = Instant::now() + Duration::from_secs(2);
            let tasks = [tokio::spawn(sleep_until(deadline)), tokio::spawn(sleep_until(deadline))];
            tokio::select! {
                _ = sleep_until(deadline) => unreachable!("the other timer ends first"),
                _ = sleep(Duration::from_secs(1)) => {}
            }

            assert_eq!(num_timers_at(deadline), 2);
            assert_eq!(num_timers_at(deadline + Duration::from_millis(1)), 0);
            for task in tasks {
                task.await.unwrap();
            }
            assert_eq!(num_timers_at(deadline), 0);
        });
    }

    /// A task waits for an event that never comes, while another task keeps a timer.
    #[test]
    #[should_panic(expected = "the clock passed")]
    fn clock_ends_an_execution_that_waits_forever() {
        check_async(ITERATIONS, || async {
            tokio::spawn(async {
                loop {
                    sleep(Duration::from_secs(1)).await;
                }
            });
            std::future::pending::<()>().await;
        });
    }
}
