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

use snarkos_utilities::locks::parking_lot::Mutex;

use std::time::{Duration, Instant};

/// A line at WARN that is written once in [`Paced::EVERY`]: the next one that is written says how
/// many were not.
#[derive(Default)]
pub(crate) struct Paced {
    /// When a line was last written, and how many were held back since.
    state: Mutex<(Option<Instant>, u64)>,
}

impl Paced {
    const EVERY: Duration = Duration::from_secs(10);

    /// Returns how many lines were held back since the last one that was written, if a line may
    /// be written at `now`. Otherwise this one is held back too.
    fn pass(&self, now: Instant) -> Option<u64> {
        let mut state = self.state.lock();
        let (written_at, held_back) = &mut *state;
        if written_at.is_some_and(|at| now < at + Self::EVERY) {
            *held_back += 1;
            return None;
        }
        *written_at = Some(now);
        Some(std::mem::take(held_back))
    }

    /// Writes `line()` at WARN, unless a line was written in the last [`Self::EVERY`].
    pub(crate) fn warn(&self, line: impl FnOnce() -> String) {
        self.warn_at(Instant::now(), line)
    }

    /// How many lines were held back since the last one that was written.
    #[cfg(test)]
    pub(crate) fn num_held_back(&self) -> u64 {
        self.state.lock().1
    }

    fn warn_at(&self, now: Instant, line: impl FnOnce() -> String) {
        match self.pass(now) {
            Some(0) => warn!("{}", line()),
            Some(more) => warn!("{} (and {more} more since this line was last written)", line()),
            None => {}
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    use std::sync::Arc;

    /// For the `logs_assert` of a traced test: fails unless `num` lines have `text`.
    pub(crate) fn lines_with(text: &'static str, num: usize) -> impl Fn(&[&str]) -> Result<(), String> {
        move |lines| match lines.iter().filter(|line| line.contains(text)).count() {
            found if found == num => Ok(()),
            found => Err(format!("{found} lines have '{text}', not {num}")),
        }
    }

    /// Tests that a paced line is written once in ten seconds, and that the next one that is
    /// written has the number of those that were not.
    #[test]
    #[tracing_test::traced_test]
    fn a_warning_is_written_once_in_ten_seconds_with_its_count() {
        let (paced, start) = (Paced::default(), Instant::now());
        let at = |millis| start + Duration::from_millis(millis);
        assert_eq!(paced.pass(at(0)), Some(0));
        assert_eq!(paced.pass(at(1)), None);
        assert_eq!(paced.pass(at(9_999)), None);
        assert_eq!(paced.pass(at(10_000)), Some(2));
        assert_eq!(paced.pass(at(19_999)), None);
        // The count starts again with each line that is written.
        assert_eq!(paced.pass(at(20_000)), Some(1));
        assert_eq!(paced.pass(at(60_000)), Some(0));

        let paced = Paced::default();
        for millis in [0, 1, 2, 10_000, 30_000] {
            paced.warn_at(at(millis), || format!("a line at {millis}"));
        }
        logs_assert(lines_with("a line at", 3));
        logs_assert(lines_with("a line at 0", 1));
        logs_assert(lines_with("a line at 10000 (and 2 more since this line was last written)", 1));
        logs_assert(lines_with("a line at 30000", 1));
        logs_assert(lines_with("a line at 30000 (and", 0));
    }

    /// Tests one pacer that many threads call, with instants that are drawn in order and may be
    /// passed out of order. Every line is written, or said by a later line as held back, or
    /// still held back. Two lines that are written are at least `Paced::EVERY` apart.
    #[test]
    fn a_pacer_that_many_threads_call_loses_no_line() {
        use std::sync::atomic::{AtomicU64, Ordering};

        const THREADS: u64 = 8;
        const CALLS: u64 = 50_000;
        for _ in 0..20 {
            let (paced, start) = (Arc::new(Paced::default()), Instant::now());
            // Each call draws the next instant, 0.4 ms after the one before: the calls span 160 s,
            // sixteen times `Paced::EVERY`.
            let clock = Arc::new(AtomicU64::new(0));
            // The threads make their first calls together, when no line was written yet.
            let together = Arc::new(std::sync::Barrier::new(THREADS as usize));
            let threads: Vec<_> = (0..THREADS)
                .map(|_| {
                    let (paced, clock, together) = (paced.clone(), clock.clone(), together.clone());
                    std::thread::spawn(move || {
                        together.wait();
                        let mut written = Vec::new();
                        for call in 0..CALLS {
                            let tick = clock.fetch_add(1, Ordering::SeqCst);
                            if call % 64 == 0 {
                                std::thread::yield_now();
                            }
                            if let Some(more) = paced.pass(start + Duration::from_micros(400 * tick)) {
                                written.push((tick, more));
                            }
                        }
                        written
                    })
                })
                .collect();
            let mut written: Vec<(u64, u64)> = threads.into_iter().flat_map(|thread| thread.join().unwrap()).collect();
            written.sort_unstable();
            let said: u64 = written.iter().map(|(_, more)| more).sum();
            let (lines, held_back) = (written.len() as u64, paced.num_held_back());
            assert_eq!(lines + said + held_back, THREADS * CALLS);
            let closest = written.windows(2).map(|pair| (pair[1].0 - pair[0].0) * 400).min();
            assert!(closest.is_none_or(|micros| micros >= Paced::EVERY.as_micros() as u64), "{closest:?}");
            assert!((16..=17).contains(&lines), "{lines} lines in 160 s");
        }

        // A line with an instant before that of the last written one is held back and counted.
        let (paced, now) = (Paced::default(), Instant::now());
        assert_eq!(paced.pass(now + Duration::from_secs(100)), Some(0));
        assert_eq!(paced.pass(now), None);
        assert_eq!(paced.pass(now + Duration::from_secs(109)), None);
        assert_eq!(paced.pass(now + Duration::from_secs(110)), Some(2));
    }
}
