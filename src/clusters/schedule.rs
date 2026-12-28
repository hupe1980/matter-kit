//! Time-ordered periods with optional ends — what Commodity Price (App §9.9) and Electrical
//! Grid Conditions (App §9.13) publish as a current value and a forecast.
//!
//! Both clusters state the same ordering rules for their forecast (App §9.9.6.4, §9.13.6.3):
//!
//! > All entries except the last one SHALL have a non-null PeriodEnd.
//! >
//! > For all entries except the first one, PeriodStart SHALL be greater than the previous
//! > entry's PeriodEnd.
//!
//! "Greater than" is only satisfiable by back-to-back periods if `PeriodEnd` is the last second
//! a period covers, so that is the reading here: a period covers `start ..= end`, and the next one
//! may start at `end + 1`. A schedule is the current period and the forecast in one list; the
//! clusters split it at the clock.

use core::cell::Cell;

use crate::im::Turn;
use crate::platform::{Duration, Instant};

/// When a schedule kept in UTC wants its next turn, on the node's monotonic clock.
///
/// It stays idle on a node that does not know the time, whose author moves the cluster's clock.
#[derive(Debug, Default)]
pub(super) struct Follow {
    driven: Cell<bool>,
    due: Cell<Option<Instant>>,
}

impl Follow {
    pub(super) const fn new() -> Self {
        Self {
            driven: Cell::new(false),
            due: Cell::new(None),
        }
    }

    /// Moves the cluster's clock with `tick`, which answers with its next boundary, `epoch-s`.
    pub(super) fn turn(&self, turn: &Turn<'_>, tick: impl FnOnce(u32) -> Option<u32>) {
        self.driven.set(turn.utc().is_some());
        self.due.set(turn.utc().and_then(|utc| {
            let wait = tick(utc)?.saturating_sub(utc);
            Some(
                turn.now()
                    .saturating_add(Duration::from_secs(u64::from(wait))),
            )
        }));
    }

    /// The next boundary, or at once when what is followed was replaced since the last turn.
    pub(super) fn next(&self, replaced: bool) -> Option<Instant> {
        if replaced && self.driven.get() {
            return Some(Instant::ZERO);
        }
        self.due.get()
    }
}

/// A period with a start and an optional, inclusive end, both `epoch-s`.
pub trait Period {
    /// `PeriodStart`.
    fn start(&self) -> u32;
    /// `PeriodEnd`, `None` for "no definite end".
    fn end(&self) -> Option<u32>;

    /// Whether the period covers `now`.
    fn covers(&self, now: u32) -> bool {
        self.start() <= now && self.end().is_none_or(|end| now <= end)
    }
}

/// The forecast maxima of App §9.9.6 and §9.13.6: "max 56".
pub const FORECAST_MAX: usize = 56;

/// Which ordering rule a schedule breaks, and at which entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScheduleRule {
    /// More than [`FORECAST_MAX`] entries.
    TooLong,
    /// An entry other than the last has no `PeriodEnd`.
    OpenBeforeLast(usize),
    /// `PeriodEnd` is before `PeriodStart + 1` ("min (PeriodStart + 1)").
    EndBeforeStart(usize),
    /// `PeriodStart` is not greater than the previous entry's `PeriodEnd`.
    Overlap(usize),
}

/// Checks a schedule against the ordering rules.
///
/// # Errors
///
/// The first rule it breaks.
pub fn check<P: Period>(periods: &[P]) -> Result<(), ScheduleRule> {
    if periods.len() > FORECAST_MAX {
        return Err(ScheduleRule::TooLong);
    }
    let last = periods.len().saturating_sub(1);
    let mut previous_end: Option<u32> = None;
    for (index, period) in periods.iter().enumerate() {
        match period.end() {
            None if index != last => return Err(ScheduleRule::OpenBeforeLast(index)),
            Some(end) if end <= period.start() => return Err(ScheduleRule::EndBeforeStart(index)),
            _ => {}
        }
        if let Some(end) = previous_end
            && period.start() <= end
        {
            return Err(ScheduleRule::Overlap(index));
        }
        previous_end = period.end();
    }
    Ok(())
}

/// The index of the period covering `now`.
pub fn current<P: Period>(periods: &[P], now: u32) -> Option<usize> {
    periods.iter().position(|p| p.covers(now))
}

/// The periods that start after `now`, in order — the forecast.
pub fn upcoming<P: Period>(periods: &[P], now: u32) -> impl Iterator<Item = &P> {
    periods.iter().filter(move |p| p.start() > now)
}

/// The next instant after `now` at which [`current`] gives a different answer.
pub fn next_boundary<P: Period>(periods: &[P], now: u32) -> Option<u32> {
    periods
        .iter()
        .flat_map(|p| [Some(p.start()), p.end().and_then(|end| end.checked_add(1))])
        .flatten()
        .filter(|instant| *instant > now)
        .min()
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Span(u32, Option<u32>);

    impl Period for Span {
        fn start(&self) -> u32 {
            self.0
        }
        fn end(&self) -> Option<u32> {
            self.1
        }
    }

    #[test]
    fn back_to_back_periods_are_ordered_and_overlapping_ones_are_not() {
        assert_eq!(check(&[Span(0, Some(99)), Span(100, None)]), Ok(()));
        assert_eq!(
            check(&[Span(0, Some(100)), Span(100, None)]),
            Err(ScheduleRule::Overlap(1))
        );
        assert_eq!(
            check(&[Span(0, None), Span(100, None)]),
            Err(ScheduleRule::OpenBeforeLast(0))
        );
        assert_eq!(
            check(&[Span(5, Some(5))]),
            Err(ScheduleRule::EndBeforeStart(0))
        );
    }

    #[test]
    fn the_boundary_is_the_second_after_an_end_or_the_next_start() {
        let schedule = [Span(10, Some(19)), Span(30, None)];
        assert_eq!(current(&schedule, 19), Some(0));
        assert_eq!(current(&schedule, 20), None);
        assert_eq!(next_boundary(&schedule, 15), Some(20));
        assert_eq!(next_boundary(&schedule, 20), Some(30));
        assert_eq!(next_boundary(&schedule, 30), None);
        assert_eq!(upcoming(&schedule, 15).count(), 1);
    }
}
