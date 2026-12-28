//! Electrical Grid Conditions, cluster `0x00A0` (Application Cluster §9.13).
//!
//! The grid's carbon intensity now and for the next hours, and the premises' own once local
//! generation is counted in. An energy manager hands the cluster a schedule of periods; the
//! cluster publishes the one covering the clock as `CurrentConditions`, the ones after it as
//! `ForecastConditions`, and a `CurrentConditionsChanged` event each time the clock crosses into
//! another. The ordering rules are the [`schedule`] module's.
//!
//! # Local generation
//!
//! `LocalGenerationAvailable` is the one writable attribute (§9.13.6.1, `RW VO`). While it is
//! `false` the premises have nothing of their own to count, and §9.13.5.2.5 and §9.13.5.2.6 say
//! the local figures "SHALL be the same as" the grid's "at all times": the cluster serves them
//! that way, whatever the schedule says, rather than refuse a schedule an EMS built before it
//! knew.

use core::cell::Cell;

use crate::clusters::generated::electrical_grid_conditions as spec_egc;
use crate::dm::Resolved;
use crate::dm::meta::EventPriority;
use crate::dm::spec::{Conforming, Optional};
use crate::im::{ClusterHandler, ClusterId, InteractionContext, Status, WriteOp};
use crate::platform::Instant;
use crate::tlv::{ContainerKind, Tag, TlvReader, TlvWriter, ToTlv};

use super::Cluster;
use super::schedule::{self, Period, ScheduleRule};

pub use spec_egc::attribute::{
    CURRENT_CONDITIONS, FORECAST_CONDITIONS, LOCAL_GENERATION_AVAILABLE,
};
pub use spec_egc::event::CURRENT_CONDITIONS_CHANGED;
pub use spec_egc::{ElectricalGridConditionsStruct, ID, PICS, REVISION, ThreeLevelEnum, feature};

impl Period for ElectricalGridConditionsStruct {
    fn start(&self) -> u32 {
        self.period_start
    }
    fn end(&self) -> Option<u32> {
        self.period_end.0
    }
}

/// The Electrical Grid Conditions server.
#[derive(Debug)]
pub struct ElectricalGridConditions<'a> {
    periods: Cell<&'a [ElectricalGridConditionsStruct]>,
    local_generation: Cell<Option<bool>>,
    now: Cell<Option<u32>>,
    reported: Cell<Option<Option<ElectricalGridConditionsStruct>>>,
    dirty: Cell<bool>,
    event_pending: Cell<bool>,
    /// Whether a tick changed something no turn has reported.
    unreported: Cell<bool>,
    follow: schedule::Follow,
}

impl Default for ElectricalGridConditions<'_> {
    fn default() -> Self {
        Self::new()
    }
}

impl<'a> ElectricalGridConditions<'a> {
    /// A server with no schedule and local generation unknown.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            periods: Cell::new(&[]),
            local_generation: Cell::new(None),
            now: Cell::new(None),
            reported: Cell::new(None),
            dirty: Cell::new(false),
            event_pending: Cell::new(false),
            unreported: Cell::new(false),
            follow: schedule::Follow::new(),
        }
    }

    /// The descriptor, derived from the specification's tables. `FORE` brings
    /// `ForecastConditions`; `CurrentConditionsChanged` is optional and named in `optional`.
    ///
    /// # Errors
    ///
    /// A feature or optional element the specification does not allow.
    pub fn conforming(
        feature_map: u32,
        optional: &Optional<'_>,
    ) -> crate::error::Result<Conforming<4, 0, 0, 1>> {
        Conforming::new(&spec_egc::CLUSTER, feature_map, optional)
    }

    /// Replaces the schedule, after checking it (§9.13.6.3). A refused schedule leaves the old
    /// one served.
    ///
    /// # Errors
    ///
    /// The rule the schedule breaks.
    pub fn load(&self, periods: &'a [ElectricalGridConditionsStruct]) -> Result<(), ScheduleRule> {
        schedule::check(periods)?;
        self.periods.set(periods);
        self.dirty.set(true);
        Ok(())
    }

    /// `LocalGenerationAvailable`: `None` is "unknown, or cannot be determined".
    #[must_use]
    pub fn local_generation_available(&self) -> Option<bool> {
        self.local_generation.get()
    }

    /// Sets `LocalGenerationAvailable` from the device's side. Returns whether it changed.
    pub fn set_local_generation_available(&self, value: Option<bool>) -> bool {
        let changed = self.local_generation.replace(value) != value;
        if changed {
            self.dirty.set(true);
        }
        changed
    }

    fn served(&self, period: ElectricalGridConditionsStruct) -> ElectricalGridConditionsStruct {
        if self.local_generation.get() == Some(false) {
            ElectricalGridConditionsStruct {
                local_carbon_intensity: period.grid_carbon_intensity,
                local_carbon_level: period.grid_carbon_level,
                ..period
            }
        } else {
            period
        }
    }

    /// `CurrentConditions`: `None` before the first tick, in a gap, or with no schedule.
    #[must_use]
    pub fn current(&self) -> Option<ElectricalGridConditionsStruct> {
        let now = self.now.get()?;
        let periods = self.periods.get();
        let index = schedule::current(periods, now)?;
        periods.get(index).map(|p| self.served(*p))
    }

    /// `ForecastConditions`: the periods after the clock.
    pub fn forecast(&self) -> impl Iterator<Item = ElectricalGridConditionsStruct> + '_ {
        let periods = self.periods.get();
        self.now
            .get()
            .into_iter()
            .flat_map(move |now| schedule::upcoming(periods, now))
            .map(|p| self.served(*p))
    }

    /// Moves the clock to `now` (`epoch-s`, UTC). Returns whether an attribute changed.
    ///
    /// A node that knows the time does this by itself
    /// ([`Runtime::set_utc`](crate::node::Runtime::set_utc)).
    pub fn tick(&self, now: u32) -> bool {
        self.now.set(Some(now));
        let current = self.current();
        let changed = self.reported.get() != Some(current);
        if changed {
            if self.reported.get().is_some() {
                self.event_pending.set(true);
            }
            self.reported.set(Some(current));
        }
        let changed = self.dirty.replace(false) || changed;
        if changed {
            self.unreported.set(true);
        }
        changed
    }

    /// The next instant `tick` would change something, `epoch-s`.
    #[must_use]
    pub fn wake_at(&self) -> Option<u32> {
        schedule::next_boundary(self.periods.get(), self.now.get()?)
    }
}

impl ClusterHandler for ElectricalGridConditions<'_> {
    fn turn(&self, turn: &mut crate::im::Turn<'_>) {
        self.follow.turn(turn, |utc| {
            self.tick(utc);
            self.wake_at()
        });
        if self.unreported.replace(false) {
            turn.changed(ID);
        }
        if self.event_pending.replace(false) {
            let current = self.current();
            turn.raise_with(
                ID,
                CURRENT_CONDITIONS_CHANGED,
                EventPriority::Info,
                None,
                |w| {
                    w.start_structure(Tag::Context(7))?;
                    match &current {
                        Some(conditions) => conditions.to_tlv(w, Tag::Context(0))?,
                        None => w.null(Tag::Context(0))?,
                    }
                    w.end_container()
                },
            );
        }
    }

    fn next_turn(&self) -> Option<Instant> {
        if self.unreported.get() || self.event_pending.get() {
            return Some(Instant::ZERO);
        }
        self.follow.next(self.dirty.get())
    }

    fn read(
        &self,
        resolved: &Resolved<'_>,
        _ctx: &InteractionContext<'_>,
        w: &mut TlvWriter<'_>,
        tag: Tag,
    ) -> Result<(), Status> {
        let full = |r: crate::error::Result<()>| r.map_err(|_| Status::ResourceExhausted);
        match resolved.attribute {
            LOCAL_GENERATION_AVAILABLE => full(match self.local_generation.get() {
                Some(value) => w.bool(tag, value),
                None => w.null(tag),
            }),
            CURRENT_CONDITIONS => full(match self.current() {
                Some(conditions) => conditions.to_tlv(w, tag),
                None => w.null(tag),
            }),
            FORECAST_CONDITIONS => {
                full(w.start_array(tag))?;
                for conditions in self.forecast() {
                    full(conditions.to_tlv(w, Tag::Anonymous))?;
                }
                full(w.end_container())
            }
            _ => Err(Status::UnsupportedAttribute),
        }
    }

    fn write(
        &self,
        resolved: &Resolved<'_>,
        data: &[u8],
        _op: WriteOp,
        _ctx: &InteractionContext<'_>,
    ) -> Result<(), Status> {
        if resolved.attribute != LOCAL_GENERATION_AVAILABLE {
            return Err(Status::UnsupportedWrite);
        }
        let mut reader = TlvReader::new_in(data, ContainerKind::Structure);
        let element = reader
            .next_element()
            .map_err(|_| Status::InvalidAction)?
            .ok_or(Status::InvalidAction)?;
        let value = if element.value.is_null() {
            None
        } else {
            Some(element.bool().map_err(|_| Status::ConstraintError)?)
        };
        self.set_local_generation_available(value);
        Ok(())
    }
}

/// So a tuple of clusters can dispatch to it by id.
impl Cluster for ElectricalGridConditions<'_> {
    const ID: ClusterId = ID;
}
