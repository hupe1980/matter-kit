//! Commodity Tariff, cluster `0x0700` (Application Cluster §9.12).
//!
//! A tariff is a calendar. It names day entries (a start time and an id), groups them into day
//! patterns for days of the week, runs the patterns through calendar periods ("summer",
//! "winter"), lays individual days over the top (a holiday, a critical-peak event), and maps
//! each day entry to tariff components: a price, a peak-period flag, a power threshold.
//!
//! [`Tariff`] holds that calendar as borrowed slices and answers §9.12.9's question, "which
//! components are active at this instant?", with [`Tariff::at`]. The same type serves on a
//! meter or gateway through [`CommodityTariff`], and resolves on a client that has read the
//! attributes: one engine, so the two ends cannot disagree about what a tariff means.
//!
//! # Time
//!
//! Day entries count minutes "since midnight in the meter's timezone" (§9.12.9 step 1), so
//! every resolution takes the UTC instant *and* the meter's UTC offset in seconds, daylight
//! saving included. The crate keeps no time-zone database; the caller knows where the meter is.
//!
//! # Readings the specification leaves open
//!
//! * `Duration` counts minutes from `StartTime` (§9.12.5.10.3), so an entry with a duration
//!   covers `StartTime` up to, not including, `StartTime + Duration`. §9.12.9 step 2.a.i.B reads
//!   "greater than or equal to"; with the end included an event entry ending at 17:00 and the
//!   standard entry resuming at 17:00 would both match.
//! * A calendar period whose day patterns set no `DaysOfWeek` bits is "a rotating set of days"
//!   (§9.12.5.9.2). The rotation starts with the first pattern on the period's start day (the
//!   tariff's `StartDate` for an immediate period) and advances one pattern per local day.
//! * A `DayStruct`'s `Date` is matched by the local day it falls on.

use core::cell::Cell;

use crate::clusters::generated::commodity_tariff as spec_tariff;
use crate::dm::spec::{Conforming, Optional};
use crate::dm::{Resolved, ResolvedCommand};
use crate::im::{ClusterHandler, ClusterId, CommandId, InteractionContext, Status, StatusIb};
use crate::platform::Instant;
use crate::tlv::{Tag, TlvWriter, ToTlv};

use super::Cluster;

pub use crate::clusters::generated::globals::{
    CurrencyStruct, TariffPriceTypeEnum, TariffUnitEnum,
};
pub use spec_tariff::attribute::{
    CALENDAR_PERIODS, CURRENT_DAY, CURRENT_DAY_ENTRY, CURRENT_DAY_ENTRY_DATE,
    CURRENT_TARIFF_COMPONENTS, DAY_ENTRIES, DAY_PATTERNS, DEFAULT_RANDOMIZATION_OFFSET,
    DEFAULT_RANDOMIZATION_TYPE, INDIVIDUAL_DAYS, NEXT_DAY, NEXT_DAY_ENTRY, NEXT_DAY_ENTRY_DATE,
    NEXT_TARIFF_COMPONENTS, START_DATE, TARIFF_COMPONENTS, TARIFF_INFO, TARIFF_PERIODS,
    TARIFF_UNIT,
};
pub use spec_tariff::command::{
    GET_DAY_ENTRY, GET_DAY_ENTRY_RESPONSE, GET_TARIFF_COMPONENT, GET_TARIFF_COMPONENT_RESPONSE,
};
pub use spec_tariff::{
    AuxiliaryLoadSettingEnum, AuxiliaryLoadSwitchSettingsStruct, BlockModeEnum,
    DayEntryRandomizationTypeEnum, DayEntryStruct, DayPatternDayOfWeekBitmap, DayTypeEnum, ID,
    PICS, PeakPeriodSeverityEnum, PeakPeriodStruct, REVISION, TariffComponentStruct,
    TariffInformationStruct, TariffPriceStruct, feature,
};

const SECONDS_PER_DAY: i64 = 86_400;
const LABEL_MAX: usize = 128;

/// One of a tariff's lists, to say where a [`Rule`] was broken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum List {
    /// `DayEntries`, "max 672".
    DayEntries,
    /// `DayPatterns`, "max 28"; each pattern's `DayEntryIDs`, "1 to 96".
    DayPatterns,
    /// `CalendarPeriods`, "1 to 4"; each period's `DayPatternIDs`, "1 to 7".
    CalendarPeriods,
    /// `IndividualDays`, "max 50"; each day's `DayEntryIDs`, "1 to 96".
    IndividualDays,
    /// `TariffComponents`, "1 to 672".
    TariffComponents,
    /// `TariffPeriods`, "1 to 672"; each period's two id lists, "1 to 20".
    TariffPeriods,
}

/// Why a tariff was refused: the first §9.12 rule it breaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rule {
    /// A list, or the id list inside entry `index` of it, has too many or too few members.
    Count {
        /// The list.
        list: List,
        /// The entry whose inner list is wrong; `None` for the list itself.
        index: Option<usize>,
    },
    /// Entry `index` of `list` names an id nothing defines.
    Unknown {
        /// The list.
        list: List,
        /// The entry.
        index: usize,
        /// The id it names.
        id: u32,
    },
    /// Two entries of `list` share `id`.
    Duplicate {
        /// The list.
        list: List,
        /// The id.
        id: u32,
    },
    /// Day entry `id`'s `StartTime` is over 1499, or its `Duration` runs past 1500.
    Time(u32),
    /// Entry `index` of `list` is out of order: day entries not strictly by `StartTime`,
    /// calendar periods or individual days not strictly by date.
    Order {
        /// The list.
        list: List,
        /// The entry.
        index: usize,
    },
    /// Entry `index` of `list` leaves part of its day uncovered: its first day entry does not
    /// start at midnight, or one has a `Duration` (§9.12.5.12.3.1, §9.12.5.11.3).
    Coverage {
        /// The list.
        list: List,
        /// The entry.
        index: usize,
    },
    /// Individual day `index` is an event day whose entries overlap.
    Overlap(usize),
    /// Calendar period `index`'s day patterns neither cover each day of the week exactly once
    /// nor all rotate (§9.12.5.9.2).
    Week(usize),
    /// `StartDate` and the first calendar period's `StartDate` are not both null or both set,
    /// or a later period's is null (§9.12.6.6).
    StartDate,
    /// Tariff component `id` carries a field its feature is off for, or none of the fields
    /// "`.b+`" requires.
    Component(u32),
    /// Tariff component `id` has a `Threshold` in a tariff whose `BlockMode` is `NoBlock`
    /// (§9.12.5.6.1).
    Threshold(u32),
    /// `Currency` is present without `PRICE`, or missing with it.
    Currency,
    /// A label or name over 128 bytes.
    Label,
    /// Day entry `id` is in two tariff periods (§9.12.5.17.2).
    SharedDayEntry(u32),
    /// Day entry `id`'s randomization breaks §9.12.5.10.4, or is present without `RNDM`.
    Randomization(u32),
}

/// A `DayPatternStruct`: the day entries for some days of the week.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DayPattern<'a> {
    /// `DayPatternID`.
    pub id: u32,
    /// `DaysOfWeek`; empty for a rotating day.
    pub days: DayPatternDayOfWeekBitmap,
    /// `DayEntryIDs`, ordered by start time.
    pub entries: &'a [u32],
}

/// A `CalendarPeriodStruct`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CalendarPeriod<'a> {
    /// `StartDate`, `epoch-s`; `None` only on the first period, for "immediately".
    pub start: Option<u32>,
    /// `DayPatternIDs`.
    pub patterns: &'a [u32],
}

/// A `DayStruct`: the day entries for one date, laid over the calendar.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Day<'a> {
    /// `Date`, `epoch-s`.
    pub date: u32,
    /// `DayType`.
    pub kind: DayTypeEnum,
    /// `DayEntryIDs`, ordered by start time.
    pub entries: &'a [u32],
}

/// A `TariffPeriodStruct`: which components hold during which day entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TariffPeriod<'a> {
    /// `Label`.
    pub label: Option<&'a str>,
    /// `DayEntryIDs`.
    pub entries: &'a [u32],
    /// `TariffComponentIDs`.
    pub components: &'a [u32],
}

/// `DefaultRandomizationOffset` and `DefaultRandomizationType` (`RNDM`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Randomization {
    /// Seconds.
    pub offset: i16,
    /// How the offset is applied.
    pub kind: DayEntryRandomizationTypeEnum,
}

/// A whole tariff, as the attributes of §9.12.6 publish it.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Tariff<'a> {
    /// `TariffInfo`.
    pub info: TariffInformationStruct<'a>,
    /// `TariffUnit`.
    pub unit: TariffUnitEnum,
    /// `StartDate`, `epoch-s`: `Some(0)` is "immediately"; `None` goes with a first calendar
    /// period that starts immediately.
    pub start_date: Option<u32>,
    /// `DayEntries`.
    pub day_entries: &'a [DayEntryStruct],
    /// `DayPatterns`.
    pub day_patterns: &'a [DayPattern<'a>],
    /// `CalendarPeriods`.
    pub calendar_periods: &'a [CalendarPeriod<'a>],
    /// `IndividualDays`.
    pub individual_days: &'a [Day<'a>],
    /// `TariffComponents`.
    pub components: &'a [TariffComponentStruct<'a>],
    /// `TariffPeriods`.
    pub periods: &'a [TariffPeriod<'a>],
    /// The `RNDM` defaults.
    pub randomization: Option<Randomization>,
}

/// Where an active day entry came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DaySource<'a> {
    /// An individual day (§9.12.9 step 2).
    Individual(&'a Day<'a>),
    /// A calendar period's day pattern (step 3).
    Pattern(&'a DayPattern<'a>),
}

/// What [`Tariff::at`] found: the day, its entry, and the components the entry maps to.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Active<'a> {
    tariff: &'a Tariff<'a>,
    /// Local midnight of the day, as a UTC `epoch-s`.
    pub date: u32,
    /// Where the day's entries came from.
    pub day: DaySource<'a>,
    /// The active day entry.
    pub entry: &'a DayEntryStruct,
    /// When the entry started, UTC `epoch-s`.
    pub since: u32,
    /// The tariff period the entry belongs to, if any.
    pub period: Option<&'a TariffPeriod<'a>>,
}

impl<'a> Active<'a> {
    /// The active tariff components (§9.12.9 step 4).
    pub fn components(self) -> impl Iterator<Item = &'a TariffComponentStruct<'a>> + 'a {
        let tariff = self.tariff;
        self.period
            .map_or(&[][..], |p| p.components)
            .iter()
            .filter_map(move |id| tariff.component(*id))
    }

    /// The day's `DayEntryIDs`.
    #[must_use]
    pub fn day_entries(&self) -> &'a [u32] {
        match self.day {
            DaySource::Individual(day) => day.entries,
            DaySource::Pattern(pattern) => pattern.entries,
        }
    }

    /// The day's `DayType`: an individual day's own, `Standard` for a pattern day.
    #[must_use]
    pub fn day_type(&self) -> DayTypeEnum {
        match self.day {
            DaySource::Individual(day) => day.kind,
            DaySource::Pattern(_) => DayTypeEnum::Standard,
        }
    }
}

/// A local day number and minute of the day.
fn local(utc: u32, offset: i32) -> (i64, u32) {
    let local = i64::from(utc).saturating_add(i64::from(offset));
    let minute = local.rem_euclid(SECONDS_PER_DAY).div_euclid(60);
    (
        local.div_euclid(SECONDS_PER_DAY),
        u32::try_from(minute).unwrap_or(0),
    )
}

/// Local midnight of `day`, as a UTC instant.
fn midnight(day: i64, offset: i32) -> Option<u32> {
    let utc = day
        .saturating_mul(SECONDS_PER_DAY)
        .saturating_sub(i64::from(offset));
    u32::try_from(utc).ok()
}

/// `minute` past local midnight `midnight`, as a UTC instant.
fn at_minute(midnight: u32, minute: u32) -> Option<u32> {
    midnight.checked_add(minute.checked_mul(60)?)
}

/// The weekday bit of `day`. The Matter epoch, day 0, was a Saturday.
fn weekday(day: i64) -> DayPatternDayOfWeekBitmap {
    let index = u32::try_from(day.saturating_add(6).rem_euclid(7)).unwrap_or(0);
    DayPatternDayOfWeekBitmap::from_bits_truncate(1u8.checked_shl(index).unwrap_or(0))
}

fn end(entry: &DayEntryStruct) -> Option<u32> {
    entry
        .duration
        .map(|d| u32::from(entry.start_time).saturating_add(u32::from(d)))
}

fn too_long(text: Option<&str>) -> bool {
    text.is_some_and(|t| t.len() > LABEL_MAX)
}

fn duplicate<T: PartialEq + Copy>(items: impl Iterator<Item = T> + Clone) -> Option<T> {
    let mut rest = items.clone();
    items.into_iter().find(|item| {
        rest.next();
        rest.clone().any(|other| other == *item)
    })
}

impl<'a> Tariff<'a> {
    /// The day entry `id`.
    #[must_use]
    pub fn day_entry(&self, id: u32) -> Option<&'a DayEntryStruct> {
        self.day_entries.iter().find(|e| e.day_entry_id == id)
    }

    /// The tariff component `id`.
    #[must_use]
    pub fn component(&self, id: u32) -> Option<&'a TariffComponentStruct<'a>> {
        self.components.iter().find(|c| c.tariff_component_id == id)
    }

    fn pattern(&self, id: u32) -> Option<&'a DayPattern<'a>> {
        self.day_patterns.iter().find(|p| p.id == id)
    }

    /// The tariff period a day entry belongs to.
    #[must_use]
    pub fn period_of(&self, entry: u32) -> Option<&'a TariffPeriod<'a>> {
        self.periods.iter().find(|p| p.entries.contains(&entry))
    }

    /// Checks the tariff against §9.12's rules, for a server with `features`.
    ///
    /// # Errors
    ///
    /// The first rule it breaks.
    pub fn check(&self, features: u32) -> Result<(), Rule> {
        self.check_info(features)?;
        self.check_entries(features)?;
        self.check_patterns()?;
        self.check_calendar()?;
        self.check_days(features)?;
        self.check_components(features)?;
        self.check_periods()
    }

    fn check_info(&self, features: u32) -> Result<(), Rule> {
        if too_long(self.info.tariff_label.0) || too_long(self.info.provider_name.0) {
            return Err(Rule::Label);
        }
        if self.info.currency.is_some() != (features & feature::PRICING != 0) {
            return Err(Rule::Currency);
        }
        if self.randomization.is_some() && features & feature::RANDOMIZATION == 0 {
            return Err(Rule::Randomization(0));
        }
        if let Some(r) = self.randomization
            && !sign_fits(r.offset, r.kind)
        {
            return Err(Rule::Randomization(0));
        }
        Ok(())
    }

    fn check_entries(&self, features: u32) -> Result<(), Rule> {
        if self.day_entries.len() > 672 {
            return Err(Rule::Count {
                list: List::DayEntries,
                index: None,
            });
        }
        if let Some(id) = duplicate(self.day_entries.iter().map(|e| e.day_entry_id)) {
            return Err(Rule::Duplicate {
                list: List::DayEntries,
                id,
            });
        }
        for entry in self.day_entries {
            let id = entry.day_entry_id;
            if entry.start_time > 1499 || end(entry).is_some_and(|end| end > 1500) {
                return Err(Rule::Time(id));
            }
            let randomized =
                entry.randomization_offset.is_some() || entry.randomization_type.is_some();
            if randomized && features & feature::RANDOMIZATION == 0 {
                return Err(Rule::Randomization(id));
            }
            let kind = entry
                .randomization_type
                .or(self.randomization.map(|r| r.kind))
                .unwrap_or(DayEntryRandomizationTypeEnum::None);
            if let Some(offset) = entry.randomization_offset
                && !sign_fits(offset, kind)
            {
                return Err(Rule::Randomization(id));
            }
        }
        Ok(())
    }

    /// A day's entry list: known ids, 1 to 96, strictly by start time.
    fn check_day_list(&self, list: List, index: usize, ids: &[u32]) -> Result<(), Rule> {
        if ids.is_empty() || ids.len() > 96 {
            return Err(Rule::Count {
                list,
                index: Some(index),
            });
        }
        let mut previous: Option<u16> = None;
        for id in ids {
            let entry = self.day_entry(*id).ok_or(Rule::Unknown {
                list,
                index,
                id: *id,
            })?;
            if previous.is_some_and(|p| p >= entry.start_time) {
                return Err(Rule::Order { list, index });
            }
            previous = Some(entry.start_time);
        }
        Ok(())
    }

    /// §9.12.5.12.3.1: the first entry at midnight, and none with a duration.
    fn check_coverage(&self, list: List, index: usize, ids: &[u32]) -> Result<(), Rule> {
        let entries = || ids.iter().filter_map(|id| self.day_entry(*id));
        let first_at_midnight = entries().next().is_some_and(|e| e.start_time == 0);
        if !first_at_midnight || entries().any(|e| e.duration.is_some()) {
            return Err(Rule::Coverage { list, index });
        }
        Ok(())
    }

    fn check_patterns(&self) -> Result<(), Rule> {
        let list = List::DayPatterns;
        if self.day_patterns.len() > 28 {
            return Err(Rule::Count { list, index: None });
        }
        if let Some(id) = duplicate(self.day_patterns.iter().map(|p| p.id)) {
            return Err(Rule::Duplicate { list, id });
        }
        for (index, pattern) in self.day_patterns.iter().enumerate() {
            self.check_day_list(list, index, pattern.entries)?;
            self.check_coverage(list, index, pattern.entries)?;
        }
        Ok(())
    }

    fn check_calendar(&self) -> Result<(), Rule> {
        let list = List::CalendarPeriods;
        if self.calendar_periods.is_empty() || self.calendar_periods.len() > 4 {
            return Err(Rule::Count { list, index: None });
        }
        let mut previous: Option<u32> = None;
        for (index, period) in self.calendar_periods.iter().enumerate() {
            match (index, period.start) {
                (0, start) if start.is_none() != self.start_date.is_none() => {
                    return Err(Rule::StartDate);
                }
                (1.., None) => return Err(Rule::StartDate),
                (_, Some(start)) if previous.is_some_and(|p| p >= start) => {
                    return Err(Rule::Order { list, index });
                }
                _ => {}
            }
            previous = period.start.or(previous);
            if period.patterns.is_empty() || period.patterns.len() > 7 {
                return Err(Rule::Count {
                    list,
                    index: Some(index),
                });
            }
            let mut seen = DayPatternDayOfWeekBitmap::empty();
            let mut rotating = 0usize;
            for id in period.patterns {
                let pattern = self.pattern(*id).ok_or(Rule::Unknown {
                    list,
                    index,
                    id: *id,
                })?;
                if pattern.days.is_empty() {
                    rotating = rotating.saturating_add(1);
                } else if seen.intersects(pattern.days) {
                    return Err(Rule::Week(index));
                }
                seen |= pattern.days;
            }
            let all_rotate = rotating == period.patterns.len();
            if !all_rotate && (rotating != 0 || seen != DayPatternDayOfWeekBitmap::all()) {
                return Err(Rule::Week(index));
            }
        }
        Ok(())
    }

    fn check_days(&self, features: u32) -> Result<(), Rule> {
        let list = List::IndividualDays;
        if self.individual_days.len() > 50 {
            return Err(Rule::Count { list, index: None });
        }
        let mut previous: Option<u32> = None;
        for (index, day) in self.individual_days.iter().enumerate() {
            if previous.is_some_and(|p| p >= day.date) {
                return Err(Rule::Order { list, index });
            }
            previous = Some(day.date);
            self.check_day_list(list, index, day.entries)?;
            if day.kind != DayTypeEnum::Event {
                self.check_coverage(list, index, day.entries)?;
            }
            let entries = || day.entries.iter().filter_map(|id| self.day_entry(*id));
            for (entry, next) in entries().zip(entries().skip(1)) {
                if end(entry).is_some_and(|end| end > u32::from(next.start_time)) {
                    return Err(Rule::Overlap(index));
                }
                // §9.12.5.11.3: a random offset must not start an entry before its predecessor.
                if features & feature::RANDOMIZATION != 0 {
                    let offset = entry
                        .randomization_offset
                        .or(self.randomization.map(|r| r.offset))
                        .unwrap_or(0);
                    let start = i32::from(entry.start_time).saturating_mul(60);
                    let next_start = i32::from(next.start_time).saturating_mul(60);
                    if start >= next_start.saturating_sub(i32::from(offset).saturating_abs()) {
                        return Err(Rule::Randomization(entry.day_entry_id));
                    }
                }
            }
        }
        Ok(())
    }

    fn check_components(&self, features: u32) -> Result<(), Rule> {
        let list = List::TariffComponents;
        if self.components.is_empty() || self.components.len() > 672 {
            return Err(Rule::Count { list, index: None });
        }
        if let Some(id) = duplicate(self.components.iter().map(|c| c.tariff_component_id)) {
            return Err(Rule::Duplicate { list, id });
        }
        let on = |bit: u32| features & bit != 0;
        for component in self.components {
            let fields = [
                (component.price.is_some(), feature::PRICING),
                (
                    component.friendly_credit.is_some(),
                    feature::FRIENDLY_CREDIT,
                ),
                (component.auxiliary_load.is_some(), feature::AUXILIARY_LOAD),
                (component.peak_period.is_some(), feature::PEAK_PERIOD),
                (
                    component.power_threshold.is_some(),
                    feature::POWER_THRESHOLD,
                ),
            ];
            let stray = fields.iter().any(|(present, bit)| *present && !on(*bit));
            let none = !fields.iter().any(|(present, _)| *present);
            if stray || none {
                return Err(Rule::Component(component.tariff_component_id));
            }
            let no_block = self.info.block_mode.0 == Some(BlockModeEnum::NoBlock);
            if no_block && component.threshold.0.is_some() {
                return Err(Rule::Threshold(component.tariff_component_id));
            }
            if too_long(component.label.and_then(|l| l.0)) {
                return Err(Rule::Label);
            }
        }
        Ok(())
    }

    fn check_periods(&self) -> Result<(), Rule> {
        let list = List::TariffPeriods;
        if self.periods.is_empty() || self.periods.len() > 672 {
            return Err(Rule::Count { list, index: None });
        }
        for (index, period) in self.periods.iter().enumerate() {
            if too_long(period.label) {
                return Err(Rule::Label);
            }
            let sized = |ids: &[u32]| !ids.is_empty() && ids.len() <= 20;
            if !sized(period.entries) || !sized(period.components) {
                return Err(Rule::Count {
                    list,
                    index: Some(index),
                });
            }
            for id in period.entries {
                if self.day_entry(*id).is_none() {
                    return Err(Rule::Unknown {
                        list,
                        index,
                        id: *id,
                    });
                }
                let owners = self
                    .periods
                    .iter()
                    .filter(|p| p.entries.contains(id))
                    .count();
                if owners > 1 {
                    return Err(Rule::SharedDayEntry(*id));
                }
            }
            for id in period.components {
                if self.component(*id).is_none() {
                    return Err(Rule::Unknown {
                        list,
                        index,
                        id: *id,
                    });
                }
            }
        }
        Ok(())
    }

    /// The pattern a calendar period applies on local `day`.
    fn pattern_on(
        &self,
        period: &CalendarPeriod<'a>,
        day: i64,
        offset: i32,
    ) -> Option<&'a DayPattern<'a>> {
        let mut patterns = period.patterns.iter().filter_map(|id| self.pattern(*id));
        let rotating = patterns.clone().next()?.days.is_empty();
        if !rotating {
            let bit = weekday(day);
            return patterns.find(|p| p.days.contains(bit));
        }
        let first = period.start.or(self.start_date).unwrap_or(0);
        let (first_day, _) = local(first, offset);
        let count = i64::try_from(period.patterns.len()).ok()?;
        let index = usize::try_from(day.saturating_sub(first_day).rem_euclid(count.max(1))).ok()?;
        patterns.nth(index)
    }

    /// The day entry in `ids` with the largest start time at or before `minute`; with `timed`,
    /// only one whose duration has not run out.
    fn entry_in(&self, ids: &[u32], minute: u32, timed: bool) -> Option<&'a DayEntryStruct> {
        ids.iter()
            .filter_map(|id| self.day_entry(*id))
            .filter(|e| u32::from(e.start_time) <= minute)
            .filter(|e| !timed || end(e).is_none_or(|end| minute < end))
            .max_by_key(|e| e.start_time)
    }

    /// The calendar period with the largest `StartDate` at or before `utc` (§9.12.9 step 3.b).
    fn period_at(&self, utc: u32) -> Option<&'a CalendarPeriod<'a>> {
        self.calendar_periods
            .iter()
            .filter(|p| p.start.is_none_or(|start| start <= utc))
            .max_by_key(|p| p.start)
    }

    /// The components active at `utc`, for a meter `offset` seconds from UTC (§9.12.9).
    ///
    /// `None` is step 5's "no available information": before `StartDate`, before the first
    /// calendar period, or with no entry covering the minute.
    #[must_use]
    pub fn at(&'a self, utc: u32, offset: i32) -> Option<Active<'a>> {
        if self.start_date.is_some_and(|start| utc < start) {
            return None;
        }
        let (day, minute) = local(utc, offset);
        let date = midnight(day, offset)?;
        let individual = self
            .individual_days
            .iter()
            .filter(|d| local(d.date, offset).0 == day)
            .find_map(|d| {
                Some((
                    DaySource::Individual(d),
                    self.entry_in(d.entries, minute, true)?,
                ))
            });
        let (source, entry) = match individual {
            Some(found) => found,
            None => {
                let period = self.period_at(utc)?;
                let pattern = self.pattern_on(period, day, offset)?;
                (
                    DaySource::Pattern(pattern),
                    self.entry_in(pattern.entries, minute, false)?,
                )
            }
        };
        Some(Active {
            tariff: self,
            date,
            day: source,
            entry,
            since: at_minute(date, u32::from(entry.start_time))?.max(date),
            period: self.period_of(entry.day_entry_id),
        })
    }

    /// The first instant after `utc` at which [`at`](Self::at) may answer differently.
    #[must_use]
    pub fn next_boundary(&self, utc: u32, offset: i32) -> Option<u32> {
        let (day, minute) = local(utc, offset);
        let today = midnight(day, offset)?;
        let tomorrow = midnight(day.saturating_add(1), offset)?;
        let minutes = |ids: &'a [u32]| {
            ids.iter()
                .filter_map(|id| self.day_entry(*id))
                .flat_map(|e| {
                    [Some(u32::from(e.start_time)), end(e)]
                        .into_iter()
                        .flatten()
                })
        };
        let individual = self
            .individual_days
            .iter()
            .filter(|d| local(d.date, offset).0 == day)
            .flat_map(|d| minutes(d.entries));
        // Only today's pattern can change the answer before midnight; a calendar period
        // starting mid-day is one of the `dates` below.
        let pattern = self
            .period_at(utc)
            .and_then(|p| self.pattern_on(p, day, offset))
            .into_iter()
            .flat_map(|p| minutes(p.entries));
        let in_day = individual
            .chain(pattern)
            .filter(|m| *m > minute)
            .filter_map(|m| at_minute(today, m));
        let dates = self
            .calendar_periods
            .iter()
            .filter_map(|p| p.start)
            .chain(self.start_date);
        in_day
            .chain(dates)
            .chain(Some(tomorrow))
            .filter(|t| *t > utc)
            .min()
    }

    /// The next active entry after the one at `utc`, and when it starts: §9.12.6.12's
    /// `NextDayEntry` and §9.12.6.13's `NextDayEntryDate`.
    #[must_use]
    pub fn next(&'a self, utc: u32, offset: i32) -> Option<(u32, Active<'a>)> {
        let current = self.at(utc, offset);
        let mut t = utc;
        // A boundary can change nothing (an event entry ending where the pattern's entry
        // resumes), so step until something does. A day holds at most 2 × 96 + 96 boundaries
        // and midnight always changes the date, so this ends within the day after.
        for _ in 0..600 {
            t = self.next_boundary(t, offset)?;
            let candidate = self.at(t, offset);
            let changed = match (&current, &candidate) {
                (Some(a), Some(b)) => a.entry != b.entry || a.date != b.date,
                (None, None) => false,
                _ => true,
            };
            if changed {
                return candidate.map(|active| (t, active));
            }
        }
        None
    }
}

fn sign_fits(offset: i16, kind: DayEntryRandomizationTypeEnum) -> bool {
    match kind {
        DayEntryRandomizationTypeEnum::Fixed => true,
        DayEntryRandomizationTypeEnum::RandomNegative => offset <= 0,
        _ => offset >= 0,
    }
}

fn write_ids(w: &mut TlvWriter<'_>, tag: Tag, ids: &[u32]) -> crate::error::Result<()> {
    w.start_array(tag)?;
    for id in ids {
        w.unsigned(Tag::Anonymous, u64::from(*id))?;
    }
    w.end_container()
}

fn write_day(
    w: &mut TlvWriter<'_>,
    tag: Tag,
    date: u32,
    kind: DayTypeEnum,
    ids: &[u32],
) -> crate::error::Result<()> {
    w.start_structure(tag)?;
    w.unsigned(Tag::Context(0), u64::from(date))?;
    w.unsigned(Tag::Context(1), u64::from(kind.value()))?;
    write_ids(w, Tag::Context(2), ids)?;
    w.end_container()
}

fn write_list<T>(
    w: &mut TlvWriter<'_>,
    tag: Tag,
    items: impl Iterator<Item = T>,
    mut each: impl FnMut(&mut TlvWriter<'_>, T) -> crate::error::Result<()>,
) -> crate::error::Result<()> {
    w.start_array(tag)?;
    for item in items {
        each(w, item)?;
    }
    w.end_container()
}

fn write_optional<T>(
    w: &mut TlvWriter<'_>,
    tag: Tag,
    value: Option<T>,
    each: impl FnOnce(&mut TlvWriter<'_>, T) -> crate::error::Result<()>,
) -> crate::error::Result<()> {
    match value {
        Some(value) => each(w, value),
        None => w.null(tag),
    }
}

/// What a tick last saw: the current entry and its date, and when the next one starts.
type Snapshot = (Option<(u32, u32)>, Option<u32>);

/// The Commodity Tariff server.
///
/// It serves the [`Tariff`] it was last given and derives the `Current*` and `Next*`
/// attributes from the clock [`tick`](Self::tick) last set. With no tariff loaded it serves
/// §9.12.6's "unavailable": null, and empty lists where the attribute is not nullable.
#[derive(Debug)]
pub struct CommodityTariff<'a> {
    features: u32,
    tariff: Cell<Option<&'a Tariff<'a>>>,
    clock: Cell<Option<(u32, i32)>>,
    reported: Cell<Option<Snapshot>>,
    /// Whether something changed that no turn has reported.
    unreported: Cell<bool>,
    /// The meter's offset from UTC, once the device gave it.
    offset: Cell<Option<i32>>,
    follow: super::schedule::Follow,
}

impl<'a> CommodityTariff<'a> {
    /// A server for `features`, with no tariff yet.
    #[must_use]
    pub const fn new(features: u32) -> Self {
        Self {
            features,
            tariff: Cell::new(None),
            clock: Cell::new(None),
            reported: Cell::new(None),
            unreported: Cell::new(false),
            offset: Cell::new(None),
            follow: super::schedule::Follow::new(),
        }
    }

    /// The descriptor, derived from the specification's tables.
    ///
    /// # Errors
    ///
    /// A feature the specification does not allow.
    pub fn conforming(
        &self,
        optional: &Optional<'_>,
    ) -> crate::error::Result<Conforming<24, 4, 2, 0>> {
        Conforming::new(&spec_tariff::CLUSTER, self.features, optional)
    }

    /// Serves `tariff`, after checking it. A refused tariff leaves the old one served.
    ///
    /// # Errors
    ///
    /// The rule the tariff breaks.
    pub fn load(&self, tariff: &'a Tariff<'a>) -> Result<(), Rule> {
        tariff.check(self.features)?;
        self.tariff.set(Some(tariff));
        self.reported.set(None);
        Ok(())
    }

    /// Withdraws the tariff: every attribute becomes "unavailable".
    pub fn unload(&self) {
        self.tariff.set(None);
        self.unreported.set(true);
        self.reported.set(None);
    }

    /// The tariff being served.
    #[must_use]
    pub fn tariff(&self) -> Option<&'a Tariff<'a>> {
        self.tariff.get()
    }

    /// What is active at the last tick.
    #[must_use]
    pub fn current(&self) -> Option<Active<'a>> {
        let (utc, offset) = self.clock.get()?;
        self.tariff.get()?.at(utc, offset)
    }

    /// What comes next after the last tick, and when.
    #[must_use]
    pub fn next(&self) -> Option<(u32, Active<'a>)> {
        let (utc, offset) = self.clock.get()?;
        self.tariff.get()?.next(utc, offset)
    }

    /// Says how far the meter's local time is from UTC, in seconds, daylight saving included.
    ///
    /// From here on a node that knows the time ([`Runtime::set_utc`](crate::node::Runtime::set_utc))
    /// moves the tariff's clock by itself. Call it again when the offset changes: the crate has no
    /// time-zone database.
    pub fn set_utc_offset(&self, offset: i32) {
        if self.offset.replace(Some(offset)) != Some(offset) {
            self.reported.set(None);
        }
    }

    /// Moves the clock to `utc` for a meter `offset` seconds from UTC. Returns whether a
    /// derived attribute changed (or a tariff was loaded since the last tick).
    pub fn tick(&self, utc: u32, offset: i32) -> bool {
        self.clock.set(Some((utc, offset)));
        let key = |a: &Active<'_>| (a.entry.day_entry_id, a.date);
        let snapshot = (
            self.current().as_ref().map(key),
            self.next().map(|(t, _)| t),
        );
        let changed = self.reported.replace(Some(snapshot)) != Some(snapshot);
        if changed {
            self.unreported.set(true);
        }
        changed
    }

    /// When the next tick changes something: `NextDayEntryDate`.
    #[must_use]
    pub fn wake_at(&self) -> Option<u32> {
        self.next().map(|(t, _)| t)
    }

    fn read_value(
        &self,
        attribute: u32,
        w: &mut TlvWriter<'_>,
        tag: Tag,
    ) -> Option<crate::error::Result<()>> {
        let tariff = self.tariff.get();
        let current = || self.current();
        let next = || self.next();
        Some(match attribute {
            TARIFF_INFO => write_optional(w, tag, tariff, |w, t| t.info.to_tlv(w, tag)),
            TARIFF_UNIT => write_optional(w, tag, tariff, |w, t| t.unit.to_tlv(w, tag)),
            START_DATE => write_optional(w, tag, tariff.and_then(|t| t.start_date), |w, d| {
                w.unsigned(tag, u64::from(d))
            }),
            DAY_ENTRIES => write_optional(w, tag, tariff, |w, t| {
                write_list(w, tag, t.day_entries.iter(), |w, e| {
                    e.to_tlv(w, Tag::Anonymous)
                })
            }),
            DAY_PATTERNS => write_optional(w, tag, tariff, |w, t| {
                write_list(w, tag, t.day_patterns.iter(), |w, p| {
                    w.start_structure(Tag::Anonymous)?;
                    w.unsigned(Tag::Context(0), u64::from(p.id))?;
                    w.unsigned(Tag::Context(1), u64::from(p.days.bits()))?;
                    write_ids(w, Tag::Context(2), p.entries)?;
                    w.end_container()
                })
            }),
            CALENDAR_PERIODS => write_optional(w, tag, tariff, |w, t| {
                write_list(w, tag, t.calendar_periods.iter(), |w, p| {
                    w.start_structure(Tag::Anonymous)?;
                    write_optional(w, Tag::Context(0), p.start, |w, s| {
                        w.unsigned(Tag::Context(0), u64::from(s))
                    })?;
                    write_ids(w, Tag::Context(1), p.patterns)?;
                    w.end_container()
                })
            }),
            INDIVIDUAL_DAYS => write_optional(w, tag, tariff, |w, t| {
                write_list(w, tag, t.individual_days.iter(), |w, d| {
                    write_day(w, Tag::Anonymous, d.date, d.kind, d.entries)
                })
            }),
            CURRENT_DAY => write_optional(w, tag, current(), |w, a| {
                write_day(w, tag, a.date, a.day_type(), a.day_entries())
            }),
            NEXT_DAY => {
                // The day after the current one, whatever entry it starts with.
                let following = self.clock.get().zip(tariff).and_then(|((utc, offset), t)| {
                    let (day, _) = local(utc, offset);
                    t.at(midnight(day.saturating_add(1), offset)?, offset)
                });
                write_optional(w, tag, following, |w, a| {
                    write_day(w, tag, a.date, a.day_type(), a.day_entries())
                })
            }
            CURRENT_DAY_ENTRY => write_optional(w, tag, current(), |w, a| a.entry.to_tlv(w, tag)),
            CURRENT_DAY_ENTRY_DATE => write_optional(w, tag, current(), |w, a| {
                w.unsigned(tag, u64::from(a.since))
            }),
            NEXT_DAY_ENTRY => write_optional(w, tag, next(), |w, (_, a)| a.entry.to_tlv(w, tag)),
            NEXT_DAY_ENTRY_DATE => {
                write_optional(w, tag, next(), |w, (t, _)| w.unsigned(tag, u64::from(t)))
            }
            TARIFF_COMPONENTS => write_list(
                w,
                tag,
                tariff.map_or(&[][..], |t| t.components).iter(),
                |w, c| c.to_tlv(w, Tag::Anonymous),
            ),
            TARIFF_PERIODS => write_list(
                w,
                tag,
                tariff.map_or(&[][..], |t| t.periods).iter(),
                |w, p| {
                    w.start_structure(Tag::Anonymous)?;
                    write_optional(w, Tag::Context(0), p.label, |w, l| {
                        w.utf8(Tag::Context(0), l)
                    })?;
                    write_ids(w, Tag::Context(1), p.entries)?;
                    write_ids(w, Tag::Context(2), p.components)?;
                    w.end_container()
                },
            ),
            CURRENT_TARIFF_COMPONENTS => {
                let components = current().into_iter().flat_map(Active::components);
                write_list(w, tag, components, |w, c| c.to_tlv(w, Tag::Anonymous))
            }
            NEXT_TARIFF_COMPONENTS => match (tariff, next()) {
                (None, _) => w.null(tag),
                (Some(_), next) => {
                    let components = next.into_iter().flat_map(|(_, a)| a.components());
                    write_list(w, tag, components, |w, c| c.to_tlv(w, Tag::Anonymous))
                }
            },
            DEFAULT_RANDOMIZATION_OFFSET => {
                let r = tariff.and_then(|t| t.randomization);
                write_optional(w, tag, r, |w, r| w.signed(tag, i64::from(r.offset)))
            }
            DEFAULT_RANDOMIZATION_TYPE => {
                let r = tariff.and_then(|t| t.randomization);
                write_optional(w, tag, r, |w, r| w.unsigned(tag, u64::from(r.kind.value())))
            }
            _ => return None,
        })
    }
}

impl ClusterHandler for CommodityTariff<'_> {
    fn turn(&self, turn: &mut crate::im::Turn<'_>) {
        self.follow.turn(turn, |utc| {
            self.tick(utc, self.offset.get()?);
            self.wake_at()
        });
        if self.unreported.replace(false) {
            turn.changed(ID);
        }
    }

    fn next_turn(&self) -> Option<Instant> {
        if self.unreported.get() {
            return Some(Instant::ZERO);
        }
        self.follow
            .next(self.reported.get().is_none() && self.offset.get().is_some())
    }

    fn read(
        &self,
        resolved: &Resolved<'_>,
        _ctx: &InteractionContext<'_>,
        w: &mut TlvWriter<'_>,
        tag: Tag,
    ) -> Result<(), Status> {
        self.read_value(resolved.attribute, w, tag)
            .ok_or(Status::UnsupportedAttribute)?
            .map_err(|_| Status::ResourceExhausted)
    }

    fn invoke(
        &self,
        resolved: &ResolvedCommand<'_>,
        fields: Option<&[u8]>,
        _ctx: &InteractionContext<'_>,
        w: &mut TlvWriter<'_>,
        tag: Tag,
    ) -> Result<Option<CommandId>, StatusIb> {
        let fields = fields.ok_or(StatusIb::from(Status::InvalidCommand))?;
        let full =
            |r: crate::error::Result<()>| r.map_err(|_| StatusIb::from(Status::ResourceExhausted));
        let not_found = || StatusIb::from(Status::NotFound);
        let tariff = self.tariff.get().ok_or_else(not_found)?;
        match resolved.command.id {
            GET_TARIFF_COMPONENT => {
                let request: spec_tariff::GetTariffComponentFields = super::decode_fields(fields)?;
                let id = request.tariff_component_id;
                let component = tariff.component(id).ok_or_else(not_found)?;
                let period = tariff.periods.iter().find(|p| p.components.contains(&id));
                full((|| {
                    w.start_structure(tag)?;
                    write_optional(w, Tag::Context(0), period.and_then(|p| p.label), |w, l| {
                        w.utf8(Tag::Context(0), l)
                    })?;
                    write_ids(w, Tag::Context(1), period.map_or(&[][..], |p| p.entries))?;
                    component.to_tlv(w, Tag::Context(2))?;
                    w.end_container()
                })())?;
                Ok(Some(GET_TARIFF_COMPONENT_RESPONSE))
            }
            GET_DAY_ENTRY => {
                let request: spec_tariff::GetDayEntryFields = super::decode_fields(fields)?;
                let entry = tariff
                    .day_entry(request.day_entry_id)
                    .ok_or_else(not_found)?;
                full((|| {
                    w.start_structure(tag)?;
                    entry.to_tlv(w, Tag::Context(0))?;
                    w.end_container()
                })())?;
                Ok(Some(GET_DAY_ENTRY_RESPONSE))
            }
            _ => Err(Status::UnsupportedCommand.into()),
        }
    }
}

/// So a tuple of clusters can dispatch to it by id.
impl Cluster for CommodityTariff<'_> {
    const ID: ClusterId = ID;
}
