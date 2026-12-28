//! Energy EVSE, cluster `0x0099` (Application Cluster §9.3).
//!
//! > Electric Vehicle Supply Equipment (EVSE) is equipment used to charge an Electric Vehicle
//! > (EV) or Plug-In Hybrid Electric Vehicle.
//!
//! A car is the largest controllable load in most houses, and almost the only one that does
//! not care *when* it runs so long as it is full by morning. That is what this cluster is for:
//! a client says how much current the EVSE may pass and until when, and the user says what the
//! car needs and by what time; something else decides the hours in between.
//!
//! # Enabled until a moment, not enabled
//!
//! §9.3.8.4: `ChargingEnabledUntil` is a timestamp, and "a value in the past or 0x0 indicates
//! that EVSE charging SHALL be disabled". So *every* enable has an end, and the ordinary
//! failure mode of a home energy manager — it crashes, or the Wi-Fi drops — leaves the car
//! charging until the window it was given runs out rather than for ever. §9.3.8.4 also makes
//! the attribute persistent, "for example a temporary power failure should not stop the
//! vehicle from being charged".
//!
//! The timestamps are `epoch-s`, in UTC. A monotonic clock cannot compare them, so
//! [`EvseHooks::utc`] is where they come from; an EVSE whose clock has not been set reports
//! `None` and this cluster then never expires a window on its own, because guessing would
//! either cut a charge short or run one past its end.
//!
//! # Charging and discharging are two axes, not three states
//!
//! §9.3.9.2.4 and §9.3.9.3.3 spell out a small state table: enabling charging from `Disabled`
//! gives `ChargingEnabled`, enabling it from `DischargingEnabled` gives `Enabled`, and each
//! window expiring drops back to whatever the other one still allows. A device that treated
//! `SupplyState` as a single mode would turn V2H off every time a charge window ended.
//!
//! # The EVSE may refuse, and says why with the state it is in
//!
//! §9.3.9.2.4: "If there is currently an error present on the EVSE, or Diagnostics are
//! currently active, then the command SHALL be ignored and a response with a status of FAILURE
//! SHALL be returned." Fault clearing is deliberately outside the network's reach — §9.3 notes
//! that some J1772 faults "may require clearing by an operator by, for example, pressing a
//! button on the equipment or breaker panel".

use core::cell::{Cell, RefCell};

use crate::clusters::generated::energy_evse as spec_evse;
use crate::dm::spec::{Conforming, Optional};
use crate::dm::{Resolved, ResolvedCommand};
use crate::im::{
    ClusterHandler, ClusterId, CommandId, InteractionContext, Status, StatusIb, Turn, WriteOp,
};
use crate::platform::Instant;
use crate::tlv::{ContainerKind, Nullable, Tag, TlvReader, TlvWriter, ToTlv};

use super::Cluster;

pub use spec_evse::attribute::{
    APPROXIMATE_EV_EFFICIENCY, BATTERY_CAPACITY, CHARGING_ENABLED_UNTIL, CIRCUIT_CAPACITY,
    DISCHARGING_ENABLED_UNTIL, FAULT_STATE, MAXIMUM_CHARGE_CURRENT, MAXIMUM_DISCHARGE_CURRENT,
    MINIMUM_CHARGE_CURRENT, NEXT_CHARGE_REQUIRED_ENERGY, NEXT_CHARGE_START_TIME,
    NEXT_CHARGE_TARGET_SO_C, NEXT_CHARGE_TARGET_TIME, RANDOMIZATION_DELAY_WINDOW, SESSION_DURATION,
    SESSION_ENERGY_CHARGED, SESSION_ENERGY_DISCHARGED, SESSION_ID, STATE, STATE_OF_CHARGE,
    SUPPLY_STATE, USER_MAXIMUM_CHARGE_CURRENT, VEHICLE_ID,
};
pub use spec_evse::command::{
    CLEAR_TARGETS, DISABLE, ENABLE_CHARGING, ENABLE_DISCHARGING, GET_TARGETS, GET_TARGETS_RESPONSE,
    SET_TARGETS, START_DIAGNOSTICS,
};
pub use spec_evse::event::{
    ENERGY_TRANSFER_STARTED, ENERGY_TRANSFER_STOPPED, EV_CONNECTED, EV_NOT_DETECTED, FAULT, RFID,
};
pub use spec_evse::{
    ChargingTargetScheduleStruct, ChargingTargetStruct, EnergyTransferStoppedReasonEnum,
    FaultStateEnum, ID, PICS, REVISION, StateEnum, SupplyStateEnum, TargetDayOfWeekBitmap, feature,
};

/// §9.3.9.5's constraint: "a list of up to 7 sets of daily charging targets".
pub const SCHEDULES_MAX: usize = 7;

/// §9.3.7.6's constraint on `TargetTimeMinutesPastMidnight`: "max 1439" — one minute short of
/// twenty-four hours, because 1440 is midnight the *next* day.
pub const MINUTES_MAX: u16 = 1439;

/// §9.3.8.11's limit on `RandomizationDelayWindow`: a day.
pub const RANDOMIZATION_MAX: u32 = 86_400;

/// The days of the week, in `TargetDayOfWeekBitmap`'s bit order (§9.3.7.1).
const DAYS: [TargetDayOfWeekBitmap; 7] = [
    TargetDayOfWeekBitmap::SUNDAY,
    TargetDayOfWeekBitmap::MONDAY,
    TargetDayOfWeekBitmap::TUESDAY,
    TargetDayOfWeekBitmap::WEDNESDAY,
    TargetDayOfWeekBitmap::THURSDAY,
    TargetDayOfWeekBitmap::FRIDAY,
    TargetDayOfWeekBitmap::SATURDAY,
];

/// What the EVSE hardware knows and decides.
pub trait EvseHooks {
    /// `State` (§9.3.8.1) — what the pilot signal says. `None` when it cannot be determined.
    fn state(&self) -> Option<StateEnum>;

    /// `FaultState` (§9.3.8.3).
    ///
    /// §9.3.8.3 ties this to `SupplyState`: "For all values of SupplyState other than
    /// DisabledError, the FaultState attribute SHALL be NoError" — so an EVSE that reports a
    /// fault here is also telling this cluster to refuse every enable.
    fn fault(&self) -> FaultStateEnum {
        FaultStateEnum::NoError
    }

    /// The current time as `epoch-s` in UTC, or `None` while the clock has not been set.
    ///
    /// Every enable window ends at a UTC time (§9.3.8.4). With no clock a window cannot be seen
    /// to end, so it stays open until a client closes it: an EVSE with no time source at all
    /// has to say so here, knowingly.
    fn utc(&self) -> Option<u32>;

    /// `CircuitCapacity` (§9.3.8.6), in mA — what the supply circuit can carry.
    fn circuit_capacity(&self) -> i64;

    /// `CableAssemblyCurrentLimit` (§9.3.8.8), in mA — what the cable that is plugged in can
    /// carry, when the EVSE can tell.
    fn cable_limit(&self) -> Option<i64> {
        None
    }

    /// `SessionID` (§9.3.8.20.1) — increments once per plug-in.
    fn session_id(&self) -> Option<u32>;

    /// `SessionDuration` (§9.3.8.20.2), in seconds.
    fn session_duration(&self) -> Option<u32>;

    /// `SessionEnergyCharged` (§9.3.8.20.3), in mWh.
    fn session_energy_charged(&self) -> Option<i64>;

    /// `SessionEnergyDischarged` — the `V2X` feature's counterpart.
    fn session_energy_discharged(&self) -> Option<i64> {
        None
    }

    /// `StateOfCharge` (`SOC` feature) — what the vehicle reports, if it reports anything.
    fn state_of_charge(&self) -> Option<u8> {
        None
    }

    /// `BatteryCapacity` (`SOC` feature), in mWh.
    fn battery_capacity(&self) -> Option<i64> {
        None
    }

    /// `VehicleID` (`PNC` feature) — the identity a Plug-and-Charge session established.
    fn vehicle_id(&self) -> Option<&str> {
        None
    }

    /// `NextChargeStartTime`, `NextChargeTargetTime`, `NextChargeRequiredEnergy` and
    /// `NextChargeTargetSoC` (§9.3.8.12–§9.3.8.15), the `CHARGING_PREFERENCES` feature's
    /// answer to "when will you next charge, and to what".
    ///
    /// §9.3.9.5.2 puts the computation firmly on the EVSE: "The EVSE SHALL be responsible for
    /// updating the NextChargeEndTime, NextChargeRequiredEnergy and/or NextChargeTargetSoC
    /// attributes as it runs through its internal schedule."
    fn next_charge(&self) -> NextCharge {
        NextCharge::default()
    }

    /// Makes the equipment do what `supply` says, and nothing more.
    ///
    /// Called whenever the answer changes: a command, a window that ran out, a limit that moved,
    /// a fault, a restart. The currents already respect every limit §9.3.8.8 lists, so they can
    /// go straight to the pilot signal. `false` refuses, which a client sees as `FAILURE`; a
    /// refusal of something no client asked for is tried again.
    fn apply(&self, supply: &Supply) -> bool;

    /// §9.3.9.4: run self-diagnostics. `false` is `FAILURE`.
    ///
    /// "The diagnostics are at the discretion of the manufacturer and usually include internal
    /// checks. Upon completion of the diagnostics, the EVSE SHALL restore SupplyState to the
    /// Disabled state" — so the EVSE calls [`EnergyEvse::diagnostics_complete`] when it is
    /// done, and nothing here guesses how long that takes.
    fn start_diagnostics(&self) -> bool {
        false
    }

    /// Something [`EnergyEvse::saved`] returns changed: store it, and plan the next charge again
    /// if the targets are part of the plan.
    ///
    /// §9.3.9.5.2 leaves the planning to the product: "the EVSE may not be able to compute the
    /// schedules by itself, or may rely upon an EMS or other optimizer to do this."
    fn settings_changed(&self) {}
}

/// The four `CHARGING_PREFERENCES` attributes the EVSE computes (§9.3.8.12–§9.3.8.15).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NextCharge {
    /// `NextChargeStartTime` — `epoch-s`, or `None` for "no charge planned".
    pub start_time: Option<u32>,
    /// `NextChargeTargetTime` — `epoch-s`.
    pub target_time: Option<u32>,
    /// `NextChargeRequiredEnergy` — mWh.
    pub required_energy: Option<i64>,
    /// `NextChargeTargetSoC` — percent.
    pub target_soc: Option<u8>,
}

/// What the equipment is allowed to do right now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Supply {
    /// `SupplyState` (§9.3.8.2).
    pub state: SupplyStateEnum,
    /// The currents to offer the vehicle, or `None` when it may not charge.
    pub charge: Option<ChargeLimits>,
    /// The most to accept from the vehicle, in mA, or `None` when it may not discharge.
    pub discharge: Option<i64>,
}

/// The currents an EVSE offers a vehicle, in mA.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChargeLimits {
    /// `MinimumChargeCurrent` (§9.3.8.7), the trickle current.
    pub minimum: i64,
    /// `MaximumChargeCurrent` (§9.3.8.8), after every limit.
    pub maximum: i64,
}

/// Everything §9.3 requires to survive a restart. [`EnergyEvse::saved`] returns it and
/// [`EnergyEvse::restore`] takes it back.
#[derive(Debug, Clone, PartialEq)]
pub struct Saved<const T: usize> {
    /// `ChargingEnabledUntil` (§9.3.8.4): `None` is "always", `Some(0)` is "not".
    pub charging_enabled_until: Option<u32>,
    /// `DischargingEnabledUntil` (§9.3.8.5).
    pub discharging_enabled_until: Option<u32>,
    /// `MinimumChargeCurrent`, in mA.
    pub minimum_charge_current: i64,
    /// The last `EnableCharging`'s `MaximumChargeCurrent`, in mA, before any other limit.
    pub maximum_charge_current: i64,
    /// The last `EnableDischarging`'s `MaximumDischargeCurrent`, in mA.
    pub maximum_discharge_current: i64,
    /// `UserMaximumChargeCurrent` (§9.3.8.10), in mA. `None` until somebody sets it, and then the
    /// attribute reads as `CircuitCapacity`.
    pub user_maximum_charge_current: Option<i64>,
    /// `RandomizationDelayWindow` (§9.3.8.11), in seconds.
    ///
    /// A fleet of EVSEs that all started on the stroke of a cheap-rate boundary would be a step
    /// change on the local transformer; this is the window each spreads itself over.
    pub randomization_delay_window: u32,
    /// `ApproximateEVEfficiency` (§9.3.8.16), in km per kWh times 1000.
    pub approximate_ev_efficiency: Option<u16>,
    /// The charging targets, Sunday first (§9.3.9.5).
    pub targets: [DayTargets<T>; 7],
}

impl<const T: usize> Default for Saved<T> {
    /// A new EVSE: nothing enabled, no targets, the specification's 600 s randomisation.
    fn default() -> Self {
        Self {
            charging_enabled_until: Some(0),
            discharging_enabled_until: Some(0),
            minimum_charge_current: 0,
            maximum_charge_current: 0,
            maximum_discharge_current: 0,
            user_maximum_charge_current: None,
            randomization_delay_window: 600,
            approximate_ev_efficiency: None,
            targets: core::array::from_fn(|_| heapless::Vec::new()),
        }
    }
}

/// What the last turn saw of the equipment, to tell a change from a state.
#[derive(Debug, Clone, Copy)]
struct Seen {
    state: Option<StateEnum>,
    fault: FaultStateEnum,
    session: Session,
    /// The session's energies when the running transfer began.
    from: (i64, i64),
}

/// The session attributes at one moment (§9.3.8.20).
#[derive(Debug, Clone, Copy)]
struct Session {
    id: Option<u32>,
    duration: u32,
    charged: i64,
    discharged: i64,
}

/// One day's charging targets.
pub type DayTargets<const T: usize> = heapless::Vec<ChargingTargetStruct, T>;

/// Energy EVSE over one piece of supply equipment.
///
/// `T` is how many charging targets *one day* may hold. §9.3.9.5.2's resource rule is about
/// the total the device supports, and a per-day bound is the shape that makes "replace
/// Saturday and leave every other day alone" a local edit.
#[derive(Debug)]
pub struct EnergyEvse<'a, H: EvseHooks, const T: usize = 10> {
    hooks: &'a H,
    feature_map: u32,
    saved: RefCell<Saved<T>>,
    diagnosing: Cell<bool>,
    /// What the equipment was last told, or `None` if it has to be told again.
    applied: Cell<Option<Supply>>,
    seen: Cell<Option<Seen>>,
    /// An RFID card read and not yet reported.
    card: RefCell<heapless::Vec<u8, 10>>,
}

impl<'a, H: EvseHooks, const T: usize> EnergyEvse<'a, H, T> {
    /// A cluster over `hooks`, starting `Disabled`.
    ///
    /// §9.3.8.2's starting point is the safe one: an EVSE that came up enabled would start
    /// passing current after a power cut without anybody asking it to.
    #[must_use]
    pub fn new(hooks: &'a H, feature_map: u32) -> Self {
        Self {
            hooks,
            feature_map,
            saved: RefCell::new(Saved::default()),
            diagnosing: Cell::new(false),
            applied: Cell::new(None),
            seen: Cell::new(None),
            card: RefCell::new(heapless::Vec::new()),
        }
    }

    /// The descriptor for an instance, derived from the specification's tables.
    pub fn conforming(
        feature_map: u32,
        optional: &Optional<'_>,
    ) -> crate::error::Result<Conforming<23, 8, 1, 6>> {
        Conforming::new(&spec_evse::CLUSTER, feature_map, optional)
    }

    /// Everything §9.3 leaves to the product.
    pub const WITH_ALL_OPTIONAL: Optional<'static> = Optional {
        attributes: &[
            USER_MAXIMUM_CHARGE_CURRENT,
            RANDOMIZATION_DELAY_WINDOW,
            APPROXIMATE_EV_EFFICIENCY,
        ],
        commands: &[START_DIAGNOSTICS],
        events: &[],
    };

    /// Puts back what a restart interrupted, and tells the equipment.
    ///
    /// §9.3.8.4: "This attribute SHALL be persisted, for example a temporary power failure should
    /// not stop the vehicle from being charged."
    pub fn restore(&self, saved: Saved<T>) {
        *self.saved.borrow_mut() = saved;
        self.settle();
    }

    /// What the product must store to survive a restart.
    #[must_use]
    pub fn saved(&self) -> Saved<T> {
        self.saved.borrow().clone()
    }

    /// What the equipment may do right now, from the windows, the limits and its own condition.
    #[must_use]
    pub fn supply(&self) -> Supply {
        let off = |state| Supply {
            state,
            charge: None,
            discharge: None,
        };
        // §9.3.8.3: a fault outranks everything a client asked for.
        if self.hooks.fault() != FaultStateEnum::NoError {
            return off(SupplyStateEnum::DisabledError);
        }
        if self.diagnosing.get() {
            return off(SupplyStateEnum::DisabledDiagnostics);
        }
        let saved = self.saved.borrow();
        let charge = self
            .window_open(saved.charging_enabled_until)
            .then(|| self.charge_limits(&saved));
        let discharge = (self.has(feature::V2_X)
            && self.window_open(saved.discharging_enabled_until))
        .then(|| self.limited(saved.maximum_discharge_current));
        Supply {
            state: match (charge.is_some(), discharge.is_some()) {
                (true, true) => SupplyStateEnum::Enabled,
                (true, false) => SupplyStateEnum::ChargingEnabled,
                (false, true) => SupplyStateEnum::DischargingEnabled,
                (false, false) => SupplyStateEnum::Disabled,
            },
            charge,
            discharge,
        }
    }

    /// `SupplyState` (§9.3.8.2).
    #[must_use]
    pub fn supply_state(&self) -> SupplyStateEnum {
        self.supply().state
    }

    /// The least of the installer's limit, the cable's, and `current`.
    fn limited(&self, current: i64) -> i64 {
        let circuit = self.hooks.circuit_capacity().min(current);
        self.hooks.cable_limit().map_or(circuit, |c| c.min(circuit))
    }

    /// §9.3.8.8: "This attribute value SHALL be the minimum of" four limits.
    fn charge_limits(&self, saved: &Saved<T>) -> ChargeLimits {
        let maximum = self.limited(saved.maximum_charge_current);
        let maximum = saved
            .user_maximum_charge_current
            .map_or(maximum, |user| user.min(maximum));
        ChargeLimits {
            minimum: saved.minimum_charge_current.min(maximum),
            maximum,
        }
    }

    /// `UserMaximumChargeCurrent`, whose "default value SHOULD be initialized to the same as the
    /// CircuitCapacity attribute" (§9.3.8.10).
    fn user_maximum(&self) -> i64 {
        self.saved
            .borrow()
            .user_maximum_charge_current
            .unwrap_or_else(|| self.hooks.circuit_capacity())
    }

    /// Tells the equipment what it may do, if that changed. Whether it agreed.
    fn settle(&self) -> bool {
        let supply = self.supply();
        if self.applied.get() == Some(supply) {
            return true;
        }
        let agreed = self.hooks.apply(&supply);
        self.applied.set(agreed.then_some(supply));
        agreed
    }

    /// Changes the stored settings and applies them, or puts everything back and fails.
    fn change(&self, edit: impl FnOnce(&mut Saved<T>)) -> Result<(), Status> {
        let before = self.saved();
        edit(&mut self.saved.borrow_mut());
        if !self.settle() {
            *self.saved.borrow_mut() = before;
            return Err(Status::Failure);
        }
        self.hooks.settings_changed();
        Ok(())
    }

    /// Whether current is flowing either way right now.
    #[must_use]
    pub fn transferring(&self) -> bool {
        Self::flowing(self.hooks.state())
    }

    const fn flowing(state: Option<StateEnum>) -> bool {
        matches!(
            state,
            Some(StateEnum::PluggedInCharging | StateEnum::PluggedInDischarging)
        )
    }

    /// The charging targets stored for one day (§9.3.9.5).
    #[must_use]
    pub fn targets_for(
        &self,
        day: TargetDayOfWeekBitmap,
    ) -> heapless::Vec<ChargingTargetStruct, T> {
        let index = DAYS.iter().position(|d| *d == day);
        match index.and_then(|index| self.saved.borrow().targets.get(index).cloned()) {
            Some(targets) => targets,
            None => heapless::Vec::new(),
        }
    }

    /// §9.3.9.4: the EVSE finished its self-diagnostics.
    ///
    /// > Upon completion of the diagnostics, the EVSE SHALL restore SupplyState to the Disabled
    /// > state.
    pub fn diagnostics_complete(&self) {
        if self.diagnosing.replace(false) {
            self.settle();
        }
    }

    /// An RFID card was presented (§9.3.10.6). A second one before the first was reported
    /// replaces it; one longer than ten octets is not an ISO 14443A UID and is ignored.
    pub fn card_read(&self, uid: &[u8]) {
        if let Ok(uid) = heapless::Vec::from_slice(uid) {
            *self.card.borrow_mut() = uid;
        }
    }

    fn session(&self) -> Session {
        Session {
            id: self.hooks.session_id(),
            duration: self.hooks.session_duration().unwrap_or(0),
            charged: self.hooks.session_energy_charged().unwrap_or(0),
            discharged: self.hooks.session_energy_discharged().unwrap_or(0),
        }
    }

    /// Raises §9.3.10's events for what changed since the last turn. The first turn only learns
    /// the state: a car that was charging when the EVSE restarted did not just start.
    fn observe(&self, turn: &mut Turn<'_>) {
        let now = Seen {
            state: self.hooks.state(),
            fault: self.hooks.fault(),
            session: self.session(),
            from: (0, 0),
        };
        let from = (now.session.charged, now.session.discharged);
        let Some(was) = self.seen.replace(Some(Seen { from, ..now })) else {
            return;
        };
        let v2x = self.has(feature::V2_X);
        let old = was.session.id.or(now.session.id).unwrap_or(0);
        let old_state = was.state.unwrap_or(StateEnum::NotPluggedIn);
        if now.fault != was.fault {
            turn.raise(&spec_evse::FaultEvent {
                session_id: Nullable(was.session.id),
                state: old_state,
                fault_state_previous_state: was.fault,
                fault_state_current_state: now.fault,
            });
        }
        let switched = now.state != was.state;
        if Self::flowing(was.state) && switched {
            let supply = self.supply();
            let closed = match was.state {
                Some(StateEnum::PluggedInCharging) => supply.charge.is_none(),
                _ => supply.discharge.is_none(),
            };
            // The meter keeps the last session's totals after an unplug, unless a new session
            // has already begun; then the last reading of the old one is the best there is.
            let end = if now.session.id == was.session.id {
                now.session
            } else {
                was.session
            };
            turn.raise(&spec_evse::EnergyTransferStoppedEvent {
                session_id: old,
                state: old_state,
                reason: if closed {
                    EnergyTransferStoppedReasonEnum::EVSEStopped
                } else {
                    EnergyTransferStoppedReasonEnum::EVStopped
                },
                energy_transferred: end.charged.saturating_sub(was.from.0).max(0),
                energy_discharged: v2x.then(|| end.discharged.saturating_sub(was.from.1).max(0)),
            });
        }
        let plugged = |state| !matches!(state, None | Some(StateEnum::NotPluggedIn));
        if plugged(was.state) && now.state == Some(StateEnum::NotPluggedIn) {
            turn.raise(&spec_evse::EVNotDetectedEvent {
                session_id: old,
                state: old_state,
                session_duration: now.session.duration.max(was.session.duration),
                session_energy_charged: now.session.charged.max(was.session.charged),
                session_energy_discharged: v2x
                    .then(|| now.session.discharged.max(was.session.discharged)),
            });
        }
        let session_id = now.session.id.unwrap_or(0);
        if was.state == Some(StateEnum::NotPluggedIn) && plugged(now.state) {
            turn.raise(&spec_evse::EVConnectedEvent { session_id });
        }
        if Self::flowing(now.state) {
            if switched {
                let supply = self.supply();
                turn.raise(&spec_evse::EnergyTransferStartedEvent {
                    session_id,
                    state: now.state.unwrap_or(StateEnum::PluggedInCharging),
                    maximum_current: supply.charge.map_or(0, |c| c.maximum),
                    maximum_discharge_current: v2x.then(|| supply.discharge.unwrap_or(0)),
                });
            } else {
                // Still the same transfer, so still counted from its start.
                self.seen.set(Some(Seen {
                    from: was.from,
                    ..now
                }));
            }
        }
    }

    /// Whether an `epoch-s` window is still open.
    ///
    /// `None` is null — §9.3.8.4's "always enabled". Zero, or a moment already past, is
    /// disabled. And when the EVSE has no clock, an open-ended reading is the only honest one:
    /// the window was opened by a client and nothing here can say it has closed.
    fn window_open(&self, until: Option<u32>) -> bool {
        match until {
            None => true,
            Some(0) => false,
            Some(until) => match self.hooks.utc() {
                Some(now) => until > now,
                None => true,
            },
        }
    }

    const fn has(&self, bit: u32) -> bool {
        self.feature_map & bit != 0
    }

    /// §9.3.9.2.4 and §9.3.9.3.3's shared precondition.
    fn refuses_commands(&self) -> bool {
        self.hooks.fault() != FaultStateEnum::NoError || self.diagnosing.get()
    }

    /// §9.3.9.5.2's validation and store.
    fn set_targets(
        &self,
        schedules: crate::tlv::TlvList<'_, ChargingTargetScheduleStruct<'_>>,
    ) -> Status {
        let mut seen = TargetDayOfWeekBitmap::empty();
        let mut staged: [Option<DayTargets<T>>; 7] = core::array::from_fn(|_| None);
        let mut count = 0usize;
        for schedule in schedules.iter() {
            let Ok(schedule) = schedule else {
                return Status::ConstraintError;
            };
            count = count.saturating_add(1);
            if count > SCHEDULES_MAX {
                // §9.3.9.5's constraint is "max 7", which is also exactly the number of days:
                // an eighth schedule could only repeat one.
                return Status::ConstraintError;
            }
            // "each day of the week is included in at most one of the ChargingTargetSchedule,
            // if they are not then the response SHALL be CONSTRAINT_ERROR" — two schedules
            // claiming Tuesday is a request with no single meaning.
            if schedule.day_of_week_for_sequence.intersects(seen) {
                return Status::ConstraintError;
            }
            seen |= schedule.day_of_week_for_sequence;

            let mut targets: DayTargets<T> = heapless::Vec::new();
            for target in schedule.charging_targets.iter() {
                let Ok(target) = target else {
                    return Status::ConstraintError;
                };
                // §9.3.7.6's constraints: "max 1439" minutes, a percent, and "min 0" energy.
                if target.target_time_minutes_past_midnight > MINUTES_MAX
                    || target.target_so_c.is_some_and(|soc| soc > 100)
                    || target.added_energy.is_some_and(|energy| energy < 0)
                {
                    return Status::ConstraintError;
                }
                // §9.3.7.6: at least one of the two, and §9.3.7.6.2: "if the EVSE does not
                // support the SOC feature then the TargetSoC field may only take the values null
                // or 100%". Accepting 80 would promise a level the EVSE cannot see.
                let soc_unseen = !self.has(feature::SO_C_REPORTING)
                    && target.target_so_c.is_some_and(|soc| soc != 100);
                if soc_unseen || (target.target_so_c.is_none() && target.added_energy.is_none()) {
                    return Status::ConstraintError;
                }
                if targets.push(target).is_err() {
                    // §9.3.9.5.2: "When a command is received that requires a total number of
                    // charging targets greater than the device supports, the status of the
                    // response SHALL be RESOURCE_EXHAUSTED."
                    return Status::ResourceExhausted;
                }
            }
            for (index, day) in DAYS.iter().enumerate() {
                if schedule.day_of_week_for_sequence.contains(*day)
                    && let Some(slot) = staged.get_mut(index)
                {
                    *slot = Some(targets.clone());
                }
            }
        }
        // Staged first, applied second: a schedule that fails validation half way through must
        // not leave the user with three days of the new plan and four of the old.
        let mut saved = self.saved.borrow_mut();
        for (index, staged) in staged.into_iter().enumerate() {
            if let (Some(staged), Some(slot)) = (staged, saved.targets.get_mut(index)) {
                *slot = staged;
            }
        }
        drop(saved);
        self.hooks.settings_changed();
        Status::Success
    }
}

impl<H: EvseHooks, const T: usize> ClusterHandler for EnergyEvse<'_, H, T> {
    /// Closes the windows that ran out, follows the limits that moved, and reports what the
    /// vehicle did. The equipment is watched, so nothing here needs the product to call.
    fn turn(&self, turn: &mut Turn<'_>) {
        self.settle();
        self.observe(turn);
        let card = core::mem::take(&mut *self.card.borrow_mut());
        if !card.is_empty() && self.has(feature::RFID) {
            turn.raise(&spec_evse::RFIDEvent { uid: &card });
        }
        turn.sample(ID);
    }

    fn next_turn(&self) -> Option<Instant> {
        (!self.card.borrow().is_empty()).then_some(Instant::ZERO)
    }

    #[allow(clippy::too_many_lines)]
    fn read(
        &self,
        resolved: &Resolved<'_>,
        _ctx: &InteractionContext<'_>,
        w: &mut TlvWriter<'_>,
        tag: Tag,
    ) -> Result<(), Status> {
        let full = |r: crate::error::Result<()>| r.map_err(|_| Status::ResourceExhausted);
        let epoch = |w: &mut TlvWriter<'_>, value: Option<u32>| match value {
            Some(value) => full(w.unsigned(tag, u64::from(value))),
            None => full(w.null(tag)),
        };
        let energy = |w: &mut TlvWriter<'_>, value: Option<i64>| match value {
            Some(value) => full(w.signed(tag, value)),
            None => full(w.null(tag)),
        };
        let next = self.hooks.next_charge();
        let saved = self.saved.borrow();
        match resolved.attribute {
            STATE => match self.hooks.state() {
                Some(state) => full(w.unsigned(tag, u64::from(state.value()))),
                None => full(w.null(tag)),
            },
            SUPPLY_STATE => full(w.unsigned(tag, u64::from(self.supply_state().value()))),
            FAULT_STATE => full(w.unsigned(tag, u64::from(self.hooks.fault().value()))),
            CHARGING_ENABLED_UNTIL => epoch(w, saved.charging_enabled_until),
            DISCHARGING_ENABLED_UNTIL => epoch(w, saved.discharging_enabled_until),
            CIRCUIT_CAPACITY => full(w.signed(tag, self.hooks.circuit_capacity())),
            MINIMUM_CHARGE_CURRENT => full(w.signed(tag, saved.minimum_charge_current)),
            MAXIMUM_CHARGE_CURRENT => full(w.signed(tag, self.charge_limits(&saved).maximum)),
            MAXIMUM_DISCHARGE_CURRENT => {
                full(w.signed(tag, self.limited(saved.maximum_discharge_current)))
            }
            USER_MAXIMUM_CHARGE_CURRENT => full(w.signed(tag, self.user_maximum())),
            RANDOMIZATION_DELAY_WINDOW => {
                full(w.unsigned(tag, u64::from(saved.randomization_delay_window)))
            }
            NEXT_CHARGE_START_TIME => epoch(w, next.start_time),
            NEXT_CHARGE_TARGET_TIME => epoch(w, next.target_time),
            NEXT_CHARGE_REQUIRED_ENERGY => energy(w, next.required_energy),
            NEXT_CHARGE_TARGET_SO_C => match next.target_soc {
                Some(soc) => full(w.unsigned(tag, u64::from(soc))),
                None => full(w.null(tag)),
            },
            APPROXIMATE_EV_EFFICIENCY => match saved.approximate_ev_efficiency {
                Some(value) => full(w.unsigned(tag, u64::from(value))),
                None => full(w.null(tag)),
            },
            STATE_OF_CHARGE => match self.hooks.state_of_charge() {
                Some(soc) => full(w.unsigned(tag, u64::from(soc))),
                None => full(w.null(tag)),
            },
            BATTERY_CAPACITY => energy(w, self.hooks.battery_capacity()),
            VEHICLE_ID => match self.hooks.vehicle_id() {
                Some(id) => full(w.utf8(tag, id)),
                None => full(w.null(tag)),
            },
            SESSION_ID => epoch(w, self.hooks.session_id()),
            SESSION_DURATION => epoch(w, self.hooks.session_duration()),
            SESSION_ENERGY_CHARGED => energy(w, self.hooks.session_energy_charged()),
            SESSION_ENERGY_DISCHARGED => energy(w, self.hooks.session_energy_discharged()),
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
        let mut reader = TlvReader::new_in(data, ContainerKind::Structure);
        let element = reader
            .next_element()
            .map_err(|_| Status::InvalidAction)?
            .ok_or(Status::InvalidAction)?;
        match resolved.attribute {
            USER_MAXIMUM_CHARGE_CURRENT => {
                let value = element.signed().map_err(|_| Status::ConstraintError)?;
                if !(0..=self.hooks.circuit_capacity()).contains(&value) {
                    return Err(Status::ConstraintError);
                }
                self.change(|saved| saved.user_maximum_charge_current = Some(value))
            }
            RANDOMIZATION_DELAY_WINDOW => {
                let value = element.unsigned().map_err(|_| Status::ConstraintError)?;
                let value = u32::try_from(value)
                    .ok()
                    .filter(|v| *v <= RANDOMIZATION_MAX)
                    .ok_or(Status::ConstraintError)?;
                self.change(|saved| saved.randomization_delay_window = value)
            }
            APPROXIMATE_EV_EFFICIENCY => {
                let value = if element.value.is_null() {
                    None
                } else {
                    let value = element.unsigned().map_err(|_| Status::ConstraintError)?;
                    Some(u16::try_from(value).map_err(|_| Status::ConstraintError)?)
                };
                self.change(|saved| saved.approximate_ev_efficiency = value)
            }
            _ => Err(Status::UnsupportedWrite),
        }
    }

    fn invoke(
        &self,
        resolved: &ResolvedCommand<'_>,
        fields: Option<&[u8]>,
        _ctx: &InteractionContext<'_>,
        w: &mut TlvWriter<'_>,
        tag: Tag,
    ) -> Result<Option<CommandId>, StatusIb> {
        let payload = || fields.ok_or(StatusIb::from(Status::InvalidCommand));
        match resolved.command.id {
            DISABLE => {
                // §9.3.9.1.1: "If the SupplyState attribute is already Disabled, a response
                // with status of SUCCESS SHALL be returned." Not an error — the client asked
                // for a state it is already in.
                // "the ChargingEnabledUntil and DischargingEnabledUntil attributes SHALL be set to
                // 0x0" — zero, not null, because null means *always* enabled.
                self.change(|saved| {
                    saved.charging_enabled_until = Some(0);
                    saved.discharging_enabled_until = Some(0);
                })?;
                Ok(None)
            }
            ENABLE_CHARGING => {
                let decoded: spec_evse::EnableChargingFields = super::decode_fields(payload()?)?;
                if self.refuses_commands() {
                    return Err(Status::Failure.into());
                }
                // §9.3.9.2's constraint on both currents is "min 0": an EVSE cannot pass a
                // negative current towards the vehicle, and a minimum above the maximum is a
                // window with nothing in it.
                if decoded.minimum_charge_current < 0
                    || decoded.maximum_charge_current < 0
                    || decoded.minimum_charge_current > decoded.maximum_charge_current
                {
                    return Err(Status::ConstraintError.into());
                }
                // §9.3.9.2.1: "A value in the past in this field SHALL disable the EVSE charging".
                self.change(|saved| {
                    saved.minimum_charge_current = decoded.minimum_charge_current;
                    saved.maximum_charge_current = decoded.maximum_charge_current;
                    saved.charging_enabled_until = decoded.charging_enabled_until.0;
                })?;
                Ok(None)
            }
            ENABLE_DISCHARGING => {
                let decoded: spec_evse::EnableDischargingFields = super::decode_fields(payload()?)?;
                if self.refuses_commands() {
                    return Err(Status::Failure.into());
                }
                if decoded.maximum_discharge_current < 0 {
                    return Err(Status::ConstraintError.into());
                }
                self.change(|saved| {
                    saved.maximum_discharge_current = decoded.maximum_discharge_current;
                    saved.discharging_enabled_until = decoded.discharging_enabled_until.0;
                })?;
                Ok(None)
            }
            START_DIAGNOSTICS => {
                // §9.3.9.4.1: "the EVSE SHALL enter a Diagnostics state only if the SupplyState
                // attribute is in the Disabled state" — running self-checks on a circuit that
                // is passing current to a car is not a thing to do.
                if self.supply_state() != SupplyStateEnum::Disabled
                    || !self.hooks.start_diagnostics()
                {
                    return Err(Status::Failure.into());
                }
                self.diagnosing.set(true);
                self.settle();
                Ok(None)
            }
            SET_TARGETS => {
                let decoded: spec_evse::SetTargetsFields<'_> = super::decode_fields(payload()?)?;
                match self.set_targets(decoded.charging_target_schedules) {
                    Status::Success => Ok(None),
                    other => Err(other.into()),
                }
            }
            GET_TARGETS => {
                // §9.3.9.7: one schedule per day that has targets. Days with none are omitted
                // rather than sent empty — an empty schedule is how `SetTargets` *clears* a
                // day, so echoing one back would read as an instruction.
                let full =
                    |r: crate::error::Result<()>| r.map_err(|_| StatusIb::from(Status::Failure));
                let saved = self.saved.borrow();
                full(w.start_structure(tag))?;
                full(w.start_array(Tag::Context(0)))?;
                for (index, day) in DAYS.iter().enumerate() {
                    let Some(day_targets) = saved.targets.get(index) else {
                        continue;
                    };
                    if day_targets.is_empty() {
                        continue;
                    }
                    full(w.start_structure(Tag::Anonymous))?;
                    full(w.unsigned(Tag::Context(0), u64::from(day.bits())))?;
                    full(w.start_array(Tag::Context(1)))?;
                    for target in day_targets {
                        full(target.to_tlv(w, Tag::Anonymous))?;
                    }
                    full(w.end_container())?;
                    full(w.end_container())?;
                }
                full(w.end_container())?;
                full(w.end_container())?;
                Ok(Some(GET_TARGETS_RESPONSE))
            }
            CLEAR_TARGETS => {
                for day in &mut self.saved.borrow_mut().targets {
                    day.clear();
                }
                self.hooks.settings_changed();
                Ok(None)
            }
            _ => Err(Status::UnsupportedCommand.into()),
        }
    }
}

/// So a tuple of clusters can dispatch to it by id.
impl<H: EvseHooks, const T: usize> Cluster for EnergyEvse<'_, H, T> {
    const ID: ClusterId = ID;
}
