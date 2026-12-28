//! Power Source (`0x002F`, Core §11.7) — where a node's power comes from, and how a battery is
//! doing.
//!
//! What never changes about the source is an [`Info`]; what does is read from the product through
//! [`PowerSourceHooks`], as a [`Wired`] or [`Battery`] reading. A fault that appears or clears
//! raises its change event, and `BatPercentRemaining` and the two times are reported at most
//! every ten seconds, as §11.7.7.13 asks.
//!
//! ```
//! use matter_kit::clusters::power_source::{self as ps, Info, PowerSource, PowerSourceHooks, Wired};
//!
//! struct Mains;
//! impl PowerSourceHooks for Mains {
//!     fn wired(&self) -> Wired<'_> {
//!         Wired { voltage_mv: Some(230_000), ..Wired::default() }
//!     }
//! }
//!
//! let info = Info::wired("Grid", ps::WiredCurrentTypeEnum::AC);
//! let cluster = PowerSource::new(&info, &Mains);
//! let descriptor = ps::conforming(ps::feature::WIRED, &ps::WIRED_READINGS)?;
//! # let _ = (cluster, descriptor);
//! # Ok::<(), matter_kit::Error>(())
//! ```

use core::cell::RefCell;

use crate::clusters::generated::power_source as spec;
use crate::dm::spec::{Conforming, Optional};
use crate::dm::{EventPriority, Resolved, ResolvedCommand};
use crate::im::{
    ClusterHandler, ClusterId, CommandId, EndpointId, EventId, InteractionContext, Status, StatusIb,
};
use crate::tlv::{Tag, TlvWriter, ToTlv};

use super::Cluster;

pub use spec::attribute::*;
pub use spec::event::{BAT_CHARGE_FAULT_CHANGE, BAT_FAULT_CHANGE, WIRED_FAULT_CHANGE};
pub use spec::{
    BatApprovedChemistryEnum, BatChargeFaultEnum, BatChargeLevelEnum, BatChargeStateEnum,
    BatCommonDesignationEnum, BatFaultEnum, BatReplaceabilityEnum, ID, PICS, PowerSourceStatusEnum,
    REVISION, WiredCurrentTypeEnum, WiredFaultEnum, feature,
};

/// The optional attributes a wired source can fill from [`Wired`].
pub const WIRED_READINGS: Optional<'static> = Optional {
    attributes: &[
        WIRED_ASSESSED_INPUT_VOLTAGE,
        WIRED_ASSESSED_INPUT_FREQUENCY,
        WIRED_ASSESSED_CURRENT,
        WIRED_PRESENT,
        ACTIVE_WIRED_FAULTS,
    ],
    commands: &[],
    events: &[WIRED_FAULT_CHANGE],
};

/// The optional attributes a rechargeable battery can fill from [`Battery`]. Battery Storage
/// makes all of them but `BatPresent` mandatory (DL §14.4.6.2).
pub const RECHARGEABLE_READINGS: Optional<'static> = Optional {
    attributes: &[
        BAT_VOLTAGE,
        BAT_PERCENT_REMAINING,
        BAT_TIME_REMAINING,
        BAT_PRESENT,
        ACTIVE_BAT_FAULTS,
        BAT_CAPACITY,
        BAT_TIME_TO_FULL_CHARGE,
        BAT_CHARGING_CURRENT,
        ACTIVE_BAT_CHARGE_FAULTS,
    ],
    commands: &[],
    events: &[BAT_FAULT_CHANGE, BAT_CHARGE_FAULT_CHANGE],
};

/// The descriptor for an instance, derived from the specification's tables.
pub fn conforming(
    feature_map: u32,
    optional: &Optional<'_>,
) -> crate::error::Result<Conforming<32, 0, 0, 3>> {
    Conforming::new(&spec::CLUSTER, feature_map, optional)
}

/// What the label and the data sheet say about a source.
#[derive(Debug, Clone, Copy)]
pub struct Info<'a> {
    /// `Description` — "DC Power", "Primary Battery"; at most 60 octets.
    pub description: &'a str,
    /// `Order` — the source the node prefers has the lowest.
    pub order: u8,
    /// `EndpointList` — which endpoints it powers, this one among them; empty for the whole node.
    pub endpoints: &'a [EndpointId],
    /// `WiredCurrentType`.
    pub current_type: WiredCurrentTypeEnum,
    /// `WiredNominalVoltage`, in mV.
    pub nominal_voltage: u32,
    /// `WiredMaximumCurrent`, in mA.
    pub maximum_current: u32,
    /// `BatReplaceability`.
    pub replaceability: BatReplaceabilityEnum,
    /// `BatReplacementDescription` — what to buy.
    pub replacement: &'a str,
    /// `BatCommonDesignation`.
    pub designation: BatCommonDesignationEnum,
    /// `BatANSIDesignation`.
    pub ansi: &'a str,
    /// `BatIECDesignation`.
    pub iec: &'a str,
    /// `BatApprovedChemistry`.
    pub chemistry: BatApprovedChemistryEnum,
    /// `BatCapacity`, in mAh.
    pub capacity: u32,
    /// `BatQuantity`.
    pub quantity: u8,
}

impl<'a> Info<'a> {
    /// A source wired to the premises.
    #[must_use]
    pub const fn wired(description: &'a str, current_type: WiredCurrentTypeEnum) -> Self {
        Self {
            description,
            order: 0,
            endpoints: &[],
            current_type,
            nominal_voltage: 0,
            maximum_current: 0,
            replaceability: BatReplaceabilityEnum::Unspecified,
            replacement: "",
            designation: BatCommonDesignationEnum::Unspecified,
            ansi: "",
            iec: "",
            chemistry: BatApprovedChemistryEnum::Unspecified,
            capacity: 0,
            quantity: 0,
        }
    }

    /// A battery of `capacity` mAh.
    #[must_use]
    pub const fn battery(
        description: &'a str,
        replaceability: BatReplaceabilityEnum,
        capacity: u32,
    ) -> Self {
        Self {
            replaceability,
            capacity,
            ..Self::wired(description, WiredCurrentTypeEnum::DC)
        }
    }

    /// The same source powering only `endpoints`, which have to include its own (§11.7.7.32).
    #[must_use]
    pub const fn powering(mut self, endpoints: &'a [EndpointId]) -> Self {
        self.endpoints = endpoints;
        self
    }
}

/// How a wired source is doing. `None` is "unable to assess".
#[derive(Debug, Clone, Copy)]
pub struct Wired<'a> {
    /// `WiredAssessedInputVoltage`, in mV.
    pub voltage_mv: Option<u32>,
    /// `WiredAssessedInputFrequency`, in Hz.
    pub frequency_hz: Option<u16>,
    /// `WiredAssessedCurrent`, in mA.
    pub current_ma: Option<u32>,
    /// `WiredPresent`.
    pub present: bool,
    /// `ActiveWiredFaults`, each at most once; at most [`FAULTS_MAX`].
    pub faults: &'a [WiredFaultEnum],
}

impl Default for Wired<'_> {
    fn default() -> Self {
        Self {
            voltage_mv: None,
            frequency_hz: None,
            current_ma: None,
            present: true,
            faults: &[],
        }
    }
}

/// How a battery is doing. `None` is "unable to assess".
#[derive(Debug, Clone, Copy)]
pub struct Battery<'a> {
    /// `BatVoltage`, in mV.
    pub voltage_mv: Option<u32>,
    /// `BatPercentRemaining`, in *half* percent: 200 is full.
    pub half_percent: Option<u8>,
    /// `BatTimeRemaining`, in seconds.
    pub time_remaining_s: Option<u32>,
    /// `BatChargeLevel`.
    pub level: BatChargeLevelEnum,
    /// `BatReplacementNeeded`.
    pub replacement_needed: bool,
    /// `BatPresent`.
    pub present: bool,
    /// `ActiveBatFaults`, each at most once; at most [`FAULTS_MAX`].
    pub faults: &'a [BatFaultEnum],
    /// `BatChargeState`.
    pub charging: BatChargeStateEnum,
    /// `BatTimeToFullCharge`, in seconds.
    pub time_to_full_s: Option<u32>,
    /// `BatFunctionalWhileCharging`.
    pub functional_while_charging: bool,
    /// `BatChargingCurrent`, in mA.
    pub charging_current_ma: Option<u32>,
    /// `ActiveBatChargeFaults`, each at most once; at most [`CHARGE_FAULTS_MAX`].
    pub charge_faults: &'a [BatChargeFaultEnum],
}

impl Default for Battery<'_> {
    fn default() -> Self {
        Self {
            voltage_mv: None,
            half_percent: None,
            time_remaining_s: None,
            level: BatChargeLevelEnum::OK,
            replacement_needed: false,
            present: true,
            faults: &[],
            charging: BatChargeStateEnum::Unknown,
            time_to_full_s: None,
            functional_while_charging: true,
            charging_current_ma: None,
            charge_faults: &[],
        }
    }
}

/// What the product knows about its source right now.
pub trait PowerSourceHooks {
    /// `Status`.
    fn status(&self) -> PowerSourceStatusEnum {
        PowerSourceStatusEnum::Active
    }

    /// The readings of a source with the `WIRED` feature.
    fn wired(&self) -> Wired<'_> {
        Wired::default()
    }

    /// The readings of a source with the `BAT` feature.
    fn battery(&self) -> Battery<'_> {
        Battery::default()
    }
}

/// "max 8": how many wired or battery faults can be listed.
pub const FAULTS_MAX: usize = 8;
/// "max 16": how many charging faults can be listed.
pub const CHARGE_FAULTS_MAX: usize = 16;

/// The faults last reported.
#[derive(Debug, Default)]
struct Reported {
    wired: heapless::Vec<WiredFaultEnum, FAULTS_MAX>,
    battery: heapless::Vec<BatFaultEnum, FAULTS_MAX>,
    charge: heapless::Vec<BatChargeFaultEnum, CHARGE_FAULTS_MAX>,
}

/// The Power Source cluster.
#[derive(Debug)]
pub struct PowerSource<'a, H: PowerSourceHooks> {
    info: &'a Info<'a>,
    hooks: &'a H,
    reported: RefCell<Reported>,
}

impl<'a, H: PowerSourceHooks> PowerSource<'a, H> {
    /// The source `info` describes, as `hooks` reads it.
    #[must_use]
    pub const fn new(info: &'a Info<'a>, hooks: &'a H) -> Self {
        Self {
            info,
            hooks,
            reported: RefCell::new(Reported {
                wired: heapless::Vec::new(),
                battery: heapless::Vec::new(),
                charge: heapless::Vec::new(),
            }),
        }
    }
}

/// Raises `event` when the set of faults changed, and remembers it.
fn compare<T: Copy + PartialEq + ToTlv, const N: usize>(
    turn: &mut crate::im::Turn<'_>,
    event: EventId,
    current: &[T],
    previous: &mut heapless::Vec<T, N>,
) {
    let current = current.get(..N).unwrap_or(current);
    // A set: the same faults in another order are no change.
    if current.len() == previous.len() && current.iter().all(|f| previous.contains(f)) {
        return;
    }
    turn.raise_with(ID, event, EventPriority::Info, None, |w| {
        w.start_structure(Tag::Context(7))?;
        list(w, Tag::Context(0), current)?;
        list(w, Tag::Context(1), previous)?;
        w.end_container()
    });
    previous.clear();
    let _ = previous.extend_from_slice(current);
}

fn list<T: ToTlv>(w: &mut TlvWriter<'_>, tag: Tag, items: &[T]) -> crate::error::Result<()> {
    w.start_array(tag)?;
    for item in items {
        item.to_tlv(w, Tag::Anonymous)?;
    }
    w.end_container()
}

impl<H: PowerSourceHooks> ClusterHandler for PowerSource<'_, H> {
    fn turn(&self, turn: &mut crate::im::Turn<'_>) {
        turn.sample(ID);
        let mut reported = self.reported.borrow_mut();
        let Reported {
            wired,
            battery,
            charge,
        } = &mut *reported;
        compare(turn, WIRED_FAULT_CHANGE, self.hooks.wired().faults, wired);
        let now = self.hooks.battery();
        compare(turn, BAT_FAULT_CHANGE, now.faults, battery);
        compare(turn, BAT_CHARGE_FAULT_CHANGE, now.charge_faults, charge);
    }

    fn read(
        &self,
        resolved: &Resolved<'_>,
        _ctx: &InteractionContext<'_>,
        w: &mut TlvWriter<'_>,
        tag: Tag,
    ) -> Result<(), Status> {
        let info = self.info;
        let wired = || self.hooks.wired();
        let battery = || self.hooks.battery();
        let nullable = |w: &mut TlvWriter<'_>, value: Option<u32>| match value {
            Some(value) => w.unsigned(tag, u64::from(value)),
            None => w.null(tag),
        };
        match resolved.attribute {
            STATUS => self.hooks.status().to_tlv(w, tag),
            ORDER => w.unsigned(tag, u64::from(info.order)),
            DESCRIPTION => w.utf8(tag, info.description),
            WIRED_ASSESSED_INPUT_VOLTAGE => nullable(w, wired().voltage_mv),
            WIRED_ASSESSED_INPUT_FREQUENCY => nullable(w, wired().frequency_hz.map(u32::from)),
            WIRED_CURRENT_TYPE => info.current_type.to_tlv(w, tag),
            WIRED_ASSESSED_CURRENT => nullable(w, wired().current_ma),
            WIRED_NOMINAL_VOLTAGE => w.unsigned(tag, u64::from(info.nominal_voltage)),
            WIRED_MAXIMUM_CURRENT => w.unsigned(tag, u64::from(info.maximum_current)),
            WIRED_PRESENT => w.bool(tag, wired().present),
            ACTIVE_WIRED_FAULTS => list(w, tag, wired().faults),
            BAT_VOLTAGE => nullable(w, battery().voltage_mv),
            BAT_PERCENT_REMAINING => {
                nullable(w, battery().half_percent.map(|p| u32::from(p.min(200))))
            }
            BAT_TIME_REMAINING => nullable(w, battery().time_remaining_s),
            BAT_CHARGE_LEVEL => battery().level.to_tlv(w, tag),
            BAT_REPLACEMENT_NEEDED => w.bool(tag, battery().replacement_needed),
            BAT_REPLACEABILITY => info.replaceability.to_tlv(w, tag),
            BAT_PRESENT => w.bool(tag, battery().present),
            ACTIVE_BAT_FAULTS => list(w, tag, battery().faults),
            BAT_REPLACEMENT_DESCRIPTION => w.utf8(tag, info.replacement),
            BAT_COMMON_DESIGNATION => info.designation.to_tlv(w, tag),
            BAT_ANSI_DESIGNATION => w.utf8(tag, info.ansi),
            BAT_IEC_DESIGNATION => w.utf8(tag, info.iec),
            BAT_APPROVED_CHEMISTRY => info.chemistry.to_tlv(w, tag),
            BAT_CAPACITY => w.unsigned(tag, u64::from(info.capacity)),
            BAT_QUANTITY => w.unsigned(tag, u64::from(info.quantity)),
            BAT_CHARGE_STATE => battery().charging.to_tlv(w, tag),
            BAT_TIME_TO_FULL_CHARGE => nullable(w, battery().time_to_full_s),
            BAT_FUNCTIONAL_WHILE_CHARGING => w.bool(tag, battery().functional_while_charging),
            BAT_CHARGING_CURRENT => nullable(w, battery().charging_current_ma),
            ACTIVE_BAT_CHARGE_FAULTS => list(w, tag, battery().charge_faults),
            ENDPOINT_LIST => list(w, tag, info.endpoints),
            _ => return Err(Status::UnsupportedAttribute),
        }
        .map_err(|_| Status::ResourceExhausted)
    }

    fn invoke(
        &self,
        _resolved: &ResolvedCommand<'_>,
        _fields: Option<&[u8]>,
        _ctx: &InteractionContext<'_>,
        _w: &mut TlvWriter<'_>,
        _tag: Tag,
    ) -> Result<Option<CommandId>, StatusIb> {
        Err(Status::UnsupportedCommand.into())
    }
}

impl<H: PowerSourceHooks> Cluster for PowerSource<'_, H> {
    const ID: ClusterId = ID;
}
