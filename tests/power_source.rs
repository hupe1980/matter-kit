//! Power Source (Core §11.7) and the meters' events (App §2.12.7, §2.13.7).

#![cfg(feature = "std")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

mod common;

use core::cell::{Cell, RefCell};

use matter_kit::clusters::electrical_measurement::{
    ElectricalEnergyMeasurement, ElectricalPowerMeasurement, EnergyMeterHooks, PowerMeterHooks,
    energy, power,
};
use matter_kit::clusters::generated::electrical_energy_measurement::{
    CumulativeEnergyMeasuredEvent, PeriodicEnergyMeasuredEvent,
};
use matter_kit::clusters::generated::power_source::{
    BatChargeFaultChangeEvent, BatFaultChangeEvent, WiredFaultChangeEvent,
};
use matter_kit::clusters::power_source::{
    self as ps, BatChargeFaultEnum, BatChargeStateEnum, BatFaultEnum, BatReplaceabilityEnum,
    Battery, Info, PowerSource, PowerSourceHooks, Wired, WiredFaultEnum,
};
use matter_kit::dm::spec::Optional;
use matter_kit::dm::{ClusterDescriptor, Endpoint, Node};
use matter_kit::im::{ClusterHandler, InteractionContext};
use matter_kit::platform::{Duration, Instant};
use matter_kit::tlv::{Tag, TlvList, TlvReader, TlvWriter, Value};

fn at(seconds: u64) -> Instant {
    Instant::ZERO.saturating_add(Duration::from_secs(seconds))
}

/// Reads one attribute and hands its value to `check`.
fn read<T>(
    cluster: &impl ClusterHandler,
    descriptor: ClusterDescriptor<'_>,
    attribute: u32,
    check: impl FnOnce(&Value<'_>) -> T,
) -> T {
    let clusters = [descriptor];
    let endpoints = [Endpoint::new(1, &clusters)];
    let node = Node::new(&endpoints);
    let resolved = node.resolve(1, descriptor.id, attribute).unwrap();
    let mut buf = [0u8; 512];
    let mut w = TlvWriter::new(&mut buf);
    cluster
        .read(
            &resolved,
            &InteractionContext::default(),
            &mut w,
            Tag::Anonymous,
        )
        .unwrap_or_else(|status| panic!("attribute {attribute:#06x}: {status:?}"));
    let bytes = w.finish().unwrap();
    check(&TlvReader::new(bytes).next_element().unwrap().unwrap().value)
}

#[derive(Default)]
struct Pack {
    half_percent: Cell<Option<u8>>,
    wired: RefCell<Vec<WiredFaultEnum>>,
    faults: RefCell<Vec<BatFaultEnum>>,
    charge_faults: RefCell<Vec<BatChargeFaultEnum>>,
}

/// The faults have to outlive the borrow a hook returns.
fn leak<T: Copy>(items: &RefCell<Vec<T>>) -> &'static [T] {
    items.borrow().clone().leak()
}

impl PowerSourceHooks for Pack {
    fn wired(&self) -> Wired<'_> {
        Wired {
            voltage_mv: Some(230_000),
            faults: leak(&self.wired),
            ..Wired::default()
        }
    }

    fn battery(&self) -> Battery<'_> {
        Battery {
            half_percent: self.half_percent.get(),
            charging: BatChargeStateEnum::IsCharging,
            faults: leak(&self.faults),
            charge_faults: leak(&self.charge_faults),
            ..Battery::default()
        }
    }
}

const INFO: Info<'static> = Info::battery(
    "Home battery",
    BatReplaceabilityEnum::NotReplaceable,
    200_000,
)
.powering(&[1, 2]);

#[test]
fn every_attribute_a_feature_brings_has_an_answer() {
    let pack = Pack::default();
    let cluster = PowerSource::new(&INFO, &pack);
    // `WIRED` and `BAT` exclude each other.
    for (features, optional) in [
        (ps::feature::WIRED, ps::WIRED_READINGS),
        (
            ps::feature::BATTERY | ps::feature::RECHARGEABLE,
            ps::RECHARGEABLE_READINGS,
        ),
        (
            ps::feature::BATTERY | ps::feature::REPLACEABLE,
            Optional::NONE,
        ),
    ] {
        let descriptor = ps::conforming(features, &optional).unwrap();
        for attribute in descriptor.descriptor().attributes {
            read(&cluster, descriptor.descriptor(), attribute.id, |_| ());
        }
    }
}

#[test]
fn a_reading_nobody_has_is_null_and_a_percentage_stays_in_range() {
    let pack = Pack::default();
    let cluster = PowerSource::new(&INFO, &pack);
    let set = ps::conforming(
        ps::feature::BATTERY | ps::feature::RECHARGEABLE,
        &ps::RECHARGEABLE_READINGS,
    )
    .unwrap();
    let percent = |expected: Value<'static>| {
        read(&cluster, set.descriptor(), ps::BAT_PERCENT_REMAINING, |v| {
            assert_eq!(*v, expected);
        })
    };
    percent(Value::Null);
    pack.half_percent.set(Some(130));
    percent(Value::Unsigned(130));
    // §11.7.7.13: "ranging from 0 to 200".
    pack.half_percent.set(Some(255));
    percent(Value::Unsigned(200));
}

#[test]
fn a_fault_is_an_event_when_it_appears_and_when_it_clears() {
    let pack = Pack::default();
    let cluster = PowerSource::new(&INFO, &pack);
    assert!(common::events(&cluster, at(0)).is_empty(), "none at first");

    pack.faults
        .borrow_mut()
        .extend([BatFaultEnum::OverTemp, BatFaultEnum::UnderTemp]);
    let events = common::events(&cluster, at(1));
    assert_eq!(events.len(), 1);
    let change = events[0].get::<BatFaultChangeEvent<'_>>();
    assert_eq!(change.current.iter().count(), 2);
    assert_eq!(change.previous.iter().count(), 0);

    // The set is what counts: "The order of this list SHOULD have no significance."
    pack.faults.borrow_mut().reverse();
    assert!(common::events(&cluster, at(2)).is_empty());

    pack.faults.borrow_mut().clear();
    let events = common::events(&cluster, at(3));
    let change = events[0].get::<BatFaultChangeEvent<'_>>();
    assert_eq!(change.current.iter().count(), 0);
    assert_eq!(change.previous.iter().count(), 2);

    // Each kind of fault has its own event.
    pack.wired.borrow_mut().push(WiredFaultEnum::UnderVoltage);
    pack.charge_faults
        .borrow_mut()
        .push(BatChargeFaultEnum::ChargerOverVoltage);
    let events = common::events(&cluster, at(4));
    assert_eq!(events.len(), 2);
    assert!(
        events
            .iter()
            .any(common::Event::is::<WiredFaultChangeEvent<'_>>)
    );
    assert!(
        events
            .iter()
            .any(common::Event::is::<BatChargeFaultChangeEvent<'_>>)
    );
}

#[derive(Default)]
struct Meter {
    imported: Cell<Option<i64>>,
    window: Cell<Option<u32>>,
}

fn counted(energy_mwh: i64, end: u32) -> energy::EnergyMeasurementStruct {
    energy::EnergyMeasurementStruct {
        energy: energy_mwh,
        start_timestamp: None,
        end_timestamp: Some(end),
        start_systime: None,
        end_systime: None,
        apparent_energy: None,
        reactive_energy: None,
    }
}

impl EnergyMeterHooks for Meter {
    fn accuracy(&self) -> energy::MeasurementAccuracyStruct<'_> {
        energy::MeasurementAccuracyStruct {
            measurement_type: matter_kit::clusters::generated::electrical_energy_measurement::MeasurementTypeEnum::ElectricalEnergy,
            measured: true,
            min_measured_value: 0,
            max_measured_value: i64::MAX,
            accuracy_ranges: TlvList::from_members(&[]),
        }
    }

    fn cumulative_imported(&self) -> Option<energy::EnergyMeasurementStruct> {
        self.imported.get().map(|e| counted(e, 0))
    }

    fn periodic_imported(&self) -> Option<energy::EnergyMeasurementStruct> {
        self.window.get().map(|end| counted(5, end))
    }
}

/// §2.12.7.1: the event goes with the snapshot, and the attribute is that snapshot. A meter
/// that counts all the time does not raise an event all the time.
#[test]
fn a_total_and_its_event_are_one_snapshot() {
    let meter = Meter::default();
    let cluster =
        ElectricalEnergyMeasurement::new(&meter).with_snapshots_every(Duration::from_secs(30));
    assert!(
        common::events(&cluster, at(0)).is_empty(),
        "nothing counted"
    );

    meter.imported.set(Some(1_000));
    assert!(common::events(&cluster, at(29)).is_empty());
    let events = common::events(&cluster, at(30));
    assert_eq!(events.len(), 1);
    let measured = events[0].get::<CumulativeEnergyMeasuredEvent>();
    assert_eq!(measured.energy_imported.unwrap().energy, 1_000);
    assert_eq!(measured.energy_exported, None);

    // The meter has moved on; the attribute has not.
    meter.imported.set(Some(2_000));
    let descriptor = ElectricalEnergyMeasurement::<Meter>::conforming(
        energy::feature::IMPORTED_ENERGY | energy::feature::CUMULATIVE_ENERGY,
        &Optional::NONE,
    )
    .unwrap();
    let served = || {
        let clusters = [descriptor.descriptor()];
        let endpoints = [Endpoint::new(1, &clusters)];
        let node = Node::new(&endpoints);
        let resolved = node
            .resolve(1, energy::ID, energy::CUMULATIVE_ENERGY_IMPORTED)
            .unwrap();
        let mut buf = [0u8; 128];
        let mut w = TlvWriter::new(&mut buf);
        cluster
            .read(
                &resolved,
                &InteractionContext::default(),
                &mut w,
                Tag::Anonymous,
            )
            .unwrap();
        let mut reader = TlvReader::new(w.finish().unwrap());
        reader.next_element().unwrap().unwrap();
        let energy = reader.next_element().unwrap().unwrap();
        energy.signed().unwrap()
    };
    assert_eq!(served(), 1_000);
    assert_eq!(common::events(&cluster, at(60)).len(), 1);
    assert_eq!(served(), 2_000);
    assert!(common::events(&cluster, at(90)).is_empty(), "no change");
}

#[test]
fn a_period_that_ends_raises_its_event_once() {
    let meter = Meter::default();
    let cluster = ElectricalEnergyMeasurement::new(&meter);
    assert!(common::events(&cluster, at(0)).is_empty());
    for (now, end) in [(1, 100), (2, 200)] {
        meter.window.set(Some(end));
        let events = common::events(&cluster, at(now));
        assert_eq!(events.len(), 1);
        let measured = events[0].get::<PeriodicEnergyMeasuredEvent>();
        assert_eq!(measured.energy_imported.unwrap().end_timestamp, Some(end));
        assert!(common::events(&cluster, at(now)).is_empty(), "once");
    }
}

struct Extremes(RefCell<&'static [power::MeasurementRangeStruct]>);

impl PowerMeterHooks for Extremes {
    fn accuracy(&self) -> &[power::MeasurementAccuracyStruct<'_>] {
        &[]
    }
    fn active_power(&self) -> Option<i64> {
        None
    }
    fn ranges(&self) -> &[power::MeasurementRangeStruct] {
        *self.0.borrow()
    }
}

#[test]
fn the_ranges_of_a_finished_period_are_an_event() {
    let range = |end| {
        &*Box::leak(Box::new([power::MeasurementRangeStruct {
            measurement_type: power::MeasurementTypeEnum::ActivePower,
            min: -5,
            max: 5,
            start_timestamp: Some(0),
            end_timestamp: Some(end),
            min_timestamp: None,
            max_timestamp: None,
            start_systime: None,
            end_systime: None,
            min_systime: None,
            max_systime: None,
        }]))
    };
    let meter = Extremes(RefCell::new(&[]));
    let cluster = ElectricalPowerMeasurement::new(&meter);
    assert!(common::events(&cluster, at(0)).is_empty());
    *meter.0.borrow_mut() = range(60);
    let events = common::events(&cluster, at(60));
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].event, power::MEASUREMENT_PERIOD_RANGES);
    assert!(common::events(&cluster, at(61)).is_empty());
    *meter.0.borrow_mut() = range(120);
    assert_eq!(common::events(&cluster, at(120)).len(), 1);
}
