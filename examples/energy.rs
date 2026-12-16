//! An energy manager's two questions: what is in this node, and what does power cost right now?
//!
//! Run it with `cargo run --example energy --features std`.
//!
//! The first half locates a home battery with a hybrid inverter's solar strings, and a car
//! charger, from nothing but the descriptor facts a controller reads from any node: device
//! types, parts and tags. It does not matter how those facts arrived. They could come over
//! this crate's own client, from a Matter server's JSON, or from a cache. The second half
//! publishes a time-of-use tariff and walks a day of it the way a device's main loop would:
//! sleep until `wake_at`, `tick`, read what changed.

// An example is a program, not a library: its inputs are the constants below, and `expect` on
// something this file just constructed is clearer than error plumbing that can never fire.
#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use matter_kit::clusters::commodity_tariff::{
    BlockModeEnum, CalendarPeriod, CommodityTariff, CurrencyStruct, DayEntryStruct, DayPattern,
    DayPatternDayOfWeekBitmap, Tariff, TariffComponentStruct, TariffInformationStruct,
    TariffPeriod, TariffPriceStruct, TariffPriceTypeEnum, TariffUnitEnum, feature,
};
use matter_kit::clusters::descriptor::SemanticTag;
use matter_kit::clusters::generated::{self, device_types as dt};
use matter_kit::energy::{self, EndpointFacts, Tag};
use matter_kit::tlv::Nullable;

fn tag(t: Tag) -> SemanticTag<'static> {
    SemanticTag {
        mfg_code: None,
        namespace_id: t.namespace,
        tag: t.tag,
        label: None,
    }
}

const fn entry(id: u32, start_time: u16) -> DayEntryStruct {
    DayEntryStruct {
        day_entry_id: id,
        start_time,
        duration: None,
        randomization_offset: None,
        randomization_type: None,
    }
}

const fn price(id: u32, cents: i64) -> TariffComponentStruct<'static> {
    TariffComponentStruct {
        tariff_component_id: id,
        price: Some(Nullable(Some(TariffPriceStruct {
            price_type: TariffPriceTypeEnum::Standard,
            price: Some(cents),
            price_level: None,
        }))),
        friendly_credit: None,
        auxiliary_load: None,
        peak_period: None,
        power_threshold: None,
        threshold: Nullable(None),
        label: None,
        predicted: None,
    }
}

/// Cheap at night, dear in the evening peak, every day of the week.
static TARIFF: Tariff<'static> = Tariff {
    info: TariffInformationStruct {
        tariff_label: Nullable(Some("Night & peak")),
        provider_name: Nullable(Some("Example Energy")),
        currency: Some(Nullable(Some(CurrencyStruct {
            currency: 978,
            decimal_points: 2,
        }))),
        block_mode: Nullable(Some(BlockModeEnum::NoBlock)),
    },
    unit: TariffUnitEnum::KWh,
    start_date: Some(0),
    day_entries: &[
        entry(1, 0),
        entry(2, 6 * 60),
        entry(3, 17 * 60),
        entry(4, 21 * 60),
    ],
    day_patterns: &[DayPattern {
        id: 1,
        days: DayPatternDayOfWeekBitmap::all(),
        entries: &[1, 2, 3, 4],
    }],
    calendar_periods: &[CalendarPeriod {
        start: Some(0),
        patterns: &[1],
    }],
    individual_days: &[],
    components: &[price(10, 18), price(11, 29), price(12, 41)],
    periods: &[
        TariffPeriod {
            label: Some("night"),
            entries: &[1, 4],
            components: &[10],
        },
        TariffPeriod {
            label: Some("day"),
            entries: &[2],
            components: &[11],
        },
        TariffPeriod {
            label: Some("peak"),
            entries: &[3],
            components: &[12],
        },
    ],
    randomization: None,
};

fn main() {
    // --- Locate ----------------------------------------------------------------------------
    let (storage, solar, source, sensor, dem, evse) = (
        [dt::BATTERY_STORAGE.entry()],
        [dt::SOLAR_POWER.entry()],
        [dt::POWER_SOURCE.entry()],
        [dt::ELECTRICAL_SENSOR.entry()],
        [dt::DEVICE_ENERGY_MANAGEMENT.entry()],
        [dt::ENERGY_EVSE.entry()],
    );
    let (grid, battery) = ([tag(Tag::GRID)], [tag(Tag::BATTERY)]);
    let pv = [tag(Tag {
        namespace: generated::namespaces::power_source::ID,
        tag: generated::namespaces::power_source::SOLAR,
    })];
    // The ServerLists, as a controller would read them.
    let power_source = [generated::power_source::ID];
    let meter = [
        generated::electrical_power_measurement::ID,
        generated::electrical_energy_measurement::ID,
    ];
    let flexible = [generated::device_energy_management::ID];
    let node = [
        // A full-family PartsList: 1 lists the solar inverter's own parts (9–11) as well as 8.
        EndpointFacts::new(1, &storage, &[]).with_parts(&[2, 3, 4, 5, 6, 8, 9, 10, 11]),
        EndpointFacts::new(2, &source, &power_source).with_tags(&grid),
        EndpointFacts::new(3, &source, &power_source).with_tags(&battery),
        EndpointFacts::new(4, &sensor, &meter).with_tags(&grid),
        EndpointFacts::new(5, &sensor, &meter).with_tags(&battery),
        EndpointFacts::new(6, &dem, &flexible),
        EndpointFacts::new(8, &solar, &[]).with_parts(&[9, 10, 11]),
        EndpointFacts::new(9, &source, &power_source).with_tags(&pv),
        EndpointFacts::new(10, &sensor, &meter),
        EndpointFacts::new(11, &dem, &flexible),
        // A charger whose installer forgot its Power Source.
        EndpointFacts::new(20, &evse, &[]).with_parts(&[21, 22]),
        EndpointFacts::new(21, &sensor, &meter),
        EndpointFacts::new(22, &dem, &flexible),
    ];
    for device in energy::devices(&node) {
        println!(
            "{:?} on endpoint {}: grid sensor {:?}, battery sensor {:?}, state of charge on {:?}, flexibility on {:?}",
            device.kind(),
            device.endpoint(),
            device.grid_sensor(),
            device.battery_sensor(),
            device.battery_source(),
            device.energy_management(),
        );
    }
    energy::validate(&node, |defect| println!("  defect: {defect}"));
    println!();

    // --- Publish ---------------------------------------------------------------------------
    let server = CommodityTariff::new(feature::PRICING);
    server
        .load(&TARIFF)
        .expect("the tariff keeps §9.12's rules");
    let offset: i32 = 3600; // the meter is in CET
    let midnight: u32 = 9_132 * 86_400 - 3600; // 2025-01-01 00:00 local, in Matter epoch-s
    let mut now = midnight;
    while now < midnight + 86_400 {
        server.tick(now, offset);
        let active = server.current().expect("the calendar covers every minute");
        let cents: Vec<_> = active
            .components()
            .filter_map(|c| c.price.and_then(|p| p.0).and_then(|p| p.price))
            .collect();
        let local = (now - midnight) / 60;
        println!(
            "{:02}:{:02}  {:<5}  {cents:?} ct/kWh",
            local / 60,
            local % 60,
            active.period.and_then(|p| p.label).unwrap_or("?"),
        );
        now = server.wake_at().expect("another entry always follows");
    }
}
