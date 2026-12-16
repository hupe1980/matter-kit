//! The tariff engine and the three tariff clusters against arbitrary input.
//!
//! A tariff reaches a device from a utility or a cloud service, and a controller resolves one it
//! read from a peer: on both ends the calendar is someone else's data. The input builds a small
//! tariff field by field, then drives the clusters' commands with the bytes left over.
//!
//! Four properties:
//!
//! 1. **Nothing panics**: not `Tariff::check`, not resolution at any instant and UTC offset,
//!    not a read of any attribute, not a command with any payload.
//! 2. **A tariff `check` accepts resolves to components it defines**: every component `at`
//!    returns is in `TariffComponents`, and `next` lies strictly after the instant asked about.
//! 3. **A refused tariff is never served**: `load` leaves the previous one in place.
//! 4. **Every read either fits or says `RESOURCE_EXHAUSTED`**, and what fits decodes.

#![no_main]

use libfuzzer_sys::fuzz_target;
use matter_kit::clusters::commodity_price::{self as cp, CommodityPrice, PricePeriod};
use matter_kit::clusters::commodity_tariff::{
    self as ct, CalendarPeriod, CommodityTariff, Day, DayEntryStruct, DayPattern,
    DayPatternDayOfWeekBitmap, DayTypeEnum, Tariff, TariffComponentStruct, TariffInformationStruct,
    TariffPeriod, TariffPriceStruct, TariffPriceTypeEnum, TariffUnitEnum,
};
use matter_kit::clusters::electrical_grid_conditions::ElectricalGridConditions;
use matter_kit::dm::spec::Optional;
use matter_kit::dm::{Endpoint, Node};
use matter_kit::im::{ClusterHandler, InteractionContext};
use matter_kit::tlv::{Nullable, Tag, TlvReader, TlvWriter};

struct Bytes<'a>(&'a [u8]);

impl<'a> Bytes<'a> {
    fn u8(&mut self) -> u8 {
        let (first, rest) = self.0.split_first().map_or((0, &[][..]), |(f, r)| (*f, r));
        self.0 = rest;
        first
    }
    fn u16(&mut self) -> u16 {
        u16::from_le_bytes([self.u8(), self.u8()])
    }
    fn u32(&mut self) -> u32 {
        u32::from_le_bytes([self.u8(), self.u8(), self.u8(), self.u8()])
    }
    fn ids(&mut self, max: u8) -> &'static [u32] {
        let n = usize::from(self.u8() % 5);
        let ids: Vec<u32> = (0..n).map(|_| u32::from(self.u8() % max)).collect();
        Box::leak(ids.into_boxed_slice())
    }
}

fn tariff(b: &mut Bytes<'_>) -> &'static Tariff<'static> {
    let entries: Vec<DayEntryStruct> = (0..b.u8() % 9)
        .map(|_| DayEntryStruct {
            day_entry_id: u32::from(b.u8() % 8),
            start_time: b.u16() % 1600,
            duration: (b.u8() & 1 == 1).then(|| b.u16() % 1600),
            randomization_offset: None,
            randomization_type: None,
        })
        .collect();
    let patterns: Vec<DayPattern<'static>> = (0..b.u8() % 5)
        .map(|_| DayPattern {
            id: u32::from(b.u8() % 4),
            days: DayPatternDayOfWeekBitmap::from_bits_truncate(b.u8()),
            entries: b.ids(8),
        })
        .collect();
    let base = b.u32() % 1_000_000_000;
    let calendar: Vec<CalendarPeriod<'static>> = (0..b.u8() % 3)
        .map(|_| CalendarPeriod {
            start: (b.u8() & 1 == 1).then(|| base.saturating_add(b.u32() % 10_000_000)),
            patterns: b.ids(4),
        })
        .collect();
    let days: Vec<Day<'static>> = (0..b.u8() % 3)
        .map(|_| Day {
            date: base.saturating_add(b.u32() % 10_000_000),
            kind: [DayTypeEnum::Standard, DayTypeEnum::Event][usize::from(b.u8() & 1)],
            entries: b.ids(8),
        })
        .collect();
    let components: Vec<TariffComponentStruct<'static>> = (0..b.u8() % 5)
        .map(|_| TariffComponentStruct {
            tariff_component_id: u32::from(b.u8() % 6),
            price: Some(Nullable::some(TariffPriceStruct {
                price_type: TariffPriceTypeEnum::Standard,
                price: Some(i64::from(b.u16())),
                price_level: None,
            })),
            friendly_credit: None,
            auxiliary_load: None,
            peak_period: None,
            power_threshold: None,
            threshold: Nullable(None),
            label: None,
            predicted: None,
        })
        .collect();
    let periods: Vec<TariffPeriod<'static>> = (0..b.u8() % 5)
        .map(|_| TariffPeriod {
            label: None,
            entries: b.ids(8),
            components: b.ids(6),
        })
        .collect();
    let start_date = (b.u8() & 1 == 1).then_some(base);
    Box::leak(Box::new(Tariff {
        info: TariffInformationStruct {
            tariff_label: Nullable(None),
            provider_name: Nullable(None),
            currency: None,
            block_mode: Nullable(None),
        },
        unit: TariffUnitEnum::KWh,
        start_date,
        day_entries: Box::leak(entries.into_boxed_slice()),
        day_patterns: Box::leak(patterns.into_boxed_slice()),
        calendar_periods: Box::leak(calendar.into_boxed_slice()),
        individual_days: Box::leak(days.into_boxed_slice()),
        components: Box::leak(components.into_boxed_slice()),
        periods: Box::leak(periods.into_boxed_slice()),
        randomization: None,
    }))
}

fn read_all<H: ClusterHandler>(node: &Node<'_>, cluster: u32, handler: &H, attributes: u32) {
    for attribute in 0..attributes {
        let Ok(resolved) = node.resolve(1, cluster, attribute) else {
            continue;
        };
        let mut buf = [0u8; 2048];
        let mut w = TlvWriter::new(&mut buf);
        match handler.read(
            &resolved,
            &InteractionContext::new(),
            &mut w,
            Tag::Anonymous,
        ) {
            Ok(()) => {
                let bytes = w.finish().expect("a read that succeeded finishes");
                let mut reader = TlvReader::new(bytes);
                while reader.next_element().expect("a read decodes").is_some() {}
            }
            Err(status) => assert_eq!(status, matter_kit::im::Status::ResourceExhausted),
        }
    }
}

fn invoke_all<H: ClusterHandler>(node: &Node<'_>, cluster: u32, handler: &H, fields: &[u8]) {
    for command in 0..4 {
        let Ok(resolved) = node.resolve_command(1, cluster, command) else {
            continue;
        };
        let mut buf = [0u8; 1024];
        let mut w = TlvWriter::new(&mut buf);
        let _ = handler.invoke(
            &resolved,
            Some(fields),
            &InteractionContext::new(),
            &mut w,
            Tag::Anonymous,
        );
        let _ = handler.invoke(
            &resolved,
            None,
            &InteractionContext::new(),
            &mut w,
            Tag::Anonymous,
        );
    }
}

fuzz_target!(|data: &[u8]| {
    let mut b = Bytes(data);
    let t = tariff(&mut b);
    let now = b.u32();
    let offset = i32::from_le_bytes([b.u8(), b.u8(), b.u8(), b.u8()]) % 60_000;

    // Properties 1 and 2: the engine.
    let accepted = t.check(ct::feature::PRICING).is_ok();
    for (utc, off) in [(now, offset), (u32::MAX, i32::MAX), (0, i32::MIN), (now, 0)] {
        if let Some(active) = t.at(utc, off) {
            for component in active.components() {
                assert!(t.components.iter().any(|c| c == component));
            }
        }
        if accepted && let Some((when, _)) = t.next(utc, off) {
            assert!(when > utc);
        }
    }

    // Property 3: a refused tariff is never served.
    let server = CommodityTariff::new(ct::feature::PRICING);
    let first: &'static Tariff<'static> = Box::leak(Box::new(*t));
    let _ = server.load(first);
    let before = server.tariff().map(|x| x as *const _);
    let second = tariff(&mut b);
    if server.load(second).is_err() {
        assert_eq!(server.tariff().map(|x| x as *const _), before);
    }
    server.tick(now, offset);

    // Properties 1 and 4: the three clusters, read and invoked.
    let fields = b.0;
    let tariff_desc = server.conforming(&Optional::NONE).expect("sized");
    let price_desc = CommodityPrice::conforming(
        cp::feature::FORECASTING,
        &Optional {
            commands: &[
                cp::GET_DETAILED_PRICE_REQUEST,
                cp::GET_DETAILED_FORECAST_REQUEST,
            ],
            ..Optional::NONE
        },
    )
    .expect("sized");
    let grid_desc = ElectricalGridConditions::conforming(0, &Optional::NONE).expect("sized");
    let clusters = [
        tariff_desc.descriptor(),
        price_desc.descriptor(),
        grid_desc.descriptor(),
    ];
    let endpoints = [Endpoint::new(1, &clusters)];
    let node = Node::new(&endpoints);

    read_all(&node, ct::ID, &server, 0x13);
    invoke_all(&node, ct::ID, &server, fields);

    let price = CommodityPrice::new(TariffUnitEnum::KWh, None);
    let periods: Vec<PricePeriod<'static>> = t
        .day_entries
        .iter()
        .map(|e| {
            PricePeriod::at(
                u32::from(e.start_time),
                e.duration.map(u32::from),
                i64::from(e.day_entry_id),
            )
        })
        .collect();
    let _ = price.load(Box::leak(periods.into_boxed_slice()));
    price.tick(now % 2000);
    read_all(&node, cp::ID, &price, 4);
    invoke_all(&node, cp::ID, &price, fields);

    let grid = ElectricalGridConditions::new();
    grid.tick(now);
    read_all(
        &node,
        matter_kit::clusters::electrical_grid_conditions::ID,
        &grid,
        3,
    );
});
