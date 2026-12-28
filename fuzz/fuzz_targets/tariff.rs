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

use std::cell::{Cell, OnceCell};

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

/// Slices that live as long as the pool, and are freed with it: a tariff borrows its lists, and the
/// leak sanitizer counts a leaked one as a defect.
struct Pool<T> {
    slots: [OnceCell<Box<[T]>>; 32],
    used: Cell<usize>,
}

impl<T> Pool<T> {
    fn new() -> Self {
        Self {
            slots: std::array::from_fn(|_| OnceCell::new()),
            used: Cell::new(0),
        }
    }
    fn keep(&self, items: Vec<T>) -> &[T] {
        let slot = &self.slots[self.used.replace(self.used.get() + 1)];
        slot.get_or_init(|| items.into_boxed_slice())
    }
}

/// Everything a tariff borrows, except the id lists that these borrow in turn.
struct Lists<'a> {
    entries: Pool<DayEntryStruct>,
    patterns: Pool<DayPattern<'a>>,
    calendar: Pool<CalendarPeriod<'a>>,
    days: Pool<Day<'a>>,
    components: Pool<TariffComponentStruct<'a>>,
    periods: Pool<TariffPeriod<'a>>,
    tariffs: Pool<Tariff<'a>>,
    prices: Pool<PricePeriod<'a>>,
}

impl Lists<'_> {
    fn new() -> Self {
        Self {
            entries: Pool::new(),
            patterns: Pool::new(),
            calendar: Pool::new(),
            days: Pool::new(),
            components: Pool::new(),
            periods: Pool::new(),
            tariffs: Pool::new(),
            prices: Pool::new(),
        }
    }
}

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
    fn ids<'p>(&mut self, pool: &'p Pool<u32>, max: u8) -> &'p [u32] {
        let n = usize::from(self.u8() % 5);
        let ids: Vec<u32> = (0..n).map(|_| u32::from(self.u8() % max)).collect();
        pool.keep(ids)
    }
}

fn tariff<'a>(b: &mut Bytes<'_>, ids: &'a Pool<u32>, lists: &'a Lists<'a>) -> &'a Tariff<'a> {
    let entries: Vec<DayEntryStruct> = (0..b.u8() % 9)
        .map(|_| DayEntryStruct {
            day_entry_id: u32::from(b.u8() % 8),
            start_time: b.u16() % 1600,
            duration: (b.u8() & 1 == 1).then(|| b.u16() % 1600),
            randomization_offset: None,
            randomization_type: None,
        })
        .collect();
    let patterns: Vec<DayPattern<'a>> = (0..b.u8() % 5)
        .map(|_| DayPattern {
            id: u32::from(b.u8() % 4),
            days: DayPatternDayOfWeekBitmap::from_bits_truncate(b.u8()),
            entries: b.ids(ids, 8),
        })
        .collect();
    let base = b.u32() % 1_000_000_000;
    let calendar: Vec<CalendarPeriod<'a>> = (0..b.u8() % 3)
        .map(|_| CalendarPeriod {
            start: (b.u8() & 1 == 1).then(|| base.saturating_add(b.u32() % 10_000_000)),
            patterns: b.ids(ids, 4),
        })
        .collect();
    let days: Vec<Day<'a>> = (0..b.u8() % 3)
        .map(|_| Day {
            date: base.saturating_add(b.u32() % 10_000_000),
            kind: [DayTypeEnum::Standard, DayTypeEnum::Event][usize::from(b.u8() & 1)],
            entries: b.ids(ids, 8),
        })
        .collect();
    let components: Vec<TariffComponentStruct<'a>> = (0..b.u8() % 5)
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
    let periods: Vec<TariffPeriod<'a>> = (0..b.u8() % 5)
        .map(|_| TariffPeriod {
            label: None,
            entries: b.ids(ids, 8),
            components: b.ids(ids, 6),
        })
        .collect();
    let start_date = (b.u8() & 1 == 1).then_some(base);
    let tariff = Tariff {
        info: TariffInformationStruct {
            tariff_label: Nullable(None),
            provider_name: Nullable(None),
            currency: None,
            block_mode: Nullable(None),
        },
        unit: TariffUnitEnum::KWh,
        start_date,
        day_entries: lists.entries.keep(entries),
        day_patterns: lists.patterns.keep(patterns),
        calendar_periods: lists.calendar.keep(calendar),
        individual_days: lists.days.keep(days),
        components: lists.components.keep(components),
        periods: lists.periods.keep(periods),
        randomization: None,
    };
    &lists.tariffs.keep(vec![tariff])[0]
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
    let ids = Pool::new();
    let lists = Lists::new();
    let mut b = Bytes(data);
    let t = tariff(&mut b, &ids, &lists);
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
    let _ = server.load(&lists.tariffs.keep(vec![*t])[0]);
    let before = server.tariff().map(|x| x as *const _);
    let second = tariff(&mut b, &ids, &lists);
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
    let periods: Vec<PricePeriod<'_>> = t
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
    let _ = price.load(lists.prices.keep(periods));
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
