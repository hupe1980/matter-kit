//! Commodity Tariff (Application Cluster §9.12): the calendar engine and the cluster.
//!
//! The tariffs here are the specification's own worked examples (§9.12.8.4, §9.12.8.6,
//! §9.12.8.7), resolved at instants whose answer the example states, for a meter one hour east
//! of UTC so that every local midnight is a UTC 23:00 and an off-by-the-offset error shows.

#![cfg(feature = "std")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss
)]

mod common;

use matter_kit::clusters::commodity_tariff::{
    self as tariff, Active, BlockModeEnum, CalendarPeriod, CommodityTariff, CurrencyStruct, Day,
    DayEntryStruct, DayPattern, DayPatternDayOfWeekBitmap as Dow, DayTypeEnum, List, Rule, Tariff,
    TariffComponentStruct, TariffInformationStruct, TariffPeriod, TariffPriceStruct,
    TariffPriceTypeEnum, TariffUnitEnum,
};
use matter_kit::dm::spec::Optional;
use matter_kit::dm::{Endpoint, Node};
use matter_kit::im::{ClusterHandler, InteractionContext, Status};
use matter_kit::platform::Instant;
use matter_kit::tlv::{ContainerKind, Nullable, Tag, TlvReader, TlvWriter, Value};

const CET: i32 = 3600;
const PRICING: u32 = tariff::feature::PRICING;

/// Seconds since the Matter epoch (2000-01-01) of UTC midnight on a civil date.
fn utc_date(year: i64, month: i64, day: i64) -> u32 {
    // Howard Hinnant's days-from-civil, shifted to the Matter epoch.
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468 - 10_957;
    u32::try_from(days * 86_400).unwrap()
}

/// A local wall-clock time in CET, as UTC epoch-s.
fn cet(year: i64, month: i64, day: i64, hour: u32, minute: u32) -> u32 {
    utc_date(year, month, day) + hour * 3600 + minute * 60 - 3600
}

fn entry(id: u32, start: u16) -> DayEntryStruct {
    DayEntryStruct {
        day_entry_id: id,
        start_time: start,
        duration: None,
        randomization_offset: None,
        randomization_type: None,
    }
}

fn priced(id: u32, price: i64, kind: TariffPriceTypeEnum) -> TariffComponentStruct<'static> {
    TariffComponentStruct {
        tariff_component_id: id,
        price: Some(Nullable::some(TariffPriceStruct {
            price_type: kind,
            price: Some(price),
            price_level: None,
        })),
        friendly_credit: None,
        auxiliary_load: None,
        peak_period: None,
        power_threshold: None,
        threshold: Nullable(None),
        label: None,
        predicted: None,
    }
}

const INFO: TariffInformationStruct<'static> = TariffInformationStruct {
    tariff_label: Nullable(Some("Time of use")),
    provider_name: Nullable(Some("Example Energy")),
    currency: Some(Nullable(Some(CurrencyStruct {
        currency: 840,
        decimal_points: 4,
    }))),
    block_mode: Nullable(Some(BlockModeEnum::NoBlock)),
};

const WEEKDAYS: Dow = Dow::MONDAY
    .union(Dow::TUESDAY)
    .union(Dow::WEDNESDAY)
    .union(Dow::THURSDAY)
    .union(Dow::FRIDAY);
const WEEKEND: Dow = Dow::SATURDAY.union(Dow::SUNDAY);

/// §9.12.8.4's time-of-use tariff, with §9.12.8.6's Easter and §9.12.8.7's critical-peak event
/// laid over it.
fn tou() -> Tariff<'static> {
    let start = utc_date(2025, 1, 1) - 3600;
    let mut cpp = entry(0x133, 960);
    cpp.duration = Some(180);
    Tariff {
        info: INFO,
        unit: TariffUnitEnum::KWh,
        start_date: Some(start),
        day_entries: Box::leak(Box::new([
            entry(0x6, 0),
            entry(0x7, 900),
            entry(0x8, 1080),
            entry(0x9, 1260),
            entry(0xA, 0),
            entry(0xB, 1020),
            entry(0xC, 1200),
            entry(0x95, 0),
            cpp,
        ])),
        day_patterns: Box::leak(Box::new([
            DayPattern {
                id: 0x73,
                days: WEEKDAYS,
                entries: &[0x6, 0x7, 0x8, 0x9],
            },
            DayPattern {
                id: 0x74,
                days: WEEKEND,
                entries: &[0xA, 0xB, 0xC],
            },
        ])),
        calendar_periods: Box::leak(Box::new([CalendarPeriod {
            start: Some(start),
            patterns: &[0x73, 0x74],
        }])),
        individual_days: Box::leak(Box::new([
            // §9.12.8.7 calls this day "Dynamic" in its text and "CPP Event" in its figure; only
            // an event day may start after midnight and carry a duration (§9.12.5.11.3).
            Day {
                date: utc_date(2025, 2, 14) - 3600,
                kind: DayTypeEnum::Event,
                entries: &[0x133],
            },
            Day {
                date: utc_date(2025, 4, 20) - 3600,
                kind: DayTypeEnum::Holiday,
                entries: &[0x95],
            },
        ])),
        components: Box::leak(Box::new([
            priced(0x491, 4000, TariffPriceTypeEnum::Standard),
            priced(0x492, 5000, TariffPriceTypeEnum::Standard),
            priced(0x493, 6000, TariffPriceTypeEnum::Standard),
            priced(0x494, 2500, TariffPriceTypeEnum::Standard),
            priced(0x495, 3500, TariffPriceTypeEnum::Standard),
            priced(0x5A3, 1000, TariffPriceTypeEnum::Standard),
            priced(0x9D5, 9000, TariffPriceTypeEnum::Critical),
        ])),
        periods: Box::leak(Box::new([
            TariffPeriod {
                label: Some("M-F Off-Peak"),
                entries: &[0x6, 0x9],
                components: &[0x491],
            },
            TariffPeriod {
                label: Some("M-F Mid-Peak"),
                entries: &[0x7],
                components: &[0x492],
            },
            TariffPeriod {
                label: Some("M-F Peak"),
                entries: &[0x8],
                components: &[0x493],
            },
            TariffPeriod {
                label: Some("Sa-Su Off-Peak"),
                entries: &[0xA, 0xC],
                components: &[0x494],
            },
            TariffPeriod {
                label: Some("Sa-Su Peak"),
                entries: &[0xB],
                components: &[0x495],
            },
            TariffPeriod {
                label: Some("Easter"),
                entries: &[0x95],
                components: &[0x5A3],
            },
            TariffPeriod {
                label: Some("CPP Events"),
                entries: &[0x133],
                components: &[0x9D5],
            },
        ])),
        randomization: None,
    }
}

fn price(active: &Active<'_>) -> i64 {
    let components: Vec<_> = active.components().collect();
    assert_eq!(components.len(), 1);
    components[0].price.unwrap().0.unwrap().price.unwrap()
}

fn price_at(tariff: &'static Tariff<'static>, utc: u32) -> Option<i64> {
    tariff.at(utc, CET).as_ref().map(price)
}

#[test]
fn the_examples_tariff_is_valid() {
    assert_eq!(tou().check(PRICING), Ok(()));
}

#[test]
fn weekday_and_weekend_rates_follow_the_meters_clock() {
    let t: &'static Tariff<'static> = Box::leak(Box::new(tou()));
    // 2025-03-03 is a Monday.
    assert_eq!(price_at(t, cet(2025, 3, 3, 0, 0)), Some(4000));
    assert_eq!(price_at(t, cet(2025, 3, 3, 14, 59)), Some(4000));
    assert_eq!(price_at(t, cet(2025, 3, 3, 15, 0)), Some(5000));
    assert_eq!(price_at(t, cet(2025, 3, 3, 18, 30)), Some(6000));
    assert_eq!(price_at(t, cet(2025, 3, 3, 23, 59)), Some(4000));
    // Saturday 2025-03-08: the weekend pattern.
    assert_eq!(price_at(t, cet(2025, 3, 8, 16, 59)), Some(2500));
    assert_eq!(price_at(t, cet(2025, 3, 8, 17, 0)), Some(3500));
    // UTC 23:30 on Friday is already Saturday in CET.
    assert_eq!(
        price_at(t, utc_date(2025, 3, 7) + 23 * 3600 + 1800),
        Some(2500)
    );
}

#[test]
fn an_individual_day_overrides_the_calendar() {
    let t: &'static Tariff<'static> = Box::leak(Box::new(tou()));
    let easter = t.at(cet(2025, 4, 20, 12, 0), CET).unwrap();
    assert_eq!(price(&easter), 1000);
    assert_eq!(easter.day_type(), DayTypeEnum::Holiday);
    assert_eq!(easter.since, cet(2025, 4, 20, 0, 0));
}

#[test]
fn an_event_entry_holds_only_for_its_duration() {
    let t: &'static Tariff<'static> = Box::leak(Box::new(tou()));
    // Friday 2025-02-14: the weekday pattern, except 16:00–19:00.
    assert_eq!(price_at(t, cet(2025, 2, 14, 15, 59)), Some(5000));
    assert_eq!(price_at(t, cet(2025, 2, 14, 16, 0)), Some(9000));
    assert_eq!(price_at(t, cet(2025, 2, 14, 18, 59)), Some(9000));
    assert_eq!(price_at(t, cet(2025, 2, 14, 19, 0)), Some(6000));
    let served = served();
    served.cluster.load(t).unwrap();
    served.cluster.tick(cet(2025, 2, 14, 15, 59), CET);
    assert_eq!(served.cluster.wake_at(), Some(cet(2025, 2, 14, 16, 0)));
    let before = read(&served, tariff::CURRENT_TARIFF_COMPONENTS);
    assert!(served.cluster.tick(cet(2025, 2, 14, 16, 0), CET));
    assert_ne!(read(&served, tariff::CURRENT_TARIFF_COMPONENTS), before);
    let (when, next) = t.next(cet(2025, 2, 14, 17, 0), CET).unwrap();
    assert_eq!(when, cet(2025, 2, 14, 19, 0));
    assert_eq!(next.entry.day_entry_id, 0x8);
}

#[test]
fn nothing_is_active_before_the_start_date() {
    let t: &'static Tariff<'static> = Box::leak(Box::new(tou()));
    assert!(t.at(cet(2024, 12, 31, 23, 59), CET).is_none());
    assert!(t.at(cet(2025, 1, 1, 0, 0), CET).is_some());
}

#[test]
fn the_next_entry_is_found_across_midnight() {
    let t: &'static Tariff<'static> = Box::leak(Box::new(tou()));
    // Friday 22:00 → Saturday's first entry at local midnight.
    let (when, next) = t.next(cet(2025, 3, 7, 22, 0), CET).unwrap();
    assert_eq!(when, cet(2025, 3, 8, 0, 0));
    assert_eq!(next.entry.day_entry_id, 0xA);
    assert_eq!(next.date, cet(2025, 3, 8, 0, 0));
}

#[test]
fn a_rotating_calendar_advances_a_pattern_a_day() {
    let start = utc_date(2025, 1, 1) - 3600;
    let t: &'static Tariff<'static> = Box::leak(Box::new(Tariff {
        day_entries: Box::leak(Box::new([entry(1, 0), entry(2, 0)])),
        day_patterns: Box::leak(Box::new([
            DayPattern {
                id: 10,
                days: Dow::empty(),
                entries: &[1],
            },
            DayPattern {
                id: 11,
                days: Dow::empty(),
                entries: &[2],
            },
        ])),
        calendar_periods: Box::leak(Box::new([CalendarPeriod {
            start: Some(start),
            patterns: &[10, 11],
        }])),
        individual_days: &[],
        periods: &[
            TariffPeriod {
                label: None,
                entries: &[1],
                components: &[0x491],
            },
            TariffPeriod {
                label: None,
                entries: &[2],
                components: &[0x492],
            },
        ],
        ..tou()
    }));
    assert_eq!(t.check(PRICING), Ok(()));
    assert_eq!(price_at(t, cet(2025, 1, 1, 12, 0)), Some(4000));
    assert_eq!(price_at(t, cet(2025, 1, 2, 12, 0)), Some(5000));
    assert_eq!(price_at(t, cet(2025, 1, 3, 12, 0)), Some(4000));
}

#[test]
fn the_rules_of_section_9_12_are_enforced() {
    let base = tou();
    let with = |change: &dyn Fn(&mut Tariff<'static>)| {
        let mut t = tou();
        change(&mut t);
        t.check(PRICING)
    };
    // A week with Wednesday missing.
    assert_eq!(
        with(&|t| {
            t.day_patterns = Box::leak(Box::new([
                DayPattern {
                    days: WEEKDAYS.difference(Dow::WEDNESDAY),
                    ..base.day_patterns[0]
                },
                base.day_patterns[1],
            ]))
        }),
        Err(Rule::Week(0))
    );
    // A pattern whose first entry is not at midnight.
    assert_eq!(
        with(&|t| {
            t.day_patterns = Box::leak(Box::new([
                DayPattern {
                    entries: &[0x7, 0x8],
                    ..base.day_patterns[0]
                },
                base.day_patterns[1],
            ]))
        }),
        Err(Rule::Coverage {
            list: List::DayPatterns,
            index: 0
        })
    );
    // Entries out of order.
    assert_eq!(
        with(&|t| {
            t.day_patterns = Box::leak(Box::new([
                DayPattern {
                    entries: &[0x6, 0x8, 0x7],
                    ..base.day_patterns[0]
                },
                base.day_patterns[1],
            ]))
        }),
        Err(Rule::Order {
            list: List::DayPatterns,
            index: 0
        })
    );
    // A tariff period naming a component nothing defines.
    assert_eq!(
        with(&|t| {
            t.periods = Box::leak(Box::new([TariffPeriod {
                label: None,
                entries: &[0x6],
                components: &[0xDEAD],
            }]))
        }),
        Err(Rule::Unknown {
            list: List::TariffPeriods,
            index: 0,
            id: 0xDEAD
        })
    );
    // A day entry in two periods.
    assert_eq!(
        with(&|t| {
            t.periods = Box::leak(Box::new([
                TariffPeriod {
                    label: None,
                    entries: &[0x6],
                    components: &[0x491],
                },
                TariffPeriod {
                    label: None,
                    entries: &[0x6],
                    components: &[0x492],
                },
            ]))
        }),
        Err(Rule::SharedDayEntry(0x6))
    );
    // A start time past 1499.
    assert_eq!(
        with(&|t| t.day_entries = Box::leak(Box::new([entry(0x6, 1500)]))),
        Err(Rule::Time(0x6))
    );
    // A price without the PRICE feature.
    assert_eq!(tou().check(0), Err(Rule::Currency));
    let no_currency = Tariff {
        info: TariffInformationStruct {
            currency: None,
            ..INFO
        },
        ..tou()
    };
    assert_eq!(no_currency.check(0), Err(Rule::Component(0x491)));
    // A threshold in a tariff without usage blocks.
    assert_eq!(
        with(&|t| {
            t.components = Box::leak(Box::new([TariffComponentStruct {
                threshold: Nullable(Some(100)),
                ..priced(0x491, 4000, TariffPriceTypeEnum::Standard)
            }]))
        }),
        Err(Rule::Threshold(0x491))
    );
    // StartDate null but the first calendar period dated.
    assert_eq!(with(&|t| t.start_date = None), Err(Rule::StartDate));
    // A holiday that does not start at midnight.
    assert_eq!(
        with(&|t| {
            t.individual_days = Box::leak(Box::new([Day {
                date: utc_date(2025, 4, 20),
                kind: DayTypeEnum::Holiday,
                entries: &[0x133],
            }]))
        }),
        Err(Rule::Coverage {
            list: List::IndividualDays,
            index: 0
        })
    );
}

// ---- the cluster ---------------------------------------------------------------------------

struct Served {
    node: Node<'static>,
    cluster: CommodityTariff<'static>,
}

fn served() -> Served {
    let cluster = CommodityTariff::new(PRICING);
    let conforming = Box::leak(Box::new(cluster.conforming(&Optional::NONE).unwrap()));
    let clusters = Box::leak(Box::new([conforming.descriptor()]));
    let endpoints = Box::leak(Box::new([Endpoint::new(1, clusters)]));
    Served {
        node: Node::new(endpoints),
        cluster,
    }
}

fn read(served: &Served, attribute: u32) -> Vec<u8> {
    let resolved = served.node.resolve(1, tariff::ID, attribute).unwrap();
    let mut buf = vec![0u8; 8192];
    let mut w = TlvWriter::new(&mut buf);
    served
        .cluster
        .read(
            &resolved,
            &InteractionContext::new(),
            &mut w,
            Tag::Anonymous,
        )
        .unwrap();
    w.finish().unwrap().to_vec()
}

fn is_null(bytes: &[u8]) -> bool {
    TlvReader::new(bytes)
        .next_element()
        .unwrap()
        .unwrap()
        .value
        .is_null()
}

fn array_len(bytes: &[u8]) -> usize {
    let mut reader = TlvReader::new(bytes);
    reader.next_element().unwrap().unwrap();
    let mut count = 0;
    while let Some(element) = reader.next_element().unwrap() {
        if matches!(element.value, Value::EndOfContainer) {
            break;
        }
        if element.value.container().is_some() {
            reader.skip_container().unwrap();
        }
        count += 1;
    }
    count
}

fn unsigned(bytes: &[u8]) -> u64 {
    TlvReader::new(bytes)
        .next_element()
        .unwrap()
        .unwrap()
        .unsigned()
        .unwrap()
}

#[test]
fn an_unloaded_server_reports_the_tariff_unavailable() {
    let served = served();
    for attribute in [
        tariff::TARIFF_INFO,
        tariff::TARIFF_UNIT,
        tariff::CURRENT_DAY_ENTRY,
    ] {
        assert!(
            is_null(&read(&served, attribute)),
            "attribute {attribute:#x}"
        );
    }
    assert_eq!(array_len(&read(&served, tariff::TARIFF_COMPONENTS)), 0);
    assert_eq!(
        array_len(&read(&served, tariff::CURRENT_TARIFF_COMPONENTS)),
        0
    );
    assert!(is_null(&read(&served, tariff::NEXT_TARIFF_COMPONENTS)));
}

#[test]
fn ticks_derive_the_current_and_next_attributes() {
    let served = served();
    let t: &'static Tariff<'static> = Box::leak(Box::new(tou()));
    served.cluster.load(t).unwrap();
    assert!(served.cluster.tick(cet(2025, 3, 3, 16, 0), CET));
    assert!(!served.cluster.tick(cet(2025, 3, 3, 16, 1), CET));
    assert_eq!(served.cluster.wake_at(), Some(cet(2025, 3, 3, 18, 0)));
    assert_eq!(
        unsigned(&read(&served, tariff::NEXT_DAY_ENTRY_DATE)),
        u64::from(cet(2025, 3, 3, 18, 0))
    );
    assert_eq!(
        unsigned(&read(&served, tariff::CURRENT_DAY_ENTRY_DATE)),
        u64::from(cet(2025, 3, 3, 15, 0))
    );
    assert_eq!(
        array_len(&read(&served, tariff::CURRENT_TARIFF_COMPONENTS)),
        1
    );
    assert_eq!(array_len(&read(&served, tariff::DAY_ENTRIES)), 9);
    assert!(served.cluster.tick(cet(2025, 3, 3, 18, 0), CET));

    // Withdrawn, the tariff is unavailable again, and the next tick says so.
    served.cluster.unload();
    assert!(served.cluster.tariff().is_none());
    assert!(is_null(&read(&served, tariff::CURRENT_DAY_ENTRY)));
    assert!(served.cluster.tick(cet(2025, 3, 3, 18, 1), CET));
}

#[test]
fn a_tariff_follows_the_node_once_it_knows_its_offset() {
    let served = served();
    let cluster = &served.cluster;
    let t: &'static Tariff<'static> = Box::leak(Box::new(tou()));
    cluster.load(t).unwrap();
    let boot = Instant::from_micros(1_000_000);
    let four = cet(2025, 3, 3, 16, 0);
    assert!(
        common::turn_at(cluster, 1, boot, Some(four))
            .changed
            .is_empty()
    );
    assert!(cluster.current().is_none(), "local time is not known yet");

    cluster.set_utc_offset(CET);
    assert_eq!(cluster.next_turn(), Some(Instant::ZERO));
    assert!(
        !common::turn_at(cluster, 1, boot, Some(four))
            .changed
            .is_empty()
    );
    let six = boot.saturating_add(matter_kit::platform::Duration::from_secs(2 * 3600));
    assert_eq!(cluster.next_turn(), Some(six), "the next day entry");
    let entry = |c: &CommodityTariff<'_>| c.current().unwrap().entry.day_entry_id;
    let before = entry(cluster);
    assert!(
        !common::turn_at(cluster, 1, six, Some(four + 2 * 3600))
            .changed
            .is_empty()
    );
    assert_ne!(entry(cluster), before);

    // Withdrawn, it settles after one turn.
    cluster.unload();
    let _ = common::turn_at(cluster, 1, six, Some(four + 2 * 3600));
    assert_eq!(cluster.next_turn(), None);
}

fn invoke(served: &Served, command: u32, id: u32) -> Result<Vec<u8>, Status> {
    let resolved = served.node.resolve_command(1, tariff::ID, command).unwrap();
    let mut fields = [0u8; 32];
    let mut w = TlvWriter::new_in(&mut fields, ContainerKind::Structure);
    w.start_structure(Tag::Context(1)).unwrap();
    w.unsigned(Tag::Context(0), u64::from(id)).unwrap();
    w.end_container().unwrap();
    let fields = w.finish().unwrap().to_vec();
    let mut buf = vec![0u8; 1024];
    let mut w = TlvWriter::new(&mut buf);
    served
        .cluster
        .invoke(
            &resolved,
            Some(&fields),
            &InteractionContext::new(),
            &mut w,
            Tag::Anonymous,
        )
        .map_err(|status| status.status)?;
    Ok(w.finish().unwrap().to_vec())
}

#[test]
fn commands_find_entries_and_components_until_the_tariff_is_replaced() {
    let served = served();
    let t: &'static Tariff<'static> = Box::leak(Box::new(tou()));
    served.cluster.load(t).unwrap();
    assert!(invoke(&served, tariff::GET_DAY_ENTRY, 0x8).is_ok());
    assert!(invoke(&served, tariff::GET_TARIFF_COMPONENT, 0x493).is_ok());
    assert_eq!(
        invoke(&served, tariff::GET_DAY_ENTRY, 0x999),
        Err(Status::NotFound)
    );

    // A replacement without the critical-peak event: its ids are gone.
    let replacement: &'static Tariff<'static> = Box::leak(Box::new(Tariff {
        individual_days: &[],
        ..tou()
    }));
    served.cluster.load(replacement).unwrap();
    assert!(invoke(&served, tariff::GET_DAY_ENTRY, 0x133).is_ok());
    let mut smaller = tou();
    smaller.individual_days = &[];
    smaller.day_entries = Box::leak(Box::new([
        entry(0x6, 0),
        entry(0x7, 900),
        entry(0x8, 1080),
        entry(0x9, 1260),
        entry(0xA, 0),
        entry(0xB, 1020),
        entry(0xC, 1200),
    ]));
    smaller.periods = &smaller.periods[..5];
    smaller.components = &smaller.components[..5];
    served.cluster.load(Box::leak(Box::new(smaller))).unwrap();
    assert_eq!(
        invoke(&served, tariff::GET_DAY_ENTRY, 0x133),
        Err(Status::NotFound)
    );
    assert_eq!(
        invoke(&served, tariff::GET_TARIFF_COMPONENT, 0x9D5),
        Err(Status::NotFound)
    );
}

#[test]
fn malformed_command_fields_are_answered_with_a_status() {
    let served = served();
    served.cluster.load(Box::leak(Box::new(tou()))).unwrap();
    let resolved = served
        .node
        .resolve_command(1, tariff::ID, tariff::GET_DAY_ENTRY)
        .unwrap();
    let status = |fields: &[u8]| {
        let mut buf = vec![0u8; 256];
        let mut w = TlvWriter::new(&mut buf);
        served
            .cluster
            .invoke(
                &resolved,
                Some(fields),
                &InteractionContext::new(),
                &mut w,
                Tag::Anonymous,
            )
            .unwrap_err()
            .status
    };
    // DayEntryID missing: INVALID_COMMAND (Core §8.8.2.3).
    assert_eq!(status(&[0x35, 0x01, 0x18]), Status::InvalidCommand);
    // An array where the structure belongs, and a truncated structure: refused, not answered.
    assert_ne!(status(&[0x36, 0x01, 0x18]), Status::Success);
    assert_ne!(status(&[0x35, 0x01, 0x26, 0x00]), Status::Success);
    assert_ne!(status(&[]), Status::Success);
}

// ---- Commodity Price (§9.9) ----------------------------------------------------------------

mod price {
    use super::*;
    use matter_kit::clusters::commodity_price::{
        self as cp, CommodityPrice, CommodityPriceComponentStruct, PricePeriod, PriceRule,
    };
    use matter_kit::clusters::schedule::ScheduleRule;

    const T0: u32 = 800_000_000;

    fn schedule() -> &'static [PricePeriod<'static>] {
        const COMPONENTS: &[CommodityPriceComponentStruct<'static>] = &[
            CommodityPriceComponentStruct {
                price: 2000,
                source: TariffPriceTypeEnum::Standard,
                description: Some("energy"),
                tariff_component_id: None,
            },
            CommodityPriceComponentStruct {
                price: 1000,
                source: TariffPriceTypeEnum::Standard,
                description: Some("network"),
                tariff_component_id: None,
            },
        ];
        Box::leak(Box::new([
            PricePeriod {
                description: Some("night"),
                components: COMPONENTS,
                ..PricePeriod::at(T0, Some(T0 + 899), 3000)
            },
            PricePeriod::at(T0 + 900, Some(T0 + 1799), 4500),
            PricePeriod::at(T0 + 1800, None, 2000),
        ]))
    }

    fn server() -> CommodityPrice<'static> {
        let price = CommodityPrice::new(
            TariffUnitEnum::KWh,
            Some(CurrencyStruct {
                currency: 978,
                decimal_points: 4,
            }),
        );
        price.load(schedule()).unwrap();
        price
    }

    #[test]
    fn the_current_price_follows_the_clock_and_announces_each_change() {
        let price = server();
        assert!(price.current().is_none(), "null until the first tick");
        assert!(price.tick(T0 + 10));
        assert_eq!(price.current().unwrap().price, Some(3000));
        assert_eq!(price.forecast().count(), 2);
        assert!(
            super::common::events(&price, Instant::ZERO).is_empty(),
            "no change yet"
        );
        assert_eq!(price.wake_at(), Some(T0 + 900));

        assert!(price.tick(T0 + 900));
        let events = super::common::events(&price, Instant::ZERO);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].event, cp::PRICE_CHANGE);
        assert!(
            super::common::events(&price, Instant::ZERO).is_empty(),
            "once per change"
        );

        // §9.9.6.4: once the current period has no end, there is nothing to forecast.
        assert!(price.tick(T0 + 1800));
        assert_eq!(price.forecast().count(), 0);
        assert_eq!(price.wake_at(), None);
    }

    #[test]
    fn a_node_that_knows_the_time_moves_the_price_by_itself() {
        let price = server();
        let boot = Instant::from_micros(5_000_000);
        // Without the time the schedule stands still, and nothing asks to be woken.
        assert!(super::common::turn(&price, 1, boot).changed.is_empty());
        assert_eq!(price.next_turn(), None);

        let first = super::common::turn_at(&price, 1, boot, Some(T0 + 10));
        assert_eq!(first.changed, [(1, cp::ID)]);
        assert_eq!(price.current().unwrap().price, Some(3000));
        let boundary = boot.saturating_add(matter_kit::platform::Duration::from_secs(890));
        assert_eq!(price.next_turn(), Some(boundary));

        let next = super::common::turn_at(&price, 1, boundary, Some(T0 + 900));
        assert_eq!(next.events.len(), 1);
        assert_eq!(next.events[0].event, cp::PRICE_CHANGE);

        // A schedule loaded later does not wait for the old one's boundary.
        price.load(schedule()).unwrap();
        assert_eq!(price.next_turn(), Some(Instant::ZERO));
        let _ = super::common::turn_at(&price, 1, boundary, Some(T0 + 900));
        assert_ne!(price.next_turn(), Some(Instant::ZERO), "asked for once");
    }

    #[test]
    fn a_broken_schedule_is_refused_and_the_old_one_kept() {
        let price = server();
        let overlapping: &'static [PricePeriod<'static>] = Box::leak(Box::new([
            PricePeriod::at(T0, Some(T0 + 900), 1),
            PricePeriod::at(T0 + 900, None, 2),
        ]));
        assert_eq!(
            price.load(overlapping),
            Err(PriceRule::Schedule(ScheduleRule::Overlap(1)))
        );
        let unsummed: &'static [PricePeriod<'static>] = Box::leak(Box::new([PricePeriod {
            components: schedule()[0].components,
            ..PricePeriod::at(T0, None, 3001)
        }]));
        assert_eq!(price.load(unsummed), Err(PriceRule::ComponentSum(0)));
        let empty: &'static [PricePeriod<'static>] = Box::leak(Box::new([PricePeriod {
            price: None,
            ..PricePeriod::at(T0, None, 0)
        }]));
        assert_eq!(price.load(empty), Err(PriceRule::NoPrice(0)));
        price.tick(T0);
        assert_eq!(price.current().unwrap().price, Some(3000));
    }
}

// ---- Electrical Grid Conditions (§9.13) ----------------------------------------------------

mod grid {
    use matter_kit::clusters::electrical_grid_conditions::{
        ElectricalGridConditions, ElectricalGridConditionsStruct, ThreeLevelEnum,
    };
    use matter_kit::platform::Instant;
    use matter_kit::tlv::Nullable;

    const T0: u32 = 800_000_000;

    fn period(
        start: u32,
        end: Option<u32>,
        grid: i16,
        local: i16,
    ) -> ElectricalGridConditionsStruct {
        ElectricalGridConditionsStruct {
            period_start: start,
            period_end: Nullable(end),
            grid_carbon_intensity: grid,
            grid_carbon_level: ThreeLevelEnum::High,
            local_carbon_intensity: local,
            local_carbon_level: ThreeLevelEnum::Low,
        }
    }

    #[test]
    fn without_local_generation_the_local_figures_are_the_grids() {
        let conditions = ElectricalGridConditions::new();
        let schedule = Box::leak(Box::new([
            period(T0, Some(T0 + 3599), 400, 0),
            period(T0 + 3600, None, 300, 300),
        ]));
        conditions.load(schedule).unwrap();
        conditions.tick(T0);
        assert_eq!(
            conditions.local_generation_available(),
            None,
            "unknown until told"
        );
        assert_eq!(conditions.current().unwrap().local_carbon_intensity, 0);
        assert!(conditions.set_local_generation_available(Some(false)));
        let current = conditions.current().unwrap();
        assert_eq!(current.local_carbon_intensity, 400);
        assert_eq!(current.local_carbon_level, ThreeLevelEnum::High);
        assert_eq!(conditions.forecast().count(), 1);

        assert!(conditions.tick(T0 + 3600));
        assert_eq!(super::common::events(&conditions, Instant::ZERO).len(), 1);
    }
}

// ---- the remaining scenarios ---------------------------------------------------------------

#[test]
fn a_tariff_with_two_monday_patterns_is_refused_and_the_old_one_stays() {
    let served = served();
    let good: &'static Tariff<'static> = Box::leak(Box::new(tou()));
    served.cluster.load(good).unwrap();
    let base = tou();
    let bad: &'static Tariff<'static> = Box::leak(Box::new(Tariff {
        day_patterns: Box::leak(Box::new([
            base.day_patterns[0],
            DayPattern {
                days: WEEKEND.union(Dow::MONDAY),
                ..base.day_patterns[1]
            },
        ])),
        ..tou()
    }));
    assert_eq!(served.cluster.load(bad), Err(Rule::Week(0)));
    assert!(core::ptr::eq(served.cluster.tariff().unwrap(), good));
}

#[test]
fn nothing_is_current_before_the_first_tick() {
    let served = served();
    served.cluster.load(Box::leak(Box::new(tou()))).unwrap();
    assert!(is_null(&read(&served, tariff::CURRENT_DAY_ENTRY)));
    assert!(is_null(&read(&served, tariff::CURRENT_DAY)));
    assert_eq!(
        array_len(&read(&served, tariff::CURRENT_TARIFF_COMPONENTS)),
        0
    );
    assert_eq!(served.cluster.wake_at(), None);
}

#[test]
fn wake_at_names_the_next_entry_and_the_tick_there_changes_it() {
    let served = served();
    served.cluster.load(Box::leak(Box::new(tou()))).unwrap();
    let mut now = cet(2025, 3, 3, 0, 0);
    // A week of wake-ups: every one changes something, and none is missed.
    let mut changes = 0;
    while now < cet(2025, 3, 10, 0, 0) {
        assert!(served.cluster.tick(now, CET), "at {now}");
        let next = served.cluster.wake_at().unwrap();
        assert!(next > now);
        assert!(
            !served.cluster.tick(next - 1, CET),
            "nothing changes before {next}"
        );
        now = next;
        changes += 1;
    }
    // Five weekdays of four entries, two weekend days of three.
    assert_eq!(changes, 5 * 4 + 2 * 3);
}

#[test]
fn the_client_resolves_what_the_server_publishes() {
    let served = served();
    let t: &'static Tariff<'static> = Box::leak(Box::new(tou()));
    served.cluster.load(t).unwrap();
    // A week containing the critical-peak event, every quarter hour.
    let start = cet(2025, 2, 10, 0, 0);
    for step in 0..(7 * 96) {
        let now = start + step * 900;
        served.cluster.tick(now, CET);
        let bytes = read(&served, tariff::CURRENT_TARIFF_COMPONENTS);
        let mut reader = TlvReader::new(&bytes);
        let element = reader.next_element().unwrap().unwrap();
        let published: matter_kit::tlv::TlvList<'_, TariffComponentStruct<'_>> =
            matter_kit::tlv::FromTlv::from_tlv(&mut reader, &element).unwrap();
        let published: Vec<u32> = published
            .iter()
            .map(|c| c.unwrap().tariff_component_id)
            .collect();
        let resolved: Vec<u32> = t
            .at(now, CET)
            .map(|a| a.components().map(|c| c.tariff_component_id).collect())
            .unwrap_or_default();
        assert_eq!(published, resolved, "at {now}");
        assert_eq!(published.len(), 1);
    }
}

#[test]
fn resolving_extreme_values_is_no_information_not_a_panic() {
    let late: &'static Tariff<'static> = Box::leak(Box::new(Tariff {
        start_date: Some(u32::MAX),
        calendar_periods: Box::leak(Box::new([CalendarPeriod {
            start: Some(u32::MAX),
            patterns: &[0x73, 0x74],
        }])),
        day_entries: Box::leak(Box::new([
            entry(0x6, 0),
            entry(0x7, 900),
            entry(0x8, 1080),
            entry(0x9, 1499),
            entry(0xA, 0),
            entry(0xB, 1020),
            entry(0xC, 1200),
            entry(0x95, 0),
            entry(0x133, 960),
        ])),
        ..tou()
    }));
    // At its start date the tariff is active, even at the last representable second.
    if let Some(active) = late.at(u32::MAX, i32::MIN) {
        assert!(active.date <= active.since);
    }
    assert!(late.at(u32::MAX - 1, 0).is_none(), "before StartDate");
    let t: &'static Tariff<'static> = Box::leak(Box::new(tou()));
    for utc in [0, 1, u32::MAX - 1, u32::MAX] {
        for offset in [i32::MIN, -50_400, 0, 50_400, i32::MAX] {
            let _ = t.at(utc, offset);
            let _ = t.next(utc, offset);
            let _ = t.next_boundary(utc, offset);
        }
    }
}

#[test]
fn an_electrical_energy_tariff_endpoint_furnishes_its_device_type() {
    use matter_kit::clusters::commodity_price::CommodityPrice;
    use matter_kit::clusters::electrical_grid_conditions::ElectricalGridConditions;
    use matter_kit::clusters::generated::device_types::ELECTRICAL_ENERGY_TARIFF;
    use matter_kit::clusters::{descriptor, validate_endpoint};

    let served = served();
    let price = CommodityPrice::conforming(0, &Optional::NONE).unwrap();
    let grid = ElectricalGridConditions::conforming(0, &Optional::NONE).unwrap();
    let tariff = served.cluster.conforming(&Optional::NONE).unwrap();
    let clusters = [
        descriptor::cluster(),
        price.descriptor(),
        grid.descriptor(),
        tariff.descriptor(),
    ];
    let endpoint = Endpoint::new(1, &clusters);
    let mut defects = Vec::new();
    validate_endpoint(&endpoint, &ELECTRICAL_ENERGY_TARIFF, |d| {
        defects.push(format!("{d:?}"))
    });
    assert!(defects.is_empty(), "{defects:?}");
}

#[test]
fn local_generation_available_needs_operate_to_write() {
    use matter_kit::clusters::electrical_grid_conditions::{
        ElectricalGridConditions, LOCAL_GENERATION_AVAILABLE,
    };
    use matter_kit::dm::Privilege;
    let grid = ElectricalGridConditions::conforming(0, &Optional::NONE).unwrap();
    let descriptor = grid.descriptor();
    let attribute = descriptor
        .attributes
        .iter()
        .find(|a| a.id == LOCAL_GENERATION_AVAILABLE)
        .unwrap();
    assert_eq!(attribute.access.write, Some(Privilege::Operate));
    assert_eq!(attribute.access.read, Some(Privilege::View));
}

#[test]
fn a_forecast_too_large_for_the_message_is_resource_exhausted() {
    use matter_kit::clusters::commodity_price::{
        self as cp, CommodityPrice, CommodityPriceDetailBitmap, PricePeriod,
    };
    let conforming = Box::leak(Box::new(
        CommodityPrice::conforming(
            cp::feature::FORECASTING,
            &Optional {
                commands: &[cp::GET_DETAILED_FORECAST_REQUEST],
                ..Optional::NONE
            },
        )
        .unwrap(),
    ));
    let clusters = Box::leak(Box::new([conforming.descriptor()]));
    let endpoints = Box::leak(Box::new([Endpoint::new(1, clusters)]));
    let node = Node::new(endpoints);
    let price = CommodityPrice::new(TariffUnitEnum::KWh, None);
    let periods: Vec<PricePeriod<'static>> = (0..56u32)
        .map(|i| PricePeriod {
            description: Some("a description of thirty-two bytes"),
            ..PricePeriod::at(
                1000 + i * 900,
                (i < 55).then_some(1000 + i * 900 + 899),
                100,
            )
        })
        .collect();
    let periods: &'static [PricePeriod<'static>] = Box::leak(periods.into_boxed_slice());
    assert!(matches!(
        price.load(periods),
        Err(cp::PriceRule::Description(_))
    ));
    let periods: &'static [PricePeriod<'static>] = Box::leak(
        periods
            .iter()
            .map(|p| PricePeriod {
                description: Some("thirty-two bytes, give or take!!"),
                ..*p
            })
            .collect::<Vec<_>>()
            .into_boxed_slice(),
    );
    price.load(periods).unwrap();
    price.tick(1000);
    let resolved = node
        .resolve_command(1, cp::ID, cp::GET_DETAILED_FORECAST_REQUEST)
        .unwrap();
    let mut fields = [0u8; 16];
    let mut w = TlvWriter::new_in(&mut fields, ContainerKind::Structure);
    w.start_structure(Tag::Context(1)).unwrap();
    w.unsigned(
        Tag::Context(0),
        u64::from(CommodityPriceDetailBitmap::DESCRIPTION.bits()),
    )
    .unwrap();
    w.end_container().unwrap();
    let fields = w.finish().unwrap().to_vec();
    let mut buf = vec![0u8; 1024];
    let mut w = TlvWriter::new(&mut buf);
    let status = price
        .invoke(
            &resolved,
            Some(&fields),
            &InteractionContext::new(),
            &mut w,
            Tag::Anonymous,
        )
        .unwrap_err();
    assert_eq!(status.status, Status::ResourceExhausted);
    // Without the descriptions the same forecast fits.
    let mut buf = vec![0u8; 2048];
    let mut w = TlvWriter::new(&mut buf);
    let none = [0x35, 0x01, 0x24, 0x00, 0x00, 0x18];
    assert!(
        price
            .invoke(
                &resolved,
                Some(&none),
                &InteractionContext::new(),
                &mut w,
                Tag::Anonymous
            )
            .is_ok()
    );
}

#[test]
fn a_seasonal_tariff_switches_calendar_period_on_its_start_date() {
    // §9.12.8.3's shape: a flat winter rate, and a flat summer rate from 2025-06-01.
    let start = utc_date(2025, 1, 1) - 3600;
    let summer = utc_date(2025, 6, 1) - 3600;
    let t: &'static Tariff<'static> = Box::leak(Box::new(Tariff {
        day_entries: Box::leak(Box::new([entry(1, 0), entry(2, 0)])),
        day_patterns: Box::leak(Box::new([
            DayPattern {
                id: 1,
                days: Dow::all(),
                entries: &[1],
            },
            DayPattern {
                id: 2,
                days: Dow::all(),
                entries: &[2],
            },
        ])),
        calendar_periods: Box::leak(Box::new([
            CalendarPeriod {
                start: Some(start),
                patterns: &[1],
            },
            CalendarPeriod {
                start: Some(summer),
                patterns: &[2],
            },
        ])),
        individual_days: &[],
        periods: Box::leak(Box::new([
            TariffPeriod {
                label: Some("winter"),
                entries: &[1],
                components: &[0x491],
            },
            TariffPeriod {
                label: Some("summer"),
                entries: &[2],
                components: &[0x494],
            },
        ])),
        ..tou()
    }));
    assert_eq!(t.check(PRICING), Ok(()));
    assert_eq!(price_at(t, cet(2025, 5, 31, 23, 59)), Some(4000));
    assert_eq!(price_at(t, cet(2025, 6, 1, 0, 0)), Some(2500));
    let (when, next) = t.next(cet(2025, 5, 31, 12, 0), CET).unwrap();
    assert_eq!(when, summer);
    assert_eq!(next.entry.day_entry_id, 2);
    // Out of order is refused.
    let reversed = Tariff {
        calendar_periods: Box::leak(Box::new([
            CalendarPeriod {
                start: Some(summer),
                patterns: &[2],
            },
            CalendarPeriod {
                start: Some(start),
                patterns: &[1],
            },
        ])),
        ..*t
    };
    assert_eq!(
        reversed.check(PRICING),
        Err(Rule::Order {
            list: List::CalendarPeriods,
            index: 1
        })
    );
}
