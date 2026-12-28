//! Energy devices as an energy manager finds them: Device Library §14.1–§14.5 compositions,
//! located and validated from descriptor facts alone.
//!
//! Most nodes here are built from the composition tables themselves, so every row of every
//! table is exercised: the full node is clean, and taking away any required component or
//! cluster is named as a defect.

#![cfg(feature = "std")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation
)]

use matter_kit::clusters::descriptor::SemanticTag;
use matter_kit::clusters::generated::{
    self, device_types as dt,
    namespaces::{common_position as pos, electrical_measurement as em},
};
use matter_kit::dm::spec::{Conforming, Optional};
use matter_kit::dm::{DeviceType, Endpoint};
use matter_kit::energy::{
    self, Composition, Defect, EndpointFacts, Kind, Presence, SensorRole, Tag, compositions,
};
use matter_kit::im::{ClusterId, EndpointId};

fn leak<T>(items: Vec<T>) -> &'static [T] {
    Box::leak(items.into_boxed_slice())
}

fn types(device_type: u32) -> &'static [DeviceType] {
    leak(vec![DeviceType::new(device_type, 1)])
}

fn tag(t: Tag) -> SemanticTag<'static> {
    SemanticTag {
        mfg_code: None,
        namespace_id: t.namespace,
        tag: t.tag,
        label: None,
    }
}

/// A tag of some other namespace: enough for a `TagList`, and no role.
const LEFT: Tag = Tag {
    namespace: pos::ID,
    tag: pos::LEFT,
};

fn phase(n: u8) -> Tag {
    Tag {
        namespace: em::ID,
        tag: [em::AC_PHASE1, em::AC_PHASE2, em::AC_PHASE3][usize::from(n - 1)],
    }
}

/// A node of one composed device at endpoint 1, with a component per row of its table that
/// `keep` accepts, each serving the clusters its row needs (less any `drop` names).
fn build(
    composition: &Composition,
    keep: impl Fn(usize) -> bool,
    drop: Option<(usize, ClusterId)>,
) -> Vec<EndpointFacts<'static>> {
    let mut node = Vec::new();
    let mut parts = Vec::new();
    for (row, component) in composition.components.iter().enumerate() {
        if !keep(row) {
            continue;
        }
        let id = EndpointId::try_from(row + 2).unwrap();
        parts.push(id);
        let servers: Vec<ClusterId> = component
            .needs
            .iter()
            .map(|n| n.cluster)
            .filter(|c| drop != Some((row, *c)))
            .collect();
        // An untagged sensor is the whole device's; any other tag would make it a part's.
        let tags = match component.tag {
            None if component.device_type == dt::ELECTRICAL_SENSOR.id => vec![],
            named => vec![tag(named.unwrap_or(LEFT))],
        };
        node.push(
            EndpointFacts::new(id, types(component.device_type), leak(servers))
                .with_tags(leak(tags)),
        );
    }
    let composed =
        EndpointFacts::new(1, types(composition.device_type), &[]).with_parts(leak(parts));
    node.insert(0, composed);
    node
}

fn defects(node: &[EndpointFacts<'_>]) -> Vec<Defect> {
    let mut found = Vec::new();
    energy::validate(node, |d| found.push(d));
    found
}

fn required(composition: &Composition, row: usize) -> bool {
    matches!(
        composition.components[row].presence,
        Presence::Mandatory | Presence::UnlessClientOf(_)
    )
}

#[test]
fn every_composition_built_from_its_table_is_clean() {
    for composition in compositions::ALL {
        // A nested composed device (a hybrid battery's Solar Power) is a device of its own,
        // with its own table; it is left out here.
        let flat = |row: usize| Kind::of(composition.components[row].device_type).is_none();
        let node = build(composition, flat, None);
        let device = energy::devices(&node).next().unwrap();
        assert_eq!(Kind::of(composition.device_type), Some(device.kind()));
        assert_eq!(defects(&node), [], "{:#06x}", composition.device_type);
    }
}

#[test]
fn removing_any_required_component_is_named() {
    for composition in compositions::ALL {
        for (row, component) in composition.components.iter().enumerate() {
            if !required(composition, row) {
                continue;
            }
            let node = build(composition, |r| r != row, None);
            let expected = Defect::MissingComponent {
                device: 1,
                device_type: component.device_type,
                tag: component.tag,
            };
            assert!(
                defects(&node).contains(&expected),
                "{:#06x} row {row}: {:?}",
                composition.device_type,
                defects(&node)
            );
        }
    }
}

#[test]
fn removing_any_required_cluster_is_named() {
    let tag_list = (
        generated::descriptor::ID,
        generated::descriptor::feature::TAG_LIST,
    );
    for composition in compositions::ALL {
        for (row, component) in composition.components.iter().enumerate() {
            for need in component.needs {
                if (need.cluster, need.features) == tag_list {
                    continue;
                }
                let node = build(composition, |_| true, Some((row, need.cluster)));
                let id = EndpointId::try_from(row + 2).unwrap();
                let expected = Defect::MissingCluster {
                    component: id,
                    cluster: need.cluster,
                };
                assert!(
                    defects(&node).contains(&expected),
                    "{:#06x} row {row} cluster {:#06x}: {:?}",
                    composition.device_type,
                    need.cluster,
                    defects(&node)
                );
            }
        }
    }
}

/// Battery Storage as DL §14.4.6 draws it: two Power Sources and two Electrical Sensors told
/// apart by tag, and a Device Energy Management.
fn battery_endpoints() -> [EndpointFacts<'static>; 6] {
    [
        EndpointFacts::new(1, types(dt::BATTERY_STORAGE.id), &[]).with_parts(&[2, 3, 4, 5, 6]),
        EndpointFacts::new(2, types(dt::POWER_SOURCE.id), &[])
            .with_tags(leak(vec![tag(Tag::GRID)])),
        EndpointFacts::new(3, types(dt::POWER_SOURCE.id), &[])
            .with_tags(leak(vec![tag(Tag::BATTERY)])),
        EndpointFacts::new(4, types(dt::ELECTRICAL_SENSOR.id), &[])
            .with_tags(leak(vec![tag(Tag::GRID), tag(Tag::AC)])),
        EndpointFacts::new(5, types(dt::ELECTRICAL_SENSOR.id), &[])
            .with_tags(leak(vec![tag(Tag::BATTERY), tag(Tag::DC)])),
        EndpointFacts::new(6, types(dt::DEVICE_ENERGY_MANAGEMENT.id), &[]),
    ]
}

fn permutations(n: usize) -> Vec<Vec<usize>> {
    if n == 0 {
        return vec![vec![]];
    }
    let mut out = Vec::new();
    for rest in permutations(n - 1) {
        for at in 0..=rest.len() {
            let mut p = rest.clone();
            p.insert(at, n - 1);
            out.push(p);
        }
    }
    out
}

#[test]
fn battery_roles_do_not_depend_on_endpoint_order() {
    let endpoints = battery_endpoints();
    for order in permutations(6) {
        let node: Vec<_> = order.iter().map(|i| endpoints[*i]).collect();
        let devices: Vec<_> = energy::devices(&node).collect();
        assert_eq!(devices.len(), 1);
        let battery = devices[0];
        assert_eq!(battery.kind(), Kind::BatteryStorage);
        assert_eq!(battery.grid_source(), Some(2));
        assert_eq!(battery.battery_source(), Some(3));
        assert_eq!(battery.grid_sensor(), Some(4));
        assert_eq!(battery.battery_sensor(), Some(5));
        assert_eq!(battery.energy_management(), Some(6));
    }
}

#[test]
fn a_parts_list_that_loops_or_names_strangers_still_terminates() {
    let mut node = battery_endpoints().to_vec();
    // Endpoint 1 names itself, an endpoint the node does not have, and endpoint 2 names 1 back.
    node[0] = node[0].with_parts(&[1, 2, 3, 4, 5, 6, 99, 2]);
    node[1] = node[1].with_parts(&[1]);
    let battery = energy::devices(&node).next().unwrap();
    let ids: Vec<_> = battery.components().map(EndpointFacts::id).collect();
    assert!(!ids.contains(&1) && !ids.contains(&99));
    assert_eq!(battery.battery_sensor(), Some(5));
    let _ = defects(&node);
}

#[test]
fn a_manufacturer_tag_is_not_a_battery_tag() {
    let mut node = battery_endpoints().to_vec();
    let vendor = SemanticTag {
        mfg_code: Some(matter_kit::msg::VendorId(0xFFF1)),
        ..tag(Tag::BATTERY)
    };
    node[4] =
        EndpointFacts::new(5, types(dt::ELECTRICAL_SENSOR.id), &[]).with_tags(leak(vec![vendor]));
    let battery = energy::devices(&node).next().unwrap();
    assert_eq!(battery.battery_sensor(), None);
    assert!(defects(&node).contains(&Defect::MissingComponent {
        device: 1,
        device_type: dt::ELECTRICAL_SENSOR.id,
        tag: Some(Tag::BATTERY),
    }));
}

#[test]
fn two_battery_sensors_are_a_defect_not_a_guess() {
    let mut node = battery_endpoints().to_vec();
    node[0] = node[0].with_parts(&[2, 3, 4, 5, 6, 7]);
    node.push(
        EndpointFacts::new(7, types(dt::ELECTRICAL_SENSOR.id), &[])
            .with_tags(leak(vec![tag(Tag::BATTERY)])),
    );
    let battery = energy::devices(&node).next().unwrap();
    assert_eq!(battery.battery_sensor(), None);
    assert!(defects(&node).contains(&Defect::AmbiguousComponent {
        device: 1,
        device_type: dt::ELECTRICAL_SENSOR.id,
        tag: Some(Tag::BATTERY),
    }));
}

#[test]
fn a_light_beside_an_evse_is_not_an_energy_device() {
    let dem = [generated::device_energy_management::ID];
    let node = [
        EndpointFacts::new(1, types(dt::ENERGY_EVSE.id), &dem).with_parts(&[2]),
        EndpointFacts::new(2, types(dt::ELECTRICAL_SENSOR.id), &[]),
        EndpointFacts::new(3, types(dt::ON_OFF_LIGHT.id), &[]),
    ];
    let devices: Vec<_> = energy::devices(&node).collect();
    assert_eq!(devices.len(), 1);
    assert_eq!(devices[0].kind(), Kind::Evse);
    assert_eq!(devices[0].grid_sensor(), Some(2));
    // EVSE serving Device Energy Management on its own endpoint.
    assert_eq!(devices[0].energy_management(), Some(1));
}

#[test]
fn a_grid_meter_shared_by_two_devices_is_a_component_of_both() {
    let node = [
        EndpointFacts::new(1, types(dt::ENERGY_EVSE.id), &[]).with_parts(&[3]),
        EndpointFacts::new(2, types(dt::HEAT_PUMP.id), &[]).with_parts(&[3]),
        EndpointFacts::new(3, types(dt::ELECTRICAL_SENSOR.id), &[]),
    ];
    let devices: Vec<_> = energy::devices(&node).collect();
    assert_eq!(devices.len(), 2);
    assert!(devices.iter().all(|d| d.grid_sensor() == Some(3)));
}

#[test]
fn a_hybrid_batterys_solar_parts_are_not_the_batterys() {
    // Full-family PartsList (Core §9.2): endpoint 1 lists every descendant, including the
    // Solar Power's own sensor at 8.
    let mut node = battery_endpoints().to_vec();
    node[0] = node[0].with_parts(&[2, 3, 4, 5, 6, 7, 8]);
    node.push(EndpointFacts::new(7, types(dt::SOLAR_POWER.id), &[]).with_parts(&[8]));
    node.push(EndpointFacts::new(8, types(dt::ELECTRICAL_SENSOR.id), &[]));
    let battery = energy::devices(&node)
        .find(|d| d.kind() == Kind::BatteryStorage)
        .unwrap();
    assert!(battery.sensors().all(|(_, id)| id != 8));
    assert_eq!(battery.grid_sensor(), Some(4));
    let solar = battery.solar().unwrap();
    assert_eq!(solar.grid_sensor(), Some(8));
}

#[test]
fn a_heat_pumps_phase_sensors_are_found_by_tag() {
    let mut node =
        vec![EndpointFacts::new(1, types(dt::HEAT_PUMP.id), &[]).with_parts(&[2, 3, 4, 5])];
    node.push(EndpointFacts::new(2, types(dt::ELECTRICAL_SENSOR.id), &[]));
    for n in 1..=3u8 {
        node.push(
            EndpointFacts::new(
                EndpointId::from(n + 2),
                types(dt::ELECTRICAL_SENSOR.id),
                &[],
            )
            .with_tags(leak(vec![tag(phase(n))])),
        );
    }
    let pump = energy::devices(&node).next().unwrap();
    assert_eq!(pump.grid_sensor(), Some(2));
    for n in 1..=3u8 {
        assert_eq!(pump.phase_sensor(n), Some(EndpointId::from(n + 2)));
    }
    let roles: Vec<_> = pump.sensors().map(|(role, _)| role).collect();
    assert!(roles.contains(&SensorRole::Phase(2)));
}

#[test]
fn a_served_node_is_checked_down_to_features_and_attributes() {
    // A Battery Storage whose Device Energy Management lacks PowerAdjustment.
    let dem = Box::leak(Box::new(
        Conforming::<8, 8, 0, 4>::new(
            &generated::device_energy_management::CLUSTER,
            0,
            &Optional::NONE,
        )
        .unwrap(),
    ));
    let clusters = leak(vec![dem.descriptor()]);
    let endpoint: &'static Endpoint<'static> = Box::leak(Box::new(
        Endpoint::new(6, clusters).with_device_types(types(dt::DEVICE_ENERGY_MANAGEMENT.id)),
    ));
    let mut node = build(&compositions::BATTERY_STORAGE, |_| true, None);
    let row = compositions::BATTERY_STORAGE
        .components
        .iter()
        .position(|c| c.device_type == dt::DEVICE_ENERGY_MANAGEMENT.id)
        .unwrap();
    let id = EndpointId::try_from(row + 2).unwrap();
    let at = node.iter().position(|f| f.id() == id).unwrap();
    node[at] = EndpointFacts::served(endpoint);
    let parts: Vec<_> = node[1..].iter().map(EndpointFacts::id).collect();
    node[0] = node[0].with_parts(leak(parts));
    assert!(defects(&node).contains(&Defect::MissingFeature {
        component: 6,
        cluster: generated::device_energy_management::ID,
        features: generated::device_energy_management::feature::POWER_ADJUSTMENT,
    }));
}

#[test]
fn a_heat_pumps_thermostat_water_heater_and_temperature_sensors_are_found() {
    let node = [
        EndpointFacts::new(1, types(dt::HEAT_PUMP.id), &[]).with_parts(&[2, 3, 4, 5, 6]),
        EndpointFacts::new(2, types(dt::THERMOSTAT.id), &[]),
        EndpointFacts::new(3, types(dt::WATER_HEATER.id), &[]).with_parts(&[6]),
        EndpointFacts::new(4, types(dt::TEMPERATURE_SENSOR.id), &[])
            .with_tags(leak(vec![tag(LEFT)])),
        EndpointFacts::new(5, types(dt::TEMPERATURE_SENSOR.id), &[]),
        EndpointFacts::new(6, types(dt::ELECTRICAL_SENSOR.id), &[]),
    ];
    let pump = energy::devices(&node)
        .find(|d| d.kind() == Kind::HeatPump)
        .unwrap();
    assert_eq!(pump.thermostat(), Some(2));
    assert_eq!(pump.water_heater(), Some(3));
    assert_eq!(pump.temperature_sensors().collect::<Vec<_>>(), [4, 5]);
    // The water heater's own sensor is not the heat pump's.
    assert_eq!(pump.grid_sensor(), None);
}

/// Device Library Figure 18: one endpoint is the Solar Power device, its Power Source, its
/// Electrical Sensor and its Device Energy Management device.
#[test]
fn the_composed_endpoint_may_carry_its_utility_devices_itself() {
    let grid = leak(vec![tag(Tag::GRID)]);
    let clusters = leak(vec![
        generated::descriptor::ID,
        generated::power_source::ID,
        generated::electrical_power_measurement::ID,
        generated::electrical_energy_measurement::ID,
        generated::device_energy_management::ID,
    ]);
    let all = leak(vec![
        dt::SOLAR_POWER.entry(),
        dt::POWER_SOURCE.entry(),
        dt::ELECTRICAL_SENSOR.entry(),
        dt::DEVICE_ENERGY_MANAGEMENT.entry(),
    ]);
    let node = [EndpointFacts::new(1, all, clusters).with_tags(grid)];
    assert_eq!(defects(&node), []);
    let solar = energy::devices(&node).next().unwrap();
    assert_eq!(solar.grid_source(), Some(1));
    assert_eq!(solar.grid_sensor(), Some(1));
    assert_eq!(solar.energy_management(), Some(1));
}

/// Device Library Figure 21: the battery's grid side is on the composed endpoint, its own side
/// on a part.
#[test]
fn a_batterys_two_sides_may_be_the_composed_endpoint_and_one_part() {
    let clusters = leak(vec![
        generated::descriptor::ID,
        generated::power_source::ID,
        generated::electrical_power_measurement::ID,
        generated::electrical_energy_measurement::ID,
        generated::device_energy_management::ID,
    ]);
    let grid_side = leak(vec![
        dt::BATTERY_STORAGE.entry(),
        dt::POWER_SOURCE.entry(),
        dt::ELECTRICAL_SENSOR.entry(),
        dt::DEVICE_ENERGY_MANAGEMENT.entry(),
    ]);
    let battery_side = leak(vec![
        dt::POWER_SOURCE.entry(),
        dt::ELECTRICAL_SENSOR.entry(),
    ]);
    let node = [
        EndpointFacts::new(1, grid_side, clusters)
            .with_parts(&[2])
            .with_tags(leak(vec![tag(Tag::GRID)])),
        EndpointFacts::new(2, battery_side, clusters).with_tags(leak(vec![tag(Tag::BATTERY)])),
    ];
    assert_eq!(defects(&node), []);
    let battery = energy::devices(&node).next().unwrap();
    assert_eq!(battery.grid_sensor(), Some(1));
    assert_eq!(battery.battery_sensor(), Some(2));
    assert_eq!(battery.battery_source(), Some(2));
}

/// §14.5.6.3 tags a heat pump's Power Source `Grid`, and §14.5.6.2's rules are for "Any
/// Thermostat", not for one of them.
#[test]
fn a_heat_pumps_source_is_the_grid_and_every_thermostat_is_labelled() {
    use generated::{
        descriptor, device_energy_management as dem, electrical_energy_measurement as eem,
        electrical_power_measurement as epm, power_source, thermostat, user_label,
    };
    let left = leak(vec![tag(LEFT)]);
    let labelled = leak(vec![thermostat::ID, descriptor::ID, user_label::ID]);
    let pump = |source: Tag, second: &'static [ClusterId]| {
        [
            EndpointFacts::new(1, types(dt::HEAT_PUMP.id), &[]).with_parts(&[2, 3, 4, 5, 6]),
            EndpointFacts::new(
                2,
                types(dt::POWER_SOURCE.id),
                &[power_source::ID, descriptor::ID],
            )
            .with_tags(leak(vec![tag(source)])),
            EndpointFacts::new(3, types(dt::DEVICE_ENERGY_MANAGEMENT.id), &[dem::ID]),
            EndpointFacts::new(4, types(dt::ELECTRICAL_SENSOR.id), &[epm::ID, eem::ID]),
            EndpointFacts::new(5, types(dt::THERMOSTAT.id), labelled).with_tags(left),
            EndpointFacts::new(6, types(dt::THERMOSTAT.id), second).with_tags(left),
        ]
    };
    assert_eq!(defects(&pump(Tag::GRID, labelled)), []);
    assert_eq!(
        defects(&pump(Tag::BATTERY, labelled)),
        [Defect::MissingComponent {
            device: 1,
            device_type: dt::POWER_SOURCE.id,
            tag: Some(Tag::GRID),
        }]
    );
    assert_eq!(
        defects(&pump(Tag::GRID, &[thermostat::ID, descriptor::ID])),
        [Defect::MissingCluster {
            component: 6,
            cluster: user_label::ID,
        }]
    );
}

#[test]
fn a_phase_sensor_does_not_stand_in_for_the_whole_device() {
    use generated::{
        device_energy_management as dem, electrical_energy_measurement as eem,
        electrical_power_measurement as epm, power_source,
    };
    let node = [
        EndpointFacts::new(1, types(dt::ENERGY_EVSE.id), &[]).with_parts(&[2, 3, 4]),
        EndpointFacts::new(2, types(dt::POWER_SOURCE.id), &[power_source::ID]),
        EndpointFacts::new(3, types(dt::DEVICE_ENERGY_MANAGEMENT.id), &[dem::ID]),
        EndpointFacts::new(4, types(dt::ELECTRICAL_SENSOR.id), &[epm::ID, eem::ID])
            .with_tags(leak(vec![tag(phase(1))])),
    ];
    assert_eq!(
        defects(&node),
        [Defect::MissingComponent {
            device: 1,
            device_type: dt::ELECTRICAL_SENSOR.id,
            tag: None,
        }]
    );
}

/// §14.1.6.2: an EVSE that discharges the car has to be adjustable.
#[test]
fn a_bidirectional_evse_owes_power_adjustment() {
    use generated::{device_energy_management as dem, energy_evse as evse};
    let served = |features: u32, adjusts: u32| {
        let charger = Box::leak(Box::new(
            Conforming::<24, 8, 0, 8>::new(&evse::CLUSTER, features, &Optional::NONE).unwrap(),
        ));
        let management = Box::leak(Box::new(
            Conforming::<8, 8, 0, 4>::new(
                &dem::CLUSTER,
                dem::feature::POWER_FORECAST_REPORTING | adjusts,
                &Optional::NONE,
            )
            .unwrap(),
        ));
        let ends = leak(vec![
            Endpoint::new(1, leak(vec![charger.descriptor()]))
                .with_device_types(types(dt::ENERGY_EVSE.id)),
            Endpoint::new(3, leak(vec![management.descriptor()]))
                .with_device_types(types(dt::DEVICE_ENERGY_MANAGEMENT.id)),
        ]);
        let node = [
            EndpointFacts::served(&ends[0]).with_parts(&[3]),
            EndpointFacts::served(&ends[1]),
        ];
        defects(&node).contains(&Defect::MissingFeature {
            component: 3,
            cluster: dem::ID,
            features: dem::feature::POWER_ADJUSTMENT,
        })
    };
    assert!(served(evse::feature::V2_X, 0));
    assert!(!served(evse::feature::V2_X, dem::feature::POWER_ADJUSTMENT));
    assert!(!served(0, 0));
}
