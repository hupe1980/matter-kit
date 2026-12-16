//! Conditions one device type sets on another: a light on endpoint 1 makes Groupcast and
//! Access Control's `AUX` mandatory on endpoint 0 (Matter 1.6.1, Root Node revision 5).

#![cfg(all(feature = "std", feature = "rustcrypto"))]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use matter_kit::clusters::generated::device_types::{self as dt, ALL};
use matter_kit::clusters::groupcast::{FEATURE_LISTENER, Groupcast};
use matter_kit::clusters::{binding, descriptor, validate_node};
use matter_kit::config::DefaultConfig;
use matter_kit::dm::device::{Conditions, NodeConditions, NodeDefect, Reason};
use matter_kit::dm::{ClusterDescriptor, Conformance, DeviceType, Endpoint, Node};
use matter_kit::im::{ClusterId, EndpointId};

const GROUPCAST: ClusterId = 0x0065;
const ACCESS_CONTROL: ClusterId = 0x001F;

fn leak<T>(value: T) -> &'static T {
    Box::leak(Box::new(value))
}

/// Endpoint 0 serving only Descriptor, endpoint `id` claiming `device_type`.
fn node(
    device_types: &[(EndpointId, DeviceType, Vec<ClusterDescriptor<'static>>)],
) -> Node<'static> {
    let mut endpoints = vec![
        Endpoint::new(0, leak([descriptor::cluster()]))
            .with_device_types(leak([dt::ROOT_NODE.entry()])),
    ];
    for (id, device_type, clusters) in device_types {
        let mut clusters = clusters.clone();
        clusters.push(descriptor::cluster());
        clusters.sort_by_key(|c| c.id);
        endpoints.push(Endpoint::new(*id, leak(clusters)).with_device_types(leak([*device_type])));
    }
    Node::new(leak(endpoints))
}

/// The root endpoint's Groupcast defects, with the condition and the endpoint that set it.
fn root_groupcast(node: &Node<'_>) -> Vec<(ClusterId, &'static str, Option<EndpointId>)> {
    let mut found = Vec::new();
    validate_node(node, |defect| {
        if let NodeDefect::Furnishing {
            endpoint: 0,
            defect,
            because: Some((condition, reason)),
            ..
        } = defect
        {
            let cluster = match defect {
                matter_kit::dm::device::Defect::MissingCluster(c)
                | matter_kit::dm::device::Defect::MissingFeature { cluster: c, .. } => c,
                _ => return,
            };
            let by = match reason {
                Reason::DeviceType { endpoint, .. } | Reason::Cluster { endpoint, .. } => {
                    Some(endpoint)
                }
                Reason::Icd => None,
            };
            found.push((cluster, condition, by));
        }
    });
    found
}

/// Whether a device type's own requirement makes a Groupcast condition hold on an Active node.
fn sets_groupcast(device_type: &dm_device::DeviceType) -> bool {
    device_type.sets.iter().any(|r| {
        r.condition.starts_with("Groupcast")
            && r.conform.clauses[0].verdict == Conformance::Mandatory
    })
}

use matter_kit::dm::device as dm_device;

#[test]
fn every_groupcast_device_type_demands_groupcast_on_the_root() {
    let setters: Vec<_> = ALL.iter().filter(|d| sets_groupcast(d)).collect();
    // 1.6.1: 25 device types name a Groupcast condition. 13 make it mandatory (three of them
    // only on an Active node); the switches, sensors and appliances leave it optional.
    assert_eq!(
        setters.len(),
        13,
        "{:?}",
        setters.iter().map(|d| d.name).collect::<Vec<_>>()
    );
    for device_type in setters {
        let node = node(&[(1, device_type.entry(), Vec::new())]);
        let found = root_groupcast(&node);
        assert!(
            found
                .iter()
                .any(|(c, _, by)| *c == GROUPCAST && *by == Some(1)),
            "{}: {found:?}",
            device_type.name
        );
    }
}

#[test]
fn a_light_names_the_cluster_the_feature_and_itself() {
    let node = node(&[(1, dt::ON_OFF_LIGHT.entry(), Vec::new())]);
    let mut text = Vec::new();
    validate_node(&node, |d| text.push(d.to_string()));
    assert!(text.iter().any(|t| t
        == "endpoint 0 (Root Node): Groupcast (0x0065) is required and not served, because GroupcastListenerCond holds: endpoint 1 claims On/Off Light"),
        "{text:#?}");
    // With Access Control served but without AUX, the feature is what is named.
    let mut root = vec![
        descriptor::cluster(),
        matter_kit::clusters::access_control::cluster(),
    ];
    root.sort_by_key(|c| c.id);
    let endpoints = leak([
        Endpoint::new(0, leak(root)).with_device_types(leak([dt::ROOT_NODE.entry()])),
        Endpoint::new(1, leak([descriptor::cluster()]))
            .with_device_types(leak([dt::ON_OFF_LIGHT.entry()])),
    ]);
    let found = root_groupcast(&Node::new(endpoints));
    assert!(
        found.iter().any(|(c, cond, by)| *c == ACCESS_CONTROL
            && *cond == "GroupcastListenerCond"
            && *by == Some(1)),
        "{found:?}"
    );
}

#[test]
fn an_optional_setter_demands_nothing_by_itself() {
    for device_type in ALL.iter().filter(|d| {
        d.sets.iter().any(|r| r.condition.starts_with("Groupcast")) && !sets_groupcast(d)
    }) {
        let node = node(&[(1, device_type.entry(), Vec::new())]);
        assert!(
            !root_groupcast(&node)
                .iter()
                .any(|(c, _, _)| *c == GROUPCAST),
            "{}",
            device_type.name
        );
    }
}

#[test]
fn a_root_node_alone_demands_nothing() {
    let node = node(&[]);
    assert!(root_groupcast(&node).is_empty());
    let conditions = NodeConditions::new(&node, dt::find);
    assert_eq!(
        conditions.holds(0x0016, "GroupcastListenerCond"),
        Some(false)
    );
    assert_eq!(conditions.holds(0x0016, "Active"), Some(true));
    assert_eq!(conditions.holds(0x0016, "CustomNetworkConfig"), None);
}

#[test]
fn a_groups_server_makes_the_node_a_listener() {
    let groups = leak(
        matter_kit::clusters::groups::Groups::<4>::conforming(
            0,
            &matter_kit::dm::spec::Optional::NONE,
        )
        .unwrap(),
    )
    .descriptor();
    // A device type that sets nothing, serving Groups anyway.
    let node = node(&[(1, dt::TEMPERATURE_SENSOR.entry(), vec![groups])]);
    let conditions = NodeConditions::new(&node, dt::find);
    assert!(matches!(
        conditions.why(0x0016, "GroupcastListenerCond"),
        Some((
            true,
            Some(Reason::Cluster {
                endpoint: 1,
                cluster: 0x0004
            })
        ))
    ));
}

#[test]
fn a_binding_server_makes_the_node_a_sender() {
    let node = node(&[(1, dt::TEMPERATURE_SENSOR.entry(), vec![binding::cluster()])]);
    let found = root_groupcast(&node);
    assert!(
        found.iter().any(|(c, cond, by)| *c == GROUPCAST
            && *cond == "GroupcastSenderCond"
            && *by == Some(1)),
        "{found:?}"
    );
}

#[test]
fn a_listener_with_groupcast_lacks_only_what_it_lacks() {
    let groupcast = leak(
        Groupcast::<DefaultConfig, 4, 4>::conforming(
            FEATURE_LISTENER,
            &matter_kit::dm::spec::Optional::NONE,
        )
        .unwrap(),
    )
    .descriptor();
    let mut root = vec![descriptor::cluster(), groupcast];
    root.sort_by_key(|c| c.id);
    let endpoints = leak([
        Endpoint::new(0, leak(root)).with_device_types(leak([dt::ROOT_NODE.entry()])),
        Endpoint::new(1, leak([descriptor::cluster()]))
            .with_device_types(leak([dt::ON_OFF_LIGHT.entry()])),
    ]);
    let found = root_groupcast(&Node::new(endpoints));
    assert!(!found.iter().any(|(c, _, _)| *c == GROUPCAST), "{found:?}");
}

#[test]
fn an_optional_condition_requirement_stays_unknown() {
    // Door Lock Controller may set GroupcastSenderCond; it does not have to.
    let node = node(&[(1, dt::DOOR_LOCK_CONTROLLER.entry(), Vec::new())]);
    let conditions = NodeConditions::new(&node, dt::find);
    assert_eq!(conditions.holds(0x0016, "GroupcastSenderCond"), None);
}

#[test]
fn a_bridged_light_makes_the_bridge_a_listener() {
    let endpoints = leak([
        Endpoint::new(0, leak([descriptor::cluster()]))
            .with_device_types(leak([dt::ROOT_NODE.entry()])),
        Endpoint::new(1, leak([descriptor::cluster()]))
            .with_device_types(leak([dt::AGGREGATOR.entry()])),
        Endpoint::new(3, leak([descriptor::cluster()]))
            .with_device_types(leak([dt::BRIDGED_NODE.entry(), dt::ON_OFF_LIGHT.entry()])),
    ]);
    let found = root_groupcast(&Node::new(endpoints));
    assert!(
        found
            .iter()
            .any(|(c, _, by)| *c == GROUPCAST && *by == Some(3)),
        "{found:?}"
    );
}

#[test]
fn an_icd_is_not_active() {
    let icd = matter_kit::dm::spec::Conforming::<8, 8, 4, 2>::new(
        &matter_kit::clusters::generated::icd_management::CLUSTER,
        1 << 2,
        &matter_kit::dm::spec::Optional::NONE,
    );
    let icd = leak(icd.unwrap());
    let mut root = vec![descriptor::cluster(), icd.descriptor()];
    root.sort_by_key(|c| c.id);
    let endpoints =
        leak([Endpoint::new(0, leak(root)).with_device_types(leak([dt::ROOT_NODE.entry()]))]);
    let node = Node::new(endpoints);
    let conditions = NodeConditions::new(&node, dt::find);
    assert_eq!(conditions.holds(0x0016, "Active"), Some(false));
    assert_eq!(conditions.holds(0x0016, "LIT"), Some(true));
    assert_eq!(conditions.holds(0x0016, "SIT"), Some(false));
}

#[test]
fn a_stale_revision_and_an_unknown_type_are_named() {
    let endpoints = leak([
        Endpoint::new(0, leak([descriptor::cluster()])).with_device_types(leak([
            DeviceType::new(0x0016, 3),
            DeviceType::new(0x7777, 1),
            DeviceType::new(0xFFF1_0001, 1),
        ])),
    ]);
    let mut text = Vec::new();
    validate_node(&Node::new(endpoints), |d| text.push(d.to_string()));
    assert!(
        text.contains(
            &"endpoint 0 claims Root Node at revision 3; the Device Library defines revision 5"
                .to_owned()
        ),
        "{text:#?}"
    );
    assert!(
        text.contains(
            &"endpoint 0 claims device type 0x7777, which the Device Library does not define"
                .to_owned()
        )
    );
    assert!(!text.iter().any(|t| t.contains("0xfff10001")));
}
