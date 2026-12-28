//! A bridge on real sockets: one Matter node presenting devices it does not contain.
//!
//! ```text
//! cargo run --example bridge --features std
//! chip-tool pairing onnetwork 1 20202021
//! chip-tool onoff on 1 2
//! ```
//!
//! A Zigbee gateway, a Z-Wave hub, a cloud integration. A commissioner sees one node with many
//! endpoints, and Core §9.12 gives them a shape:
//!
//! ```text
//! endpoint 0   Root Node        the node itself
//! endpoint 1   Aggregator       PartsList = [2, 3]
//! endpoint 2     Bridged Node + On/Off Light      "Kitchen"   (a Zigbee bulb)
//! endpoint 3     Bridged Node + On/Off Light      "Hallway"   (a Z-Wave switch)
//! ```
//!
//! Start it with `BRIDGE_LOST=Hallway` and that device does not answer the bridge: the first
//! command to it makes the endpoint unreachable, and the endpoint stays.
//!
//! `MATTER_IFINDEX` and `MATTER_ADVERTISE_ADDR` are as in `examples/light`, which also shows what a
//! light has beside the clusters here.

#![allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::print_stdout,
    clippy::too_many_lines
)]

use matter_kit::attestation::factory::{DevelopmentAttestation, TEST_PRODUCT_ID, TEST_VENDOR_ID};
use matter_kit::clusters::basic_information::Product;
use matter_kit::clusters::bridged_device_basic_information::{
    BridgedDevice, BridgedDeviceBasicInformation,
};
use matter_kit::clusters::general_diagnostics::Uptime;
use matter_kit::clusters::generated::device_types as dt;
use matter_kit::clusters::groupcast::{self, Groupcast};
use matter_kit::clusters::groups::{self, Groups};
use matter_kit::clusters::identify::{Identify, IdentifyHooks, IdentifyTypeEnum};
use matter_kit::clusters::on_off::{self, OnOff, OnOffHooks};
use matter_kit::clusters::scenes::{self, ExtensionFieldSetStruct, SceneHooks, SceneTable, Scenes};
use matter_kit::clusters::{At, Descriptor, Endpoints, descriptor, validate_node};
use matter_kit::config::{Config, DefaultConfig};
use matter_kit::crypto::SoftKeyStore;
use matter_kit::discovery::advertiser::{Advertiser, Identity};
use matter_kit::dm::spec::Optional;
use matter_kit::dm::{DeviceType, Endpoint, Node};
use matter_kit::node::{Mdns, Passcode, Root, Runtime, Tables};
use matter_kit::platform::os::{StdRng, StdTimer, StdUdp, block_on, matter_epoch_seconds};
use matter_kit::tlv::{Tag, TlvList, TlvWriter};

const PASSCODE: u32 = 20_202_021;
const PRODUCT: Product<'static> = Product::new(
    "Example Vendor",
    TEST_VENDOR_ID,
    "matter-kit bridge",
    TEST_PRODUCT_ID,
    "matter-kit-bridge-0001",
);

const ROOT_NODE: &[DeviceType] = &[dt::ROOT_NODE.entry()];
const AGGREGATOR: &[DeviceType] = &[dt::AGGREGATOR.entry()];
/// Two device types on one endpoint: what it is attached to, and what it does.
const BRIDGED_LIGHT: &[DeviceType] = &[dt::BRIDGED_NODE.entry(), dt::ON_OFF_LIGHT.entry()];

const FABRICS: usize = DefaultConfig::FABRICS;
const GROUP_SLOTS: usize = 16;
const GROUPS_PER_FABRIC: usize = 4;
const SCENE_SLOTS: usize = 16;
const SCENE_BYTES: usize = 96;
/// A membership may name both lights.
type GroupcastCluster<'a> =
    Groupcast<'a, DefaultConfig, { groupcast::MIN_MEMBERSHIP_COUNT as usize }, 2>;
type Scene = SceneTable<SCENE_SLOTS, SCENE_BYTES, FABRICS>;
type GroupsCluster<'a> = Groups<'a, GROUP_SLOTS, Identify<'a, Lamp<'a>>, Scene>;
type ScenesCluster<'a> = Scenes<'a, Lamp<'a>, GroupsCluster<'a>, SCENE_SLOTS, SCENE_BYTES, FABRICS>;

/// What the bridge knows about its two devices.
///
/// §9.13.5.1: what a bridge does not know it leaves out, so that a controller can tell "the bridge
/// does not know the vendor" from "the vendor is called nothing". The switch never said who made
/// it, and gets no `VendorID`.
fn known() -> [BridgedDevice<'static>; 2] {
    [
        BridgedDevice {
            vendor_name: Some("Example Lighting"),
            vendor_id: Some(TEST_VENDOR_ID),
            product_name: Some("Zigbee A19"),
            unique_id: Some("zb-0017880103a1b2c3"),
            serial_number: Some("A19-000123"),
            ..BridgedDevice::default()
        },
        BridgedDevice {
            vendor_name: Some("Example Controls"),
            product_name: Some("Z-Wave Switch"),
            // §9.13.5.3: the bridge makes one up for a device that has none. By it a controller
            // knows the switch again after the bridge has numbered its endpoints differently.
            unique_id: Some("zw-generated-7f3a"),
            ..BridgedDevice::default()
        },
    ]
}

fn main() {
    let timer = StdTimer::new();
    let rng = StdRng;
    let matter_socket = StdUdp::bind(matter_kit::PORT).expect("UDP 5540 is free");
    let interface: u32 = env("MATTER_IFINDEX").unwrap_or(1);
    let mdns_socket = StdUdp::bind_mdns(interface).expect("mDNS on that interface");
    let mdns_group = mdns_socket.mdns_group().expect("a multicast group");

    // --- The far side ------------------------------------------------------------------------
    let basics = known().map(|device| BridgedDeviceBasicInformation::new(device, true));
    let lamps = [
        Lamp::new("Kitchen", &basics[0]),
        Lamp::new("Hallway", &basics[1]),
    ];

    // --- Each light's clusters ---------------------------------------------------------------
    // The same four for each, over the scene table that Groups and Scenes share.
    let tables = Tables::<_, _>::new(SoftKeyStore::<8>::new(), StdRng).expect("rng");
    let scene_tables = [Scene::new(true), Scene::new(true)];
    let identify = [&lamps[0], &lamps[1]].map(|l| Identify::new(l, IdentifyTypeEnum::LightOutput));
    let groups: [GroupsCluster<'_>; 2] = [0, 1].map(|i: usize| {
        Groups::with(GROUPS_PER_FABRIC, true, &identify[i], &scene_tables[i])
            .with_keys(&tables.group_keys)
    });
    let scenes: [ScenesCluster<'_>; 2] =
        [0, 1].map(|i: usize| Scenes::new(&scene_tables[i], &groups[i], &lamps[i], true));
    let on_off = [&lamps[0], &lamps[1]].map(|l| OnOff::new(l, on_off::feature::LIGHTING, None));

    // --- The root endpoint -------------------------------------------------------------------
    let attestation = DevelopmentAttestation::generate(
        &mut *tables.keys.borrow_mut(),
        &rng,
        TEST_PRODUCT_ID,
        matter_epoch_seconds(),
    )
    .expect("attestation chain");
    let passcode = Passcode::new(PASSCODE, 10_000, &rng).expect("verifier");
    let diagnostics = Uptime::new(&timer);
    let memberships = (groups[0].on_endpoint(2), groups[1].on_endpoint(3));
    let groupcast = GroupcastCluster::new(&tables.group_keys, groupcast::FEATURE_LISTENER);
    let root = Root::new(
        &tables,
        &PRODUCT,
        attestation.device(),
        &passcode,
        &diagnostics,
    )
    .and_then(|root| root.with_groups(&memberships).with_groupcast(&groupcast))
    .expect("root endpoint");

    // --- What the node says it is ------------------------------------------------------------
    let groupcast_set =
        GroupcastCluster::conforming(groupcast::FEATURE_LISTENER, &Optional::NONE).expect("fits");
    let identify_set =
        Identify::<Lamp<'_>>::conforming(&Identify::<Lamp<'_>>::WITH_TRIGGER_EFFECT).expect("fits");
    let groups_set =
        GroupsCluster::conforming(groups::feature::GROUP_NAMES, &Optional::NONE).expect("fits");
    let on_off_set =
        OnOff::<Lamp<'_>>::conforming(on_off::feature::LIGHTING, &Optional::NONE).expect("fits");
    let scenes_set = ScenesCluster::conforming(
        scenes::feature::SCENE_NAMES,
        &ScenesCluster::WITH_COPY_SCENE,
    )
    .expect("fits");
    // Derived from what the bridge knows, so the two devices have different attribute lists.
    let basic_sets = known().map(|device| {
        let mut optional = [0u32; 16];
        let optional = BridgedDeviceBasicInformation::optional_for(&device, &mut optional);
        BridgedDeviceBasicInformation::conforming(0, &optional).expect("fits")
    });

    let root_clusters = root
        .clusters(&[groupcast_set.descriptor()])
        .expect("root clusters");
    let aggregator_clusters = [descriptor::cluster()];
    let light_clusters = [&basic_sets[0], &basic_sets[1]].map(|basic| {
        [
            identify_set.descriptor(),
            groups_set.descriptor(),
            on_off_set.descriptor(),
            descriptor::cluster(),
            basic.descriptor(),
            scenes_set.descriptor(),
        ]
    });
    let endpoints = [
        Endpoint::new(0, &root_clusters).with_device_types(ROOT_NODE),
        Endpoint::new(1, &aggregator_clusters).with_device_types(AGGREGATOR),
        Endpoint::new(2, &light_clusters[0]).with_device_types(BRIDGED_LIGHT),
        Endpoint::new(3, &light_clusters[1]).with_device_types(BRIDGED_LIGHT),
    ];
    let node = Node::new(&endpoints);
    let mut conformant = true;
    validate_node(&node, |defect| {
        println!("{defect}");
        conformant = false;
    });
    assert!(conformant, "the node breaks the Device Library");

    // --- Endpoint first, cluster second ------------------------------------------------------
    // Four endpoints serve Descriptor and two serve On/Off, so a cluster id alone is no address.
    // §9.13: a bridged endpoint has to be in the PartsList of an Aggregator.
    let light = |i: usize, endpoint| {
        (
            Descriptor::new(node, endpoint),
            &identify[i],
            &groups[i],
            &on_off[i],
            &basics[i],
            &scenes[i],
        )
    };
    let handler = Endpoints((
        At::new(0, root.serving(node, &groupcast)),
        At::new(1, (Descriptor::new(node, 1).with_parts(&[2, 3]),)),
        At::new(2, light(0, 2)),
        At::new(3, light(1, 3)),
    ));
    let device = root.device(node, &handler).expect("a well-formed node");

    let mut runtime = Box::new(Runtime::<DefaultConfig>::new(&rng).expect("rng"));
    let identity = Identity {
        discriminator: 3840,
        vendor_id: TEST_VENDOR_ID,
        product_id: TEST_PRODUCT_ID,
        port: matter_kit::PORT,
    };
    let mut advertiser = Advertiser::<FABRICS, { FABRICS + 1 }>::new(identity, &rng)
        .expect("rng")
        .with_device_type(dt::AGGREGATOR.entry().device_type);
    if let Some(address) = env::<std::net::Ipv6Addr>("MATTER_ADVERTISE_ADDR") {
        advertiser = advertiser.with_address(address.octets()).expect("room");
    }
    println!("matter-kit bridge — UDP {}", matter_kit::PORT);
    println!("  chip-tool pairing onnetwork 1 {PASSCODE}");
    block_on(runtime.run(
        &device,
        &matter_socket,
        Mdns {
            socket: &mdns_socket,
            group: mdns_group,
            interface,
        },
        &mut advertiser,
        &timer,
        |notice| println!("  {notice:?}"),
    ));
}

fn env<T: core::str::FromStr>(name: &str) -> Option<T> {
    std::env::var(name).ok().and_then(|v| v.parse().ok())
}

/// One device on the far side of the bridge. Not a Matter device: it is whatever the bridge
/// talks to, and here that is a line on standard output.
#[derive(Debug)]
struct Lamp<'a> {
    name: &'static str,
    on: core::cell::Cell<bool>,
    lost: bool,
    about: &'a BridgedDeviceBasicInformation<'static>,
}

impl<'a> Lamp<'a> {
    fn new(name: &'static str, about: &'a BridgedDeviceBasicInformation<'static>) -> Self {
        Self {
            name,
            on: core::cell::Cell::new(false),
            lost: env::<String>("BRIDGE_LOST").is_some_and(|lost| lost == name),
            about,
        }
    }
}

impl OnOffHooks for Lamp<'_> {
    fn set(&self, on: bool) {
        self.on.set(on);
        // §9.13.5.2: a device that does not answer keeps its endpoint and is not `Reachable`, so
        // that bindings and scenes that name it are good again when it comes back. The cluster
        // records `ReachableChanged` when the value changes, and only then.
        self.about.set_reachable(!self.lost);
        if self.lost {
            println!("  {} does not answer", self.name);
        } else {
            println!("  {}: {}", self.name, if on { "on" } else { "off" });
        }
    }
}

impl IdentifyHooks for Lamp<'_> {
    fn identifying(&self, on: bool) {
        let what = if on {
            "identifying"
        } else {
            "done identifying"
        };
        println!("  {}: {what}", self.name);
    }
}

impl SceneHooks for Lamp<'_> {
    fn capture(&self, w: &mut TlvWriter<'_>) -> matter_kit::error::Result<()> {
        w.start_structure(Tag::Anonymous)?;
        w.unsigned(Tag::Context(0), u64::from(on_off::ID))?;
        w.start_array(Tag::Context(1))?;
        w.start_structure(Tag::Anonymous)?;
        w.unsigned(Tag::Context(0), u64::from(on_off::ON_OFF))?;
        w.unsigned(Tag::Context(1), u64::from(self.on.get()))?;
        w.end_container()?;
        w.end_container()?;
        w.end_container()
    }

    fn apply<'t>(&self, sets: TlvList<'t, ExtensionFieldSetStruct<'t>>, _transition: u32) {
        for set in sets.iter().flatten().filter(|s| s.cluster_id == on_off::ID) {
            for pair in set.attribute_value_list.iter().flatten() {
                if pair.attribute_id == on_off::ON_OFF {
                    self.set(pair.value_unsigned8.unwrap_or(0) != 0);
                }
            }
        }
    }
}
