//! A commissionable Matter light on real sockets.
//!
//! ```text
//! cargo run --example light --features std
//! chip-tool pairing onnetwork 1 20202021
//! ```
//!
//! Everything here is the *application's*: the product's identity, its attestation material,
//! its clusters and what the lamp does. The sequence every Matter device must keep — sessions,
//! chunked reads, subscriptions and reports, retransmission, the commissioning follow-ups —
//! belongs to [`node::Runtime`], and [`Runtime::run`](node::Runtime::run) is the whole loop.
//!
//! What it is not: a product. It persists nothing across a restart, and its attestation chain is
//! generated at start-up, so a commissioner must be pointed at the root it writes out
//! (`MATTER_PAA_OUT`) or told to skip attestation.
//!
//! `MATTER_IFINDEX` picks the interface to advertise on (default 1, the loopback on most
//! systems); `MATTER_ADVERTISE_ADDR` is the IPv6 address to put in AAAA records.

#![allow(
    clippy::expect_used,
    clippy::print_stdout,
    clippy::too_many_lines,
    clippy::cast_possible_truncation
)]

use matter_kit::attestation::factory::{DevelopmentAttestation, TEST_PRODUCT_ID, TEST_VENDOR_ID};
use matter_kit::clusters::basic_information::{CapabilityMinima, Product};
use matter_kit::clusters::binding::{self, Binding};
use matter_kit::clusters::descriptor::{self, Descriptor};
use matter_kit::clusters::general_diagnostics::Uptime;
use matter_kit::clusters::generated::device_types as dt;
use matter_kit::clusters::groupcast::{self, Groupcast};
use matter_kit::clusters::groups::{self, Groups};
use matter_kit::clusters::identify::{
    EffectIdentifierEnum, EffectVariantEnum, Identify, IdentifyHooks, IdentifyTypeEnum,
};
use matter_kit::clusters::label::{self, FixedLabel, Label, UserLabel};
use matter_kit::clusters::on_off::{self, OnOff, OnOffHooks};
use matter_kit::clusters::scenes::{self, ExtensionFieldSetStruct, SceneHooks, SceneTable, Scenes};
use matter_kit::clusters::{At, Endpoints};
use matter_kit::config::{Config, DefaultConfig};
use matter_kit::crypto::SoftKeyStore;
use matter_kit::discovery::advertiser::{Advertiser, Identity};
use matter_kit::dm::spec::Optional;
use matter_kit::dm::{DeviceType, Endpoint, Node};
use matter_kit::node::{self, Mdns, Passcode, Root, Runtime, Tables};
use matter_kit::platform::os::{StdRng, StdTimer, StdUdp, block_on};

/// The passcode on the device's label.
const PASSCODE: u32 = 20_202_021;
/// §3.9 allows 1 000 to 100 000 PBKDF iterations. The floor is what an offline attack on leaked
/// verifier material is priced at, and the passcode holds about 27 bits; ten times the floor
/// costs a commissioner one derivation per pairing.
const ITERATIONS: u32 = 10_000;
/// §5.1.1.3's 12-bit discriminator.
const DISCRIMINATOR: u16 = 3840;

/// The session table the runtime keeps by default, named so `CapabilityMinima` is derived from
/// the tables that have to honour it rather than typed beside them.
type Sessions = matter_kit::session::SessionTable<DefaultConfig, 16>;

const PRODUCT: Product<'static> = Product::new(
    "Example Vendor",
    TEST_VENDOR_ID,
    "matter-kit light",
    TEST_PRODUCT_ID,
    "matter-kit-light-0001",
)
.with_capability_minima(CapabilityMinima::from_tables::<
    DefaultConfig,
    Sessions,
    node::Subscriptions<DefaultConfig>,
>());

/// What the factory burned in (§9.8).
const FIXED_LABELS: &[Label<'static>] = &[match Label::new("model", "matter-kit") {
    Some(l) => l,
    None => panic!("within §9.7.4.1's 16 characters"),
}];

/// Endpoint 0 is the Root Node; endpoint 1 an On/Off Light (Device Library §4.1). Start-up
/// checks the whole node against both with `validate_node`.
const ROOT_NODE: &[DeviceType] = &[dt::ROOT_NODE.entry()];
const ON_OFF_LIGHT: &[DeviceType] = &[dt::ON_OFF_LIGHT.entry()];

const GROUPS_PER_FABRIC: usize = 4;
const GROUP_SLOTS: usize = 16;
/// §1.4.8.1: "The minimum size of this table ... SHALL be 16".
const SCENE_SLOTS: usize = 16;
const SCENE_BYTES: usize = 128;
const FABRICS: usize = DefaultConfig::FABRICS;
/// §11.27.6.2's floor, and one endpoint per membership: the light has one.
const GROUPCAST_SLOTS: usize = groupcast::MIN_MEMBERSHIP_COUNT as usize;
/// The light's Groups server makes it a listener, its Binding server a sender (Device Library
/// §2.1's `GroupcastListenerCond` and `GroupcastSenderCond`).
const GROUPCAST_FEATURES: u32 = groupcast::FEATURE_LISTENER | groupcast::FEATURE_SENDER;

type GroupcastCluster<'a> = Groupcast<'a, DefaultConfig, GROUPCAST_SLOTS, 1>;

type Scene = SceneTable<SCENE_SLOTS, SCENE_BYTES, FABRICS>;
type GroupsCluster<'a> = Groups<'a, GROUP_SLOTS, Identify<'a, Lamp>, Scene>;
type ScenesCluster<'a> = Scenes<'a, Lamp, GroupsCluster<'a>, SCENE_SLOTS, SCENE_BYTES, FABRICS>;

fn main() {
    let timer = StdTimer::new();
    let rng = StdRng;

    let Ok(matter_socket) = StdUdp::bind(matter_kit::PORT) else {
        println!(
            "could not bind UDP {}; is another Matter node running?",
            matter_kit::PORT
        );
        return;
    };
    let interface: u32 = env("MATTER_IFINDEX").unwrap_or(1);
    let Ok(mdns_socket) = StdUdp::bind_mdns(interface) else {
        println!("could not bind mDNS on interface {interface}");
        return;
    };
    let Some(mdns_group) = mdns_socket.mdns_group() else {
        println!("the mDNS socket has no group to answer on");
        return;
    };

    // --- The root endpoint -------------------------------------------------------------------
    let tables = Tables::<_, _>::new(SoftKeyStore::<8>::new(), StdRng).expect("rng");
    // Made at start-up so the example needs nothing vendored. A product's certificates are
    // written at manufacture, and the key lives in a secure element.
    let attestation = DevelopmentAttestation::generate(
        &mut *tables.keys.borrow_mut(),
        &rng,
        TEST_PRODUCT_ID,
        matter_kit::platform::os::matter_epoch_seconds(),
    )
    .expect("attestation chain");
    publish_root(attestation.paa());
    let passcode = Passcode::new(PASSCODE, ITERATIONS, &rng).expect("verifier");
    let diagnostics = Uptime::new(&timer);
    let bindings = Binding::<DefaultConfig, 8>::new(4);
    let user_labels = UserLabel::<4>::new();
    let groupcast_cluster = GroupcastCluster::new(&tables.group_keys, GROUPCAST_FEATURES);

    // --- The light ------------------------------------------------------------------------------
    let lamp = Lamp::default();
    // `StartUpOnOff` is null — "the previous value" — and this process persists nothing.
    let lamp_cluster = OnOff::new(&lamp, on_off::feature::LIGHTING, None);
    lamp_cluster.start(false);
    // One Scene Table, two clusters: §1.3.7.4 has `RemoveGroup` remove that group's scenes.
    let scene_table = Scene::new(true);
    let identify_cluster = Identify::new(&lamp, IdentifyTypeEnum::LightOutput);
    let groups_cluster: GroupsCluster<'_> =
        Groups::with(GROUPS_PER_FABRIC, true, &identify_cluster, &scene_table)
            .with_keys(&tables.group_keys);
    let scenes_cluster = Scenes::new(&scene_table, &groups_cluster, &lamp, true);
    // Groups stays because the On/Off Light demands it, beside Groupcast.
    let memberships = groups_cluster.on_endpoint(1);

    let root = Root::new(
        &tables,
        &PRODUCT,
        attestation.device(),
        &passcode,
        &diagnostics,
    )
    .and_then(|root| {
        root.with_groups(&memberships)
            .with_groupcast(&groupcast_cluster)
    })
    .expect("root endpoint");

    // --- What the node says it is ---------------------------------------------------------------
    // Descriptors are derived from the specification's own tables: the element set follows the
    // features claimed, so `AttributeList` and what the cluster answers cannot drift apart.
    let groupcast_set =
        GroupcastCluster::conforming(GROUPCAST_FEATURES, &Optional::NONE).expect("Groupcast");
    let identify_set =
        Identify::<Lamp>::conforming(&Identify::<Lamp>::WITH_TRIGGER_EFFECT).expect("Identify");
    let groups_set =
        GroupsCluster::conforming(groups::feature::GROUP_NAMES, &Optional::NONE).expect("Groups");
    let lamp_set =
        OnOff::<Lamp>::conforming(on_off::feature::LIGHTING, &Optional::NONE).expect("On/Off");
    let scenes_set = ScenesCluster::conforming(
        scenes::feature::SCENE_NAMES,
        &ScenesCluster::WITH_COPY_SCENE,
    )
    .expect("Scenes");
    let root_clusters = root
        .clusters(&[
            binding::cluster(),
            label::fixed_cluster(),
            label::user_cluster(),
            groupcast_set.descriptor(),
        ])
        .expect("root clusters");
    // Sorted by cluster id: every lookup binary-searches, and `Root::device` checks it.
    let lamp_clusters = [
        identify_set.descriptor(),
        groups_set.descriptor(),
        lamp_set.descriptor(),
        descriptor::cluster(),
        scenes_set.descriptor(),
    ];
    let endpoints = [
        Endpoint::new(0, &root_clusters).with_device_types(ROOT_NODE),
        Endpoint::new(1, &lamp_clusters).with_device_types(ON_OFF_LIGHT),
    ];
    let node = Node::new(&endpoints);
    // The Device Library's whole-node rules: with Groups on endpoint 1, the root owes Groupcast.
    let mut conformant = true;
    matter_kit::clusters::validate_node(&node, |defect| {
        println!("{defect}");
        conformant = false;
    });
    assert!(conformant, "the node breaks the Device Library");

    let handler = Endpoints((
        At::new(
            0,
            root.serving(
                node,
                (
                    &bindings,
                    FixedLabel::new(FIXED_LABELS),
                    &user_labels,
                    &groupcast_cluster,
                ),
            ),
        ),
        At::new(
            1,
            (
                Descriptor::new(node, 1),
                &identify_cluster,
                &groups_cluster,
                &lamp_cluster,
                &scenes_cluster,
            ),
        ),
    ));
    let device = root.device(node, &handler).expect("a well-formed node");

    let mut runtime = Box::new(
        Runtime::<DefaultConfig>::new(&rng)
            .expect("rng")
            .with_max_paths_per_invoke(PRODUCT.max_paths_per_invoke),
    );
    let identity = Identity {
        discriminator: DISCRIMINATOR,
        vendor_id: TEST_VENDOR_ID,
        product_id: TEST_PRODUCT_ID,
        port: matter_kit::PORT,
    };
    let mut advertiser = Advertiser::<FABRICS, { FABRICS + 1 }>::new(identity, &rng)
        .expect("rng")
        .with_device_type(dt::ON_OFF_LIGHT.entry().device_type);
    if let Some(address) = env::<std::net::Ipv6Addr>("MATTER_ADVERTISE_ADDR") {
        advertiser = advertiser.with_address(address.octets()).expect("room");
    }

    println!(
        "matter-kit light — UDP {}, mDNS on interface {interface}",
        matter_kit::PORT
    );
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

/// A commissioner verifies against a root it already trusts (§6.2.2.3), so this one is written
/// out for it: `chip-tool --paa-trust-store-path` takes a directory of DER.
fn publish_root(paa: &[u8]) {
    let Ok(dir) = std::env::var("MATTER_PAA_OUT") else {
        return;
    };
    let path = std::path::Path::new(&dir).join("matter-kit-dev-paa.der");
    match std::fs::write(&path, paa) {
        Ok(()) => println!("  PAA written to {}", path.display()),
        Err(e) => println!("  could not write the PAA to {} ({e})", path.display()),
    }
}

/// The lamp: a line on standard output. §1.5.7's state machine belongs to the cluster; this is
/// only what a pin, a PWM channel or a DALI bus would be.
#[derive(Debug, Default)]
struct Lamp {
    on: core::cell::Cell<bool>,
}

impl OnOffHooks for Lamp {
    fn set(&self, on: bool) {
        self.on.set(on);
        println!("  light: {}", if on { "on" } else { "off" });
    }
}

impl IdentifyHooks for Lamp {
    fn identifying(&self, on: bool) {
        println!("  identify: {}", if on { "started" } else { "stopped" });
    }

    fn trigger_effect(&self, effect: EffectIdentifierEnum, variant: EffectVariantEnum) {
        println!("  effect: {effect:?} / {variant:?}");
    }
}

impl SceneHooks for Lamp {
    fn capture(&self, w: &mut matter_kit::tlv::TlvWriter<'_>) -> matter_kit::error::Result<()> {
        // On/Off's `OnOff`, the only attribute here with §7.13's Scenes quality, as
        // §1.4.7.3.2's ValueUnsigned8.
        use matter_kit::tlv::Tag;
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

    fn apply<'a>(
        &self,
        sets: matter_kit::tlv::TlvList<'a, ExtensionFieldSetStruct<'a>>,
        transition: u32,
    ) {
        // §1.4.9.12.4: an unknown or missing attribute "SHALL be skipped".
        for set in sets.iter().flatten() {
            if set.cluster_id != on_off::ID {
                continue;
            }
            for pair in set.attribute_value_list.iter().flatten() {
                if pair.attribute_id == on_off::ON_OFF {
                    println!("  scene: over {transition} ms");
                    self.set(pair.value_unsigned8.unwrap_or(0) != 0);
                }
            }
        }
    }
}
