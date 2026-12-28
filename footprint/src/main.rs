//! What the stack costs on a part, measured by linking it.
//!
//! The README says this crate scales down to a 256 KB-RAM, 1 MB-flash microcontroller. That
//! claim was made for a long time on the strength of `cargo build --target
//! thumbv7em-none-eabihf` succeeding, which proves the crate *compiles* for the part and says
//! nothing about whether it fits on one. Compiling is not fitting.
//!
//! So this is a firmware image: `cortex-m-rt`'s entry point, a linker script with an
//! nRF52840's memory, and a light assembled out of the crate the way a product would assemble
//! it: `node::Root` on endpoint 0, an On/Off Light on endpoint 1, `node::Runtime` with its
//! default sizes behind them, and the mDNS responder. `footprint/run.sh` links it and reads the sections out with `llvm-size`.
//!
//! # What the numbers do and do not include
//!
//! They are **the stack and nothing else**: no radio. A shipping Thread light also carries
//! OpenThread and a BLE host, and those are the larger half of the flash on any Matter device.
//! rs-matter publishes ~600–650 KB of flash and ~60 KB of `.bss` on this part *with Thread and
//! BLE*, so the two numbers are not comparable as they stand and this file says so rather than
//! quietly inviting the comparison.
//!
//! Nor do they include the call stack, which the linker cannot see.
//!
//! `.bss` here is what the node's tables cost at the `Config` below — every one of them is a
//! fixed-capacity array, so the figure moves with `FABRICS`, `SESSIONS` and the rest, and is a
//! property of the configuration rather than of the crate. The tables are in `static`s, which
//! is both what firmware does and the only way a linker can report them: this crate holds no
//! global state of its own, so a node whose tables live on the stack has a `.bss` of zero and
//! a RAM cost nobody has measured.
//!
//! # Why it calls things
//!
//! A linker drops what nothing reaches. So the node is driven through the calls a product
//! with its own loop makes — `receive`, `poll`, `transmit`, on the runtime and on the mDNS
//! responder — with `black_box` around what goes in and comes out, so that nothing can be folded
//! away. Which code is linked is then
//! decided by the crate and not by a list kept here. The image does nothing useful; it contains
//! what a light that did would contain.

#![no_std]
#![no_main]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use core::hint::black_box;

use cortex_m_rt::entry;
use matter_kit::Config;
use matter_kit::clusters::basic_information::{CapabilityMinima, Product};
use matter_kit::clusters::descriptor::Descriptor;
use matter_kit::clusters::general_diagnostics::Diagnostics;
use matter_kit::clusters::generated::device_types as dt;
use matter_kit::clusters::groupcast::{self, Groupcast};
use matter_kit::clusters::groups::{self, Groups};
use matter_kit::clusters::identify::{Identify, IdentifyHooks, IdentifyTypeEnum};
use matter_kit::clusters::on_off::{self, OnOff, OnOffHooks};
use matter_kit::clusters::operational_credentials::DeviceAttestation;
use matter_kit::clusters::scenes::{self, SceneTable, Scenes};
use matter_kit::clusters::{At, Endpoints, descriptor};
use matter_kit::crypto::{KeyHandle, SoftKeyStore};
use matter_kit::discovery::advertiser::{Advertiser, Identity};
use matter_kit::dm::spec::Optional;
use matter_kit::dm::{DeviceType, Endpoint, Node};
use matter_kit::msg::VendorId;
use matter_kit::node::{Passcode, Root, Runtime, Subscriptions, Tables};
use matter_kit::platform::{Instant, Peer, PeerAddr};
use static_cell::StaticCell;

/// A light's sizes: two ecosystems' worth of fabrics and what §2.11 demands of each.
struct Light;

impl Config for Light {
    // Everything defaults to the specification's own minimum, which is what a light wants: the
    // tables below are then checked against that policy at compile time.
    const FABRICS: usize = 5;
}

/// The session table the runtime keeps, named so that `CapabilityMinima` is derived from it
/// rather than typed beside it — §11.1.4.4 asks for "the **actual**" figure.
type Sessions = matter_kit::session::SessionTable<Light, 16>;

const PRODUCT: Product<'static> = Product::new(
    "Example Vendor",
    VendorId(0xFFF1),
    "matter-kit light",
    0x8000,
    "matter-kit-light-0001",
)
.with_capability_minima(CapabilityMinima::from_tables::<
    Light,
    Sessions,
    Subscriptions<Light>,
>());

const ROOT_NODE: &[DeviceType] = &[dt::ROOT_NODE.entry()];
const ON_OFF_LIGHT: &[DeviceType] = &[dt::ON_OFF_LIGHT.entry()];

type GroupcastCluster<'a> = Groupcast<'a, Light, 10, 1>;
type Scene = SceneTable<16, 32, { Light::FABRICS }>;
type GroupsCluster<'a> = Groups<'a, 16, Identify<'a, Lamp>, Scene>;
type ScenesCluster<'a> = Scenes<'a, Lamp, GroupsCluster<'a>, 16, 32, { Light::FABRICS }>;

/// Randomness is injected everywhere in this crate, and on a part it comes from the radio's
/// entropy source. A counter is the wrong answer for a product and the right one here: what is
/// being measured is the code the stack links, not the quality of a number it is handed.
struct Counter(core::cell::Cell<u32>);

impl matter_kit::platform::Rng for Counter {
    fn fill(&self, out: &mut [u8]) -> matter_kit::Result<()> {
        let mut state = self.0.get();
        for byte in out.iter_mut() {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            *byte = (state >> 24) as u8;
        }
        self.0.set(state);
        Ok(())
    }
}

/// A lamp with nowhere to put the light, which is what a footprint image is.
struct Lamp;

impl OnOffHooks for Lamp {
    fn set(&self, on: bool) {
        black_box(on);
    }
}

impl matter_kit::clusters::scenes::SceneHooks for Lamp {
    fn capture(&self, w: &mut matter_kit::tlv::TlvWriter<'_>) -> matter_kit::Result<()> {
        // One extension field set: On/Off's `OnOff`, the only attribute on this endpoint with
        // §7.13's Scenes quality.
        w.start_structure(matter_kit::tlv::Tag::Anonymous)?;
        w.unsigned(matter_kit::tlv::Tag::Context(0), u64::from(on_off::ID))?;
        w.start_array(matter_kit::tlv::Tag::Context(1))?;
        w.start_structure(matter_kit::tlv::Tag::Anonymous)?;
        w.unsigned(matter_kit::tlv::Tag::Context(0), u64::from(on_off::ON_OFF))?;
        w.unsigned(matter_kit::tlv::Tag::Context(1), 0)?;
        w.end_container()?;
        w.end_container()?;
        w.end_container()
    }

    fn apply<'a>(
        &self,
        sets: matter_kit::tlv::TlvList<
            'a,
            matter_kit::clusters::scenes::ExtensionFieldSetStruct<'a>,
        >,
        transition: u32,
    ) {
        black_box((sets.iter().count(), transition));
    }
}

impl IdentifyHooks for Lamp {
    fn identifying(&self, on: bool) {
        black_box(on);
    }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    // The crate forbids panicking on network input, and this image has no way to report one.
    loop {
        core::hint::spin_loop();
    }
}

/// A part counts its own time; this one has no clock to ask.
struct Counters;

impl Diagnostics for Counters {}

#[entry]
fn main() -> ! {
    let now = Instant::ZERO;
    let from = PeerAddr::new([0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    let rng = Counter(core::cell::Cell::new(1));

    // --- The node's tables, where firmware keeps them ---------------------------------------
    //
    // Every one is a fixed-capacity array sized from `Light`, and together they are what the
    // stack costs in RAM: the root endpoint's tables, the scene table, the runtime with its
    // sessions, exchanges, subscriptions and buffers, one datagram in and one mDNS answer out.
    static TABLES: StaticCell<Tables<SoftKeyStore<8>, Counter, Light>> = StaticCell::new();
    static SCENES: StaticCell<Scene> = StaticCell::new();
    static RUNTIME: StaticCell<Runtime<Light>> = StaticCell::new();
    static DATAGRAM: StaticCell<[u8; 1280]> = StaticCell::new();
    static ANSWER: StaticCell<[u8; 1280]> = StaticCell::new();
    static ADVERTISER: StaticCell<Advertiser<{ Light::FABRICS }, { Light::FABRICS + 1 }>> =
        StaticCell::new();

    let tables = TABLES
        .init(Tables::new(SoftKeyStore::new(), Counter(core::cell::Cell::new(2))).expect("rng"));
    let scene_table = SCENES.init(Scene::new(true));
    let runtime = RUNTIME.init(Runtime::new(&rng).expect("rng"));
    let datagram = DATAGRAM.init([0; 1280]);
    let answer = ANSWER.init([0; 1280]);

    // --- The light --------------------------------------------------------------------------
    let lamp = Lamp;
    let passcode = Passcode::new(black_box(20_202_021), 10_000, &rng).expect("verifier");
    let groupcast_cluster = GroupcastCluster::new(&tables.group_keys, groupcast::FEATURE_LISTENER);
    let lamp_cluster = OnOff::new(&lamp, on_off::feature::LIGHTING, None);
    let identify_cluster = Identify::new(&lamp, IdentifyTypeEnum::LightOutput);
    let groups_cluster: GroupsCluster<'_> =
        Groups::with(4, true, &identify_cluster, scene_table).with_keys(&tables.group_keys);
    let scenes_cluster = Scenes::new(scene_table, &groups_cluster, &lamp, true);
    let memberships = groups_cluster.on_endpoint(1);

    let root = Root::new(
        tables,
        &PRODUCT,
        DeviceAttestation {
            dac: &[],
            pai: &[],
            certification_declaration: &[],
            dac_key: KeyHandle(0),
            firmware_information: None,
        },
        &passcode,
        &Counters,
    )
    .and_then(|root| {
        root.with_groups(&memberships)
            .with_groupcast(&groupcast_cluster)
    })
    .expect("root endpoint");

    let groupcast_set = GroupcastCluster::conforming(groupcast::FEATURE_LISTENER, &Optional::NONE)
        .expect("Groupcast");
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
        .clusters(&[groupcast_set.descriptor()])
        .expect("root clusters");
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
    let handler = Endpoints((
        At::new(0, root.serving(node, &groupcast_cluster)),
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

    // §4.3: the mDNS responder, which is how a commissioner finds the light at all.
    let advertiser = ADVERTISER.init(
        Advertiser::new(
            Identity {
                discriminator: 3840,
                vendor_id: VendorId(0xFFF1),
                product_id: 0x8000,
                port: matter_kit::PORT,
            },
            &rng,
        )
        .expect("rng"),
    );

    loop {
        // What arrives from the radio, for the node and for the responder.
        let bytes = black_box(&mut datagram[..]);
        runtime.receive(&device, bytes, Peer::Udp(black_box(from)), now);
        runtime.poll(&device, now);
        while let Some(sent) = runtime.transmit() {
            black_box(sent);
        }
        black_box(runtime.next_deadline(&device));
        while let Some(notice) = runtime.notice() {
            black_box(notice);
        }
        {
            let fabrics = tables.fabrics.borrow();
            let window = fabrics.is_empty().then(|| advertiser.factory_window());
            let operational = fabrics
                .iter()
                .map(|f| (f.instance_name(), f.compressed.subtype()));
            advertiser.refresh(operational, window, &rng).expect("rng");
        }
        black_box(advertiser.receive(black_box(&datagram[..]), &from, now, answer));
        black_box(advertiser.poll(now, answer));
        black_box(advertiser.next_deadline());
    }
}
