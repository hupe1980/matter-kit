//! A simulated energy device on real sockets: solar inverter, home battery, heat pump or charger.
//!
//! ```text
//! cargo run --example energy_device --features std -- solar|battery|heat-pump|evse
//! chip-tool pairing onnetwork 1 20202021
//! ```
//!
//! Each is a composed device: endpoint 1 says what it is, and its parts hold the power source,
//! the meter and the energy management a controller works with. The numbers come from a small
//! simulation that moves every few seconds and does what it is told, so there is something to
//! subscribe to and something to command.
//!
//! `MATTER_PORT` is the UDP port (default 5540) and `MATTER_DISCRIMINATOR` the 12-bit number a
//! commissioner finds the device by (default 3840). `MATTER_IFINDEX`, `MATTER_ADVERTISE_ADDR` and
//! `MATTER_PAA_OUT` are as in the `light` example, and like it this one persists nothing.

#![allow(
    clippy::expect_used,
    clippy::print_stdout,
    clippy::too_many_lines,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing
)]

use core::cell::Cell;

use matter_kit::attestation::factory::{DevelopmentAttestation, TEST_PRODUCT_ID, TEST_VENDOR_ID};
use matter_kit::clusters::basic_information::{CapabilityMinima, Product};
use matter_kit::clusters::descriptor::{self, Descriptor, SemanticTag};
use matter_kit::clusters::device_energy_management::{
    self as dem, AdjustmentCauseEnum, CauseEnum, DemHooks, DeviceEnergyManagement, ESAStateEnum,
    ESATypeEnum, ForecastSummary, PowerAdjustStruct,
};
use matter_kit::clusters::electrical_measurement::{
    ElectricalEnergyMeasurement, ElectricalPowerMeasurement, EnergyMeterHooks, PowerMeterHooks,
    PowerTopology, energy as energy_meter, power as power_meter, topology,
};
use matter_kit::clusters::energy_evse::{EnergyEvse, EvseHooks, StateEnum, Supply};
use matter_kit::clusters::general_diagnostics::Uptime;
use matter_kit::clusters::generated::{
    device_energy_management::{ForecastStruct, ForecastUpdateReasonEnum, SlotStruct},
    device_energy_management_mode, device_types as dt, energy_evse_mode,
    namespaces::{electrical_measurement as measured, power_source as source_tag},
    thermostat,
};
use matter_kit::clusters::mode::{self, Mode, ModeHooks, ModeOptionStruct};
use matter_kit::clusters::power_source::{
    self, BatChargeStateEnum, BatReplaceabilityEnum, Battery, Info, PowerSource, PowerSourceHooks,
    Wired, WiredCurrentTypeEnum,
};
use matter_kit::clusters::{At, Endpoints};
use matter_kit::config::{Config, DefaultConfig};
use matter_kit::crypto::SoftKeyStore;
use matter_kit::discovery::advertiser::{Advertiser, Identity};
use matter_kit::dm::spec::Optional;
use matter_kit::dm::{DeviceType, Endpoint, Node};
use matter_kit::energy::{self, EndpointFacts};
use matter_kit::im::Status;
use matter_kit::node::{self, Mdns, Passcode, Root, Runtime, Tables};
use matter_kit::platform::os::{StdRng, StdTimer, StdUdp, block_on, matter_epoch_seconds};
use matter_kit::platform::{Instant, Timer};
use matter_kit::tlv::{ContainerKind, Nullable, Tag, TlvList, TlvWriter, ToTlv};

const PASSCODE: u32 = 20_202_021;
const ITERATIONS: u32 = 10_000;
const FABRICS: usize = DefaultConfig::FABRICS;

const PRODUCT: Product<'static> = Product::new(
    "Example Vendor",
    TEST_VENDOR_ID,
    "matter-kit energy device",
    TEST_PRODUCT_ID,
    "matter-kit-energy-0001",
)
.with_capability_minima(CapabilityMinima::from_tables::<
    DefaultConfig,
    matter_kit::session::SessionTable<DefaultConfig, 16>,
    node::Subscriptions<DefaultConfig>,
>());

// Endpoints: the device itself, then its parts. The last two are the battery's own side.
const DEVICE: u16 = 1;
const SOURCE: u16 = 2;
const SENSOR: u16 = 3;
const MANAGEMENT: u16 = 4;
const CELLS: u16 = 5;
const CELL_SENSOR: u16 = 6;

/// Watt in the unit of the data model, mW.
const W: i64 = 1000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Solar,
    Battery,
    HeatPump,
    Evse,
}

impl Kind {
    fn parse(name: &str) -> Option<Self> {
        Some(match name {
            "solar" => Self::Solar,
            "battery" => Self::Battery,
            "heat-pump" => Self::HeatPump,
            "evse" => Self::Evse,
            _ => return None,
        })
    }

    const fn device_type(self) -> DeviceType {
        match self {
            Self::Solar => dt::SOLAR_POWER.entry(),
            Self::Battery => dt::BATTERY_STORAGE.entry(),
            Self::HeatPump => dt::HEAT_PUMP.entry(),
            Self::Evse => dt::ENERGY_EVSE.entry(),
        }
    }

    /// The least and the most power, in mW. What it feeds in is negative.
    const fn power_range(self) -> (i64, i64) {
        match self {
            Self::Solar => (-5_000 * W, 0),
            Self::Battery => (-5_000 * W, 5_000 * W),
            Self::HeatPump => (0, 3_000 * W),
            Self::Evse => (0, 11_000 * W),
        }
    }

    /// The adjustment a controller may ask for: anything in the range, for up to an hour.
    const fn adjustable(self) -> &'static [PowerAdjustStruct] {
        const fn within(kind: Kind) -> PowerAdjustStruct {
            let (min_power, max_power) = kind.power_range();
            PowerAdjustStruct {
                min_power,
                max_power,
                min_duration: 5,
                max_duration: 3_600,
            }
        }
        match self {
            Self::Solar => const { &[within(Self::Solar)] },
            Self::Battery => const { &[within(Self::Battery)] },
            Self::HeatPump => const { &[within(Self::HeatPump)] },
            Self::Evse => const { &[within(Self::Evse)] },
        }
    }
}

/// The simulated machine. Every cluster reads it, so they agree with one another.
struct Plant<'a> {
    kind: Kind,
    timer: &'a StdTimer,
    started: Instant,
    /// The power a controller asked for, until its adjustment ends.
    ordered: Cell<Option<i64>>,
    /// What the EVSE cluster allows the vehicle to draw, in mA.
    allowed_ma: Cell<Option<i64>>,
    /// When the energy was last counted, and the totals since the start in mW·ms.
    counted: Cell<(Instant, i64, i64)>,
}

/// mW·ms in one mWh.
const PER_MWH: i64 = 3_600_000;
const MAINS_MV: i64 = 230_000;
const CELLS_MV: i64 = 400_000;

impl<'a> Plant<'a> {
    fn new(kind: Kind, timer: &'a StdTimer) -> Self {
        let started = timer.now();
        Self {
            kind,
            timer,
            started,
            ordered: Cell::new(None),
            allowed_ma: Cell::new(None),
            counted: Cell::new((started, 0, 0)),
        }
    }

    fn uptime(&self) -> u64 {
        self.timer
            .now()
            .saturating_duration_since(self.started)
            .as_secs()
    }

    /// Net power in mW: consumed is positive, fed in is negative.
    fn power(&self) -> i64 {
        // A cloud, a compressor, a kettle: something moves every other second.
        let wave = i64::try_from(self.uptime() / 2 % 10).unwrap_or(0) * 40 * W;
        let of_itself = match self.kind {
            Kind::Solar => -3_000 * W - wave,
            Kind::Battery => 800 * W + wave,
            Kind::HeatPump => 1_200 * W + wave,
            Kind::Evse => match self.allowed_ma.get() {
                Some(ma) => ma * MAINS_MV / 1000 - wave,
                None => return 0,
            },
        };
        let (min, max) = self.kind.power_range();
        self.ordered.get().unwrap_or(of_itself).clamp(min, max)
    }

    /// Adds what has flowed since the last call. Imported and exported, in mWh.
    fn energy(&self) -> (i64, i64) {
        let (since, mut imported, mut exported) = self.counted.get();
        let now = self.timer.now();
        let ms = i64::try_from(now.saturating_duration_since(since).as_millis()).unwrap_or(0);
        let flowed = self.power() * ms;
        imported += flowed.max(0);
        exported -= flowed.min(0);
        self.counted.set((now, imported, exported));
        (imported / PER_MWH, exported / PER_MWH)
    }

    /// Runs at `power` from now on. What flowed until now is counted at the old power first.
    fn order(&self, power: Option<i64>) {
        let _ = self.energy();
        self.ordered.set(power);
    }
}

impl DemHooks for Plant<'_> {
    fn esa_type(&self) -> ESATypeEnum {
        match self.kind {
            Kind::Solar => ESATypeEnum::SolarPV,
            Kind::Battery => ESATypeEnum::BatteryStorage,
            Kind::HeatPump => ESATypeEnum::SpaceHeating,
            Kind::Evse => ESATypeEnum::EVSE,
        }
    }

    fn can_generate(&self) -> bool {
        self.kind.power_range().0 < 0
    }

    fn base_state(&self) -> ESAStateEnum {
        ESAStateEnum::Online
    }

    fn utc(&self) -> Option<u32> {
        Some(matter_epoch_seconds())
    }

    fn net_energy(&self) -> i64 {
        let (imported, exported) = self.energy();
        imported - exported
    }

    fn abs_min_power(&self) -> i64 {
        self.kind.power_range().0
    }

    fn abs_max_power(&self) -> i64 {
        self.kind.power_range().1
    }

    fn power_adjust_ranges(&self) -> &[PowerAdjustStruct] {
        self.kind.adjustable()
    }

    fn power_adjust(
        &self,
        power_mw: i64,
        duration_s: u32,
        cause: AdjustmentCauseEnum,
    ) -> Result<(), Status> {
        println!(
            "  adjust: {} W for {duration_s} s ({cause:?})",
            power_mw / W
        );
        self.order(Some(power_mw));
        Ok(())
    }

    fn end_power_adjust(&self, cause: CauseEnum) {
        println!("  adjust: over ({cause:?})");
        self.order(None);
    }

    fn forecast(&self) -> Option<ForecastSummary> {
        let plan = self.plan();
        Some(ForecastSummary {
            forecast_id: plan.id,
            start_time: plan.start,
            end_time: plan.end,
            ..ForecastSummary::default()
        })
    }

    /// One slot: carry on like this for the rest of the hour.
    fn write_forecast(&self, w: &mut TlvWriter<'_>, tag: Tag) -> matter_kit::error::Result<()> {
        let plan = self.plan();
        let power = self.power();
        let (min_power, max_power) = self.kind.power_range();
        let hour = plan.end - plan.start;
        let elapsed = matter_epoch_seconds().saturating_sub(plan.start).min(hour);
        let slot = SlotStruct {
            min_duration: hour,
            max_duration: hour,
            default_duration: hour,
            elapsed_slot_time: elapsed,
            remaining_slot_time: hour - elapsed,
            slot_is_pausable: None,
            min_pause_duration: None,
            max_pause_duration: None,
            manufacturer_esa_state: None,
            nominal_power: Some(power),
            min_power: Some(min_power),
            max_power: Some(max_power),
            nominal_energy: Some(power * i64::from(hour) / 3_600),
            costs: None,
            min_power_adjustment: None,
            max_power_adjustment: None,
            min_duration_adjustment: None,
            max_duration_adjustment: None,
        };
        let mut buf = [0u8; 128];
        let mut slots = TlvWriter::new_in(&mut buf, ContainerKind::Array);
        slot.to_tlv(&mut slots, Tag::Anonymous)?;
        ForecastStruct {
            forecast_id: plan.id,
            active_slot_number: Nullable(Some(0)),
            start_time: plan.start,
            end_time: plan.end,
            earliest_start_time: None,
            latest_end_time: None,
            is_pausable: false,
            slots: TlvList::from_members(slots.finish()?),
            forecast_update_reason: ForecastUpdateReasonEnum::InternalOptimization,
        }
        .to_tlv(w, tag)
    }
}

/// The hour the forecast is about.
struct Plan {
    id: u32,
    start: u32,
    end: u32,
}

impl Plant<'_> {
    fn plan(&self) -> Plan {
        let id = matter_epoch_seconds() / 3_600;
        Plan {
            id,
            start: id * 3_600,
            end: (id + 1) * 3_600,
        }
    }
}

impl EvseHooks for Plant<'_> {
    /// A car that is always there and always hungry.
    fn state(&self) -> Option<StateEnum> {
        Some(match self.allowed_ma.get() {
            Some(_) => StateEnum::PluggedInCharging,
            None => StateEnum::PluggedInDemand,
        })
    }

    fn utc(&self) -> Option<u32> {
        Some(matter_epoch_seconds())
    }

    fn circuit_capacity(&self) -> i64 {
        32_000
    }

    fn session_id(&self) -> Option<u32> {
        Some(1)
    }

    fn session_duration(&self) -> Option<u32> {
        u32::try_from(self.uptime()).ok()
    }

    fn session_energy_charged(&self) -> Option<i64> {
        Some(self.energy().0)
    }

    fn apply(&self, supply: &Supply) -> bool {
        println!("  evse: {:?} {:?}", supply.state, supply.charge);
        let _ = self.energy();
        self.allowed_ma.set(supply.charge.map(|c| c.maximum));
        true
    }
}

/// The meter on one side of the plant: the mains, or a battery's cells.
struct Meter<'a> {
    plant: &'a Plant<'a>,
    millivolts: i64,
}

const fn accuracy(
    measurement_type: power_meter::MeasurementTypeEnum,
    limit: i64,
) -> power_meter::MeasurementAccuracyStruct<'static> {
    power_meter::MeasurementAccuracyStruct {
        measurement_type,
        measured: true,
        min_measured_value: -limit,
        max_measured_value: limit,
        accuracy_ranges: TlvList::from_members(WITHIN_ONE_PERCENT),
    }
}

/// One `MeasurementAccuracyRangeStruct`: 1 % from -100 kW to 100 kW, or as many volts and amperes.
const WITHIN_ONE_PERCENT: &[u8] = &[
    0x15, // an anonymous structure
    0x22, 0x00, 0x00, 0x1F, 0x0A, 0xFA, // 0: RangeMin, -100 000 000
    0x22, 0x01, 0x00, 0xE1, 0xF5, 0x05, // 1: RangeMax,  100 000 000
    0x25, 0x02, 0x64, 0x00, // 2: PercentMax, 100 hundredths
    0x18,
];

impl PowerMeterHooks for Meter<'_> {
    fn power_mode(&self) -> power_meter::PowerModeEnum {
        if self.millivolts == MAINS_MV {
            power_meter::PowerModeEnum::AC
        } else {
            power_meter::PowerModeEnum::DC
        }
    }

    fn accuracy(&self) -> &[power_meter::MeasurementAccuracyStruct<'_>] {
        use power_meter::MeasurementTypeEnum as Type;
        const {
            &[
                accuracy(Type::Voltage, 100_000_000),
                accuracy(Type::ActiveCurrent, 100_000_000),
                accuracy(Type::ActivePower, 100_000_000),
            ]
        }
    }

    fn voltage(&self) -> Option<i64> {
        Some(self.millivolts)
    }

    fn active_current(&self) -> Option<i64> {
        Some(self.plant.power() * 1000 / self.millivolts)
    }

    fn active_power(&self) -> Option<i64> {
        Some(self.plant.power())
    }
}

impl EnergyMeterHooks for Meter<'_> {
    fn accuracy(&self) -> energy_meter::MeasurementAccuracyStruct<'_> {
        accuracy(power_meter::MeasurementTypeEnum::ElectricalEnergy, i64::MAX)
    }

    fn cumulative_imported(&self) -> Option<energy_meter::EnergyMeasurementStruct> {
        Some(until_now(self.plant.energy().0))
    }

    fn cumulative_exported(&self) -> Option<energy_meter::EnergyMeasurementStruct> {
        Some(until_now(self.plant.energy().1))
    }
}

fn until_now(energy: i64) -> energy_meter::EnergyMeasurementStruct {
    energy_meter::EnergyMeasurementStruct {
        energy,
        start_timestamp: None,
        end_timestamp: Some(matter_epoch_seconds()),
        start_systime: None,
        end_systime: None,
        apparent_energy: None,
        reactive_energy: None,
    }
}

impl PowerSourceHooks for Meter<'_> {
    fn wired(&self) -> Wired<'_> {
        Wired::default()
    }

    /// 60 % when it starts, and one half percent more or less for every 50 Wh.
    fn battery(&self) -> Battery<'_> {
        let (imported, exported) = self.plant.energy();
        let level = (120 + (imported - exported) / (50 * W)).clamp(0, 200);
        let power = self.plant.power();
        Battery {
            voltage_mv: u32::try_from(self.millivolts).ok(),
            half_percent: u8::try_from(level).ok(),
            charging: if power > 0 {
                BatChargeStateEnum::IsCharging
            } else {
                BatChargeStateEnum::IsNotCharging
            },
            charging_current_ma: u32::try_from(power * 1000 / self.millivolts).ok(),
            ..Battery::default()
        }
    }
}

/// Any mode will do.
struct AnyMode;

impl ModeHooks for AnyMode {
    fn change_to(&self, mode: u8) -> Result<(), (u8, &'static str)> {
        println!("  mode: {mode}");
        Ok(())
    }
}

const fn option(label: &'static str, mode: u8, tags: &'static [u8]) -> ModeOptionStruct<'static> {
    ModeOptionStruct {
        label,
        mode,
        mode_tags: TlvList::from_members(tags),
    }
}

const EVSE_MODES: &[ModeOptionStruct<'static>] = &[
    option("Manual", 0, const { &mode::tag(0x4000) }),
    option("Time of use", 1, const { &mode::tag(0x4001) }),
];
const MANAGEMENT_MODES: &[ModeOptionStruct<'static>] = &[
    option("No optimisation", 0, const { &mode::tag(0x4000) }),
    option("Whole house", 1, const { &mode::tag(0x4002) }),
    option("Whole grid", 2, const { &mode::tag(0x4003) }),
];

const fn tag(namespace_id: u8, tag: u8) -> SemanticTag<'static> {
    SemanticTag {
        mfg_code: None,
        namespace_id,
        tag,
        label: None,
    }
}
const FROM_GRID: &[SemanticTag<'static>] = &[tag(source_tag::ID, source_tag::GRID)];
const FROM_SUN: &[SemanticTag<'static>] = &[tag(source_tag::ID, source_tag::SOLAR)];
/// The inverter's connection as a whole, not one of its strings.
const ON_AC: &[SemanticTag<'static>] = &[tag(measured::ID, measured::AC)];
const FROM_CELLS: &[SemanticTag<'static>] = &[tag(source_tag::ID, source_tag::BATTERY)];

fn main() {
    let Some(kind) = std::env::args().nth(1).as_deref().and_then(Kind::parse) else {
        println!("which device? solar, battery, heat-pump or evse");
        std::process::exit(2);
    };
    let timer = StdTimer::new();
    let rng = StdRng;
    let port: u16 = env("MATTER_PORT").unwrap_or(matter_kit::PORT);
    let interface: u32 = env("MATTER_IFINDEX").unwrap_or(1);
    let matter_socket = StdUdp::bind(port).expect("the Matter port is free");
    let mdns_socket = StdUdp::bind_mdns(interface).expect("mDNS on that interface");
    let mdns_group = mdns_socket.mdns_group().expect("a multicast group");

    // --- The device -----------------------------------------------------------------------------
    let plant = Plant::new(kind, &timer);
    let mains = Meter {
        plant: &plant,
        millivolts: MAINS_MV,
    };
    let cells = Meter {
        plant: &plant,
        millivolts: CELLS_MV,
    };
    let is_battery = kind == Kind::Battery;
    let is_evse = kind == Kind::Evse;
    let mains_info = Info::wired("AC connection", WiredCurrentTypeEnum::AC);
    let cells_info = Info::battery(
        "Home battery",
        BatReplaceabilityEnum::NotReplaceable,
        25_000,
    );

    // A charger owes a forecast, the others the ability to be adjusted (Device Library §14);
    // this charger does both.
    let management_features = dem::feature::POWER_ADJUSTMENT
        | if is_evse {
            dem::feature::POWER_FORECAST_REPORTING
        } else {
            0
        };
    let evse_features = 0;
    let source = PowerSource::new(&mains_info, &mains);
    let power = ElectricalPowerMeasurement::new(&mains);
    let total = ElectricalEnergyMeasurement::new(&mains)
        .with_snapshots_every(matter_kit::platform::Duration::from_secs(5));
    let management = DeviceEnergyManagement::new(&plant, management_features);
    let management_mode = Mode::<_, { device_energy_management_mode::ID }>::new(
        &device_energy_management_mode::CLUSTER,
        &AnyMode,
        MANAGEMENT_MODES,
        0,
    )
    .expect("two distinct modes");
    let cells_source = is_battery.then(|| PowerSource::new(&cells_info, &cells));
    let cells_power = is_battery.then(|| ElectricalPowerMeasurement::new(&cells));
    let cells_total = is_battery.then(|| ElectricalEnergyMeasurement::new(&cells));
    let evse = is_evse.then(|| EnergyEvse::<_>::new(&plant, evse_features));
    let evse_mode = is_evse.then(|| {
        Mode::<_, { energy_evse_mode::ID }>::new(
            &energy_evse_mode::CLUSTER,
            &AnyMode,
            EVSE_MODES,
            0,
        )
        .expect("two distinct modes")
    });

    // --- The root endpoint ----------------------------------------------------------------------
    let tables = Tables::<_, _>::new(SoftKeyStore::<8>::new(), StdRng).expect("rng");
    let attestation = DevelopmentAttestation::generate(
        &mut *tables.keys.borrow_mut(),
        &rng,
        TEST_PRODUCT_ID,
        matter_epoch_seconds(),
    )
    .expect("attestation chain");
    if let Ok(dir) = std::env::var("MATTER_PAA_OUT") {
        let path = std::path::Path::new(&dir).join("matter-kit-dev-paa.der");
        std::fs::write(path, attestation.paa()).expect("a writable directory");
    }
    let passcode = Passcode::new(PASSCODE, ITERATIONS, &rng).expect("verifier");
    let diagnostics = Uptime::new(&timer);
    let root = Root::new(
        &tables,
        &PRODUCT,
        attestation.device(),
        &passcode,
        &diagnostics,
    )
    .expect("root endpoint");

    // --- What the node says it is ---------------------------------------------------------------
    let source_set = power_source::conforming(power_source::feature::WIRED, &Optional::NONE)
        .expect("wired source");
    let cells_set = power_source::conforming(
        power_source::feature::BATTERY | power_source::feature::RECHARGEABLE,
        &power_source::RECHARGEABLE_READINGS,
    )
    .expect("battery source");
    let readings = Optional {
        attributes: &[power_meter::VOLTAGE, power_meter::ACTIVE_CURRENT],
        ..Optional::NONE
    };
    type Power<'a> = ElectricalPowerMeasurement<'a, Meter<'a>>;
    type Total<'a> = ElectricalEnergyMeasurement<'a, Meter<'a>>;
    let ac_set =
        Power::conforming(power_meter::feature::ALTERNATING_CURRENT, &readings).expect("AC meter");
    let dc_set =
        Power::conforming(power_meter::feature::DIRECT_CURRENT, &readings).expect("DC meter");
    let total_set = Total::conforming(
        energy_meter::feature::IMPORTED_ENERGY
            | energy_meter::feature::EXPORTED_ENERGY
            | energy_meter::feature::CUMULATIVE_ENERGY,
        &Optional::NONE,
    )
    .expect("energy meter");
    let node_scope = PowerTopology::conforming(topology::feature::NODE_TOPOLOGY, &Optional::NONE)
        .expect("topology");
    let management_set =
        DeviceEnergyManagement::<Plant<'_>>::conforming(management_features, &Optional::NONE)
            .expect("energy management");
    let management_mode_set = Mode::<AnyMode, { device_energy_management_mode::ID }>::conforming(
        &device_energy_management_mode::CLUSTER,
        0,
        &Optional::NONE,
    )
    .expect("mode");
    let evse_set =
        EnergyEvse::<Plant<'_>>::conforming(evse_features, &Optional::NONE).expect("charger");
    let evse_mode_set = Mode::<AnyMode, { energy_evse_mode::ID }>::conforming(
        &energy_evse_mode::CLUSTER,
        0,
        &Optional::NONE,
    )
    .expect("mode");

    // Every list is sorted by cluster id.
    let root_clusters = root.clusters(&[]).expect("root clusters");
    let mut device_clusters = vec![descriptor::cluster()];
    if is_evse {
        device_clusters.extend([evse_set.descriptor(), evse_mode_set.descriptor()]);
    }
    let source_clusters = [descriptor::cluster_with_tags(), source_set.descriptor()];
    let sensor_clusters = [
        descriptor::cluster_with_tags(),
        ac_set.descriptor(),
        total_set.descriptor(),
        node_scope.descriptor(),
    ];
    let management_clusters = [
        descriptor::cluster(),
        management_set.descriptor(),
        management_mode_set.descriptor(),
    ];
    let cells_clusters = [descriptor::cluster_with_tags(), cells_set.descriptor()];
    let mut cell_sensor_clusters = sensor_clusters;
    cell_sensor_clusters[1] = dc_set.descriptor();

    let device_types = [kind.device_type()];
    let (root_types, source_types, sensor_types, management_types) = (
        [dt::ROOT_NODE.entry()],
        [dt::POWER_SOURCE.entry()],
        [dt::ELECTRICAL_SENSOR.entry()],
        [dt::DEVICE_ENERGY_MANAGEMENT.entry()],
    );
    let mut endpoints = vec![
        Endpoint::new(0, &root_clusters).with_device_types(&root_types),
        // A heat pump either has a thermostat or is the client of one.
        Endpoint::new(DEVICE, &device_clusters)
            .with_device_types(&device_types)
            .with_clients(if kind == Kind::HeatPump {
                &[thermostat::ID]
            } else {
                &[]
            }),
        Endpoint::new(SOURCE, &source_clusters).with_device_types(&source_types),
        Endpoint::new(SENSOR, &sensor_clusters).with_device_types(&sensor_types),
        Endpoint::new(MANAGEMENT, &management_clusters).with_device_types(&management_types),
    ];
    let mut parts = vec![SOURCE, SENSOR, MANAGEMENT];
    if is_battery {
        endpoints.extend([
            Endpoint::new(CELLS, &cells_clusters).with_device_types(&source_types),
            Endpoint::new(CELL_SENSOR, &cell_sensor_clusters).with_device_types(&sensor_types),
        ]);
        parts.extend([CELLS, CELL_SENSOR]);
    }
    let node = Node::new(&endpoints);

    // Tags tell two parts of one kind apart: the mains side from the cells.
    let (source_tags, sensor_tags) = if kind == Kind::Solar {
        (FROM_SUN, ON_AC)
    } else {
        (FROM_GRID, FROM_GRID)
    };
    let tags_of = |endpoint| match endpoint {
        SOURCE => source_tags,
        SENSOR => sensor_tags,
        CELLS | CELL_SENSOR => FROM_CELLS,
        _ => &[],
    };
    check(&node, &parts, tags_of);

    // --- Who answers for it ---------------------------------------------------------------------
    let at = |endpoint| Descriptor::new(node, endpoint).with_tags(tags_of(endpoint));
    let handler = Endpoints((
        At::new(0, root.serving(node, ())),
        At::new(DEVICE, (at(DEVICE).with_parts(&parts), &evse, &evse_mode)),
        At::new(SOURCE, (at(SOURCE), &source)),
        At::new(
            SENSOR,
            (at(SENSOR), &power, &total, PowerTopology::new(&[])),
        ),
        At::new(MANAGEMENT, (at(MANAGEMENT), &management, &management_mode)),
        At::new(CELLS, (at(CELLS), &cells_source)),
        At::new(
            CELL_SENSOR,
            (
                at(CELL_SENSOR),
                &cells_power,
                &cells_total,
                PowerTopology::new(&[]),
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
        discriminator: env("MATTER_DISCRIMINATOR").unwrap_or(3840),
        vendor_id: TEST_VENDOR_ID,
        product_id: TEST_PRODUCT_ID,
        port,
    };
    let mut advertiser = Advertiser::<FABRICS, { FABRICS + 1 }>::new(identity, &rng)
        .expect("rng")
        .with_device_type(kind.device_type().device_type);
    if let Some(address) = env::<std::net::Ipv6Addr>("MATTER_ADVERTISE_ADDR") {
        advertiser = advertiser.with_address(address.octets()).expect("room");
    }
    println!("matter-kit {kind:?} — UDP {port}, mDNS on interface {interface}");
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

/// The Device Library's rules for the node and for the composition.
fn check<'a>(
    node: &'a Node<'a>,
    parts: &'a [u16],
    tags_of: impl Fn(u16) -> &'static [SemanticTag<'static>],
) {
    let mut defects = 0;
    matter_kit::clusters::validate_node(node, |defect| {
        println!("{defect}");
        defects += 1;
    });
    let facts: Vec<_> = node
        .endpoints
        .iter()
        .map(|endpoint| {
            let parts = if endpoint.id == DEVICE { parts } else { &[] };
            EndpointFacts::served(endpoint)
                .with_parts(parts)
                .with_tags(tags_of(endpoint.id))
        })
        .collect();
    energy::validate(&facts, |defect| {
        println!("{defect}");
        defects += 1;
    });
    assert_eq!(defects, 0, "the device breaks the Device Library");
}

fn env<T: core::str::FromStr>(name: &str) -> Option<T> {
    std::env::var(name).ok().and_then(|v| v.parse().ok())
}
