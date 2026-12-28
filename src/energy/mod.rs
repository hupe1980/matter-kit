//! Energy devices, as an energy manager finds them in a node.
//!
//! Solar Power, Battery Storage and Heat Pump are *composed* device types (DL §14.3.1: "A Solar
//! Power device is always defined via endpoint composition"), and so in practice are EVSE and
//! Water Heater: the endpoint that claims the type is the entry point, and what an energy manager
//! reads — power, energy, state of charge, flexibility — lives on the component endpoints its
//! `PartsList` names. This module turns a node's descriptor attributes into
//! [`EnergyDevice`]s with an endpoint per role, and checks a composition against the Device
//! Library.
//!
//! It needs nothing but descriptor facts, so it works with whatever a controller read:
//!
//! ```
//! use matter_kit::energy::{self, EndpointFacts, Kind};
//! use matter_kit::clusters::descriptor::SemanticTag;
//! use matter_kit::clusters::generated::{device_types as dt, namespaces::power_source as ps};
//!
//! let grid = [SemanticTag { mfg_code: None, namespace_id: ps::ID, tag: ps::GRID, label: None }];
//! let battery = [SemanticTag { mfg_code: None, namespace_id: ps::ID, tag: ps::BATTERY, label: None }];
//! let storage = [dt::BATTERY_STORAGE.entry()];
//! let (source, sensor) = ([dt::POWER_SOURCE.entry()], [dt::ELECTRICAL_SENSOR.entry()]);
//! let node = [
//!     EndpointFacts::new(1, &storage, &[]).with_parts(&[2, 3, 4, 5]),
//!     EndpointFacts::new(2, &source, &[]).with_tags(&grid),
//!     EndpointFacts::new(3, &source, &[]).with_tags(&battery),
//!     EndpointFacts::new(4, &sensor, &[]).with_tags(&grid),
//!     EndpointFacts::new(5, &sensor, &[]).with_tags(&battery),
//! ];
//! let battery = energy::devices(&node).next().unwrap();
//! assert_eq!(battery.kind(), Kind::BatteryStorage);
//! assert_eq!(battery.grid_sensor(), Some(4));      // AC power at the connection point
//! assert_eq!(battery.battery_sensor(), Some(5));   // DC power of the battery itself
//! assert_eq!(battery.battery_source(), Some(3));   // BatPercentRemaining lives here
//! ```
//!
//! # Which endpoints are components
//!
//! The *direct* parts: entries of the composed endpoint's `PartsList` that no other entry lists
//! in turn. That is right under both of Core §9.2's patterns — a tree, where `PartsList` names
//! children, and the full family, where it names every descendant — and it keeps a hybrid
//! inverter's Solar Power sensors from being taken for the battery's: DL §14.4.6 requires that
//! "The Solar Power devices, if included, SHALL have separate endpoints, and include their own
//! Power Source, Electrical Sensor, and Device Energy Management devices".
//!
//! The composed endpoint itself counts too, for the utility types it lists beside its own: DL
//! Figures 18, 19, 21, 22 and 23 all put the Power Source, the Electrical Sensor and the Device
//! Energy Management device on it.
//!
//! # How two components of one type are told apart
//!
//! By semantic tag, which is how DL §14.4.6.3 does it: Power Source namespace `Grid` and
//! `Battery`, on both the Power Source and the Electrical Sensor; Electrical Measurement
//! namespace `ACPhase1`–`ACPhase3` for per-phase sensors. A tag carrying a manufacturer code is
//! never read as a standard one — its namespace is the manufacturer's (Core §9.8.1). Where no
//! sensor is tagged `Grid`, the whole-device sensor is the one tagged `AC` or `DC`, else the
//! untagged one: the additional string, panel and phase sensors are the ones DL §14.3.6.4 and
//! §14.4.6.2 require to carry a tag.
//!
//! Two endpoints that both claim one role answer `None`, not either of them: an energy manager
//! that read the wrong one would steer a battery by its inverter's numbers. [`validate`] names the
//! conflict.
//!
//! # Facts from a peer are claims
//!
//! A `PartsList` may name the endpoint itself, an endpoint that lists it back, or endpoints the
//! node does not have. None of that is followed: each composed endpoint's list is read once
//! against the node's own endpoint list, with no recursion.

pub mod compositions;

use crate::clusters::descriptor::SemanticTag;
use crate::clusters::generated::{
    device_types as dt, energy_evse, namespaces::electrical_measurement as em,
};
use crate::dm::{ClusterDescriptor, DeviceType, Endpoint};
use crate::im::{AttributeId, ClusterId, EndpointId};

pub use compositions::{Component, Composition, Need, Presence, Tag};

/// What one endpoint's Descriptor says, plus what it serves.
#[derive(Debug, Clone, Copy)]
pub struct EndpointFacts<'a> {
    id: EndpointId,
    device_types: &'a [DeviceType],
    parts: &'a [EndpointId],
    tags: &'a [SemanticTag<'a>],
    clients: &'a [ClusterId],
    servers: Servers<'a>,
}

#[derive(Debug, Clone, Copy)]
enum Servers<'a> {
    /// `ServerList`, as a controller read it: which clusters, not their features.
    Listed(&'a [ClusterId]),
    /// The endpoint's own descriptors, on the device that serves them.
    Described(&'a [ClusterDescriptor<'a>]),
}

impl<'a> EndpointFacts<'a> {
    /// An endpoint as a controller read it: `DeviceTypeList` and `ServerList` (Core §9.5.6.1,
    /// §9.5.6.2). Add `PartsList` and `TagList` with [`with_parts`](Self::with_parts) and
    /// [`with_tags`](Self::with_tags).
    #[must_use]
    pub const fn new(
        id: EndpointId,
        device_types: &'a [DeviceType],
        servers: &'a [ClusterId],
    ) -> Self {
        Self {
            id,
            device_types,
            parts: &[],
            tags: &[],
            clients: &[],
            servers: Servers::Listed(servers),
        }
    }

    /// An endpoint of a node being built, whose cluster descriptors — features and attributes
    /// included — are known, so [`validate`] can check them too.
    #[must_use]
    pub const fn served(endpoint: &'a Endpoint<'a>) -> Self {
        Self {
            id: endpoint.id,
            device_types: endpoint.device_types,
            parts: &[],
            tags: &[],
            clients: endpoint.clients,
            servers: Servers::Described(endpoint.clusters),
        }
    }

    /// The same endpoint with its `PartsList` (Core §9.5.6.4).
    #[must_use]
    pub const fn with_parts(mut self, parts: &'a [EndpointId]) -> Self {
        self.parts = parts;
        self
    }

    /// The same endpoint with its `TagList` (Core §9.5.6.5).
    #[must_use]
    pub const fn with_tags(mut self, tags: &'a [SemanticTag<'a>]) -> Self {
        self.tags = tags;
        self
    }

    /// The same endpoint with its `ClientList` (Core §9.5.6.3).
    #[must_use]
    pub const fn with_clients(mut self, clients: &'a [ClusterId]) -> Self {
        self.clients = clients;
        self
    }

    /// The endpoint id.
    #[must_use]
    pub const fn id(&self) -> EndpointId {
        self.id
    }

    fn is(&self, device_type: u32) -> bool {
        self.device_types
            .iter()
            .any(|d| d.device_type == device_type)
    }

    /// Whether the endpoint carries a standard-namespace tag (a null `MfgCode`).
    fn tagged(&self, tag: Tag) -> bool {
        self.tags
            .iter()
            .any(|t| t.mfg_code.is_none() && t.namespace_id == tag.namespace && t.tag == tag.tag)
    }

    fn serves(&self, cluster: ClusterId) -> bool {
        match self.servers {
            Servers::Listed(ids) => ids.contains(&cluster),
            Servers::Described(clusters) => clusters.iter().any(|c| c.id == cluster),
        }
    }

    fn described(&self, cluster: ClusterId) -> Option<&'a ClusterDescriptor<'a>> {
        match self.servers {
            Servers::Listed(_) => None,
            Servers::Described(clusters) => clusters.iter().find(|c| c.id == cluster),
        }
    }
}

/// The composed energy device types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    /// EVSE, `0x050C` (DL §14.1) — a car charger.
    Evse,
    /// Water Heater, `0x050F` (DL §14.2).
    WaterHeater,
    /// Solar Power, `0x0017` (DL §14.3) — an inverter and its panels.
    SolarPower,
    /// Battery Storage, `0x0018` (DL §14.4).
    BatteryStorage,
    /// Heat Pump, `0x0309` (DL §14.5).
    HeatPump,
}

impl Kind {
    /// The kind a device type id names, if it is one of the five.
    #[must_use]
    pub fn of(device_type: u32) -> Option<Self> {
        compositions::ALL
            .iter()
            .zip([
                Self::Evse,
                Self::WaterHeater,
                Self::SolarPower,
                Self::BatteryStorage,
                Self::HeatPump,
            ])
            .find(|(c, _)| c.device_type == device_type)
            .map(|(_, kind)| kind)
    }

    /// The Device Type Requirements of this kind.
    #[must_use]
    pub const fn composition(self) -> &'static Composition {
        match self {
            Self::Evse => &compositions::EVSE,
            Self::WaterHeater => &compositions::WATER_HEATER,
            Self::SolarPower => &compositions::SOLAR_POWER,
            Self::BatteryStorage => &compositions::BATTERY_STORAGE,
            Self::HeatPump => &compositions::HEAT_PUMP,
        }
    }
}

/// What an Electrical Sensor component measures.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SensorRole {
    /// The premises connection — tagged `Grid`.
    Grid,
    /// The battery's own side — tagged `Battery`.
    Battery,
    /// One AC phase, 1 to 3 — tagged `ACPhase1`–`ACPhase3`.
    Phase(u8),
    /// The whole device, untagged or tagged `AC`/`DC`.
    Whole,
    /// A string, panel or battery pack, told apart by a tag of some other namespace.
    Part,
}

impl SensorRole {
    fn of(facts: &EndpointFacts<'_>) -> Self {
        if facts.tagged(Tag::GRID) {
            return Self::Grid;
        }
        if facts.tagged(Tag::BATTERY) {
            return Self::Battery;
        }
        for (phase, tag) in [(1, em::AC_PHASE1), (2, em::AC_PHASE2), (3, em::AC_PHASE3)] {
            if facts.tagged(Tag {
                namespace: em::ID,
                tag,
            }) {
                return Self::Phase(phase);
            }
        }
        if facts.tags.is_empty() || facts.tagged(Tag::AC) || facts.tagged(Tag::DC) {
            Self::Whole
        } else {
            Self::Part
        }
    }
}

/// One composed energy device in a node.
#[derive(Debug, Clone, Copy)]
pub struct EnergyDevice<'a> {
    kind: Kind,
    facts: &'a EndpointFacts<'a>,
    node: &'a [EndpointFacts<'a>],
}

/// Every energy device in a node, in endpoint order.
///
/// A component that is itself one of the five — a hybrid battery's Solar Power, a heat pump's
/// Water Heater — is reported in its own right as well as being a component.
pub fn devices<'a>(node: &'a [EndpointFacts<'a>]) -> impl Iterator<Item = EnergyDevice<'a>> + 'a {
    node.iter().filter_map(move |facts| {
        let kind = facts
            .device_types
            .iter()
            .find_map(|d| Kind::of(d.device_type))?;
        Some(EnergyDevice { kind, facts, node })
    })
}

impl<'a> EnergyDevice<'a> {
    /// What it is.
    #[must_use]
    pub const fn kind(&self) -> Kind {
        self.kind
    }

    /// The endpoint that claims the device type. For an EVSE and a Water Heater, this is also
    /// where the Energy EVSE and Water Heater Management clusters are.
    #[must_use]
    pub const fn endpoint(&self) -> EndpointId {
        self.facts.id
    }

    /// The component endpoints — the direct parts, each once. The composed endpoint may carry
    /// utility device types of its own, which the role methods look at and this does not list.
    pub fn components(&self) -> impl Iterator<Item = &'a EndpointFacts<'a>> + 'a {
        let composed = self.facts;
        let node = self.node;
        composed
            .parts
            .iter()
            .enumerate()
            .filter(move |(index, id)| {
                **id != composed.id
                    && !composed
                        .parts
                        .get(..*index)
                        .is_some_and(|earlier| earlier.contains(id))
            })
            .filter_map(move |(_, id)| node.iter().find(|f| f.id == *id))
            .filter(move |part| {
                // Nested: another part of this device lists it.
                !composed.parts.iter().any(|other| {
                    *other != part.id
                        && *other != composed.id
                        && node
                            .iter()
                            .find(|f| f.id == *other)
                            .is_some_and(|f| f.parts.contains(&part.id))
                })
            })
    }

    /// The components of one type, the composed endpoint included when it lists that type too.
    fn components_of(&self, device_type: u32) -> impl Iterator<Item = &'a EndpointFacts<'a>> + 'a {
        let own = Kind::of(device_type).is_none().then_some(self.facts);
        own.into_iter()
            .chain(self.components())
            .filter(move |c| c.is(device_type))
    }

    /// The single component of a type matching `pick`, or `None` if none or several do.
    fn only(
        &self,
        device_type: u32,
        pick: impl Fn(&EndpointFacts<'a>) -> bool,
    ) -> Option<EndpointId> {
        let mut found = self.components_of(device_type).filter(|c| pick(c));
        let first = found.next()?;
        found.next().is_none().then_some(first.id)
    }

    /// Every Electrical Sensor component with what it measures.
    pub fn sensors(&self) -> impl Iterator<Item = (SensorRole, EndpointId)> + 'a {
        self.components_of(dt::ELECTRICAL_SENSOR.id)
            .map(|c| (SensorRole::of(c), c.id))
    }

    fn sensor(&self, role: SensorRole) -> Option<EndpointId> {
        self.only(dt::ELECTRICAL_SENSOR.id, |c| SensorRole::of(c) == role)
    }

    /// The sensor at the premises connection: power and energy as the grid sees them.
    ///
    /// The `Grid`-tagged sensor; without one, the whole-device sensor.
    #[must_use]
    pub fn grid_sensor(&self) -> Option<EndpointId> {
        let tagged = self
            .components_of(dt::ELECTRICAL_SENSOR.id)
            .any(|c| SensorRole::of(c) == SensorRole::Grid);
        if tagged {
            self.sensor(SensorRole::Grid)
        } else {
            self.sensor(SensorRole::Whole)
        }
    }

    /// A Battery Storage's battery-side (DC) sensor.
    #[must_use]
    pub fn battery_sensor(&self) -> Option<EndpointId> {
        self.sensor(SensorRole::Battery)
    }

    /// The sensor for one AC phase, 1 to 3.
    #[must_use]
    pub fn phase_sensor(&self, phase: u8) -> Option<EndpointId> {
        self.sensor(SensorRole::Phase(phase))
    }

    /// The Power Source at the premises connection — `Grid`-tagged, or the only untagged one.
    #[must_use]
    pub fn grid_source(&self) -> Option<EndpointId> {
        let tagged = self
            .components_of(dt::POWER_SOURCE.id)
            .any(|c| c.tagged(Tag::GRID));
        if tagged {
            self.only(dt::POWER_SOURCE.id, |c| c.tagged(Tag::GRID))
        } else {
            self.only(dt::POWER_SOURCE.id, |c| !c.tagged(Tag::BATTERY))
        }
    }

    /// The battery's Power Source: `BatPercentRemaining`, `BatCapacity`, `BatChargeState`.
    #[must_use]
    pub fn battery_source(&self) -> Option<EndpointId> {
        self.only(dt::POWER_SOURCE.id, |c| c.tagged(Tag::BATTERY))
    }

    /// The Device Energy Management component — what an energy manager negotiates with.
    ///
    /// An EVSE or Water Heater may serve the cluster on its own endpoint instead (Water Heater's
    /// §14.2.7.3 allows both); that endpoint is answered when there is no component.
    #[must_use]
    pub fn energy_management(&self) -> Option<EndpointId> {
        self.only(dt::DEVICE_ENERGY_MANAGEMENT.id, |_| true)
            .or_else(|| {
                self.facts
                    .serves(crate::clusters::generated::device_energy_management::ID)
                    .then_some(self.facts.id)
            })
    }

    /// The Thermostat component of a Heat Pump, when there is exactly one.
    #[must_use]
    pub fn thermostat(&self) -> Option<EndpointId> {
        self.only(dt::THERMOSTAT.id, |_| true)
    }

    /// A Heat Pump's Water Heater component.
    #[must_use]
    pub fn water_heater(&self) -> Option<EndpointId> {
        self.only(dt::WATER_HEATER.id, |_| true)
    }

    /// A hybrid Battery Storage's Solar Power component, as a device of its own.
    #[must_use]
    pub fn solar(&self) -> Option<EnergyDevice<'a>> {
        let id = self.only(dt::SOLAR_POWER.id, |_| true)?;
        let facts = self.node.iter().find(|f| f.id == id)?;
        Some(EnergyDevice {
            kind: Kind::SolarPower,
            facts,
            node: self.node,
        })
    }

    /// The Temperature Sensor components.
    pub fn temperature_sensors(&self) -> impl Iterator<Item = EndpointId> + 'a {
        self.components_of(dt::TEMPERATURE_SENSOR.id).map(|c| c.id)
    }
}

/// How a composed device breaks the Device Library.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Defect {
    /// A required component is absent.
    MissingComponent {
        /// The composed endpoint.
        device: EndpointId,
        /// The component's device type.
        device_type: u32,
        /// The tag that would have identified it.
        tag: Option<Tag>,
    },
    /// Several components claim a role only one may have.
    AmbiguousComponent {
        /// The composed endpoint.
        device: EndpointId,
        /// Their device type.
        device_type: u32,
        /// The tag they share.
        tag: Option<Tag>,
    },
    /// A component does not serve a cluster the composition requires.
    MissingCluster {
        /// The component endpoint.
        component: EndpointId,
        /// The cluster.
        cluster: ClusterId,
    },
    /// A component's cluster lacks a feature the composition requires.
    MissingFeature {
        /// The component endpoint.
        component: EndpointId,
        /// The cluster.
        cluster: ClusterId,
        /// The missing feature bits.
        features: u32,
    },
    /// A component's cluster lacks an attribute the composition requires.
    MissingAttribute {
        /// The component endpoint.
        component: EndpointId,
        /// The cluster.
        cluster: ClusterId,
        /// The attribute.
        attribute: AttributeId,
    },
}

fn device_type_name(id: u32) -> &'static str {
    dt::find(id).map_or("unknown device type", |d| d.name)
}

fn cluster_name(id: ClusterId) -> &'static str {
    crate::clusters::generated::find(id).map_or("unknown cluster", |c| c.name)
}

/// One line naming the endpoint, the device type or cluster, and what is missing.
impl core::fmt::Display for Defect {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let tagged = |f: &mut core::fmt::Formatter<'_>, tag: &Option<Tag>| match tag {
            Some(tag) => write!(f, " tagged {:#04x}/{:#04x}", tag.namespace, tag.tag),
            None => Ok(()),
        };
        match self {
            Self::MissingComponent {
                device,
                device_type,
                tag,
            } => {
                write!(
                    f,
                    "endpoint {device} has no {} component",
                    device_type_name(*device_type)
                )?;
                tagged(f, tag)
            }
            Self::AmbiguousComponent {
                device,
                device_type,
                tag,
            } => {
                write!(
                    f,
                    "endpoint {device} has several {} components",
                    device_type_name(*device_type)
                )?;
                tagged(f, tag)
            }
            Self::MissingCluster { component, cluster } => {
                write!(
                    f,
                    "endpoint {component} does not serve {}",
                    cluster_name(*cluster)
                )
            }
            Self::MissingFeature {
                component,
                cluster: crate::clusters::generated::descriptor::ID,
                features: crate::clusters::generated::descriptor::feature::TAG_LIST,
            } => write!(
                f,
                "endpoint {component} has no TagList to say which component it is"
            ),
            Self::MissingFeature {
                component,
                cluster,
                features,
            } => write!(
                f,
                "endpoint {component}'s {} lacks feature bits {features:#x}",
                cluster_name(*cluster)
            ),
            Self::MissingAttribute {
                component,
                cluster,
                attribute,
            } => write!(
                f,
                "endpoint {component}'s {} lacks attribute {attribute:#06x}",
                cluster_name(*cluster)
            ),
        }
    }
}

/// Checks every energy device in `node` against its Device Type Requirements.
///
/// Features and attributes are checked only where the facts describe the cluster
/// ([`EndpointFacts::served`]); a `ServerList` read from a peer says which clusters, not which
/// features, so for those the check is presence. Among several candidates for one untagged row,
/// one that meets every need satisfies it — the others are additional sensors and panels the
/// Device Library permits.
pub fn validate(node: &[EndpointFacts<'_>], mut found: impl FnMut(Defect)) {
    for device in devices(node) {
        validate_device(&device, &mut found);
    }
}

fn validate_device(device: &EnergyDevice<'_>, found: &mut impl FnMut(Defect)) {
    let composed = device.facts;
    for row in device.kind.composition().components {
        let candidates = || {
            device
                .components_of(row.device_type)
                .filter(move |c| match row.tag {
                    Some(tag) => c.tagged(tag),
                    // A phase, a panel or a string is measured besides the whole device, not
                    // instead of it.
                    None if row.device_type == dt::ELECTRICAL_SENSOR.id => {
                        matches!(SensorRole::of(c), SensorRole::Whole | SensorRole::Grid)
                    }
                    None => true,
                })
        };
        let required = match row.presence {
            Presence::Mandatory => true,
            Presence::Optional => false,
            Presence::IfComponent(other) => device.components_of(other).next().is_some(),
            Presence::UnlessClientOf(cluster) => !composed.clients.contains(&cluster),
        };
        let count = candidates().count();
        if count == 0 {
            if required {
                found(Defect::MissingComponent {
                    device: composed.id,
                    device_type: row.device_type,
                    tag: row.tag,
                });
            }
            continue;
        }
        if row.tag.is_some() && count > 1 {
            found(Defect::AmbiguousComponent {
                device: composed.id,
                device_type: row.device_type,
                tag: row.tag,
            });
            continue;
        }
        if row.every {
            for component in candidates() {
                meets(component, row.needs, found);
            }
            continue;
        }
        if candidates().any(|c| meets(c, row.needs, &mut |_| {})) {
            continue;
        }
        if let Some(first) = candidates().next() {
            meets(first, row.needs, found);
        }
    }
    // DL §14.1.6.2: "If the EVSE supports the V2X feature then the Device Energy Management
    // cluster ... SHALL support the PowerAdjustment (PA) feature."
    let discharges = composed
        .described(energy_evse::ID)
        .is_some_and(|c| c.feature_map & energy_evse::feature::V2_X != 0);
    if discharges {
        for component in device.components_of(dt::DEVICE_ENERGY_MANAGEMENT.id) {
            meets(component, &compositions::ADJUSTS_POWER, found);
        }
    }
}

/// Whether a component meets every need, reporting each one it misses.
fn meets(component: &EndpointFacts<'_>, needs: &[Need], found: &mut impl FnMut(Defect)) -> bool {
    let mut ok = true;
    for need in needs {
        let tag_list = need.cluster == crate::clusters::generated::descriptor::ID
            && need.features == crate::clusters::generated::descriptor::feature::TAG_LIST;
        if tag_list && matches!(component.servers, Servers::Listed(_)) {
            // A peer's `TagList` is the evidence that the feature is on.
            if component.tags.is_empty() {
                ok = false;
                found(Defect::MissingFeature {
                    component: component.id,
                    cluster: need.cluster,
                    features: need.features,
                });
            }
            continue;
        }
        if !component.serves(need.cluster) {
            ok = false;
            found(Defect::MissingCluster {
                component: component.id,
                cluster: need.cluster,
            });
            continue;
        }
        let Some(described) = component.described(need.cluster) else {
            continue;
        };
        let missing = need.features & !described.feature_map;
        if missing != 0 {
            ok = false;
            found(Defect::MissingFeature {
                component: component.id,
                cluster: need.cluster,
                features: missing,
            });
        }
        for attribute in need.attributes {
            if described.attribute(*attribute).is_none() {
                ok = false;
                found(Defect::MissingAttribute {
                    component: component.id,
                    cluster: need.cluster,
                    attribute: *attribute,
                });
            }
        }
    }
    ok
}
