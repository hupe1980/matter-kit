//! The Device Type Requirements of the five composed energy device types (DL §14.1–§14.5).
//!
//! Each Device Library section has three tables — the component device types with their
//! constraint and conformance, the clusters the composition demands of each component, and the
//! features and attributes it demands of those clusters — and the CSA's XML carries only the
//! middle one. So these are transcribed from the Device Library. Every id, feature bit and
//! attribute is the generated constant: a renamed or removed element fails the build, and the
//! section is cited on each table so `cargo xtask cite` can check it.
//!
//! A row with "min 2" whose two instances differ — Battery Storage's grid-side and battery-side
//! Power Source — is two [`Component`]s told apart by their semantic tag, which is how DL
//! §14.4.6.3 tells them apart.

use crate::clusters::generated::namespaces::{electrical_measurement as em, power_source as ps};
use crate::clusters::generated::{
    descriptor, device_energy_management as dem, device_types as dt,
    electrical_energy_measurement as eem, electrical_power_measurement as epm, power_source,
    thermostat, user_label,
};
use crate::im::{AttributeId, ClusterId};

/// A semantic tag from a standard namespace (Core §9.8.1, with a null `MfgCode`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tag {
    /// `NamespaceID`.
    pub namespace: u8,
    /// `Tag`.
    pub tag: u8,
}

impl Tag {
    /// Power Source namespace, `Grid` — the component at the premises connection.
    pub const GRID: Self = Self {
        namespace: ps::ID,
        tag: ps::GRID,
    };
    /// Power Source namespace, `Battery` — the component on the battery's own side.
    pub const BATTERY: Self = Self {
        namespace: ps::ID,
        tag: ps::BATTERY,
    };
    /// Electrical Measurement namespace, `AC` — the whole single- or polyphase AC load.
    pub const AC: Self = Self {
        namespace: em::ID,
        tag: em::AC,
    };
    /// Electrical Measurement namespace, `DC`.
    pub const DC: Self = Self {
        namespace: em::ID,
        tag: em::DC,
    };
}

/// When a component must be present.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Presence {
    /// Conformance `M`.
    Mandatory,
    /// Conformance `O`, or `desc` with no rule a validator can evaluate.
    Optional,
    /// Required when the composition includes a component of this device type — Water Heater's
    /// "If a Device Energy Management device type is included as part of a composition, the
    /// Electrical Sensor device type SHALL also be included."
    IfComponent(u32),
    /// Required unless the composed endpoint is a client of this cluster — Heat Pump's "SHALL
    /// include either one or more Thermostat devices, or include a Thermostat client."
    UnlessClientOf(ClusterId),
}

/// What a composition demands of one cluster on a component.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Need {
    /// The cluster, which the component must serve.
    pub cluster: ClusterId,
    /// Feature bits it must have.
    pub features: u32,
    /// Attributes it must serve.
    pub attributes: &'static [AttributeId],
}

impl Need {
    const fn cluster(cluster: ClusterId) -> Self {
        Self {
            cluster,
            features: 0,
            attributes: &[],
        }
    }

    const fn features(cluster: ClusterId, features: u32) -> Self {
        Self {
            cluster,
            features,
            attributes: &[],
        }
    }

    const fn with(cluster: ClusterId, features: u32, attributes: &'static [AttributeId]) -> Self {
        Self {
            cluster,
            features,
            attributes,
        }
    }
}

/// One row of a Device Type Requirements table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Component {
    /// The component's device type.
    pub device_type: u32,
    /// Whether it must be present.
    pub presence: Presence,
    /// The tag that tells it apart from another component of the same type.
    pub tag: Option<Tag>,
    /// Whether every component of the type owes `needs`, or one of them. More sensors than the
    /// required one may measure a phase or a panel and carry less.
    pub every: bool,
    /// What the composition demands of its clusters.
    pub needs: &'static [Need],
}

/// A composed device type's requirements.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Composition {
    /// The composed device type.
    pub device_type: u32,
    /// Its components.
    pub components: &'static [Component],
}

const TAG_LIST: Need = Need::features(descriptor::ID, descriptor::feature::TAG_LIST);
const MEASURES_POWER_AND_ENERGY: [Need; 2] = [Need::cluster(epm::ID), Need::cluster(eem::ID)];
pub(super) const ADJUSTS_POWER: [Need; 1] =
    [Need::features(dem::ID, dem::feature::POWER_ADJUSTMENT)];
const AC_VOLTAGE_AND_CURRENT: Need = Need::with(
    epm::ID,
    epm::feature::ALTERNATING_CURRENT,
    &[epm::attribute::VOLTAGE, epm::attribute::ACTIVE_CURRENT],
);

/// DL §14.1.6, EVSE.
pub static EVSE: Composition = Composition {
    device_type: dt::ENERGY_EVSE.id,
    components: &[
        Component {
            device_type: dt::POWER_SOURCE.id,
            presence: Presence::Mandatory,
            tag: None,
            every: false,
            needs: &[],
        },
        Component {
            device_type: dt::DEVICE_ENERGY_MANAGEMENT.id,
            presence: Presence::Mandatory,
            tag: None,
            every: false,
            needs: &[Need::features(
                dem::ID,
                dem::feature::POWER_FORECAST_REPORTING,
            )],
        },
        Component {
            device_type: dt::ELECTRICAL_SENSOR.id,
            presence: Presence::Mandatory,
            tag: None,
            every: false,
            needs: &MEASURES_POWER_AND_ENERGY,
        },
    ],
};

/// DL §14.2.7, Water Heater.
pub static WATER_HEATER: Composition = Composition {
    device_type: dt::WATER_HEATER.id,
    components: &[
        Component {
            device_type: dt::POWER_SOURCE.id,
            presence: Presence::Optional,
            tag: None,
            every: false,
            needs: &[],
        },
        Component {
            device_type: dt::TEMPERATURE_SENSOR.id,
            presence: Presence::Optional,
            tag: None,
            every: true,
            needs: &[],
        },
        Component {
            device_type: dt::DEVICE_ENERGY_MANAGEMENT.id,
            presence: Presence::Optional,
            tag: None,
            every: false,
            needs: &[Need::features(
                dem::ID,
                dem::feature::POWER_FORECAST_REPORTING,
            )],
        },
        Component {
            device_type: dt::ELECTRICAL_SENSOR.id,
            presence: Presence::IfComponent(dt::DEVICE_ENERGY_MANAGEMENT.id),
            tag: None,
            every: false,
            needs: &MEASURES_POWER_AND_ENERGY,
        },
    ],
};

/// DL §14.3.6, Solar Power.
pub static SOLAR_POWER: Composition = Composition {
    device_type: dt::SOLAR_POWER.id,
    components: &[
        Component {
            device_type: dt::POWER_SOURCE.id,
            presence: Presence::Mandatory,
            tag: None,
            every: false,
            needs: &[
                Need::features(power_source::ID, power_source::feature::WIRED),
                TAG_LIST,
            ],
        },
        Component {
            device_type: dt::TEMPERATURE_SENSOR.id,
            presence: Presence::Optional,
            tag: None,
            every: true,
            needs: &[TAG_LIST],
        },
        Component {
            device_type: dt::DEVICE_ENERGY_MANAGEMENT.id,
            presence: Presence::Optional,
            tag: None,
            every: false,
            needs: &ADJUSTS_POWER,
        },
        Component {
            device_type: dt::ELECTRICAL_SENSOR.id,
            presence: Presence::Mandatory,
            tag: None,
            every: false,
            needs: &[
                Need::with(
                    epm::ID,
                    0,
                    &[epm::attribute::VOLTAGE, epm::attribute::ACTIVE_CURRENT],
                ),
                Need::features(eem::ID, eem::feature::EXPORTED_ENERGY),
            ],
        },
    ],
};

/// DL §14.4.6, Battery Storage.
pub static BATTERY_STORAGE: Composition = Composition {
    device_type: dt::BATTERY_STORAGE.id,
    components: &[
        Component {
            device_type: dt::POWER_SOURCE.id,
            presence: Presence::Mandatory,
            tag: Some(Tag::GRID),
            every: false,
            needs: &[
                TAG_LIST,
                Need::features(power_source::ID, power_source::feature::WIRED),
            ],
        },
        Component {
            device_type: dt::POWER_SOURCE.id,
            presence: Presence::Mandatory,
            tag: Some(Tag::BATTERY),
            every: false,
            needs: &[
                TAG_LIST,
                Need::with(
                    power_source::ID,
                    power_source::feature::BATTERY,
                    &[
                        power_source::attribute::BAT_VOLTAGE,
                        power_source::attribute::BAT_PERCENT_REMAINING,
                        power_source::attribute::BAT_TIME_REMAINING,
                        power_source::attribute::ACTIVE_BAT_FAULTS,
                        power_source::attribute::BAT_CAPACITY,
                        power_source::attribute::BAT_TIME_TO_FULL_CHARGE,
                        power_source::attribute::BAT_CHARGING_CURRENT,
                        power_source::attribute::ACTIVE_BAT_CHARGE_FAULTS,
                    ],
                ),
            ],
        },
        Component {
            device_type: dt::SOLAR_POWER.id,
            presence: Presence::Optional,
            tag: None,
            every: false,
            needs: &[],
        },
        Component {
            device_type: dt::TEMPERATURE_SENSOR.id,
            presence: Presence::Optional,
            tag: None,
            every: true,
            needs: &[TAG_LIST],
        },
        Component {
            device_type: dt::DEVICE_ENERGY_MANAGEMENT.id,
            presence: Presence::Mandatory,
            tag: None,
            every: false,
            needs: &ADJUSTS_POWER,
        },
        Component {
            device_type: dt::ELECTRICAL_SENSOR.id,
            presence: Presence::Mandatory,
            tag: Some(Tag::GRID),
            every: false,
            needs: &[
                TAG_LIST,
                AC_VOLTAGE_AND_CURRENT,
                Need::features(eem::ID, eem::feature::EXPORTED_ENERGY),
            ],
        },
        Component {
            device_type: dt::ELECTRICAL_SENSOR.id,
            presence: Presence::Mandatory,
            tag: Some(Tag::BATTERY),
            every: false,
            needs: &[
                TAG_LIST,
                Need::with(
                    epm::ID,
                    epm::feature::DIRECT_CURRENT,
                    &[epm::attribute::VOLTAGE, epm::attribute::ACTIVE_CURRENT],
                ),
                Need::features(eem::ID, eem::feature::EXPORTED_ENERGY),
            ],
        },
    ],
};

/// DL §14.5.6, Heat Pump.
pub static HEAT_PUMP: Composition = Composition {
    device_type: dt::HEAT_PUMP.id,
    components: &[
        Component {
            device_type: dt::POWER_SOURCE.id,
            presence: Presence::Mandatory,
            tag: Some(Tag::GRID),
            every: false,
            needs: &[
                Need::features(power_source::ID, power_source::feature::WIRED),
                TAG_LIST,
            ],
        },
        Component {
            device_type: dt::THERMOSTAT.id,
            presence: Presence::UnlessClientOf(thermostat::ID),
            tag: None,
            every: true,
            needs: &[TAG_LIST, Need::cluster(user_label::ID)],
        },
        Component {
            device_type: dt::TEMPERATURE_SENSOR.id,
            presence: Presence::Optional,
            tag: None,
            every: true,
            needs: &[TAG_LIST],
        },
        Component {
            device_type: dt::DEVICE_ENERGY_MANAGEMENT.id,
            presence: Presence::Mandatory,
            tag: None,
            every: false,
            needs: &ADJUSTS_POWER,
        },
        Component {
            device_type: dt::WATER_HEATER.id,
            presence: Presence::Optional,
            tag: None,
            every: false,
            needs: &[],
        },
        Component {
            device_type: dt::ELECTRICAL_SENSOR.id,
            presence: Presence::Mandatory,
            tag: None,
            every: false,
            needs: &[AC_VOLTAGE_AND_CURRENT, Need::cluster(eem::ID)],
        },
    ],
};

/// The five, for a caller that wants to walk them.
pub static ALL: [&Composition; 5] = [
    &EVSE,
    &WATER_HEATER,
    &SOLAR_POWER,
    &BATTERY_STORAGE,
    &HEAT_PUMP,
];
