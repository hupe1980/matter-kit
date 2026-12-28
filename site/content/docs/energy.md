+++
title = "Energy"
description = "Matter energy management in Rust: solar, battery, heat pump, water heater and EV charger devices, power adjustment, tariffs, prices and grid conditions."
weight = 6

[extra]
seo_title = "Matter energy management in Rust: solar, battery, heat pump, EVSE"
+++

matter-kit covers both sides of home energy management: the **devices** that report and shift their
power, and the **energy manager** that finds and steers them.

```sh
cargo run --example energy_device --features std solar   # or battery, heat-pump, evse
```

## Which clusters does an energy device need?

| Cluster | Says |
|---|---|
| Electrical Power Measurement, Electrical Energy Measurement | What the device uses or produces |
| Power Topology | What that measurement covers: the node, an endpoint, or a set |
| Device Energy Management | What the device can shift, and takes orders to do so |
| Energy EVSE, Water Heater Management | How to run a charger or a hot-water tank |
| Power Source | A battery's state of charge |

Sections named on this page are in the Application Cluster Specification, and `DL` is the Device
Library.

**Power is negative when a device generates**, for solar and for a discharging battery. **A missing
reading is null**, never zero.

## Which endpoint has the battery's power?

Solar Power, Battery Storage and Heat Pump are composed: the endpoint with the device type is only
the entry point, and the measurements are on its parts (DL §14.3.1). `energy::devices` finds them
from descriptor data, whichever client read it:

```rust,ignore
for device in energy::devices(&node) {
    device.kind();              // Kind::BatteryStorage
    device.grid_sensor();       // power at the connection point
    device.battery_sensor();    // power of the battery itself
    device.battery_source();    // state of charge
    device.energy_management(); // where to send orders
    device.solar();             // the solar part of a hybrid inverter
}
energy::validate(&node, |defect| eprintln!("{defect}"));
```

Components of one type are told apart by their semantic tags. If two endpoints claim the same role the
answer is `None`, and `validate` names the conflict.

## How does a device offer flexibility?

It claims the features it can keep, and implements `DemHooks`:

| Feature | The device can |
|---|---|
| Power Adjustment | Run at a given power for a time |
| Pausable | Pause and resume |
| Start Time Adjustment | Start later or earlier |
| Power, State, Forecast reporting | Tell its plan |
| Constraint-based and Forecast Adjustment | Change its plan on request |

```rust,ignore
let dem = DeviceEnergyManagement::new(&appliance, feature::POWER_ADJUSTMENT | feature::PAUSABLE);
```

- **The user can opt out** of grid optimisation, of local optimisation, or of both. The cluster
  refuses orders with a cause the user has opted out of.
- **An order ends by itself.** A new order replaces the running one without an end event (§9.2.9.1.4).
- **Limits are checked**: power or duration outside the offered range is refused.

## How does a charger behave when the energy manager fails?

`EnableCharging` has an end time. If the manager crashes, charging stops at that time and not before
(§9.3.8.4). Charging and discharging have separate windows, so one can end while the other goes on.

```rust,ignore
let evse: EnergyEvse<'_, WallBox> = EnergyEvse::new(&wall_box, feature::CHARGING_PREFERENCES);
evse.restore(saved);                 // after a restart
let to_store = evse.saved();         // whenever it changed
```

`EvseHooks::apply` receives the supply that is in effect: whether to charge, and the lowest and
highest current after circuit, cable, vehicle and user limits. `EvseHooks::utc` gives the time.
Without it, a window cannot end on time.

## Mode clusters

Energy EVSE Mode, Water Heater Mode, Dishwasher Mode and the others share one implementation:

```rust,ignore
let mode = Mode::<_, { energy_evse_mode::ID }>::new(
    &energy_evse_mode::CLUSTER, &appliance, SUPPORTED_MODES, 0,
)?;
```

`new` refuses modes that a controller could not tell apart, or that lack a tag the cluster requires.

## Tariffs, prices and grid conditions

```rust,ignore
let tariff = CommodityTariff::new(feature::PRICING);
tariff.load(&TARIFF)?;              // checked first; a refused tariff leaves the old one
tariff.set_utc_offset(3600);        // the meter's time zone, daylight saving included
runtime.set_utc(epoch_s, now);      // a time the device trusts
```

From then on the node follows the tariff and tells subscribers about each change.

- **Commodity Tariff** is a calendar of day patterns, seasons and exceptions. An energy manager
  resolves one it has read with `Tariff::at(utc, offset)`, which returns the components in force.
  The crate has no time-zone database, so the offset comes from you.
- **Commodity Price** and **Electrical Grid Conditions** take a list of periods: the current one, and
  the forecast after it.

[`examples/energy.rs`](https://github.com/hupe1980/matter-kit/blob/main/examples/energy.rs) finds a
battery and a charger in a node and walks through a day of a tariff.

## Can I limit a device's power to a range?

No. Matter 1.6.1 has set points, not ranges: `PowerAdjustRequest` holds one power for a time. To keep
a device under a limit, send a new order when the limit changes.
