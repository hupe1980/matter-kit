+++
title = "Clusters"
description = "Choose Matter clusters in Rust: descriptors derived from the CSA data model, conformance checks, device types, hooks for your hardware, and how to build a bridge."
weight = 5

[extra]
seo_title = "Matter clusters, device types and bridges in Rust"
+++

matter-kit has two things for a cluster: its **definition**, generated from the Alliance's data
model for all <!-- stats:clusters -->135<!-- /stats --> clusters, and for
<!-- stats:cluster-behaviours -->41<!-- /stats --> of them its **behaviour**, written by hand. For a
cluster without behaviour here, implement `ClusterHandler` on top of the generated types.

## How do I serve a cluster?

Implement its hooks, which are the part only your product knows:

```rust,ignore
use matter_kit::clusters::on_off::{self, OnOff, OnOffHooks};

struct Lamp;
impl OnOffHooks for Lamp {
    fn set(&self, on: bool) { /* drive the pin */ }
}
let lamp_cluster = OnOff::new(&Lamp, on_off::feature::LIGHTING, None);
```

The cluster does the rest: timers, the global scene, start-up behaviour. The third argument is the
stored `StartUpOnOff`. A client can change it, so save `start_up_on_off()`.

## Which attributes and commands must it have?

That depends on the features you claim. `StartUpOnOff`, for example, is mandatory with Lighting and
forbidden without it. Let the generated tables decide:

```rust,ignore
let set = OnOff::<Lamp>::conforming(on_off::feature::LIGHTING, &Optional::NONE)?;
let descriptor = set.descriptor();   // AttributeList and AcceptedCommandList follow from it
```

`Optional` names the optional elements your product implements.

To check a descriptor you wrote yourself:

```rust,ignore
generated::find(on_off::ID).unwrap().validate(&descriptor, |defect| eprintln!("{defect}"));
```

It reports missing mandatory elements, forbidden ones, unknown features, a wrong `ClusterRevision`,
and provisional elements in a build without the `provisional` feature.

## Does my endpoint match its device type?

```rust,ignore
clusters::validate_node(&node, |defect| eprintln!("{defect}"));
// endpoint 0 (Root Node): Groupcast (0x0065) is required and not served,
//   because GroupcastListenerCond holds: endpoint 1 claims On/Off Light
```

This checks the whole node against the Device Library: server and client clusters, required features
and elements, and rules between endpoints. An On/Off Light needs the Lighting feature,
`TriggerEffect` and `CopyScene`, for example. A switch declares On/Off as a client:

```rust,ignore
Endpoint::new(1, &switch_clusters).with_clients(&[identify::ID, on_off::ID])
```

Call the validator in a test. In a device's start-up it links every cluster's table and costs flash.

## More than one endpoint

`At` binds clusters to an endpoint, and `Endpoints` routes to the right one:

```rust,ignore
let handler = Endpoints((
    At::new(0, root.serving(node, ())),
    At::new(1, (Descriptor::new(node, 1), &identify, &groups, &lamp, &scenes)),
));
```

## Lights: Groups, Scenes and Level Control

- **Groups and Scenes share a table**, because removing a group removes its scenes (§1.3.7.4 of the
  Application Cluster Specification). Create the `SceneTable` first and give it to both.
- **`Groups::with_keys`** refuses a group the node has no key for. Without it the node accepts a
  membership in a group it can never hear.
- **A fabric can use at most half of the scene table**, so that the next one finds room.
- **Level Control** has two sets of commands. `MoveToLevel` does nothing while the light is off;
  `MoveToLevelWithOnOff` switches it. Use `LevelControl::with_on_off` to connect the two clusters.

## Network diagnostics

Ethernet, Wi-Fi and Thread diagnostics read from a driver trait you implement. The return type says
what is allowed:

| Type | Meaning |
|---|---|
| `Option<T>` | Mandatory. `None` is sent as null: not known right now. |
| `Reading<T>` | Optional. `Reading::Unsupported` also removes it from `AttributeList`. |
| A slice | A list, which may be empty |

Claim a counter feature only if you count. Report events with `record`:

```rust,ignore
wifi.record(wi_fi_network_diagnostics::Event::Disconnection { reason_code });
```

## A bridge

A bridge presents devices that do not speak Matter, such as Zigbee lamps:

```text
endpoint 0   Root Node
endpoint 1   Aggregator                       PartsList = [2, 3]
endpoint 2     Bridged Node + On/Off Light    a Zigbee lamp
endpoint 3     Bridged Node + On/Off Light    a Z-Wave lamp
```

- **Each bridged endpoint** has two device types: Bridged Node, and what the device is.
- **Leave out what you do not know.** `BridgedDevice`'s fields are `Option`, and `optional_for`
  derives the attribute list from the ones you set (§9.13.5).
- **Keep the endpoint when a device is lost.** `Reachable` turns false and `ReachableChanged` is sent
  once. Bindings and scenes that point at the endpoint stay valid.
- **Endpoints are fixed while the node runs.** Restart it to add one.

`cargo run --example bridge --features std` runs one. With `BRIDGE_LOST=Hallway` it loses a device at
the first command to it.

## Changes and events

The runtime gives each cluster a turn when it is due and reports what it returns. A value read from a
hook, such as measured power, is compared at an interval you set with `Runtime::with_sampling`.
