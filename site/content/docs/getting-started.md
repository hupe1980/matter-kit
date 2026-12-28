+++
title = "Getting started"
description = "Build a Matter device in Rust: install matter-kit, commission the example light with chip-tool, describe endpoints and clusters, and run the node."
weight = 2

[extra]
seo_title = "Build a Matter device in Rust: getting started"
+++

## Run the example light

```sh
git clone https://github.com/hupe1980/matter-kit && cd matter-kit
cargo run --example light --features std
chip-tool pairing onnetwork 1 20202021
```

This is an On/Off Light on UDP 5540 and mDNS 5353. Set `MATTER_IFINDEX` to the interface to
advertise on; the default is loopback. The other devices are commissioned the same way:

```sh
cargo run --example bridge --features std
cargo run --example energy_device --features std solar  # or battery, heat-pump, evse
```

## Install

```sh
cargo add matter-kit                  # a device: no_std, no heap
cargo add matter-kit --features std   # with sockets and a file-backed store
```

| Feature | Adds |
|---|---|
| `rustcrypto` (default) | The software cryptography. Sessions, certificates and the node runtime need it. Private keys can still live in a secure element, behind `crypto::KeyStore`. |
| `std` | Sockets, timers, a file-backed key-value store. Implies `alloc`. |
| `alloc` | Growable collections. |
| `log`, `defmt` | Logging of every `node::Notice`. Choose one. |
| `sync-mutex` | State that can be shared between threads, for [controllers](@/docs/controller.md#threads). |
| `paf`, `nfc` | The Wi-Fi PAF and NFC transports. |
| `provisional` | Elements the specification calls provisional. They cannot be certified. |

The minimum Rust version is 1.88.

## Build a device

A device is made of the root endpoint, your own clusters and the runtime.
[`examples/light.rs`](https://github.com/hupe1980/matter-kit/blob/main/examples/light.rs) is the
complete program; this is its outline.

**1. The root endpoint.** `Tables` holds fabrics, keys and access control. `Root` serves the
clusters that commissioning needs.

```rust,ignore
let tables = Tables::<_, _>::new(SoftKeyStore::<8>::new(), StdRng)?;
let passcode = Passcode::new(PASSCODE, ITERATIONS, &rng)?;
let root = Root::new(&tables, &PRODUCT, attestation.device(), &passcode, &diagnostics)?;
```

For development, `DevelopmentAttestation::generate` makes the attestation certificates. A product
has its own from manufacture.

**2. Your clusters.** Implement the hooks trait for what your hardware does. The cluster keeps the
protocol's state machine.

```rust,ignore
impl OnOffHooks for Lamp {
    fn set(&self, on: bool) { /* drive the pin */ }
}
let lamp_cluster = OnOff::new(&lamp, on_off::feature::LIGHTING, None);
```

**3. The node.** List endpoints, clusters and device types, and let `validate_node` check them
against the Device Library.

```rust,ignore
let endpoints = [
    Endpoint::new(0, &root_clusters).with_device_types(ROOT_NODE),
    Endpoint::new(1, &lamp_clusters).with_device_types(ON_OFF_LIGHT),
];
let node = Node::new(&endpoints);
validate_node(&node, |defect| eprintln!("{defect}"));

let handler = Endpoints((
    At::new(0, root.serving(node, ())),
    At::new(1, (Descriptor::new(node, 1), &identify, &groups, &lamp_cluster, &scenes)),
));
let device = root.device(node, &handler)?;
```

**4. The loop.**

```rust,ignore
let mut runtime = Runtime::<DefaultConfig>::new(&rng)?;
block_on(runtime.run(&device, &udp, Mdns { socket: &mdns, group, interface },
                     &mut advertiser, &timer, |notice| println!("{notice:?}")));
```

To use a loop of your own, drive the runtime directly. It does no I/O:

```rust,ignore
runtime.receive(&device, &mut datagram, from, now); // a datagram came in
runtime.poll(&device, now);                         // timers, reports, retransmissions
while let Some((peer, bytes)) = runtime.transmit() { send(peer, bytes) }
while let Some(notice) = runtime.notice() { log(notice) }
let wake = runtime.next_deadline(&device);          // sleep until here
```

## Size the tables

The defaults are the specification's minimum. `Config` says what each fabric is promised, and every
table checks at compile time that it can keep those promises.

```rust
use matter_kit::Config;

struct Light;
impl Config for Light {
    const FABRICS: usize = 6;                  // Core §11.18.5.3: 5 to 254
    const SUBSCRIPTIONS_PER_FABRIC: usize = 4; // Core §2.11.2.2: at least 3
}
```

## Save state across a restart

The node does not store anything by itself. A product has to save its fabrics, access control
entries, group keys, operational keys and cluster settings through its own storage, and restore them
before it starts. `platform::KvStore` is the storage trait, and `platform::os::FileKv` implements it
on files. The examples save nothing and must be commissioned again after a restart.

## Build for a target

```sh
cargo build --target thumbv7em-none-eabihf        # Cortex-M4F
cargo build --target riscv32imac-unknown-none-elf # RISC-V
```

Implement `platform::{Udp, Timer, Rng, KvStore}` for your chip. The Thread, Wi-Fi or Ethernet driver
comes from your platform.
