# matter-kit

A [Matter](https://csa-iot.org/all-solutions/matter/) 1.6.1 stack in Rust for smart-home devices,
bridges and controllers. One crate, `no_std`, no heap, no async runtime of its own.

[![Crates.io](https://img.shields.io/crates/v/matter-kit.svg)](https://crates.io/crates/matter-kit)
[![docs.rs](https://img.shields.io/docsrs/matter-kit)](https://docs.rs/matter-kit)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)
[![Guides](https://img.shields.io/badge/guides-hupe1980.github.io%2Fmatter--kit-0b6bcb.svg)](https://hupe1980.github.io/matter-kit)

- **The device loop is included.** `node::Runtime` runs sessions, chunked reads, subscriptions,
  retransmission and the commissioning sequence. You supply clusters and sockets.
- **Generated from the standard.** All <!-- stats:clusters -->135<!-- /stats --> clusters and
  <!-- stats:device-types -->91<!-- /stats --> device types come from the CSA's data model, and
  `validate_node` checks your device against them.
- **Sized at compile time.** Tables are fixed-size arrays. One below the specification's minimum does
  not build.
- **No panics on network input.** `unsafe` is forbidden, unwrapping, indexing and unchecked arithmetic
  are denied, and every parser is fuzzed.
- **Energy devices.** Solar, batteries, heat pumps, water heaters and chargers, with tariffs, prices
  and grid conditions.
- **Tested against others.** The CHIP SDK's `chip-tool` and Home Assistant's Matter Server commission
  the examples with attestation verified, and eleven CSA Test Harness cases pass. See
  [Interoperability](https://hupe1980.github.io/matter-kit/docs/interop/).

A light on an nRF52840 takes <!-- stats:flash-kib -->230<!-- /stats --> KiB of flash and
<!-- stats:ram-kib -->87<!-- /stats --> KiB of RAM, plus the radio and the call stack.

## Try it

```sh
git clone https://github.com/hupe1980/matter-kit && cd matter-kit
cargo run --example light --features std
chip-tool pairing onnetwork 1 20202021
```

## Use it

```sh
cargo add matter-kit                  # a device: no_std, no heap
cargo add matter-kit --features std   # with sockets and a file-backed store
```

```rust,ignore
impl OnOffHooks for Lamp {
    fn set(&self, on: bool) { /* drive the pin */ }
}

let root = Root::new(&tables, &PRODUCT, attestation, &passcode, &diagnostics)?;
let handler = Endpoints((
    At::new(0, root.serving(node, ())),
    At::new(1, (Descriptor::new(node, 1), &identify, &groups, &lamp, &scenes)),
));
let device = root.device(node, &handler)?;

let mut runtime = Runtime::<DefaultConfig>::new(&rng)?;
block_on(runtime.run(&device, &udp, Mdns { socket: &mdns, group, interface },
                     &mut advertiser, &timer, |notice| println!("{notice:?}")));
```

[`examples/light.rs`](https://github.com/hupe1980/matter-kit/blob/main/examples/light.rs) is the
complete program. There are also
[a bridge](https://github.com/hupe1980/matter-kit/blob/main/examples/bridge.rs),
[energy devices](https://github.com/hupe1980/matter-kit/blob/main/examples/energy_device.rs) and
[an energy manager's view](https://github.com/hupe1980/matter-kit/blob/main/examples/energy.rs).

<a id="status"></a>

## Status

Pre-1.0: the API can change with each minor version.

Commissioning, the interaction model, access control, groups, discovery, OTA, energy management and the
controller side are supported. You bring the radio driver, storage for the node's state, and behaviour
for application clusters beyond the <!-- stats:cluster-behaviours -->41<!-- /stats --> included. The
[status page](https://hupe1980.github.io/matter-kit/docs/status/) has the details.

## Documentation

- [Getting started](https://hupe1980.github.io/matter-kit/docs/getting-started/) and
  [Matter in ten minutes](https://hupe1980.github.io/matter-kit/docs/matter-in-ten-minutes/)
- [API reference](https://docs.rs/matter-kit)
- [Changelog](https://github.com/hupe1980/matter-kit/blob/main/CHANGELOG.md) and
  [stability](https://hupe1980.github.io/matter-kit/docs/stability/)
- [Security](https://github.com/hupe1980/matter-kit/blob/main/SECURITY.md): how to report a
  vulnerability, guarantees and limits

<a id="license"></a>

## License

[Apache-2.0](https://github.com/hupe1980/matter-kit/blob/main/LICENSE-APACHE) or
[MIT](https://github.com/hupe1980/matter-kit/blob/main/LICENSE-MIT), at your option.

Matter® is a registered trademark of the Connectivity Standards Alliance. This project is not
affiliated with or endorsed by the Alliance, and nothing here is a certified implementation.
