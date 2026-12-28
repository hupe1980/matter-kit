+++
title = "Testing"
description = "Test a Matter device in Rust without hardware or waiting: a simulated IPv6 network with a virtual clock and packet loss, and how matter-kit itself is tested."
weight = 14

[extra]
seo_title = "Test Matter devices with a simulated network and virtual clock"
+++

## How do I test timers and packet loss?

With `platform::sim`: an IPv6 network inside your test, with a virtual clock and with loss,
duplication and jitter that you choose. An hour passes at once, and the same seed gives the same run.

```rust
use matter_kit::platform::sim::{Impairment, SimNet, block_on};
use matter_kit::platform::{Duration, Timer};

let net = SimNet::new(42);
net.impair(Impairment::lossy(30));      // lose three datagrams in ten

let start = Timer::now(&net);
block_on(&net, async { net.sleep(Duration::from_secs(3600)).await });
assert_eq!(Timer::now(&net).saturating_duration_since(start), Duration::from_secs(3600));
```

The runtime and every protocol layer take the time as an argument, so they can also be tested without
any network. Two examples run on the simulator:

```sh
cargo run --example commission --features std        # PASE, then a wrong passcode
cargo run --example reliable_exchange --features std # retransmission on a lossy link
```

## What should I check in my own device?

```rust,ignore
#[test]
fn the_node_is_conformant() {
    clusters::validate_node(&node(), |defect| panic!("{defect}"));
}
```

This finds missing clusters, features and elements before a certification lab does. For an energy
device add `energy::validate`.

Then run a controller against it. The scripts on the
[interoperability page](@/docs/interop.md) need only Docker.

## How is matter-kit tested?

| Check | Finds |
|---|---|
| The specification's published test vectors | Wrong encodings and cryptography |
| <!-- stats:fuzz-targets -->29<!-- /stats --> fuzz targets, on every change and longer each night | Panics, endless loops, broken limits |
| Simulated networks with loss and duplication | Wrong timing and retransmission |
| Hand-written clusters against the generated definitions | Transcription errors |
| [Other implementations](@/docs/interop.md) | Misreadings shared by both ends of our own tests |
| Every combination of Cargo features | Features that do not build together |
| A light linked for an nRF52840, with a size budget | Growth |

Run them with:

```sh
cargo test --all-features
cargo test --no-default-features
cargo +nightly fuzz run tlv     # `cargo fuzz list` shows the others
./footprint/run.sh              # needs the thumbv7em target and llvm-tools
```
