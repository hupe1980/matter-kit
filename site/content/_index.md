+++
title = "matter-kit"
description = "A Matter 1.6.1 protocol implementation in Rust: one crate, no_std, no allocation, and no runtime of its own. A node that could not pass certification does not compile, and nothing panics on network input."
template = "index.html"

[extra]
tagline = "Matter is the CSA smart-home standard behind Apple Home, Google Home, Alexa and SmartThings. matter-kit implements specification 1.6.1 in a single Rust crate that fits a microcontroller and brings no runtime of its own."
status_note = "Pre-1.0. The CHIP SDK's chip-tool commissions the example device with attestation verified, and eleven CSA Test Harness cases pass against it. Most application clusters' behaviour is what is left."

[[extra.pillars]]
title = "One crate"
body = "Not a family to keep in version step. Everything optional is a Cargo feature, and the code generator is repository tooling rather than a dependency."

[[extra.pillars]]
title = "The sequence is a type"
body = "node::Runtime owns what every device must do in order — chunked reads, subscriptions and reports, retransmission, and what follows AddNOC, RemoveFabric or a lapsed fail-safe. The application supplies clusters and sockets."

[[extra.pillars]]
title = "A capacity is checked against the specification"
body = "Every table is a fixed-capacity array, and each one asserts at compile time that it can keep the per-fabric promises the node advertises. A node that could not pass certification does not compile, and the build error names the rule it breaks."

[[extra.pillars]]
title = "No runtime is chosen for you"
body = "async over core::future and small platform traits: sockets, timers, randomness, storage. No executor crate is in the tree."

[[extra.pillars]]
title = "Nothing panics on network input"
body = "unwrap, expect, panic!, slice indexing, unchecked arithmetic and truncating casts are denied crate-wide. Resource exhaustion is a value, so a device that runs out of exchanges answers BUSY rather than aborting."

[[extra.faq]]
q = "What is matter-kit?"
a = "A Rust implementation of Matter, the CSA smart-home protocol, for devices, bridges and controllers. It is one crate, no_std and allocation-free, and covers the protocol from TLV and the message layer through commissioning, access control and the interaction model to the generated cluster library."

[[extra.faq]]
q = "Which Matter version does it implement?"
a = "Matter 1.6.1. The clusters and device types are generated from the CSA's 1.6.1 data model, including Groupcast with the auxiliary ACL and the Matter 1.5 energy tariff clusters."

[[extra.faq]]
q = "Does it run on a microcontroller?"
a = "Yes. It needs no heap and no operating system and builds for thumbv7em-none-eabihf and riscv32imac-unknown-none-elf. CI links a complete light for an nRF52840 and fails if the stack needs more than 100 KiB of flash or 48 KiB of RAM; the radio stack comes on top."

[[extra.faq]]
q = "Is it certified?"
a = "Products are certified, not libraries. matter-kit is built to be certifiable: it is generated from the data model the CSA Test Harness reads, the CHIP SDK's chip-tool commissions its example light with attestation verified, and Test Harness cases run against it."

[[extra.faq]]
q = "How does it differ from the CHIP SDK and rs-matter?"
a = "The CHIP SDK is the C++ reference implementation and rs-matter the other Rust one. matter-kit is a single crate, checks every table's capacity against the specification at compile time, brings no executor, and denies panics on network input crate-wide."

[[extra.faq]]
q = "Can an energy manager use it?"
a = "Yes. It finds Solar Power, Battery Storage, Heat Pump, EVSE and Water Heater devices in any node from descriptor data, validates their composition, and serves and resolves the Commodity Tariff, Commodity Price and Electrical Grid Conditions clusters."
+++

```rust
use matter_kit::{DefaultConfig, acl::Acl};

// Four entries for each of five fabrics is §2.11.1.1's minimum, and the default.
let acl: Acl<DefaultConfig> = Acl::new();

// error: Acl: Core §2.11.1.1 promises ACL_ENTRIES_PER_FABRIC to every fabric,
//        so the list must hold FABRICS × that many
let too_small: Acl<DefaultConfig, 4, 4, 3> = Acl::new();
```

Cargo features cannot do this. They are global and additive, so two crates in one binary
that ask for different sizes silently get the union, and nothing checks the result against
the specification.
