+++
title = "matter-kit"
description = "matter-kit is a Matter 1.6.1 stack in Rust for smart-home devices, bridges and controllers: one no_std crate, no heap, no async runtime of its own."
template = "index.html"

[extra]
seo_title = "matter-kit: Matter 1.6.1 smart-home stack in Rust (no_std)"
tagline = "Build devices, bridges and controllers for Matter, the smart-home standard that Apple Home, Google Home, Alexa and Home Assistant support. matter-kit implements Matter 1.6.1 in one Rust crate that runs on a microcontroller without a heap."
status_note = "Pre-1.0. The CHIP SDK's chip-tool and Home Assistant's Matter Server commission the example devices with attestation verified."

[[extra.pillars]]
title = "One crate"
body = "Protocol, cluster library, controller side and simulator. Everything optional is a Cargo feature."

[[extra.pillars]]
title = "The device loop is included"
body = "node::Runtime runs sessions, chunked reads, subscriptions, retransmission and the commissioning sequence. You supply clusters and sockets."

[[extra.pillars]]
title = "Conformance at compile time"
body = "Tables are fixed-size arrays. One too small for the specification's minimum is a build error that names the rule."

[[extra.pillars]]
title = "Any executor"
body = "Async over core::future and small traits for sockets, timers, randomness and storage. No executor is in the dependency tree."

[[extra.pillars]]
title = "No panics on network input"
body = "Unsafe code is forbidden, and unwrap, indexing and unchecked arithmetic are denied. Every parser is fuzzed."

[[extra.pillars]]
title = "Energy devices"
body = "Solar, batteries, heat pumps, water heaters and chargers, with Device Energy Management, tariffs, prices and grid conditions."

[[extra.faq]]
q = "What is matter-kit?"
a = "matter-kit is an open-source Rust implementation of Matter, the smart-home standard of the Connectivity Standards Alliance. It covers devices, bridges and controllers in one no_std crate, licensed MIT or Apache-2.0."

[[extra.faq]]
q = "Which Matter version does it support?"
a = "Matter 1.6.1. Clusters and device types are generated from the Alliance's 1.6.1 data model."

[[extra.faq]]
q = "Does it run on a microcontroller?"
a = "Yes. It needs no heap and no operating system, and is built for ARM Cortex-M4F and RISC-V in CI. The status page has the flash and RAM a light needs. The radio driver comes from your platform."

[[extra.faq]]
q = "Is matter-kit certified?"
a = "No. The Alliance certifies products, not libraries. The CHIP SDK's chip-tool commissions its example light with attestation verified, and eleven CSA Test Harness cases pass in CI."

[[extra.faq]]
q = "How does it differ from the CHIP SDK and rs-matter?"
a = "The CHIP SDK is the C++ reference implementation, and rs-matter is the Alliance's Rust implementation. matter-kit checks every table size against the specification at compile time, brings no executor, and denies panicking code throughout the library."

[[extra.faq]]
q = "Does it work with Home Assistant?"
a = "Yes. Home Assistant's Matter Server commissions and operates matter-kit's solar, battery, heat pump and charger examples in CI. The interoperability page lists versions and results."

[[extra.faq]]
q = "Can I build an energy management system with it?"
a = "Yes. It finds energy devices in any node, checks how they are composed, and serves and resolves the Commodity Tariff, Commodity Price and Electrical Grid Conditions clusters."
+++

```rust
use matter_kit::{DefaultConfig, acl::Acl};

// The defaults are the specification's minimum: four entries for each of five fabrics.
let acl: Acl<DefaultConfig> = Acl::new();

// error: Acl: Core §2.11.1.1 promises ACL_ENTRIES_PER_FABRIC to every fabric,
//        so the list must hold FABRICS × that many
let too_small: Acl<DefaultConfig, 4, 4, 3> = Acl::new();
```
