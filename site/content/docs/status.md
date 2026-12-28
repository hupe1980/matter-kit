+++
title = "Status"
description = "Which parts of Matter 1.6.1 matter-kit supports, by layer and specification section, what it does not include, and how much flash and RAM a light needs."
weight = 16

[extra]
seo_title = "Supported Matter 1.6.1 features and footprint"
+++

matter-kit supports the parts of Matter 1.6.1 listed here. It is pre-1.0: the API can change with each
minor version. See [Stability](@/docs/stability.md).

## What is not included?

- **Application clusters without behaviour.** All <!-- stats:clusters -->135<!-- /stats --> clusters
  have generated definitions and types. <!-- stats:cluster-behaviours -->41<!-- /stats --> have
  behaviour. For the others, implement `ClusterHandler`.
- **Radio drivers** for BLE, Wi-Fi, Thread and NFC. The protocols are here.
- **Saving state across a restart.** [What to save](@/docs/getting-started.md#save-state-across-a-restart).
- **The Distributed Compliance Ledger.** A commissioner supplies trusted roots and revoked
  certificates itself, through `attestation::TrustStore`.
- **Endpoints added while the node runs.**
- **Operating-system mDNS services and the Thread SRP client.**
- **Sleep scheduling** for intermittently connected devices. The ICD Management cluster and the
  Check-In protocol are here.

## How much flash and RAM does it need?

A complete On/Off Light on an nRF52840 takes **<!-- stats:flash-kib -->230<!-- /stats --> KiB of flash
and <!-- stats:ram-kib -->87<!-- /stats --> KiB of RAM**, with the node runtime at its default sizes
and the mDNS responder. The radio and the call stack come on top. Smaller tables, set through
`Runtime`'s parameters, save RAM. `./footprint/run.sh` measures it.

## Transport and secure channel

| Supported | Specification |
|---|---|
| TLV wire format | Core Appendix A |
| Message frame, counters, replay | Core §4.4, §4.6 |
| Message security and privacy | Core §4.8, §4.9 |
| Exchanges, Message Reliability Protocol | Core §4.10, §4.12 |
| Cryptosuite, SPAKE2+, key custody | Core ch. 3 |
| PASE, StatusReport | Core §4.11, §4.14.1 |
| CASE | Core §4.14.2 |
| Secure sessions | Core §4.13 |
| Session eviction, and CloseSession in both directions | Core §4.11.1.1, §4.11.1.4 |
| Session parameters | Core §4.13.1 |
| BTP: segmentation, receive window, keep-alive | Core §4.19 |
| BLE GATT service, commissionable advertisement | Core §4.19.4.2, §5.4.2.5 |
| TCP transport: stream framing, no MRP, large payloads | Core §4.5, §4.15 |
| BDX: negotiation, block ordering, synchronous transfers | Core §11.22 |
| Groupcast: keys, sessions, the peer table | Core §4.16, §4.17 |
| Message Counter Synchronization Protocol | Core §4.18 |
| PAFTP over Wi-Fi Public Action Frames | Core §4.20 |
| NTL: Matter over NFC | Core §4.21 |

## Credentials and commissioning

| Supported | Specification |
|---|---|
| Onboarding payload (QR, manual code) | Core §5.1 |
| Fabrics and derived identifiers | Core §4.3.2.2, §4.17.2 |
| DER, CMS and PKCS#10 | RFC 5280, 5652, 2986 |
| Operational certificates, X.509, chains | Core §6.1, §6.4.5, §6.5 |
| Attestation: DAC chain, CD, NOCSR | Core §6.2, §6.3, §6.4.6 |
| The fail-safe | Core §11.10.7.2 |
| Descriptor, Basic Information, General Commissioning | Core §9.5, §11.1, §11.10 |
| Operational Credentials | Core §11.18, §6.4.10 |
| Network Commissioning | Core §11.9 |
| General Diagnostics, Software Diagnostics | Core §11.12, §11.13 |
| Ethernet, Wi-Fi and Thread Network Diagnostics | Core §11.14–11.16 |
| Administrator Commissioning | Core §11.19 |
| Network Recovery | Core §5.9, §11.10 |
| Joint Fabric: the CATs, cross-signing, the datastore | Core ch. 12, §11.24, §11.25 |

## Data and interaction models

| Supported | Specification |
|---|---|
| Interaction model encoding | Core §8.10, ch. 10 |
| Data model, wildcard expansion | Core §7.6, §7.10–7.13, §8.2.1.6 |
| Identifier ranges (MEI) for clusters, device types, attributes | Core §7.21.2 |
| Read, Write, Invoke processing | Core §8.4.3.2, §8.7.3.2, §8.8.2.3 |
| Subscriptions, reporting engine | Core §8.5, §8.6 |
| Event store, event reports | Core §7.14, §10.6.9 |
| Timed transaction window | Core §8.7.4, §8.8.2.3 |
| Chunked reports, oversized-list splitting | Core §10.2.3, §10.6.4.3.1 |
| List writes: replace versus append | Core §10.6.4.3.1, §8.7.3.3 |
| Access control algorithm, CASE Authenticated Tags | Core §6.6 |
| Access Control cluster | Core §9.10 |
| Message processing | Core §4.7 |
| Node runtime: chunked reads, subscriptions, reports, retransmission, commissioning sequence | Core §4.10.5.3, §4.12.2.1, §8.5.2, §10.2.3, §11.10.7.2.2, §11.18.6.8 |
| Interaction model client: chunk reassembly | Core §10.2.3 |
| Atomic writes | Core §7.15 |
| Binding, Fixed Label, User Label | Core §9.6, §9.8, §9.9 |
| Check-In Protocol | Core §4.22 |
| ICD Management cluster | Core §9.16 |
| Subscription persistence across reboot | Core §8.5 |
| Generated cluster library: ids, features, enums, conformance | Application Cluster, Device Library |
| Conformance engine, descriptor validation, derived descriptors | Core §7.3 |
| Device-type validation | Device Library §9.2 |
| On/Off, with its state machine | Application Cluster §1.5 |
| Identify, Groups, Scenes Management, Level Control | Application Cluster §1.2–§1.6 |
| Mode Base and the clusters derived from it | Application Cluster §1.10 |
| Device Energy Management, Energy EVSE, Water Heater Management | Application Cluster §9.2, §9.3, §9.5 |
| Electrical Power and Energy Measurement, Power Topology | Application Cluster §2.12–§2.14 |
| Commodity Tariff with §9.12.9 resolution, Commodity Price, Electrical Grid Conditions | Application Cluster §9.9, §9.12, §9.13 |
| Composed energy devices: locating components by role, Device Type Requirements | Device Library §14.1–§14.5 |
| Semantic tag namespaces, generated | Standard Namespaces |
| Multi-endpoint nodes: routing, `PartsList`, bridges | Core §9.2, §9.12 |
| Bridged Device Basic Information | Core §9.13 |
| TLS Certificate Management, TLS Client Management | Core §14.4, §14.5 |
| Group Key Management | Core §11.2 |
| Groupcast, its test mode and the auxiliary ACL | Core §9.10.6.10, §11.27 |
| Whole-node Device Library check, with device-type conditions | Device Library §1.1, §2.1 |
| Thermostat suggestions | Application Cluster §4.3.7 |
| Generated `ToTlv`/`FromTlv` structures and command payloads | Application Cluster |

## Controllers

| Supported | Specification |
|---|---|
| The fabric's certificate authority: RCAC, ICAC, NOC | Core §6.5 |
| A development attestation chain: PAA, PAI, DAC | Core §6.2.2 |
| The commissioner's side of the commissioning flow | Core §5.5, §6.2.3 |
| Client subscriptions: intervals, keep-alives, liveness | Core §8.5 |
| Fabric Synchronization's Commissioner Control | Core §11.26 |
| OTA Software Update Provider | Core §11.20.6 |
| OTA Software Update Requestor | Core §11.20.7 |
| Multi-threaded controllers (`sync-mutex`) | — |

## Discovery and platform

| Supported | Specification |
|---|---|
| DNS-SD records, TXT keys, mDNS responder | Core §4.3 |
| mDNS announcements, goodbyes, known answers, unicast answers, rate limits, conflicts | RFC 6762 §5–§10 |
| The advertisement set: operational per fabric, commissionable by window | Core §4.3.1, §4.3.2, §11.19.7 |
| Platform seams, simulator, `std` backends | — |
| Compile-time sizing | Core §2.11 |
