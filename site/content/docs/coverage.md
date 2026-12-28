+++
title = "Specification index"
description = "Which sections of the Matter 1.6 specification matter-kit implements in which Rust module, generated from the source."
weight = 95

[extra]
seo_title = "Matter specification sections by Rust module"
+++

Use this index to find the module that deals with a section of the Matter specification.
`cargo xtask coverage` generates it from the `§` references in `src/`.

A section listed here is named in the source, which does not by itself mean that all of it is
implemented; [Status](@/docs/status.md) says what is. The generated cluster library and modules
about RFCs are left out. Core chapter 13, Security Requirements, has no entry because it applies to
the whole crate.

## The chapters, and what names them

| Chapter | Sections named | Modules |
|---|---:|---|
| 1 | 96 | `clusters::group_key_management`, `clusters::groupcast`, `clusters::groups`, `clusters::identify`, `clusters::level_control`, `clusters::mode`, and 8 more |
| 2 | 34 | `acl`, `ca`, `clusters::basic_information`, `clusters::electrical_measurement`, `clusters::general_commissioning`, `clusters::group_key_management`, and 19 more |
| 3 | 17 | `attestation::nocsr`, `cert`, `cert::der`, `clusters::administrator_commissioning`, `commissioning::window`, `crypto`, and 11 more |
| 4 | 164 | `bdx::transfer`, `bytes`, `clusters::group_key_management`, `clusters::groupcast`, `clusters::icd_management`, `clusters::network_commissioning`, and 47 more |
| 5 | 28 | `attestation::trust`, `bytes`, `clusters::administrator_commissioning`, `clusters::commissioner_control`, `clusters::general_commissioning`, `commissioning`, and 14 more |
| 6 | 61 | `acl`, `attestation`, `attestation::chain`, `attestation::factory`, `attestation::nocsr`, `attestation::trust`, and 28 more |
| 7 | 47 | `acl`, `clusters::access_control`, `clusters::basic_information`, `clusters::binding`, `clusters::commissioner_control`, `clusters::descriptor`, and 41 more |
| 8 | 40 | `acl`, `clusters`, `clusters::administrator_commissioning`, `clusters::basic_information`, `clusters::general_commissioning`, `clusters::icd_management`, and 28 more |
| 9 | 187 | `acl`, `clusters`, `clusters::access_control`, `clusters::binding`, `clusters::bridged_device_basic_information`, `clusters::commodity_price`, and 25 more |
| 10 | 44 | `acl`, `clusters`, `clusters::access_control`, `clusters::administrator_commissioning`, `clusters::basic_information`, `clusters::binding`, and 23 more |
| 11 | 420 | `acl`, `attestation`, `attestation::nocsr`, `bdx::message`, `bdx::transfer`, `ca`, and 54 more |
| 12 | 7 | `clusters::joint_fabric_administrator`, `clusters::joint_fabric_datastore`, `jf`, `msg::ids` |
| 14 | 44 | `clusters::power_source`, `clusters::tls`, `clusters::tls::certificate_management`, `clusters::tls::client_management`, `energy`, `energy::compositions` |

## Every section, and where it is named

### Chapter 1

| Section | Named in |
|---|---|
| §1.1 | `dm::spec` |
| §1.2 | `clusters::identify` |
| §1.2.5.1 | `clusters::identify` |
| §1.2.5.2 | `clusters::identify` |
| §1.2.6 | `clusters::identify`, `dm::device` |
| §1.2.6.2 | `clusters::identify` |
| §1.2.6.2.1 | `clusters::identify` |
| §1.3 | `clusters::groupcast`, `clusters::groups` |
| §1.3.6.1 | `clusters::group_key_management`, `clusters::groups` |
| §1.3.7 | `clusters::groups` |
| §1.3.7.1 | `clusters::groups` |
| §1.3.7.1.1 | `clusters::groups` |
| §1.3.7.1.2 | `im::server`, `node::serve` |
| §1.3.7.1.3 | `clusters::groups` |
| §1.3.7.3 | `clusters::groups` |
| §1.3.7.3.1 | `clusters::groups` |
| §1.3.7.4 | `clusters::groups`, `clusters::scenes` |
| §1.3.7.5 | `clusters::groups`, `clusters::scenes` |
| §1.3.7.6 | `clusters::groups`, `clusters::identify` |
| §1.3.7.6.3 | `clusters::groups` |
| §1.3.7.9.1 | `clusters::groups` |
| §1.4 | `clusters::scenes` |
| §1.4.5 | `clusters::scenes`, `dm::meta` |
| §1.4.6 | `clusters::groups`, `clusters::scenes` |
| §1.4.7.2 | `clusters::scenes` |
| §1.4.7.2.2 | `clusters::scenes` |
| §1.4.7.2.4 | `clusters::scenes` |
| §1.4.7.2.5 | `clusters::scenes` |
| §1.4.7.5 | `clusters::scenes` |
| §1.4.7.5.5 | `clusters::scenes` |
| §1.4.8.1 | `clusters::scenes` |
| §1.4.8.2 | `clusters::scenes` |
| §1.4.9 | `clusters::groups`, `clusters::scenes` |
| §1.4.9.1 | `clusters::scenes` |
| §1.4.9.2 | `clusters::scenes` |
| §1.4.9.2.6 | `clusters::scenes` |
| §1.4.9.5 | `clusters::scenes` |
| §1.4.9.10 | `clusters::scenes` |
| §1.4.9.10.3 | `clusters::scenes` |
| §1.4.9.12.4 | `clusters::scenes` |
| §1.4.9.14.4 | `clusters::scenes` |
| §1.4.9.15.6 | `clusters::scenes` |
| §1.5 | `clusters::on_off` |
| §1.5.4 | `clusters::on_off` |
| §1.5.6 | `clusters::on_off` |
| §1.5.6.3 | `clusters::level_control`, `clusters::on_off` |
| §1.5.6.4 | `clusters::on_off` |
| §1.5.6.5 | `clusters::on_off` |
| §1.5.6.6 | `clusters::on_off` |
| §1.5.7 | `clusters::on_off` |
| §1.5.7.1 | `clusters::on_off` |
| §1.5.7.2 | `clusters::on_off` |
| §1.5.7.2.1 | `clusters::on_off` |
| §1.5.7.3 | `clusters::on_off` |
| §1.5.7.3.1 | `clusters::on_off` |
| §1.5.7.4 | `clusters::on_off` |
| §1.5.7.5 | `clusters::on_off` |
| §1.5.7.6 | `clusters::on_off` |
| §1.5.7.6.4 | `clusters::on_off` |
| §1.6 | `clusters::level_control` |
| §1.6.4.1 | `clusters::level_control` |
| §1.6.4.1.1 | `clusters::level_control` |
| §1.6.4.1.2 | `clusters::level_control` |
| §1.6.4.1.4 | `clusters::level_control` |
| §1.6.4.2 | `clusters::level_control` |
| §1.6.6 | `clusters::level_control` |
| §1.6.6.2 | `clusters::level_control` |
| §1.6.6.3 | `clusters::level_control` |
| §1.6.6.4 | `clusters::level_control` |
| §1.6.6.5 | `clusters::level_control` |
| §1.6.6.7 | `clusters::level_control` |
| §1.6.6.8 | `clusters::level_control` |
| §1.6.6.9 | `clusters::level_control` |
| §1.6.6.11 | `clusters::level_control` |
| §1.6.6.14 | `clusters::level_control` |
| §1.6.6.15 | `clusters::level_control` |
| §1.6.7.1 | `clusters::level_control` |
| §1.6.7.1.1 | `clusters::level_control` |
| §1.6.7.2 | `clusters::level_control` |
| §1.6.7.2.2 | `clusters::level_control` |
| §1.6.7.2.3 | `clusters::level_control` |
| §1.6.7.3.4 | `clusters::level_control` |
| §1.6.7.4 | `clusters::level_control` |
| §1.6.7.5 | `clusters::level_control` |
| §1.6.7.6 | `clusters::level_control` |
| §1.10 | `clusters::mode` |
| §1.10.5.2.3 | `clusters::mode` |
| §1.10.6 | `clusters::mode` |
| §1.10.6.1 | `clusters::mode` |
| §1.10.6.2 | `clusters::mode` |
| §1.10.6.3 | `clusters::mode` |
| §1.10.6.4 | `clusters::mode` |
| §1.10.6.4.1 | `clusters::mode` |
| §1.10.7.1.1 | `clusters::mode` |
| §1.10.7.2.1 | `clusters::mode` |
| §1.11 | `transport::ble` |

### Chapter 2

| Section | Named in |
|---|---|
| §2.3 | `platform` |
| §2.5 | `msg::ids` |
| §2.5.1 | `fabric`, `msg::ids` |
| §2.5.2 | `msg::ids` |
| §2.5.4 | `msg::ids` |
| §2.5.5 | `ca`, `msg::ids` |
| §2.5.5.1 | `msg::ids` |
| §2.5.5.2 | `msg::ids` |
| §2.5.5.3 | `msg::ids` |
| §2.5.5.4 | `msg::ids` |
| §2.5.5.5 | `msg::ids` |
| §2.5.5.6 | `acl`, `msg::ids` |
| §2.5.6 | `platform`, `platform::os` |
| §2.5.6.2 | `clusters::groupcast`, `group`, `node`, `node::driver` |
| §2.5.6.3 | `lib` |
| §2.8 | `commissioning` |
| §2.11.1.1 | `acl`, `config`, `lib` |
| §2.11.1.2 | `config`, `group::keys`, `platform` |
| §2.11.2.1 | `clusters::basic_information`, `config` |
| §2.11.2.2 | `clusters::basic_information`, `config`, `im::persist`, `im::subscription` |
| §2.12 | `clusters::electrical_measurement` |
| §2.12.2 | `clusters::group_key_management` |
| §2.12.6.1 | `clusters::electrical_measurement` |
| §2.12.6.2 | `clusters::electrical_measurement` |
| §2.12.6.6 | `clusters::electrical_measurement` |
| §2.13 | `clusters::electrical_measurement`, `clusters::thread_network_diagnostics`, `dm::conformance`, `dm::spec` |
| §2.13.2 | `im::path` |
| §2.13.5.1 | `clusters::electrical_measurement` |
| §2.13.5.2 | `clusters::electrical_measurement` |
| §2.13.5.3 | `clusters::electrical_measurement` |
| §2.13.5.4 | `clusters::electrical_measurement` |
| §2.13.6 | `clusters::general_commissioning` |
| §2.13.6.5 | `node::turns` |
| §2.14 | `clusters::electrical_measurement` |

### Chapter 3

| Section | Named in |
|---|---|
| §3.3 | `crypto`, `crypto::rustcrypto` |
| §3.4 | `crypto::rustcrypto` |
| §3.5.1 | `cert`, `crypto` |
| §3.5.3 | `attestation::nocsr`, `cert`, `cert::der`, `crypto`, `der` |
| §3.5.3.1 | `crypto` |
| §3.5.3.2 | `crypto`, `crypto::rustcrypto` |
| §3.5.4 | `crypto` |
| §3.5.6 | `node`, `sc::channel` |
| §3.6 | `crypto`, `crypto::rustcrypto` |
| §3.6.1 | `crypto::rustcrypto` |
| §3.6.2 | `crypto::rustcrypto`, `group::wire`, `messaging`, `msg::security` |
| §3.7 | `crypto`, `crypto::rustcrypto` |
| §3.8 | `crypto::rustcrypto` |
| §3.9 | `clusters::administrator_commissioning`, `commissioning::window`, `crypto`, `crypto::rustcrypto`, `lib`, `node::root`, `sc::pase` |
| §3.10 | `crypto`, `crypto::spake2p` |
| §3.10.3 | `crypto::spake2p` |
| §3.10.4 | `crypto::spake2p` |

### Chapter 4

| Section | Named in |
|---|---|
| §4.1 | `dm::device` |
| §4.3 | `clusters::thermostat_suggestions` |
| §4.3.2.1 | `fabric` |
| §4.3.2.2 | `fabric` |
| §4.3.2.3 | `fabric` |
| §4.3.4 | `transport` |
| §4.3.4.3 | `clusters::thermostat_suggestions` |
| §4.3.7 | `clusters::thermostat_suggestions` |
| §4.3.8 | `clusters::thermostat_suggestions` |
| §4.3.10.29 | `clusters::thermostat_suggestions` |
| §4.3.11.53 | `clusters::thermostat_suggestions` |
| §4.3.11.54 | `clusters::thermostat_suggestions` |
| §4.3.11.55 | `clusters::thermostat_suggestions` |
| §4.3.11.56 | `clusters::thermostat_suggestions` |
| §4.3.12.4 | `clusters::thermostat_suggestions` |
| §4.3.12.5 | `clusters::thermostat_suggestions` |
| §4.3.12.6 | `clusters::thermostat_suggestions` |
| §4.4 | `bytes`, `msg`, `msg::header`, `transport`, `transport::tcp` |
| §4.4.1 | `msg::header` |
| §4.4.1.1 | `error`, `msg::header` |
| §4.4.1.2 | `messaging`, `msg::ids` |
| §4.4.1.3 | `error`, `msg::header`, `msg::ids` |
| §4.4.1.4 | `exchange::mrp`, `msg::counter`, `msg::header` |
| §4.4.1.5 | `group::wire`, `messaging`, `msg::header` |
| §4.4.1.6 | `msg::header` |
| §4.4.1.7 | `msg::header`, `msg::security` |
| §4.4.2.1 | `msg::security` |
| §4.4.3 | `messaging`, `msg::header` |
| §4.4.3.1 | `exchange::table`, `messaging`, `msg::header` |
| §4.4.3.3 | `exchange::table`, `msg::ids` |
| §4.4.3.5 | `msg::ids` |
| §4.4.3.7 | `msg::header` |
| §4.4.4 | `bdx::transfer`, `clusters::network_commissioning`, `clusters::tls`, `config`, `im::server`, `platform`, `sc::case`, `transport::btp`, `transport::tcp` |
| §4.5 | `error`, `transport::tcp` |
| §4.5.1 | `transport::tcp` |
| §4.6 | `msg::counter` |
| §4.6.1 | `group::peers`, `group::wire`, `messaging`, `msg::counter` |
| §4.6.1.1 | `group::wire`, `messaging`, `msg::counter`, `session` |
| §4.6.1.2 | `messaging`, `msg::counter` |
| §4.6.1.3 | `group::wire`, `msg::counter` |
| §4.6.2 | `msg::counter`, `sc::case` |
| §4.6.3 | `clusters::icd_management`, `group::wire`, `msg::counter` |
| §4.6.5 | `group::peers`, `group::wire`, `messaging`, `session` |
| §4.6.5.1 | `msg::counter` |
| §4.6.5.2 | `msg::counter` |
| §4.6.5.2.1 | `msg::counter`, `session` |
| §4.6.5.2.2 | `group::peers`, `group::wire`, `msg::counter` |
| §4.6.5.3 | `msg::counter` |
| §4.7 | `messaging` |
| §4.7.1 | `messaging` |
| §4.7.2 | `group::wire`, `messaging`, `msg::security` |
| §4.8 | `config`, `messaging`, `msg::security`, `node` |
| §4.8.1.1 | `group::wire`, `messaging`, `msg::header`, `msg::security`, `session` |
| §4.9 | `messaging`, `msg::header`, `msg::security` |
| §4.9.1 | `crypto`, `crypto::rustcrypto`, `msg::security` |
| §4.9.2 | `msg::security`, `sc::case`, `sc::channel` |
| §4.9.3 | `msg::header`, `msg::security` |
| §4.10 | `exchange`, `exchange::table` |
| §4.10.3.1 | `messaging` |
| §4.10.5.2 | `exchange::table`, `messaging` |
| §4.10.5.3 | `exchange::table`, `messaging`, `node` |
| §4.11 | `messaging`, `msg::ids`, `sc`, `sc::case`, `sc::channel` |
| §4.11.1.1 | `messaging`, `node`, `sc::channel`, `session` |
| §4.11.1.2 | `sc::status` |
| §4.11.1.4 | `messaging`, `node` |
| §4.11.1.5 | `sc::channel`, `sc::status` |
| §4.12 | `error`, `exchange`, `exchange::mrp`, `messaging`, `msg::header` |
| §4.12.1 | `messaging`, `msg::header` |
| §4.12.2 | `messaging` |
| §4.12.2.1 | `exchange::mrp`, `messaging`, `node`, `node::outbox`, `platform::time` |
| §4.12.2.2 | `exchange::mrp`, `messaging`, `msg::counter`, `node` |
| §4.12.3 | `exchange::mrp` |
| §4.12.4 | `exchange::table`, `messaging`, `platform`, `session` |
| §4.12.5 | `exchange::mrp` |
| §4.12.5.2.2 | `exchange::mrp`, `messaging`, `node` |
| §4.12.7.1 | `messaging`, `sc` |
| §4.13 | `im::persist`, `session` |
| §4.13.1 | `lib`, `node`, `sc`, `sc::case`, `sc::channel`, `sc::pase`, `transport` |
| §4.13.2 | `session` |
| §4.13.2.1 | `exchange::table`, `messaging`, `msg::ids` |
| §4.13.2.4 | `node`, `session` |
| §4.13.3.1 | `messaging`, `node::followups` |
| §4.14 | `sc` |
| §4.14.1 | `sc::case`, `sc::channel`, `sc::pase`, `sc::status`, `session` |
| §4.14.1.2 | `sc::case`, `sc::pase`, `tlv::reader` |
| §4.14.2 | `sc::case` |
| §4.14.2.2 | `sc::case` |
| §4.14.2.2.1 | `sc::case` |
| §4.14.2.3 | `sc::case`, `sc::channel` |
| §4.14.2.3.5 | `fabric`, `group::keys` |
| §4.14.2.4.1 | `fabric`, `sc::case` |
| §4.14.2.6 | `sc::case` |
| §4.14.2.6.1 | `group::keys` |
| §4.14.2.6.2 | `commissioning::commissioner`, `im::server`, `sc::case` |
| §4.14.2.6.3 | `sc::case` |
| §4.14.2.6.4 | `sc::case` |
| §4.14.2.6.5 | `sc::case` |
| §4.14.2.6.6 | `sc::case` |
| §4.14.2.6.7 | `sc::case`, `session` |
| §4.14.2.7 | `session` |
| §4.14.2.8 | `config`, `session` |
| §4.15 | `messaging`, `transport::tcp` |
| §4.15.2 | `platform` |
| §4.15.2.3 | `error`, `messaging`, `sc::status`, `transport::tcp` |
| §4.16 | `group`, `group::wire`, `messaging` |
| §4.16.1 | `group`, `group::peers`, `group::wire`, `im::server` |
| §4.16.2 | `group::keys`, `group::wire`, `messaging` |
| §4.16.3 | `group::wire`, `node`, `node::serve` |
| §4.17 | `group`, `group::keys` |
| §4.17.2 | `fabric`, `group`, `group::keys` |
| §4.17.2.1 | `fabric`, `group::keys` |
| §4.17.2.2 | `group::keys` |
| §4.17.3 | `group`, `group::keys` |
| §4.17.3.1 | `group::keys` |
| §4.17.3.2 | `clusters::group_key_management`, `group::keys` |
| §4.17.3.4 | `group::keys` |
| §4.17.3.6 | `clusters::groupcast`, `group`, `group::keys`, `group::wire`, `messaging` |
| §4.17.4 | `clusters::group_key_management` |
| §4.18 | `group`, `group::mcsp`, `group::peers`, `messaging` |
| §4.18.1 | `group::keys` |
| §4.18.1.1 | `group::keys`, `group::peers`, `group::wire` |
| §4.18.1.2 | `group::keys` |
| §4.18.2 | `group::peers` |
| §4.18.3 | `group::mcsp` |
| §4.18.3.1 | `group::mcsp` |
| §4.18.3.2 | `group::mcsp` |
| §4.18.4 | `group::peers`, `group::wire` |
| §4.18.5 | `group::mcsp`, `group::peers` |
| §4.19 | `transport::btp` |
| §4.19.2 | `bytes`, `transport::btp` |
| §4.19.2.1 | `transport::btp` |
| §4.19.3.1 | `transport::btp` |
| §4.19.3.2 | `transport::btp` |
| §4.19.4 | `transport::btp` |
| §4.19.4.2 | `transport::ble`, `transport::btp` |
| §4.19.4.3 | `transport::btp` |
| §4.19.4.5 | `error`, `transport::btp` |
| §4.19.4.6 | `error`, `transport::btp` |
| §4.19.4.7 | `transport::btp` |
| §4.19.4.8 | `error`, `transport::btp` |
| §4.19.4.9 | `transport::btp` |
| §4.19.4.10 | `transport::ble`, `transport::btp` |
| §4.20 | `transport::paftp` |
| §4.20.2 | `transport::paftp` |
| §4.20.3.1 | `transport::paftp` |
| §4.20.3.2 | `transport::paftp` |
| §4.20.3.3 | `transport::paftp` |
| §4.20.3.5 | `transport::paftp` |
| §4.20.3.7 | `transport::paftp` |
| §4.20.3.10 | `transport::paftp` |
| §4.20.4 | `transport::paftp` |
| §4.21 | `sc::case`, `transport::ntl` |
| §4.21.3 | `transport::ntl` |
| §4.21.4 | `transport::ntl` |
| §4.21.4.1 | `transport::ntl` |
| §4.21.4.2 | `transport::ntl` |
| §4.21.4.3 | `transport::ntl` |
| §4.22 | `icd`, `icd::checkin`, `sc` |
| §4.22.1.2 | `clusters::icd_management`, `icd::checkin` |
| §4.22.3.1 | `icd::checkin` |
| §4.22.3.3 | `clusters::icd_management`, `icd::checkin` |
| §4.22.3.4 | `icd::checkin` |
| §4.22.4.1 | `icd::checkin` |
| §4.22.4.2 | `icd::checkin` |

### Chapter 5

| Section | Named in |
|---|---|
| §5.1 | `commissioning::payload` |
| §5.1.1 | `commissioning::payload` |
| §5.1.1.1 | `commissioning::payload` |
| §5.1.1.3 | `clusters::commissioner_control`, `commissioning::payload` |
| §5.1.1.5 | `commissioning::payload` |
| §5.1.1.6 | `commissioning::payload`, `crypto::spake2p` |
| §5.1.3.1 | `commissioning::payload` |
| §5.1.3.1.3 | `commissioning::payload` |
| §5.1.3.1.5 | `commissioning::payload` |
| §5.1.4 | `commissioning::payload` |
| §5.1.4.1.2 | `commissioning::payload` |
| §5.1.4.1.4 | `commissioning::payload` |
| §5.1.4.1.5 | `commissioning::payload` |
| §5.1.4.2 | `commissioning::payload` |
| §5.1.7.1 | `commissioning::payload` |
| §5.3 | `messaging`, `msg::ids` |
| §5.4.2.3.1 | `clusters::administrator_commissioning` |
| §5.4.2.3.3 | `transport::ble` |
| §5.4.2.4 | `transport::ntl` |
| §5.4.2.4.1 | `transport::ble` |
| §5.4.2.5 | `transport::ble` |
| §5.4.2.5.4 | `transport::ble` |
| §5.4.2.5.6 | `bytes`, `transport::ble` |
| §5.4.2.5.7 | `transport::ble` |
| §5.5 | `attestation::trust`, `clusters::general_commissioning`, `commissioning`, `commissioning::admission`, `commissioning::commissioner`, `error`, `exchange::table`, `messaging`, `node`, `node::driver`, `sc`, `sc::channel` |
| §5.6.2 | `clusters::administrator_commissioning` |
| §5.9 | `clusters::general_commissioning` |
| §5.9.3 | `clusters::general_commissioning` |

### Chapter 6

| Section | Named in |
|---|---|
| §6.1 | `cert`, `dm::device`, `dm::node` |
| §6.1.1 | `cert::der`, `cert::dn`, `der` |
| §6.1.2 | `cert` |
| §6.1.3 | `cert`, `cert::der`, `clusters::operational_credentials`, `sc::case` |
| §6.2 | `attestation`, `clusters::operational_credentials` |
| §6.2.2 | `attestation::factory`, `clusters::operational_credentials` |
| §6.2.2.1 | `attestation::factory` |
| §6.2.2.2 | `attestation::factory`, `der` |
| §6.2.2.3 | `attestation::chain` |
| §6.2.2.4 | `attestation::chain`, `attestation::factory` |
| §6.2.2.5 | `attestation::chain` |
| §6.2.3 | `attestation`, `attestation::factory`, `commissioning::commissioner`, `error`, `node::serve`, `sc::channel`, `session` |
| §6.2.3.1 | `attestation`, `attestation::chain`, `attestation::trust`, `commissioning::commissioner`, `der` |
| §6.2.4 | `attestation::chain`, `attestation::trust` |
| §6.3 | `attestation`, `clusters::operational_credentials` |
| §6.3.1 | `der` |
| §6.3.2 | `attestation`, `clusters::operational_credentials` |
| §6.4.5 | `cert::chain`, `clusters::operational_credentials` |
| §6.4.5.1 | `ca`, `cert::chain`, `commissioning::commissioner`, `node`, `sc::case` |
| §6.4.5.3 | `ca`, `cert::chain`, `clusters::operational_credentials` |
| §6.4.6.1 | `attestation::nocsr` |
| §6.4.7 | `attestation::nocsr`, `der` |
| §6.4.10 | `clusters::joint_fabric_administrator`, `clusters::operational_credentials`, `im::server` |
| §6.4.10.1 | `fabric` |
| §6.4.10.2 | `fabric` |
| §6.5 | `ca`, `cert`, `cert::der`, `error` |
| §6.5.2 | `cert`, `cert::der`, `cert::dn`, `der`, `fabric` |
| §6.5.3 | `cert::der` |
| §6.5.4 | `cert`, `cert::der` |
| §6.5.5 | `ca`, `cert` |
| §6.5.6 | `acl`, `cert::dn`, `sc::case`, `session` |
| §6.5.6.1 | `ca`, `cert::der`, `cert::dn` |
| §6.5.6.2 | `ca`, `cert` |
| §6.5.6.3 | `ca`, `cert`, `cert::chain`, `cert::der`, `cert::dn`, `clusters::icd_management`, `fabric`, `msg::ids` |
| §6.5.7 | `cert`, `der` |
| §6.5.8 | `cert` |
| §6.5.9 | `cert` |
| §6.5.11 | `cert` |
| §6.5.11.1 | `cert`, `cert::der` |
| §6.5.11.2 | `ca`, `cert`, `cert::der` |
| §6.5.11.3 | `ca`, `cert` |
| §6.5.11.4 | `ca`, `cert` |
| §6.5.11.5 | `ca`, `cert::chain`, `cert::der` |
| §6.5.11.6 | `cert::der` |
| §6.5.12 | `ca`, `cert`, `cert::der` |
| §6.5.14 | `cert` |
| §6.5.15.1 | `der` |
| §6.6 | `acl`, `im::server`, `im::status` |
| §6.6.1 | `acl`, `dm::access`, `im::server` |
| §6.6.2.1 | `acl` |
| §6.6.2.1.1 | `clusters::operational_credentials` |
| §6.6.2.1.2 | `acl`, `ca`, `cert::chain`, `clusters::icd_management`, `jf`, `msg::ids`, `session` |
| §6.6.2.4 | `im::server` |
| §6.6.2.8 | `acl` |
| §6.6.2.11 | `acl` |
| §6.6.3 | `acl`, `im::server` |
| §6.6.4 | `acl` |
| §6.6.6 | `acl`, `clusters::access_control` |
| §6.6.6.1.3 | `acl`, `im::server` |
| §6.6.6.2 | `acl`, `clusters::descriptor`, `clusters::icd_management`, `dm::access`, `dm::meta`, `dm::node`, `im::server` |
| §6.6.6.3 | `acl`, `cert::chain`, `clusters::access_control`, `im::server`, `im::subscription`, `node::serve`, `session` |

### Chapter 7

| Section | Named in |
|---|---|
| §7.1.1 | `lib`, `sc` |
| §7.2 | `dm::node` |
| §7.3 | `clusters::general_commissioning`, `dm`, `dm::conformance`, `dm::spec` |
| §7.5 | `fabric`, `im::path`, `msg::ids` |
| §7.5.3 | `dm::access` |
| §7.6 | `clusters::descriptor`, `dm`, `dm::access`, `dm::meta`, `dm::spec` |
| §7.6.5 | `dm::access` |
| §7.6.6 | `dm::access` |
| §7.6.7 | `dm::access` |
| §7.6.8 | `dm::access` |
| §7.6.9 | `dm::access` |
| §7.7.5 | `dm::access`, `dm::meta`, `im::server`, `im::status` |
| §7.7.8 | `dm::meta`, `dm::version` |
| §7.10 | `dm`, `dm::meta` |
| §7.10.3 | `dm`, `dm::version`, `im::ib`, `im::server`, `im::subscription`, `im::turn`, `node` |
| §7.11 | `dm::meta` |
| §7.12 | `clusters::identify`, `dm::meta`, `dm::spec`, `tlv::codec` |
| §7.12.1 | `dm::meta` |
| §7.13 | `clusters::basic_information`, `clusters::descriptor`, `clusters::scenes`, `dm`, `dm::global`, `dm::meta`, `dm::node`, `im::server` |
| §7.13.1 | `dm::global`, `dm::meta`, `dm::spec` |
| §7.13.2 | `dm::global`, `dm::meta`, `dm::spec` |
| §7.13.3 | `clusters::basic_information`, `clusters::descriptor`, `dm::global` |
| §7.13.4 | `dm::device`, `dm::global`, `dm::meta` |
| §7.13.5 | `dm::global`, `dm::meta`, `dm::spec` |
| §7.14 | `clusters::access_control`, `clusters::commissioner_control`, `clusters::groupcast`, `dm`, `dm::events`, `dm::meta`, `im::server`, `im::turn`, `node` |
| §7.14.1 | `dm::events` |
| §7.14.1.1 | `dm::events`, `im::ib`, `im::persist`, `im::server`, `node::root` |
| §7.14.1.2 | `dm::events`, `im::ib` |
| §7.14.1.3 | `dm::events` |
| §7.14.2 | `clusters::access_control`, `dm::events`, `dm::spec` |
| §7.14.4 | `clusters::access_control`, `clusters::groupcast`, `dm::events`, `im::subscription`, `im::turn` |
| §7.15 | `dm::meta`, `im`, `im::atomic` |
| §7.15.1 | `im::atomic` |
| §7.15.2 | `im::atomic` |
| §7.15.3 | `im::atomic`, `im::server` |
| §7.15.4 | `im::atomic` |
| §7.15.6 | `im::atomic` |
| §7.15.6.4 | `im::atomic` |
| §7.19 | `clusters::electrical_measurement` |
| §7.19.1.8.1 | `clusters::access_control`, `clusters::binding`, `clusters::group_key_management`, `clusters::ota_requestor` |
| §7.19.1.8.2 | `clusters::access_control`, `clusters::binding`, `clusters::group_key_management`, `clusters::icd_management`, `clusters::operational_credentials`, `clusters::ota_requestor`, `clusters::scenes`, `clusters::tls`, `im::server` |
| §7.19.1.9 | `clusters::access_control`, `clusters::binding`, `clusters::icd_management`, `clusters::operational_credentials` |
| §7.19.2 | `clusters::level_control`, `clusters::ota_provider`, `group::keys`, `tlv::codec` |
| §7.19.2.7 | `platform::time` |
| §7.19.2.27 | `acl`, `clusters::binding` |
| §7.21.2 | `acl`, `clusters::binding`, `dm::mei` |
| §7.21.2.1 | `dm::mei` |

### Chapter 8

| Section | Named in |
|---|---|
| §8 | `node::serve` |
| §8.1.1 | `im::message`, `lib`, `sc` |
| §8.1.2 | `im` |
| §8.2.1 | `im::server` |
| §8.2.1.6 | `dm`, `dm::node`, `im::path`, `im::server` |
| §8.2.5.1 | `im::dispatch` |
| §8.2.5.3 | `node` |
| §8.4 | `im::dispatch` |
| §8.4.2 | `im::message` |
| §8.4.3 | `im::dispatch`, `im::ib`, `im::server` |
| §8.4.3.2 | `dm`, `dm::access`, `dm::node`, `dm::version`, `im`, `im::dispatch`, `im::path`, `im::server` |
| §8.4.3.3 | `dm::events`, `dm::node`, `im::dispatch`, `im::server` |
| §8.5 | `dm::events`, `im`, `im::client`, `im::message`, `im::persist`, `im::server`, `im::subscription`, `messaging`, `node` |
| §8.5.1 | `im::server`, `node` |
| §8.5.2 | `node`, `node::serve` |
| §8.5.2.2 | `im::persist`, `im::subscription` |
| §8.5.2.3 | `im::message`, `im::subscription` |
| §8.5.3 | `dm::version`, `im::client`, `im::turn`, `messaging`, `node`, `node::serve`, `session` |
| §8.5.3.1 | `im::persist`, `im::subscription` |
| §8.5.3.2 | `im::client`, `im::message`, `im::server`, `im::subscription` |
| §8.5.3.4 | `dm::events`, `im::persist`, `im::server`, `im::subscription`, `node::serve` |
| §8.5.4 | `im::client` |
| §8.6 | `clusters::on_off`, `im`, `im::server`, `im::subscription`, `node` |
| §8.6.2 | `im::server`, `im::subscription` |
| §8.7 | `dm::access`, `im::dispatch`, `im::message` |
| §8.7.2.3 | `im::dispatch`, `node`, `node::serve` |
| §8.7.3.2 | `im::dispatch`, `im::server`, `im::timed` |
| §8.7.3.3 | `clusters::basic_information`, `im::server` |
| §8.7.4 | `clusters::administrator_commissioning`, `im`, `im::dispatch`, `im::server`, `im::timed` |
| §8.7.4.3 | `im::dispatch`, `im::timed` |
| §8.8 | `dm::node`, `im::dispatch` |
| §8.8.2.2 | `dm::node`, `im::server` |
| §8.8.2.3 | `clusters`, `clusters::administrator_commissioning`, `clusters::basic_information`, `clusters::general_commissioning`, `clusters::icd_management`, `clusters::operational_credentials`, `dm::access`, `dm::node`, `im::dispatch`, `im::server`, `im::status`, `im::timed`, `node`, `node::serve` |
| §8.8.3.1 | `im::server` |
| §8.9 | `im::path` |
| §8.9.2 | `clusters` |
| §8.9.2.6 | `dm`, `im::dispatch`, `im::path` |
| §8.9.2.7 | `im::server` |
| §8.10 | `clusters::tls::client_management`, `error`, `im`, `im::ib`, `im::status`, `im::subscription` |
| §8.10.1 | `acl`, `dm::mei`, `im::ib`, `im::message`, `im::server`, `im::status`, `im::subscription` |

### Chapter 9

| Section | Named in |
|---|---|
| §9.2 | `clusters`, `clusters::descriptor`, `clusters::device_energy_management`, `commissioning::commissioner`, `dm::device`, `dm::node`, `energy` |
| §9.2.3 | `clusters::descriptor` |
| §9.2.4 | `clusters::device_energy_management` |
| §9.2.5 | `clusters::device_energy_management`, `clusters::electrical_measurement` |
| §9.2.7.11 | `clusters::device_energy_management` |
| §9.2.7.12 | `clusters::device_energy_management` |
| §9.2.7.12.1 | `clusters::device_energy_management` |
| §9.2.7.13 | `clusters::device_energy_management` |
| §9.2.7.13.1 | `clusters::device_energy_management` |
| §9.2.7.13.5 | `clusters::device_energy_management` |
| §9.2.7.13.6 | `clusters::device_energy_management` |
| §9.2.7.13.9 | `clusters::device_energy_management` |
| §9.2.7.14 | `clusters::device_energy_management` |
| §9.2.7.16 | `clusters::device_energy_management` |
| §9.2.8.1 | `clusters::device_energy_management` |
| §9.2.8.2 | `clusters::device_energy_management` |
| §9.2.8.3 | `clusters::device_energy_management` |
| §9.2.8.4 | `clusters::device_energy_management` |
| §9.2.8.6 | `clusters::device_energy_management` |
| §9.2.8.8 | `clusters::device_energy_management` |
| §9.2.9 | `clusters::device_energy_management` |
| §9.2.9.1 | `clusters::device_energy_management` |
| §9.2.9.1.4 | `clusters::device_energy_management` |
| §9.2.9.2.1 | `clusters::device_energy_management` |
| §9.2.9.3 | `clusters::device_energy_management` |
| §9.2.9.3.1 | `clusters::device_energy_management` |
| §9.2.9.4 | `clusters::device_energy_management` |
| §9.2.9.4.3 | `clusters::device_energy_management` |
| §9.2.9.5 | `clusters::device_energy_management` |
| §9.2.9.5.1 | `clusters::device_energy_management` |
| §9.2.9.6 | `clusters::device_energy_management` |
| §9.2.9.6.4 | `clusters::device_energy_management` |
| §9.2.9.7 | `clusters::device_energy_management` |
| §9.2.9.7.1 | `clusters::device_energy_management` |
| §9.2.9.8 | `clusters::device_energy_management` |
| §9.2.9.8.1 | `clusters::device_energy_management` |
| §9.2.10.2.3 | `clusters::device_energy_management` |
| §9.3 | `clusters::energy_evse` |
| §9.3.7.1 | `clusters::energy_evse` |
| §9.3.7.6 | `clusters::energy_evse` |
| §9.3.7.6.2 | `clusters::energy_evse` |
| §9.3.8.1 | `clusters::energy_evse` |
| §9.3.8.2 | `clusters::energy_evse` |
| §9.3.8.3 | `clusters::energy_evse` |
| §9.3.8.4 | `clusters::energy_evse` |
| §9.3.8.5 | `clusters::energy_evse` |
| §9.3.8.6 | `clusters::energy_evse` |
| §9.3.8.7 | `clusters::energy_evse` |
| §9.3.8.8 | `clusters::energy_evse` |
| §9.3.8.10 | `clusters::energy_evse` |
| §9.3.8.11 | `clusters::energy_evse` |
| §9.3.8.12 | `clusters::energy_evse` |
| §9.3.8.15 | `clusters::energy_evse` |
| §9.3.8.16 | `clusters::energy_evse` |
| §9.3.8.20 | `clusters::energy_evse` |
| §9.3.8.20.1 | `clusters::energy_evse` |
| §9.3.8.20.2 | `clusters::energy_evse`, `im::turn` |
| §9.3.8.20.3 | `clusters::energy_evse` |
| §9.3.9.1.1 | `clusters::energy_evse` |
| §9.3.9.2 | `clusters::energy_evse` |
| §9.3.9.2.1 | `clusters::energy_evse` |
| §9.3.9.2.4 | `clusters::energy_evse` |
| §9.3.9.3.3 | `clusters::energy_evse` |
| §9.3.9.4 | `clusters::energy_evse` |
| §9.3.9.4.1 | `clusters::energy_evse` |
| §9.3.9.5 | `clusters::energy_evse` |
| §9.3.9.5.2 | `clusters::energy_evse` |
| §9.3.9.7 | `clusters::energy_evse` |
| §9.3.10 | `clusters::energy_evse` |
| §9.3.10.6 | `clusters::energy_evse` |
| §9.5 | `clusters`, `clusters::descriptor`, `clusters::water_heater_management`, `dm::meta`, `dm::node` |
| §9.5.1 | `clusters::descriptor` |
| §9.5.3 | `clusters::descriptor` |
| §9.5.4 | `clusters::descriptor` |
| §9.5.5 | `clusters::water_heater_management`, `dm::device` |
| §9.5.5.1 | `dm::device`, `dm::meta` |
| §9.5.6 | `clusters::descriptor` |
| §9.5.6.1 | `acl`, `clusters::descriptor`, `dm::node`, `energy` |
| §9.5.6.2 | `clusters::descriptor`, `energy` |
| §9.5.6.3 | `clusters::descriptor`, `clusters::water_heater_management`, `dm::device`, `dm::node`, `energy` |
| §9.5.6.3.4 | `clusters::water_heater_management` |
| §9.5.6.3.6 | `clusters::water_heater_management` |
| §9.5.6.4 | `clusters::descriptor`, `energy` |
| §9.5.6.5 | `clusters::descriptor`, `energy` |
| §9.5.6.6 | `clusters::descriptor` |
| §9.5.7.1 | `clusters::water_heater_management` |
| §9.5.7.2 | `clusters::water_heater_management` |
| §9.5.7.3 | `clusters::water_heater_management` |
| §9.5.7.4 | `clusters::water_heater_management` |
| §9.5.7.5 | `clusters::water_heater_management` |
| §9.5.7.6 | `clusters::water_heater_management` |
| §9.5.8.1 | `clusters::water_heater_management` |
| §9.5.8.2 | `clusters::water_heater_management` |
| §9.6 | `clusters::binding` |
| §9.6.1 | `clusters::binding`, `clusters::label` |
| §9.6.2 | `clusters::binding` |
| §9.6.4 | `clusters::binding` |
| §9.6.5.1 | `clusters::binding` |
| §9.6.6 | `clusters::binding` |
| §9.6.6.1 | `clusters::binding` |
| §9.7 | `clusters::label` |
| §9.7.4.1 | `clusters::label` |
| §9.7.5.1 | `clusters::label` |
| §9.8 | `clusters::label` |
| §9.8.1 | `clusters::descriptor`, `clusters::label`, `energy`, `energy::compositions` |
| §9.8.3 | `clusters::label` |
| §9.8.5 | `clusters::label` |
| §9.9 | `clusters::commodity_price`, `clusters::label`, `clusters::schedule` |
| §9.9.1 | `clusters::label` |
| §9.9.3 | `clusters::label` |
| §9.9.5 | `clusters::label` |
| §9.9.5.2 | `clusters::commodity_price` |
| §9.9.5.3 | `clusters::commodity_price` |
| §9.9.6 | `clusters::schedule` |
| §9.9.6.2 | `clusters::commodity_price` |
| §9.9.6.3 | `clusters::commodity_price` |
| §9.9.6.4 | `clusters::commodity_price`, `clusters::schedule` |
| §9.9.7 | `clusters::commodity_price` |
| §9.10 | `clusters::access_control`, `im::server` |
| §9.10.1 | `clusters::access_control` |
| §9.10.3 | `clusters::access_control` |
| §9.10.4.3 | `clusters::access_control` |
| §9.10.5.1 | `clusters::access_control` |
| §9.10.5.2 | `acl`, `clusters::access_control`, `dm::access` |
| §9.10.5.3 | `clusters::access_control` |
| §9.10.5.4 | `acl` |
| §9.10.5.6 | `acl`, `clusters::access_control` |
| §9.10.5.7 | `acl`, `clusters::access_control` |
| §9.10.6 | `acl`, `clusters::access_control` |
| §9.10.6.1 | `acl` |
| §9.10.6.3 | `clusters::access_control` |
| §9.10.6.5 | `acl`, `clusters::access_control`, `config` |
| §9.10.6.6 | `acl`, `clusters::access_control`, `config` |
| §9.10.6.7 | `acl`, `clusters::access_control`, `config` |
| §9.10.6.10 | `acl`, `clusters::access_control` |
| §9.10.9 | `clusters::access_control` |
| §9.10.9.1 | `clusters::access_control`, `node`, `node::followups`, `node::serve` |
| §9.10.9.4 | `acl`, `clusters::access_control`, `clusters::groupcast` |
| §9.12 | `clusters::commodity_tariff` |
| §9.12.5.6.1 | `clusters::commodity_tariff` |
| §9.12.5.9.2 | `clusters::commodity_tariff` |
| §9.12.5.10.3 | `clusters::commodity_tariff` |
| §9.12.5.10.4 | `clusters::commodity_tariff` |
| §9.12.5.11.3 | `clusters::commodity_tariff` |
| §9.12.5.12.3.1 | `clusters::commodity_tariff` |
| §9.12.5.17.2 | `clusters::commodity_tariff` |
| §9.12.6 | `clusters::commodity_tariff` |
| §9.12.6.6 | `clusters::commodity_tariff` |
| §9.12.6.12 | `clusters::commodity_tariff` |
| §9.12.6.13 | `clusters::commodity_tariff` |
| §9.12.9 | `clusters::commodity_tariff` |
| §9.13 | `clusters::bridged_device_basic_information`, `clusters::electrical_grid_conditions`, `clusters::schedule` |
| §9.13.5 | `clusters::bridged_device_basic_information` |
| §9.13.5.1 | `clusters::bridged_device_basic_information` |
| §9.13.5.2 | `clusters::bridged_device_basic_information` |
| §9.13.5.2.5 | `clusters::electrical_grid_conditions` |
| §9.13.5.2.6 | `clusters::electrical_grid_conditions` |
| §9.13.5.3 | `clusters::bridged_device_basic_information` |
| §9.13.5.4 | `clusters::bridged_device_basic_information` |
| §9.13.6 | `clusters::bridged_device_basic_information`, `clusters::schedule` |
| §9.13.6.1 | `clusters::bridged_device_basic_information`, `clusters::electrical_grid_conditions` |
| §9.13.6.3 | `clusters::electrical_grid_conditions`, `clusters::schedule` |
| §9.13.7.1 | `clusters::bridged_device_basic_information` |
| §9.13.7.2 | `clusters::bridged_device_basic_information` |
| §9.16 | `clusters::icd_management`, `icd` |
| §9.16.1 | `clusters::icd_management` |
| §9.16.3 | `clusters::icd_management` |
| §9.16.4 | `clusters::icd_management` |
| §9.16.4.4 | `clusters::icd_management` |
| §9.16.5 | `clusters::icd_management` |
| §9.16.5.1 | `clusters::icd_management` |
| §9.16.5.2 | `clusters::icd_management` |
| §9.16.5.3 | `clusters::icd_management` |
| §9.16.6 | `clusters::icd_management` |
| §9.16.6.1 | `clusters::icd_management` |
| §9.16.6.2 | `clusters::icd_management` |
| §9.16.6.3 | `clusters::icd_management` |
| §9.16.6.4 | `clusters::icd_management` |
| §9.16.6.5 | `clusters::icd_management`, `config` |
| §9.16.6.6 | `clusters::icd_management`, `config` |
| §9.16.6.7 | `clusters::icd_management` |
| §9.16.7.1 | `clusters::icd_management`, `im::server` |
| §9.16.7.2 | `clusters::icd_management` |
| §9.16.7.3 | `clusters::icd_management` |
| §9.16.7.4 | `clusters::icd_management` |
| §9.16.7.5 | `clusters::icd_management` |
| §9.17 | `icd` |

### Chapter 10

| Section | Named in |
|---|---|
| §10.2.1 | `im`, `im::dispatch`, `im::message` |
| §10.2.2 | `im::path` |
| §10.2.2.2 | `im::message` |
| §10.2.3 | `dm::events`, `dm::node`, `error`, `im::client`, `im::dispatch`, `im::message`, `im::server`, `im::subscription`, `node`, `node::interactions`, `node::serve`, `tlv::writer` |
| §10.6 | `im`, `im::ib`, `im::message` |
| §10.6.1 | `im::path` |
| §10.6.2 | `im::message`, `im::path`, `im::server` |
| §10.6.2.1 | `im::path`, `im::server`, `im::subscription` |
| §10.6.2.5 | `dm`, `im::path` |
| §10.6.3 | `im::ib` |
| §10.6.4 | `dm::global`, `im::ib` |
| §10.6.4.1 | `dm::version`, `im::server` |
| §10.6.4.3 | `clusters::basic_information`, `im::ib` |
| §10.6.4.3.1 | `acl`, `clusters::access_control`, `clusters::binding`, `clusters::label`, `clusters::operational_credentials`, `im::client`, `im::path`, `im::server`, `tlv::writer` |
| §10.6.5 | `im::ib` |
| §10.6.6 | `im::ib`, `im::server` |
| §10.6.7 | `im::path` |
| §10.6.8 | `dm::events`, `im::message`, `im::path`, `im::subscription` |
| §10.6.9 | `dm::events`, `im::ib` |
| §10.6.9.1 | `dm::events`, `im::server` |
| §10.6.9.2 | `dm::events`, `im::server` |
| §10.6.9.3 | `dm::events`, `im::ib` |
| §10.6.10 | `im::ib` |
| §10.6.11 | `clusters`, `clusters::general_commissioning`, `clusters::operational_credentials`, `im::message`, `im::path` |
| §10.6.12 | `im::ib` |
| §10.6.13 | `clusters::thread_network_diagnostics`, `clusters::wi_fi_network_diagnostics`, `im::ib` |
| §10.6.14 | `im::ib` |
| §10.6.15 | `im::ib` |
| §10.6.16 | `im::ib` |
| §10.6.17 | `clusters::administrator_commissioning`, `im::ib`, `im::server` |
| §10.7 | `im`, `im::message` |
| §10.7.1 | `im::message` |
| §10.7.2 | `im::message` |
| §10.7.2.4 | `im::dispatch` |
| §10.7.3 | `im::message`, `im::server` |
| §10.7.3.2 | `im::server` |
| §10.7.4 | `im::message` |
| §10.7.5 | `im::message` |
| §10.7.6 | `im::message` |
| §10.7.6.2 | `im::server` |
| §10.7.7 | `im::message`, `im::server` |
| §10.7.8 | `im::message` |
| §10.7.9 | `im::message` |
| §10.7.10 | `im::message` |

### Chapter 11

| Section | Named in |
|---|---|
| §11 | `transport::ble` |
| §11.1 | `clusters::basic_information` |
| §11.1.1 | `clusters::basic_information` |
| §11.1.3 | `clusters::basic_information` |
| §11.1.4.1 | `clusters::basic_information` |
| §11.1.4.3 | `clusters::basic_information` |
| §11.1.4.4 | `clusters::basic_information`, `config`, `im::subscription`, `session` |
| §11.1.5 | `clusters::basic_information` |
| §11.1.5.1 | `lib` |
| §11.1.5.2 | `clusters::basic_information` |
| §11.1.5.3 | `clusters::basic_information` |
| §11.1.5.4 | `clusters::basic_information` |
| §11.1.5.5 | `clusters::basic_information` |
| §11.1.5.6 | `clusters::basic_information`, `clusters::bridged_device_basic_information` |
| §11.1.5.7 | `clusters::basic_information` |
| §11.1.5.8 | `clusters::basic_information` |
| §11.1.5.9 | `clusters::basic_information` |
| §11.1.5.10 | `clusters::basic_information` |
| §11.1.5.11 | `clusters::basic_information` |
| §11.1.5.12 | `clusters::basic_information`, `clusters::bridged_device_basic_information` |
| §11.1.5.13 | `clusters::basic_information` |
| §11.1.5.14 | `clusters::basic_information` |
| §11.1.5.15 | `clusters::basic_information` |
| §11.1.5.16 | `clusters::basic_information` |
| §11.1.5.17 | `clusters::basic_information` |
| §11.1.5.18 | `clusters::basic_information` |
| §11.1.5.19 | `clusters::basic_information` |
| §11.1.5.20 | `clusters::basic_information` |
| §11.1.5.21 | `clusters::basic_information` |
| §11.1.5.22 | `clusters::basic_information`, `lib`, `sc` |
| §11.1.5.23 | `clusters::basic_information`, `im::dispatch`, `sc` |
| §11.1.5.24 | `clusters::basic_information` |
| §11.1.6 | `dm::events` |
| §11.1.6.1 | `clusters::basic_information`, `node::root` |
| §11.1.6.2 | `clusters::basic_information` |
| §11.1.6.3 | `clusters::basic_information` |
| §11.1.6.4 | `clusters::basic_information` |
| §11.2 | `clusters::group_key_management`, `clusters::groupcast`, `clusters::joint_fabric_datastore`, `group::keys` |
| §11.2.4 | `acl`, `clusters::group_key_management` |
| §11.2.5.3 | `group::keys` |
| §11.2.5.4 | `clusters::group_key_management`, `group::keys` |
| §11.2.5.5 | `clusters::group_key_management` |
| §11.2.6.1 | `clusters::groupcast`, `group::keys` |
| §11.2.6.2 | `clusters::group_key_management`, `clusters::groupcast`, `config`, `group::keys` |
| §11.2.6.3 | `clusters::group_key_management`, `config`, `group::keys` |
| §11.2.7 | `clusters::group_key_management` |
| §11.2.7.1 | `clusters::group_key_management`, `group::keys` |
| §11.2.7.2 | `clusters::group_key_management` |
| §11.2.7.3 | `clusters::group_key_management` |
| §11.2.7.4 | `clusters::group_key_management`, `clusters::groups`, `group::keys` |
| §11.7 | `clusters::power_source` |
| §11.7.7.13 | `clusters::power_source` |
| §11.7.7.32 | `clusters::power_source` |
| §11.9 | `clusters::network_commissioning` |
| §11.9.1 | `clusters::network_commissioning` |
| §11.9.3 | `clusters::network_commissioning` |
| §11.9.4 | `clusters::network_commissioning` |
| §11.9.5.1 | `clusters::network_commissioning` |
| §11.9.5.2 | `clusters::network_commissioning` |
| §11.9.5.3 | `clusters::network_commissioning` |
| §11.9.5.4 | `clusters::network_commissioning` |
| §11.9.5.5 | `clusters::network_commissioning` |
| §11.9.5.6 | `clusters::network_commissioning` |
| §11.9.5.7 | `clusters::network_commissioning` |
| §11.9.6.1 | `clusters::network_commissioning` |
| §11.9.6.2 | `clusters::network_commissioning` |
| §11.9.6.3 | `clusters::network_commissioning` |
| §11.9.6.4 | `clusters::network_commissioning` |
| §11.9.6.5 | `clusters::network_commissioning` |
| §11.9.6.6 | `clusters::network_commissioning`, `tlv::reader` |
| §11.9.6.7 | `clusters::network_commissioning` |
| §11.9.6.8 | `clusters::network_commissioning` |
| §11.9.6.9 | `clusters::network_commissioning` |
| §11.9.6.10 | `clusters::network_commissioning` |
| §11.9.6.11 | `clusters::network_commissioning` |
| §11.9.7 | `clusters`, `clusters::network_commissioning` |
| §11.9.7.1 | `clusters::network_commissioning` |
| §11.9.7.1.2 | `clusters::network_commissioning` |
| §11.9.7.2 | `clusters::network_commissioning` |
| §11.9.7.3 | `clusters::network_commissioning` |
| §11.9.7.4 | `clusters::network_commissioning` |
| §11.9.7.5 | `clusters::network_commissioning` |
| §11.9.7.6 | `clusters::network_commissioning` |
| §11.9.7.7 | `clusters::network_commissioning` |
| §11.9.7.8 | `clusters::network_commissioning` |
| §11.9.7.9 | `clusters::network_commissioning` |
| §11.9.7.10 | `clusters::network_commissioning` |
| §11.10 | `clusters::general_commissioning`, `platform::os` |
| §11.10.1 | `clusters::general_commissioning` |
| §11.10.3 | `clusters::general_commissioning` |
| §11.10.4 | `clusters::general_commissioning` |
| §11.10.5.1 | `commissioning::failsafe`, `error` |
| §11.10.5.2 | `clusters::general_commissioning` |
| §11.10.5.4 | `commissioning::failsafe` |
| §11.10.6 | `clusters::general_commissioning` |
| §11.10.6.1 | `clusters::general_commissioning`, `commissioning::failsafe` |
| §11.10.6.2 | `clusters::general_commissioning` |
| §11.10.6.3 | `clusters::general_commissioning` |
| §11.10.6.4 | `clusters::general_commissioning` |
| §11.10.6.5 | `clusters::general_commissioning` |
| §11.10.6.11 | `clusters::general_commissioning`, `transport::ble` |
| §11.10.6.12 | `clusters::general_commissioning` |
| §11.10.7 | `clusters::general_commissioning` |
| §11.10.7.1 | `clusters::general_commissioning` |
| §11.10.7.2 | `clusters`, `clusters::administrator_commissioning`, `clusters::general_commissioning`, `clusters::operational_credentials`, `commissioning::commissioner`, `commissioning::failsafe`, `commissioning::window`, `im::server` |
| §11.10.7.2.2 | `clusters::administrator_commissioning`, `clusters::general_commissioning`, `clusters::network_commissioning`, `clusters::operational_credentials`, `commissioning::failsafe`, `im::server`, `node`, `node::followups` |
| §11.10.7.3 | `clusters::general_commissioning`, `commissioning::commissioner` |
| §11.10.7.4 | `clusters`, `clusters::basic_information`, `clusters::general_commissioning`, `commissioning::commissioner` |
| §11.10.7.5 | `clusters::general_commissioning`, `commissioning::commissioner` |
| §11.10.7.6 | `clusters`, `clusters::general_commissioning`, `clusters::network_commissioning`, `clusters::operational_credentials`, `commissioning::commissioner`, `commissioning::failsafe`, `commissioning::window`, `im::server`, `node`, `node::followups`, `node::serve` |
| §11.10.7.7 | `clusters::general_commissioning`, `commissioning::commissioner` |
| §11.12 | `clusters::general_diagnostics` |
| §11.12.1 | `clusters::general_diagnostics` |
| §11.12.3 | `clusters::general_diagnostics` |
| §11.12.4 | `clusters::general_diagnostics` |
| §11.12.5.1 | `clusters::general_diagnostics` |
| §11.12.5.2 | `clusters::general_diagnostics` |
| §11.12.5.3 | `clusters::general_diagnostics` |
| §11.12.5.4 | `clusters::general_diagnostics` |
| §11.12.5.5 | `clusters::general_diagnostics` |
| §11.12.5.6 | `clusters::general_diagnostics`, `tlv::codec` |
| §11.12.5.7 | `clusters::general_diagnostics`, `im::load`, `im::server`, `node` |
| §11.12.6 | `clusters::general_diagnostics` |
| §11.12.6.1 | `clusters::general_diagnostics` |
| §11.12.6.2 | `clusters::general_diagnostics` |
| §11.12.6.3 | `clusters::general_diagnostics` |
| §11.12.6.4 | `clusters::general_diagnostics` |
| §11.12.6.5 | `clusters::general_diagnostics` |
| §11.12.6.6 | `clusters::general_diagnostics` |
| §11.12.6.7 | `clusters::general_diagnostics` |
| §11.12.6.8 | `clusters::general_diagnostics` |
| §11.12.7.1 | `clusters::general_diagnostics` |
| §11.12.7.2 | `clusters::general_diagnostics` |
| §11.12.7.3 | `clusters::general_diagnostics`, `platform::time` |
| §11.12.7.4 | `clusters::general_diagnostics`, `tlv::writer` |
| §11.12.7.5 | `clusters::general_diagnostics` |
| §11.12.8.1 | `clusters::general_diagnostics` |
| §11.12.8.2 | `clusters::general_diagnostics` |
| §11.12.8.3 | `clusters::general_diagnostics` |
| §11.12.8.4 | `clusters::general_diagnostics` |
| §11.13 | `clusters::software_diagnostics` |
| §11.13.1 | `clusters::software_diagnostics` |
| §11.13.3 | `clusters::software_diagnostics` |
| §11.13.4 | `clusters::software_diagnostics` |
| §11.13.5.1 | `clusters::software_diagnostics` |
| §11.13.6 | `clusters::software_diagnostics` |
| §11.13.6.1 | `clusters::software_diagnostics` |
| §11.13.6.2 | `clusters::software_diagnostics` |
| §11.13.6.3 | `clusters::software_diagnostics` |
| §11.13.6.4 | `clusters::software_diagnostics` |
| §11.13.7.1 | `clusters::software_diagnostics` |
| §11.13.8.1 | `clusters::software_diagnostics` |
| §11.14 | `clusters::thread_network_diagnostics` |
| §11.14.4 | `clusters::thread_network_diagnostics` |
| §11.14.6 | `clusters::thread_network_diagnostics` |
| §11.14.6.1 | `clusters::thread_network_diagnostics` |
| §11.14.6.2 | `clusters::thread_network_diagnostics` |
| §11.14.6.3 | `clusters::thread_network_diagnostics` |
| §11.14.6.4 | `clusters::thread_network_diagnostics` |
| §11.14.6.5 | `clusters::thread_network_diagnostics` |
| §11.14.6.6 | `clusters::thread_network_diagnostics` |
| §11.14.6.7 | `clusters::thread_network_diagnostics` |
| §11.14.6.8 | `clusters::thread_network_diagnostics` |
| §11.14.6.9 | `clusters::thread_network_diagnostics` |
| §11.14.6.10 | `clusters::thread_network_diagnostics` |
| §11.14.6.11 | `clusters::thread_network_diagnostics` |
| §11.14.6.12 | `clusters::thread_network_diagnostics` |
| §11.14.6.13 | `clusters::thread_network_diagnostics` |
| §11.14.6.14 | `clusters::thread_network_diagnostics` |
| §11.14.6.15 | `clusters::thread_network_diagnostics` |
| §11.14.6.16 | `clusters::thread_network_diagnostics` |
| §11.14.6.17 | `clusters::thread_network_diagnostics` |
| §11.14.6.18 | `clusters::thread_network_diagnostics` |
| §11.14.6.19 | `clusters::thread_network_diagnostics` |
| §11.14.6.20 | `clusters::thread_network_diagnostics` |
| §11.14.6.21 | `clusters::thread_network_diagnostics` |
| §11.14.6.22 | `clusters::thread_network_diagnostics` |
| §11.14.6.23 | `clusters::thread_network_diagnostics` |
| §11.14.6.24 | `clusters::thread_network_diagnostics` |
| §11.14.6.25 | `clusters::thread_network_diagnostics` |
| §11.14.6.26 | `clusters::thread_network_diagnostics` |
| §11.14.6.27 | `clusters::thread_network_diagnostics` |
| §11.14.6.28 | `clusters::thread_network_diagnostics` |
| §11.14.6.29 | `clusters::thread_network_diagnostics` |
| §11.14.6.30 | `clusters::thread_network_diagnostics` |
| §11.14.6.31 | `clusters::thread_network_diagnostics` |
| §11.14.6.32 | `clusters::thread_network_diagnostics` |
| §11.14.6.33 | `clusters::thread_network_diagnostics` |
| §11.14.6.34 | `clusters::thread_network_diagnostics` |
| §11.14.6.35 | `clusters::thread_network_diagnostics` |
| §11.14.6.36 | `clusters::thread_network_diagnostics` |
| §11.14.6.37 | `clusters::thread_network_diagnostics` |
| §11.14.6.38 | `clusters::thread_network_diagnostics` |
| §11.14.6.39 | `clusters::thread_network_diagnostics` |
| §11.14.6.40 | `clusters::thread_network_diagnostics` |
| §11.14.6.41 | `clusters::thread_network_diagnostics` |
| §11.14.6.42 | `clusters::thread_network_diagnostics` |
| §11.14.6.43 | `clusters::thread_network_diagnostics` |
| §11.14.6.44 | `clusters::thread_network_diagnostics` |
| §11.14.6.45 | `clusters::thread_network_diagnostics` |
| §11.14.6.46 | `clusters::thread_network_diagnostics` |
| §11.14.6.47 | `clusters::thread_network_diagnostics` |
| §11.14.6.48 | `clusters::thread_network_diagnostics` |
| §11.14.6.49 | `clusters::thread_network_diagnostics` |
| §11.14.6.50 | `clusters::thread_network_diagnostics` |
| §11.14.6.51 | `clusters::thread_network_diagnostics` |
| §11.14.6.52 | `clusters::thread_network_diagnostics` |
| §11.14.6.53 | `clusters::thread_network_diagnostics` |
| §11.14.6.54 | `clusters::thread_network_diagnostics` |
| §11.14.6.55 | `clusters::thread_network_diagnostics` |
| §11.14.6.56 | `clusters::thread_network_diagnostics` |
| §11.14.6.57 | `clusters::thread_network_diagnostics` |
| §11.14.6.58 | `clusters::thread_network_diagnostics` |
| §11.14.6.59 | `clusters::thread_network_diagnostics` |
| §11.14.6.60 | `clusters::thread_network_diagnostics` |
| §11.14.6.61 | `clusters::thread_network_diagnostics` |
| §11.14.6.62 | `clusters::thread_network_diagnostics` |
| §11.14.6.63 | `clusters::thread_network_diagnostics` |
| §11.14.6.64 | `clusters::thread_network_diagnostics` |
| §11.14.6.65 | `clusters::thread_network_diagnostics` |
| §11.14.7 | `clusters::thread_network_diagnostics` |
| §11.14.7.1 | `clusters::thread_network_diagnostics` |
| §11.14.8 | `clusters::thread_network_diagnostics` |
| §11.14.8.1 | `clusters::thread_network_diagnostics` |
| §11.14.8.2 | `clusters::thread_network_diagnostics` |
| §11.15 | `clusters::wi_fi_network_diagnostics` |
| §11.15.4 | `clusters::wi_fi_network_diagnostics` |
| §11.15.6 | `clusters::wi_fi_network_diagnostics` |
| §11.15.6.1 | `clusters::wi_fi_network_diagnostics` |
| §11.15.6.2 | `clusters::wi_fi_network_diagnostics` |
| §11.15.6.3 | `clusters::wi_fi_network_diagnostics` |
| §11.15.6.4 | `clusters::wi_fi_network_diagnostics` |
| §11.15.6.5 | `clusters::wi_fi_network_diagnostics` |
| §11.15.6.6 | `clusters::wi_fi_network_diagnostics` |
| §11.15.6.7 | `clusters::wi_fi_network_diagnostics` |
| §11.15.6.8 | `clusters::wi_fi_network_diagnostics` |
| §11.15.6.9 | `clusters::wi_fi_network_diagnostics` |
| §11.15.6.10 | `clusters::wi_fi_network_diagnostics` |
| §11.15.6.11 | `clusters::wi_fi_network_diagnostics` |
| §11.15.6.12 | `clusters::wi_fi_network_diagnostics` |
| §11.15.6.13 | `clusters::wi_fi_network_diagnostics` |
| §11.15.7 | `clusters::wi_fi_network_diagnostics` |
| §11.15.7.1 | `clusters::wi_fi_network_diagnostics` |
| §11.15.8 | `clusters::wi_fi_network_diagnostics` |
| §11.15.8.1 | `clusters::wi_fi_network_diagnostics` |
| §11.15.8.2 | `clusters::wi_fi_network_diagnostics` |
| §11.15.8.3 | `clusters::wi_fi_network_diagnostics` |
| §11.16 | `clusters::ethernet_network_diagnostics` |
| §11.16.4 | `clusters::ethernet_network_diagnostics` |
| §11.16.6 | `clusters::ethernet_network_diagnostics` |
| §11.16.6.1 | `clusters::ethernet_network_diagnostics` |
| §11.16.6.2 | `clusters::ethernet_network_diagnostics` |
| §11.16.6.3 | `clusters::ethernet_network_diagnostics` |
| §11.16.6.4 | `clusters::ethernet_network_diagnostics` |
| §11.16.6.5 | `clusters::ethernet_network_diagnostics` |
| §11.16.6.6 | `clusters::ethernet_network_diagnostics` |
| §11.16.6.7 | `clusters::ethernet_network_diagnostics` |
| §11.16.6.8 | `clusters::ethernet_network_diagnostics` |
| §11.16.6.9 | `clusters::ethernet_network_diagnostics` |
| §11.16.7 | `clusters::ethernet_network_diagnostics`, `clusters::wi_fi_network_diagnostics` |
| §11.16.7.1 | `clusters::ethernet_network_diagnostics` |
| §11.17 | `platform` |
| §11.18 | `ca`, `clusters`, `clusters::general_commissioning`, `clusters::operational_credentials`, `commissioning::failsafe`, `error`, `fabric`, `im::server` |
| §11.18.1 | `clusters::operational_credentials` |
| §11.18.3 | `clusters::operational_credentials` |
| §11.18.4.1 | `clusters::operational_credentials` |
| §11.18.4.2 | `clusters::operational_credentials` |
| §11.18.4.3 | `clusters::operational_credentials` |
| §11.18.4.4 | `clusters::operational_credentials`, `fabric` |
| §11.18.4.5 | `clusters::operational_credentials`, `fabric` |
| §11.18.4.6 | `attestation` |
| §11.18.4.7 | `attestation`, `clusters::operational_credentials`, `commissioning::commissioner`, `im::server` |
| §11.18.4.8 | `attestation`, `attestation::nocsr` |
| §11.18.4.9 | `attestation::nocsr`, `im::server` |
| §11.18.5 | `clusters::operational_credentials` |
| §11.18.5.1 | `clusters::operational_credentials`, `error`, `fabric` |
| §11.18.5.2 | `clusters::operational_credentials` |
| §11.18.5.3 | `clusters::operational_credentials`, `config`, `fabric` |
| §11.18.5.4 | `clusters::operational_credentials` |
| §11.18.5.5 | `clusters::operational_credentials`, `fabric` |
| §11.18.5.6 | `clusters::operational_credentials` |
| §11.18.6 | `clusters::operational_credentials` |
| §11.18.6.1 | `clusters::operational_credentials`, `commissioning::commissioner` |
| §11.18.6.2 | `clusters::operational_credentials` |
| §11.18.6.3 | `clusters::operational_credentials`, `commissioning::commissioner` |
| §11.18.6.4 | `clusters::operational_credentials` |
| §11.18.6.5 | `ca`, `clusters::operational_credentials`, `commissioning::commissioner` |
| §11.18.6.6 | `clusters::operational_credentials`, `commissioning::commissioner` |
| §11.18.6.7 | `clusters::operational_credentials`, `im::server`, `node::serve` |
| §11.18.6.8 | `acl`, `clusters::access_control`, `clusters::operational_credentials`, `commissioning::commissioner`, `fabric`, `group::keys`, `messaging`, `node`, `node::followups`, `sc::channel` |
| §11.18.6.8.1 | `clusters::group_key_management` |
| §11.18.6.9 | `clusters::operational_credentials` |
| §11.18.6.10 | `clusters::operational_credentials`, `commissioning::commissioner` |
| §11.18.6.11 | `clusters::operational_credentials`, `fabric` |
| §11.18.6.12 | `clusters::access_control`, `clusters::operational_credentials`, `fabric`, `im::server`, `messaging`, `node`, `node::followups` |
| §11.18.6.13 | `clusters::operational_credentials`, `commissioning::commissioner`, `fabric` |
| §11.18.6.14 | `clusters::operational_credentials`, `fabric` |
| §11.18.6.15 | `clusters::operational_credentials` |
| §11.18.6.16 | `clusters::operational_credentials`, `fabric`, `im::server` |
| §11.19 | `clusters`, `clusters::administrator_commissioning`, `clusters::general_commissioning`, `commissioning::window`, `im::server` |
| §11.19.1 | `clusters::administrator_commissioning` |
| §11.19.3 | `clusters::administrator_commissioning` |
| §11.19.4 | `clusters::administrator_commissioning` |
| §11.19.5.1 | `commissioning::window` |
| §11.19.6 | `clusters::administrator_commissioning`, `im::ib` |
| §11.19.6.1 | `clusters::administrator_commissioning` |
| §11.19.7 | `commissioning::window` |
| §11.19.7.1 | `clusters::administrator_commissioning`, `clusters::general_commissioning`, `commissioning::window` |
| §11.19.7.2 | `clusters::administrator_commissioning`, `commissioning::window` |
| §11.19.7.3 | `clusters::administrator_commissioning`, `commissioning::window` |
| §11.19.8 | `clusters::administrator_commissioning` |
| §11.19.8.1 | `clusters::administrator_commissioning`, `clusters::commissioner_control`, `clusters::general_commissioning`, `clusters::joint_fabric_administrator`, `commissioning::window`, `crypto::spake2p`, `sc::channel` |
| §11.19.8.1.1 | `clusters::administrator_commissioning`, `commissioning::window` |
| §11.19.8.2 | `clusters::administrator_commissioning` |
| §11.19.8.3 | `clusters::administrator_commissioning`, `commissioning::window`, `sc::channel` |
| §11.20.3.4 | `clusters::ota_provider` |
| §11.20.3.6.1 | `clusters::ota_provider` |
| §11.20.6 | `clusters::ota_provider` |
| §11.20.6.2 | `clusters::ota_provider` |
| §11.20.6.4 | `clusters::ota_provider` |
| §11.20.6.5 | `clusters::ota_provider` |
| §11.20.7 | `clusters::ota_requestor` |
| §11.20.7.4.1 | `clusters::ota_requestor` |
| §11.20.7.4.2 | `clusters::ota_requestor` |
| §11.20.7.5 | `clusters::ota_requestor` |
| §11.20.7.6.1 | `clusters::ota_requestor` |
| §11.20.7.7 | `clusters::ota_requestor` |
| §11.20.7.7.1 | `clusters::ota_requestor` |
| §11.20.7.7.2 | `clusters::ota_requestor` |
| §11.20.7.7.3 | `clusters::ota_requestor` |
| §11.22 | `messaging`, `msg::ids` |
| §11.22.2.3 | `bdx::transfer` |
| §11.22.2.6 | `bdx::transfer` |
| §11.22.2.8 | `bdx::transfer` |
| §11.22.3.1 | `bdx::message` |
| §11.22.3.2 | `bdx::message`, `error` |
| §11.22.5 | `bdx::message`, `bdx::transfer` |
| §11.22.5.1 | `bdx::message`, `bdx::transfer` |
| §11.22.5.1.1 | `bdx::message`, `bdx::transfer` |
| §11.22.5.1.2 | `bdx::message` |
| §11.22.5.1.3 | `bdx::transfer` |
| §11.22.5.1.5 | `bdx::message`, `bdx::transfer` |
| §11.22.5.2 | `bdx::message`, `bdx::transfer` |
| §11.22.5.3 | `bdx::message`, `bdx::transfer` |
| §11.22.5.4.1 | `bdx::message`, `bdx::transfer` |
| §11.22.5.4.2 | `bdx::message` |
| §11.22.5.4.3 | `bdx::message`, `bdx::transfer` |
| §11.22.5.4.4 | `bdx::transfer` |
| §11.22.6 | `bdx::message` |
| §11.22.6.1 | `bdx::message`, `bdx::transfer` |
| §11.22.6.2 | `bdx::message`, `bdx::transfer` |
| §11.22.6.3 | `bdx::message`, `bdx::transfer` |
| §11.22.6.4 | `bdx::message`, `bdx::transfer` |
| §11.22.6.5 | `bdx::message`, `bdx::transfer` |
| §11.22.6.6 | `bdx::message`, `bdx::transfer` |
| §11.22.6.7 | `bdx::message`, `bdx::transfer` |
| §11.24 | `clusters::joint_fabric_datastore` |
| §11.24.4 | `clusters::joint_fabric_datastore` |
| §11.24.4.1 | `clusters::joint_fabric_datastore` |
| §11.24.4.3 | `clusters::joint_fabric_datastore` |
| §11.24.5 | `clusters::joint_fabric_datastore` |
| §11.24.5.2 | `clusters::joint_fabric_datastore` |
| §11.24.5.3 | `clusters::joint_fabric_datastore` |
| §11.24.5.5 | `clusters::joint_fabric_datastore` |
| §11.24.5.9 | `clusters::joint_fabric_datastore` |
| §11.24.5.14 | `clusters::joint_fabric_datastore` |
| §11.24.6 | `clusters::joint_fabric_datastore` |
| §11.24.7 | `clusters::joint_fabric_datastore` |
| §11.24.7.1 | `clusters::joint_fabric_datastore` |
| §11.24.7.3 | `clusters::joint_fabric_datastore` |
| §11.24.7.4 | `clusters::joint_fabric_datastore` |
| §11.24.7.6 | `clusters::joint_fabric_datastore` |
| §11.24.7.7 | `clusters::joint_fabric_datastore` |
| §11.24.7.9 | `clusters::joint_fabric_datastore` |
| §11.24.7.10 | `clusters::joint_fabric_datastore` |
| §11.24.7.11 | `clusters::joint_fabric_datastore` |
| §11.24.7.13 | `clusters::joint_fabric_datastore` |
| §11.24.7.15 | `clusters::joint_fabric_datastore` |
| §11.24.7.16 | `clusters::joint_fabric_datastore` |
| §11.25 | `clusters::joint_fabric_administrator` |
| §11.25.4.2 | `clusters::joint_fabric_administrator` |
| §11.25.4.3 | `clusters::joint_fabric_administrator` |
| §11.25.5.1 | `clusters::joint_fabric_administrator` |
| §11.25.6 | `clusters::joint_fabric_administrator` |
| §11.25.6.1 | `clusters::joint_fabric_administrator`, `im::server` |
| §11.25.6.2 | `clusters::joint_fabric_administrator` |
| §11.25.6.3 | `clusters::joint_fabric_administrator` |
| §11.25.6.5 | `clusters::joint_fabric_administrator` |
| §11.25.6.6 | `clusters::joint_fabric_administrator` |
| §11.25.6.8 | `clusters::joint_fabric_administrator` |
| §11.25.6.9 | `clusters::joint_fabric_administrator` |
| §11.26 | `clusters::commissioner_control` |
| §11.26.5.1 | `clusters::commissioner_control` |
| §11.26.6 | `clusters::commissioner_control` |
| §11.26.6.1 | `clusters::commissioner_control` |
| §11.26.6.5 | `clusters::commissioner_control` |
| §11.26.6.8 | `clusters::commissioner_control` |
| §11.26.7.1 | `clusters::commissioner_control` |
| §11.26.7.3 | `clusters::commissioner_control` |
| §11.27 | `clusters::group_key_management`, `clusters::groupcast`, `node` |
| §11.27.4 | `clusters::groupcast` |
| §11.27.4.1 | `clusters::groupcast` |
| §11.27.4.2 | `clusters::groupcast` |
| §11.27.5.1 | `clusters::groupcast` |
| §11.27.5.4 | `clusters::groupcast` |
| §11.27.6.1 | `clusters::groupcast` |
| §11.27.6.2 | `clusters::groupcast` |
| §11.27.6.3 | `clusters::groupcast` |
| §11.27.6.4 | `clusters::groupcast` |
| §11.27.6.5 | `clusters::groupcast` |
| §11.27.7 | `clusters::groupcast` |
| §11.27.7.1 | `clusters::groupcast`, `group::keys` |
| §11.27.7.2 | `clusters::groupcast` |
| §11.27.7.3 | `clusters::groupcast` |
| §11.27.7.4 | `clusters::groupcast` |
| §11.27.7.5 | `clusters::groupcast` |
| §11.27.7.6 | `clusters::groupcast`, `group::wire`, `node::serve` |
| §11.27.8.1 | `clusters::groupcast` |
| §11.27.9 | `clusters::groupcast` |
| §11.27.10 | `acl`, `clusters::access_control`, `clusters::groupcast`, `node::root` |

### Chapter 12

| Section | Named in |
|---|---|
| §12.2 | `jf` |
| §12.2.2 | `jf` |
| §12.2.3 | `jf` |
| §12.2.4 | `clusters::joint_fabric_datastore`, `jf` |
| §12.2.4.1 | `jf`, `msg::ids` |
| §12.2.4.2 | `jf`, `msg::ids` |
| §12.2.5 | `clusters::joint_fabric_administrator`, `clusters::joint_fabric_datastore`, `jf` |

### Chapter 14

| Section | Named in |
|---|---|
| §14.1 | `energy`, `energy::compositions` |
| §14.1.6 | `energy::compositions` |
| §14.1.6.2 | `energy` |
| §14.2 | `energy` |
| §14.2.2.1 | `clusters::tls` |
| §14.2.7 | `energy::compositions` |
| §14.2.7.3 | `energy` |
| §14.3 | `energy` |
| §14.3.1 | `clusters::tls`, `energy` |
| §14.3.1.2 | `clusters::tls` |
| §14.3.3 | `clusters::tls` |
| §14.3.3.1 | `clusters::tls` |
| §14.3.3.2 | `clusters::tls` |
| §14.3.6 | `energy::compositions` |
| §14.3.6.4 | `energy` |
| §14.4 | `clusters::tls`, `clusters::tls::certificate_management`, `energy` |
| §14.4.4.1 | `clusters::tls` |
| §14.4.4.2 | `clusters::tls` |
| §14.4.4.3 | `clusters::tls` |
| §14.4.4.4 | `clusters::tls`, `clusters::tls::certificate_management` |
| §14.4.5.1 | `clusters::tls` |
| §14.4.5.2 | `clusters::tls::certificate_management` |
| §14.4.5.3 | `clusters::tls` |
| §14.4.6 | `clusters::tls::certificate_management`, `clusters::tls::client_management`, `energy`, `energy::compositions` |
| §14.4.6.1 | `clusters::tls`, `clusters::tls::certificate_management` |
| §14.4.6.2 | `clusters::power_source`, `energy` |
| §14.4.6.3 | `clusters::tls::certificate_management`, `energy`, `energy::compositions` |
| §14.4.6.5 | `clusters::tls`, `clusters::tls::certificate_management` |
| §14.4.6.7 | `clusters::tls`, `clusters::tls::certificate_management` |
| §14.4.6.8 | `clusters::tls`, `clusters::tls::certificate_management` |
| §14.4.6.10 | `clusters::tls`, `clusters::tls::certificate_management` |
| §14.4.6.11 | `clusters::tls::certificate_management` |
| §14.4.6.13 | `clusters::tls::certificate_management` |
| §14.4.6.15 | `clusters::tls`, `clusters::tls::certificate_management` |
| §14.5 | `clusters::tls::client_management`, `energy`, `energy::compositions` |
| §14.5.4.1 | `clusters::tls` |
| §14.5.4.2 | `clusters::tls`, `clusters::tls::client_management` |
| §14.5.5.1 | `clusters::tls::client_management` |
| §14.5.6 | `clusters::tls`, `energy::compositions` |
| §14.5.6.1 | `clusters::tls` |
| §14.5.7 | `clusters::tls::client_management` |
| §14.5.7.1 | `clusters::tls`, `clusters::tls::client_management` |
| §14.5.7.3 | `clusters::tls::client_management` |
| §14.5.7.5 | `clusters::tls::client_management` |

