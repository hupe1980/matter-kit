+++
title = "Interoperability"
description = "matter-kit test results with chip-tool, the CSA Test Harness, Home Assistant's Matter Server (matter.js) and rs-matter, by version and device type."
weight = 15

[extra]
seo_title = "Matter interoperability: chip-tool, Home Assistant, Test Harness"
+++

matter-kit devices are commissioned and operated by these implementations in CI. Versions are pinned.

| Implementation | What runs | Script |
|---|---|---|
| `chip-tool`, from the CHIP SDK | Commissioning with attestation verified, then a session with the new certificates | `interop/chip/run.sh` |
| CSA Test Harness | Eleven certification cases | `interop/chip/python.sh` |
| Home Assistant's Matter Server, on matter.js | Four energy devices | `interop/js/run.sh` |
| rs-matter 0.3.0 | TLV and onboarding payloads, compared on generated inputs | `cargo test --manifest-path interop/Cargo.toml` |

The first three need only Docker, and no radio.

## CSA Test Harness

These cases pass against `examples/light`:

```sh
./interop/chip/python.sh TC_CGEN_2_1 TC_OPCREDS_3_1 TC_ACL_2_2 TC_ACL_2_4 TC_ACL_2_6 \
    TC_ACL_2_10 TC_IDM_1_2 TC_IDM_1_4 TC_IDM_2_2 TC_IDM_2_3 TC_IDM_4_2
./interop/chip/python.sh --list   # every case in the image
```

They are the scripts a test lab runs. Passing them here is not a certification. A skipped case counts
as a failure.

## Home Assistant and matter.js

The Matter Server commissions `examples/energy_device.rs` as each of four device types, subscribes to
it and sends it orders. The run writes this table when everything passed:

<!-- matter-server -->
Home Assistant Matter Server 1.6.2, matter.js 0.18.2, over a container network with IPv6 multicast.

|  | Solar power | Battery storage | Heat pump | Charger (EVSE) |
| --- | --- | --- | --- | --- |
| Commissioned, attestation verified | 1.3 s | 1.6 s | 1.2 s | 1.4 s |
| Device type and parts | yes | yes | yes | yes |
| Every attribute the device lists is read | 178 attributes | 245 attributes | 178 attributes | 201 attributes |
| EnableCharging, reported as enabled | — | — | — | within 0.1 s |
| Power reported as it changes | -3240 W, then -3280 W | 1040 W, then 1080 W | 1400 W, then 1440 W | 2140 W, then 2100 W |
| Energy total reported, and its event | 13.406 Wh | 4.135 Wh | 5.645 Wh | 4.675 Wh |
| State of charge | — | 60 % | — | — |
| Power adjustment: starts, is followed, ends by itself | -1000 W for 6 s, -1.665 Wh | -2000 W for 6 s, -3.33 Wh | 500 W for 6 s, 0.833 Wh | 2000 W for 6 s, 3.328 Wh |
| Power adjustment: cancelled | yes | yes | yes | yes |
| Power adjustment outside what the device offers is refused | yes | yes | yes | yes |
| Forecast | — | — | — | yes |
| Disable stops the charge | — | — | — | yes |
| Removed from the fabric | yes | yes | yes | yes |
<!-- /matter-server -->

```sh
./interop/js/run.sh            # all four
./interop/js/run.sh battery    # one
```

### What should I know before I try it at home?

- **Development certificates are refused by default.** Start the server with `--enable-test-net-dcl`
  until your product has production certificates.
- **Home Assistant shows less than its server knows.** As of Home Assistant 2026.12 it has entities for
  power, energy, battery level and the charger. For Device Energy Management it shows the state and
  the opt-out, and cannot adjust power. The server's WebSocket interface can.
- **Power is negative when a device generates**, for solar and for a discharging battery.
