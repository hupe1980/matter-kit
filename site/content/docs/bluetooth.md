+++
title = "Bluetooth"
description = "Commission a Matter device over Bluetooth LE with matter-kit: the advertisement, the BTP session over GATT, and what your BLE stack has to provide."
weight = 11

[extra]
seo_title = "Matter commissioning over Bluetooth LE: BTP in Rust"
+++

A new device has no network yet, so it is commissioned over Bluetooth LE. matter-kit provides the
advertisement and BTP, the protocol that carries Matter messages over GATT. Your BLE stack provides
the radio.

## What do I have to connect?

1. A GATT server with the Matter service. `transport::ble` has its UUIDs.
2. Advertising, with the payload below.
3. Each write to characteristic C1 goes into the session, and each outgoing packet is sent as an
   indication on C2.
4. A clock.

This works with any stack, for example `nrf-softdevice`, `esp32-nimble`, BlueZ or CoreBluetooth.

## What does the device advertise?

```rust,ignore
let advert = Advertisement::for_onboarding(&payload);
let n = advert.encode(&mut air)?;
```

It carries the discriminator from the QR code, and vendor and product id unless you leave both out
for privacy. Build it from the onboarding payload: if the two discriminators differ, no phone finds
the device.

## How do messages get through GATT?

A GATT packet can be as small as 20 octets and a Matter message as large as 1280. BTP splits and
reassembles them (§4.19):

```rust,ignore
let agreed = negotiate(&request, own_att_mtu, own_window)?;
let mut session = Session::<1280>::new(Role::Server, &agreed.params(), now);

session.send(&matter_message)?;
while let Some(n) = session.poll_send(now, &mut gatt)? {
    // indicate gatt[..n] on C2
}
```

## What do I have to watch for?

- **The window is a promise.** It says how many packets you can hold. Offer only as many as your
  stack buffers, because a packet beyond that is lost without an error (§4.19.4.7).
- **Wake at `wake_at`**, and call `poll_timeout` and `poll_send` even with nothing to send.
  Acknowledgements also serve as keep-alive.
- **A closed session stays closed.** After a protocol error every call returns the reason. Drop the
  connection and let the commissioner start again.

Matter's own retransmission is off over BLE, because BTP already delivers reliably.

`tests/commission_over_btp.rs` runs a whole commissioning this way without a radio.
