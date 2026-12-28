+++
title = "Discovery"
description = "How Matter devices are found with DNS-SD and mDNS: service names, TXT records, and the built-in Multicast DNS responder in matter-kit."
weight = 10

[extra]
seo_title = "Matter discovery: DNS-SD and mDNS responder in Rust"
+++

Matter devices are found with DNS-SD, the standard behind Bonjour. On Wi-Fi and Ethernet it runs over
Multicast DNS. `discovery::Advertiser` is a complete responder, and `node::Runtime` drives it.

| Announced | Service | Instance name |
|---|---|---|
| A device that can be commissioned | `_matterc._udp` | 64 random bits |
| A commissioned device, once per fabric | `_matter._tcp` | `<fabric>-<node id>` |
| A commissioner | `_matterd._udp` | Chosen by the vendor |

`_tcp` is part of the service's name only. Commissioned devices are reached over UDP.

## What does a device announce?

The specification's example of a device that can be commissioned:

```text
_matterc._udp.local.                    PTR   DD200C20D25AE5F7._matterc._udp.local.
_L840._sub._matterc._udp.local.         PTR   DD200C20D25AE5F7._matterc._udp.local.
_CM._sub._matterc._udp.local.           PTR   DD200C20D25AE5F7._matterc._udp.local.
DD200C20D25AE5F7._matterc._udp.local.   SRV   0 0 11111 B75AFB458ECD.local.
DD200C20D25AE5F7._matterc._udp.local.   TXT   "D=840" "CM=2"
B75AFB458ECD.local.                     AAAA  fe80::f515:576f:9783:3f30
```

A commissioner browses `_L840` for the discriminator from the QR code. The instance name is drawn
again at each start and whenever a commissioning window opens, so that it cannot be used to track the
device.

## The responder

`Advertiser` holds a node's records and is its Multicast DNS responder. `Runtime::run` drives it.
A loop of your own makes three calls:

```rust,ignore
if let Some(reply) = advertiser.receive(&datagram, &from, now, &mut buf) {
    mdns.send_to(reply, &from);             // straight back to whoever asked
}
while let Some(message) = advertiser.poll(now, &mut buf) {
    mdns.send_to(message, &group);          // to the link
}
let wake = advertiser.next_deadline();      // sleep until here
```

| What happens | What it sends | RFC 6762 |
|---|---|---|
| A record is new or changed | An announcement, and the same again a second later | §8.3 |
| A window closes, a fabric is removed | A goodbye, so that caches forget the record now instead of in 75 minutes | §10.1 |
| A browse that every Matter node answers | One answer to the group after 20–120 ms, chosen at random | §6 |
| The same question again within a second | Nothing new; the next answer waits | §6 |
| A question that lists the answer as known | Nothing | §7.1 |
| A question that accepts a unicast answer | An answer to the asker, if the link heard the record lately | §5.4 |
| A question from a port other than 5353 | A plain DNS answer: same id, question repeated, ten seconds to live | §6.7 |
| A probe for one of the node's names | An answer at once | §6, §8.1 |

Names are not probed for, because they are unique already (RFC 6762 §8.1). If another node announces
the same random name, the advertiser draws a new one, at most every five seconds.

## What do I have to configure?

§4.3.1.1 builds the host name from the link-layer address. Give the advertiser that address, and the
IPv6 addresses the node listens on:

```rust,ignore
let advertiser = Advertiser::<5, 6>::new(identity, &rng)?
    .with_link_layer_address(&mac)?
    .with_address(link_local)?
    .with_device_type(0x0100);
```

Without an IPv6 address nobody can reach the device. Without a link-layer address the host gets a
random name. If your device randomises its link-layer address, pass the randomised one, because
everyone on the link can see the host name.

## Not supported

Operating-system mDNS services such as Avahi, and the Thread SRP client. On Thread, register the
records through your Thread stack.
