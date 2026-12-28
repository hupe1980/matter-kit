+++
title = "Messaging"
description = "How matter-kit turns a datagram into a message: sessions, decryption, replay protection, exchanges, the Message Reliability Protocol and denial-of-service limits."
weight = 3

[extra]
seo_title = "Matter message layer: sessions, exchanges, MRP and replay protection"
+++

`matter_kit::messaging` implements §4.7: it turns datagrams into protocol messages and back.
`node::Runtime` drives it, so a device needs none of these calls. Read this to understand a trace, or
to build something other than a device.

```rust,ignore
match stack.receive(&mut datagram, from, now)? {
    Received::Message { exchange, header, payload, .. } => { /* handle it */ }
    Received::Duplicate { exchange, .. } => { /* acknowledge, do not act */ }
    Received::Group { session_id, from } => { /* find the group key; never answer */ }
    Received::SessionClosed { session } => { /* the peer ended it */ }
    _ => {}
}
let (len, counter) = stack.send(exchange, opcode, reliable, payload, now, random, &mut a, &mut b)?;
```

## What happens to an incoming datagram?

1. The session is looked up.
2. The message is decrypted and authenticated.
3. Only then do the replay window, the reliability state and the exchange table change.

The order is a security property. Anyone can send a datagram, so nothing may change before the
sender has proved that it holds the key. A session's address follows its peer only on an
authenticated message that is not a replay.

## How are duplicates handled?

They are acknowledged and not delivered (§4.12.2.2). A duplicate means that the acknowledgement was
lost. Without a new one the peer keeps sending; delivered twice, a command would run twice.

A retransmission is the same bytes with the same counter. The runtime keeps the last reliable
message of each exchange for that.

## Who may open an exchange?

Only a message with the initiator flag and a registered protocol id. An unexpected message that asks
for an acknowledgement gets one and leaves nothing behind. Everything else is dropped (§4.10.5.2).

The port is open to strangers, because commissioning starts there. An exchange that stays idle for
60 seconds is therefore reclaimed, and one peer's messages do not affect the state kept for another.

A protocol of your own has to be registered:

```rust,ignore
stack.register(Protocols::DEVICE.with(Protocols::BDX));
```

## How does a handshake start without a session?

PASE and CASE use the unsecured session, in which the initiator identifies itself with a random node
id (§4.13.2.1). `open_unsecured_to` creates the id's context and the exchange together. Use a new id
for each handshake, and call `close_unsecured` between two.

## Does retransmission run on every transport?

Only on UDP. TCP, BLE and PAF deliver reliably themselves, so an exchange on them never asks for an
acknowledgement (§4.12.4). `Peer` decides, not the caller.

## What does encryption not hide?

The size, time and direction of each datagram. That can be enough to tell a light from a lock
([arXiv 2602.01932](https://arxiv.org/abs/2602.01932)). Matter defines no padding. Where it matters,
give the devices a network of their own.

The message counter is visible too, unless you call `set_privacy(true)` (§4.9). Incoming messages
with privacy are always accepted.
