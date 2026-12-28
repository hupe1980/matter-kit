+++
title = "Large data"
description = "Firmware updates, logs and certificates in Matter: the TCP transport, the Bulk Data Exchange protocol (BDX), the OTA Requestor and TLS certificate clusters."
weight = 13

[extra]
seo_title = "Matter OTA updates, BDX and TCP in Rust"
+++

A Matter message over UDP has at most 1280 octets. Firmware images, diagnostic logs and certificates
need more: BDX moves files block by block, and TCP carries larger messages.

## How do I receive a firmware update?

Serve `clusters::ota_requestor` on the device. It keeps the providers an administrator set, the state
of the update and its events. Your application does this:

1. Ask the provider with `QueryImage`.
2. Fetch the image with BDX and write it to flash.
3. Report progress with `OtaRequestor::transition`.
4. Verify the image, ask with `ApplyUpdateRequest`, and restart.

An `AnnounceOTAProvider` command is only a hint to ask sooner. It never changes the configured
providers (§11.20.7.5).

The provider's side is `clusters::ota_provider`.

## How does a BDX transfer work?

One side proposes, the other answers with what it will do, and blocks follow, each acknowledged:

```rust
use matter_kit::bdx::{Direction, Init, Limits, Parameters, Receiver, Sender, negotiate};

let mut proposal = Init::new(b"firmware.ota", 1024);
proposal.definite_length = Some(image.len() as u64);

let agreed = negotiate(Direction::Download, &proposal, &Limits {
    available: Some(image.len() as u64),
    ..Limits::default()
})?;
let accept = agreed.receive_accept(&[]);

let mut provider = Sender::new(agreed);
let mut requestor = Receiver::new(Parameters::from_receive_accept(&proposal, &accept)?);
```

`Sender` and `Receiver` check the order of the blocks, their size and the promised total length. On an
error, send what `bdx::report` returns and end the transfer.

The side that drives sets the pace. A device on batteries drives as the receiver and asks for a block
when it is awake.

## How do I use TCP?

TCP is a stream, so each message has a length in front (§4.5). `Framer` splits the stream:

```rust
use matter_kit::transport::tcp::{self, Framed, Framer};

let mut framer = Framer::<{ tcp::DEFAULT_MAX_MESSAGE }>::new();
let mut rest = bytes_from_socket;
while !rest.is_empty() {
    let taken = framer.push(rest)?;
    rest = &rest[taken..];
    while let Framed::Message(message) = framer.poll()? {
        stack.receive(message, peer, now)?;
    }
}
```

If a message is larger than the framer can hold, send `tcp::too_large` and close the connection: the
start of the next message can no longer be found.

## Which commands need TCP?

Those with the Large Message quality, such as all commands of the TLS clusters. Over UDP they get
`INVALID_TRANSPORT_TYPE`.

## The TLS clusters

Devices that connect to servers outside the fabric, such as cameras, get their certificates and
endpoints from an administrator (Core chapter 14):

- **TLS Certificate Management** holds root certificates and client certificates.
- **TLS Client Management** holds host names, ports and which certificates to use.

Both are views of one `TlsTables`, so a certificate in use cannot be removed. The crate keeps the
index. `TlsCertificateHooks` stores the certificates, which are up to 3000 octets each.
