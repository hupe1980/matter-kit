+++
title = "Controllers"
description = "Write a Matter controller in Rust: issue certificates, commission devices, verify attestation, watch subscriptions, serve OTA updates and share state between threads."
weight = 7

[extra]
seo_title = "Write a Matter controller or commissioner in Rust"
+++

matter-kit has the parts of a controller: a certificate authority, the commissioning sequence, and
the client side of the interaction model. They do no I/O, so you connect them to your sockets and
storage.
[`tests/commissioner.rs`](https://github.com/hupe1980/matter-kit/blob/main/tests/commissioner.rs) is
a complete run against a device.

| Part | Does |
|---|---|
| `ca::CertAuthority` | Issues root, intermediate and node certificates |
| `commissioning::commissioner::Commissioner` | Says what to send next while commissioning |
| `im::client` | Puts chunked answers together and watches subscriptions |
| `attestation` | Checks that a device is genuine |

## How do I create a fabric?

```rust,ignore
let ca = CertAuthority::new(root_key, 0xCAFE).for_fabric(fabric_id);
let root = ca.self_signed_root(&keys, &mut buf, Validity::years(now, 10))?;
```

Keep three things: the root key, the fabric id, and the **identity protection key**, 16 random
octets that every node of the fabric gets. Without that key you cannot reach your devices.

The key stays in the `KeyStore`, which can be a secure element.

## How do I commission a device?

```rust,ignore
let plan = Plan::new(identity, my_node_id, my_vendor_id, validity, fabric_ipk);
let mut commissioner = Commissioner::new(plan, &trust, challenge, attestation_nonce, csr_nonce);
loop {
    let step = match commissioner.stage() {
        Stage::AddTrustedRoot => commissioner.add_root(&ca, &keys)?,
        Stage::AddNoc => commissioner.add_noc(&ca, &keys, None)?,
        _ => commissioner.step()?,
    };
    match step {
        Step::Invoke { cluster, command, fields, .. } => {
            let response = send(cluster, command, fields).await?;
            commissioner.on_response(response.as_deref())?;
        }
        Step::Read { cluster, attributes, .. } => {
            let (vendor, product) = read(cluster, attributes).await?;
            commissioner.on_product(vendor, product)?;
        }
        Step::AttestationFailed(reason) => {
            if !ask_the_user(reason) { break }   // the fail-safe undoes the rest
            commissioner.accept_unattested()?;
        }
        Step::Operational { node_id } => {
            /* send network credentials, find the node, open CASE */
            commissioner.on_operational()?;
        }
        Step::Done => break,
    }
}
```

## Which devices are trusted?

You decide with a `TrustStore`. `TrustAnchors` is one made of slices:

```rust,ignore
let trust = TrustAnchors {
    paas: &[paa_der],                                          // accepted roots
    declaration_signers: &[(signer_key_id, signer_public_key)], // who may certify
    development: false,
};
```

A device that fails stops at `Step::AttestationFailed`, before it gets a certificate. The crate does
not download roots or revocation lists from the Distributed Compliance Ledger. To refuse revoked
devices, implement `TrustStore::is_revoked` with a list of your own.

For development devices, trust their own root and
`attestation::factory::EXAMPLE_DECLARATION_SIGNER`, and set `development`.

## How do I create development certificates?

`attestation::factory::DevelopmentAttestation` makes the chain and the Certification Declaration in
one call. It accepts only the test vendor ids `0xFFF1` to `0xFFF4`.

## How do I know that a subscription is alive?

```rust,ignore
let mut held = Subscription::new(&response, now);
held.heard(&report, now);          // for every report, empty ones too
if held.is_expired(now) { /* subscribe again */ }
```

The device chooses the interval, so `Subscription` uses the one in its answer. It allows some extra
time for retransmissions.

## How do I update firmware?

`clusters::ota_provider` answers a device's question for a new image with a link and a time.
[BDX](@/docs/large-data.md) carries the image. Use the delay in the answer to keep many devices from
downloading at once.

## Threads

State is held in `sync::Shared`. By default that is a `RefCell`; with the `sync-mutex` feature it is an
`RwLock`, so that it can be shared between threads.

Never hold a borrow across an `await`.

## Sharing devices with another ecosystem

`clusters::commissioner_control` serves Fabric Synchronization (§11.26): another controller asks for
approval, the user decides, and the device is commissioned into both fabrics.
