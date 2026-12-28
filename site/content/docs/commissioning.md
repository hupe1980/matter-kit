+++
title = "Commissioning"
description = "How a Matter device is commissioned: the passcode and PASE, attempt limits, device attestation, operational certificates, CASE, the fail-safe and multi-admin."
weight = 9

[extra]
seo_title = "Matter commissioning explained: PASE, attestation, CASE, fail-safe"
+++

`node::Runtime` and `node::Root` run the device's side of commissioning. This page describes what they
do and what a product has to provide. For the other side, see [Controllers](@/docs/controller.md).

```text
PASE                             a session from the passcode
  → ArmFailSafe                  a timer that undoes everything below
  → attestation                  is this a genuine product?
  → CSRRequest                   the device creates a key pair
  → AddTrustedRootCertificate    the fabric's root
  → AddNOC                       the device's certificate and its first administrator
  → network settings
CASE                             a session from the certificates
  → CommissioningComplete
```

## What does a product have to provide?

- **A passcode of its own**, with its own salt. The device stores a verifier, from which the
  passcode cannot be read. The specification allows 1 000 to 100 000 iterations; use more than the
  minimum.
- **A discriminator**, which helps a commissioner to pick the right device.
- **Attestation**: a certificate and key from manufacture, the intermediate certificate, and the
  Alliance's Certification Declaration.

```rust,ignore
let passcode = Passcode::new(passcode, 10_000, &rng)?;
let root = Root::new(&tables, &PRODUCT, attestation, &passcode, &diagnostics)?;
```

`commissioning::payload` creates the QR code's content and the manual pairing code.

## How is the passcode protected from guessing?

SPAKE2+ allows one guess per attempt, and §5.5 limits the attempts:

| Rule | Stops |
|---|---|
| One attempt at a time | Somebody taking over a pairing the owner has started |
| An attempt ends after 60 seconds | An abandoned attempt blocking the device |
| Commissioning mode ends after 20 failures | Trying all passcodes |
| A commissioned device needs an open window | Pairing again with the passcode on the label |

## What does attestation prove?

That the device holds the private key of its certificate, in this session, and that the Alliance has
certified the product. The signature covers a value from the session that is never sent, so a recorded
answer is useless elsewhere.

## What does the fail-safe do?

If the commissioner disappears, the timer runs out and the device removes the fabric, keys and
network settings of the attempt. Extending the timer does not extend the total time allowed
(§11.10.7.2).

`CommissioningComplete` ends it. It is accepted only over CASE and only from the new fabric.

## How is a device added to a second home?

An administrator opens a commissioning window with a new passcode, for up to 15 minutes. The second
controller then commissions the device in the same way, and both keep separate access. The window
closes when the time is up, when commissioning completes or when an administrator revokes it.
