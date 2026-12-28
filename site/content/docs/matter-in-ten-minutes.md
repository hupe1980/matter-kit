+++
title = "Matter in ten minutes"
description = "What Matter is and how it works: nodes, endpoints, clusters, fabrics, commissioning with PASE and CASE, subscriptions and discovery."
weight = 1

[extra]
seo_title = "How Matter works: nodes, clusters, fabrics, commissioning"
+++

Matter is an application protocol for smart-home devices, published by the Connectivity Standards
Alliance. It lets a device from one vendor work with controllers from others, such as Apple Home,
Google Home, Alexa, SmartThings and Home Assistant.

Matter runs over IPv6 on Wi-Fi, Ethernet and Thread. Bluetooth LE is only used to bring a new device
onto the network.

## What is a node, an endpoint and a cluster?

```text
Node                                 one device
├── Endpoint 0                       the device itself: vendor, network, credentials
└── Endpoint 1                       a light
    ├── Cluster 0x0006  On/Off       attribute OnOff; commands On, Off, Toggle
    └── Cluster 0x0008  Level        attribute CurrentLevel; command MoveToLevel
```

- A **node** is one device on the network.
- An **endpoint** is one thing a user would recognise. A two-gang switch has two.
- A **cluster** is a set of attributes, commands and events for one function.
- A **device type**, such as Dimmable Light, is the set of clusters an endpoint must have. It tells
  a controller what to expect.

## What is a fabric?

A fabric is a set of nodes that trust the same root certificate. Adding a device to a home means
joining it to that home's fabric.

A node can belong to several fabrics, so Apple Home and Google Home can control the same light. In
each fabric the node has its own identity, certificate and access control list, and one fabric
cannot see the settings of another.

## How is a device commissioned?

1. **Discovery.** The device announces itself over Bluetooth LE, or over DNS-SD if it is already on
   the network.
2. **PASE.** Both sides prove that they know the passcode from the device's label, without sending
   it. The result is an encrypted session.
3. **Attestation.** The device shows a certificate from its manufacturer and a declaration signed by
   the Alliance.
4. **Credentials.** The device creates a key pair. The commissioner issues a certificate for it and
   installs the fabric's root.
5. **CASE.** Both sides open a new session with those certificates, and the commissioner sends
   `CommissioningComplete`.

A timer called the **fail-safe** covers these steps. If it runs out, the device undoes everything
the attempt changed.

## How does a controller talk to a device?

It can **read** and **write** attributes, **invoke** commands, and **subscribe**. With a
subscription the device reports each change, and sends an empty report when nothing changed for the
agreed time, so the controller knows it is still there.

A path can be a wildcard. Reading every attribute of every cluster is how a controller learns what a
new device is.

## How is a device found again?

A commissioned device announces each fabric it belongs to over DNS-SD, with a name made of the
fabric and its node id.

Next: [Getting started](@/docs/getting-started.md).
