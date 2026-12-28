+++
title = "Groups"
description = "Matter Groupcast in Rust: control many lights with one multicast message, manage group keys, protect against replay and give groups access."
weight = 12

[extra]
seo_title = "Matter Groupcast: group messages, keys and replay protection"
+++

A group message is one IPv6 multicast datagram that reaches every member at once: a switch turns off
twenty lights with one message. It is encrypted with a key the members share. Nobody answers it, so
the sender does not learn who received it.

## How do I make a device a group member?

```rust,ignore
let groupcast = Groupcast::new(&tables.group_keys, FEATURE_LISTENER);
let root = root.with_groups(&memberships).with_groupcast(&groupcast)?;
```

The runtime then joins the multicast addresses and passes group commands to the member endpoints. An
administrator adds the device to a group with one of two clusters:

| Cluster | How |
|---|---|
| Groupcast (§11.27) | `JoinGroup` carries group, endpoints and key in one command |
| Groups, with Group Key Management (§11.2) | Keys, key map and membership are set separately |

Since Matter 1.6.1 a node with Groups must also serve Groupcast. `clusters::validate_node` checks it.

**Save the `GroupKeys` table whenever it changes.** It also holds each fabric's identity protection
key. Without that key no administrator can connect any more.

## How do I send to a group?

```rust,ignore
let key = keys.sending_key(fabric, compressed_fabric, group, utc)?;
let n = sender.send(&key, group, &header, payload, false, &mut scratch, &mut out)?;
```

Send the result to `FF05::FA` on port 5540, or to `group::multicast_address(fabric, group)` for a
group with an address of its own. The command acts only where the group has access; see
[Access control](@/docs/access-control.md#how-do-groups-get-access).

## How does a receiver find the key?

The message has a 16-bit hint, and two keys can have the same one. The receiver tries every key that
matches until one authenticates (§4.17.3.6). A key only opens messages for the groups it is mapped to.

## How are replays stopped?

A receiver keeps the last counter of each sender. How it treats a sender it does not know depends on
the key's policy:

| Policy | First message after a restart |
|---|---|
| Trust-first | Accepted. Fast, but could be a replay. |
| Cache-and-sync | Held until the sender has confirmed its counter |

The table never forgets a sender while the node runs. When it is full, messages from new senders are
dropped (§4.16.1).

An administrator can write a group key but never read one back.
