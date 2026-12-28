+++
title = "Access control"
description = "How Matter access control lists work: entries, privileges, wildcards, CASE Authenticated Tags, the first administrator and group access, with matter-kit in Rust."
weight = 8

[extra]
seo_title = "Matter access control lists (ACL) explained"
+++

Every request to a commissioned node is checked against its access control list (ACL). `matter_kit::acl`
follows the specification's algorithm step by step (§6.6.6), and `node::Root` wires it up.

## What is in an entry?

```rust,ignore
Entry::case(fabric, Privilege::Operate)
    .with_subject(NodeId(0x1234))?     // who
    .with_target(Target::endpoint(1))?; // what
```

| Field | Meaning |
|---|---|
| Fabric | The fabric the entry belongs to. It is never visible to or changed by another one. |
| Privilege | View, Proxy View, Operate, Manage or Administer |
| Mode | CASE for nodes, Group for groups |
| Subjects | Node ids, CASE Authenticated Tags or group ids |
| Targets | Endpoints, clusters, device types |

**An empty subject or target list matches everything.** An entry with Administer and two empty lists
gives every node of the fabric full control.

Entries that could never match, such as one for node id 0, are refused.

## Who can control a new device?

The commissioner, through its PASE session. That right is part of the algorithm and ends with the
session (§6.6.6.2).

`AddNOC` names the first administrator, and the runtime adds the entry for it before it answers
(§11.18.6.8). Without that entry nobody could reach the device once PASE closes.

## What are CASE Authenticated Tags?

A CAT is a group identifier with a version, carried in a node's certificate. An entry that names a
CAT admits every node whose certificate has that CAT in the same **or a higher** version.

To remove a node from the group, raise the version in the entry and issue new certificates to the
others.

## How do groups get access?

- An entry with mode Group names the group id.
- A Groupcast membership joined with `UseAuxiliaryACL` gives the group Operate on its endpoints
  without an entry (§11.27.10). Leaving the group withdraws it at once.
  `Root::with_groupcast` turns this on.

## When does a change take effect?

Immediately (§6.6.4), including for running subscriptions, whose access is checked on every report.

One write action is judged as a whole: replacing the list first clears it, and the writer must still
be allowed to send the new entries. A refused write leaves the list as it was.

**Do not lock yourself out.** Add a new administrator entry before you remove the old one (§9.10.6.2).

## Who can see the list?

Administrators of the fabric, and only their own entries. Each change is recorded as an
`AccessControlEntryChanged` event with the node that made it.

## Not supported

The Managed Device feature's access restriction list (§6.6.2.8) and the `Extension` attribute.
