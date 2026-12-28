+++
title = "The data model"
description = "How a Matter node serves reads, writes, invokes, subscriptions, events, timed requests, chunked reports and atomic writes, and what your cluster code has to do."
weight = 4

[extra]
seo_title = "Matter interaction model: reads, writes, invokes, subscriptions"
+++

`node::Runtime` serves the interaction model for you. This page says what it does with a request, and
what is left to a cluster you write yourself.

## What does a cluster implement?

`ClusterHandler`. Only `read` is required: `write` and `invoke` refuse by default.

| Method | Called when |
|---|---|
| `read` | An attribute's value is needed. Global attributes such as `FeatureMap` and `AttributeList` come from the descriptor and never reach the cluster. |
| `write` | A client writes. `WriteOp` says whether to replace a list or append to it. |
| `invoke` | A client sends a command. |
| `turn`, `next_turn` | Time has passed. The cluster acts, and reports its events and changes. |
| `on_lifecycle` | Something happened to the node: a fabric was removed, the fail-safe ran out, commissioning completed. |
| `holds_claim` | A client writes an attribute with the Atomic quality. |

A command whose answer takes time, such as a Wi-Fi scan, calls `ctx.defer()` and is asked again
later. Other clients are served meanwhile.

**Forget a removed fabric.** Fabric indices are reused. Data that outlives its fabric would belong to
whoever joins next, so handle `Lifecycle::FabricRemoved` in every cluster that stores data per
fabric. The clusters in this crate do.

## Why does a client get no error for a wildcard path?

§8.4.3.2 treats the two kinds of path differently:

| The path | If it cannot be served |
|---|---|
| Names one attribute | The client gets a status, such as `UNSUPPORTED_ENDPOINT` |
| Is a wildcard | That attribute is left out |

Reporting refusals for a wildcard would tell a client without rights which clusters exist. For the
same reason a concrete path is checked for access before it is checked for existence.

## What is checked on a write or a command?

- **Access**, against the [access control list](@/docs/access-control.md).
- **Timed.** An element with the `T` quality needs a Timed Request first (§8.7.4).
- **Fabric.** A fabric-scoped element needs an accessing fabric.
- **DataVersion**, on a write that carries one: an outdated version is refused.
- **Transport.** A command with the Large Message quality needs TCP (§7.7.5).
- **Count.** More commands than `MaxPathsPerInvoke` are refused before the first one runs.

## Writing a list says how, not just what

A client can replace a list or append to it (§10.6.4.3.1). The path says which, and the bytes may be
the same, so the cluster is told:

```rust,ignore
fn write(&self, at: &Resolved<'_>, data: &[u8], op: WriteOp, ctx: &InteractionContext<'_>)
    -> Result<(), Status>
{
    match op {
        WriteOp::Replace => self.list.replace(data),
        WriteOp::Append  => self.list.push(data),
    }
}
```

A cluster that ignores `op` keeps only the last item of a list sent one by one, and answers
`SUCCESS` to all of them. Controllers write the access control list that way.

## How do subscriptions behave?

- **Intervals.** The client asks for a floor and a ceiling. The device chooses the maximum interval,
  which may be longer than the ceiling (§8.5.3.2). Sleepy devices need that.
- **Changes** are reported no sooner than the floor. Without a change, an empty report goes out at
  the maximum interval.
- **Lost reports** are sent again with current values. A subscription that cannot be served ends.
- **Every fabric gets its share**: at least three subscriptions (§2.11.2.2), set by
  `Config::SUBSCRIPTIONS_PER_FABRIC`. A fabric over its share gets `RESOURCE_EXHAUSTED` although the
  table still has room for others.
- **Access is checked on every report**, so a revoked right ends the flow of data at once.

If your application changes an attribute outside a cluster's `turn`, tell the runtime:

```rust,ignore
versions.touch(endpoint, cluster);
```

This raises the cluster's data version (§7.10.3), and subscribers get the change.

## How are events kept?

In one ring per priority: Critical, Info and Debug. A flood of Debug events cannot push out a
Critical one (§7.14.2). Within a ring the newest record replaces the oldest.

An event path marked urgent triggers a report. Others go out with the next one.

Event numbers must not repeat after a restart, so the store reserves them in blocks. Save the reserved
limit whenever it moves.

## What if an answer does not fit in one message?

A report is split into messages of at most 1280 octets. The client acknowledges each before the next
is sent (§10.2.3). A long list is split into items. A single value too large for a message gets
`RESOURCE_EXHAUSTED`, and the rest of the read goes on.

On the client side, `ReportAssembler` puts the parts together:

```rust,ignore
let mut assembler = ReportAssembler::<8192>::new();
while !assembler.push(&ReportData::decode(receive()?)?)? {
    send(status_response()?);          // the server waits for this
}
for item in assembler.attributes() { /* the whole answer */ }
```

Size the buffer for what you asked for. An answer that does not fit is an error, never a partial
result.

## Timed requests

A Timed Request announces that a command follows within a number of milliseconds. It protects
actions like unlocking a door from being replayed later.

The time runs from the server's status response. The next request on the exchange uses the window up,
even if it is refused. A late request gets `TIMEOUT`, and one whose flag does not match gets
`TIMED_REQUEST_MISMATCH`.

## Atomic writes

Some attributes only make sense together, such as a thermostat's heating and cooling setpoints. A
client claims them with `AtomicRequest(BeginWrite)`, writes, and commits (§7.15).

`im::atomic` keeps the claim and its timeout. The cluster keeps the pending values, because only it
can check them against each other. Outside a claim, a write to such an attribute gets
`INVALID_IN_STATE`.
