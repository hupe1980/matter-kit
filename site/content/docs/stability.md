+++
title = "Stability"
description = "matter-kit's compatibility policy: semantic versioning before 1.0, the minimum supported Rust version, and which parts are not covered."
weight = 90

[extra]
seo_title = "Versioning, MSRV and compatibility policy"
+++

## Which updates can break my build?

Only a new minor version. Before 1.0, `0.y` is Cargo's unit of compatibility: a breaking change
raises `y`, and `version = "0.6"` never picks one up by itself. `cargo-semver-checks` compares each
change with the released version in CI.

A breaking change is not always preceded by a deprecation.
[CHANGELOG.md](https://github.com/hupe1980/matter-kit/blob/main/CHANGELOG.md) lists every one, marked
**Breaking**.

## Which traits do I implement?

| Trait | For |
|---|---|
| `Config` | What the node promises each fabric |
| `platform::{Timer, Clock, Rng, Udp, KvStore}` | Your platform |
| `crypto::KeyStore` | Where private keys are kept |
| Hooks traits such as `OnOffHooks`, and `ClusterHandler` | What your product does |

New methods and constants get defaults wherever a default makes sense.

## What is not covered?

- **Wire behaviour** follows the specification. A deviation is a bug and is fixed in the next release.
- **`provisional`** follows elements the Alliance may still change, and can break in a patch release.
- **`examples/`, `interop/`, `fuzz/`, `footprint/` and `xtask/`** are repository tooling.

## Rust version

The minimum is **1.88**, checked in CI. Raising it raises the minor version.

## Security fixes

They go into the latest minor version only. See
[SECURITY.md](https://github.com/hupe1980/matter-kit/blob/main/SECURITY.md).
