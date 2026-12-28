# Security

## Report a vulnerability

Use GitHub's private reporting:
[**Report a vulnerability**](https://github.com/hupe1980/matter-kit/security/advisories/new). Please do
not open a public issue.

Include the version, the Cargo features, what triggers the problem and its impact.

| | |
|---|---|
| Acknowledgement | within 3 working days |
| First assessment | within 10 working days |
| Fix, or a plan with a date | within 90 days, sooner if it can be triggered remotely without a session |
| Disclosure | with the fix, and with credit unless you decline |

One person maintains matter-kit, so these are targets. If you hear nothing for three working days, open
a public issue that says only that you are waiting for an answer.

**In scope:** anything a network peer can reach, stored state read back from flash, any panic in the
library, and any message accepted or refused against the specification.

**Out of scope:** `examples/`, `footprint/` and `interop/`; missing features; and the platform below,
such as radios, secure boot and the source of entropy.

## Supported versions

The latest minor version gets security fixes. Older ones do not.

## Guarantees

| Guarantee | Enforced by |
|---|---|
| No unsafe code in this crate | `unsafe_code = "forbid"` |
| No panic on network input | Clippy denies `unwrap`, `expect`, `panic`, indexing and unchecked arithmetic; <!-- stats:fuzz-targets -->29<!-- /stats --> fuzz targets |
| A full table is an error on the wire, not a crash | Fixed-size tables |
| Private keys can stay in a secure element | `KeyStore` signs by handle and never returns a private key |
| Keys are wiped after use, and secrets compared in constant time | `zeroize`, `subtle` |
| A removed fabric leaves nothing behind | `node::Runtime` and every cluster; `tests/node_runtime.rs` |
| Few dependencies | <!-- stats:deps-no-std -->12<!-- /stats --> crates in the smallest build, <!-- stats:deps-rustcrypto -->48<!-- /stats --> with cryptography; `cargo-deny` checks licences and advisories |
| No code runs at build time | No `build.rs` in this crate; generated code is committed and compared in CI |

## Limits

- **Revocation is yours to supply.** The crate does not read the Distributed Compliance Ledger. Until
  you implement `attestation::TrustStore::is_revoked`, a commissioner accepts revoked certificates.
- **Certificate dates are checked only when the node knows the time.** Call `Runtime::set_utc`.
- **Side channels are not measured.** The parts are constant-time; the whole has not been tested on
  hardware against an attacker with a probe.
- **Traffic analysis is possible.** Matter hides neither the size nor the timing of messages.
- **The commissioner has only been tested against matter-kit devices.**

## Verify a release

Releases are published from a tagged GitHub Actions run through crates.io Trusted Publishing, after all
checks have passed. Each GitHub release has a CycloneDX SBOM.
