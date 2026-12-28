//! A Matter 1.6.1 stack for smart-home devices, bridges and controllers: `no_std`, no heap, and no
//! async runtime of its own.
//!
//! [Matter](https://csa-iot.org/all-solutions/matter/) is the smart-home standard of the
//! Connectivity Standards Alliance. The
//! [guides](https://hupe1980.github.io/matter-kit) explain it and show how to build a device; the
//! [status page](https://hupe1980.github.io/matter-kit/docs/status/) says what is supported.
//!
//! # Where to start
//!
//! | To | See |
//! |---|---|
//! | Run a device | [`node::Runtime`] and [`node::Root`], with `examples/light.rs` |
//! | Choose and check clusters | [`clusters`] |
//! | Commission a device | [`commissioning::commissioner`], [`ca`] |
//! | Find energy devices in a node | [`energy`] |
//! | Test without a network or a clock | [`platform::sim`] |
//!
//! # Three rules of the whole crate
//!
//! **Table sizes are checked against the specification.** Every table is a fixed-size array whose
//! length is its own const parameter. One too small for what [`Config`] promises each fabric does
//! not compile.
//!
//! ```compile_fail
//! use matter_kit::{Config, DefaultConfig, acl::Acl};
//!
//! // Core §2.11.1.1 wants four access-control entries for each of five fabrics.
//! let too_small: Acl<DefaultConfig, 4, 4, 3> = Acl::new();
//! ```
//!
//! ```
//! use matter_kit::{Capacity, Config, DefaultConfig, acl::Acl};
//!
//! // The defaults are the specification's minimum.
//! let acl: Acl<DefaultConfig> = Acl::new();
//! assert_eq!(<Acl<DefaultConfig> as Capacity>::PER_FABRIC, DefaultConfig::ACL_ENTRIES_PER_FABRIC);
//! ```
//!
//! **The platform is yours.** The crate is `async` over [`core::future`] and reaches the outside
//! through the traits in [`platform`]. Protocol layers take the time as an argument.
//!
//! **Nothing panics on network input.** Parsers return [`Error`]. A full table is a value
//! ([`ErrorCode::NoSpace`], [`ErrorCode::Busy`]) that becomes an answer on the wire.
//!
//! # Example: PASE
//!
//! A passcode becomes three shared keys without crossing the wire. The salt and the iteration count
//! are test values. A product draws its own salt for each device and uses more than the minimum of
//! 1 000 iterations (§3.9).
//!
//! ```
//! # #[cfg(feature = "rustcrypto")]
//! # fn demo() -> Result<(), matter_kit::Error> {
//! use matter_kit::crypto::Spake2pVerifierData;
//! use matter_kit::msg::SessionId;
//! use matter_kit::sc::{PaseInitiator, PaseResponder, PbkdfParameters, ResponderConfig};
//!
//! // What a factory burns into the device. The passcode itself is never stored.
//! let parameters = PbkdfParameters::new(1_000, b"SPAKE2P Key Salt")?;
//! let verifier =
//!     Spake2pVerifierData::from_passcode(20_202_021, &parameters.salt, parameters.iterations)?;
//!
//! let mut device = PaseResponder::new(
//!     ResponderConfig { verifier, parameters: parameters.clone(), session_params: None },
//!     SessionId(1),
//! );
//! let mut commissioner =
//!     PaseInitiator::new(20_202_021, SessionId(2), Some(parameters), None);
//!
//! let (mut a, mut b) = ([0u8; 512], [0u8; 512]);
//! let n = commissioner.start(&[0x11; 32], &mut a)?;
//! let n = device.on_pbkdf_param_request(&a[..n], &[0x22; 32], &mut b)?;
//! let n = commissioner.on_pbkdf_param_response(&b[..n], &[0x33; 32], &mut a)?;
//! let n = device.on_pake1(&a[..n], &[0x44; 32], &mut b)?;
//! let n = commissioner.on_pake2(&b[..n], &mut a)?;
//! let (n, device_keys) = device.on_pake3(&a[..n], &mut b)?;
//! let commissioner_keys = commissioner.on_pake_finished(&b[..n])?;
//!
//! // Both ends now hold the same three keys.
//! assert_eq!(commissioner_keys.i2r, device_keys.i2r);
//! # Ok(())
//! # }
//! # fn main() {
//! #     #[cfg(feature = "rustcrypto")]
//! #     demo().expect("the exchange completes");
//! # }
//! ```
//!
//! # Matching on an event
//!
//! Enums that report events are `#[non_exhaustive]`, so a new variant does not break a `match`.
//! Enums the specification closes are not.
//!
//! ---
//!
//! Matter® is a registered trademark of the Connectivity Standards Alliance. This project
//! is not affiliated with or endorsed by the Alliance, and nothing here is a certified
//! implementation.

#![cfg_attr(not(feature = "std"), no_std)]
#![cfg_attr(docsrs, feature(doc_cfg))]
// The crate-wide `deny` list in `Cargo.toml` is aimed at code that faces the network.
// Test code faces a test: `unwrap` there is a legible assertion, and writing
// `let Some(x) = .. else { panic!() }` around every fixture buys nothing and hides the
// intent. The denials stay in force for everything that ships.
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects,
        clippy::cast_possible_truncation,
        clippy::cast_possible_wrap,
        clippy::cast_sign_loss,
    )
)]

#[cfg(feature = "alloc")]
extern crate alloc;

mod bytes;

pub mod acl;
#[cfg(feature = "rustcrypto")]
pub mod attestation;
pub mod bdx;
/// The fabric's certificate authority needs [`cert`] and [`crypto`]'s signing.
#[cfg(feature = "rustcrypto")]
#[cfg_attr(docsrs, doc(cfg(feature = "rustcrypto")))]
pub mod ca;
#[cfg(feature = "rustcrypto")]
pub mod cert;
pub mod clusters;
pub mod commissioning;
pub mod config;
pub mod crypto;
#[cfg(feature = "rustcrypto")]
pub mod der;
pub mod discovery;
pub mod dm;
pub mod energy;
pub mod error;
pub mod exchange;
#[cfg(feature = "rustcrypto")]
pub mod fabric;
#[cfg(feature = "rustcrypto")]
#[cfg_attr(docsrs, doc(cfg(feature = "rustcrypto")))]
pub mod group;
#[cfg(feature = "rustcrypto")]
#[cfg_attr(docsrs, doc(cfg(feature = "rustcrypto")))]
pub mod icd;
pub mod im;
#[cfg(feature = "rustcrypto")]
#[cfg_attr(docsrs, doc(cfg(feature = "rustcrypto")))]
pub mod jf;
#[cfg(feature = "rustcrypto")]
#[cfg_attr(docsrs, doc(cfg(feature = "rustcrypto")))]
pub mod messaging;
pub mod msg;
#[cfg(feature = "rustcrypto")]
#[cfg_attr(docsrs, doc(cfg(feature = "rustcrypto")))]
pub mod node;
// `log` is only reached through `node`, which needs `rustcrypto`. Naming it here keeps a build
// with `log` and without `rustcrypto` from reporting an unused dependency.
#[cfg(all(feature = "log", not(feature = "rustcrypto")))]
use log as _;
pub mod platform;
pub mod sc;
#[cfg(feature = "rustcrypto")]
pub mod session;
pub mod sync;
pub mod tlv;
pub mod transport;

pub use config::{Capacity, Config, DefaultConfig, SubscriptionCapacity};
pub use error::{Error, ErrorCode, Result};

/// The Matter specification version this crate implements, in the encoding of the Basic
/// Information cluster's `SpecificationVersion` attribute (Core §11.1.5.22).
///
/// The four component bytes are major, minor, dot and reserved: `0x01_06_01_00` is 1.6.1.
/// §11.1.5.22: "Comparison of SpecificationVersion SHALL always include the total value over 32
/// bits, without masking reserved parts", so it is one constant, not four.
pub const SPECIFICATION_VERSION: u32 = 0x0106_0100;

/// The Data Model revision this crate implements — §7.1.1's revision 21, "Added Revision
/// conformance".
///
/// §11.1.5.1 requires a node to report "the revision number of the Data Model against which
/// the Node is certified", and "one of the valid values listed in Section 7.1.1". The table
/// grew by one between releases and the split is easy to miss: 1.5.1 ends at
/// `20 — Removed P quality and added Revision conformance`, and 1.6 divides that single row
/// into `20 — Removed P quality` and `21 — Added Revision conformance`. A 1.6 node reports
/// 21; carrying 20 forward advertises a 1.5.1 data model.
///
/// It lives here rather than in the Basic Information cluster because it is also
/// `DATA_MODEL_REVISION` in the `session-parameter-struct` of §4.13.1, which is exchanged
/// long before any cluster is readable. `clusters::basic_information` re-exports it.
pub const DATA_MODEL_REVISION: u16 = 21;

/// The IANA-assigned UDP port for Matter (Core §2.5.6.3).
pub const PORT: u16 = 5540;

/// The README's `rust` blocks, compiled as doctests.
///
/// Under `cfg(doctest)` only, so the README is not pulled into the crate's own
/// documentation — this exists so a landing-page example cannot quietly stop compiling.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct Readme;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn specification_version_is_1_6_1() {
        assert_eq!(SPECIFICATION_VERSION.to_be_bytes(), [1, 6, 1, 0]);
    }

    /// The three revisions a peer reads out of `session-parameter-struct` (§4.13.1) move
    /// independently of each other and of the crate version, and each is a number taken from
    /// a table in a PDF. Asserting them here is what makes a spec uplift that forgets one
    /// fail loudly: 1.6 split §7.1.1's last row and `DATA_MODEL_REVISION` silently stayed at
    /// its 1.5.1 value until this test existed.
    #[test]
    fn the_revision_constants_are_the_1_6_values() {
        // Core §7.1.1, last row: "21 — Added Revision conformance".
        assert_eq!(DATA_MODEL_REVISION, 21);
        // Core §8.1.1, last row: "13 — Added WildcardFilterConfigurationVersion (Matter 1.3)".
        assert_eq!(crate::im::INTERACTION_MODEL_REVISION, 13);
        // Core §11.1.5.22, as four component bytes.
        assert_eq!(SPECIFICATION_VERSION, 0x0106_0100);
    }
}
