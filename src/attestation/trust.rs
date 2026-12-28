//! What a commissioner trusts, and the whole of §6.2.3.1 checked against it.
//!
//! The certificates and the Certification Declaration all come from the device. What makes them
//! evidence is on the commissioner's side: the PAA certificates it accepts, the keys the
//! Connectivity Standards Alliance signs declarations with, and which certificates have been
//! revoked since. A [`TrustStore`] is those three; [`TrustAnchors`] is one made of slices.

use crate::attestation::cd::{CertificationType, KEY_ID_LEN, SignedData};
use crate::attestation::chain::{DacChain, check_declaration_against_chain, verify_dac_chain};
use crate::attestation::x509::X509Certificate;
use crate::crypto::PublicKey;
use crate::msg::VendorId;

/// The Subject Key Identifier a certificate or a declaration names a key by.
pub type KeyId = [u8; KEY_ID_LEN];

/// What a commissioner trusts when it decides whether a device is genuine.
pub trait TrustStore {
    /// The trusted PAA certificate with this Subject Key Identifier, in DER.
    fn paa(&self, key_id: &KeyId) -> Option<&[u8]>;

    /// The key the Alliance signs declarations with under this identifier.
    fn declaration_signer(&self, key_id: &KeyId) -> Option<PublicKey>;

    /// Whether a DAC or a PAI has been revoked (§6.2.4).
    ///
    /// The answer comes from revocation sets the commissioner fetched. The default knows of
    /// none.
    fn is_revoked(&self, certificate: &X509Certificate<'_>) -> bool {
        let _ = certificate;
        false
    }

    /// Whether a declaration of this kind counts. A development one does not by default.
    fn accepts(&self, kind: CertificationType) -> bool {
        matches!(
            kind,
            CertificationType::Provisional | CertificationType::Official
        )
    }
}

/// A [`TrustStore`] over certificates and keys that are already in memory.
#[derive(Debug, Clone, Copy)]
pub struct TrustAnchors<'a> {
    /// The PAA certificates to trust, in DER.
    pub paas: &'a [&'a [u8]],
    /// The keys declarations may be signed with, each with its Subject Key Identifier.
    pub declaration_signers: &'a [(KeyId, PublicKey)],
    /// Whether a declaration "used for development and test purposes" is good enough.
    pub development: bool,
}

impl TrustStore for TrustAnchors<'_> {
    fn paa(&self, key_id: &KeyId) -> Option<&[u8]> {
        self.paas.iter().copied().find(|der| {
            X509Certificate::parse(der).is_ok_and(|paa| paa.subject_key_id == Some(*key_id))
        })
    }

    fn declaration_signer(&self, key_id: &KeyId) -> Option<PublicKey> {
        self.declaration_signers
            .iter()
            .find(|(id, _)| id == key_id)
            .map(|(_, key)| *key)
    }

    fn accepts(&self, kind: CertificationType) -> bool {
        match kind {
            CertificationType::DevelopmentAndTest => self.development,
            CertificationType::Provisional | CertificationType::Official => true,
            CertificationType::Reserved(_) => false,
        }
    }
}

/// Why a device is not attested.
///
/// Separate reasons, because §5.5 wants the warning a person sees "adapted to the reason of the
/// failure".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum AttestationFailure {
    /// The certificates do not parse, or do not form a chain of three.
    Certificates,
    /// The chain ends in a PAA the commissioner does not trust.
    UntrustedRoot,
    /// The DAC or the PAI has been revoked.
    Revoked,
    /// The device did not prove it holds the DAC's key in this session.
    Signature,
    /// The signed answer is to somebody else's question.
    Nonce,
    /// The Certification Declaration does not parse, or no trusted key signed it.
    Declaration,
    /// The declaration is genuine but for another product.
    OtherProduct,
    /// The declaration is of a kind the commissioner does not accept, such as a development one.
    NotCertified(CertificationType),
}

/// Checks a device's certificates and declaration against `trust` (§6.2.3.1).
///
/// `reported` is the `VendorID` and `ProductID` of its Basic Information cluster. The signature
/// and the nonce of the attestation response are the caller's to check first: without them this
/// says the documents are genuine, not that the device is theirs.
pub fn verify_device<T: TrustStore + ?Sized>(
    trust: &T,
    dac_der: &[u8],
    pai_der: &[u8],
    declaration: &[u8],
    reported: (VendorId, u16),
) -> Result<DacChain, AttestationFailure> {
    use AttestationFailure as Failure;

    let dac = X509Certificate::parse(dac_der).map_err(|_| Failure::Certificates)?;
    let pai = X509Certificate::parse(pai_der).map_err(|_| Failure::Certificates)?;
    let root = pai.authority_key_id.ok_or(Failure::Certificates)?;
    let paa_der = trust.paa(&root).ok_or(Failure::UntrustedRoot)?;
    let paa = X509Certificate::parse(paa_der).map_err(|_| Failure::UntrustedRoot)?;
    let chain = verify_dac_chain(&dac, &pai, &paa).map_err(|_| Failure::Certificates)?;
    if trust.is_revoked(&dac) || trust.is_revoked(&pai) {
        return Err(Failure::Revoked);
    }

    let signed = SignedData::parse(declaration).map_err(|_| Failure::Declaration)?;
    let signer = trust
        .declaration_signer(&signed.signer_key_id)
        .ok_or(Failure::Declaration)?;
    if !signed.verify(&signer).unwrap_or(false) {
        return Err(Failure::Declaration);
    }
    let elements = signed.elements().map_err(|_| Failure::Declaration)?;
    check_declaration_against_chain(
        &elements,
        &chain,
        pai.subject_vid_pid.vendor_id.ok_or(Failure::Certificates)?,
        pai.subject_vid_pid.product_id,
        Some(reported),
    )
    .map_err(|_| Failure::OtherProduct)?;
    if !trust.accepts(elements.certification_type) {
        return Err(Failure::NotCertified(elements.certification_type));
    }
    Ok(chain)
}
