//! Compatibility with legacy SARESIGN v1/v2 certificate envelopes.
//! Keep signed payload bytes intact; unbound v1 signatures remain rejected.

use super::{Certificate, CertificateFormat, EncodablePublic};
use crate::{SARE_VERSION, SareError, signing::Signing};
use sare_core::format::signature::{SIGNATURE_MAGIC_BYTE, SignatureHeaderFormat};

pub(super) fn is_encoded(data: &[u8]) -> bool {
    data.starts_with(SIGNATURE_MAGIC_BYTE)
}

pub(super) fn encode(certificate: &Certificate) -> Vec<u8> {
    certificate.signature.encode_with_magic_byte()
}

pub(super) fn decode(data: &[u8]) -> Result<Certificate, SareError> {
    let signature_header = SignatureHeaderFormat::decode_with_magic_byte(data)?;
    if !(1..=SARE_VERSION).contains(&signature_header.version) {
        return Err(SareError::Unexpected(
            "Unsupported legacy certificate version".into(),
        ));
    }
    let signature = &signature_header.signature;
    let raw_message = signature
        .message
        .as_ref()
        .ok_or_else(|| SareError::IoError("Attached signature is missing the message".into()))?;
    let certificate = CertificateFormat::decode_bson(raw_message)?;
    Ok(Certificate {
        certificate,
        signature: signature_header,
    })
}

pub(super) fn verify(certificate: &Certificate) -> Result<bool, SareError> {
    let payload = certificate
        .signature
        .signature
        .message
        .as_ref()
        .ok_or_else(|| SareError::Unexpected("Certificate is missing its payload".into()))?;
    if CertificateFormat::decode_bson(payload)? != certificate.certificate {
        return Ok(false);
    }
    Signing::verify_attached(&certificate.signature)
}
