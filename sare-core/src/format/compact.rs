//! Versioned wire types for compact public keys and certificates only.
//! The legacy in-memory key types retain their Serde representation so general
//! signatures and encrypted-file headers do not change during this migration.

use serde::{Deserialize, Serialize};

use super::certificate::{
    CertificateFormat, CertificateType, Issuer, RevocationCertificateFormat, RevocationReason,
    ValidationCertificateFormat,
};
use super::{FormatError, keys::*};
use crate::hybrid_kem::{DHAlgorithm, KEMAlgorithm};
use crate::hybrid_sign::{ECAlgorithm, PQAlgorithm};

pub const FORMAT_VERSION: u32 = 3;

pub fn check_version(version: u32) -> Result<(), FormatError> {
    if version != FORMAT_VERSION {
        return Err(FormatError::InvalidHeader(format!(
            "Unsupported compact format version {version}"
        )));
    }
    Ok(())
}

/// Dispatch by an explicit marker. Never retry legacy decoding for a versioned
/// document with an invalid/unsupported marker or malformed compact content.
pub fn is_versioned(data: &[u8]) -> Result<bool, FormatError> {
    let document: bson::Document = bson::de::deserialize_from_slice(data)?;
    if let Some(version) = document.get("format_version") {
        let version = version.as_i64().or_else(|| version.as_i32().map(i64::from));
        if version != Some(i64::from(FORMAT_VERSION)) {
            return Err(FormatError::InvalidHeader(
                "Unsupported compact format version".into(),
            ));
        }
        Ok(true)
    } else {
        Ok(false)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SigningKeyV3 {
    pub classical_algorithm: ECAlgorithm,
    #[serde(with = "serde_bytes")]
    pub classical_key: Vec<u8>,
    pub pq_algorithm: PQAlgorithm,
    #[serde(with = "serde_bytes")]
    pub pq_key: Vec<u8>,
}

impl From<&SignaturePublicKeyFormat> for SigningKeyV3 {
    fn from(key: &SignaturePublicKeyFormat) -> Self {
        Self {
            classical_algorithm: key.ec_algorithm,
            classical_key: key.ec_public_key.clone(),
            pq_algorithm: key.pq_algorithm,
            pq_key: key.pq_public_key.clone(),
        }
    }
}
impl From<SigningKeyV3> for SignaturePublicKeyFormat {
    fn from(key: SigningKeyV3) -> Self {
        Self {
            ec_algorithm: key.classical_algorithm,
            ec_public_key: key.classical_key,
            pq_algorithm: key.pq_algorithm,
            pq_public_key: key.pq_key,
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EncryptionKeyV3 {
    pub classical_algorithm: DHAlgorithm,
    #[serde(with = "serde_bytes")]
    pub classical_key: Vec<u8>,
    pub pq_algorithm: KEMAlgorithm,
    #[serde(with = "serde_bytes")]
    pub pq_key: Vec<u8>,
}
impl From<&EncryptionPublicKeyFormat> for EncryptionKeyV3 {
    fn from(key: &EncryptionPublicKeyFormat) -> Self {
        Self {
            classical_algorithm: key.dh_algorithm,
            classical_key: key.dh_public_key.clone(),
            pq_algorithm: key.kem_algorithm,
            pq_key: key.kem_public_key.clone(),
        }
    }
}
impl From<EncryptionKeyV3> for EncryptionPublicKeyFormat {
    fn from(key: EncryptionKeyV3) -> Self {
        Self {
            dh_algorithm: key.classical_algorithm,
            dh_public_key: key.classical_key,
            kem_algorithm: key.pq_algorithm,
            kem_public_key: key.pq_key,
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SigningPublicV3 {
    pub format_version: u32,
    pub signing: SigningKeyV3,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EncryptionPublicV3 {
    pub format_version: u32,
    pub encryption: EncryptionKeyV3,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FullChainV3 {
    pub format_version: u32,
    pub signing: SigningKeyV3,
    pub encryption: EncryptionKeyV3,
}
impl From<&FullChainPublicKeyFormat> for FullChainV3 {
    fn from(key: &FullChainPublicKeyFormat) -> Self {
        Self {
            format_version: FORMAT_VERSION,
            signing: (&key.signature_public_key).into(),
            encryption: (&key.encryption_public_key).into(),
        }
    }
}
impl FullChainV3 {
    pub fn into_key(self) -> Result<FullChainPublicKeyFormat, FormatError> {
        check_version(self.format_version)?;
        Ok(FullChainPublicKeyFormat {
            signature_public_key: self.signing.into(),
            encryption_public_key: self.encryption.into(),
        })
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CertificateSignaturesV3 {
    #[serde(with = "serde_bytes")]
    pub classical: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub pq: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CertificateEnvelopeV3 {
    pub format_version: u32,
    #[serde(with = "serde_bytes")]
    pub payload: Vec<u8>,
    pub signer_public_key: FullChainV3,
    pub signatures: CertificateSignaturesV3,
}

#[derive(Serialize, Deserialize)]
pub struct CertificatePayloadV3 {
    pub issuer: Issuer,
    pub expires_at: Option<u64>,
    #[serde(flatten)]
    pub body: CertificateBodyV3,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "type", deny_unknown_fields)]
pub enum CertificateBodyV3 {
    Validation {
        #[serde(with = "serde_bytes")]
        subject_fingerprint: Vec<u8>,
    },
    Revocation {
        #[serde(with = "serde_bytes")]
        revoked_fingerprint: Vec<u8>,
        revoked_at: u64,
        reason: RevocationReason,
    },
}

impl From<&CertificateFormat> for CertificatePayloadV3 {
    fn from(certificate: &CertificateFormat) -> Self {
        let body = match &certificate.certificate_type {
            CertificateType::Validation(data) => CertificateBodyV3::Validation {
                subject_fingerprint: data.fullchain_public_key_fingerprint.to_vec(),
            },
            CertificateType::Revocation(data) => CertificateBodyV3::Revocation {
                revoked_fingerprint: data.fullchain_fingerprint.to_vec(),
                revoked_at: data.revocation_date,
                reason: data.revocation_reason.clone(),
            },
        };
        Self {
            issuer: certificate.issuer.clone(),
            expires_at: certificate.expiry_date,
            body,
        }
    }
}

impl CertificatePayloadV3 {
    pub fn into_certificate(self) -> Result<CertificateFormat, FormatError> {
        let fingerprint_error =
            || FormatError::InvalidHeader("Certificate fingerprint must be 32 bytes".into());
        let certificate_type = match self.body {
            CertificateBodyV3::Validation {
                subject_fingerprint,
            } => CertificateType::Validation(ValidationCertificateFormat {
                fullchain_public_key_fingerprint: subject_fingerprint
                    .try_into()
                    .map_err(|_| fingerprint_error())?,
            }),
            CertificateBodyV3::Revocation {
                revoked_fingerprint,
                revoked_at,
                reason,
            } => CertificateType::Revocation(RevocationCertificateFormat {
                fullchain_fingerprint: revoked_fingerprint
                    .try_into()
                    .map_err(|_| fingerprint_error())?,
                revocation_date: revoked_at,
                revocation_reason: reason,
            }),
        };
        Ok(CertificateFormat {
            issuer: self.issuer,
            expiry_date: self.expires_at,
            certificate_type,
        })
    }
}
