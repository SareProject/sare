#[cfg(feature = "legacy-bson")]
mod legacy;
use sare_core::format::wire::{self, Object};
#[cfg(feature = "legacy-bson")]
use sare_core::{
    bson,
    format::compact::{
        self, CertificateEnvelopeV3, CertificatePayloadV3, CertificateSignaturesV3, FullChainV3,
    },
    format::error::FormatError,
};

use std::io::{Read, Write};

pub use sare_core::format::{
    EncodablePublic, certificate::CertificateFormat, signature::SignatureFormat,
};
use sare_core::format::{
    certificate::{
        CertificateType, Issuer, RevocationCertificateFormat, RevocationReason,
        ValidationCertificateFormat,
    },
    keys::SignaturePublicKeyFormat,
    signature::{SignatureHeaderFormat, SignatureMetadataFormat},
};
use sare_core::hybrid_sign::{ECSignature, PQSignature};

use crate::{SareError, keys::MasterKey};

#[derive(Clone)]
pub struct Certificate {
    pub certificate: CertificateFormat,
    pub signature: SignatureHeaderFormat,
}

impl Certificate {
    /// Create a new attached-signed certificate from a master key and certificate format
    pub fn new(masterkey: MasterKey, certificate: CertificateFormat) -> Result<Self, SareError> {
        let payload = certificate.encode()?;
        let fullchain = masterkey.get_fullchain_public_key();
        let fingerprint = fullchain.calculate_fingerprint();
        let message = certificate_transcript(wire::VERSION, &payload, &fingerprint);
        let (ec, pq) = masterkey.get_signing_keypair();
        let signature = SignatureHeaderFormat {
            version: wire::VERSION,
            signature: SignatureFormat {
                signature_metadata: Some(SignatureMetadataFormat {
                    ec_algorithm: ec.algorithm,
                    pq_algorithm: pq.algorithm,
                }),
                ec_signature: ECSignature::new(&ec).hash_and_sign(&message),
                pq_signature: PQSignature::new(&pq).hash_and_sign(&message)?,
                ec_public_key: ec.public_key,
                pq_public_key: pq.public_key,
                message: Some(payload),
                fullchain_fingerprint: fingerprint,
                fullchain_public_key: Some(fullchain),
            },
        };
        Ok(Self {
            certificate,
            signature,
        })
    }

    /// Create a validation certificate.
    /// It is issued by the issuer's master key and binds the subject's fingerprint,
    /// a self-signed validation certificate would validate nothing but the key itself
    pub fn new_validation(
        issuer_masterkey: MasterKey,
        subject_masterkey: &MasterKey,
        expiry_timestamp: Option<u64>,
        issuer: &Issuer,
    ) -> Result<Self, SareError> {
        if issuer_masterkey.get_fullchain_public_fingerprint()
            == subject_masterkey.get_fullchain_public_fingerprint()
        {
            return Err(SareError::Unexpected(
                "A validation certificate can not be self-signed".into(),
            ));
        }

        let validation = ValidationCertificateFormat {
            fullchain_public_key_fingerprint: subject_masterkey.get_fullchain_public_fingerprint(),
        };

        let certificate = CertificateFormat {
            issuer: issuer.clone(),
            expiry_date: expiry_timestamp,
            certificate_type: CertificateType::Validation(validation),
        };

        Self::new(issuer_masterkey, certificate)
    }

    /// Create a revocation certificate.
    /// Revocations are self-signed on purpose, the signature proves the
    /// issuer is still in possession of the revoked key
    pub fn new_revocation(
        masterkey: MasterKey,
        timestamp: u64,
        issuer: Issuer,
        reason: RevocationReason,
    ) -> Result<Self, SareError> {
        let revocation = RevocationCertificateFormat {
            revocation_date: timestamp,
            revocation_reason: reason,
            fullchain_fingerprint: masterkey.get_fullchain_public_fingerprint(),
        };

        let certificate = CertificateFormat {
            issuer,
            expiry_date: None,
            certificate_type: CertificateType::Revocation(revocation),
        };

        Self::new(masterkey, certificate)
    }

    /// Fingerprint of the key this certificate is about
    pub fn get_subject_fingerprint(&self) -> Option<&[u8; 32]> {
        match &self.certificate.certificate_type {
            CertificateType::Validation(validation) => {
                Some(&validation.fullchain_public_key_fingerprint)
            }
            CertificateType::Revocation(_) => None,
        }
    }

    /// Check if the certificate expired
    pub fn is_expired(&self, now_timestamp: u64) -> bool {
        match self.certificate.expiry_date {
            Some(expiry_date) => now_timestamp > expiry_date,
            None => false,
        }
    }

    /// Verify the attached signature against the public key of a known issuer.
    /// A validation certificate is only worth the trust in the key that issued it
    pub fn verify_with_issuer(
        &self,
        issuer_signature_public_key: &SignaturePublicKeyFormat,
        now_timestamp: u64,
    ) -> Result<bool, SareError> {
        if self.is_expired(now_timestamp) {
            return Ok(false);
        }
        let signature = &self.signature.signature;
        let Some(metadata) = &signature.signature_metadata else {
            return Ok(false);
        };
        if signature.ec_public_key != issuer_signature_public_key.ec_public_key
            || signature.pq_public_key != issuer_signature_public_key.pq_public_key
            || metadata.ec_algorithm != issuer_signature_public_key.ec_algorithm
            || metadata.pq_algorithm != issuer_signature_public_key.pq_algorithm
        {
            return Ok(false);
        }
        self.verify()
    }

    /// Encode the certificate as PEM with proper tag
    fn encode_pem(&self) -> Result<String, SareError> {
        let tag = match self.certificate.certificate_type {
            CertificateType::Revocation(_) => sare_core::format::certificate::REVOCATION_PEM_TAG,
            CertificateType::Validation(_) => sare_core::format::certificate::VALIDATION_PEM_TAG,
        };

        let encoded = match self.signature.version {
            wire::VERSION => self.signature.signature.encode_v4(Object::Certificate)?,
            #[cfg(feature = "legacy-bson")]
            compact::FORMAT_VERSION => {
                let signature = &self.signature.signature;
                let fullchain = signature.fullchain_public_key.as_ref().ok_or_else(|| {
                    SareError::Unexpected("Certificate is missing signer keys".into())
                })?;
                let payload = signature.message.as_ref().ok_or_else(|| {
                    SareError::Unexpected("Certificate is missing its payload".into())
                })?;
                let envelope = CertificateEnvelopeV3 {
                    format_version: compact::FORMAT_VERSION,
                    payload: payload.clone(),
                    signer_public_key: FullChainV3::from(fullchain),
                    signatures: CertificateSignaturesV3 {
                        classical: signature.ec_signature.clone(),
                        pq: signature.pq_signature.clone(),
                    },
                };
                bson::ser::serialize_to_vec(&envelope).map_err(FormatError::from)?
            }
            #[cfg(feature = "legacy-bson")]
            1 | 2 => legacy::encode(self),
            _ => {
                return Err(SareError::Unexpected(
                    "Unsupported certificate version".into(),
                ));
            }
        };
        Ok(sare_core::pem::encode(&sare_core::pem::Pem::new(
            tag, encoded,
        )))
    }

    /// Export certificate as PEM to a writer
    pub fn export<W: Write>(&self, mut output: W) -> Result<(), SareError> {
        let pem_encoded = self.encode_pem()?;
        output.write_all(pem_encoded.as_bytes())?;
        Ok(())
    }

    pub fn decode(input: &[u8]) -> Result<Self, SareError> {
        if !wire::has_prefix(input) {
            #[cfg(feature = "legacy-bson")]
            return Self::decode_bson(input);
            #[cfg(not(feature = "legacy-bson"))]
            return Err(SareError::Unexpected(
                "Unsupported certificate format".into(),
            ));
        }
        let signature = SignatureFormat::decode_v4(Object::Certificate, input)?;
        let payload = signature
            .message
            .as_deref()
            .ok_or_else(|| SareError::Unexpected("Missing certificate payload".into()))?;
        Ok(Self {
            certificate: CertificateFormat::decode(payload)?,
            signature: SignatureHeaderFormat {
                version: wire::VERSION,
                signature,
            },
        })
    }

    #[cfg(feature = "legacy-bson")]
    /// Decode a certificate from BSON bytes
    pub fn decode_bson(signature_data: &[u8]) -> Result<Self, SareError> {
        if !legacy::is_encoded(signature_data) {
            if !compact::is_versioned(signature_data)? {
                return Err(SareError::Unexpected(
                    "Missing certificate format version".into(),
                ));
            }
            let envelope: CertificateEnvelopeV3 =
                bson::de::deserialize_from_slice(signature_data).map_err(FormatError::from)?;
            compact::check_version(envelope.format_version)?;
            let fullchain = envelope.signer_public_key.into_key()?;
            let payload: CertificatePayloadV3 =
                bson::de::deserialize_from_slice(&envelope.payload).map_err(FormatError::from)?;
            let certificate = payload.into_certificate()?;
            let key = &fullchain.signature_public_key;
            let signature = SignatureHeaderFormat {
                version: compact::FORMAT_VERSION,
                signature: SignatureFormat {
                    signature_metadata: Some(SignatureMetadataFormat {
                        ec_algorithm: key.ec_algorithm,
                        pq_algorithm: key.pq_algorithm,
                    }),
                    ec_public_key: key.ec_public_key.clone(),
                    pq_public_key: key.pq_public_key.clone(),
                    message: Some(envelope.payload),
                    ec_signature: envelope.signatures.classical,
                    pq_signature: envelope.signatures.pq,
                    fullchain_fingerprint: fullchain.calculate_fingerprint(),
                    fullchain_public_key: Some(fullchain),
                },
            };
            return Ok(Self {
                certificate,
                signature,
            });
        }
        legacy::decode(signature_data)
    }

    /// Verify the attached signature
    pub fn verify(&self) -> Result<bool, SareError> {
        let signature = &self.signature.signature;
        let payload = signature
            .message
            .as_ref()
            .ok_or_else(|| SareError::Unexpected("Certificate is missing its payload".into()))?;
        let decoded = match self.signature.version {
            wire::VERSION => CertificateFormat::decode(payload)?,
            #[cfg(feature = "legacy-bson")]
            compact::FORMAT_VERSION => {
                bson::de::deserialize_from_slice::<CertificatePayloadV3>(payload)
                    .map_err(FormatError::from)?
                    .into_certificate()?
            }
            #[cfg(feature = "legacy-bson")]
            1 | 2 => return legacy::verify(self),
            _ => {
                return Err(SareError::Unexpected(
                    "Unsupported certificate version".into(),
                ));
            }
        };
        if decoded != self.certificate {
            return Ok(false);
        }
        let Some(fullchain) = &signature.fullchain_public_key else {
            return Ok(false);
        };
        let Some(metadata) = &signature.signature_metadata else {
            return Ok(false);
        };
        let key = &fullchain.signature_public_key;
        let fingerprint = fullchain.calculate_fingerprint();
        if fingerprint != signature.fullchain_fingerprint
            || key.ec_public_key != signature.ec_public_key
            || key.pq_public_key != signature.pq_public_key
            || key.ec_algorithm != metadata.ec_algorithm
            || key.pq_algorithm != metadata.pq_algorithm
        {
            return Ok(false);
        }
        let message = certificate_transcript(self.signature.version, payload, &fingerprint);
        let ec_valid = ECSignature::hash_and_verify(
            &key.ec_algorithm,
            &key.ec_public_key,
            &message,
            &signature.ec_signature,
        )?;
        let pq_valid = PQSignature::hash_and_verify(
            &key.pq_algorithm,
            &key.pq_public_key,
            &message,
            &signature.pq_signature,
        )?;
        Ok(ec_valid && pq_valid)
    }

    /// Import a PEM-encoded certificate from a reader
    pub fn import<R: Read>(input: R) -> Result<Self, SareError> {
        let bytes = crate::read_object(input)?;
        if wire::has_prefix(&bytes) {
            return Self::decode(&bytes);
        }
        let pem = sare_core::pem::parse(bytes).map_err(|e| SareError::IoError(e.to_string()))?;
        let certificate = Self::decode(pem.contents())?;
        let expected = match certificate.certificate.certificate_type {
            CertificateType::Validation(_) => sare_core::format::certificate::VALIDATION_PEM_TAG,
            CertificateType::Revocation(_) => sare_core::format::certificate::REVOCATION_PEM_TAG,
        };
        if pem.tag() != expected {
            return Err(SareError::Unexpected(
                "Certificate PEM tag does not match its type".into(),
            ));
        }
        Ok(certificate)
    }
}

fn certificate_transcript(version: u32, payload: &[u8], fingerprint: &[u8; 32]) -> Vec<u8> {
    let mut message = format!("SARE/certificate/v{version}\0").into_bytes();
    message.extend_from_slice(&version.to_le_bytes());
    message.extend_from_slice(fingerprint);
    message.extend_from_slice(&(payload.len() as u64).to_le_bytes());
    message.extend_from_slice(payload);
    message
}
