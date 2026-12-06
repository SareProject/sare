//! Legacy unsigned certificate-payload encoding used by v1/v2 envelopes.
//! Compact v3 certificates use the distinct payload types in `format::compact`.

use super::{CertificateFormat, CertificateType, REVOCATION_PEM_TAG, VALIDATION_PEM_TAG};
use crate::format::{EncodablePublic, error::FormatError};

impl EncodablePublic for CertificateFormat {
    fn encode_bson(&self) -> Vec<u8> {
        bson::ser::serialize_to_vec(&self).unwrap()
    }

    fn decode_bson(bson_data: &[u8]) -> Result<Self, FormatError> {
        let public_key = bson::de::deserialize_from_slice::<CertificateFormat>(bson_data)?;
        Ok(public_key)
    }

    fn encode_pem(&self) -> String {
        let tag = match self.certificate_type {
            CertificateType::Revocation(_) => REVOCATION_PEM_TAG,
            CertificateType::Validation(_) => VALIDATION_PEM_TAG,
        };

        let pem = pem::Pem::new(tag, self.encode_bson().as_slice());
        pem::encode(&pem)
    }

    fn decode_pem(pem_public_key: &str) -> Result<Self, FormatError> {
        let pem = pem::parse(pem_public_key)?;

        let bson_data = pem.contents();
        Self::decode_bson(bson_data)
    }
}
