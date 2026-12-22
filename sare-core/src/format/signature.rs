use std::io::Cursor;

use serde::{Deserialize, Serialize};

use crate::format::EncodablePublic;
use crate::format::compact::{FORMAT_VERSION, FullChainV3, HybridSignaturesV3};
use crate::format::error::{ErrSection, FormatError};
use crate::format::keys::FullChainPublicKeyFormat;
use crate::hybrid_sign::{ECAlgorithm, PQAlgorithm};
use byteorder::{LittleEndian, ReadBytesExt};

pub const SIGNATURE_TAG: &str = "SARE MESSAGE";
pub const SIGNATURE_MAGIC_BYTE: &[u8; 8] = b"SARESIGN";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SignatureMetadataFormat {
    pub ec_algorithm: ECAlgorithm,
    pub pq_algorithm: PQAlgorithm,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SignatureFormat {
    #[serde(skip_serializing_if = "Option::is_none", flatten)]
    pub signature_metadata: Option<SignatureMetadataFormat>,
    pub ec_public_key: Vec<u8>,
    pub pq_public_key: Vec<u8>,
    pub message: Option<Vec<u8>>, // Some(msg) would be attached & None would be detached signatures
    pub ec_signature: Vec<u8>,
    pub pq_signature: Vec<u8>,
    pub fullchain_fingerprint: [u8; 32],
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fullchain_public_key: Option<FullChainPublicKeyFormat>,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct SignatureHeaderFormat {
    pub version: u32,
    pub signature: SignatureFormat,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SignatureEnvelopeV3 {
    signer_public_key: FullChainV3,
    signatures: HybridSignaturesV3,
    #[serde(default, with = "serde_bytes", skip_serializing_if = "Option::is_none")]
    message: Option<Vec<u8>>,
}

impl SignatureFormat {
    pub fn matches_signer(
        &self,
        key: &FullChainPublicKeyFormat,
        metadata: &SignatureMetadataFormat,
    ) -> bool {
        let signing = &key.signature_public_key;
        key.calculate_fingerprint() == self.fullchain_fingerprint
            && signing.ec_algorithm == metadata.ec_algorithm
            && signing.pq_algorithm == metadata.pq_algorithm
            && signing.ec_public_key == self.ec_public_key
            && signing.pq_public_key == self.pq_public_key
    }
}

impl SignatureEnvelopeV3 {
    fn from_signature(signature: &SignatureFormat) -> Result<Self, FormatError> {
        let key = signature
            .fullchain_public_key
            .as_ref()
            .ok_or_else(|| FormatError::InvalidHeader("Missing signer public key".into()))?;
        let metadata = signature
            .signature_metadata
            .as_ref()
            .ok_or_else(|| FormatError::InvalidHeader("Missing signature metadata".into()))?;
        if !signature.matches_signer(key, metadata) {
            return Err(FormatError::InvalidHeader(
                "Inconsistent signer identity".into(),
            ));
        }
        Ok(Self {
            signer_public_key: key.into(),
            signatures: HybridSignaturesV3 {
                classical: signature.ec_signature.clone(),
                pq: signature.pq_signature.clone(),
            },
            message: signature.message.clone(),
        })
    }

    fn into_signature(self) -> Result<SignatureFormat, FormatError> {
        let key = self.signer_public_key.into_key()?;
        let signing = &key.signature_public_key;
        Ok(SignatureFormat {
            signature_metadata: Some(SignatureMetadataFormat {
                ec_algorithm: signing.ec_algorithm,
                pq_algorithm: signing.pq_algorithm,
            }),
            ec_public_key: signing.ec_public_key.clone(),
            pq_public_key: signing.pq_public_key.clone(),
            ec_signature: self.signatures.classical,
            pq_signature: self.signatures.pq,
            message: self.message,
            fullchain_fingerprint: key.calculate_fingerprint(),
            fullchain_public_key: Some(key),
        })
    }
}

impl SignatureHeaderFormat {
    fn verify_magic_bytes(header: &[u8], cursor: &mut usize) -> Result<bool, FormatError> {
        if header.len().saturating_sub(*cursor) < SIGNATURE_MAGIC_BYTE.len() {
            return Err(FormatError::InvalidHeader(
                "Signature header is too short".into(),
            ));
        }
        let magic_bytes = &header[*cursor..*cursor + SIGNATURE_MAGIC_BYTE.len()];
        *cursor += SIGNATURE_MAGIC_BYTE.len();
        Ok(magic_bytes == SIGNATURE_MAGIC_BYTE)
    }

    fn read_u32(header: &[u8], cursor: &mut usize) -> Result<u32, FormatError> {
        if header.len().saturating_sub(*cursor) < 4 {
            return Err(FormatError::InvalidHeader(
                "Signature header is too short".into(),
            ));
        }
        let mut rdr = Cursor::new(&header[*cursor..*cursor + 4]);
        *cursor += 4;
        rdr.read_u32::<LittleEndian>()
            .map_err(|_| FormatError::FailedToDecode(ErrSection::HEADER))
    }

    pub fn encode_with_magic_byte(&self) -> Vec<u8> {
        self.try_encode_with_magic_byte()
            .expect("invalid signature header")
    }

    pub fn try_encode_with_magic_byte(&self) -> Result<Vec<u8>, FormatError> {
        let mut header: Vec<u8> = Vec::new();
        header.extend(SIGNATURE_MAGIC_BYTE);
        header.extend(self.version.to_le_bytes());
        match self.version {
            1 | 2 => bson::ser::serialize_to_buffer(&self.signature, &mut header)?,
            FORMAT_VERSION => {
                let envelope = SignatureEnvelopeV3::from_signature(&self.signature)?;
                bson::ser::serialize_to_buffer(&envelope, &mut header)?;
            }
            _ => {
                return Err(FormatError::InvalidHeader(
                    "Unsupported signature version".into(),
                ));
            }
        }
        Ok(header)
    }

    pub fn decode_with_magic_byte(signature_header: &[u8]) -> Result<Self, FormatError> {
        let mut cursor = 0;

        if !Self::verify_magic_bytes(signature_header, &mut cursor)? {
            return Err(FormatError::FailedToDecode(ErrSection::HEADER));
        }

        let version = Self::read_u32(signature_header, &mut cursor)?;

        let bson_data = &signature_header[cursor..];
        let signature = match version {
            1 | 2 => SignatureFormat::decode_bson(bson_data)?,
            FORMAT_VERSION => {
                let envelope: SignatureEnvelopeV3 = bson::de::deserialize_from_slice(bson_data)?;
                envelope.into_signature()?
            }
            _ => {
                return Err(FormatError::InvalidHeader(
                    "Unsupported signature version".into(),
                ));
            }
        };

        Ok(SignatureHeaderFormat { version, signature })
    }
}

impl EncodablePublic for SignatureFormat {
    fn encode_bson(&self) -> Vec<u8> {
        bson::ser::serialize_to_vec(&self).unwrap()
    }

    fn decode_bson(data: &[u8]) -> Result<Self, FormatError> {
        let metadata = bson::de::deserialize_from_slice::<SignatureFormat>(data);

        Ok(metadata?)
    }

    fn encode_pem(&self) -> String {
        let pem = pem::Pem::new(SIGNATURE_TAG, self.encode_bson());
        pem::encode(&pem)
    }

    fn decode_pem(pem_data: &str) -> Result<Self, FormatError> {
        let pem = pem::parse(pem_data)?;

        let bson_data = pem.contents();
        Self::decode_bson(bson_data)
    }
}
