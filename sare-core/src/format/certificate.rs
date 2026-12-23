use crate::format::wire;
#[cfg(feature = "legacy-bson")]
mod legacy;

use std::str::FromStr;

use serde::{Deserialize, Serialize};

pub const CERTIFICATE_PEM_TAG: &str = "SARE CERTIFICATE";
pub const REVOCATION_PEM_TAG: &str = "SARE REVOCATION CERTIFICATE";
pub const VALIDATION_PEM_TAG: &str = "SARE VALIDATION CERTIFICATE";

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Issuer {
    pub name: String,
    pub email: String,
}

impl Issuer {
    pub fn new(name: String, email: String) -> Self {
        Issuer { name, email }
    }
    pub fn parse(input: &str) -> Option<Self> {
        let start = input.find('<')?;
        let end = input.find('>')?;

        if start >= end {
            return None;
        }

        Some(Self {
            name: input[..start].trim().to_string(),
            email: input[start + 1..end].trim().to_string(),
        })
    }
}

impl std::fmt::Display for Issuer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} <{}>", self.name, self.email)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RevocationReason {
    Compromised,
    NoReasonSpecified,
}

impl FromStr for RevocationReason {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_lowercase().as_str() {
            "compromised" => Ok(RevocationReason::Compromised),
            "no-reason" | "none" | "unspecified" => Ok(RevocationReason::NoReasonSpecified),
            _ => Err(format!("Invalid revocation reason: {}", s)),
        }
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevocationCertificateFormat {
    pub revocation_date: u64,
    pub revocation_reason: RevocationReason,
    pub fullchain_fingerprint: [u8; 32],
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidationCertificateFormat {
    pub fullchain_public_key_fingerprint: [u8; 32],
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CertificateType {
    Revocation(RevocationCertificateFormat),
    Validation(ValidationCertificateFormat),
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertificateFormat {
    pub issuer: Issuer,
    pub expiry_date: Option<u64>,
    #[serde(flatten)]
    pub certificate_type: CertificateType,
}

impl CertificateFormat {
    pub fn encode(&self) -> Result<Vec<u8>, super::FormatError> {
        use crate::format::wire::Field::*;
        let mut fields = vec![Text(1, &self.issuer.name), Text(2, &self.issuer.email)];
        if let Some(expiry) = self.expiry_date {
            fields.push(Number(3, expiry));
        }
        match &self.certificate_type {
            CertificateType::Validation(data) => fields.extend([
                Number(4, 1),
                Bytes(5, &data.fullchain_public_key_fingerprint),
            ]),
            CertificateType::Revocation(data) => fields.extend([
                Number(4, 2),
                Bytes(5, &data.fullchain_fingerprint),
                Number(6, data.revocation_date),
                Number(
                    7,
                    match data.revocation_reason {
                        RevocationReason::Compromised => 1,
                        RevocationReason::NoReasonSpecified => 2,
                    },
                ),
            ]),
        }
        Ok(wire::encode(&fields)?)
    }

    pub fn decode(input: &[u8]) -> Result<Self, super::FormatError> {
        use crate::format::wire::{Error, Field::*};
        let fields = wire::Fields::decode(input)?;
        let [Text(1, name), Text(2, email), body @ ..] = fields.as_slice() else {
            return Err(Error::InvalidField.into());
        };
        let (expiry_date, body) = match body {
            [Number(3, date), rest @ ..] => (Some(*date), rest),
            _ => (None, body),
        };
        let certificate_type = match body {
            [Number(4, 1), Bytes(5, fingerprint)] => {
                CertificateType::Validation(ValidationCertificateFormat {
                    fullchain_public_key_fingerprint: (*fingerprint)
                        .try_into()
                        .map_err(|_| Error::InvalidLength)?,
                })
            }
            [
                Number(4, 2),
                Bytes(5, fingerprint),
                Number(6, date),
                Number(7, reason),
            ] => CertificateType::Revocation(RevocationCertificateFormat {
                fullchain_fingerprint: (*fingerprint)
                    .try_into()
                    .map_err(|_| Error::InvalidLength)?,
                revocation_date: *date,
                revocation_reason: match reason {
                    1 => RevocationReason::Compromised,
                    2 => RevocationReason::NoReasonSpecified,
                    _ => return Err(Error::InvalidField.into()),
                },
            }),
            _ => return Err(Error::InvalidField.into()),
        };
        Ok(Self {
            issuer: Issuer::new((*name).into(), (*email).into()),
            expiry_date,
            certificate_type,
        })
    }

    pub fn get_revocation_data(&self) -> Option<&RevocationCertificateFormat> {
        match &self.certificate_type {
            CertificateType::Revocation(revocation_format) => Some(revocation_format),
            _ => None,
        }
    }

    pub fn get_validation_data(&self) -> Option<&ValidationCertificateFormat> {
        match &self.certificate_type {
            CertificateType::Validation(validation_format) => Some(validation_format),
            _ => None,
        }
    }
}
