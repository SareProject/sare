use hkdf::Hkdf;
use rand::Rng;
use secrecy::{ExposeSecret, SecretBox};
use serde::{Deserialize, Serialize};
use sha2::{Sha256, Sha512};
pub mod error;

use error::*;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum HKDFAlgorithm {
    SHA256,
    SHA512,
}

impl HKDFAlgorithm {
    pub fn get_output_size(&self) -> usize {
        match &self {
            HKDFAlgorithm::SHA256 => 32,
            HKDFAlgorithm::SHA512 => 64,
        }
    }
}

pub(crate) const HKDF_SALT_LEN: usize = 8;
pub(crate) const PKDF_SALT_LEN: usize = 16;

pub trait KDF {
    const SALT_LEN: usize;
    fn generate_salt() -> Vec<u8> {
        let mut salt_buffer = vec![0u8; Self::SALT_LEN];

        rand::rng().fill_bytes(&mut salt_buffer);

        salt_buffer
    }
}

pub struct HKDF<'a> {
    input_data: &'a SecretBox<[u8]>,
    salt: Vec<u8>,
    algorithm: HKDFAlgorithm,
}

impl<'a> HKDF<'a> {
    pub fn new(input_data: &'a SecretBox<[u8]>, salt: Vec<u8>, algorithm: HKDFAlgorithm) -> Self {
        HKDF {
            input_data,
            salt,
            algorithm,
        }
    }

    fn expand_sha256(
        &self,
        additional_context: Option<&[u8]>,
        okm: &mut [u8],
    ) -> Result<(), KDFError> {
        let hkdf = Hkdf::<Sha256>::new(Some(&self.salt), self.input_data.expose_secret());
        hkdf.expand(additional_context.unwrap_or(&[0]), okm)?;

        Ok(())
    }

    fn expand_sha512(
        &self,
        additional_context: Option<&[u8]>,
        okm: &mut [u8],
    ) -> Result<(), KDFError> {
        let hkdf = Hkdf::<Sha512>::new(Some(&self.salt), self.input_data.expose_secret());
        hkdf.expand(additional_context.unwrap_or(&[0]), okm)?;

        Ok(())
    }

    pub fn expand(&self, additional_context: Option<&[u8]>) -> Result<SecretBox<[u8]>, KDFError> {
        let mut okm = vec![0u8; self.algorithm.get_output_size()];

        match &self.algorithm {
            HKDFAlgorithm::SHA256 => {
                self.expand_sha256(additional_context, &mut okm)?;
            }
            HKDFAlgorithm::SHA512 => {
                self.expand_sha512(additional_context, &mut okm)?;
            }
        }

        Ok(SecretBox::new(okm.into()))
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum PKDFAlgorithm {
    Scrypt(u8, u32, u32),
    #[serde(skip_deserializing)]
    Argon2id(u32, u32, u32),
}

impl PKDFAlgorithm {
    /// Bound the combined memory and CPU costs before processing untrusted parameters
    pub fn validate(&self) -> Result<(), KDFError> {
        match self {
            PKDFAlgorithm::Argon2id(memory_kib, passes, lanes) => {
                if !(16384..=262144).contains(memory_kib)
                    || !(1..=16).contains(passes)
                    || !(1..=16).contains(lanes)
                    || memory_kib * passes > 2 * 1024 * 1024
                {
                    return Err(KDFError::InvalidParams);
                }
                Ok(())
            }
            PKDFAlgorithm::Scrypt(log_n, r, p) => {
                if *log_n > 20 || *r == 0 || *r > 1024 || *p == 0 || *p > 16 {
                    return Err(KDFError::InvalidParams);
                }

                let memory_cost = 128u64 * u64::from(*r) * (1u64 << log_n);
                let work_cost = memory_cost * u64::from(*p);
                if memory_cost > 256 * 1024 * 1024 || work_cost > 2 * 1024 * 1024 * 1024 {
                    return Err(KDFError::InvalidParams);
                }
                Ok(())
            }
        }
    }
}

#[derive(Clone)]
pub struct PKDF<'a> {
    input_data: &'a SecretBox<[u8]>,
    pub salt: Vec<u8>,
    pub algorithm: PKDFAlgorithm,
}

impl KDF for PKDF<'_> {
    const SALT_LEN: usize = PKDF_SALT_LEN;
}

impl KDF for HKDF<'_> {
    const SALT_LEN: usize = HKDF_SALT_LEN;
}

impl<'a> PKDF<'a> {
    pub fn new(input_data: &'a SecretBox<[u8]>, salt: Vec<u8>, algorithm: PKDFAlgorithm) -> Self {
        PKDF {
            input_data,
            salt,
            algorithm,
        }
    }

    // NOTE: To be used later
    /*
    pub fn calculate_scrypt_workfactor(&self) -> (usize, usize, usize) {
        let n: usize = (self.workfactor_scale / 4).max(2);
        let r = 8usize;
        let p: u64 = ((2i64.pow(n as u32) / 20).max(1).ilog2()).max(1).into();
        (n, r, p as usize)
    }
    */

    pub fn derive_key(&self, key_length: usize) -> Result<SecretBox<[u8]>, KDFError> {
        self.algorithm.validate()?;
        match &self.algorithm {
            PKDFAlgorithm::Argon2id(memory_kib, passes, lanes) => {
                use argon2::{Algorithm, Argon2, Params, Version};
                if self.salt.len() != PKDF_SALT_LEN {
                    return Err(KDFError::InvalidParams);
                }
                let params = Params::new(*memory_kib, *passes, *lanes, Some(key_length))
                    .map_err(|_| KDFError::InvalidParams)?;
                let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
                let mut output = vec![0; key_length];
                argon2
                    .hash_password_into(self.input_data.expose_secret(), &self.salt, &mut output)
                    .map_err(|_| KDFError::InvalidParams)?;
                Ok(SecretBox::new(output.into()))
            }
            PKDFAlgorithm::Scrypt(n, r, p) => {
                let params = scrypt::Params::new(*n, *r, *p)?;

                let mut output = vec![0u8; key_length];
                scrypt::scrypt(
                    self.input_data.expose_secret(),
                    &self.salt,
                    &params,
                    &mut output,
                )?;

                Ok(SecretBox::new(output.into()))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_SALT: [u8; 9] = [1, 1, 1, 1, 1, 1, 1, 1, 1];
    const TEST_INPUT_DATA: [u8; 6] = [6, 6, 6, 6, 6, 6];

    const HKDF_SHA512_OUTPUT: [u8; 64] = [
        46, 30, 33, 140, 17, 103, 238, 164, 144, 144, 87, 205, 161, 83, 5, 128, 209, 210, 128, 15,
        170, 178, 211, 157, 130, 12, 111, 198, 100, 233, 90, 81, 165, 143, 136, 207, 139, 106, 43,
        238, 207, 132, 156, 252, 170, 83, 253, 239, 179, 216, 72, 37, 218, 57, 122, 202, 198, 175,
        44, 42, 8, 192, 18, 167,
    ];

    const SCRYPT_OUTPUT: [u8; 10] = [172, 240, 153, 61, 124, 223, 14, 128, 130, 37];

    #[test]
    fn hkdf() {
        let binding = SecretBox::new(TEST_INPUT_DATA.to_vec().into());
        let hkdf = HKDF::new(&binding, TEST_SALT.to_vec(), HKDFAlgorithm::SHA512);

        let output = hkdf.expand(None).unwrap();

        assert_eq!(HKDF_SHA512_OUTPUT, output.expose_secret());
    }

    /*
    #[test]
    fn scrypt_workfactor_scale() {
        let input_data = SecretBox::new(TEST_INPUT_DATA.to_vec().into());
        let pkdf = PKDF::new(&input_data, &TEST_SALT, 60, PKDFAlgorithm::Scrypt);

        let workfactor = pkdf.calculate_scrypt_workfactor();

        assert_eq!((15, 8, 10), workfactor);
    }
    */

    #[test]
    fn scrypt_key_derive() {
        let input_data = SecretBox::new(TEST_INPUT_DATA.to_vec().into());
        let pkdf = PKDF::new(
            &input_data,
            TEST_SALT.to_vec(),
            PKDFAlgorithm::Scrypt(5, 8, 1),
        );

        let output = pkdf.derive_key(10).unwrap();

        assert_eq!(SCRYPT_OUTPUT, output.expose_secret());
    }

    #[test]
    fn scrypt_combined_costs_are_bounded() {
        assert!(PKDFAlgorithm::Scrypt(17, 8, 12).validate().is_ok());
        assert!(PKDFAlgorithm::Scrypt(20, 1024, 16).validate().is_err());
        assert!(PKDFAlgorithm::Scrypt(20, 8, 1).validate().is_err());
        assert!(PKDFAlgorithm::Scrypt(18, 8, 16).validate().is_err());
        assert!(PKDFAlgorithm::Scrypt(255, 8, 1).validate().is_err());
        assert!(PKDFAlgorithm::Scrypt(10, 0, 1).validate().is_err());
        assert!(PKDFAlgorithm::Scrypt(10, 8, 0).validate().is_err());
    }
}
