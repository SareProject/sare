//! Legacy Kyber768 support. Keep its seed context and encodings unchanged.

use super::{DecapsulatedSecret, EncapsulatedSecret, KEMAlgorithm, KEMKeyPair, error::*};
use crate::seed::Seed;
use safe_pqc_kyber::{self as pqc_kyber, KyberError};
use secrecy::{ExposeSecret, SecretBox};

pub(super) const KYBER768_MAGIC_BYTES: [u8; 4] = [104, 7, 0, 0]; // 0x768 in LittleEndian

pub(super) fn keypair_from_seed(seed: &Seed) -> KEMKeyPair {
    let child_seed = seed.derive_64bytes_child_seed(Some(&KYBER768_MAGIC_BYTES));
    // The child seed has the fixed length expected by legacy Kyber.
    let keypair = pqc_kyber::derive(child_seed.expose_secret()).unwrap();
    KEMKeyPair {
        public_key: keypair.public.to_vec(),
        secret_key: SecretBox::new(keypair.secret.to_vec().into()),
        algorithm: KEMAlgorithm::Kyber768,
    }
}

pub(super) fn encapsulate(public_key: &[u8]) -> Result<EncapsulatedSecret, HybridKEMError> {
    // safe_pqc_kyber still expects the rand_core 0.6 RngCore traits.
    let (cipher_text, shared_secret) = pqc_kyber::encapsulate(public_key, &mut rand_core::OsRng)?;
    Ok(EncapsulatedSecret {
        shared_secret: SecretBox::new(shared_secret.to_vec().into()),
        cipher_text: cipher_text.to_vec(),
    })
}

pub(super) fn decapsulate(
    secret_key: &SecretBox<[u8]>,
    cipher_text: &[u8],
) -> Result<DecapsulatedSecret, HybridKEMError> {
    let shared_secret = pqc_kyber::decapsulate(cipher_text, secret_key.expose_secret())?;
    Ok(DecapsulatedSecret {
        shared_secret: SecretBox::new(shared_secret.to_vec().into()),
    })
}

impl From<KyberError> for HybridKEMError {
    fn from(err: KyberError) -> Self {
        match err {
            KyberError::Decapsulation => HybridKEMError::Decapsulation(ErrSection::KEM),
            KyberError::InvalidInput => HybridKEMError::InvalidInput(ErrSection::KEM),
        }
    }
}
