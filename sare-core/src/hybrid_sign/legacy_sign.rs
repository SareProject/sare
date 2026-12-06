//! Legacy Dilithium3 support. Keep its derivation and signature encoding intact.

use super::{PQAlgorithm, PQKeyPair, error::*};
use crate::seed::Seed;
use crystals_dilithium::dilithium3;
use secrecy::{ExposeSecret, SecretBox};

pub(super) const DILITHIUM3_MAGIC_BYTES: [u8; 4] = [211, 12, 0, 0]; // 0xCD3 in LittleEndian

pub(super) fn keypair_from_seed(seed: &Seed) -> PQKeyPair {
    let child_seed = seed.derive_32bytes_child_seed(Some(&DILITHIUM3_MAGIC_BYTES));
    // The child seed is always exactly 32 bytes, generation cannot fail.
    let keypair = dilithium3::Keypair::generate(Some(child_seed.expose_secret())).unwrap();
    PQKeyPair {
        public_key: keypair.public.to_bytes().to_vec(),
        secret_key: SecretBox::new(keypair.secret.to_bytes().to_vec().into()),
        algorithm: PQAlgorithm::Dilithium3,
    }
}

pub(super) fn sign(
    secret_key: &SecretBox<[u8]>,
    message: &[u8],
) -> Result<Vec<u8>, HybridSignError> {
    let secret_key = dilithium3::SecretKey::from_bytes(secret_key.expose_secret())
        .map_err(|_| HybridSignError::InvalidSecretKey(ErrSection::PQ))?;
    Ok(secret_key.sign(message).to_vec())
}

pub(super) fn verify(
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<bool, HybridSignError> {
    let public_key = dilithium3::PublicKey::from_bytes(public_key)
        .map_err(|_| HybridSignError::InvalidPublicKey(ErrSection::PQ))?;
    Ok(public_key.verify(message, signature))
}
