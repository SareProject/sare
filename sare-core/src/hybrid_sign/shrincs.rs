use super::{
    PQAlgorithm, PQKeyPair,
    error::{ErrSection, HybridSignError},
};
use crate::seed::Seed;
use rand::TryRng;
use secrecy::{ExposeSecret, SecretBox};
use shrincs::{SEED_SIZE, STATELESS_SIGNATURE_SIZE, TreeStructure};
use zeroize::{Zeroize, Zeroizing};

const KEYGEN_DOMAIN: &[u8] = b"SARE/SHRINCS/draft-0.2/stateless/keygen/v1";
const SIGNING_CONTEXT: &[u8] = b"SARE/SHRINCS/draft-0.2/stateless/v1";
const STATELESS_TREE: TreeStructure = TreeStructure::Unbalanced { depth: 0 };

pub(super) fn keypair_from_seed(seed: &Seed) -> PQKeyPair {
    let child_seed = seed.derive_64bytes_child_seed(Some(KEYGEN_DOMAIN));
    let shrincs_seed = child_seed
        .expose_secret()
        .first_chunk::<SEED_SIZE>()
        .expect("the 64-byte child seed contains the required 48 bytes");
    let mut keys = shrincs::keygen(shrincs_seed, STATELESS_TREE)
        .expect("depth zero is a valid stateless SHRINCS configuration");

    let secret_key = SecretBox::new(keys.secret.to_vec().into_boxed_slice());
    keys.secret.zeroize();
    PQKeyPair {
        public_key: keys.public.to_vec(),
        secret_key,
        algorithm: PQAlgorithm::SHRINCS,
    }
}

pub(super) fn sign(pair: &PQKeyPair, message: &[u8]) -> Result<Vec<u8>, HybridSignError> {
    let secret_key = pair
        .secret_key
        .expose_secret()
        .try_into()
        .map_err(|_| HybridSignError::InvalidSecretKey(ErrSection::PQ))?;
    if shrincs::pubkey_from_seckey(secret_key).as_slice() != pair.public_key {
        return Err(HybridSignError::InvalidSecretKey(ErrSection::PQ));
    }
    let mut randomness = Zeroizing::new([0u8; 16]);
    rand::rngs::SysRng
        .try_fill_bytes(&mut *randomness)
        .map_err(|_| HybridSignError::Signing(ErrSection::PQ))?;

    let signature = shrincs::sign(
        message,
        SIGNING_CONTEXT,
        secret_key,
        None,
        Some(&randomness),
    )
    .map_err(|_| HybridSignError::Signing(ErrSection::PQ))?;
    if !verify(&pair.public_key, message, signature.as_bytes())? {
        return Err(HybridSignError::Signing(ErrSection::PQ));
    }
    Ok(signature.as_bytes().to_vec())
}

pub(super) fn verify(
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<bool, HybridSignError> {
    if public_key.len() != shrincs::PUBLIC_KEY_SIZE {
        return Err(HybridSignError::InvalidPublicKey(ErrSection::PQ));
    }

    Ok(signature.len() == STATELESS_SIGNATURE_SIZE
        && shrincs::verify(message, signature, SIGNING_CONTEXT, public_key))
}
