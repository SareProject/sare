use super::{
    PQAlgorithm, PQKeyPair,
    error::{ErrSection, HybridSignError},
};
use crate::seed::Seed;
use rand::TryRng;
use secrecy::{ExposeSecret, SecretBox};
use slh_dsa::{Sha2_128f, Signature, SigningKey, VerifyingKey, signature::Keypair};
use zeroize::Zeroizing;

const KEYGEN_DOMAIN: &[u8] = b"SARE/SLH-DSA-SHA2-128f/keygen/v1";
const CONTEXT: &[u8] = b"SARE/SLH-DSA-SHA2-128f/v1";

pub(super) fn keypair_from_seed(seed: &Seed) -> PQKeyPair {
    let child = seed.derive_64bytes_child_seed(Some(KEYGEN_DOMAIN));
    let bytes = child.expose_secret();
    // FIPS 205 key generation takes three 16-byte inputs: SK.seed, SK.prf, PK.seed.
    let key =
        SigningKey::<Sha2_128f>::slh_keygen_internal(&bytes[..16], &bytes[16..32], &bytes[32..48]);
    PQKeyPair {
        public_key: key.verifying_key().to_vec(),
        secret_key: SecretBox::new(key.to_vec().into_boxed_slice()),
        algorithm: PQAlgorithm::SLHDSASHA2128F,
    }
}

pub(super) fn sign(pair: &PQKeyPair, message: &[u8]) -> Result<Vec<u8>, HybridSignError> {
    let key = SigningKey::<Sha2_128f>::try_from(pair.secret_key.expose_secret())
        .map_err(|_| HybridSignError::InvalidSecretKey(ErrSection::PQ))?;
    if key.verifying_key().to_vec() != pair.public_key {
        return Err(HybridSignError::InvalidSecretKey(ErrSection::PQ));
    }
    let mut randomness = Zeroizing::new([0u8; 16]);
    rand::rngs::SysRng
        .try_fill_bytes(&mut *randomness)
        .map_err(|_| HybridSignError::Signing(ErrSection::PQ))?;
    let signature = key
        .try_sign_with_context(message, CONTEXT, Some(&*randomness))
        .map_err(|_| HybridSignError::Signing(ErrSection::PQ))?;
    key.verifying_key()
        .try_verify_with_context(message, CONTEXT, &signature)
        .map_err(|_| HybridSignError::Signing(ErrSection::PQ))?;
    Ok(signature.to_vec())
}

pub(super) fn verify(
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<bool, HybridSignError> {
    let key = VerifyingKey::<Sha2_128f>::try_from(public_key)
        .map_err(|_| HybridSignError::InvalidPublicKey(ErrSection::PQ))?;
    let Ok(signature) = Signature::<Sha2_128f>::try_from(signature) else {
        return Ok(false);
    };
    Ok(key
        .try_verify_with_context(message, CONTEXT, &signature)
        .is_ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signature_requires_sare_context() {
        let pair = keypair_from_seed(&Seed::generate());
        let message = b"test digest";
        let bytes = sign(&pair, message).unwrap();
        let key = VerifyingKey::<Sha2_128f>::try_from(pair.public_key.as_slice()).unwrap();
        let signature = Signature::try_from(bytes.as_slice()).unwrap();
        key.try_verify_with_context(message, b"SARE/SLH-DSA-SHA2-128f/v1", &signature)
            .unwrap();
        assert!(
            key.try_verify_with_context(message, b"", &signature)
                .is_err()
        );
        assert!(!verify(&pair.public_key, message, &bytes[1..]).unwrap());
        assert!(verify(&pair.public_key[1..], message, &bytes).is_err());
    }
}
