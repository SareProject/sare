//! Draft FN-DSA-512, pinned to fn-dsa 0.4.0 for wire compatibility.
use super::{PQAlgorithm, PQKeyPair, error::*, falcon::FalconRng};
use crate::seed::Seed;
use fn_dsa_draft::{
    DomainContext, FN_DSA_LOGN_512, HASH_ID_RAW, KeyPairGenerator, KeyPairGenerator512, SigningKey,
    SigningKey512, VerifyingKey, VerifyingKey512,
};
use rand::TryRng;
use secrecy::{ExposeSecret, SecretBox};
use zeroize::Zeroizing;

const KEYGEN: &[u8] = b"SARE/FN-DSA-512/draft-0.4/keygen/v1";
const SIGNING: &[u8] = b"SARE/FN-DSA-512/draft-0.4/signing-rng/v1";
const CONTEXT: DomainContext = DomainContext(b"SARE/FN-DSA-512/draft-0.4/v1");
pub(super) const PUBLIC_SIZE: usize = fn_dsa_draft::vrfy_key_size(FN_DSA_LOGN_512);
pub(super) const SIGNATURE_SIZE: usize = fn_dsa_draft::signature_size(FN_DSA_LOGN_512);

pub(super) fn keypair_from_seed(seed: &Seed) -> PQKeyPair {
    let child = seed.derive_32bytes_child_seed(Some(KEYGEN));
    let mut rng = FalconRng::new(KEYGEN, child.expose_secret());
    let mut secret_key =
        SecretBox::new(vec![0; fn_dsa_draft::sign_key_size(FN_DSA_LOGN_512)].into_boxed_slice());
    let mut public_key = vec![0; PUBLIC_SIZE];
    use secrecy::ExposeSecretMut;
    KeyPairGenerator512::default().keygen(
        FN_DSA_LOGN_512,
        &mut rng,
        secret_key.expose_secret_mut(),
        &mut public_key,
    );
    PQKeyPair {
        public_key,
        secret_key,
        algorithm: PQAlgorithm::FNDSA512,
    }
}

pub(super) fn sign(pair: &PQKeyPair, message: &[u8]) -> Result<Vec<u8>, HybridSignError> {
    let mut key = SigningKey512::decode(pair.secret_key.expose_secret())
        .ok_or(HybridSignError::InvalidSecretKey(ErrSection::PQ))?;
    let mut recovered = vec![0; PUBLIC_SIZE];
    key.to_verifying_key(&mut recovered);
    if recovered != pair.public_key {
        return Err(HybridSignError::InvalidSecretKey(ErrSection::PQ));
    }
    let mut entropy = Zeroizing::new([0u8; 64]);
    rand::rngs::SysRng
        .try_fill_bytes(&mut *entropy)
        .map_err(|_| HybridSignError::Signing(ErrSection::PQ))?;
    let mut rng = FalconRng::new(SIGNING, &*entropy);
    let mut signature = vec![0; SIGNATURE_SIZE];
    key.sign(&mut rng, &CONTEXT, &HASH_ID_RAW, message, &mut signature)
        .ok_or(HybridSignError::Signing(ErrSection::PQ))?;
    if !verify(&pair.public_key, message, &signature)? {
        return Err(HybridSignError::Signing(ErrSection::PQ));
    }
    Ok(signature)
}

pub(super) fn verify(
    public: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<bool, HybridSignError> {
    let key =
        VerifyingKey512::decode(public).ok_or(HybridSignError::InvalidPublicKey(ErrSection::PQ))?;
    Ok(signature.len() == SIGNATURE_SIZE && key.verify(signature, &CONTEXT, &HASH_ID_RAW, message))
}

#[test]
fn compact_signatures_bind_message_and_context() {
    let seed = Seed::generate();
    let pair = keypair_from_seed(&seed);
    assert_eq!(pair.public_key.len(), 897);
    assert_eq!(pair.public_key, keypair_from_seed(&seed).public_key);
    assert_ne!(
        pair.public_key,
        super::falcon::keypair_from_seed(&seed).public_key
    );
    let sig = sign(&pair, b"test").unwrap();
    assert_eq!(sig.len(), 666);
    assert_ne!(sig, sign(&pair, b"test").unwrap());
    assert!(!verify(&pair.public_key, b"other", &sig).unwrap());
    assert!(!verify(&pair.public_key, b"test", &sig[..665]).unwrap());
    let key = VerifyingKey512::decode(&pair.public_key).unwrap();
    assert!(!key.verify(&sig, &fn_dsa_draft::DOMAIN_NONE, &HASH_ID_RAW, b"test"));
}
