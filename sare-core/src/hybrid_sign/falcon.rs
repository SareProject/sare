//! Original round-3 Falcon-512 (padded encoding), NOT prospective FN-DSA.
//!
//! `fn-dsa` is deliberately pinned to 0.3.0: 0.4 removed original-Falcon mode.
//! The upstream signer and key generator zeroize their contexts on drop.

use super::{PQAlgorithm, PQKeyPair, error::*};
use crate::seed::Seed;
use fn_dsa::{
    DOMAIN_NONE, FN_DSA_LOGN_512, HASH_ID_ORIGINAL_FALCON, KeyPairGenerator, KeyPairGenerator512,
    SigningKey, SigningKey512, VerifyingKey, VerifyingKey512,
};
use rand_core::{CryptoRng, RngCore};
use secrecy::{ExposeSecret, SecretBox};
use shake::{
    Shake256, Shake256Reader,
    digest::{ExtendableOutput, Update, XofReader},
};
use zeroize::Zeroizing;

const KEYGEN_DOMAIN: &[u8] = b"SARE/Falcon512/keygen/v1";
const SIGNING_RNG_DOMAIN: &[u8] = b"SARE/Falcon512/signing-rng/v1";
pub(super) const PUBLIC_KEY_SIZE: usize = fn_dsa::vrfy_key_size(FN_DSA_LOGN_512);
const SECRET_KEY_SIZE: usize = fn_dsa::sign_key_size(FN_DSA_LOGN_512);
pub(super) const SIGNATURE_SIZE: usize = fn_dsa::signature_size(FN_DSA_LOGN_512);

/// Bridge to Falcon's infallible rand_core 0.6 interface. Only instantiated
/// with a secret derived seed (keygen) or fresh OS entropy (signing). SHAKE's
/// state is cleared on drop through its explicitly enabled `zeroize` feature.
pub(super) struct FalconRng(Shake256Reader);

impl FalconRng {
    pub(super) fn new(domain: &[u8], seed: &[u8]) -> Self {
        let mut shake = Shake256::default();
        shake.update(domain);
        shake.update(seed);
        Self(shake.finalize_xof())
    }
}

impl CryptoRng for FalconRng {}

impl RngCore for FalconRng {
    fn next_u32(&mut self) -> u32 {
        let mut bytes = [0; 4];
        self.fill_bytes(&mut bytes);
        u32::from_le_bytes(bytes)
    }

    fn next_u64(&mut self) -> u64 {
        let mut bytes = [0; 8];
        self.fill_bytes(&mut bytes);
        u64::from_le_bytes(bytes)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        self.0.read(dest);
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

pub(super) fn keypair_from_seed(seed: &Seed) -> PQKeyPair {
    let child_seed = seed.derive_32bytes_child_seed(Some(KEYGEN_DOMAIN));
    let mut rng = FalconRng::new(KEYGEN_DOMAIN, child_seed.expose_secret());
    let mut secret_key = Zeroizing::new(vec![0; SECRET_KEY_SIZE]);
    let mut public_key = vec![0; PUBLIC_KEY_SIZE];
    KeyPairGenerator512::default().keygen(
        FN_DSA_LOGN_512,
        &mut rng,
        &mut secret_key,
        &mut public_key,
    );
    PQKeyPair {
        public_key,
        secret_key: SecretBox::new(secret_key.to_vec().into()),
        algorithm: PQAlgorithm::Falcon512,
    }
}

pub(super) fn sign(keypair: &PQKeyPair, message: &[u8]) -> Result<Vec<u8>, HybridSignError> {
    sign_with_entropy_source(keypair, message, &mut rand::rngs::SysRng)
}

fn sign_with_entropy_source<R: rand::TryCryptoRng + ?Sized>(
    keypair: &PQKeyPair,
    message: &[u8],
    entropy_source: &mut R,
) -> Result<Vec<u8>, HybridSignError> {
    let mut signing_key = SigningKey512::decode(keypair.secret_key.expose_secret())
        .ok_or(HybridSignError::InvalidSecretKey(ErrSection::PQ))?;
    let public_key = decode_public_key(&keypair.public_key)?;
    let mut recovered_public = vec![0; PUBLIC_KEY_SIZE];
    signing_key.to_verifying_key(&mut recovered_public);
    if recovered_public != keypair.public_key {
        return Err(HybridSignError::InvalidSecretKey(ErrSection::PQ));
    }

    // Acquire all external entropy fallibly before entering the older,
    // infallible RNG API. The secret sampler stream is NOT derived from the
    // public nonce: each signature gets an independent 64-byte OS seed.
    let mut entropy = Zeroizing::new([0u8; 64]);
    entropy_source
        .try_fill_bytes(&mut *entropy)
        .map_err(|_| HybridSignError::Signing(ErrSection::PQ))?;
    let mut rng = FalconRng::new(SIGNING_RNG_DOMAIN, &*entropy);
    let mut signature = vec![0; SIGNATURE_SIZE];
    signing_key.sign(
        &mut rng,
        &DOMAIN_NONE,
        &HASH_ID_ORIGINAL_FALCON,
        message,
        &mut signature,
    );

    // Detect some signing faults before releasing output. This is not complete
    // protection against fault attacks, and does not imply an audited signer.
    if !public_key.verify(&signature, &DOMAIN_NONE, &HASH_ID_ORIGINAL_FALCON, message) {
        return Err(HybridSignError::Signing(ErrSection::PQ));
    }
    Ok(signature)
}

fn decode_public_key(public_key: &[u8]) -> Result<VerifyingKey512, HybridSignError> {
    VerifyingKey512::decode(public_key).ok_or(HybridSignError::InvalidPublicKey(ErrSection::PQ))
}

pub(super) fn verify(
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<bool, HybridSignError> {
    let public_key = decode_public_key(public_key)?;
    // Accept only the selected padded format, not variable-length Falcon or
    // signatures/keys for other parameter sets (including toy degrees).
    if signature.len() != SIGNATURE_SIZE {
        return Ok(false);
    }
    Ok(public_key.verify(signature, &DOMAIN_NONE, &HASH_ID_ORIGINAL_FALCON, message))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hybrid_sign::PQSignature;
    use base64::prelude::*;
    use sha2::{Digest, Sha256};

    #[test]
    fn deterministic_keys_and_rng() {
        let seed = Seed::new(SecretBox::new(vec![42; 128].into()));
        let first = keypair_from_seed(&seed);
        let second = keypair_from_seed(&seed);
        assert_eq!(first.algorithm, PQAlgorithm::Falcon512);
        assert_eq!(first.public_key.len(), 897);
        assert_eq!(first.secret_key.expose_secret().len(), 1281);
        assert_eq!(first.public_key, second.public_key);
        assert_eq!(
            first.secret_key.expose_secret(),
            second.secret_key.expose_secret()
        );
        let other = keypair_from_seed(&Seed::new(SecretBox::new(vec![43; 128].into())));
        assert_ne!(first.public_key, other.public_key);
        // Pin the master-seed-to-public-key mapping across dependency updates.
        assert_eq!(
            BASE64_STANDARD.encode(Sha256::digest(&first.public_key)),
            "77ZcRNPsjZ2Ir45mOO+pvKyzRgtXdTN7RLaZpHQW5M0="
        );

        let mut rng = FalconRng::new(KEYGEN_DOMAIN, &[42; 32]);
        let mut stream = [0; 20];
        rng.fill_bytes(&mut stream);
        let mut rng = FalconRng::new(KEYGEN_DOMAIN, &[42; 32]);
        assert_eq!(rng.next_u32().to_le_bytes(), stream[..4]);
        assert_eq!(rng.next_u64().to_le_bytes(), stream[4..12]);
        let mut rest = [0; 8];
        rng.try_fill_bytes(&mut rest).unwrap();
        assert_eq!(rest, stream[12..]);
        let mut different = [0; 20];
        FalconRng::new(SIGNING_RNG_DOMAIN, &[42; 32]).fill_bytes(&mut different);
        assert_ne!(stream, different);
    }

    #[test]
    fn signatures_use_padded_original_falcon_and_sare_prehash() {
        let keypair = keypair_from_seed(&Seed::generate());
        let signer = PQSignature::new(&keypair);
        for message in [&b""[..], &b"Falcon message"[..]] {
            let first = signer.hash_and_sign(message).unwrap();
            let second = signer.hash_and_sign(message).unwrap();
            assert_eq!(first.len(), 666);
            assert_eq!(first[0], 0x39);
            assert_ne!(first, second);
            assert!(
                PQSignature::hash_and_verify(
                    &keypair.algorithm,
                    &keypair.public_key,
                    message,
                    &first
                )
                .unwrap()
            );
            assert!(
                !PQSignature::hash_and_verify(
                    &keypair.algorithm,
                    &keypair.public_key,
                    b"changed",
                    &first
                )
                .unwrap()
            );
            let public = decode_public_key(&keypair.public_key).unwrap();
            let digest = sha3::Sha3_256::digest(message);
            assert!(public.verify(&first, &DOMAIN_NONE, &HASH_ID_ORIGINAL_FALCON, &digest));
            assert!(!public.verify(&first, &DOMAIN_NONE, &fn_dsa::HASH_ID_RAW, &digest));
            assert!(!public.verify(&first, &DOMAIN_NONE, &HASH_ID_ORIGINAL_FALCON, message));
            let mut tampered = first;
            tampered[50] ^= 1;
            assert!(
                !PQSignature::hash_and_verify(
                    &keypair.algorithm,
                    &keypair.public_key,
                    message,
                    &tampered
                )
                .unwrap()
            );
        }
    }

    #[test]
    fn malformed_inputs_wrong_keys_and_parameter_sets_are_rejected() {
        let mut keypair = keypair_from_seed(&Seed::generate());
        let signature = sign(&keypair, b"message").unwrap();
        for length in [0, 1, 896, 898, 1793] {
            assert!(verify(&vec![0; length], b"message", &signature).is_err());
        }
        assert!(verify(&vec![0xff; 897], b"message", &signature).is_err());
        for length in [0, 1, 665, 667, 1280, 3309] {
            assert!(!verify(&keypair.public_key, b"message", &vec![0; length]).unwrap());
        }
        assert!(!verify(&keypair.public_key, b"message", &vec![0xff; 666]).unwrap());
        let mut wrong_degree = keypair.public_key.clone();
        wrong_degree[0] = 0x0a;
        assert!(verify(&wrong_degree, b"message", &signature).is_err());
        let other = keypair_from_seed(&Seed::generate());
        assert!(!verify(&other.public_key, b"message", &signature).unwrap());
        keypair.public_key = other.public_key;
        assert!(matches!(
            sign(&keypair, b"message"),
            Err(HybridSignError::InvalidSecretKey(_))
        ));
        for length in [0, 1, 1280, 1282, 2305] {
            keypair.secret_key = SecretBox::new(vec![0; length].into());
            assert!(matches!(
                sign(&keypair, b"message"),
                Err(HybridSignError::InvalidSecretKey(_))
            ));
        }
    }

    #[test]
    fn original_falcon_known_answer() {
        let public_key = BASE64_STANDARD
            .decode(include_str!("testdata/falcon512-public.b64").trim())
            .unwrap();
        let mut signature = BASE64_STANDARD
            .decode(include_str!("testdata/falcon512-signature.b64").trim())
            .unwrap();
        let message = BASE64_STANDARD.decode("29cRUdepuDsLbiVWrIJCJQ==").unwrap();
        assert!(
            PQSignature::verify(&PQAlgorithm::Falcon512, &public_key, &message, &signature)
                .unwrap()
        );
        // This vector signs raw input, not SARE's SHA3-256 prehash.
        assert!(
            !PQSignature::hash_and_verify(
                &PQAlgorithm::Falcon512,
                &public_key,
                &message,
                &signature
            )
            .unwrap()
        );
        let mut tampered_message = message.clone();
        tampered_message[0] ^= 1;
        assert!(!verify(&public_key, &tampered_message, &signature).unwrap());
        // Even mathematically irrelevant nonzero padding must be rejected.
        signature[SIGNATURE_SIZE - 1] ^= 1;
        assert!(!verify(&public_key, &message, &signature).unwrap());
    }

    #[test]
    fn os_entropy_failure_is_a_signing_error() {
        struct FailingRng;
        impl rand::TryRng for FailingRng {
            type Error = std::io::Error;
            fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
                Err(std::io::Error::other("no entropy"))
            }
            fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
                Err(std::io::Error::other("no entropy"))
            }
            fn try_fill_bytes(&mut self, _: &mut [u8]) -> Result<(), Self::Error> {
                Err(std::io::Error::other("no entropy"))
            }
        }
        impl rand::TryCryptoRng for FailingRng {}
        let keypair = keypair_from_seed(&Seed::generate());
        assert!(matches!(
            sign_with_entropy_source(&keypair, b"message", &mut FailingRng),
            Err(HybridSignError::Signing(ErrSection::PQ))
        ));
    }
}
