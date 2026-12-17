use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use ml_kem::{
    kem::{Decapsulate, Encapsulate},
    EncodedSizeUser, KemCore, MlKem768,
};
use rand_core::{OsRng, RngCore};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::UfqError;

pub const CTX_ROOT_SEED: &str = "ufq-id v0.1.0 root_seed";
pub const CTX_E2EE_KEY: &str = "ufq-id v0.1.0 e2ee_key";

/// 32-byte secret seed automatically wiped from memory on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SecretSeed {
    bytes: [u8; 32],
}

impl SecretSeed {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self { bytes }
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.bytes
    }

    pub fn zeroize_now(&mut self) {
        self.bytes.zeroize();
    }
}

/// Never emit raw key bytes in Debug output.
impl std::fmt::Debug for SecretSeed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretSeed([REDACTED])")
    }
}

/// Derive agent-isolated root seed S_0 from ML-KEM-768 shared secret and K_init.
pub fn derive_root_seed(shared_secret: &[u8; 32], k_init: &[u8]) -> SecretSeed {
    let mut material = Vec::with_capacity(32 + k_init.len());
    material.extend_from_slice(shared_secret);
    material.extend_from_slice(k_init);
    let derived = blake3::derive_key(CTX_ROOT_SEED, &material);
    material.zeroize();
    SecretSeed::from_bytes(derived)
}

/// ML-KEM-768 (FIPS 203) key exchange helper for POST /v1/claim TOFU onboarding.
pub struct MlKem768Session;

impl MlKem768Session {
    /// Generates an ML-KEM-768 keypair and executes an encapsulation/decapsulation roundtrip
    /// returning `(encapsulation_key_bytes, ciphertext_bytes, shared_secret)`.
    pub fn generate_and_encapsulate() -> Result<(Vec<u8>, Vec<u8>, SecretSeed, SecretSeed), UfqError>
    {
        let (dk, ek) = MlKem768::generate(&mut OsRng);
        let (ct, ss_sender) = ek
            .encapsulate(&mut OsRng)
            .map_err(|_| UfqError::CryptoFailure)?;
        let ss_receiver = dk
            .decapsulate(&ct)
            .map_err(|_| UfqError::CryptoFailure)?;

        let mut s_arr = [0u8; 32];
        s_arr.copy_from_slice(ss_sender.as_slice());
        let mut r_arr = [0u8; 32];
        r_arr.copy_from_slice(ss_receiver.as_slice());

        let ek_bytes = ek.as_bytes().to_vec();
        let ct_bytes = ct.as_slice().to_vec();
        Ok((
            ek_bytes,
            ct_bytes,
            SecretSeed::from_bytes(s_arr),
            SecretSeed::from_bytes(r_arr),
        ))
    }
}

/// Encrypt sensitive payload separately from plaintext ufq1_ routing using XChaCha20-Poly1305.
/// AAD is bound to the active identifier `id_n`.
pub fn encrypt_e2ee_payload(
    seed: &SecretSeed,
    id_n: &str,
    plaintext: &[u8],
) -> Result<(Vec<u8>, [u8; 24]), UfqError> {
    let mut key_bytes = blake3::derive_key(CTX_E2EE_KEY, seed.as_bytes());
    let cipher = XChaCha20Poly1305::new((&key_bytes).into());
    key_bytes.zeroize();

    let mut nonce_bytes = [0u8; 24];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = XNonce::from_slice(&nonce_bytes);

    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad: id_n.as_bytes(),
            },
        )
        .map_err(|_| UfqError::CryptoFailure)?;

    Ok((ciphertext, nonce_bytes))
}

/// Decrypt E2EE payload using XChaCha20-Poly1305 with `id_n` AAD binding.
pub fn decrypt_e2ee_payload(
    seed: &SecretSeed,
    id_n: &str,
    nonce_bytes: &[u8; 24],
    ciphertext: &[u8],
) -> Result<Vec<u8>, UfqError> {
    let mut key_bytes = blake3::derive_key(CTX_E2EE_KEY, seed.as_bytes());
    let cipher = XChaCha20Poly1305::new((&key_bytes).into());
    key_bytes.zeroize();

    let nonce = XNonce::from_slice(nonce_bytes);
    cipher
        .decrypt(
            nonce,
            Payload {
                msg: ciphertext,
                aad: id_n.as_bytes(),
            },
        )
        .map_err(|_| UfqError::CryptoFailure)
}
