use ed25519_dalek::{Signature as EdSig, Signer, SigningKey, Verifier, VerifyingKey};
use p256::ecdsa::{
    signature::Signer as P256Signer, signature::Verifier as P256Verifier, Signature as EcdsaSig,
    SigningKey as EcdsaSigningKey, VerifyingKey as EcdsaVerifyingKey,
};
use rand_core::OsRng;

use crate::error::UfqError;

pub fn ed25519_generate() -> (SigningKey, VerifyingKey) {
    let sk = SigningKey::generate(&mut OsRng);
    let vk = sk.verifying_key();
    (sk, vk)
}

pub fn ed25519_sign(sk: &SigningKey, msg: &[u8]) -> [u8; 64] {
    sk.sign(msg).to_bytes()
}

pub fn ed25519_verify(vk: &VerifyingKey, msg: &[u8], sig_bytes: &[u8; 64]) -> Result<(), UfqError> {
    let sig = EdSig::from_bytes(sig_bytes);
    vk.verify(msg, &sig)
        .map_err(|_| UfqError::ReplayOrInvalidSignature)
}

pub fn ecdsa_p256_generate() -> (EcdsaSigningKey, EcdsaVerifyingKey) {
    let sk = EcdsaSigningKey::random(&mut OsRng);
    let vk = *sk.verifying_key();
    (sk, vk)
}

pub fn ecdsa_p256_sign(sk: &EcdsaSigningKey, msg: &[u8]) -> Vec<u8> {
    let sig: EcdsaSig = sk.sign(msg);
    sig.to_bytes().to_vec()
}

pub fn ecdsa_p256_verify(
    vk: &EcdsaVerifyingKey,
    msg: &[u8],
    sig_bytes: &[u8],
) -> Result<(), UfqError> {
    let sig = EcdsaSig::from_slice(sig_bytes).map_err(|_| UfqError::ReplayOrInvalidSignature)?;
    vk.verify(msg, &sig)
        .map_err(|_| UfqError::ReplayOrInvalidSignature)
}
