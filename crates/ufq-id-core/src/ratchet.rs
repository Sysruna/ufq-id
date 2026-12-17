use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use zeroize::Zeroize;

use crate::error::UfqError;
use crate::keys::SecretSeed;

pub const CTX_ID: &str = "ufq-id v0.1.0 id";
pub const CTX_NEXT_SEED: &str = "ufq-id v0.1.0 next_seed";
pub const CTX_RESYNC: &str = "ufq-id v0.1.0 resync";
pub const ID_PREFIX: &str = "ufq1_";
pub const DEFAULT_BUCKET_SECONDS: u64 = 30;
pub const DEFAULT_MAX_COUNTER_DRIFT: u64 = 64;

/// Pure deterministic single-step ratchet derivation (stateless).
pub fn derive_step(seed: &[u8; 32], time_bucket_tb: u64, counter_n: u64) -> (String, SecretSeed) {
    let mut material = [0u8; 48];
    material[0..32].copy_from_slice(seed);
    material[32..40].copy_from_slice(&time_bucket_tb.to_be_bytes());
    material[40..48].copy_from_slice(&counter_n.to_be_bytes());

    let id_full = blake3::derive_key(CTX_ID, &material);
    let id_str = format!("{}{}", ID_PREFIX, URL_SAFE_NO_PAD.encode(&id_full[..20]));

    let next_seed_bytes = blake3::derive_key(CTX_NEXT_SEED, &material);
    material.zeroize();

    (id_str, SecretSeed::from_bytes(next_seed_bytes))
}

/// Deterministic proof for POST /v1/resync.
pub fn derive_resync_proof(seed: &[u8; 32], new_tb: u64, new_counter: u64) -> [u8; 32] {
    let mut material = [0u8; 48];
    material[0..32].copy_from_slice(seed);
    material[32..40].copy_from_slice(&new_tb.to_be_bytes());
    material[40..48].copy_from_slice(&new_counter.to_be_bytes());
    let proof = blake3::derive_key(CTX_RESYNC, &material);
    material.zeroize();
    proof
}

/// Stateful forward-secret hybrid ratchet engine.
/// Immediately zeroizes S_n upon advancing to S_{n+1}.
pub struct HybridRatchet {
    seed: Option<SecretSeed>,
    last_counter: Option<u64>,
    destroyed: bool,
}

impl HybridRatchet {
    pub fn new(root_seed: SecretSeed) -> Self {
        Self {
            seed: Some(root_seed),
            last_counter: None,
            destroyed: false,
        }
    }

    /// Advances the ratchet by deriving ID_n and S_{n+1}, immediately wiping S_n.
    pub fn next_id(&mut self, time_bucket_tb: u64, counter_n: u64) -> Result<String, UfqError> {
        if self.destroyed {
            return Err(UfqError::Destroyed);
        }
        if let Some(prev) = self.last_counter {
            if counter_n <= prev {
                return Err(UfqError::ReplayOrInvalidSignature);
            }
        }
        let mut old_seed = self.seed.take().ok_or(UfqError::Destroyed)?;
        let (id_n, next_seed) = derive_step(old_seed.as_bytes(), time_bucket_tb, counter_n);
        old_seed.zeroize_now();
        drop(old_seed);

        self.seed = Some(next_seed);
        self.last_counter = Some(counter_n);
        Ok(id_n)
    }

    pub fn destroy(&mut self) {
        if let Some(mut s) = self.seed.take() {
            s.zeroize_now();
        }
        self.destroyed = true;
    }

    pub fn is_destroyed(&self) -> bool {
        self.destroyed
    }
}

impl Drop for HybridRatchet {
    fn drop(&mut self) {
        self.destroy();
    }
}
