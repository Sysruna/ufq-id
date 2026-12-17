pub mod crypto_sig;
pub mod error;
pub mod ffi;
pub mod keys;
pub mod policy_guard;
pub mod ratchet;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::UfqError;
    use crate::keys::{decrypt_e2ee_payload, derive_root_seed, encrypt_e2ee_payload, MlKem768Session, SecretSeed};
    use crate::policy_guard::{AllowListPolicyGuard, AuthZenRequest, PolicyGuard};
    use crate::ratchet::{derive_step, HybridRatchet};
    use serde::Deserialize;

    #[derive(Deserialize)]
    struct VectorFile {
        root_seed_vector: RootSeedVec,
        vectors: Vec<StepVec>,
    }

    #[derive(Deserialize)]
    struct RootSeedVec {
        input_k_init: String,
        input_shared_secret: String,
        expected_root_seed_s0: String,
    }

    #[derive(Deserialize)]
    struct StepVec {
        vector_id: String,
        input_seed_s0: String,
        time_bucket_tb: u64,
        counter_n: u64,
        expected_id_n: String,
        expected_next_seed: String,
    }

    #[test]
    fn test_cross_language_json_vectors() {
        let raw = include_str!("../../../test-vectors/v0.1.0-draft.vectors.json");
        let vf: VectorFile = serde_json::from_str(raw).expect("valid vectors json");

        let k_init = hex::decode(&vf.root_seed_vector.input_k_init).unwrap();
        let ss_vec = hex::decode(&vf.root_seed_vector.input_shared_secret).unwrap();
        let mut ss = [0u8; 32];
        ss.copy_from_slice(&ss_vec);

        let s0 = derive_root_seed(&ss, &k_init);
        assert_eq!(hex::encode(s0.as_bytes()), vf.root_seed_vector.expected_root_seed_s0);

        for v in &vf.vectors {
            let s_bytes = hex::decode(&v.input_seed_s0).unwrap();
            let mut s_arr = [0u8; 32];
            s_arr.copy_from_slice(&s_bytes);

            let (id_n, next_seed) = derive_step(&s_arr, v.time_bucket_tb, v.counter_n);
            assert_eq!(id_n, v.expected_id_n, "ID mismatch on {}", v.vector_id);
            assert_eq!(
                hex::encode(next_seed.as_bytes()),
                v.expected_next_seed,
                "next_seed mismatch on {}",
                v.vector_id
            );
        }
    }

    #[test]
    fn test_ml_kem_768_and_e2ee_roundtrip() {
        let (_ek, _ct, ss_sender, ss_receiver) = MlKem768Session::generate_and_encapsulate().unwrap();
        assert_eq!(ss_sender.as_bytes(), ss_receiver.as_bytes());

        let k_init = b"one-time-k-init-token";
        let root_seed = derive_root_seed(ss_sender.as_bytes(), k_init);
        let (id_n, _) = derive_step(root_seed.as_bytes(), 59915600, 0);

        let msg = b"sensitive agent payload";
        let (ct, nonce) = encrypt_e2ee_payload(&root_seed, &id_n, msg).unwrap();
        let pt = decrypt_e2ee_payload(&root_seed, &id_n, &nonce, &ct).unwrap();
        assert_eq!(pt, msg);

        // Wrong AAD (different ID_n) must fail decryption
        assert!(decrypt_e2ee_payload(&root_seed, "ufq1_wrong_aad", &nonce, &ct).is_err());
    }

    #[test]
    fn test_ratchet_monotonic_and_destroy_zeroize() {
        let seed = SecretSeed::from_bytes([7u8; 32]);
        let mut ratchet = HybridRatchet::new(seed);
        let id0 = ratchet.next_id(100, 0).unwrap();
        assert!(id0.starts_with("ufq1_"));

        // Replay same counter must fail with 401
        assert!(matches!(
            ratchet.next_id(100, 0),
            Err(UfqError::ReplayOrInvalidSignature)
        ));

        let id1 = ratchet.next_id(100, 1).unwrap();
        assert_ne!(id0, id1);

        ratchet.destroy();
        assert!(ratchet.is_destroyed());
        assert!(matches!(ratchet.next_id(100, 2), Err(UfqError::Destroyed)));
    }

    #[test]
    fn test_signatures_and_authzen_policy() {
        let (ed_sk, ed_vk) = crypto_sig::ed25519_generate();
        let sig = crypto_sig::ed25519_sign(&ed_sk, b"ufq1_test");
        crypto_sig::ed25519_verify(&ed_vk, b"ufq1_test", &sig).unwrap();
        assert!(crypto_sig::ed25519_verify(&ed_vk, b"tampered", &sig).is_err());

        let (ec_sk, ec_vk) = crypto_sig::ecdsa_p256_generate();
        let ec_sig = crypto_sig::ecdsa_p256_sign(&ec_sk, b"ufq1_test");
        crypto_sig::ecdsa_p256_verify(&ec_vk, b"ufq1_test", &ec_sig).unwrap();

        let guard = AllowListPolicyGuard::new(vec!["tool:invoke".into()]);
        let ok = guard
            .evaluate(&AuthZenRequest {
                subject_type: "agent".into(),
                subject_id: "agent-1".into(),
                action: "tool:invoke".into(),
                resource_type: "endpoint".into(),
                resource_id: "/v1/verify".into(),
            })
            .unwrap();
        assert!(ok.decision);
    }

    #[test]
    fn test_rfc9457_problem_details() {
        let p422 = UfqError::WindowOutOfSync.to_problem_details(Some("/v1/verify".into()));
        assert_eq!(p422.status, 422);
        assert_eq!(p422.resync_url.as_deref(), Some("/v1/resync"));

        let p409 = UfqError::AlreadyClaimed.to_problem_details(None);
        assert_eq!(p409.status, 409);

        let p401 = UfqError::ReplayOrInvalidSignature.to_problem_details(None);
        assert_eq!(p401.status, 401);
    }
}
