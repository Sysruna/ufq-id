import json
from pathlib import Path
import pytest
from ufq_id import DEFAULT_BUCKET_SECONDS, DEFAULT_MAX_COUNTER_DRIFT, DynamicIdEngine, derive_resync_proof, derive_root_seed, derive_step

VECTORS_PATH = Path(__file__).resolve().parents[3] / "test-vectors" / "v0.1.0-draft.vectors.json"


def test_cross_language_vectors():
    vf = json.loads(VECTORS_PATH.read_text(encoding="utf-8"))
    k_init = bytes.fromhex(vf["root_seed_vector"]["input_k_init"])
    ss = bytes.fromhex(vf["root_seed_vector"]["input_shared_secret"])
    s0 = derive_root_seed(ss, k_init)
    assert s0.hex() == vf["root_seed_vector"]["expected_root_seed_s0"]

    engine = DynamicIdEngine()
    engine.claim_first_use(k_init, ss)

    for v in vf["vectors"]:
        id_n, next_seed = derive_step(bytes.fromhex(v["input_seed_s0"]), v["time_bucket_tb"], v["counter_n"])
        assert id_n == v["expected_id_n"]
        assert next_seed.hex() == v["expected_next_seed"]
        assert engine.next_id(v["time_bucket_tb"], v["counter_n"]) == v["expected_id_n"]

    with pytest.raises(ValueError):
        engine.next_id(59915602, 42)

    engine.destroy()
    with pytest.raises(RuntimeError):
        engine.next_id(59915602, 43)


def test_constants_and_resync_proof_parity():
    assert DEFAULT_BUCKET_SECONDS == 30
    assert DEFAULT_MAX_COUNTER_DRIFT == 64
    seed = bytes.fromhex("01" * 32)
    proof = derive_resync_proof(seed, 59915600, 10)
    assert len(proof) == 64
    assert proof == derive_resync_proof(seed, 59915600, 10)
    assert proof != derive_resync_proof(seed, 59915600, 11)
