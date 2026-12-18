import tempfile
import unittest
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from ufq_id import PersistentUfqStore, derive_resync_proof, should_rotate_from_response


class TestPersistentUfqStore(unittest.TestCase):
    def test_rotation_decision_honors_header_over_status(self):
        self.assertTrue(should_rotate_from_response(403, {"X-UFQ-Rotated": "1"}))
        self.assertTrue(should_rotate_from_response(404, {"x-ufq-rotated": "1"}))
        self.assertFalse(should_rotate_from_response(200, {"X-UFQ-Rotated": "0"}))
        self.assertTrue(should_rotate_from_response(403, {}))
        self.assertFalse(should_rotate_from_response(401, {}))
        self.assertFalse(should_rotate_from_response(422, {}))
        self.assertFalse(should_rotate_from_response(503, {}))

    def test_pending_journal_commit_rollback_and_recovery(self):
        with tempfile.TemporaryDirectory() as tmp:
            state_file = Path(tmp) / "ufq_state.json"
            store = PersistentUfqStore(state_file)
            root_seed = "11" * 32
            store.initialize("ufqs_test_1", root_seed, counter=-1, last_tb=100)

            step0 = store.begin_request(time_bucket_tb=100)
            self.assertEqual(step0.counter, 0)
            self.assertEqual(step0.tb, 100)
            self.assertIsNotNone(store.recover_pending())

            # Simulate 403 forbidden with X-UFQ-Rotated: 1 -> must commit!
            self.assertTrue(store.finish_request(403, {"X-UFQ-Rotated": "1"}))
            st = store.read_state()
            self.assertEqual(st["counter"], 0)
            self.assertEqual(st["seed_hex"], step0.next_seed_hex)
            self.assertIsNone(st["pending"])

            # Simulate 401 with X-UFQ-Rotated: 0 -> must rollback!
            step1 = store.begin_request(time_bucket_tb=101)
            self.assertFalse(store.finish_request(401, {"X-UFQ-Rotated": "0"}))
            st2 = store.read_state()
            self.assertEqual(st2["counter"], 0)
            self.assertEqual(st2["seed_hex"], step0.next_seed_hex)

            # Simulate timeout leaving pending step -> resync payload uses pending seed cleanly
            step1_retry = store.begin_request(time_bucket_tb=101)
            payload = store.build_resync_payload(new_tb=105, use_pending_seed=True)
            expected = derive_resync_proof(bytes.fromhex(step1_retry.next_seed_hex), 105, 2)
            self.assertEqual(payload["proof"], expected)
            self.assertEqual(payload["new_counter"], 2)


if __name__ == "__main__":
    unittest.main()
