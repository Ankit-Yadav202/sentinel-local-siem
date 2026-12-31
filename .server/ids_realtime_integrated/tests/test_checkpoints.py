import json
import os
import tempfile
import unittest

from collector.checkpoints import CheckpointError, CheckpointStore


class CheckpointTests(unittest.TestCase):
    def test_missing_checkpoint_starts_empty(self):
        with tempfile.TemporaryDirectory() as td:
            store = CheckpointStore(os.path.join(td, "checkpoints.json"))
            self.assertEqual(store.get("auth"), {})

    def test_valid_checkpoint_round_trips(self):
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "checkpoints.json")
            store = CheckpointStore(path)
            store.set("auth", {"inode": 42, "offset": 4096})
            store.save()
            self.assertEqual(CheckpointStore(path).get("auth"), {"inode": 42, "offset": 4096})

    def test_corrupt_checkpoint_fails_closed_and_is_preserved(self):
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "checkpoints.json")
            with open(path, "w", encoding="utf-8") as stream:
                stream.write("{not-json")
            with self.assertRaises(CheckpointError):
                CheckpointStore(path)
            with open(path, encoding="utf-8") as stream:
                self.assertEqual(stream.read(), "{not-json")

    def test_invalid_offsets_are_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "checkpoints.json")
            with open(path, "w", encoding="utf-8") as stream:
                json.dump({"auth": {"inode": 42, "offset": -1}}, stream)
            with self.assertRaises(CheckpointError):
                CheckpointStore(path)

    def test_set_rejects_boolean_offsets(self):
        with tempfile.TemporaryDirectory() as td:
            store = CheckpointStore(os.path.join(td, "checkpoints.json"))
            with self.assertRaises(ValueError):
                store.set("auth", {"inode": True, "offset": 5})


if __name__ == "__main__":
    unittest.main()
