import os
import tempfile
import threading
import time
import unittest

from collector.pipeline import CollectorPipeline


class PipelineSupervisionTests(unittest.TestCase):
    def test_unexpected_source_exit_is_restarted_with_backoff(self):
        with tempfile.TemporaryDirectory() as td:
            cfg = {
                "_config_dir": td,
                "collector": {"workers": 1},
                "output": {"normalized_path": os.path.join(td, "events.jsonl"),
                           "checkpoint_path": os.path.join(td, "checkpoints.json")},
                "sources": [{"name": "synthetic", "enabled": True, "type": "stdin",
                             "parser": "json", "log_type": "application"}],
            }
            pipeline = CollectorPipeline(cfg, lambda *_: None)
            calls = []
            restarted = threading.Event()

            def fail_once_then_wait():
                calls.append(1)
                if len(calls) == 1:
                    raise OSError("synthetic source failure")
                restarted.set()
                pipeline.stop_event.wait()

            pipeline.sources[0].run = fail_once_then_wait
            runner = threading.Thread(target=pipeline.run, daemon=True)
            runner.start()
            try:
                self.assertTrue(restarted.wait(5), "source was not restarted")
                self.assertGreaterEqual(pipeline.sources[0].stats.restarts, 1)
            finally:
                pipeline.stop()
                runner.join(timeout=4)
            self.assertFalse(runner.is_alive())
            self.assertGreaterEqual(len(calls), 2)

    def test_checkpoint_failure_stops_source_threads_and_closes_pipeline(self):
        with tempfile.TemporaryDirectory() as td:
            cfg = {
                "_config_dir": td,
                "collector": {"workers": 1},
                "output": {"normalized_path": os.path.join(td, "events.jsonl"),
                           "checkpoint_path": os.path.join(td, "checkpoints.json")},
                "sources": [{"name": "synthetic", "enabled": True, "type": "stdin",
                             "parser": "json", "log_type": "application"}],
            }
            pipeline = CollectorPipeline(cfg, lambda *_: None)
            source_started = threading.Event()

            def wait_for_stop():
                source_started.set()
                pipeline.stop_event.wait()

            def fail_save():
                raise OSError("simulated checkpoint storage failure")

            pipeline.sources[0].run = wait_for_stop
            pipeline.checkpoints.save = fail_save
            failures = []

            def run_and_capture_failure():
                try:
                    pipeline.run()
                except OSError as exc:
                    failures.append(exc)

            runner = threading.Thread(target=run_and_capture_failure, daemon=True)
            runner.start()
            self.assertTrue(source_started.wait(2), "source did not start")
            runner.join(timeout=4)
            self.assertFalse(runner.is_alive(), "pipeline did not release source threads")
            self.assertEqual(len(failures), 1)
            self.assertIn("checkpoint storage failure", str(failures[0]))
            self.assertTrue(pipeline.stop_event.is_set())
            self.assertTrue(pipeline.sink.fh.closed)


if __name__ == "__main__":
    unittest.main()
