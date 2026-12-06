"""The support summary must not infer resource or capacity causes from a red check."""

import runpy
import unittest
from pathlib import Path

report = runpy.run_path(str(Path(__file__).with_name("report-macos-job.py")))
describe = report["describe"]


class MacOSReport(unittest.TestCase):
    def test_selects_current_and_historical_native_jobs_without_accepting_status_gate(
        self,
    ):
        native = {"name": "Native macOS tests and packaging", "labels": ["macos-26"]}
        gate = {"name": "pr-test-build-macos", "labels": ["ubuntu-slim"]}
        historical = {"name": "pr-test-build-macos", "labels": ["macos-26"]}
        self.assertEqual(report["native_jobs"]([native, gate]), [native])
        self.assertEqual(report["native_jobs"]([historical]), [historical])
        self.assertEqual(report["native_jobs"]([gate]), [])

    def test_capacity_requires_runner_absence_and_provider_annotation(self):
        job = {
            "status": "completed",
            "conclusion": "cancelled",
            "steps": [],
            "runner_id": 0,
        }
        advisory = (
            "Due to capacity constraints, jobs may experience longer queue times."
        )
        self.assertIn("unconfirmed", describe(job, [advisory], (False, set())))
        self.assertIn(
            "no hosted macOS runner was acquired",
            describe(
                job,
                ["The job was not acquired by Runner of type hosted", advisory],
                (False, set()),
            ),
        )
        job["runner_id"] = 1
        self.assertNotIn(
            "no hosted macOS runner",
            describe(job, ["not acquired by runner"], (False, set())),
        )

    def test_failed_step_requires_test_log_evidence_before_claiming_failed_test(self):
        job = {
            "status": "completed",
            "conclusion": "failure",
            "runner_id": 1,
            "steps": [
                {
                    "name": "Run tests",
                    "conclusion": "failure",
                    "started_at": "2026-01-01T10:00:00Z",
                }
            ],
        }
        self.assertIn("No specific Go test failure", describe(job, [], (False, set())))
        self.assertIn("Go reported a failing test", describe(job, [], (True, set())))
        job["steps"][0]["name"] = "Build GUI"
        self.assertNotIn("Go reported a failing test", describe(job, [], (True, set())))


if __name__ == "__main__":
    unittest.main()
