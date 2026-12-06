"""The support summary must not infer resource or capacity causes from a red check."""

import io
import runpy
import subprocess
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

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

    def test_plain_and_color_logs_with_both_gh_api_interfaces(self):
        stamp = b"2026-01-01T10:00:00.123Z "
        case = report["ARCHIVE_CASES"][0]
        steps = [
            {
                "started_at": "2026-01-01T10:00:00Z",
                "completed_at": "2026-01-01T10:01:00Z",
            }
        ]
        for supported in (False, True):
            for color in (False, True):
                line = b"--- FAIL: " + case.encode() + b" (0.01s)"
                if color:
                    line = b"\x1b[31m" + line + b"\x1b[0m"
                proc = MagicMock()
                proc.__enter__.return_value = proc
                proc.stdout = io.BytesIO(
                    stamp
                    + line
                    + b"\n"
                    + stamp
                    + b"--- FAIL: TestPrivateName (0.01s)\n"
                )
                proc.wait.return_value = 0
                help_text = b"  --allow-escape-sequences  " if supported else b"gh api"
                with (
                    self.subTest(supported=supported, color=color),
                    patch.object(subprocess, "check_output", return_value=help_text),
                    patch.object(subprocess, "Popen", return_value=proc) as popen,
                ):
                    self.assertEqual(
                        report["test_failures"]("owner/repo", 123, steps),
                        (True, {case}),
                    )
                    args, kwargs = popen.call_args
                    self.assertEqual("--allow-escape-sequences" in args[0], supported)
                    self.assertIs(kwargs["stdout"], subprocess.PIPE)
                    self.assertIs(kwargs["stderr"], subprocess.DEVNULL)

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
