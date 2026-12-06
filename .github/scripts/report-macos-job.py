"""Read the native macOS job of one PR workflow attempt; never rerun it."""

import argparse
import json
import os
import re
import subprocess

TEST_STEPS = {
    "Check split and ZIP behavior without CGO",
    "Run native file operations race tests",
    "Run native test suite",
    "Run tests",
}
ARCHIVE_CASES = (
    "TestCLIInputContract/tmp-named_source_round_trips_with_compression",
    "TestCLIInputContract/tmp-named_directory_round_trips",
)


def api(path):
    return json.loads(subprocess.check_output(["gh", "api", path]))


def test_failures(repo, job_id, steps):
    # New gh versions refuse raw escape sequences even through a pipe.
    # Older gh versions stream logs without this option.
    command = ["gh", "api"]
    if b"--allow-escape-sequences" in subprocess.check_output(["gh", "api", "--help"]):
        command.append("--allow-escape-sequences")
    command.append(f"repos/{repo}/actions/jobs/{job_id}/logs")
    intervals = [
        (s["started_at"][:19], s["completed_at"][:19])
        for s in steps
        if s.get("started_at") and s.get("completed_at")
    ]
    cases = set()
    observed = False
    # Do not expose raw job content even if the caller enables gh HTTP tracing.
    with subprocess.Popen(
        command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL
    ) as proc:
        for line in proc.stdout:
            if b"--- FAIL:" not in line:
                continue
            line = re.sub(rb"\x1b\[[0-9;:]*m", b"", line)
            match = re.match(
                rb"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.\d+)?Z\s+--- FAIL: ((?:Test|Fuzz)\S+) \([\d.]+s\)\s*$",
                line,
            )
            if match and any(
                start <= match[1].decode("ascii") <= end for start, end in intervals
            ):
                observed = True
                name = match[2].decode("ascii", "replace")
                if name in ARCHIVE_CASES:
                    cases.add(name)
        if proc.wait() != 0:
            return False, set()
    return observed, cases


def describe(job, messages, failed_tests):
    if job["conclusion"] == "skipped":
        return "Native macOS job skipped."
    if job["status"] != "completed":
        return "Native macOS job is still pending or running."
    if job["conclusion"] == "success":
        return "Native macOS job passed."
    ran_steps = any(
        step.get("started_at") and step["conclusion"] not in (None, "skipped")
        for step in job["steps"]
    )
    if not job.get("runner_id") and not job.get("runner_name") and not ran_steps:
        if any("not acquired by runner" in text.lower() for text in messages):
            result = "GitHub reported that no hosted macOS runner was acquired."
            if any("capacity constraints" in text.lower() for text in messages):
                result += " GitHub also issued a macOS capacity advisory."
            return result
        return "No runner assignment or executed steps recorded. The reason is unconfirmed."
    if any(
        s["conclusion"] == "failure" and s["name"] in TEST_STEPS for s in job["steps"]
    ):
        seen, cases = failed_tests
        if seen:
            detail = ", ".join(sorted(cases))
            return "Go reported a failing test on the native runner." + (
                f" Observed: {detail}." if detail else ""
            )
        return "A native test step failed. No specific Go test failure was confirmed by the available log."
    return "The native job did not pass; no failed native test step was established."


def native_jobs(jobs):
    return [
        job
        for job in jobs
        if job["name"] == "Native macOS tests and packaging"
        or (
            job["name"] == "pr-test-build-macos"
            and any(label.startswith("macos-") for label in job.get("labels", ()))
        )
    ]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run", type=int)
    parser.add_argument("attempt", type=int)
    parser.add_argument(
        "--repo",
        default=os.environ.get("GITHUB_REPOSITORY", "Picocrypt-NG/Picocrypt-NG"),
    )
    args = parser.parse_args()
    if (
        args.run < 1
        or args.attempt < 1
        or not re.fullmatch(r"[\w.-]+/[\w.-]+", args.repo)
    ):
        parser.error("expected a positive run and attempt, plus owner/repo")
    route = f"repos/{args.repo}"
    page = api(
        f"{route}/actions/runs/{args.run}/attempts/{args.attempt}/jobs?per_page=100"
    )
    jobs = native_jobs(page["jobs"])
    if len(jobs) != 1 or page["total_count"] > len(page["jobs"]):
        raise SystemExit("No unique native macOS job in the selected attempt")
    job = jobs[0]
    job_id = int(job["id"])
    messages = []
    failed_tests = (False, set())
    if (
        not job.get("runner_id")
        and not job.get("runner_name")
        and job["conclusion"] not in ("skipped", "success")
    ):
        check_id = int(job["check_run_url"].rsplit("/", 1)[1])
        try:
            annotations = api(f"{route}/check-runs/{check_id}/annotations?per_page=100")
            messages = [item["message"] for item in annotations]
        except subprocess.CalledProcessError:
            pass  # The job itself still establishes whether any steps ran.
    else:
        steps = [
            s
            for s in job["steps"]
            if s["conclusion"] == "failure" and s["name"] in TEST_STEPS
        ]
        if steps:
            failed_tests = test_failures(args.repo, job_id, steps)
    print(describe(job, messages, failed_tests))
    print(
        f"[Native job, attempt {args.attempt}](https://github.com/{args.repo}/actions/runs/{args.run}/job/{job_id})"
    )


if __name__ == "__main__":
    main()
