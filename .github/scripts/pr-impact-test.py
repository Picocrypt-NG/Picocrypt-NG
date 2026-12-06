"""Exercise the pull request classifier against actual merge trees."""

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

CLASSIFIER = Path(__file__).with_name("pr-impact.py").resolve()


class PullRequestImpactTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.git("init", "-q")
        self.git("config", "user.name", "test")
        self.git("config", "user.email", "test@localhost")
        self.git("config", "commit.gpgsign", "false")
        self.put("src/base.go")
        self.base = self.commit()

    def git(self, *args):
        return subprocess.check_output(
            ["git", "-c", "core.hooksPath=/dev/null", *args], cwd=self.root, text=True
        ).strip()

    def put(self, path, text="file"):
        p = self.root / path
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)

    def commit(self):
        self.git("add", "-A")
        self.git("commit", "-qm", "test")
        return self.git("rev-parse", "HEAD")

    def scope(self, *, expected_head=None, expected_base=None):
        head = self.commit()
        merge = self.git(
            "commit-tree", "HEAD^{tree}", "-p", self.base, "-p", head, "-m", "merge"
        )
        return subprocess.check_output(
            [
                sys.executable,
                CLASSIFIER,
                merge,
                expected_base or self.base,
                expected_head or head,
            ],
            cwd=self.root,
            text=True,
        ).strip()

    def test_docs_only(self):
        self.put("docs/ONBOARDING.md")
        self.assertEqual(self.scope(), "docs")

    def test_android_dependencies_and_docs(self):
        for path in [
            "android/gradle/verification-metadata.xml",
            "android/gradle/libs.versions.toml",
            "CLI.md",
            "android/app/src/main/res/values-fr/strings.xml",
        ]:
            self.put(path)
        self.assertEqual(self.scope(), "android")

    def test_android_build_inputs_keep_device_checks(self):
        for path in [
            "android/settings.gradle.kts",
            "android/app/proguard-rules.pro",
            "android/gradle/wrapper/gradle-wrapper.properties",
        ]:
            self.put(path)
        self.assertEqual(self.scope(), "android")

    def test_source_on_earlier_commit_with_many_later_android_files(self):
        self.put("src/base.go", "modified")
        self.commit()
        for i in range(310):
            self.put(f"android/app/src/test/java/Test{i}.kt")
        self.assertEqual(self.scope(), "full")

    def test_rename_from_shared_source_to_docs(self):
        (self.root / "src/base.go").rename(self.root / "CLI.md")
        self.assertEqual(self.scope(), "full")

    def test_path_with_newline_does_not_hide_unrelated_file(self):
        self.put("src/unexpected\nCLI.md")
        self.assertEqual(self.scope(), "full")

    def test_reviewed_path_replaced_by_symlink(self):
        os.symlink("../src/base.go", self.root / "CLI.md")
        self.assertEqual(self.scope(), "full")

    def test_parent_mismatch(self):
        self.put("CLI.md")
        self.assertEqual(self.scope(expected_head=self.base), "full")

    def test_release_contract_document(self):
        self.put("SIGNING.md")
        self.assertEqual(self.scope(), "full")


if __name__ == "__main__":
    unittest.main()
