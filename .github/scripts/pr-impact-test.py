"""Exercise the pull request classifier against actual merge trees."""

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

    def git(self, *args, data=None):
        output = subprocess.check_output(
            ["git", "-c", "core.hooksPath=/dev/null", *args], cwd=self.root, input=data
        )
        return output.decode("ascii").strip()

    def put(self, path, text="file"):
        p = self.root / path
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)

    def commit(self):
        self.git("add", "-A")
        self.git("commit", "-qm", "test")
        return self.git("rev-parse", "HEAD")

    def head_with_tree_entry(self, path, mode, contents):
        # Build the entry in Git so Windows never has to create it on disk.
        blob = self.git("hash-object", "-w", "--stdin", data=contents)
        entries = [
            entry
            for entry in self.git("ls-tree", "-z", self.base).split("\0")
            if entry and entry.partition("\t")[2] != path
        ]
        entries.append(f"{mode} blob {blob}\t{path}")
        tree = self.git(
            "mktree", "-z", data=("\0".join(entries) + "\0").encode("ascii")
        )
        return self.git("commit-tree", tree, "-p", self.base, "-m", "fixture")

    def scope(self, *, head=None, expected_head=None, expected_base=None):
        if head is None:
            head = self.commit()
        merge = self.git(
            "commit-tree",
            f"{head}^{{tree}}",
            "-p",
            self.base,
            "-p",
            head,
            "-m",
            "merge",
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
        head = self.head_with_tree_entry("README.md\nCLI.md", "100644", b"file")
        self.assertEqual(self.scope(head=head), "full")

    def test_reviewed_path_replaced_by_symlink(self):
        self.put("CLI.md")
        self.base = self.commit()
        head = self.head_with_tree_entry("CLI.md", "120000", b"src/base.go")
        self.assertEqual(self.scope(head=head), "full")

    def test_parent_mismatch(self):
        self.put("CLI.md")
        self.assertEqual(self.scope(expected_head=self.base), "full")

    def test_release_contract_document(self):
        self.put("SIGNING.md")
        self.assertEqual(self.scope(), "full")


if __name__ == "__main__":
    unittest.main()
