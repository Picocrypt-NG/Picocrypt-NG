"""Classify the effective changes in a GitHub pull_request merge commit."""

import re
import subprocess
import sys

DOCS = {
    b"CLI.md",
    b"CONTRIBUTING.md",
    b"README.md",
    b"android/README.md",
    b"src/README.md",
    b"docs/ONBOARDING.md",
    b"docs/localization/TRANSLATION_GUIDE.md",
    b"docs/localization/WEBLATE_SETUP.md",
}
ANDROID = {
    b"android/app/proguard-rules.pro",
    b"android/settings.gradle.kts",
    b"android/gradle/wrapper/gradle-wrapper.properties",
    b"android/gradle/libs.versions.toml",
    b"android/gradle/verification-metadata.xml",
}
ANDROID_SOURCE = re.compile(
    rb"android/app/src/(?:main|test|androidTest)/java/[\w/.-]+\.(?:kt|java)"
)
ANDROID_STRINGS = re.compile(
    rb"android/app/src/main/res/values(?:-[A-Za-z0-9+-]+)?/strings\.xml"
)


def classify(merge, base, head):
    if not all(re.fullmatch(r"[a-f0-9]{40}", sha) for sha in (merge, base, head)):
        return "full"
    parents = subprocess.check_output(
        ["git", "show", "-s", "--format=%P", merge]
    ).split()
    if parents != [base.encode(), head.encode()]:
        return "full"

    # Disabling rename detection includes both the old and new paths. NUL
    # delimiters keep arbitrary filenames intact. No GitHub path-list limit.
    raw = subprocess.check_output(
        ["git", "diff", "--raw", "--no-renames", "-z", base, merge]
    )
    fields = raw.split(b"\0")
    if len(fields) < 3 or len(fields) % 2 != 1 or fields[-1]:
        return "full"
    scope = "docs"
    for metadata, path in zip(fields[0:-1:2], fields[1:-1:2], strict=True):
        before, after = metadata.removeprefix(b":").split()[:2]
        if {before, after} - {b"000000", b"100644"}:
            return "full"
        if path in DOCS:
            continue
        if (
            path in ANDROID
            or ANDROID_SOURCE.fullmatch(path)
            or ANDROID_STRINGS.fullmatch(path)
        ):
            scope = "android"
        else:
            return "full"
    return scope


if __name__ == "__main__":
    print(classify(*sys.argv[1:]))
