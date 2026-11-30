#!/usr/bin/env python3
"""Verify the exact signer image with an ephemeral test key."""

import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent
NAME = "Picocrypt-NG-1.0-smoke-x86_64.AppImage"
UPDATE_INFO = "gh-releases-zsync|Picocrypt-NG|Picocrypt-NG|latest|Picocrypt-NG-*-x86_64.AppImage.zsync"


def smoke(signer, verifier, work, env):
    appdir = work / "AppDir"
    appdir.mkdir()
    launcher = appdir / "AppRun"
    launcher.write_text("#!/bin/sh\nexit 0\n")
    launcher.chmod(0o755)
    (appdir / "picocrypt-ng-smoke.desktop").write_text(
        "[Desktop Entry]\n"
        "Type=Application\n"
        "Name=Picocrypt NG signer smoke\n"
        "Exec=AppRun\n"
        "Icon=picocrypt-ng-smoke\n"
        "Categories=Utility;\n"
    )
    icon = appdir / "picocrypt-ng-smoke.png"
    shutil.copyfile(SCRIPTS.parents[1] / "images/key.png", icon)
    (appdir / ".DirIcon").symlink_to(icon.name)

    home = work / "gnupg"
    home.mkdir(mode=0o700)
    gpg_env = env | {"GNUPGHOME": str(home)}
    passphrase = secrets.token_urlsafe(24)
    gpg = ["gpg", "--batch", "--pinentry-mode", "loopback", "--passphrase-fd", "0"]
    try:
        subprocess.run(
            [*gpg, "--quiet", "--quick-generate-key", "AppImage smoke <signer@example.invalid>", "rsa2048", "sign", "0"],
            env=gpg_env,
            input=passphrase + "\n",
            text=True,
            check=True,
            timeout=60,
        )
        key_list = subprocess.check_output(
            ["gpg", "--batch", "--with-colons", "--list-secret-keys"],
            env=gpg_env,
            text=True,
            timeout=15,
        )
        fingerprints = [line.split(":")[9] for line in key_list.splitlines() if line.startswith("fpr:")]
        if len(fingerprints) != 1 or not re.fullmatch(r"[A-F0-9]{40}", fingerprints[0]):
            raise RuntimeError("expected one test key fingerprint")
        fingerprint = fingerprints[0]
        private_key = subprocess.run(
            [*gpg, "--armor", "--export-secret-keys", fingerprint],
            env=gpg_env,
            input=passphrase + "\n",
            capture_output=True,
            text=True,
            check=True,
            timeout=30,
        ).stdout
        output = work / "signed"
        subprocess.run(
            ["bash", str(SCRIPTS / "sign-appimage.sh"), signer, str(appdir), str(output), fingerprint, NAME, UPDATE_INFO],
            env=env | {"GPG_PRIVATE_KEY": private_key, "APPIMAGETOOL_SIGN_PASSPHRASE": passphrase},
            check=True,
            timeout=120,
        )
    finally:
        subprocess.run(["gpgconf", "--kill", "gpg-agent"], env=gpg_env, check=True, timeout=15)

    # Configure the independent verifier in scratch so only the test uses this fingerprint.
    runner = work / "scripts/run-appimage-verifier.sh"
    runner.parent.mkdir()
    shutil.copyfile(SCRIPTS / runner.name, runner)
    manifest = work / "toolchains/appimage-verifier/manifest.json"
    manifest.parent.mkdir(parents=True)
    manifest.write_text(json.dumps({"expected_fingerprint": fingerprint}))
    appimage = output / NAME
    subprocess.run(["bash", str(runner), verifier, str(appimage)], env=env, check=True, timeout=60)
    subprocess.run(
        ["bash", str(SCRIPTS / "verify-appimage-zsync.sh"), signer, str(appimage)], env=env, check=True, timeout=60
    )


def main():
    if len(sys.argv) != 3 or not all(re.fullmatch(r"sha256:[a-f0-9]{64}", value) for value in sys.argv[1:]):
        raise SystemExit("Usage: smoke-appimage-signer.py SIGNER_IMAGE_ID VERIFIER_IMAGE_ID")
    env = os.environ.copy()
    env.pop("GPG_PRIVATE_KEY", None)
    env.pop("APPIMAGETOOL_SIGN_PASSPHRASE", None)
    with tempfile.TemporaryDirectory(prefix="picocrypt-appimage-signer-smoke-") as directory:
        smoke(*sys.argv[1:], Path(directory), env)


if __name__ == "__main__":
    main()
