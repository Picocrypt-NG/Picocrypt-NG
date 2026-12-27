#!/usr/bin/env bash
# Generate the GitHub release body for a Picocrypt-NG release.
#
#   gen-release-body.sh <version> [changelog] [output] [full|ready]
#
# The body is fully deterministic from <version>, the source commit, and the changelog, so every
# platform lane supplies identical text to the shared staged-publication gate.
#
#   - Downloads table: a static artifact matrix; only the URL base and the two
#     version-bearing filenames (AppImage, snap) depend on <version>.
#   - "What's new": the "# v<version>" section of the changelog, with its simple
#     HTML (<li>✓ <strong>..</strong>: ..</li>) converted to Markdown bullets.
#   - Verification: how to check the keyless cosign bundle + build provenance
#     that sign-and-attest publishes (this replaces the old SHA-256 block).
set -euo pipefail

VERSION="${1:?usage: gen-release-body.sh <version> [changelog] [output]}"
CHANGELOG="${2:-Changelog.md}"
OUTPUT="${3:--}"

if [[ ! "$VERSION" =~ ^[0-9]+\.[0-9]+(\.[0-9]+)?$ ]]; then
  echo "release-body: invalid version" >&2
  exit 2
fi
SOURCE_SHA="${GITHUB_SHA:-$(git rev-parse HEAD)}"
if [[ ! "$SOURCE_SHA" =~ ^[0-9a-f]{40}$ ]]; then
  echo "release-body: invalid source commit" >&2
  exit 2
fi
manifest="$(bash "$(dirname -- "${BASH_SOURCE[0]}")/../stage-release/release-manifest.sh" "$VERSION")"
verification_cases="$(awk '{ printf "  %s) workflow=%s ;;\n", $1, $2 }' <<< "$manifest")"

REPO="Picocrypt-NG/Picocrypt-NG"
BASE="https://github.com/$REPO/releases/download/$VERSION"
ANCHOR="v${VERSION//./}"  # GitHub header anchor for "# v2.16" is "#v216"

# --- "What's new": preserve Markdown and convert older HTML list entries -------
whatsnew="$(
  tr -d '\r' < "$CHANGELOG" \
  | awk -v hdr="# v$VERSION" '
      $0 == hdr || index($0, hdr " ") == 1 { grab = 1; next }
      grab && /^# v/ { grab = 0 }
      grab { print }
    ' \
  | sed -e '/^[[:space:]]*<ul>[[:space:]]*$/d' -e '/^[[:space:]]*<\/ul>[[:space:]]*$/d' \
        -e '/^[[:space:]]*<li>✓[[:space:]]*/!b' \
        -e 's/^[[:space:]]*<li>✓[[:space:]]*/- /' -e 's/<\/li>[[:space:]]*$//' \
        -e 's/<strong>/**/g' -e 's#</strong>#**#g' \
        -e 's/<code>/`/g' -e 's#</code>#`#g' \
        -e 's/<em>/*/g' -e 's#</em>#*#g' -e 's/<i>/*/g' -e 's#</i>#*#g' \
        -e 's#<a href="\([^"]*\)">\([^<]*\)</a>#[\2](\1)#g' \
        -e 's/&amp;/\&/g' -e 's/&lt;/</g' -e 's/&gt;/>/g'
)"
[ -n "$whatsnew" ] || { echo "release-body: no '# v$VERSION' section in $CHANGELOG" >&2; exit 1; }

# Ready releases grow over time. Do not promise absent binaries or let later
# attachments change the source-bound notes that the operator already approved.
case "${4:-full}" in
ready)
  downloads='## Downloads

Open **Assets** below to see the builds available now. Other platforms may follow.
Download the file for your platform and its matching Sigstore bundle.
If the pair is incomplete, wait for the remaining file before installing.
GitHub lists the SHA-256 digest next to each file.'
  example=": \"\${file:?Set file to the name of a downloaded release asset}\""
  ;;
full)
  example='file=Picocrypt-NG-android-arm64-v8a.apk'
  downloads="$(cat <<EOF
## Downloads

| Architecture | Windows | macOS | Linux | Android | Web |
|---|---|---|---|---|---|
| **x86-64** (64-bit) | [Installer]($BASE/Picocrypt-NG-Setup.exe), [Portable]($BASE/Picocrypt-NG-portable.exe), [CLI]($BASE/Picocrypt-NG-cli.exe) | — | [AppImage]($BASE/Picocrypt-NG-$VERSION-x86_64.AppImage), [.deb]($BASE/Picocrypt-NG.deb), [Arch]($BASE/Picocrypt-NG-x86_64.pkg.tar.zst), [Fedora RPM]($BASE/Picocrypt-NG-x86_64.rpm), [Binary]($BASE/Picocrypt-NG), [CLI]($BASE/Picocrypt-NG-cli), [Snap]($BASE/picocrypt-ng_${VERSION}_amd64.snap) | [APK]($BASE/Picocrypt-NG-android-x86_64.apk) | [Open](https://picocrypt-ng.github.io/) |
| **ARM64** (AArch64) | — | [DMG]($BASE/Picocrypt-NG.dmg), [CLI]($BASE/Picocrypt-NG-cli-macos) | [Binary]($BASE/Picocrypt-NG-arm64), [CLI]($BASE/Picocrypt-NG-cli-arm64) | [APK]($BASE/Picocrypt-NG-android-arm64-v8a.apk) | |
| **ARMv7** (32-bit) | — | — | — | [APK]($BASE/Picocrypt-NG-android-armeabi-v7a.apk) | |
| **x86** (32-bit) | — | — | — | [APK]($BASE/Picocrypt-NG-android-x86.apk) | |

To find the **SHA-256** digest, open **Assets**, choose **Show all assets** if needed, and look next to the file you downloaded.

- 🌐 **Web version** — runs in any modern browser, nothing to install: <https://picocrypt-ng.github.io/>
- **Android 8.0+** — [universal APK]($BASE/Picocrypt-NG-android-universal.apk); PCV3 operations require sufficient available memory for the fixed 1 GiB KDF.
- **Windows 7/8 (legacy) CLI** (x86-64): [Download]($BASE/Picocrypt-NG-cli-Legacy.exe)
- macOS builds are **Apple Silicon (ARM64)** only.
EOF
)"
  ;;
*) echo "release-body: invalid download scope" >&2; exit 2 ;;
esac

body="$(cat <<EOF
$downloads

---

## What's new in $VERSION

$whatsnew

Full changelog: https://github.com/$REPO/blob/main/Changelog.md#$ANCHOR

---

## Verifying your download

Use **cosign 3.1.3 or newer** for verification.

Every artifact has a keyless [cosign](https://github.com/sigstore/cosign) signature (download the matching \`<file>.sigstore.json\` bundle) and a GitHub build-provenance attestation. Verification below binds the filename to its owning release workflow, the \`main\` branch, and source commit \`$SOURCE_SHA\`.

Run from a checkout of source commit \`$SOURCE_SHA\` with the downloaded artifact and bundle in that directory. Both verifiers and the verified-certificate policy are mandatory: a standalone cosign bundle does not establish caller identity. The policy accepts only the exact owner direct path or the same-source release coordinator calling that owner.

Set \`file\` to the downloaded artifact's filename, then run:

\`\`\`sh
set -eu
$example
case "\$file" in
$verification_cases
  *) echo "Unknown release artifact" >&2; exit 1 ;;
esac
identity="https://github.com/$REPO/.github/workflows/\$workflow@refs/heads/main"
source_commit=$SOURCE_SHA
test "\$(git rev-parse HEAD)" = "\$source_commit"
policy=.github/actions/sign-and-attest/verify-certificate.sh
cosign verify-blob "\$file" \\
  --bundle "\$file.sigstore.json" \\
  --certificate-identity "\$identity" \\
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \\
  --certificate-github-workflow-sha "\$source_commit" \\
  --certificate-github-workflow-ref refs/heads/main \\
  --certificate-github-workflow-repository $REPO
gh attestation verify "\$file" \\
  --repo $REPO \\
  --cert-identity "\$identity" \\
  --cert-oidc-issuer https://token.actions.githubusercontent.com \\
  --signer-digest "\$source_commit" \\
  --source-ref refs/heads/main \\
  --source-digest "\$source_commit" \\
  --predicate-type https://slsa.dev/provenance/v1 \\
  --deny-self-hosted-runners --format json > "\$file.verified-provenance.json"
bash "\$policy" online "\$file.verified-provenance.json" "\$workflow" "\$source_commit"
\`\`\`
EOF
)"

if [ "$OUTPUT" = "-" ]; then
  printf '%s\n' "$body"
else
  printf '%s\n' "$body" > "$OUTPUT"
fi
