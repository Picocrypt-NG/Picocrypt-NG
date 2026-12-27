# Verifying Picocrypt-NG releases

## Build inputs checked before signing

The direct and coordinated Linux, macOS and Snap release workflows verify the raw
artifact ID, archive digest, producing attempt, source SHA, version and payload
hashes before signing. Their payload manifests also carry the build-material
digests, which the verifier compares against its own checkout of the release
source. The Android verifier checks the unsigned APK carrier's build materials
before loading signing credentials.

- Linux AMD64 and ARM64 use architecture-specific Ubuntu 22.04 image digests
  and package locks in `.github/toolchains/linux-release/`. The package
  records come from Ubuntu's signed `jammy`, `jammy-updates` and
  `jammy-security` snapshot at `20261130T130000Z`. Preparation verifies each
  downloaded package's hash, name, architecture and version. Installation
  resolves against a generated local index with networking disabled. The
  native test, GUI and CLI build, UPX compression and DEB steps then use the
  resulting local image with networking disabled. Only the native test step
  sees the runner's read-only cgroup hierarchy so that it can verify ancestor
  memory limits. The Windows metadata and installer checks run on the Linux
  host because the image lacks PowerShell and its jq 1.6 lacks binary output
  mode. Before compression, both binaries are checked against the glibc 2.35
  baseline and the AMD64 GUI supplies the shared-library dependencies for
  the DEB control file.
- On AMD64, the offline build packages the same installed GUI, desktop entry,
  icons and MIME metadata for Arch and Fedora. The Linux payload records the
  digest of the nFPM archive and the native-package lock. Before upload, the
  same runner installs the packages in digest-pinned Arch and Fedora containers,
  compares the installed files with the shared tree, and smoke tests the GUI.
- The Linux, macOS, Android and Snap preparation steps verify the matching Go
  archive against `.github/toolchains/release-go.json`, download modules into
  a fresh cache and run `go mod verify`. The build uses the local toolchain,
  disables the module proxy and sets `-mod=readonly`. The producer checks
  `go.mod` and `go.sum` against the release checkout.
- The macOS lane selects the Xcode and SDK versions in
  `.github/toolchains/macos-release.json`, records the hosted OS and image
  builds, and checks that the GUI and CLI are ARM64, target macOS 15.0 or
  earlier, and link only Apple system libraries. The PR lane uses the same
  pinned SDK and binary checks without a Homebrew install step. The official
  release lane still provisions Homebrew dependencies pending native validation.
- Android prepares a fresh SDK and NDK from the hashes in
  `.github/toolchains/android-release.json` and uses the same checked Temurin
  archive as the offline signer. Gomobile seeds its generated module from the
  application's pinned Go requirements and checksums. The Gradle wrapper
  verifies its distribution in a fresh Gradle home. The release build checks
  dependency artifacts and metadata in strict mode against the committed
  verification file. The payload
  records digests for the SDK, JDK, Go, Gradle wrapper and verification file.
- The Snap producer provisions its QEMU host tools and Jammy build guest
  from the locks in `.github/toolchains/snap-host/` and
  `.github/toolchains/snap-release/`. It builds the strict AMD64 Snap and
  checks the installed command inside the guest with egress disabled. The
  locks cover the cloud image, build and stage packages, Snapcraft and the
  base and GNOME snaps. The raw artifact records the host and guest locks,
  host container recipe, Go archive and Go module digests.

The macOS hosted image and Homebrew dependencies remain outside the verified
material set. The public signatures and source attestations retain their
existing format.

## Linux AppImage

The Linux AppImage is GPG-signed in CI and carries AppImageUpdate delta-update
information, so an installed build can update itself in place (downloading only the
changed blocks via a `.zsync` published alongside each release).

### AppImage build inputs

The unsigned producer builds and packages AppImage inside the locked Ubuntu
22.04 environment. The lock covers the base image, Debian packages, Go and
the packaging tools. The signer checks the material record expected for the
reviewed source and its binding to the exact AppDir archive before importing
the signing key.

The AppImage dependency review checks current signed Jammy indexes weekly and
reports the same comparison in validation and staging summaries. Review any
updates and refresh the lock in a dedicated pull request with an unsigned
AppImage build. The review job reads package metadata and leaves the release
build inputs pinned. See the [lock refresh procedure](.github/toolchains/appimage-release/README.md).

### Release signing key

```
Picocrypt-NG Release Signing
ed25519 fingerprint: 40D5 5274 9B0E B548 C79D  79F2 2DD9 3FE7 5B45 D97F
```

To import it, save the block below to a file and run `gpg --import <file>`:

```
-----BEGIN PGP PUBLIC KEY BLOCK-----

mDMEai6HJBYJKwYBBAHaRw8BAQdA7A56uqCha9ICfgYAlPw49V/Vr/S6CEUnyUZM
lFDFKnW0S1BpY29jcnlwdC1ORyBSZWxlYXNlIFNpZ25pbmcgPDExOTA4MjIwOStS
ZXRlbmdhcnRAdXNlcnMubm9yZXBseS5naXRodWIuY29tPoiQBBMWCgA4FiEEQNVS
dJsOtUjHnXnyLdk/51tF2X8FAmouhyQCGwMFCwkIBwIGFQoJCAsCBBYCAwECHgEC
F4AACgkQLdk/51tF2X+PIgEA1sMIfiJRqIlTYbxtPaXIPTJyGpoz6PUKxJpc7sDQ
vpQBAN2uP29K6q9toerA6Oh2i0TOmDRZWJB1VONAbdKfiWUA
=2583
-----END PGP PUBLIC KEY BLOCK-----
```

### How to verify a download

1. **SHA-256.** GitHub displays a `sha256:` digest next to each release asset.
   Compare it against your download:

   ```
   sha256sum Picocrypt-NG-<version>-x86_64.AppImage
   ```

2. **Embedded GPG signature and trusted signer.** From a trusted checkout of this
   repository, run:

   ```bash
   bash .github/scripts/verify-appimage.sh ./Picocrypt-NG-<version>-x86_64.AppImage
   ```

   This requires Linux x86_64, Docker and the host commands checked by the script.
   It checks the source, package and patch hashes recorded under
   `.github/toolchains/appimage-verifier/`, then builds upstream AppImageUpdate
   `validate` with one NUL-termination fix. Compilation runs without networking
   from the pinned Ubuntu 22.04 image and package closure. The resulting scratch
   runtime contains the verifier, GPG tools and their runtime libraries, with no
   shell, compiler or package manager. Docker and its build cache are trusted.

   The AppImage is copied into a private directory and mounted read-only into a
   non-root container with no network, a read-only root filesystem, dropped
   capabilities and resource limits. Its payload is never executed. Success
   requires a valid signature and the exact full fingerprint above. Cached source
   and package bytes are rehashed; an arbitrary cached executable or image tag is
   not accepted. These controls do not establish bit-for-bit reproducibility or
   an independent audit of the verifier and its dependencies.
   The key embedded in `.sig_key` alone does not establish trust, and a nonempty
   `.sha256_sig` section alone does not prove the signature is valid. The AppImage
   digest excludes format-defined sections; verifying a detached signature over
   the entire file with `gpg --verify` is not equivalent.

   Exit `1` means an ordinary signature, format or signer-policy refusal. Exit `2`
   means setup, Docker, timeout, OOM, abnormal termination or another tool fault.
   Both block release. Public negative controls require the expected refusal and
   a working unchanged positive fixture; infrastructure failures do not count as
   cryptographic rejections. A crash on a malformed ELF is reported as a tool
   fault, not as a normal cryptographic result.

### CI validation and production signing

The default `build-appimage` dispatch (`publish_release=false`) builds and smoke
tests unsigned packaging, then uploads a `validate-appimage-amd64` workflow
artifact. This path has no release environment, production GPG key, keyless
signing, or release publication. Public, independently signed fixtures exercise
signature acceptance, rejection, and the isolated runtime on the pinned verifier.

With `publish_release=true` on `main`, the build hands its AppDir to a separate
job through an immutable same-run artifact ID and checked archive SHA-256.
The signing job verifies and extracts the archive. It checks the publisher
attestations for the signer and verifier, then pulls the exact digests in
`.github/toolchains/appimage-images.json`.
The isolated signing step imports the key inside a network-disabled container
with a temporary in-memory GPG home.
Production signing selects the full expected fingerprint from the verifier
manifest, rather than the first key in the keyring. The signing key is removed
before signature verification and payload smoke testing. External cryptographic
verification must pass before uploading the signed build artifact and before
the separate Sigstore/provenance and release staging gates run.

The producer versions, source commits, asset IDs and SHA-256 digests are recorded
in `.github/toolchains/appimage-build.json`. `linuxdeploy` creates AppDir;
`appimagetool` receives the pinned runtime explicitly, avoiding implicit producer
or runtime downloads. Updating the signing key requires one reviewed change to
the public fingerprint, verifier manifest and release secret. A failed verifier
blocks release; structural section checks are not a fallback.

### Self-updating

Installed AppImages embed update information pointing at this repository's GitHub
releases. To pull the latest signed build (delta download):

```
appimageupdatetool ./Picocrypt-NG-<version>-x86_64.AppImage
```

## Windows Authenticode

The current release workflows require SignPath signing for the Windows GUI,
current and legacy CLIs, installer and embedded uninstaller. They verify the
SignPath Foundation production certificate against this SHA-256 fingerprint:

```
E4ED1CAE2D8E8F94C13BD7805E2F8BB54D690BEA7133CECC1979CC6A60207D5B
```

Windows downloads from [2.18](https://github.com/Picocrypt-NG/Picocrypt-NG/releases/tag/2.18)
predate this Authenticode requirement.

For an executable produced by this pipeline, verify it in PowerShell:

```powershell
$signature = Get-AuthenticodeSignature .\Picocrypt-NG-portable.exe
$signature.Status
$signature.SignerCertificate.GetCertHashString(
  [System.Security.Cryptography.HashAlgorithmName]::SHA256
)
$signature.TimeStamperCertificate
```

`Status` must be `Valid`, the fingerprint must match the value above, and
`TimeStamperCertificate` must not be empty.

By default, production release workflows submit three sequential requests from
`.github/workflows/build-windows.yml` and one from
`.github/workflows/build-windows-legacy.yml`. Approve each request only when
SignPath reports this repository, the `main` branch, the expected workflow, and
the expected artifact configuration. Coordinated staging saves the request and
its input identity before polling. Open the request URL in the running job log.
After approval the job retrieves the signed files and continues on its own.
The repository variable `SIGNPATH_ACTIVE_WAIT_MINUTES` controls how long a
Windows runner waits per request (default 45, range 0–45). Set it to 0 for
immediate handoff. The separate `SIGNPATH_APPROVAL_WINDOW_HOURS` variable
controls the receipt lifetime (default 12 hours, range 1–24).

If the active wait ends, approve the existing request and use **Re-run failed
jobs** on the original stage run before the receipt expires. This retrieves
the same request and checks its original commit, run, attempt and unsigned
artifact. For new requests, the SignPath connector documents a limit of three
reruns after the initial build. The coordinator warns before submission on
attempt 4 because SignPath has already refused a new request on that attempt
in this project. Starting at attempt 5, it stops before uploading any new
signing intent. A later attempt can still retrieve an existing, valid
approval. After a refusal, inspect all existing requests and the staged
candidate first. A fresh stage requires separate authorization for the exact
source SHA. Never substitute a different run's receipt or signed payload.
Direct signing workflows retain the one-hour per-request wait. The
`signpath_release_dry_run` input exercises production signing and verification
without uploading signed output or publishing a release.

### Windows component batch (opt-in)

The `batch_windows_components` dispatch input selects the modern signing recipe
for the entire run, including retries. With it enabled, the first request
contains exactly `Picocrypt-NG-portable.exe`, `Picocrypt-NG-cli.exe` and the
exported `Uninstall.exe`. NSIS embeds those signed files before a second
request signs `Picocrypt-NG-Setup.exe`. The final Windows verifier extracts
the installer and compares each embedded executable with its signed input.
The Legacy CLI keeps its own build, configuration and request. Its signing
can proceed alongside the modern owner. Concurrent runs of the same owner
queue on its signing lock.

Before selecting the batch in production, have the SignPath project
configurator install the reviewed `dist/signpath/windows-components.xml`
under the exact slug `windows-components`. Keep the existing configurations
available for earlier candidates. On an authorized direct `build-windows` run
from `main`, set `batch_windows_components=true`, `signpath_test=true` and
`publish_release=false` to validate the remote configuration and the full
NSIS round trip with the test certificate. After the test succeeds and the
configuration is approved for the release policy, select the input on a new
approved stage. Leave it off to use the original recipe. Production approval
and publication remain separate.

## Sigstore verification (keyless)

The production release workflows generate keyless Sigstore signatures using
GitHub Actions OIDC, Fulcio and the Rekor transparency log for the artifacts
listed below. They publish a `<artifact>.sigstore.json` bundle beside each
artifact and a build-provenance attestation to GitHub. The published 2.18 release
also includes these bundles.

GitHub's `sha256:` asset digest checks your download against the bytes stored by
GitHub. Signature verification also checks the producing CI identity against the
workflow you select below.

Install [cosign](https://docs.sigstore.dev/cosign/installation/) **3.1.3 or newer** and the
[GitHub CLI](https://cli.github.com/) **2.68.0 or newer**.

Run the commands below from a checkout containing the release tag. Save the
artifact and its `.sigstore.json` bundle in the same directory. Set `artifact`
to the full path of the downloaded artifact and choose the tag and producing
workflow for your download. This example verifies the Linux ARM64 CLI for 3.0.

```bash
artifact="$HOME/Downloads/Picocrypt-NG-cli-arm64"
workflow=build-linux
source_commit=$(git rev-parse --verify '3.0^{commit}')
```

### macOS downloads from release 2.18

The published `Picocrypt-NG.dmg` and `Picocrypt-NG-cli-macos` for 2.18 were
rebuilt on `main` after the release tag was created. For either download, set
`artifact` to its full path and use the build commit below in both verification
commands. The other 2.18 downloads use the release-tag commit.
[macOS build run](https://github.com/Picocrypt-NG/Picocrypt-NG/actions/runs/28881016097)

```bash
workflow=build-macos
source_commit=aef712a97a1df05e72929ac9e60c4f833bd5af29
```

### 1. Authenticity (cosign, pinned producing workflow)

```bash
cosign verify-blob "$artifact" \
  --bundle "$artifact.sigstore.json" \
  --certificate-identity "https://github.com/Picocrypt-NG/Picocrypt-NG/.github/workflows/$workflow.yml@refs/heads/main" \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  --certificate-github-workflow-sha "${source_commit:?release commit required}"
```

### 2. Provenance (GitHub CLI)

```bash
gh attestation verify "$artifact" \
  --repo Picocrypt-NG/Picocrypt-NG \
  --signer-workflow "Picocrypt-NG/Picocrypt-NG/.github/workflows/$workflow.yml" \
  --source-digest "${source_commit:?release commit required}"
```

### `<workflow>` per artifact

| Artifact(s) | `<workflow>` |
|---|---|
| `*.AppImage`, `*.AppImage.zsync` | `build-appimage` |
| `Picocrypt-NG`, `Picocrypt-NG-cli`, `Picocrypt-NG.deb`, `Picocrypt-NG-x86_64.pkg.tar.zst`, `Picocrypt-NG-x86_64.rpm`, `Picocrypt-NG-arm64`, `Picocrypt-NG-cli-arm64` | `build-linux` |
| `Picocrypt-NG-portable.exe`, `Picocrypt-NG-cli.exe`, `Picocrypt-NG-Setup.exe` | `build-windows` |
| `Picocrypt-NG-cli-Legacy.exe` | `build-windows-legacy` |
| `Picocrypt-NG.dmg`, `Picocrypt-NG-cli-macos` | `build-macos` |
| `*.snap` | `build-snapcraft` |
| `*.apk` | `build-android` |

Use the exact producing workflow from the table, including `@refs/heads/main`.
The release gate also binds the source commit and repository.

The `.sigstore.json` bundle embeds the Rekor inclusion proof, so `cosign verify-blob`
can run fully offline given a `--trusted-root`.

## Release coordinator for operators

Assign a named maintainer to each responsibility in the release record:

| Stage | Responsible role | Trust anchor |
|---|---|---|
| AppImage GPG signing | GPG key custodian and release operator | Fingerprint above and `.github/toolchains/appimage-verifier/manifest.json` |
| Android APK signing | Android keystore custodian and release operator | `android/release-signing-cert-sha256.txt` |
| Windows Authenticode | SignPath approver | Production certificate fingerprint above and reviewed artifact configurations |
| macOS bundle sealing | macOS packager | Current ad-hoc seal; Developer ID/notarization is a separate decision |
| Sigstore, provenance and publication | Release operator | Exact workflow owner, repository, ref and source SHA |

Record the reviewed `main` commit, root `VERSION` and required-check results.
The `release-coordinator` workflow (`.github/workflows/release.yml`) checks out the
dispatch commit. In validation and staging it builds that commit and binds root
`VERSION` and the canonical ownership manifest to every owner call.

- `validation` (default) builds and verifies all 21 canonical primary assets
  without production signing, staging or publication.
- `stage` runs full unsigned validation, then the seven owners sign and stage
  their sets. With `early_publish` enabled (the default), a separate protected
  verification job checks the Linux, macOS,
  Android, AppImage and Snapcraft assets as soon as those owners finish. It
  records a core receipt for the 17 primary assets and 17 Sigstore bundles while
  Windows signing can still be pending. The full stage checks all 21 primary
  assets and 21 bundles and records a full receipt. Each receipt binds the
  release ID, original source SHA and candidate digest. Set `early_publish`
  to false to stage the complete release before publishing.
- `recover` rechecks a complete, unpublished draft when validation and all
  seven staging jobs succeeded but GitHub skipped the final verifier. It runs
  on Linux without building, signing, uploading release assets or creating a tag.
- `publish` takes the approved `stage_receipt_id`. It authenticates the receipt
  against its originating run and attempt and verifies the inventory again.
  Only a receipt covering all 21 primary files and 21 bundles can move **Latest**.
  A core receipt lets the five ready owners publish first at the version URL.
  Windows owners bind to that release ID and core digest from
  the same stage run, then append verified pairs from the original source SHA.
  If Windows reaches upload before the core is public, rerun the failed jobs
  in that same stage after publishing the core. Publication of the core requires GitHub
  immutable releases to be disabled so Windows assets can be added later.
  After Windows finishes, run `publish` separately with the full stage receipt
  to promote the same release. Publication skips native builds and signing.
  A failed publication can be retried with the same receipt ID.

### Publish complete platform sets as they become available

Use this route when one platform would delay the others. Keep `main` at the
reviewed source commit until the last addition has finished. Confirm that GitHub
immutable releases are disabled before the first publication. Each command
requires a separate operator decision. A receipt authorizes one exact inventory.

1. Run the desired `build-*.yml` workflows independently on the reviewed
   `main` commit with `publish_release=true`. These jobs sign and stage their
   own files in the same draft. No other platform has to build. For Windows
   use production signing with both test and dry-run options off.
2. Run `release.yml` with `mode=ready`. Leave `platform=none` and the receipt
   ID empty. It reads the current draft, checks each file and its Sigstore
   bundle, verifies provenance and issues a ready receipt. Review the listed
   files, commit, release ID and candidate digest in the job summary. An
   empty draft, an unexpected file or a partial platform set blocks this step.
3. Run `mode=publish` with the reviewed ready receipt's artifact ID as
   `stage_receipt_id`. The version URL is public immediately. For a partial
   release, share `https://github.com/Picocrypt-NG/Picocrypt-NG/releases/tag/<version>`. The previous **Latest** keeps
   serving AppImageUpdate and the download links in the README. The new
   release notes direct users to **Assets**. If another
   platform changed the draft meanwhile, run `ready` again and review the new
   inventory before publishing.
4. To add a platform, explicitly run `mode=append` with its `platform` name
   and the latest ready receipt ID. This authorizes a build, verification,
   production signing and public attachment for that platform alone. The
   workflow checks the existing release ID, tag, source, notes and inventory,
   verifies the signed files before uploading, and uploads each bundle before
   its binary. It never replaces existing assets. Use the new ready receipt
   from the final verification for the next addition.
5. After the last `append`, review the new receipt for **all 42 files**.
   Run `publish` again with that receipt to move **Latest**. This changes
   only the designation of the verified public release. No rebuild or
   second release is needed. A repeated `publish` of the current Latest is
   read-only. Check both the version URL and `/releases/latest`.

The selectable sets are `linux` (both architectures and native packages),
`macos`, `android` (all five APKs), `windows`, `windows-legacy`, `appimage`
(including the update file) and `snapcraft`. The `early_publish` switch applies
only to the original full `stage` route. Full and core receipts cannot authorize
`append`. A successful `ready` on a public release can refresh a receipt for
its current complete sets without uploading anything.

GitHub uploads files individually. If an addition stops partway through,
retry the failed jobs of that same run while the original signed generation
is available. A partial set blocks a new ready receipt. Never substitute a
rebuild or a different commit for retained signed bytes. A draft produced
before this workflow was merged remains bound to its original commit.

The coordinator checks `main` before starting an addition and again immediately
before its first public upload. If `main` advances, a new addition is blocked.
An interrupted one can finish from the original generation when the release
already contains a matching pair or signature. For a refreshed receipt after
that repair, rerun the verification job of the original `ready` dispatch
on the original commit. A separate `publish` may promote the complete public
inventory from a descendant of that commit, provided the version, tag, notes,
manifest and approved files still match. If the required run or evidence
is unavailable, stop for a recovery decision.

### Recover an interrupted platform addition

Record the **pre-append** ready receipt's ID, release ID, source SHA and
inventory digest. Save the original `signed-build-<platform>-attempt-<n>`
artifact while it exists (normally seven days). Use the artifact ID from the
signing run. Set `PLATFORM`, `RUN_ID`, `ATTEMPT`, `SOURCE_SHA` and `ARTIFACT_ID`
from the reviewed run. In Bash with authenticated `gh` and `jq`, save the
ZIP and its evidence outside the checkout.

```bash
set -euo pipefail
repo=Picocrypt-NG/Picocrypt-NG
[[ $ARTIFACT_ID =~ ^[1-9][0-9]*$ ]]
backup=$(mktemp -d "$HOME/pcng-backup.XXXXXXXX")
api="repos/$repo/actions/artifacts/$ARTIFACT_ID"
gh api "$api" | jq -e --arg name "signed-build-$PLATFORM-attempt-$ATTEMPT" \
  --arg run "$RUN_ID" --arg source "$SOURCE_SHA" --arg id "$ARTIFACT_ID" '
  select((.id|tostring) == $id and .name == $name and .expired == false and
         (.workflow_run.id|tostring) == $run and .workflow_run.head_sha == $source and
         (.digest | test("\\Asha256:[0-9a-f]{64}\\z"))) |
  {id,name,digest,run_id:.workflow_run.id,source_sha:.workflow_run.head_sha}
' > "$backup/artifact.json"
ARCHIVE_SHA256=$(jq -er '.digest | ltrimstr("sha256:")' "$backup/artifact.json")
gh api --allow-escape-sequences "$api/zip" > "$backup/signed.zip"
printf '%s  %s\n' "$ARCHIVE_SHA256" "$backup/signed.zip" | sha256sum --check
```

Keep the verified ZIP in durable storage and the original digest in the
approval record. If the Actions artifact has expired, pause all writers.
Use a clean checkout of the original source with `gh`, `cosign`, `bash` and
Python 3. Set `RELEASE_ID` and `READY_DIGEST` from the approved pre-append
receipt, and `ARCHIVE_SHA256` from the independent record. Point `backup`
at the saved directory. Never derive an expected digest from untrusted input.

```bash
pcng_check_saved_append() {
  python3 -I .github/actions/signed-generation/check-saved-append.py \
    --platform "$PLATFORM" --release-id "$RELEASE_ID" --ready-digest "$READY_DIGEST" \
    --run-id "$RUN_ID" --attempt "$ATTEMPT" --archive-sha256 "$ARCHIVE_SHA256" \
    "$backup/signed.zip"
}
pcng_check_saved_append
```

The checker verifies the ZIP, signed pairs, public tag and approved base.
It requires at least one existing attachment from the selected generation.
For already attached files it compares the sizes and digests reported by
GitHub with the verified ZIP. It prints only missing SHA-256 values and
names, bundle before binary, and never uploads or deletes anything. If the
original ZIP or trusted evidence is missing, or any check fails, **stop for
an explicit recovery decision**. Do not delete, replace, rebuild or re-sign.

**Only after separate authorization**, run the following Bash block once
per missing file. It repeats the checks, extracts the next approved name,
verifies those exact bytes and uploads them by release ID. It cannot
overwrite an existing asset.

```bash
(
  set -euo pipefail
  plan=$(pcng_check_saved_append)
  [[ -n $plan ]] || exit 0
  read -r hash file <<< "$plan"
  [[ $hash =~ ^[0-9a-f]{64}$ && $file =~ ^[A-Za-z0-9][A-Za-z0-9._-]+$ ]]
  payload=$(mktemp)
  trap 'rm -f -- "$payload"' EXIT
  unzip -p "$backup/signed.zip" "$file" > "$payload"
  printf '%s  %s\n' "$hash" "$payload" | sha256sum --check
  url="https://uploads.github.com/repos/Picocrypt-NG/Picocrypt-NG/releases/$RELEASE_ID/assets"
  gh api --method POST -H 'Content-Type: application/octet-stream' \
    "$url?name=$file" --input "$payload" |
    jq -e --arg name "$file" --arg digest "sha256:$hash" \
      'select(.name == $name and .state == "uploaded" and .digest == $digest) | .id'
)
```

Stop on any error and check the actual release before retrying. When the
checker lists no missing files, run `ready` to download and verify the full
public inventory and issue a new receipt before any further operation.

### Direct builds and publication controls

The seven direct build workflows remain a fallback for platform validation and
staging. Their existing `publish_release=true` input signs and stages only.
Use `publish_release=false` for unsigned validation. On Windows also set
`signpath_test=false` and `signpath_release_dry_run=false`. Check the actual source
SHA and version of each direct run against the reviewed commit. A single
coordinator stage run reports when the entire candidate is ready for approval.

`stage` and `publish` require a manual dispatch from `main` in this repository,
with matching workflow and checkout SHAs. The publish workflow can promote an
earlier approved source commit that is still on `main` and matches the current
release version and policy. Keep workflow-file changes out of `main` between staging and
publication when possible. GitHub can deny tag creation or release publication
if the target commit differs from the default branch in workflow files. A changed
draft or different source requires a new verified receipt and approval before
publication.

Production signing, publication and additions require separate explicit authorization, including a signed staging
rehearsal. Inspect the actual `release` environment branch policy, required
reviewers and self-review settings before execution. Record the named approver
and decision. The final stage verification uses the protected environment's
`contents: write` token permission for draft visibility in the GitHub Releases
API. The verification script only reads the draft. Review SignPath requests as
described above. `signpath_release_dry_run` still performs production signing.
macOS retains its existing ad-hoc bundle seal; these modes do not add Developer ID
signing or notarization.

Retain the source SHA, stage run ID and attempt, receipt artifact ID, draft
release ID, candidate digest, immutable raw/signing-input/signed-generation
artifact IDs, official ZIP SHA-256 digests and each artifact's producing attempt.
Keep the receipt available through the publication and retry window.
Keep tool versions, verification reports and approval records through the
signing/retry window. Keep credentials, private keys, memory dumps and personal
filesystem paths out of this evidence. The release gate verifies remote bytes,
provenance, exact asset ownership and the source-bound tag before publication.

Read back the public release ID, tag, target SHA, `draft=false`, `prerelease=false`
and the approved inventory. When using a core receipt, expect at least the
34 verified core assets. After Windows staging completes, verify the entire
42-asset set on the same release ID.
Keep the approved draft untouched during publication. The shared queue serializes
workflow writes, and the finalizer checks the approved inventory before and after
publication. GitHub's editor is outside that queue. If publication fails after
updating the release, inspect its actual state before taking any recovery action.

After an HTTP `502 Bad Gateway` during a Windows upload, GitHub may leave a
zero-byte asset in state `starter`. Before retrying, list assets for the approved
release ID and confirm the placeholder's exact asset ID, expected Windows asset
name, state `starter`, and size zero. Obtain separate approval to delete only
that asset by ID. Preserve all uploaded binaries and their sidecars.
[GitHub release asset uploads](https://docs.github.com/en/rest/releases/assets#upload-a-release-asset)

If both stage verifiers were skipped and only the result job failed, inspect the
original `main` attempt and independently verify the complete draft. Use Bash
from the reviewed coordinator checkout with `gh` authenticated for draft access.
Set `RELEASE_ID` to the numeric draft ID and `SOURCE_SHA` to the original
stage commit (40 lowercase hex digits). This read-only command computes the
full candidate digest from the manifest, exact release notes and 42 asset
records. It preserves the canonical JSON's final newline.

```bash
(
  set -euo pipefail
  [[ $RELEASE_ID =~ ^[1-9][0-9]*$ && $SOURCE_SHA =~ ^[0-9a-f]{40}$ ]]
  repo=Picocrypt-NG/Picocrypt-NG
  version=$(cat VERSION)
  draft=$(gh api "repos/$repo/releases/$RELEASE_ID")
  manifest=$(bash .github/actions/stage-release/release-manifest.sh "$version" | sha256sum)
  notes=$(jq -je '.body | strings | select(length > 0)' <<< "$draft" | sha256sum)
  candidate=$(jq -ceS --arg repo "$repo" --arg version "$version" \
    --arg id "$RELEASE_ID" --arg source "$SOURCE_SHA" \
    --arg manifest "${manifest%% *}" --arg notes "${notes%% *}" '
    select(.draft == true and .prerelease == false and (.id | tostring) == $id and
      .target_commitish == $source and .tag_name == $version and
      (.assets | length) == 42 and (.assets | unique_by(.name) | length) == 42 and
      all(.assets[]; .state == "uploaded" and .size > 0 and
        (.digest | test("\\Asha256:[0-9a-f]{64}\\z")))) |
    {schema:1,repository:$repo,version:$version,source_sha:$source,release_id:.id,
     manifest_sha256:$manifest,notes_sha256:$notes,
     assets:(.assets | map({id,name,state,size,digest}) | sort_by(.name))}
  ' <<< "$draft")
  snapshot=$(mktemp)
  printf '%s\n' "$candidate" > "$snapshot"
  sha256sum "$snapshot"
)
```

Compare the temporary JSON file named in the output with the independently
verified inventory. Retain the file with the release evidence and use the
first field of the output as `FULL_CANDIDATE_SHA256`. Keep the original
attempt records available through publication and retries.
Dispatch `recover` from reviewed `main` with `recovery` set to
`RUN_ID:ATTEMPT:FULL_CANDIDATE_SHA256` and leave `stage_receipt_id` empty.
The coordinator authenticates the original attempt, checks its ancestry and
version, verifies each pair against that original commit and rereads the draft.
It issues a full recovery receipt bound to both commits. Use its artifact ID
only in a separately authorized `publish` dispatch. A failed verification,
incomplete inventory or changed digest must stop recovery.

For other staging failures, first verify the original staged artifact/bundle pairs by
ID, digest, source and provenance. Then use **Re-run failed jobs** in the original
`stage` run.
Successful signing jobs' retained full-owner generations let staging retry
restore and verify the original bytes without signing or attesting again.
The producing attempt can precede the
retry attempt. A partial staged set must retain its original artifact/bundle
pairs. If a required retained artifact expired, or a partial set cannot be
completed with its original bytes, stop for an explicit recovery decision.
Rebuilding or generating replacement signatures is not a recovery fallback;
the same source SHA can produce different bytes, timestamps or signatures.
Existing release assets must not be overwritten.

For a publication retry, use the original approved stage receipt ID. A later
workflow attempt cannot replace that artifact ID. If the receipt expires or is
deleted, stop for a separately approved recovery of the same verified
candidate.
If GitHub rejects creation of the release tag after `main` advances, verify the
candidate and obtain operator approval to create the exact tag at that candidate
SHA before retrying. Do not point the tag at the newer head.
If GitHub still denies publication, leave the draft intact and review the
permission failure with the release operator.

Rotate a signing identity through one reviewed change to its public trust
anchors, verification fixtures and service policy before using replacement
credentials. Retain historical public verification material. AppImage rotation
must keep this file and its verifier manifest consistent; Android rotation must
update the pinned certificate digest; SignPath rotation must update every
production certificate check.

For each legacy Go update, review the source/bootstrap hashes, immutable vendor
commit and local patches together with `build-legacy-go.ps1` and its manifest.
Retain filesystem, randomness, PE and import regressions. A legacy release
candidate also needs execution in isolated Windows 7 and Windows 8 VMs;
`windows-2022` checks alone do not establish that compatibility.

Review CodeQL languages and extraction diagnostics for the selected SHA,
including excluded platform/build-tag files and native dependency failures.
Keep this evidence separate from the bounded models and source contracts in
[`verification/README.md`](verification/README.md); stable PCV3 releases require
human review of audit-critical product changes. Paid Apple Developer ID and
notarization require a separate budget/credential decision and a
quarantined-download smoke test on a clean supported macOS system.

Hosted validation of the promotion path requires a separately authorized
rehearsal. Local policy and runtime fixtures cover the routing and verification
logic. Signing, publication, failed-job retry and retention recovery also
require evidence from hosted jobs.
