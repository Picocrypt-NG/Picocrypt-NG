# AppImage build package lock

Regular PR and release builds pull the builder and verifier by digest from
`../appimage-images.json`. A build prepared for signing verifies the builder's
attestation before pulling it. The release signing job verifies the signer and
verifier attestations before pulling either.
Release materials record these references and their publisher source commits.
Image publication builds the builder from the digest-pinned Ubuntu 22.04
amd64 base in `manifest.json`. The package closure includes the CGO compiler,
GTK and X11 libraries, and the desktop and image packaging tools.
The independent `../appimage-build.json` lock pins linuxdeploy, appimagetool,
and the AppImage runtime.

The lock records package files resolved against authenticated Ubuntu Jammy
indexes. The downloader looks for those exact files on the Ubuntu mirror at
`mirrors.edge.kernel.org`, the Ubuntu Archive, and the dated Snapshot
endpoints. Snapshot timestamps in the manifests identify download locations.
The downloader tries another endpoint when a download fails.
Every retrieved package must match its locked SHA-256 and metadata before
offline installation.
The signature verifier applies the same transport policy to its own package
lock and uses the fallback dates in `../appimage-verifier/manifest.json`.

## Update a published toolchain

Submit recipe and package-lock changes for review first. The AppImage PR check
builds the proposed builder or verifier from source when its inputs change.
Release jobs continue to use the active pins during recipe review and publication.

Dispatch **Publish AppImage toolchain image** on `main` with the full reviewed
commit SHA. Choose the `image_kind` to build and test:

- `builder` is the default and smoke-tests an unsigned AppImage.
- `verifier` tests the image on the pinned public signed AppImage and an
  unsigned copy.
- `signer` tests signing with a disposable key and checks the signed fixture
  with a locally built verifier.

Select `publish_image` to archive and publish the tested image to
`ghcr.io/picocrypt-ng/appimage-builder`, `ghcr.io/picocrypt-ng/appimage-verifier`,
or `ghcr.io/picocrypt-ng/appimage-signer`. The publishing job verifies the
same-run archive and matches the registry manifest to the tested image
configuration before recording its provenance.

The run summary records the immutable registry reference, source commit and
recipe hash. For the first publication, a package administrator must make the
GHCR package public before fork PRs can pull the image. After the publication
run succeeds, use a fresh Docker configuration to verify an anonymous pull of
the exact digest. Submit the image reference and source SHA from the run summary
as one update to `../appimage-images.json`. The PR verifies the attestation
against the upstream publisher and the exact image name, digest, and source
commit. To run the same check locally:

```sh
bash .github/scripts/verify-appimage-image-provenance.sh
```

Retain previously pinned digests for retries of releases that use them.

## Refresh the lock

Run from the repository root on Linux amd64 with Docker and jq. Review the new
base digest, snapshot, and package roots in the manifest before resolving
dependencies. The following command writes a proposed lock to a fresh temporary
directory. It configures APT to verify the Ubuntu snapshot's signed indexes
using the archive keyring from the pinned base. Checking the index expiry is
disabled for the explicitly selected historical snapshot. Signature and package
hash checks remain enabled.

When resolving from current Ubuntu mirrors, keep the expiry check enabled and
record the authenticated InRelease hashes with the lock review.

```bash
set -euo pipefail
manifest=.github/toolchains/appimage-release/manifest.json
base=$(jq -er .base_image "$manifest")
snapshot=$(jq -er .snapshot "$manifest")
roots=$(jq -er '.root_packages[]' "$manifest")
mapfile -t packages <<<"$roots"
draft=$(mktemp -d)
ca=$(realpath /etc/ssl/certs/ca-certificates.crt)

docker pull --platform linux/amd64 "$base"
docker run --rm --pull never --platform linux/amd64 \
    --mount "type=bind,src=$ca,dst=/etc/ssl/certs/ca-certificates.crt,readonly" \
    --entrypoint /bin/bash -i "$base" -s -- "$snapshot" "${packages[@]}" \
    > "$draft/os-packages-amd64.lock" <<'RESOLVE'
set -euo pipefail
snapshot=$1
shift
archive=/appimage-lock-downloads
sources=/tmp/appimage.sources.list
mkdir "$archive"
for suite in jammy jammy-updates jammy-security; do
    printf 'deb [signed-by=/usr/share/keyrings/ubuntu-archive-keyring.gpg] https://snapshot.ubuntu.com/ubuntu/%s %s main universe\n' \
        "$snapshot" "$suite"
done > "$sources"
apt_options=(-o "Dir::Etc::sourcelist=$sources" -o Dir::Etc::sourceparts=/dev/null
             -o Acquire::Check-Valid-Until=false -o Acquire::Retries=2
             -o APT::Update::Error-Mode=any -o Acquire::https::Timeout=25
             -o "Dir::Cache::archives=$archive")
apt-get "${apt_options[@]}" update >&2
apt-get "${apt_options[@]}" --yes --download-only --no-install-recommends install "$@" >&2

shopt -s nullglob
files=("$archive"/*.deb)
(( ${#files[@]} > 0 ))
for file in "${files[@]}"; do
    IFS=$'\t' read -r name version arch \
        <<<"$(dpkg-deb --show --showformat='${Package}\t${Version}\t${Architecture}' "$file")"
    digest=$(sha256sum < "$file")
    digest=${digest%% *}
    record=$(apt-cache "${apt_options[@]}" show "$name=$version" |
        awk -v arch="$arch" -v digest="$digest" '
          BEGIN {RS=""; FS="\n"}
          { path=""; hash=""; architecture=""; for (i=1;i<=NF;i++) {
              if ($i ~ /^Architecture: /) architecture=substr($i,15)
              if ($i ~ /^Filename: /) path=substr($i,11)
              if ($i ~ /^SHA256: /) hash=substr($i,9)
            }
            if (architecture == arch && hash == digest && path ~ /^pool\//) print path;
          }' | LC_ALL=C sort -u)
    [[ $record =~ ^pool/(main|universe)/[^[:space:]]+[.]deb$ ]]
    printf '%s\t%s\t%s\t%s\t%s\n' "$name" "$version" "$arch" "$digest" "$record"
done | LC_ALL=C sort -t $'\t' -k1,1
RESOLVE
printf '%s\n' "$draft/os-packages-amd64.lock"
```

Each row binds the downloaded package's name, version, architecture, SHA-256
and archive path to a record in the signed indexes. Review the proposed lock
and manifest together. The unsigned AppImage validation then verifies the
lock again, installs its package closure offline, builds the AppDir and runs
the packaged binary.
