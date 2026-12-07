#!/usr/bin/env bash
set -euo pipefail

arch=${1:?expected release architecture}
work=${2:?prepared Go directory}
upx_package=${3:?expected UPX package}
upx_digest=${4:?expected UPX checksum}
[[ $arch == amd64 || $arch == arm64 ]]
test "$(dpkg --print-architecture)" = "$arch"
toolchain=.github/toolchains/linux-release
lock=$toolchain/manifest.json
snapshot=$(jq -er '.snapshot | select(test("^[0-9]{8}T[0-9]{6}Z$"))' "$lock")
upx_version=$(jq -er '.upx_version | select(test("^[0-9]+[.][0-9]+[.][0-9]+$"))' "$lock")
test "$upx_package" = "upx-$upx_version-${arch}_linux"
test "$upx_digest" = "$(jq -er --arg arch "$arch" '.architectures[$arch].upx_sha256 | select(test("^[0-9a-f]{64}$"))' "$lock")"
base=$(jq -er --arg arch "$arch" '.architectures[$arch].base_image | select(test("^ubuntu@sha256:[a-f0-9]{64}$"))' "$lock")

fetch() {
    local url=$1 file=$2 digest=$3
    curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
        --retry 3 --connect-timeout 20 --max-time 300 --output "$file" "$url"
    printf '%s  %s\n' "$digest" "$file" | sha256sum --check --strict --status
}

fetch "https://github.com/upx/upx/releases/download/v$upx_version/$upx_package.tar.xz" "$work/upx.tar.xz" "$upx_digest"
tar -xJf "$work/upx.tar.xz" -C "$work" "$upx_package/upx"
test -x "$work/$upx_package/upx"
if [[ $arch == amd64 ]]; then
    native_lock=$toolchain/native-packages.json
    nfpm_version=$(jq -er '.nfpm.version | select(test("^[0-9]+[.][0-9]+[.][0-9]+$"))' "$native_lock")
    nfpm_sha256=$(jq -er '.nfpm.sha256 | select(test("^[0-9a-f]{64}$"))' "$native_lock")
    fetch "https://github.com/goreleaser/nfpm/releases/download/v$nfpm_version/nfpm_${nfpm_version}_Linux_x86_64.tar.gz" \
        "$work/nfpm.tar.gz" "$nfpm_sha256"
    tar -xzf "$work/nfpm.tar.gz" -C "$work" nfpm
    test -f "$work/nfpm"
    test ! -L "$work/nfpm"
    test -x "$work/nfpm"
    printf 'RELEASE_NFPM=%s\n' "$work/nfpm" >> "$GITHUB_ENV"
fi
bash .github/scripts/prepare-debian-release-image.sh "$arch" "$work" "$base" "$snapshot" \
    "$toolchain/os-packages-$arch.lock"
image=$(<"$work/image.id")
docker run --rm --platform "linux/$arch" --pull never --network none --read-only --cap-drop ALL \
    "$image" sh -euc '
        . /etc/os-release
        test "$ID" = ubuntu && test "$VERSION_ID" = "$1" && test "$(getconf GNU_LIBC_VERSION)" = "glibc $2" || {
            echo "Unexpected release build environment: $ID $VERSION_ID, $(getconf GNU_LIBC_VERSION)" >&2
            exit 1
        }
        if [ "$3" = amd64 ]; then dpkg-shlibdeps --version; fi
    ' sh "$(jq -er .ubuntu_version "$lock")" "$(jq -er .glibc "$lock")" "$arch"
materials=$(bash .github/scripts/release-materials.sh build-linux.yml "$arch")
jq -ce --arg go "$(<"$work/archive.sha256")" --arg upx "$upx_digest" \
    'select(.go_sha256 == $go and .upx_sha256 == $upx)' <<<"$materials" > "$work/materials.json"
if [[ $arch == amd64 ]]; then
    jq -e --arg nfpm "$nfpm_sha256" '.nfpm_sha256 == $nfpm' "$work/materials.json" >/dev/null
fi
printf 'RELEASE_LINUX_IMAGE=%s\nRELEASE_UPX=%s\n' "$image" "$work/$upx_package/upx" >> "$GITHUB_ENV"
