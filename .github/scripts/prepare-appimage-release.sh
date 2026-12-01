#!/usr/bin/env bash
set -euo pipefail

work=${1:?prepared Go directory}
mode=${2:-pinned}
test -x "$work/go/bin/go"
materials=$(bash .github/scripts/release-materials.sh build-appimage.yml amd64 "$mode")
materials=$(jq -ce --arg go "$(<"$work/archive.sha256")" 'select(.go_sha256 == $go)' \
    <<<"$materials")

run=(docker run --rm --platform linux/amd64 --pull never --network none)
case "$mode" in
    pinned)
        image=$(bash .github/scripts/pull-appimage-image.sh builder)
        test "$("${run[@]}" "$image" getconf GNU_LIBC_VERSION)" = 'glibc 2.35'
        ;;
    bootstrap)
        toolchain=.github/toolchains/appimage-release
        lock=$toolchain/manifest.json
        package_lock=$toolchain/os-packages-amd64.lock
        glibc=$(jq -er '.glibc | select(. == "2.35")' "$lock")
        roots=$(jq -er '.root_packages | select(type == "array" and length > 0
            and all(.[]; test("^[a-z0-9.+-]+$"))) | .[]' "$lock")
        mapfile -t root_packages <<< "$roots"
        base=$(jq -er 'select(.schema_version == 1) | .base_image' "$lock")
        snapshot=$(jq -er '.snapshot' "$lock")
        fallback_snapshot=$(jq -er '.fallback_snapshot | select(test("^[0-9]{8}T[0-9]{6}Z$"))' "$lock")
        bash .github/scripts/prepare-debian-release-image.sh amd64 "$work" "$base" "$snapshot" \
            "$package_lock" "$fallback_snapshot"
        image=$(<"$work/image.id")
        [[ $image =~ ^sha256:[a-f0-9]{64}$ ]]
        "${run[@]}" --mount "type=bind,source=$(realpath "$package_lock"),target=/os-packages.lock,readonly" "$image" \
            bash -euo pipefail -c '
                expected_glibc=$1
                shift
                test "$(getconf GNU_LIBC_VERSION)" = "glibc $expected_glibc"
                while IFS=$'"'"'\t'"'"' read -r name version arch _sha _path; do
                    actual=$(dpkg-query --show --showformat='"'"'${Version}\t${Architecture}'"'"' "$name")
                    test "$actual" = "$(printf "%s\t%s" "$version" "$arch")"
                done < /os-packages.lock
                for package in "$@"; do
                    test "$(dpkg-query --show --showformat='"'"'${Status}'"'"' "$package")" = "install ok installed"
                done
            ' _ "$glibc" "${root_packages[@]}"
        ;;
    *) printf 'Invalid AppImage builder mode: %s\n' "$mode" >&2; exit 1 ;;
esac
printf '%s\n' "$materials" > "$work/appimage-materials.json"
printf 'RELEASE_APPIMAGE_IMAGE=%s\n' "$image" >> "$GITHUB_ENV"
