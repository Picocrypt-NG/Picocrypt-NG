#!/usr/bin/env bash
set -euo pipefail

packages=$(realpath "${1:?expected the downloaded Linux AMD64 artifact directory}")
version=$(cat VERSION)
lock=.github/toolchains/linux-release/native-packages.json
arch_image=$(jq -er '.arch_image | select(test("^docker[.]io/library/archlinux@sha256:[a-f0-9]{64}$"))' "$lock")
fedora_image=$(jq -er '.fedora_image | select(test("^docker[.]io/library/fedora@sha256:[a-f0-9]{64}$"))' "$lock")

verify_package() {
    local image=$1 format=$2 file=$3
    docker run --rm --init --platform linux/amd64 --network none --cap-drop ALL \
        --security-opt no-new-privileges --read-only \
        --mount "type=bind,source=$packages/$file,target=/input/package,readonly" \
        --mount "type=bind,source=$packages/Picocrypt-NG,target=/input/gui,readonly" \
        "$image" bash -euo pipefail -c '
        version=$1
        case "$2" in
            arch)
                metadata=$(bsdtar -xOf /input/package .PKGINFO)
                fields=$(grep -E "^(arch|pkgname|pkgver) = " <<<"$metadata" | LC_ALL=C sort)
                test "$fields" = "$(printf "arch = x86_64\npkgname = picocrypt-ng\npkgver = %s-1" "$version")"
                actual=$(bsdtar -xOf /input/package usr/bin/picocrypt-ng-gui | sha256sum)
                ;;
            rpm)
                metadata=$(rpm -qp --qf "%{NAME} %{VERSION}-%{RELEASE} %{ARCH} %{BUILDHOST}" /input/package)
                test "$metadata" = "picocrypt-ng $version-1 x86_64 picocrypt-ng-release"
                actual=$(rpm2archive -n - < /input/package | tar -xOf - ./usr/bin/picocrypt-ng-gui | sha256sum)
                ;;
            *) exit 2 ;;
        esac
        expected=$(sha256sum < /input/gui)
        test "$actual" = "$expected"
    ' bash "$version" "$format" || {
        printf 'Linux native package metadata or executable mismatch: %s\n' "$file" >&2
        return 1
    }
}

verify_package "$arch_image" arch Picocrypt-NG-x86_64.pkg.tar.zst
verify_package "$fedora_image" rpm Picocrypt-NG-x86_64.rpm
