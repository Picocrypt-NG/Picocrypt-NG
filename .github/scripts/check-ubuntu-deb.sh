#!/usr/bin/env bash
set -euo pipefail

deb=$(realpath -e "${1:?expected the built Debian package}")
lock=.github/toolchains/linux-release
jammy=$(jq -er '.architectures.amd64.base_image' "$lock/manifest.json")
noble=$(jq -er '.ubuntu_24_04_image' "$lock/native-packages.json")
root=$(pwd -P)
version=$(<VERSION)

check_install() {
    local release=$1 image=$2
    [[ $image =~ ^ubuntu@sha256:[0-9a-f]{64}$ ]]
    docker run --rm --init --platform linux/amd64 --security-opt no-new-privileges \
        --mount "type=bind,source=$deb,target=/input/picocrypt-ng.deb,readonly" \
        --mount "type=bind,source=$root/.github/scripts/smoke-linux-gui.sh,target=/check/smoke.sh,readonly" \
        --mount "type=bind,source=$root/dist/linux/io.github.picocrypt_ng.Picocrypt-NG.metainfo.xml,target=/check/app.metainfo.xml,readonly" \
        --env DEBIAN_FRONTEND=noninteractive "$image" bash -euo pipefail -c '
            . /etc/os-release
            test "$VERSION_ID" = "$1"
            printf "Testing picocrypt-ng %s on Ubuntu %s (%s)\n" "$2" "$VERSION_ID" "$(getconf GNU_LIBC_VERSION)"
            apt-get update -qq
            apt-get install -y --no-install-recommends /input/picocrypt-ng.deb
            installed=$(dpkg-query -W -f="\${Version}" picocrypt-ng)
            test "$installed" = "$2"
            test "$(/usr/bin/picocrypt-ng-gui --version)" = "Picocrypt-NG version v$2"

            if [[ $VERSION_ID == 24.04 ]]; then
                # Jammy predates the vcs-browser field in the AppStream metadata.
                apt-get install -y --no-install-recommends appstream
                appstreamcli validate --no-net /check/app.metainfo.xml
            fi
            apt-get install -y --no-install-recommends xvfb openbox xdotool wmctrl libgl1-mesa-dri procps
            runuser -u nobody -- bash /check/smoke.sh /usr/bin/picocrypt-ng-gui
        ' bash "$release" "$version"
}

check_install 22.04 "$jammy"
check_install 24.04 "$noble"
