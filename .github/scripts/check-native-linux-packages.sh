#!/usr/bin/env bash
set -euo pipefail

packages=$(realpath "${1:?expected the artifact output directory}")
payload=$(realpath "${2:?expected the shared Linux usr tree}")
root=$(pwd -P)
lock=.github/toolchains/linux-release/native-packages.json
arch_image=$(jq -er '.arch_image | select(test("^docker[.]io/library/archlinux@sha256:[a-f0-9]{64}$"))' "$lock")
ARCH_PACKAGE_SNAPSHOT=$(jq -er '.arch_snapshot | select(test("^[0-9]{4}/[0-9]{2}/[0-9]{2}$"))' "$lock")
fedora_image=$(jq -er '.fedora_image | select(test("^docker[.]io/library/fedora@sha256:[a-f0-9]{64}$"))' "$lock")
work=$(mktemp -d)
chmod 0755 "$work"
trap 'rm -rf -- "$work"' EXIT
(
    cd "$(dirname "$payload")"
    find usr -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum
) > "$work/payload.sha256"
test -s "$work/payload.sha256"
license_digest=$(sha256sum "$root/LICENSE")
printf '%s  usr/share/licenses/picocrypt-ng/LICENSE\n' "${license_digest%% *}" >> "$work/payload.sha256"
install -m 0755 "$root/.github/scripts/smoke-linux-gui.sh" "$work/smoke.sh"
PACKAGE_EXPECTED_VERSION=$(cat VERSION)
export PACKAGE_EXPECTED_VERSION ARCH_PACKAGE_SNAPSHOT

check_package() {
    local image=$1 manager=$2 file=$3
    docker run --rm --init --platform linux/amd64 --security-opt no-new-privileges \
        --mount "type=bind,source=$packages/$file,target=/input/$file,readonly" \
        --mount "type=bind,source=$work,target=/check,readonly" \
        --env PACKAGE_EXPECTED_VERSION --env ARCH_PACKAGE_SNAPSHOT "$image" bash -euo pipefail -c '
        manager=$1
        package=$2
        case "$manager" in
            pacman)
                printf "Server = https://archive.archlinux.org/repos/%s/\$repo/os/\$arch\n" "$ARCH_PACKAGE_SNAPSHOT" > /etc/pacman.d/mirrorlist
                pacman -Syu --noconfirm
                pacman -U --noconfirm "$package"
                test "$(pacman -Q picocrypt-ng)" = "picocrypt-ng $PACKAGE_EXPECTED_VERSION-1"
                owned_files=$(pacman -Qlq picocrypt-ng)
                ;;
            dnf)
                dnf -y install --setopt=install_weak_deps=False "$package"
                test "$(rpm -q --qf "%{VERSION}-%{RELEASE} %{ARCH}" picocrypt-ng)" = "$PACKAGE_EXPECTED_VERSION-1 x86_64"
                owned_files=$(rpm -ql picocrypt-ng)
                ;;
            *) exit 2 ;;
        esac
        cd /
        sha256sum --check /check/payload.sha256
        expected=$(awk "{print \"/\" \$2}" /check/payload.sha256 | LC_ALL=C sort)
        installed=$(while IFS= read -r path; do
            if [[ -f "$path" && ! -L "$path" ]]; then
                printf "%s\n" "$path"
            else
                test -d "$path" && test ! -L "$path" || exit 1
            fi
        done <<<"$owned_files" | LC_ALL=C sort)
        test "$installed" = "$expected"
        case "$manager" in
            pacman) pacman -S --noconfirm --needed xorg-server-xvfb openbox xdotool wmctrl mesa procps-ng ;;
            dnf) dnf -y install --setopt=install_weak_deps=False xorg-x11-server-Xvfb openbox xdotool wmctrl mesa-dri-drivers procps-ng util-linux ;;
        esac
        runuser -u nobody -- bash /check/smoke.sh /usr/bin/picocrypt-ng-gui
    ' bash "$manager" "/input/$file"
}

check_package "$arch_image" pacman Picocrypt-NG-x86_64.pkg.tar.zst
check_package "$fedora_image" dnf Picocrypt-NG-x86_64.rpm
