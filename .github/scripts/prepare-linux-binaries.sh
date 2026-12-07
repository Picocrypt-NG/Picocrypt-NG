#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C

arch=${1:?expected native architecture}
gui=$(realpath -e "${2:?expected uncompressed GUI}")
cli=$(realpath -e "${3:?expected uncompressed CLI}")
# shellcheck source=/dev/null
. /etc/os-release
test "$ID:$VERSION_ID" = ubuntu:22.04
test "$(getconf GNU_LIBC_VERSION)" = 'glibc 2.35'
test "$(dpkg --print-architecture)" = "$arch"

# UPX removes the ELF version information used for both the ABI check and shlibdeps.
for binary in "$gui" "$cli"; do
    versions=$(readelf --wide --version-info "$binary" |
        awk '{for (i=1; i<NF; i++) if ($i == "Name:" && $(i+1) ~ /^GLIBC_/) print substr($(i+1),7)}' |
        sort -Vu)
    if [[ -z "$versions" ]]; then
        # A static Go executable still has a .text section. A packed stub can
        # hide both the original interpreter and all versioned imports.
        headers=$(readelf --wide --program-headers --section-headers "$binary")
        if grep -qw INTERP <<<"$headers" || ! grep -Eq '\][[:space:]]+\.text[[:space:]]' <<<"$headers"; then
            echo "Cannot verify the original ELF in $binary" >&2
            exit 1
        fi
        continue
    fi
    while IFS= read -r version; do
        if ! [[ $version =~ ^[0-9]+([.][0-9]+)+$ ]] || ! dpkg --compare-versions "$version" le 2.35; then
            echo "$binary requires GLIBC_$version beyond the Ubuntu 22.04 baseline" >&2
            exit 1
        fi
    done <<<"$versions"
    echo "$(basename "$binary") requires GLIBC_$(tail -1 <<<"$versions")"
done

if [[ $arch == amd64 ]]; then
    work=$(mktemp -d)
    trap 'rm -rf -- "$work"' EXIT
    mkdir "$work/debian"
    printf 'Source: picocrypt-ng\n\nPackage: picocrypt-ng\nArchitecture: amd64\n' > "$work/debian/control"
    substvar=$(cd "$work" && dpkg-shlibdeps -O -e"$gui")
    depends=${substvar#shlibs:Depends=}
    [[ -n $depends && $depends != "$substvar" && $depends != *$'\n'* ]]
    control_dir=Picocrypt-NG/Picocrypt-NG/DEBIAN
    install -d "$control_dir"
    cat > "$control_dir/control" <<EOF
Package: picocrypt-ng
Version: $(cat VERSION)
Architecture: amd64
Maintainer: Picocrypt-NG
Priority: optional
Section: utils
Depends: $depends, libgtk-3-0, shared-mime-info, desktop-file-utils, hicolor-icon-theme
Recommends: gtk-update-icon-cache
Description: Picocrypt-NG file encryption utility
EOF
fi
