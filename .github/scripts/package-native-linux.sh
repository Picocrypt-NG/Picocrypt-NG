#!/usr/bin/env bash
set -euo pipefail

LINUX_PACKAGE_USR=$(realpath "${1:?expected the shared Linux usr tree}")
output=${2:?expected an artifact output directory}
test -x "$LINUX_PACKAGE_USR/bin/picocrypt-ng-gui"
LINUX_PACKAGE_VERSION=$(cat VERSION)
[[ $LINUX_PACKAGE_VERSION =~ ^[0-9]+[.][0-9]+([.][0-9]+)?$ ]]
SOURCE_DATE_EPOCH=$(git show -s --format=%ct HEAD)
[[ $SOURCE_DATE_EPOCH =~ ^[1-9][0-9]*$ ]]
export LINUX_PACKAGE_USR LINUX_PACKAGE_VERSION SOURCE_DATE_EPOCH
mkdir -p -- "$output"

"${RELEASE_NFPM:?}" package --config dist/linux/nfpm.yml \
    --packager archlinux --target "$output/Picocrypt-NG-x86_64.pkg.tar.zst"
"$RELEASE_NFPM" package --config dist/linux/nfpm.yml \
    --packager rpm --target "$output/Picocrypt-NG-x86_64.rpm"
