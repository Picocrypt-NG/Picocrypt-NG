#!/usr/bin/env bash
set -euo pipefail
umask 077
ulimit -c 0
export LC_ALL=C
unset LD_LIBRARY_PATH LD_PRELOAD LD_AUDIT APPIMAGE_EXTRACT_AND_RUN APPDIR
fail() { printf 'AppImage verifier: %s\n' "$*" >&2; exit 2; }
trap 'exit 2' ERR
[[ $# == 1 ]] || fail 'Usage: verify-appimage.sh APPIMAGE'
for dependency in jq timeout mktemp cp chmod rm dirname awk docker cat grep; do
  command -v "$dependency" >/dev/null || fail "required command not found: $dependency"
done
[[ -f $1 && -r $1 ]] || fail 'input is not a readable regular file'
script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
image=$(bash "$script_dir/install-appimage-verifier.sh") || fail 'verifier setup failed'
[[ $image =~ ^sha256:[0-9a-f]{64}$ ]] || fail 'installer did not return an image ID'
exec bash "$script_dir/run-appimage-verifier.sh" "$image" "$1"
