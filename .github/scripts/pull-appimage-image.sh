#!/usr/bin/env bash
set -euo pipefail

fail() { printf 'AppImage toolchain: %s\n' "$1" >&2; exit 1; }

[[ $# == 1 ]] || fail 'Usage: pull-appimage-image.sh builder|verifier|signer'
role=$1
case "$role" in
    builder|verifier|signer) ;;
    *) fail 'Invalid image role' ;;
esac

scripts=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
reference=$(jq -er --arg role "$role" '.[$role] | select(type == "string")' "$scripts/../toolchains/appimage-images.json")
[[ $reference =~ ^ghcr[.]io/picocrypt-ng/appimage-$role@sha256:[0-9a-f]{64}$ ]] ||
    fail "Expected an immutable Picocrypt NG $role image reference"

docker_config=$(mktemp -d)
trap 'rm -rf -- "$docker_config"' EXIT
printf '%s\n' '{"auths":{"ghcr.io":{}}}' > "$docker_config/config.json"
export DOCKER_CONFIG="$docker_config"
docker pull --platform linux/amd64 "$reference" >&2
description=$(docker image inspect --format '{{.Id}} {{.Os}}/{{.Architecture}}' "$reference")
[[ $description =~ ^(sha256:[0-9a-f]{64})[[:space:]]linux/amd64$ ]] ||
    fail "Expected a linux/amd64 $role image configuration"
printf '%s\n' "${BASH_REMATCH[1]}"
