#!/usr/bin/env bash
set -euo pipefail

scripts=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
pins=$(bash "$scripts/read-appimage-image-pins.sh")
repository=Picocrypt-NG/Picocrypt-NG
docker_config=$(mktemp -d)
trap 'rm -rf -- "$docker_config"' EXIT
export DOCKER_CONFIG="$docker_config"

if (( $# == 0 )); then
    set -- builder verifier signer
fi

for role in "$@"; do
    case "$role" in
        builder|verifier|signer) ;;
        *) printf 'Invalid AppImage image role\n' >&2; exit 1 ;;
    esac
    reference=$(jq -er --arg role "$role" '.[$role].reference' <<< "$pins")
    source_sha=$(jq -er --arg role "$role" '.[$role].source_sha' <<< "$pins")
    attestation=$(gh attestation verify "oci://$reference" --repo "$repository" \
        --signer-workflow "$repository/.github/workflows/publish-appimage-builder.yml" \
        --source-ref refs/heads/main --source-digest "$source_sha" --deny-self-hosted-runners \
        --format json)
    if ! jq -e --arg name "${reference%@*}" --arg digest "${reference##*@sha256:}" '
        any(.[]; any(.verificationResult.statement.subject[]; .name == $name and .digest.sha256 == $digest))
    ' <<< "$attestation" >/dev/null; then
        printf 'AppImage %s has no verified attestation for its image name and digest\n' "$role" >&2
        exit 1
    fi
    printf 'Verified AppImage %s provenance: %s\n' "$role" "$reference"
done
