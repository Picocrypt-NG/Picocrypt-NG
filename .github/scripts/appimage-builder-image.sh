#!/usr/bin/env bash
set -euo pipefail

mode=${1:?expected archive or publish}
archive=${2:?expected image archive path}
repository=ghcr.io/picocrypt-ng/appimage-builder
export -n APPIMAGE_REGISTRY_TOKEN

fail() {
    printf '%s\n' "$*" >&2
    exit 1
}

[[ ${GITHUB_REPOSITORY:-} == Picocrypt-NG/Picocrypt-NG &&
   ${GITHUB_REF:-} == refs/heads/main &&
   ${GITHUB_EVENT_NAME:-} == workflow_dispatch &&
   ${GITHUB_WORKFLOW_REF:-} == Picocrypt-NG/Picocrypt-NG/.github/workflows/publish-appimage-builder.yml@refs/heads/main ]] ||
    fail "Builder publication requires the manual builder workflow on upstream main"
[[ ${APPIMAGE_SOURCE_SHA:-} =~ ^[0-9a-f]{40}$ && $APPIMAGE_SOURCE_SHA == "${GITHUB_SHA:-}" &&
   $APPIMAGE_SOURCE_SHA == "${GITHUB_WORKFLOW_SHA:-}" &&
   $(git rev-parse HEAD) == "$APPIMAGE_SOURCE_SHA" ]] || fail "Builder source does not match the reviewed commit"

recipe_files=(
    .github/toolchains/appimage-release/manifest.json
    .github/toolchains/appimage-release/os-packages-amd64.lock
    .github/toolchains/linux-release/Dockerfile
    .github/scripts/prepare-debian-release-image.sh
    .github/scripts/download-appimage-deb.sh
)
for file in "${recipe_files[@]}"; do
    [[ -f $file && ! -L $file && -s $file ]] || fail "Invalid builder recipe input: $file"
done
recipe_sha256=$(sha256sum -- "${recipe_files[@]}" | sha256sum)
recipe_sha256=${recipe_sha256%% *}

verify_image() {
    local image=$1
    [[ $image =~ ^sha256:[0-9a-f]{64}$ ]] || fail "Invalid tested image configuration ID"
    [[ $(docker image inspect --format '{{.Id}} {{.Os}}/{{.Architecture}}' "$image") == "$image linux/amd64" ]] ||
        fail "Tested image configuration must be linux/amd64"
}

case "$mode" in
    archive)
        image_id=${RELEASE_APPIMAGE_IMAGE:?expected tested build image}
        verify_image "$image_id"
        docker image save "$image_id" | gzip -1 > "$archive"
        archive_sha256=$(sha256sum < "$archive")
        {
            printf 'image_id=%s\n' "$image_id"
            printf 'archive_sha256=%s\n' "${archive_sha256%% *}"
            printf 'recipe_sha256=%s\n' "$recipe_sha256"
        } >> "$GITHUB_OUTPUT"
        ;;
    publish)
        [[ $recipe_sha256 == "${APPIMAGE_BUILDER_RECIPE_SHA256:-}" ]] || fail "Builder recipe changed between jobs"
        [[ -f $archive && ! -L $archive && -s $archive ]] || fail "Missing tested image archive"
        archive_sha256=$(sha256sum < "$archive")
        [[ ${archive_sha256%% *} == "${APPIMAGE_BUILDER_ARCHIVE_SHA256:-}" ]] || fail "Tested image archive checksum mismatch"
        image_id=${APPIMAGE_BUILDER_IMAGE_ID:?expected tested image configuration ID}
        [[ $image_id =~ ^sha256:[0-9a-f]{64}$ ]] || fail "Invalid tested image configuration ID"
        docker image load --input "$archive"
        verify_image "$image_id"

        [[ $GITHUB_RUN_ID =~ ^[1-9][0-9]*$ && $GITHUB_RUN_ATTEMPT =~ ^[1-9][0-9]*$ ]] ||
            fail "Invalid builder publication run identity"
        tag="$repository:sha-${APPIMAGE_SOURCE_SHA:0:12}-$GITHUB_RUN_ID-$GITHUB_RUN_ATTEMPT"
        registry_config=$(mktemp -d "$RUNNER_TEMP/appimage-registry.XXXXXX")
        trap 'rm -rf -- "$registry_config"' EXIT
        export DOCKER_CONFIG="$registry_config"
        printf '%s\n' "${APPIMAGE_REGISTRY_TOKEN:?expected GHCR token}" |
            docker login ghcr.io --username "$GITHUB_ACTOR" --password-stdin
        unset APPIMAGE_REGISTRY_TOKEN
        docker image tag "$image_id" "$tag"
        docker image push --platform linux/amd64 "$tag"

        digest=$(docker buildx imagetools inspect "$tag" --format '{{.Manifest.Digest}}')
        [[ $digest =~ ^sha256:[0-9a-f]{64}$ ]] || fail "Registry did not report an immutable manifest digest"
        reference="$repository@$digest"
        docker buildx imagetools inspect "$reference" --raw |
            jq -e --arg image "$image_id" '
                .schemaVersion == 2 and
                (.mediaType == "application/vnd.oci.image.manifest.v1+json" or
                 .mediaType == "application/vnd.docker.distribution.manifest.v2+json") and
                .config.digest == $image
            ' > /dev/null || fail "Registry manifest does not refer to the tested image configuration"

        {
            printf 'repository=%s\n' "$repository"
            printf 'digest=%s\n' "$digest"
            printf 'image=%s\n' "$reference"
        } >> "$GITHUB_OUTPUT"
        {
            printf '## Builder image\n\n%s\n\n' "$reference"
            printf 'Source SHA %s\n\n' "$APPIMAGE_SOURCE_SHA"
            printf 'Recipe SHA-256 %s\n\n' "$recipe_sha256"
            printf 'Image configuration %s\n' "$image_id"
        } >> "$GITHUB_STEP_SUMMARY"
        ;;
    *) fail "Usage: appimage-builder-image.sh archive|publish IMAGE_ARCHIVE" ;;
esac
