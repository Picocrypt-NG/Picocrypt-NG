#!/usr/bin/env bash
set -euo pipefail

test "$(uname -s):$(uname -m)" = Linux:x86_64
lock=.github/toolchains/android-signer/manifest.json
url=$(jq -er '.jdk.url' "$lock")
digest=$(jq -er '.jdk.sha256 | select(test("^[0-9a-f]{64}$"))' "$lock")
base=https://github.com/adoptium/temurin21-binaries/releases/download
[[ ${url#"$base"/} =~ ^jdk-(21\.[0-9]+\.[0-9]+(\.[0-9]+)?)%2B([0-9]+)/ ]] || exit 1
version=${BASH_REMATCH[1]}
build=${BASH_REMATCH[3]}
test "$url" = "$base/jdk-$version%2B$build/OpenJDK21U-jdk_x64_linux_hotspot_${version}_$build.tar.gz"

work=${RUNNER_TEMP:?}/picocrypt-android-jdk
mkdir -m 0700 -- "$work"
archive="$work/temurin.tar.gz"
curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
    --retry 3 --connect-timeout 20 --max-time 900 --output "$archive" "$url"
printf '%s  %s\n' "$digest" "$archive" | sha256sum --check --strict
mkdir -- "$work/java"
tar -xzf "$archive" -C "$work/java" --strip-components=1 --no-same-owner --no-same-permissions
test -x "$work/java/bin/java"
test -x "$work/java/bin/javac"
printf '%s\n' "$digest" > "$work/archive.sha256"
printf 'JAVA_HOME=%s/java\n' "$work" >> "$GITHUB_ENV"
printf '%s/java/bin\n' "$work" >> "$GITHUB_PATH"
