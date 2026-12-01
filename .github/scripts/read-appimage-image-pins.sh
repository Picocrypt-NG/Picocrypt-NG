#!/usr/bin/env bash
set -euo pipefail

scripts=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
lock="$scripts/../toolchains/appimage-images.json"
if [[ ! -f $lock || -L $lock || ! -s $lock ]]; then
    printf 'Missing or invalid AppImage image lock\n' >&2
    exit 1
fi

if ! jq -cse '
    select(length == 1) | .[0]
    | select(type == "object" and keys == ["builder", "signer", "verifier"])
    | select(all(to_entries[];
        .key as $role | .value
        | type == "object" and keys == ["reference", "source_sha"]
        and (.reference | type == "string" and test("\\Aghcr[.]io/picocrypt-ng/appimage-" + $role + "@sha256:[0-9a-f]{64}\\z"))
        and (.source_sha | type == "string" and test("\\A[0-9a-f]{40}\\z"))))
' "$lock"; then
    printf 'Invalid AppImage image pin or source SHA\n' >&2
    exit 1
fi
