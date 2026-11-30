#!/usr/bin/env bash
set -euo pipefail

original=${1:?expected locked Ubuntu snapshot URL}
output=${2:?expected output path}
shift 2
[[ $original =~ ^https://snapshot[.]ubuntu[.]com/ubuntu/[0-9]{8}T[0-9]{6}Z/(pool/(main|universe)/[a-zA-Z0-9.+_-]+/[a-zA-Z0-9.+_-]+/[a-zA-Z0-9.+_~%-]+[.]deb)$ ]]
path=${BASH_REMATCH[1]}

urls=(
    "https://mirrors.edge.kernel.org/ubuntu/$path"
    "https://archive.ubuntu.com/ubuntu/$path"
)
for snapshot in "$@"; do
    [[ $snapshot =~ ^[0-9]{8}T[0-9]{6}Z$ ]]
    url="https://snapshot.ubuntu.com/ubuntu/$snapshot/$path"
    if [[ $url != "$original" ]]; then
        urls+=("$url")
    fi
done
urls+=("$original")

for url in "${urls[@]}"; do
    if curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
        --retry 1 --retry-max-time 45 --connect-timeout 15 --max-time 60 --output "$output" "$url"; then
        exit 0
    else
        status=$?
    fi
done
exit "$status"
