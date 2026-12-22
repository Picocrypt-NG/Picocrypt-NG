#!/usr/bin/env bash
set -euo pipefail

if [[ $# != 2 || ! $1 =~ ^[0-9]+$ || ! $2 =~ ^[1-9][0-9]*$ ]] || (( $1 >= $2 )); then
  echo "usage: $0 <zero-based shard index> <shard count>" >&2
  exit 2
fi
shard_index=$1
shard_count=$2
cd "$(dirname "$0")/../../src"
if [[ "$(go env GOOS)/$(go env GOARCH)/$(go env CGO_ENABLED)" != darwin/arm64/1 ]]; then
  echo "This lane requires native macOS ARM64 with CGO enabled" >&2
  exit 1
fi

# Trace the legacy golden sequence's native KDF admission during its scheduled test run.
legacy_package=Picocrypt-NG/internal/volume
legacy_parent=TestGoldenCompressedDecryption
diagnostics=$(mktemp -d)
trap 'rm -rf -- "$diagnostics"' EXIT
snapshot="$PWD/internal/pcv3operation/internal/pcv3resource/snapshot_darwin.go"
awk '
  $0 == "\treturn kdfSnapshotFromDarwinFacts(facts)" {
    matches++
    print "\tsnapshot := kdfSnapshotFromDarwinFacts(facts)"
    print "\tprintln(\"Darwin KDF bytes: observed\", facts.observed, \"free\", facts.freePages * facts.pageSize,"
    print "\t\t\"speculative\", facts.speculativePages * facts.pageSize, \"external\", facts.externalPages * facts.pageSize,"
    print "\t\t\"footprint\", facts.physicalFootprint, \"resident\", facts.residentBytes,"
    print "\t\t\"reusable\", facts.reusableBytes, \"released\", facts.releasedHeapBytes,"
    print "\t\t\"liveFreeObserved\", facts.liveFreeObserved, \"liveFreePages\", facts.liveFreePages,"
    print "\t\t\"liveExternalObserved\", facts.liveExternalObserved, \"liveExternalPages\", facts.liveExternalPages, \"pageGrabs\", facts.pageGrabs,"
    print "\t\t\"available\", snapshot.effectiveAvailable, \"reserve\", snapshot.codeOwnedReserve)"
    print "\treturn snapshot"
    next
  }
  { print }
  END { if (matches != 1) exit 1 }
' "$snapshot" > "$diagnostics/snapshot_darwin.go"
jq -n --arg source "$snapshot" --arg target "$diagnostics/snapshot_darwin.go" \
  '{Replace: {($source): $target}}' > "$diagnostics/overlay.json"

# These 3.1 registry tests are excluded from default parent discovery by
# their production-KDF build tag. Require actual passes for every route.
if (( shard_index == 0 )); then
  for mode in Normal D1; do
    parent="TestProductionKDFManifestMandatory/$mode"
    echo "::group::3.1 manifest archives on macOS: $mode"
    sudo -n /usr/sbin/purge
    go test -v -count=1 -p 1 -tags pcv3_production_kdf -timeout 15m \
      -run "^TestProductionKDFManifestMandatory$/^$mode$" ./internal/pcv3operation |
      awk -v parent="$parent" '
        { print }
        $1 == "---" && $2 == "PASS:" { passed[$3] = 1 }
        END {
          if (!passed[parent "/save"] || !passed[parent "/stream"] ||
              !passed[parent "/extract"] || !passed[parent "/wrong-body"]) {
            print "Required 3.1 manifest routes did not all pass for " parent
            exit 1
          }
        }'
    echo "::endgroup::"
    parent="TestProductionKDFArchiveSplitsWhenReadbackLacksKDFResources/$mode"
    echo "::group::3.1 archive readback on macOS: $mode"
    sudo -n /usr/sbin/purge
    go test -v -count=1 -p 1 -tags pcv3_production_kdf -timeout 15m \
      -run "^TestProductionKDFArchiveSplitsWhenReadbackLacksKDFResources$/^$mode$" ./internal/pcv3operation |
      awk -v parent="$parent" '
        { print }
        $1 == "---" && $2 == "PASS:" { passed[$3] = 1 }
        END {
          if (!passed[parent "/resources_unavailable"] || !passed[parent "/authentication_failed"] ||
              (parent ~ /\/D1$/ && !passed[parent "/front_authentication_failed_before_resource_refusal"])) {
            print "Required archive readback cases did not all pass for " parent
            exit 1
          }
        }'
    echo "::endgroup::"
  done
fi

# Discover from this checkout so new packages and parents join the required lane.
packages=$(go list ./internal/pcv3operation/... ./internal/app/... ./internal/volume/... | LC_ALL=C sort -u)
parent_index=0
selected=0
compile_seconds=0
purge_seconds=0
while IFS= read -r package; do
  case "$package" in
    Picocrypt-NG/internal/pcv3operation|Picocrypt-NG/internal/pcv3operation/internal/pcv3|Picocrypt-NG/internal/pcv3operation/internal/pcv3recovery|Picocrypt-NG/internal/volume)
      package_dir="$PWD/${package#Picocrypt-NG/}"
      test_binary="$diagnostics/${package##*/}.test"
      started=$SECONDS
      go test -c -p 1 -o "$test_binary" "$package"
      compile_seconds=$((compile_seconds + SECONDS - started))
      parents=$(cd "$package_dir" && "$test_binary" -test.list '^(Test|Fuzz|Example)' \
        | sed -n -E '/^(Test|Fuzz|Example)/p' | LC_ALL=C sort)
      if [[ -z "$parents" ]]; then
        echo "No test parents discovered in $package" >&2
        exit 1
      fi
      echo "::group::Discovered parents in $package"
      printf '%s\n' "$parents"
      echo "::endgroup::"
      while IFS= read -r parent; do
        if (( parent_index % shard_count == shard_index )); then
          echo "::group::$package/$parent"
          # Keep real KDFs in fresh native processes on the 7 GB runner. Linux
          # runs the full heavy race suite; pure/platform packages race below.
          started=$SECONDS
          sudo -n /usr/sbin/purge
          purge_seconds=$((purge_seconds + SECONDS - started))
          if [[ $package == "$legacy_package" && $parent == "$legacy_parent" ]]; then
            go test -overlay "$diagnostics/overlay.json" -v -count=1 -p 1 -timeout 60m \
              -run "^${parent}$" "$package"
          else
            (cd "$package_dir" && "$test_binary" -test.v -test.count=1 -test.paniconexit0 \
              -test.timeout=60m -test.run "^${parent}$")
          fi
          echo "::endgroup::"
          selected=$((selected + 1))
        fi
        parent_index=$((parent_index + 1))
      done <<< "$parents"
      ;;
    *)
      if (( shard_index == 0 )); then
        go test -v -race -count=1 -p 1 -timeout 60m "$package"
      fi
      ;;
  esac
done <<< "$packages"
if (( selected == 0 )); then
  echo "No heavy test parents assigned to shard $shard_index/$shard_count" >&2
  exit 1
fi

echo "Shard $shard_index/$shard_count passed $selected of $parent_index heavy test parents"
printf 'Native test preparation: compilation %ds, cache purge %ds\n' "$compile_seconds" "$purge_seconds"
