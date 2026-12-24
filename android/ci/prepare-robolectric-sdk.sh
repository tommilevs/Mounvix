#!/usr/bin/env bash
# Resolve only the pinned Robolectric runtime SDK JARs needed by hosted CI.
set -euo pipefail
umask 077

die() { printf 'Robolectric SDK: %s\n' "$*" >&2; exit 1; }
script_dir="$(cd -- "$(dirname -- "$0")" && pwd -P)"
mode="${1:-}"
case "$mode" in
  prepare)
    [[ $# -eq 2 ]] || die 'usage: prepare <absolute-cache-dir>'
    manifest="$script_dir/robolectric-sdk-4.11.1.tsv"
    dir="$2"
    ;;
  verify-only)
    # Test/diagnostic mode: arbitrary manifest is permitted ONLY for a
    # read-only verification; this mode can never contact the network.
    [[ $# -eq 3 ]] || die 'usage: verify-only <manifest> <absolute-cache-dir>'
    manifest="$2"
    dir="$3"
    ;;
  *) die 'expected prepare or verify-only' ;;
esac
[[ "$dir" = /* && "$dir" != / && ! -L "$dir" ]] || die 'cache directory must be absolute and not a symlink'
[[ "$dir" = "$(realpath -m -- "$dir")" ]] || die 'cache directory path is not canonical or traverses a symlink'
[[ -f "$manifest" && ! -L "$manifest" ]] || die 'manifest unavailable'
declare -a versions=() sizes=() digests=()
declare -A seen=()
while IFS=$'\t' read -r version size digest extra || [[ -n "${version:-}${size:-}${digest:-}${extra:-}" ]]; do
  [[ "$version" = 13-robolectric-9030017-i4 || "$version" = 14-robolectric-10818077-i4 ]] || die 'unexpected SDK coordinate'
  [[ "$size" =~ ^[1-9][0-9]{0,8}$ ]] && ((size <= 200*1024*1024)) || die 'invalid SDK byte size'
  [[ "$digest" =~ ^[0-9a-f]{128}$ && -z "$extra" ]] || die 'invalid SHA512 manifest'
  [[ -z "${seen[$version]:-}" ]] || die 'duplicate SDK coordinate'
  seen["$version"]=1
  versions+=("$version"); sizes+=("$size"); digests+=("$digest")
done < "$manifest"
[[ "${#versions[@]}" -eq 2 ]] || die 'manifest must contain exactly two SDKs'

if [[ "$mode" = prepare ]]; then mkdir -p -- "$dir"; fi
[[ -d "$dir" && ! -L "$dir" ]] || die 'cache directory unavailable'
[[ "$dir" = "$(realpath -e -- "$dir")" ]] || die 'cache directory identity is not canonical'
verify_file() {
  local file="$1" size="$2" digest="$3" actual
  [[ -f "$file" && ! -L "$file" ]] || return 1
  [[ "$(stat -c '%s' -- "$file")" = "$size" ]] || return 1
  actual="$(sha512sum -- "$file")" || return 1
  [[ "${actual%% *}" = "$digest" ]]
}
# Never accept an unexpected JAR from a restored cache, even if a future
# test accidentally asks for an SDK not in the reviewed manifest.
shopt -s nullglob dotglob
for file in "$dir"/*; do
  name="${file##*/}"
  case "$name" in
    android-all-instrumented-13-robolectric-9030017-i4.jar|android-all-instrumented-14-robolectric-10818077-i4.jar) ;;
    *) die 'unexpected cached SDK entry' ;;
  esac
  [[ -f "$file" && ! -L "$file" ]] || die 'cached SDK entry is not a regular non-symlink file'
done
shopt -u dotglob

# Check ALL restored artifacts before attempting any download. A deterministic
# mismatch is an integrity failure, not a transient request to retry. The
# immutable cache key must be invalidated/reviewed rather than trusted.
for i in "${!versions[@]}"; do
  file="$dir/android-all-instrumented-${versions[$i]}.jar"
  if [[ -e "$file" || -L "$file" ]]; then
    verify_file "$file" "${sizes[$i]}" "${digests[$i]}" || die "cached SDK integrity mismatch: ${versions[$i]}"
  elif [[ "$mode" = verify-only ]]; then
    die "missing SDK: ${versions[$i]}"
  fi
done
if [[ "$mode" = verify-only ]]; then
  printf 'ROBOLECTRIC_SDK_VERIFY_ONLY_OK entries=%d\n' "${#versions[@]}"
  exit 0
fi

tmp=''
cleanup() { if [[ -n "$tmp" ]]; then rm -f -- "$tmp"; fi; }
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
for i in "${!versions[@]}"; do
  version="${versions[$i]}"
  name="android-all-instrumented-$version.jar"
  file="$dir/$name"
  if [[ ! -e "$file" ]]; then
    tmp="$(mktemp "$dir/.mounvix-robolectric-XXXXXX")"
    url="https://repo.maven.apache.org/maven2/org/robolectric/android-all-instrumented/$version/$name"
    printf 'ROBOLECTRIC_SDK_COLD_FETCH version=%s bytes=%s\n' "$version" "${sizes[$i]}"
    # Only official HTTPS Maven Central, no mirror, redirect or insecure
    # transport. Curl retries transient HTTP/connect errors; a completed
    # download with wrong length/hash fails once, without retry.
    status="$(timeout 210s curl --fail --silent --show-error --proto '=https' \
      --retry 2 --retry-connrefused --retry-max-time 150 --retry-delay 2 \
      --connect-timeout 10 --max-time 120 --max-filesize "${sizes[$i]}" \
      --output "$tmp" --write-out '%{http_code}' "$url")" || die "download failed: $version"
    [[ "$status" = 200 ]] || die "unexpected HTTP status: $version"
    verify_file "$tmp" "${sizes[$i]}" "${digests[$i]}" || die "downloaded SDK integrity mismatch: $version"
    # Same-directory hardlink publishes atomically without overwriting an
    # existing artifact. No partial JAR ever receives its resolver name.
    ln -- "$tmp" "$file" || die "SDK publish failed: $version"
    rm -- "$tmp"; tmp=''
  fi
  verify_file "$file" "${sizes[$i]}" "${digests[$i]}" || die "SDK integrity mismatch: $version"
  printf 'ROBOLECTRIC_SDK_VERIFIED version=%s bytes=%s\n' "$version" "${sizes[$i]}"
done
