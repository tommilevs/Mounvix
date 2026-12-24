#!/usr/bin/env bash
# No network or real SDK downloads. Positive/negative verification fixtures.
set -euo pipefail
script_dir="$(cd -- "$(dirname -- "$0")" && pwd -P)"
prep="$script_dir/prepare-robolectric-sdk.sh"
tmp="$(mktemp -d)"
trap 'rm -rf -- "$tmp"' EXIT
dir="$tmp/cache"
mkdir "$dir"
a=13-robolectric-9030017-i4
b=14-robolectric-10818077-i4
name_a="android-all-instrumented-$a.jar"
name_b="android-all-instrumented-$b.jar"
printf 'fixture-a' > "$dir/$name_a"
printf 'fixture-b' > "$dir/$name_b"
manifest="$tmp/fixture.tsv"
for v in "$a" "$b"; do
  file="$dir/android-all-instrumented-$v.jar"
  checksum="$(sha512sum -- "$file")"
  printf '%s\t%s\t%s\n' "$v" "$(stat -c '%s' -- "$file")" "${checksum%% *}"
done > "$manifest"
bash "$prep" verify-only "$manifest" "$dir"

reject() {
  if bash "$prep" verify-only "$1" "$2" > "$tmp/rejected.log" 2>&1; then
    printf 'verification accepted invalid fixture\n' >&2; exit 1
  fi
}
# Same bytes length, different hash; length mismatch; missing; symlink;
# unknown cache JAR; duplicate/malformed manifest all fail closed.
printf 'fixture-x' > "$dir/$name_a"; reject "$manifest" "$dir"
printf 'fixture-a-extra' > "$dir/$name_a"; reject "$manifest" "$dir"
printf 'fixture-a' > "$dir/$name_a"
rm "$dir/$name_b"; reject "$manifest" "$dir"
ln -s "$dir/$name_a" "$dir/$name_b"; reject "$manifest" "$dir"
rm "$dir/$name_b"; printf 'fixture-b' > "$dir/$name_b"
printf 'other' > "$dir/unknown.jar"; reject "$manifest" "$dir"; rm "$dir/unknown.jar"
mkdir "$dir/unexpected-directory"; reject "$manifest" "$dir"; rmdir "$dir/unexpected-directory"
ln -s "$dir" "$tmp/alias-cache"; reject "$manifest" "$tmp/alias-cache"; rm "$tmp/alias-cache"
mkdir "$tmp/real-parent"; ln -s "$tmp/real-parent" "$tmp/alias-parent"
reject "$manifest" "$tmp/alias-parent/cache"
printf 'hidden' > "$dir/.unexpected"; reject "$manifest" "$dir"; rm "$dir/.unexpected"

{ head -n1 "$manifest"; head -n1 "$manifest"; } > "$tmp/duplicate.tsv"
reject "$tmp/duplicate.tsv" "$dir"
printf 'invalid\t9\tbad\n' > "$tmp/malformed.tsv"; reject "$tmp/malformed.tsv" "$dir"
# Production prepare preflight must reject an invalid second cached JAR
# BEFORE attempting to fetch the absent first SDK. A fake curl makes any
# accidental network call observable without allowing a download.
mkdir "$tmp/bad-cache" "$tmp/bin"
printf 'wrong' > "$tmp/bad-cache/$name_b"
cat > "$tmp/bin/curl" <<'STUB'
#!/usr/bin/env bash
printf 'unexpected curl invocation\n' > "$ROBOLECTRIC_FIXTURE_SENTINEL"
exit 99
STUB
chmod +x "$tmp/bin/curl"
export ROBOLECTRIC_FIXTURE_SENTINEL="$tmp/network-called"
if PATH="$tmp/bin:$PATH" bash "$prep" prepare "$tmp/bad-cache" > "$tmp/prepare.log" 2>&1; then
  printf 'prepare accepted invalid cache\n' >&2; exit 1
fi
grep -q 'cached SDK integrity mismatch' "$tmp/prepare.log"
[[ ! -e "$ROBOLECTRIC_FIXTURE_SENTINEL" ]]
bash "$prep" verify-only "$manifest" "$dir"
printf 'ROBOLECTRIC_SDK_FIXTURE_POSITIVE_NEGATIVE_OK no network\n'
