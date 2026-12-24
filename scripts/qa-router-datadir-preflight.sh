#!/usr/bin/env bash
# Synthetic-only tests of exact router helper; never mount or contact devices.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
command -v jq >/dev/null || { echo 'jq required for router DataDir preflight QA' >&2; exit 2; }
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
storage="$tmp/opt"
data="$storage/var/mounvix/data"
config="$tmp/config.json"
mountinfo="$tmp/mountinfo"
marker="$tmp/traversal"
mkdir -p "$data"
printf '29 1 8:1 / %s rw - ext4 /dev/synthetic rw\n' "$storage" > "$mountinfo"
cp "$mountinfo" "$tmp/mountinfo.clean"
write_config() { printf '%s\n' "$1" > "$config"; }
normal() { write_config "{\"data_dir\":\"$data\",\"roots\":[{\"path\":\"/test-only\"}]}"; }
# Exercise the exact deploy function and its stdin-delivered helper, replacing
# only SSH transport/remote path arguments with the synthetic fixture.
DEPLOY="$ROOT/scripts/deploy-router.sh"
SCRIPT_DIR="$ROOT/scripts"
eval "$(sed -n '/^router_data_preflight() {$/,/^}$/p' "$DEPLOY")"
rssh() {
    [[ "$1" == "sh -s -- '$MOUNVIX_DATA_DIR' /opt/etc/mounvix/config.json /proc/self/mountinfo /opt" ]] || return 2
    sh -s -- "$MOUNVIX_DATA_DIR" "$config" "$mountinfo" "$storage"
}
# The integrated deployment must call the gate before both traversals.
mapfile -t gates < <(grep -n '^router_data_preflight$' "$DEPLOY" | cut -d: -f1)
du_line="$(grep -n '^DATA_USAGE=.*du -skx' "$DEPLOY" | cut -d: -f1)"
tar_line="$(grep -n '^rssh .*tar --one-file-system' "$DEPLOY" | cut -d: -f1)"
[[ "${#gates[@]}" == 2 && "$du_line" =~ ^[0-9]+$ && "$tar_line" =~ ^[0-9]+$ ]]
(( gates[0] < du_line && du_line < gates[1] && gates[1] < tar_line ))
attempt() {
    # Marker represents traversal admission; real du/tar are not needed.
    MOUNVIX_DATA_DIR="$1"
    if router_data_preflight; then
        : > "$marker"
        return 0
    fi
    return 1
}
deny() {
    local name="$1" path="$2"
    rm -f "$marker"
    if attempt "$path" || [[ -e "$marker" ]]; then
        echo "FAIL: $name admitted traversal" >&2
        exit 1
    fi
    echo "$name PASS"
}
normal
attempt "$data"
[[ -f "$marker" ]]
echo 'normal exact DataDir PASS'
write_config "{\"data_dir\":\"$data\",\"roots\":[{\"data_dir\":\"/not-the-top-level-key\"}]}"
rm -f "$marker"
attempt "$data"
[[ -f "$marker" ]]
echo 'nested unrelated key PASS'
mkdir "$tmp/unsupported-bin"
printf '#!/bin/sh\nexit 2\n' > "$tmp/unsupported-bin/jq"
chmod 700 "$tmp/unsupported-bin/jq"
normal
( PATH="$tmp/unsupported-bin:$PATH"; deny 'unsupported jq parser' "$data" )
write_config "{\"data_dir\":\"/ignored\",\"roots\":[{\"path\":\"$data\"}]}"
deny 'share substring mismatch' "$data"
write_config "{\"roots\":[{\"path\":\"$data\"}]}"
deny 'absent data_dir' "$data"
write_config "{\"data_dir\":[\"$data\"]}"
deny 'invalid array' "$data"
write_config "{\"data_dir\":{\"x\":\"$data\"}}"
deny 'invalid object' "$data"
write_config "{\"data_dir\":null}"
deny 'invalid null' "$data"
write_config "{\"data_dir\":\"$data\",\"data_dir\":\"$data\"}"
deny 'duplicate key same value' "$data"
write_config "{\"data_dir\":\"$data\",\"DATA_DIR\":\"/ignored\"}"
deny 'case alias override' "$data"
write_config "{\"DATA_DIR\":\"$data\"}"
deny 'case alias only' "$data"
write_config "{\"data_dir\":\"$data\"} {\"x\":1}"
deny 'multiple JSON documents' "$data"
write_config "{\"data_dir\":\"$data\"} garbage"
deny 'malformed trailing JSON' "$data"
normal
ln -s "$data" "$storage/var/mounvix/alias"
write_config "{\"data_dir\":\"$storage/var/mounvix/alias\"}"
deny 'symlink data path' "$storage/var/mounvix/alias"
mkdir -p "$data/child"
ln -s "$data" "$storage/var/mounvix/ancestor"
write_config "{\"data_dir\":\"$storage/var/mounvix/ancestor/child\"}"
deny 'symlink ancestor' "$storage/var/mounvix/ancestor/child"
write_config "{\"data_dir\":\"$storage/var/mounvix/../mounvix/data\"}"
deny 'dot segment' "$storage/var/mounvix/../mounvix/data"
normal
printf '30 29 8:1 /sub %s/nested rw - ext4 /dev/synthetic rw\n' "$data" >> "$mountinfo"
deny 'nested same device bind mount' "$data"
cp "$tmp/mountinfo.clean" "$mountinfo"
printf '30 29 8:2 / %s/with\\040space rw - ext4 /dev/synthetic2 rw\n' "$data" >> "$mountinfo"
deny 'escaped nested mount' "$data"
cp "$tmp/mountinfo.clean" "$mountinfo"
printf '30 29 8:2 / %s/var rw - ext4 /dev/synthetic2 rw\n' "$storage" >> "$mountinfo"
deny 'ancestor mount' "$data"
cp "$tmp/mountinfo.clean" "$mountinfo"
printf '30 29 8:2 / %s-other rw - ext4 /dev/synthetic2 rw\n' "$data" >> "$mountinfo"
rm -f "$marker"
attempt "$data"
[[ -f "$marker" ]]
echo 'non-descendant sibling mount PASS'
: > "$mountinfo"
deny 'missing storage mount' "$data"
cp "$tmp/mountinfo.clean" "$mountinfo"
cat "$tmp/mountinfo.clean" >> "$mountinfo"
deny 'ambiguous storage mount' "$data"
printf '29 1 8:1 /sub %s rw - ext4 /dev/synthetic rw\n' "$storage" > "$mountinfo"
deny 'storage is mount alias of subdirectory' "$data"
echo 'Router DataDir preflight QA passed.'
