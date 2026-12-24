#!/usr/bin/env bash
# Synthetic-only tests of exact router helper; never mount or contact devices.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
command -v jq >/dev/null || { echo 'jq required for router DataDir preflight QA' >&2; exit 2; }
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
storage="$tmp/opt"
data="$storage/var/mounvix/data"
config="$storage/etc/mounvix/config.json"
mountinfo="$tmp/mountinfo"
marker="$tmp/traversal"
mkdir -p "$data" "${config%/*}"
printf '29 1 8:1 / %s rw - ext4 /dev/synthetic rw\n' "$storage" > "$mountinfo"
cp "$mountinfo" "$tmp/mountinfo.clean"

# Mark path resolution and config parsing without recording paths or secrets.
# A denial based on lexical syntax or mountinfo must never reach either tool.
RESOLUTION_MARK="$tmp/resolution"
CONFIG_READ_MARK="$tmp/config-read"
REAL_READLINK="$(command -v readlink)"
REAL_JQ="$(command -v jq)"
export RESOLUTION_MARK CONFIG_READ_MARK REAL_READLINK REAL_JQ
mkdir "$tmp/probe-bin"
cat > "$tmp/probe-bin/readlink" <<'PROBE'
#!/bin/sh
: > "$RESOLUTION_MARK"
exec "$REAL_READLINK" "$@"
PROBE
cat > "$tmp/probe-bin/jq" <<'PROBE'
#!/bin/sh
: > "$CONFIG_READ_MARK"
exec "$REAL_JQ" "$@"
PROBE
chmod 700 "$tmp/probe-bin/readlink" "$tmp/probe-bin/jq"
export PATH="$tmp/probe-bin:$PATH"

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

# Exercise the exact sizing assignment in an independent errexit shell so
# unsupported -x (or another failed du) cannot advance to backup operations.
DU_COMMAND="$(sed -n '/^DATA_USAGE=.*du -skx/p' "$DEPLOY")"
if bash -c '
    set -euo pipefail
    MOUNVIX_DATA_DIR="$1"
    rssh() { case "$1" in "du -skx "*) return 64 ;; *) return 65 ;; esac; }
    eval "$2"
    : > "$3"
' bash "$data" "$DU_COMMAND" "$tmp/du-advanced"; then
    echo 'FAIL: du refusal allowed deployment to advance' >&2
    exit 1
else
    rc=$?
    [[ "$rc" == 64 && ! -e "$tmp/du-advanced" ]]
fi
echo 'du refusal propagated PASS'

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

deny_before_resolution() {
    rm -f "$RESOLUTION_MARK" "$CONFIG_READ_MARK"
    deny "$1" "$2"
    if [[ -e "$RESOLUTION_MARK" || -e "$CONFIG_READ_MARK" ]]; then
        echo "FAIL: $1 touched path resolution or config parsing before denial" >&2
        exit 1
    fi
    echo "$1 no resolution/read PASS"
}

normal
attempt "$data"
[[ -f "$marker" && -e "$RESOLUTION_MARK" && -e "$CONFIG_READ_MARK" ]]
echo 'normal exact DataDir PASS'
normal
printf '30 29 8:1 /sub %s/nested rw - ext4 /dev/synthetic rw\n' "$data" >> "$mountinfo"
deny_before_resolution 'nested same device bind mount' "$data"
cp "$tmp/mountinfo.clean" "$mountinfo"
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
deny_before_resolution 'symlink data path' "$storage/var/mounvix/alias"
mkdir -p "$data/child"
ln -s "$data" "$storage/var/mounvix/ancestor"
write_config "{\"data_dir\":\"$storage/var/mounvix/ancestor/child\"}"
deny_before_resolution 'symlink ancestor' "$storage/var/mounvix/ancestor/child"
write_config "{\"data_dir\":\"$storage/var/mounvix/../mounvix/data\"}"
deny_before_resolution 'dot segment' "$storage/var/mounvix/../mounvix/data"
normal

printf '30 29 8:2 / %s/with\\040space rw - ext4 /dev/synthetic2 rw\n' "$data" >> "$mountinfo"
deny_before_resolution 'escaped nested mount' "$data"
cp "$tmp/mountinfo.clean" "$mountinfo"
printf '30 29 8:2 / %s/var rw - ext4 /dev/synthetic2 rw\n' "$storage" >> "$mountinfo"
deny_before_resolution 'ancestor mount' "$data"
cp "$tmp/mountinfo.clean" "$mountinfo"
printf '30 29 8:2 / %s-other rw - ext4 /dev/synthetic2 rw\n' "$data" >> "$mountinfo"
rm -f "$marker"
attempt "$data"
[[ -f "$marker" ]]
echo 'non-descendant sibling mount PASS'
: > "$mountinfo"
deny_before_resolution 'missing storage mount' "$data"
cp "$tmp/mountinfo.clean" "$mountinfo"
cat "$tmp/mountinfo.clean" >> "$mountinfo"
deny_before_resolution 'ambiguous storage mount' "$data"
printf '29 1 8:1 /sub %s rw - ext4 /dev/synthetic rw\n' "$storage" > "$mountinfo"
deny_before_resolution 'storage is mount alias of subdirectory' "$data"

cp "$tmp/mountinfo.clean" "$mountinfo"
printf '30 29 8:2 / %s/etc rw - ext4 /dev/synthetic2 rw\n' "$storage" >> "$mountinfo"
deny_before_resolution 'config ancestor mount' "$data"
cp "$tmp/mountinfo.clean" "$mountinfo"
printf '30 29 8:1 /sub %s rw - ext4 /dev/synthetic rw\n' "$config" >> "$mountinfo"
deny_before_resolution 'config file bind mount' "$data"
cp "$tmp/mountinfo.clean" "$mountinfo"
ln -s "$storage/etc/mounvix" "$storage/etc/config-alias"
original_config="$config"
config="$storage/etc/config-alias/config.json"
deny_before_resolution 'config ancestor symlink' "$data"
config="$original_config"
ln -s "$config" "$storage/etc/mounvix/alias.json"
config="$storage/etc/mounvix/alias.json"
deny_before_resolution 'config file symlink' "$data"
config="$original_config"
for malformed in "$data/" "$storage//var/mounvix/data" "$storage/var/./mounvix/data" "$storage/var/mounvix/data:"; do
    deny_before_resolution 'lexical path invalid' "$malformed"
done

cp "$tmp/mountinfo.clean" "$mountinfo"
printf 'not a valid mountinfo line\n' >> "$mountinfo"
deny_before_resolution 'malformed mountinfo' "$data"
echo 'Router DataDir preflight QA passed.'
