#!/usr/bin/env bash
# Offline synthetic Git fixture. No project refs, external remote or secrets.
set -euo pipefail
export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_NO_REPLACE_OBJECTS=1
unset GIT_DIR GIT_WORK_TREE GIT_COMMON_DIR GIT_INDEX_FILE GIT_OBJECT_DIRECTORY GIT_ALTERNATE_OBJECT_DIRECTORIES GIT_CONFIG_COUNT GIT_CONFIG_PARAMETERS GIT_TEMPLATE_DIR
# Only local transport is permitted even if a fixture path is misconstructed.
export GIT_ALLOW_PROTOCOL=file
script="$(cd "$(dirname "$0")" && pwd)/check-release-main.sh"
d="$(mktemp -d)"
trap 'rm -rf -- "$d"' EXIT
remote="$d/origin"
checkout="$d/checkout"
git init -q -b main "$remote"
git -C "$remote" -c user.name=Fixture -c user.email=fixture@example.invalid commit -q --allow-empty -m base
a="$(git -C "$remote" rev-parse HEAD)"
git clone -q --no-tags "$remote" "$checkout"
git -C "$checkout" checkout -q --detach "$a"
git -C "$checkout" update-ref refs/tags/v1.2.3 "$a"

# The checkout sees an older main; the new commit must be fetched, and it
# must still accept an older tag legitimately contained in current main.
git -C "$remote" -c user.name=Fixture -c user.email=fixture@example.invalid commit -q --allow-empty -m advanced-main
b="$(git -C "$remote" rev-parse HEAD)"
run_gate() { (cd "$checkout" && bash "$script" "$@"); }
allow() {
    local name="$1"; shift
    if ! run_gate "$@" > "$d/result" 2>&1; then cat "$d/result"; echo "FAIL $name" >&2; exit 1; fi
    echo "PASS $name"
}
deny() {
    local name="$1" reason="$2"; shift 2
    if run_gate "$@" > "$d/result" 2>&1; then cat "$d/result"; echo "FAIL $name unexpectedly allowed" >&2; exit 1; fi
    if ! grep -Fq "$reason" "$d/result"; then cat "$d/result"; echo "FAIL $name wrong failure reason" >&2; exit 1; fi
    echo "PASS $name denied"
}
allow main_advanced refs/tags/v1.2.3 "$a"
[[ "$(git -C "$checkout" rev-parse refs/remotes/origin/main)" == "$b" ]]
[[ "$(git -C "$checkout" rev-parse refs/tags/v1.2.3)" == "$a" ]]

# GitHub can supply the peeled commit or an annotated tag object. Both
# must resolve to the actual checked-out commit and exact stable tag.
git -C "$checkout" -c user.name=Fixture -c user.email=fixture@example.invalid tag -a -m synthetic v1.2.4 "$a"
annotated="$(git -C "$checkout" rev-parse refs/tags/v1.2.4)"
allow annotated_tag refs/tags/v1.2.4 "$annotated"
allow annotated_commit refs/tags/v1.2.4 "$a"
[[ "$(git -C "$checkout" rev-parse refs/tags/v1.2.4)" == "$annotated" ]]
deny missing_tag 'exact tag ref is missing' refs/tags/v1.2.5 "$a"
deny invalid_tag 'invalid stable tag ref' refs/tags/v01.2.3 "$a"
deny bad_event 'invalid event SHA' refs/tags/v1.2.3 not-a-sha
deny event_mismatch 'tag, event and checkout commit disagree' refs/tags/v1.2.3 "$b"
git -C "$checkout" checkout -q --detach "$b"
deny checkout_mismatch 'tag, event and checkout commit disagree' refs/tags/v1.2.3 "$a"
git -C "$checkout" update-ref refs/tags/v1.2.6 "$b"
allow main_tip refs/tags/v1.2.6 "$b"

# A detached commit not on main must be denied even if a stale local
# tracking ref misleadingly points to it; the gate refreshes that ref.
git -C "$checkout" checkout -q --detach "$a"
git -C "$checkout" -c user.name=Fixture -c user.email=fixture@example.invalid commit -q --allow-empty -m off-main
off="$(git -C "$checkout" rev-parse HEAD)"
git -C "$checkout" update-ref refs/tags/v1.2.7 "$off"
git -C "$checkout" update-ref refs/remotes/origin/main "$off"
deny off_main_stale_tracking 'tag commit is not an ancestor' refs/tags/v1.2.7 "$off"
[[ "$(git -C "$checkout" rev-parse refs/remotes/origin/main)" == "$b" ]]
[[ "$(git -C "$checkout" rev-parse refs/tags/v1.2.7)" == "$off" ]]

# A missing main must reject even if the existing tracking ref contains
# the candidate. A failed fetch cannot authorize from stale local state.
git -C "$checkout" checkout -q --detach "$b"
git -C "$remote" checkout -q --detach "$b"
git -C "$remote" update-ref -d refs/heads/main
deny missing_remote_main 'could not refresh origin/main' refs/tags/v1.2.6 "$b"

echo 'release-main fixture PASS (11 cases)'
