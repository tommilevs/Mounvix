#!/usr/bin/env bash
# Validate an already-checked-out stable release tag against freshly fetched main.
# This is an ancestry gate, not evidence that CI or release approval passed.
set -euo pipefail
export GIT_NO_REPLACE_OBJECTS=1

fail() { printf 'Release main gate: %s\n' "$*" >&2; exit 1; }

[[ $# -eq 2 ]] || fail 'expected stable tag ref and event SHA'
tag_ref="$1"
event_sha="$2"
[[ "$tag_ref" =~ ^refs/tags/v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]] || fail 'invalid stable tag ref'
[[ "$event_sha" =~ ^[0-9a-f]{40}$ ]] || fail 'invalid event SHA'
[[ "$(git rev-parse --is-shallow-repository)" == false ]] || fail 'full checkout history is required'

git show-ref --verify --quiet "$tag_ref" || fail 'exact tag ref is missing'
tag_commit="$(git rev-parse --verify "$tag_ref^{commit}")" || fail 'tag does not resolve to a commit'
event_commit="$(git rev-parse --verify "$event_sha^{commit}")" || fail 'event does not resolve to a commit'
head_commit="$(git rev-parse --verify 'HEAD^{commit}')" || fail 'checkout does not resolve to a commit'
[[ "$tag_commit" == "$event_commit" && "$tag_commit" == "$head_commit" ]] || fail 'tag, event and checkout commit disagree'

# Fetch only the actual origin main branch. A failed/missing fetch must never
# authorize a release through a stale local tracking ref. Do not fetch tags.
git fetch --no-tags --no-recurse-submodules origin '+refs/heads/main:refs/remotes/origin/main' || fail 'could not refresh origin/main'
main_commit="$(git rev-parse --verify 'refs/remotes/origin/main^{commit}')" || fail 'origin/main is missing or invalid'
git merge-base --is-ancestor "$tag_commit" "$main_commit" || fail 'tag commit is not an ancestor of current origin/main'
printf 'Release main gate: tag commit %s is in verified origin/main %s\n' "$tag_commit" "$main_commit"
