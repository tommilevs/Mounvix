#!/usr/bin/env bash
# Privileged disposable-volume integration check. NEVER run on a local,
# self-hosted, or production machine. No direct block-device formatting.
set -euo pipefail
[[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_ENVIRONMENT:-}" == github-hosted ]] || {
  echo 'Refusing privileged mount fixture outside GitHub-hosted Actions' >&2
  exit 1
}
[[ $(id -u) != 0 && -n "${RUNNER_TEMP:-}" && -d "$RUNNER_TEMP" ]] || {
  echo 'Refusing fixture without non-root runner and runner temp' >&2
  exit 1
}
temp="$(mktemp -d "$RUNNER_TEMP/mounvix-mount-qa.XXXXXX")"
trap 'rm -rf -- "$temp"' EXIT
go test -race -c -o "$temp/app.test" ./internal/app
sudo -n unshare --mount --propagation private -- env \
  MOUNVIX_MOUNT_FIXTURE=1 GITHUB_ACTIONS=true RUNNER_ENVIRONMENT=github-hosted \
  "$temp/app.test" -test.v -test.run '^Test(GuardedRealMount(Lifecycle|DAVProof|Resumable|GuestDrop|Trash|VersionCopyPlan)|UploadAutomationHostedRealMount)$' -test.timeout=240s
go test -race -c -o "$temp/fileversions.test" ./internal/fileversions
sudo -n unshare --mount --propagation private -- env \
  MOUNVIX_MOUNT_FIXTURE=1 GITHUB_ACTIONS=true RUNNER_ENVIRONMENT=github-hosted \
  "$temp/fileversions.test" -test.v -test.run '^TestHostedDualExt4VersionRestore$' -test.timeout=120s
go test -race -c -o "$temp/dedicatedrunner.test" ./internal/dedicatedrunner
sudo -n unshare --mount --propagation private -- env \
  MOUNVIX_MOUNT_FIXTURE=1 GITHUB_ACTIONS=true RUNNER_ENVIRONMENT=github-hosted \
  "$temp/dedicatedrunner.test" -test.v -test.run '^TestDedicatedHostedRunnerRealMount$' -test.timeout=240s
