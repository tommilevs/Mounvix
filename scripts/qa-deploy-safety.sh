#!/usr/bin/env bash
# Static safety invariants for deployment and release configuration.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
failures=0

require() {
  local file="$1" pattern="$2" message="$3"
  if ! grep -Eq "$pattern" "$ROOT/$file"; then
    echo "FAIL: $message" >&2
    failures=$((failures + 1))
  fi
}

reject() {
  local file="$1" pattern="$2" message="$3"
  if grep -Eq "$pattern" "$ROOT/$file"; then
    echo "FAIL: $message" >&2
    failures=$((failures + 1))
  fi
}

for file in scripts/deploy-lxc.sh scripts/deploy-router.sh scripts/make-deb.sh scripts/qa-packaging.sh; do
  bash -n "$ROOT/$file" || { echo "FAIL: shell syntax error in $file" >&2; failures=$((failures + 1)); }
done

for file in scripts/deploy-lxc.sh scripts/deploy-router.sh; do
  reject "$file" 'StrictHostKeyChecking=no' "$file must not disable SSH host-key verification"
  reject "$file" 'sshpass[[:space:]]+-p' "$file must not expose a password in the process arguments"
done

require scripts/deploy-lxc.sh 'PVE_PORT must be an integer between 1 and 65535' 'LXC deployment must validate the SSH port before use'
require scripts/deploy-lxc.sh 'CT_IP must be a valid IPv4 address' 'LXC health-check target must be a validated IPv4 address'
require scripts/deploy-router.sh 'ROUTER_PORT must be an integer between 1 and 65535' 'router deployment must validate the SSH port before use'
require scripts/deploy-lxc.sh 'PVE_SSH_KEY' 'LXC deployment must use the documented key-authenticated Proxmox route'
require scripts/deploy-lxc.sh 'ROLLBACK_DEB' 'LXC deployment must require an explicit rollback package'
require scripts/deploy-lxc.sh 'sha256sum' 'LXC deployment must verify the artifact and preserve config integrity'
require scripts/deploy-lxc.sh 'data-dir[.]tar[.]gz' 'LXC deployment must retain a DataDir recovery archive'
require scripts/deploy-lxc.sh 'gzip -t' 'LXC deployment must verify the DataDir archive'
require scripts/deploy-lxc.sh 'not restored automatically' 'LXC binary rollback must not silently restore DataDir'
require scripts/deploy-lxc.sh 'tar[[:space:]].*--exclude=\./admin-bootstrap-password' 'LXC recovery archive must not copy the owner-deferred bootstrap password'
require scripts/deploy-router.sh 'SSHPASS="\$ROUTER_PASS"[[:space:]]+sshpass -e' 'router password must be passed only to sshpass via a scoped environment assignment'
reject scripts/deploy-router.sh 'export SSHPASS' 'router password must not be exported to unrelated child processes'
require scripts/deploy-router.sh 'ROLLBACK_IPK' 'router deployment must require an explicit rollback package'
require scripts/deploy-router.sh 'sha256sum' 'router deployment must verify the artifact and preserve config integrity'
require scripts/deploy-router.sh 'data-dir[.]tar[.]gz' 'router deployment must retain a DataDir recovery archive'
require scripts/deploy-router.sh 'gzip -t' 'router deployment must verify the DataDir archive'
require scripts/deploy-router.sh 'tar[[:space:]].*--exclude=\./admin-bootstrap-password' 'router recovery archive must not copy the owner-deferred bootstrap password'
require scripts/deploy-router.sh 'not restored automatically' 'router binary rollback must not silently restore DataDir'
reject scripts/deploy-lxc.sh 'base64 -d[[:space:]]*>[[:space:]]*/etc/mounvix/config\.json' 'LXC deployment must not replace an existing configuration'
reject scripts/deploy-lxc.sh '[[:space:]](>|>>)[[:space:]]*/etc/mounvix/config\.json' 'LXC deployment must not redirect into an existing configuration'
reject scripts/deploy-router.sh 'cat[[:space:]]*>[[:space:]]*/opt/etc/mounvix/config\.json' 'router deployment must not replace an existing configuration'
reject scripts/deploy-router.sh '[[:space:]](>|>>)[[:space:]]*/opt/etc/mounvix/config\.json' 'router deployment must not redirect into an existing configuration'
require scripts/make-deb.sh 'DEBIAN/conffiles' 'Debian package must declare config.json as a conffile'

for workflow in .github/workflows/ci.yml .github/workflows/release.yml; do
  require "$workflow" 'cache:[[:space:]]*gradle' "$workflow must cache Gradle dependencies to reduce transient repository load"
done

# Prove the exact GNU tar exclusion used by deploy-lxc preserves ordinary files
# without packaging the owner-deferred bootstrap file.
QA_TMP="$(mktemp -d)"
trap 'rm -rf "$QA_TMP"' EXIT
mkdir -p "$QA_TMP/data"
printf 'preserve-me\n' > "$QA_TMP/data/sentinel.txt"
: > "$QA_TMP/data/admin-bootstrap-password"
tar --exclude=./admin-bootstrap-password -czf "$QA_TMP/data-dir.tar.gz" -C "$QA_TMP/data" .
if ! gzip -t "$QA_TMP/data-dir.tar.gz"; then
  echo 'FAIL: bootstrap-excluding DataDir archive is not valid gzip' >&2
  failures=$((failures + 1))
fi
if tar -tzf "$QA_TMP/data-dir.tar.gz" | grep -Eq '(^|/)admin-bootstrap-password$'; then
  echo 'FAIL: bootstrap file remains in the DataDir archive' >&2
  failures=$((failures + 1))
fi
if ! tar -xOzf "$QA_TMP/data-dir.tar.gz" ./sentinel.txt | grep -Fxq 'preserve-me'; then
  echo 'FAIL: ordinary DataDir files were not preserved by the exclusion' >&2
  failures=$((failures + 1))
fi

# Execute the actual router archive command against a local synthetic DataDir.
# This deliberately substitutes rssh with a local shell: no network or device.
ROUTER_ARCHIVE_COMMAND="$(grep -F 'rssh "umask 077; cd ' "$ROOT/scripts/deploy-router.sh")"
if [[ "$(printf '%s\n' "$ROUTER_ARCHIVE_COMMAND" | wc -l)" != 1 || -z "$ROUTER_ARCHIVE_COMMAND" ]]; then
  echo 'FAIL: expected one router DataDir archive command' >&2
  failures=$((failures + 1))
elif ! (
  MOUNVIX_DATA_DIR="$QA_TMP/data"
  BACKUP_DIR="$QA_TMP/router-backup"
  mkdir -p "$BACKUP_DIR"
  printf 'synthetic-bootstrap-fixture\n' > "$MOUNVIX_DATA_DIR/admin-bootstrap-password"
  rssh() { bash -c "$1"; }
  eval "$ROUTER_ARCHIVE_COMMAND" &&
    gzip -t "$BACKUP_DIR/data-dir.tar.gz" &&
    tar -tzf "$BACKUP_DIR/data-dir.tar.gz" > "$BACKUP_DIR/archive-list" &&
    ! grep -Eq '(^|/)admin-bootstrap-password$' "$BACKUP_DIR/archive-list" &&
    [[ "$(tar -xOzf "$BACKUP_DIR/data-dir.tar.gz" ./sentinel.txt)" == preserve-me ]]
); then
  echo 'FAIL: actual router archive command did not exclude bootstrap while preserving ordinary files' >&2
  failures=$((failures + 1))
fi


# A router tar without the required exclusion option must fail the archive
# command, not continue to gzip verification or silently make a full backup.
if ! (
  MOUNVIX_DATA_DIR="$QA_TMP/data"
  BACKUP_DIR="$QA_TMP/unsupported-router-backup"
  mkdir -p "$BACKUP_DIR"
  tar() { return 64; }
  gzip() { : > "$BACKUP_DIR/gzip-invoked"; return 0; }
  export -f tar gzip
  export BACKUP_DIR
  rssh() { bash -c "$1"; }
  if eval "$ROUTER_ARCHIVE_COMMAND"; then
    exit 1
  fi
  [[ ! -e "$BACKUP_DIR/data-dir.tar.gz" && ! -e "$BACKUP_DIR/gzip-invoked" ]]
); then
  echo 'FAIL: router archive command did not fail closed on tar refusal' >&2
  failures=$((failures + 1))
fi

require scripts/deploy-router.sh 'du -skx' 'router DataDir sizing must use a filesystem boundary'
require scripts/deploy-router.sh 'tar[[:space:]].*--one-file-system' 'router recovery archive must stay on the filesystem'
reject scripts/deploy-router.sh 'grep -Fq.*MOUNVIX_DATA_DIR' 'router DataDir identity must not use a substring match'
if ! bash "$ROOT/scripts/qa-router-datadir-preflight.sh"; then
  echo 'FAIL: router DataDir preflight QA failed' >&2
  failures=$((failures + 1))
fi
if (( failures != 0 )); then
  echo "Deployment-safety QA failed: $failures invariant(s) missing." >&2
  exit 1
fi

echo 'Deployment-safety QA passed.'
