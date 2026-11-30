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
require scripts/deploy-router.sh 'SSHPASS="\$ROUTER_PASS"[[:space:]]+sshpass -e' 'router password must be passed only to sshpass via a scoped environment assignment'
reject scripts/deploy-router.sh 'export SSHPASS' 'router password must not be exported to unrelated child processes'
require scripts/deploy-router.sh 'ROLLBACK_IPK' 'router deployment must require an explicit rollback package'
require scripts/deploy-router.sh 'sha256sum' 'router deployment must verify the artifact and preserve config integrity'
require scripts/deploy-router.sh 'data-dir[.]tar[.]gz' 'router deployment must retain a DataDir recovery archive'
require scripts/deploy-router.sh 'gzip -t' 'router deployment must verify the DataDir archive'
require scripts/deploy-router.sh 'not restored automatically' 'router binary rollback must not silently restore DataDir'
reject scripts/deploy-lxc.sh 'base64 -d[[:space:]]*>[[:space:]]*/etc/mounvix/config\.json' 'LXC deployment must not replace an existing configuration'
reject scripts/deploy-lxc.sh '[[:space:]](>|>>)[[:space:]]*/etc/mounvix/config\.json' 'LXC deployment must not redirect into an existing configuration'
reject scripts/deploy-router.sh 'cat[[:space:]]*>[[:space:]]*/opt/etc/mounvix/config\.json' 'router deployment must not replace an existing configuration'
reject scripts/deploy-router.sh '[[:space:]](>|>>)[[:space:]]*/opt/etc/mounvix/config\.json' 'router deployment must not redirect into an existing configuration'
require scripts/make-deb.sh 'DEBIAN/conffiles' 'Debian package must declare config.json as a conffile'

for workflow in .github/workflows/ci.yml .github/workflows/release.yml; do
  require "$workflow" 'cache:[[:space:]]*gradle' "$workflow must cache Gradle dependencies to reduce transient repository load"
done

if (( failures != 0 )); then
  echo "Deployment-safety QA failed: $failures invariant(s) missing." >&2
  exit 1
fi

echo 'Deployment-safety QA passed.'
