#!/usr/bin/env bash
# Upgrade the existing Mounvix Entware install without replacing config/data.
# Required: ROUTER_HOST ROUTER_PORT ROUTER_USER ROUTER_PASS IPK ROLLBACK_IPK
# Requires router jq --stream, readlink -f, du -x and tar --one-file-system.
# MOUNVIX_DATA_DIR overrides must be canonical descendants of /opt/var/mounvix.
# Live DataDir archive is not a quiesced snapshot; this gate does not hold a mount lease.
set -euo pipefail

: "${ROUTER_HOST:?}" "${ROUTER_USER:?}" "${ROUTER_PASS:?}" "${IPK:?}" "${ROLLBACK_IPK:?}"
PORT="${ROUTER_PORT:-22}"
[[ "$PORT" =~ ^[0-9]{1,5}$ ]] && (( 10#$PORT >= 1 && 10#$PORT <= 65535 )) || { echo 'ROUTER_PORT must be an integer between 1 and 65535' >&2; exit 2; }
MOUNVIX_DATA_DIR="${MOUNVIX_DATA_DIR:-/opt/var/mounvix/data}"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
STRICT_HOST_KEY_CHECKING="${ROUTER_STRICT_HOST_KEY_CHECKING:-accept-new}"
KNOWN_HOSTS="${ROUTER_KNOWN_HOSTS:-${HOME:?}/.ssh/known_hosts}"
[[ "$MOUNVIX_DATA_DIR" =~ ^/[A-Za-z0-9._/-]+$ && "$MOUNVIX_DATA_DIR" != "/" && "$MOUNVIX_DATA_DIR" != *"/../"* && "$MOUNVIX_DATA_DIR" != *"/.." ]] || { echo 'MOUNVIX_DATA_DIR must be a safe absolute path' >&2; exit 2; }

for tool in ssh sshpass scp tar sha256sum awk date; do
  command -v "$tool" >/dev/null 2>&1 || { echo "required tool missing: $tool" >&2; exit 2; }
done
for artifact in "$IPK" "$ROLLBACK_IPK"; do
  [[ -s "$artifact" ]] || { echo "missing or empty package: $artifact" >&2; exit 2; }
done

# sshpass reads the secret from the environment, never from the process argument list.
export -n ROUTER_PASS
ssh_opts=(-o "StrictHostKeyChecking=$STRICT_HOST_KEY_CHECKING" -o "UserKnownHostsFile=$KNOWN_HOSTS" -o ConnectTimeout=10 -p "$PORT")
scp_opts=(-o "StrictHostKeyChecking=$STRICT_HOST_KEY_CHECKING" -o "UserKnownHostsFile=$KNOWN_HOSTS" -o ConnectTimeout=10 -P "$PORT")
rssh() {
  local remote_command="$1"
  SSHPASS="$ROUTER_PASS" sshpass -e ssh "${ssh_opts[@]}" "$ROUTER_USER@$ROUTER_HOST" ". /opt/etc/profile 2>/dev/null || true; $remote_command"
}
rscp() { SSHPASS="$ROUTER_PASS" sshpass -e scp -O "${scp_opts[@]}" "$@"; }

control_of() { tar -xzOf "$1" ./control.tar.gz | tar -xzO ./control; }
field_of() { printf '%s\n' "$1" | awk -F': ' -v key="$2" '$1 == key { print $2; exit }'; }
NEW_CONTROL="$(control_of "$IPK")"
OLD_CONTROL="$(control_of "$ROLLBACK_IPK")"
NEW_PACKAGE="$(field_of "$NEW_CONTROL" Package)"
TARGET_VERSION="$(field_of "$NEW_CONTROL" Version)"
PACKAGE_ARCH="$(field_of "$NEW_CONTROL" Architecture)"
OLD_PACKAGE="$(field_of "$OLD_CONTROL" Package)"
ROLLBACK_VERSION="$(field_of "$OLD_CONTROL" Version)"
ROLLBACK_ARCH="$(field_of "$OLD_CONTROL" Architecture)"
[[ "$NEW_PACKAGE" == mounvix && "$OLD_PACKAGE" == mounvix ]] || { echo 'both IPKs must be package mounvix' >&2; exit 2; }
[[ -n "$TARGET_VERSION" && -n "$ROLLBACK_VERSION" && "$PACKAGE_ARCH" == "$ROLLBACK_ARCH" ]] || { echo 'invalid or mismatched IPK metadata' >&2; exit 2; }
[[ "$TARGET_VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ && "$ROLLBACK_VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo 'IPK versions must be stable MAJOR.MINOR.PATCH values' >&2; exit 2; }
NEW_SHA="$(sha256sum "$IPK" | awk '{print $1}')"
OLD_SHA="$(sha256sum "$ROLLBACK_IPK" | awk '{print $1}')"

printf 'Target: %s %s (%s)\n' "$NEW_PACKAGE" "$TARGET_VERSION" "$PACKAGE_ARCH"
printf 'Rollback: %s %s\n' "$OLD_PACKAGE" "$ROLLBACK_VERSION"
CURRENT_VERSION="$(rssh "opkg status mounvix | awk -F': ' '/^Version:/ { print \$2; exit }'")"
[[ "$CURRENT_VERSION" == "$ROLLBACK_VERSION" ]] || {
  echo "installed version $CURRENT_VERSION does not match rollback package $ROLLBACK_VERSION; refusing to proceed" >&2
  exit 2
}
REMOTE_ARCHES="$(rssh 'opkg print-architecture')"
printf '%s\n' "$REMOTE_ARCHES" | grep -Eq "^arch[[:space:]]+${PACKAGE_ARCH//./\\.}[[:space:]]" || {
  echo "router opkg does not advertise package architecture $PACKAGE_ARCH" >&2
  exit 2
}
SERVICE_STATUS="$(rssh '/opt/etc/init.d/S99mounvix status')"
[[ "$SERVICE_STATUS" == *alive* ]] || { echo "Mounvix service is not alive: $SERVICE_STATUS" >&2; exit 2; }
rssh "test -x /opt/bin/mounvix-server && command -v tar >/dev/null && command -v gzip >/dev/null && command -v du >/dev/null && command -v sha256sum >/dev/null && command -v jq >/dev/null && command -v readlink >/dev/null && command -v awk >/dev/null"
router_data_preflight() {
  rssh "sh -s -- '$MOUNVIX_DATA_DIR' /opt/etc/mounvix/config.json /proc/self/mountinfo /opt" < "$SCRIPT_DIR/router-datadir-preflight.sh"
}
router_data_preflight
CONFIG_SHA="$(rssh "sha256sum /opt/etc/mounvix/config.json | awk '{ print \$1 }'")"
# Do not hide a failed du behind the remote shell's pipeline exit status.
DATA_USAGE="$(rssh "du -skx '$MOUNVIX_DATA_DIR'")"
DATA_KB="$(awk 'NR == 1 {print $1}' <<<"$DATA_USAGE")"
DF_OUTPUT="$(rssh 'df -Pk /opt')"
AVAILABLE_KB="$(awk 'NR == 2 {print $4}' <<<"$DF_OUTPUT")"
[[ "$DATA_KB" =~ ^[0-9]+$ && "$AVAILABLE_KB" =~ ^[0-9]+$ ]] && (( AVAILABLE_KB >= DATA_KB + 65536 )) || { echo "router needs DataDir size plus 64 MiB free; data=${DATA_KB:-unknown} KiB free=${AVAILABLE_KB:-unknown} KiB" >&2; exit 2; }

STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
BACKUP_DIR="/opt/var/backups/mounvix/${CURRENT_VERSION}-to-${TARGET_VERSION}-${STAMP}-${BASHPID}"
REMOTE_NEW="/tmp/mounvix-${TARGET_VERSION}-${BASHPID}.ipk"
REMOTE_OLD="/tmp/mounvix-rollback-${ROLLBACK_VERSION}-${BASHPID}.ipk"
rssh "umask 077; mkdir -p '$BACKUP_DIR'; cp -p /opt/etc/mounvix/config.json '$BACKUP_DIR/config.json'; cp -p /opt/bin/mounvix-server '$BACKUP_DIR/mounvix-server'; opkg status mounvix > '$BACKUP_DIR/opkg-status.txt'; printf '%s\\n' '$CONFIG_SHA' > '$BACKUP_DIR/config.sha256'"

rscp "$IPK" "$ROUTER_USER@$ROUTER_HOST:$REMOTE_NEW"
rscp "$ROLLBACK_IPK" "$ROUTER_USER@$ROUTER_HOST:$REMOTE_OLD"
REMOTE_NEW_SHA="$(rssh "sha256sum '$REMOTE_NEW' | awk '{ print \$1 }'")"
REMOTE_OLD_SHA="$(rssh "sha256sum '$REMOTE_OLD' | awk '{ print \$1 }'")"
[[ "$REMOTE_NEW_SHA" == "$NEW_SHA" && "$REMOTE_OLD_SHA" == "$OLD_SHA" ]] || { echo 'remote package checksum mismatch; no installation attempted' >&2; exit 2; }
rssh "cp -p '$REMOTE_OLD' '$BACKUP_DIR/rollback.ipk'; printf '%s\\n' '$OLD_SHA' > '$BACKUP_DIR/rollback.sha256'"
# Recheck mount/config identity immediately before traversal. This is not a mount lease.
router_data_preflight
# The owner-deferred bootstrap secret is deliberately excluded: it must not be read or copied.
rssh "umask 077; cd '$MOUNVIX_DATA_DIR' && tar --one-file-system --exclude=./admin-bootstrap-password -czf '$BACKUP_DIR/data-dir.tar.gz' . && gzip -t '$BACKUP_DIR/data-dir.tar.gz'"
DATA_BACKUP_SHA="$(rssh "sha256sum '$BACKUP_DIR/data-dir.tar.gz' | awk '{ print \$1 }'")"
rssh "umask 077; sha256sum '$BACKUP_DIR/data-dir.tar.gz' > '$BACKUP_DIR/data-dir.tar.gz.sha256'"

rollback() {
  echo "Deployment verification failed; restoring $ROLLBACK_VERSION (backup: $BACKUP_DIR)" >&2
  echo 'DataDir archive will be retained, not restored automatically.' >&2
  if ! rssh "opkg install --force-reinstall --force-downgrade '$REMOTE_OLD'"; then
    echo 'ROLLBACK FAILED: old IPK installation failed; backup retained' >&2
    return 1
  fi
  if ! rssh "cp -p '$BACKUP_DIR/config.json' /opt/etc/mounvix/config.json && /opt/etc/init.d/S99mounvix restart"; then
    echo 'ROLLBACK FAILED: config restore or service restart failed; backup retained' >&2
    return 1
  fi
  local restored_json restored_sha
  if ! restored_sha="$(rssh "sha256sum /opt/etc/mounvix/config.json | awk '{ print \$1 }'")"; then
    echo 'ROLLBACK FAILED: could not verify config hash; backup retained' >&2
    return 1
  fi
  if ! restored_json="$(rssh 'curl -fsS --max-time 5 http://127.0.0.1:48100/health')"; then
    echo 'ROLLBACK FAILED: old service health check failed; backup retained' >&2
    return 1
  fi
  if [[ "$restored_sha" != "$CONFIG_SHA" || "$restored_json" != *"\"version\":\"$ROLLBACK_VERSION\""* ]]; then
    echo 'ROLLBACK FAILED: config hash or old-version health check did not match; backup retained' >&2
    return 1
  fi
  rssh "rm -f '$REMOTE_NEW' '$REMOTE_OLD'" || true
  echo "ROLLBACK VERIFIED: version=$ROLLBACK_VERSION config_sha256=$restored_sha backup=$BACKUP_DIR" >&2
  return 0
}

if ! rssh "opkg install --force-reinstall '$REMOTE_NEW'"; then
  rollback || true
  exit 1
fi

if ! CONFIG_AFTER="$(rssh "sha256sum /opt/etc/mounvix/config.json | awk '{ print \$1 }'")"; then
  rollback || true
  exit 1
fi
if ! DATA_BACKUP_AFTER="$(rssh "sha256sum '$BACKUP_DIR/data-dir.tar.gz' | awk '{ print \$1 }'")"; then
  rollback || true
  exit 1
fi
if [[ "$DATA_BACKUP_AFTER" != "$DATA_BACKUP_SHA" ]]; then
  echo 'DataDir recovery archive hash changed during deployment' >&2
  rollback || true
  exit 1
fi
HEALTH="$(rssh 'curl -fsS --max-time 5 http://127.0.0.1:48100/health')" || HEALTH=''
if [[ "$CONFIG_AFTER" != "$CONFIG_SHA" || "$HEALTH" != *"\"version\":\"$TARGET_VERSION\""* ]]; then
  rollback || true
  exit 1
fi
rssh "rm -f '$REMOTE_NEW' '$REMOTE_OLD'" || echo 'Warning: temporary package files remain on the router' >&2
printf 'DEPLOY VERIFIED: version=%s config_sha256=%s data_backup_sha256=%s backup=%s\n' "$TARGET_VERSION" "$CONFIG_AFTER" "$DATA_BACKUP_SHA" "$BACKUP_DIR"
