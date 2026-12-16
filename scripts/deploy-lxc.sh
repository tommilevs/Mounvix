#!/usr/bin/env bash
# Upgrade an existing Mounvix LXC; preserve its config/data and verify rollback readiness.
# Required: PVE_HOST PVE_SSH_KEY DEB ROLLBACK_DEB
set -euo pipefail

: "${PVE_HOST:?}" "${PVE_SSH_KEY:?}" "${DEB:?}" "${ROLLBACK_DEB:?}"
PVE_USER="${PVE_USER:-ai}"
PVE_PORT="${PVE_PORT:-22}"
CTID="${CTID:-25061}"
CT_IP="${CT_IP:-192.168.165.240}"
EXPECTED_CT_HOSTNAME="${EXPECTED_CT_HOSTNAME:-mounvix-qa}"
EXPECTED_PVE_HOSTNAME="${EXPECTED_PVE_HOSTNAME:-}"
MOUNVIX_DATA_DIR="${MOUNVIX_DATA_DIR:-/var/lib/mounvix/data}"
STRICT_HOST_KEY_CHECKING="${PVE_STRICT_HOST_KEY_CHECKING:-accept-new}"
KNOWN_HOSTS="${PVE_KNOWN_HOSTS:-${HOME:?}/.ssh/known_hosts}"

[[ "$CTID" =~ ^[0-9]+$ ]] || { echo 'CTID must be numeric' >&2; exit 2; }
[[ "$PVE_PORT" =~ ^[0-9]{1,5}$ ]] && (( 10#$PVE_PORT >= 1 && 10#$PVE_PORT <= 65535 )) || { echo 'PVE_PORT must be an integer between 1 and 65535' >&2; exit 2; }
[[ "$CT_IP" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || { echo 'CT_IP must be a valid IPv4 address' >&2; exit 2; }
IFS=. read -r -a CT_IP_OCTETS <<< "$CT_IP"
[[ ${#CT_IP_OCTETS[@]} -eq 4 ]] || { echo 'CT_IP must be a valid IPv4 address' >&2; exit 2; }
for octet in "${CT_IP_OCTETS[@]}"; do
  [[ "$octet" =~ ^[0-9]{1,3}$ ]] && (( 10#$octet <= 255 )) || { echo 'CT_IP must be a valid IPv4 address' >&2; exit 2; }
done
[[ "$MOUNVIX_DATA_DIR" =~ ^/[A-Za-z0-9._/-]+$ && "$MOUNVIX_DATA_DIR" != "/" && "$MOUNVIX_DATA_DIR" != *"/../"* && "$MOUNVIX_DATA_DIR" != *"/.." ]] || { echo 'MOUNVIX_DATA_DIR must be a safe absolute path' >&2; exit 2; }
[[ -r "$PVE_SSH_KEY" ]] || { echo "PVE SSH key is not readable: $PVE_SSH_KEY" >&2; exit 2; }
for artifact in "$DEB" "$ROLLBACK_DEB"; do
  [[ -s "$artifact" ]] || { echo "missing or empty package: $artifact" >&2; exit 2; }
done
for tool in ssh scp dpkg-deb sha256sum awk date; do
  command -v "$tool" >/dev/null 2>&1 || { echo "required tool missing: $tool" >&2; exit 2; }
done

ssh_opts=(-i "$PVE_SSH_KEY" -o IdentitiesOnly=yes -o BatchMode=yes -o "StrictHostKeyChecking=$STRICT_HOST_KEY_CHECKING" -o "UserKnownHostsFile=$KNOWN_HOSTS" -o ConnectTimeout=10 -p "$PVE_PORT")
scp_opts=(-i "$PVE_SSH_KEY" -o IdentitiesOnly=yes -o BatchMode=yes -o "StrictHostKeyChecking=$STRICT_HOST_KEY_CHECKING" -o "UserKnownHostsFile=$KNOWN_HOSTS" -o ConnectTimeout=10 -P "$PVE_PORT")
ssh_pve() { ssh "${ssh_opts[@]}" "$PVE_USER@$PVE_HOST" "$@"; }
scp_pve() { scp "${scp_opts[@]}" "$@"; }

PACKAGE="$(dpkg-deb -f "$DEB" Package)"
TARGET_VERSION="$(dpkg-deb -f "$DEB" Version)"
PACKAGE_ARCH="$(dpkg-deb -f "$DEB" Architecture)"
ROLLBACK_PACKAGE="$(dpkg-deb -f "$ROLLBACK_DEB" Package)"
ROLLBACK_VERSION="$(dpkg-deb -f "$ROLLBACK_DEB" Version)"
ROLLBACK_ARCH="$(dpkg-deb -f "$ROLLBACK_DEB" Architecture)"
[[ "$PACKAGE" == mounvix-server && "$ROLLBACK_PACKAGE" == "$PACKAGE" ]] || { echo 'both DEBs must be package mounvix-server' >&2; exit 2; }
[[ "$PACKAGE_ARCH" == "$ROLLBACK_ARCH" && "$TARGET_VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ && "$ROLLBACK_VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo 'invalid or mismatched DEB metadata' >&2; exit 2; }
NEW_SHA="$(sha256sum "$DEB" | awk '{print $1}')"
OLD_SHA="$(sha256sum "$ROLLBACK_DEB" | awk '{print $1}')"
printf 'Target: %s %s (%s)\nRollback: %s %s\n' "$PACKAGE" "$TARGET_VERSION" "$PACKAGE_ARCH" "$ROLLBACK_PACKAGE" "$ROLLBACK_VERSION"

if [[ -n "$EXPECTED_PVE_HOSTNAME" ]]; then
  PVE_ACTUAL_HOSTNAME="$(ssh_pve hostname)"
  [[ "$PVE_ACTUAL_HOSTNAME" == "$EXPECTED_PVE_HOSTNAME" ]] || { echo "unexpected Proxmox host $PVE_ACTUAL_HOSTNAME (expected $EXPECTED_PVE_HOSTNAME)" >&2; exit 2; }
fi
CT_STATUS="$(ssh_pve "pct status $CTID | awk '{print \$2}'")"
[[ "$CT_STATUS" == running ]] || { echo "CT$CTID is not running (status=$CT_STATUS); refusing to start or create it" >&2; exit 2; }
CT_CONFIG="$(ssh_pve "pct config $CTID")"
grep -Fq "hostname: $EXPECTED_CT_HOSTNAME" <<<"$CT_CONFIG" || { echo "CT$CTID hostname does not match $EXPECTED_CT_HOSTNAME" >&2; exit 2; }
grep -Fq "ip=$CT_IP/24" <<<"$CT_CONFIG" || { echo "CT$CTID IP does not match $CT_IP/24" >&2; exit 2; }
GUEST_ARCH="$(ssh_pve "pct exec $CTID -- dpkg --print-architecture")"
[[ "$GUEST_ARCH" == "$PACKAGE_ARCH" ]] || { echo "CT$CTID architecture $GUEST_ARCH does not match package $PACKAGE_ARCH" >&2; exit 2; }
ssh_pve "pct exec $CTID -- sh -c 'test -s /etc/mounvix/config.json && test -x /usr/bin/mounvix-server && test -d \"$MOUNVIX_DATA_DIR\" && test ! -L \"$MOUNVIX_DATA_DIR\" && grep -Fq \"$MOUNVIX_DATA_DIR\" /etc/mounvix/config.json && command -v tar >/dev/null && command -v gzip >/dev/null && command -v du >/dev/null'"
ssh_pve "pct exec $CTID -- systemctl is-active --quiet mounvix.service"
CURRENT_VERSION="$(ssh_pve "pct exec $CTID -- dpkg-query -W -f='\${Version}' mounvix-server")"
[[ "$CURRENT_VERSION" == "$ROLLBACK_VERSION" ]] || { echo "installed version $CURRENT_VERSION does not match rollback package $ROLLBACK_VERSION" >&2; exit 2; }
CONFIG_SHA="$(ssh_pve "pct exec $CTID -- sha256sum /etc/mounvix/config.json | awk '{print \$1}'")"
DF_OUTPUT="$(ssh_pve "pct exec $CTID -- df -Pk /")"
AVAILABLE_KB="$(awk 'NR == 2 {print $4}' <<<"$DF_OUTPUT")"
DATA_KB="$(ssh_pve "pct exec $CTID -- du -sk '$MOUNVIX_DATA_DIR' | awk '{print \$1}'")"
[[ "$AVAILABLE_KB" =~ ^[0-9]+$ && "$DATA_KB" =~ ^[0-9]+$ ]] && (( AVAILABLE_KB >= DATA_KB + 131072 )) || { echo "CT$CTID needs DataDir size plus 128 MiB free; data=${DATA_KB:-unknown} KiB free=${AVAILABLE_KB:-unknown} KiB" >&2; exit 2; }

STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
BACKUP_DIR="/var/backups/mounvix/${CURRENT_VERSION}-to-${TARGET_VERSION}-${STAMP}-${BASHPID}"
PVE_STAGE="/tmp/mounvix-deploy-${CTID}-${STAMP}-${BASHPID}"
REMOTE_NEW="/tmp/mounvix-deploy-new-${BASHPID}.deb"
REMOTE_OLD="/tmp/mounvix-deploy-rollback-${BASHPID}.deb"
[[ "$PVE_STAGE" == "/tmp/mounvix-deploy-${CTID}-${STAMP}-${BASHPID}" ]] || { echo 'unsafe temporary staging path' >&2; exit 2; }
ssh_pve "mkdir -m 700 -p '$PVE_STAGE'"
scp_pve "$DEB" "$PVE_USER@$PVE_HOST:$PVE_STAGE/new.deb"
scp_pve "$ROLLBACK_DEB" "$PVE_USER@$PVE_HOST:$PVE_STAGE/rollback.deb"
ssh_pve "pct push $CTID '$PVE_STAGE/new.deb' '$REMOTE_NEW'"
ssh_pve "pct push $CTID '$PVE_STAGE/rollback.deb' '$REMOTE_OLD'"
REMOTE_NEW_SHA="$(ssh_pve "pct exec $CTID -- sha256sum '$REMOTE_NEW' | awk '{print \$1}'")"
REMOTE_OLD_SHA="$(ssh_pve "pct exec $CTID -- sha256sum '$REMOTE_OLD' | awk '{print \$1}'")"
[[ "$REMOTE_NEW_SHA" == "$NEW_SHA" && "$REMOTE_OLD_SHA" == "$OLD_SHA" ]] || { echo 'package transfer checksum mismatch; no installation attempted' >&2; exit 2; }

ssh_pve "pct exec $CTID -- mkdir -m 700 -p '$BACKUP_DIR'"
ssh_pve "pct exec $CTID -- cp -p /etc/mounvix/config.json '$BACKUP_DIR/config.json'"
ssh_pve "pct exec $CTID -- cp -p /usr/bin/mounvix-server '$BACKUP_DIR/mounvix-server'"
ssh_pve "pct exec $CTID -- cp -p /lib/systemd/system/mounvix.service '$BACKUP_DIR/mounvix.service'"
ssh_pve "pct exec $CTID -- cp -p '$REMOTE_OLD' '$BACKUP_DIR/rollback.deb'"
# The owner-deferred bootstrap secret is deliberately excluded: it must not be read or copied.
ssh_pve "pct exec $CTID -- sh -c 'umask 077; cd \"$MOUNVIX_DATA_DIR\" && tar --exclude=./admin-bootstrap-password -czf \"$BACKUP_DIR/data-dir.tar.gz\" . && gzip -t \"$BACKUP_DIR/data-dir.tar.gz\"'"
DATA_BACKUP_SHA="$(ssh_pve "pct exec $CTID -- sha256sum '$BACKUP_DIR/data-dir.tar.gz' | awk '{print \$1}'")"
ssh_pve "pct exec $CTID -- sh -c 'umask 077; sha256sum \"$BACKUP_DIR/data-dir.tar.gz\" > \"$BACKUP_DIR/data-dir.tar.gz.sha256\"'"
ssh_pve "pct exec $CTID -- sh -c 'printf \"%s\\n\" \"$CONFIG_SHA\" > \"$BACKUP_DIR/config.sha256\"'"

cleanup_temps() {
  ssh_pve "pct exec $CTID -- rm -f '$REMOTE_NEW' '$REMOTE_OLD'" || true
  ssh_pve "rm -rf '$PVE_STAGE'" || true
}

rollback() {
  echo "Deployment verification failed; restoring $ROLLBACK_VERSION (backup: $BACKUP_DIR)" >&2
  echo 'DataDir archive will be retained, not restored automatically.' >&2
  if ! ssh_pve "pct exec $CTID -- dpkg --force-downgrade -i --force-confold '$REMOTE_OLD'"; then
    echo 'ROLLBACK FAILED: old DEB installation failed; backup retained' >&2
    return 1
  fi
  if ! ssh_pve "pct exec $CTID -- cp -p '$BACKUP_DIR/config.json' /etc/mounvix/config.json && pct exec $CTID -- systemctl restart mounvix.service"; then
    echo 'ROLLBACK FAILED: config restore or service restart failed; backup retained' >&2
    return 1
  fi
  local restored_sha restored_json
  if ! restored_sha="$(ssh_pve "pct exec $CTID -- sha256sum /etc/mounvix/config.json | awk '{print \$1}'")"; then
    echo 'ROLLBACK FAILED: could not verify config hash; backup retained' >&2
    return 1
  fi
  if ! restored_json="$(ssh_pve "curl -fsS --max-time 5 http://$CT_IP:48100/health")"; then
    echo 'ROLLBACK FAILED: old service health check failed; backup retained' >&2
    return 1
  fi
  if [[ "$restored_sha" != "$CONFIG_SHA" || "$restored_json" != *"\"version\":\"$ROLLBACK_VERSION\""* ]]; then
    echo 'ROLLBACK FAILED: config hash or old-version health check did not match; backup retained' >&2
    return 1
  fi
  cleanup_temps
  echo "ROLLBACK VERIFIED: version=$ROLLBACK_VERSION config_sha256=$restored_sha backup=$BACKUP_DIR" >&2
  return 0
}

if ! ssh_pve "pct exec $CTID -- dpkg -i --force-confold '$REMOTE_NEW'"; then
  rollback || true
  exit 1
fi
if ! CONFIG_AFTER="$(ssh_pve "pct exec $CTID -- sha256sum /etc/mounvix/config.json | awk '{print \$1}'")"; then
  rollback || true
  exit 1
fi
if ! DATA_BACKUP_AFTER="$(ssh_pve "pct exec $CTID -- sha256sum '$BACKUP_DIR/data-dir.tar.gz' | awk '{print \$1}'")"; then
  rollback || true
  exit 1
fi
if [[ "$DATA_BACKUP_AFTER" != "$DATA_BACKUP_SHA" ]]; then
  echo 'DataDir recovery archive hash changed during deployment' >&2
  rollback || true
  exit 1
fi
HEALTH="$(ssh_pve "curl -fsS --max-time 5 http://$CT_IP:48100/health")" || HEALTH=''
if [[ "$CONFIG_AFTER" != "$CONFIG_SHA" || "$HEALTH" != *"\"version\":\"$TARGET_VERSION\""* ]]; then
  rollback || true
  exit 1
fi
cleanup_temps
printf 'DEPLOY VERIFIED: version=%s config_sha256=%s data_backup_sha256=%s backup=%s\n' "$TARGET_VERSION" "$CONFIG_AFTER" "$DATA_BACKUP_SHA" "$BACKUP_DIR"
