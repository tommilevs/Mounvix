#!/usr/bin/env bash
# Build the deterministic, router-only Mounvix system-metrics plugin IPK.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
GO_BIN="${GO_BIN:-go}"
VERSION="0.1.0"
PACKAGE="system-metrics"
ARCH="aarch64-3.10"
SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-0}"
OUT="${OUTPUT:-$ROOT/plugins/system-metrics/$VERSION/mounvix-system-metrics_${VERSION}_${ARCH}.ipk}"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

DATA="$WORK/data/opt/etc/mounvix/plugins/$PACKAGE"
CONTROL="$WORK/control"
mkdir -p "$DATA/bin" "$DATA/docs" "$CONTROL" "$(dirname "$OUT")"
cp "$ROOT/plugins/system-metrics/plugin.json" "$DATA/plugin.json"
cp "$ROOT/LICENSE" "$ROOT/NOTICE" "$DATA/docs/"
(
  cd "$ROOT/server"
  CGO_ENABLED=0 GOOS=linux GOARCH=arm64 "$GO_BIN" build \
    -trimpath -buildvcs=false -ldflags='-s -w -buildid=' \
    -o "$DATA/bin/mounvix-system-metrics" ./cmd/mounvix-system-metrics
)
chmod 0755 "$DATA/bin/mounvix-system-metrics"
chmod 0644 "$DATA/plugin.json" "$DATA/docs/LICENSE" "$DATA/docs/NOTICE"

cat > "$CONTROL/control" <<EOF
Package: $PACKAGE
Version: $VERSION
Depends: libc
Architecture: $ARCH
Maintainer: Mounvix maintainers
Section: utils
Priority: optional
License: AGPL-3.0-only
Description: Read-only CPU and RAM metrics plugin for Mounvix
EOF
chmod 0644 "$CONTROL/control"

make_tar_gz() {
  local source_dir="$1" output="$2"
  ( cd "$source_dir" && tar --format=gnu --sort=name \
      --mtime="@$SOURCE_DATE_EPOCH" --owner=0 --group=0 --numeric-owner \
      -cf - . | gzip -n > "$output" )
}
make_tar_gz "$CONTROL" "$WORK/control.tar.gz"
make_tar_gz "$WORK/data" "$WORK/data.tar.gz"
printf '2.0\n' > "$WORK/debian-binary"
(
  cd "$WORK"
  tar --format=gnu --sort=name --mtime="@$SOURCE_DATE_EPOCH" \
    --owner=0 --group=0 --numeric-owner \
    -cf - ./debian-binary ./control.tar.gz ./data.tar.gz | gzip -n > "$OUT"
)
printf 'ipk: %s\n' "$OUT"
sha256sum "$OUT"
