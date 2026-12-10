# System Metrics plugin

`system-metrics` produces a one-shot, read-only snapshot of aggregate CPU busy percent, Linux load averages, and RAM total/available/used. It reads `/proc/stat`, `/proc/loadavg`, and `/proc/meminfo`; it does not invoke a shell, access user files, or use the network.

The `snapshot` job runs hourly at minute 0 and can also be queued through the admin-only Mounvix plugin-job API. The JSON snapshot is kept in the normal bounded Mounvix job log. A short CPU sampling interval is used to calculate busy percent.

The package process inherits Mounvix service privileges (root on this router); it is trusted code, not an operating-system sandbox. Keep it installed only from the verified signed Mounvix catalog. Entware target: `aarch64-3.10`; package license: `AGPL-3.0-only`.

Rebuild the committed IPK with the pinned Go 1.27.4 toolchain using `GO_BIN=go bash scripts/make-system-metrics-ipk.sh`; CI byte-compares the reproducible artifact and its catalog size/hash.
