# Restricted metrics snapshot (optional)

On the existing listener, set "metrics_prometheus_enabled": true in config.json
and restart via the normal deployment procedure. Absent or false returns 404.
Disable by setting false and restarting. No new port or listener is created.

GET /api/v1/metrics/prometheus (under the existing public base path if set)
requires the same authenticated administrator session as diagnostics.
Anonymous and ordinary-user requests are rejected; forwarded/local-IP headers
do not grant access. No bearer token support is introduced; do not copy
long-lived admin session cookies into Prometheus/Grafana. This is a restricted
administrator-compatible exposition foundation, not a configured unattended
collector. A future scoped scrape credential or trusted local provider needs
its own security review. Use TLS via existing authenticated reverse-proxy
setup; never bypass application authentication.

0.0.4 text-format response has an 8 KiB limit; static metric names carry no
device, path, user, job, IP or other identity labels. HTTP counters reset on
restart. Host CPU/memory/load, anonymous local capacity minimum available
ratio, and individual disk/network maximum byte rates use existing cached
background samples. Rates are never summed over potentially overlapping
sources. Ratio metrics are 0..1. A data_known gauge of zero means missing,
stale or invalid; corresponding numeric gauges are omitted, not fabricated
as zero. Partial flags indicate limited observations. Numeric zero in an
available sample remains zero. Sources are captured sequentially, not one
atomic system-wide sample. No new background job, statfs, procfs or log read
occurs for a scrape. Historical or per-identity metrics are not exposed.
