# Narrow viewport guarded tools check

The file-tools panel uses scoped grid labels, full-width controls, and
wrapped exact JSON with bounded scroll height. Result regions become
keyboard-focusable when populated and have localized accessible labels.
The underlying read-only request data, response text and numeric precision
are unchanged. Existing stats styles are not redesigned.

Use the opt-in disposable browser fixture runner with --wsl-relay and
--viewport-only to test the tools layout at 320 and 390 CSS pixels; use
--admin-viewport-only for the separate synthetic administrator stats
layout check. Both use the same local-only health/binary proof and
disposable Chrome profile cleanup. The focused viewport modes do not
repeat the full endpoint integration workflow.

Measured .101 R5 result: at 320px and 390px, document scroll width equaled
the viewport (320/390), all 16 controls were labeled and contained,
buttons were at least 42px high, and a long exact JSON result wrapped
inside its focusable region at 382px measured height. The combined
initial viewport run's separate following admin login transition timed
out, so its overall fixture was FAIL despite the recorded R5 layout
passes. No stats result is inferred from that initial run. This is a
focused synthetic layout check, not a comprehensive accessibility audit,
physical-device test, or live router deployment.


The separate admin-only follow-up then passed: fixture login GET returned
200 and POST returned 303, with exactly two login requests. At 320px and
390px, the stats document and main scroll widths equaled their viewport,
with two contained table wrappers and twelve contained SVG charts. The Go
race fixture passed in 6.838 s; the browser reported PASS and no non-fixture
page requests. Eleven local deny-only proxy requests were blocked, never
forwarded. Disposable profile, browser and relay children were absent
after cleanup. No production stats CSS or layout change was needed.
