# Sandbox-rail pilot evidence log — simulated provider, 30 days

Dec 19, 2026. Harness: `sandbox_pilot.py --days 30`. **Boundary,
plainly:** the provider is simulated, the statement comes from the
simulated provider's own ledger object, days are simulated in one
run, and no real money moved. This is dated multi-run evidence of
the control shape and reconciliation discipline, not a real-rail
pilot. A real sandbox-rail pilot reported by non-authors over
weeks remains an external gate (INDEPENDENT_REVIEW.md).

Each simulated day: 5 proposals (success, failure, reversal,
timeout -> unknown -> authenticated resolution, net-of-fee),
execution-service submission, authenticated provider events,
continuous reconciliation against the cumulative statement with a
signed Ed25519 anchor appended to a durable monotonic anchor
history (rollback would be refused).

| Simulated day | Proposals | Statement rows | Matched | Unexplained breaks | Anchor count |
|---|---|---|---|---|---|
| 1 | 5 | 4 | 4 | 0 | 20 |
| 2 | 5 | 8 | 8 | 0 | 40 |
| 3 | 5 | 12 | 12 | 0 | 60 |
| 4 | 5 | 16 | 16 | 0 | 80 |
| 5 | 5 | 20 | 20 | 0 | 100 |
| 6 | 5 | 24 | 24 | 0 | 120 |
| 7 | 5 | 28 | 28 | 0 | 140 |
| 8 | 5 | 32 | 32 | 0 | 160 |
| 9 | 5 | 36 | 36 | 0 | 180 |
| 10 | 5 | 40 | 40 | 0 | 200 |
| 11 | 5 | 44 | 44 | 0 | 220 |
| 12 | 5 | 48 | 48 | 0 | 240 |
| 13 | 5 | 52 | 52 | 0 | 260 |
| 14 | 5 | 56 | 56 | 0 | 280 |
| 15 | 5 | 60 | 60 | 0 | 300 |
| 16 | 5 | 64 | 64 | 0 | 320 |
| 17 | 5 | 68 | 68 | 0 | 340 |
| 18 | 5 | 72 | 72 | 0 | 360 |
| 19 | 5 | 76 | 76 | 0 | 380 |
| 20 | 5 | 80 | 80 | 0 | 400 |
| 21 | 5 | 84 | 84 | 0 | 420 |
| 22 | 5 | 88 | 88 | 0 | 440 |
| 23 | 5 | 92 | 92 | 0 | 460 |
| 24 | 5 | 96 | 96 | 0 | 480 |
| 25 | 5 | 100 | 100 | 0 | 500 |
| 26 | 5 | 104 | 104 | 0 | 520 |
| 27 | 5 | 108 | 108 | 0 | 540 |
| 28 | 5 | 112 | 112 | 0 | 560 |
| 29 | 5 | 116 | 116 | 0 | 580 |
| 30 | 5 | 120 | 120 | 0 | 600 |

Total: 150 proposals over 30 simulated days, 0 unexplained breaks, anchor history monotonic and chain-intact.
