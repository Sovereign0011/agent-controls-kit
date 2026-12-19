# Sandbox-rail pilot report — simulated provider

Dec 19, 2026. Harness: `sandbox_pilot.py`. **Boundary, plainly:**
the provider is simulated, the statement comes from the simulated
provider's own ledger object, and no real money moved. This proves
the control shape, state machine, authenticated-event handling,
signed-anchor verification, and reconciliation discipline against
simulated events. It does not prove a real rail or live-money
safety. Independent review and a real sandbox-rail pilot remain
external gates (INDEPENDENT_REVIEW.md).

## Scenarios

- success, failure, reversal, timeout -> unknown -> authenticated
  resolution, net-of-fee settlement (settled = amount - fee).
- duplicate submission refused before the provider is touched twice.
- unknown-state re-send of the same fingerprint refused.
- independent (simulated-provider) statement reconciled against a
  signed Ed25519 anchor from a separate anchor service identity:
  zero unexplained breaks, anchor trusted, chain valid.
- unsigned self-anchor (audit-log export handed back) refused.
- kill-switch drill on a separate authorization.

## Results

- PASS authorize p-success
- PASS submit p-success via execution service
- PASS authorize p-failure
- PASS submit p-failure via execution service
- PASS authorize p-reversal
- PASS submit p-reversal via execution service
- PASS authorize p-timeout
- PASS submit p-timeout via execution service
- PASS authorize p-fee
- PASS submit p-fee via execution service
- PASS duplicate submission refused
- PASS p-success accepted
- PASS p-success settled
- PASS p-fee accepted
- PASS p-fee settled
- PASS p-failure failed
- PASS p-reversal reversed
- PASS p-timeout unknown
- PASS unknown-state re-send refused
- PASS p-timeout resolved settled
- PASS reconciliation zero unexplained breaks
- PASS unsigned self-anchor refused in reconcile
- PASS kill drill: pending refused after kill
- PASS spent counts settled only

24/24 pilot checks passed.
