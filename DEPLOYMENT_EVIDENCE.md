# Deployment evidence — reference deployment, three processes

Dec 19, 2026. Harness: `deployment_check.py`. **Boundary,
plainly:** stood up on one VM as three separate processes with
separate environments/credentials and a simulated provider; no
real funds, test keys labeled non-secrets. This demonstrates the
credential-isolation shape; it is not a production deployment,
not HSM/KMS custody, and not independent assurance.

## Processes

1. **Agent** — `python3 -m agent_controls_kit.server` (MCP stdio),
   agent configuration only; environment inspected live and shown
   to contain no execution-service key, provider event key, or
   anchor seed. Tools: check_spend, authorize, reconcile,
   audit_log — no execution authority, no kill switch.
2. **Execution service** — separate process/env holding the
   confirmation + provider-event keys; durable crash-safe
   reservation state; submitted the authorized proposal to the
   simulated provider and advanced state on the authenticated
   event.
3. **Anchor service** — `python3 anchor_service.py`, seed only in
   its env; signed the store head (Ed25519) and appended to the
   durable monotonic anchor history.

## Results

- PASS agent MCP process up
- PASS agent surface has no execution authority — check_spend, authorize, reconcile, audit_log
- PASS agent process env holds no execution/anchor credentials
- PASS agent check_spend previews
- PASS agent authorize commits budget, executes nothing
- PASS execution-service process submitted authorized proposal
- PASS anchor-service process signed + history verified — 1 anchors, seq valid, monotonic, chain intact, checkpoint matches history tail
- PASS agent reconcile vs signed anchor: zero unexplained
- PASS agent anchorless reconcile refused
- PASS agent audit chain valid, no anchor handed back

10/10 deployment checks passed.
