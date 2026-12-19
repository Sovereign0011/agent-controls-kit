# Independent review — status and scope

## Status: pending. This is the remaining adoption gate.

Everything in this kit is self-attested by its authors: the controls,
the tests, and the threat model were written by the same hands. Four
AI collaboration review passes (ChatGPT + Claude, Dec 2026) pressured
the design and every code-addressable point was applied, but AI review
is not independent human assurance, and no independent security review
has been performed. Passing checks show stability, not correctness or
safety. Do not deploy this to authorize real money on the strength of
this repository alone.

## Scope checklist for an independent auditor

- Approval verification: signature canonical encoding and malleability
  (HMAC and pure-Python Ed25519 — one RFC 8032 vector is not enough;
  assess whether a vetted library should replace it), fingerprint
  binding of every material field (agent, request, amount, currency,
  account, payee, purpose, scope).
- Provider-confirmation path: registry, binding, nonce consumption
  atomicity across processes and crashes (consumed vs submitted),
  replay, illegal transitions.
- State machine and store: pending/kill/audit recovery, file locking,
  unknown_needs_reconciliation resolution (owner, timeout, re-send
  guard), budget accounting under concurrency and cross-process load.
- Audit integrity: hash chain, external anchor enforcement, whether
  anchoring holds when the operator is the adversary, log-before-state
  ordering.
- Reconciliation: provider-id and fee comparison, completeness,
  duplicates, partials, independence of the statement source.
- MCP surface: agent can only propose/check/audit/reconcile-read;
  no execution authority, no kill switch, anchor required.
- Threat model review: compromised agent/host/operator/approver,
  choke-point deployment assumptions, key custody (HSM/KMS), rotation
  and revocation.
- Coverage and fuzzing/property-based testing beyond the shipped suite.

Findings should be published or summarized, fixes re-tested, and the
review repeated on the exact release commit.

## Sandbox-rail pilot plan

1. Isolated integration testing with simulated provider events
   (confirmations signed by a test execution service).
2. Sandbox rail pilot: limited budget, real provider sandbox,
   continuous reconciliation against the provider statement, anchor
   exported on schedule to independent storage, kill-switch drills,
   unknown-state resolution drills with named owner and timeout.
3. Report pilot results — breaks named, zero unexplained target —
   by someone other than the authors where possible.
4. Only then consider a limited-budget live pilot, with regulatory
   mapping (money transmission, rail rules), liability and support
   terms settled with counsel. The open core is Apache 2.0; the full
   pipeline behind it is licensed separately.
