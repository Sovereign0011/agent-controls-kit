# Independent review — status and scope

## Status: review-ready package complete; reviewer engagement pending.

The package an independent reviewer needs is built and pinned:
RELEASE_MANIFEST.json (sha256 of every release file, exact-commit pin),
`python3 reproduce.py` (one-command reproduction: core/MCP/pilot/
deployment suites, examples, manifest verification; `--full` adds
seeded fuzz/property tests and the 30-day pilot evidence run), a
vetted-library Ed25519 path (PyNaCl/cryptography, pure-Python fallback
clearly labeled), 30-day simulated pilot evidence
(PILOT_EVIDENCE_LOG.md), and three-process deployment evidence
(DEPLOYMENT_EVIDENCE.md).

What remains is the external step itself: engaging a qualified
non-author reviewer. Scope is the checklist below; expect a focused
review of this size of codebase to be quoted in engineer-days to a few
weeks depending on depth, plus re-test of fixes on the exact release
commit. Until that review exists, this remains the adoption gate.

Everything in this kit is self-attested by its authors: the controls,
the tests, and the threat model were written by the same hands. AI
collaboration review passes (ChatGPT + Claude, Dec 2026) pressured the
design and the code-addressable points were applied, but the claim
needs its limits stated: ChatGPT read the published commits and source
in its passes; Claude could not fetch the repository in passes 1-3
(rate-limited) and reviewed the authors' descriptions, then read the
README and file list in its fourth and final pass. The Claude thread
is closed at four passes; the ChatGPT loop is continuing toward a
complete live-capability rating. See REVIEWS.md.

Claude's final verdict (four passes, closed): design coherent, documentation candid, the
v0.3.0 separation of execution authority from the agent the most
important change, a credible reference design and a good starting
point for real review — not production-ready for real money. Its
remaining blockers: independent review (including the pure-Python
Ed25519; a vetted library is preferred), a sandbox-rail pilot reported
by non-authors over weeks, deployment evidence of credential
isolation, and licensing/runbooks.

AI review is not independent human assurance, and no independent
security review has been performed. Passing checks show stability, not coverage (see COVERAGE.md),
correctness, or safety. Do not deploy this to authorize real money on the strength of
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

## Blocker status after v0.3.4

Claude's four adoption-gate blockers, and where each stands:

1. **Independent review** — package ready (above); human reviewer
   engagement is the remaining external step. The pure-Python Ed25519
   now has a vetted-library path (PyNaCl/cryptography) with the
   fallback labeled; which backend runs is reported, never assumed.
2. **Sandbox-rail pilot** — 30 simulated days of dated evidence with
   continuous reconciliation and zero unexplained breaks
   (PILOT_EVIDENCE_LOG.md). A real provider sandbox pilot reported by
   non-authors over weeks remains external.
3. **Deployment evidence** — three separate processes with separate
   credentials stood up and inspected (DEPLOYMENT_EVIDENCE.md).
   Production deployment with HSM/KMS custody remains the operator's.
4. **Licensing/runbooks** — LICENSING.md and SUPPORT.md published in
   the repository; RUNBOOKS.md completed with on-call/incident
   placeholders for the operator to fill. Commercial terms remain
   subject to attorney review before signing.

ChatGPT pass 5 (provisional 90/100, A-, commit `0c1e3885` reviewed)
named three code findings — anchorless core reconcile, anchor history
durability, execution crash-safety — closed in v0.3.2-v0.3.4 with
tests. The ChatGPT loop continues toward a complete live-capability
rating; no such rating is claimed yet.

## Blocker status after v0.3.6 (published December 19, 2026)

ChatGPT pass 6 (92/100 on v0.3.4) and Gemini passes 1-2 (82, then 88
with local fixes) findings that are code-addressable are closed
locally: anchor cross-process lock, sequence validation, separate
signed checkpoint with tail-deletion detection; atomic execution
claiming with lease and uncertainty states; reservation TTL/reaper;
canonical approval digest; rail finality binding; clock-skew
tolerance; quorum rule; MCP schema strictness; SBOM; manifest
exact-commit/signature enforcement; 10-case adversarial matrix tests.

Unchanged external gates: independent human security review, real
sandbox-rail/shadow pilot reported by non-authors over weeks, HSM/KMS
key ceremony and custody, restricted live pilot. Version 0.3.6 was
published December 19, 2026 at the author's direction so human
reviewers can download, reproduce, and use it themselves. ChatGPT
closed pass 8 at 97/100 provisional and Gemini closed pass 4 at
96/100 provisional; both said the last points are external, and no
A100 is claimed.
