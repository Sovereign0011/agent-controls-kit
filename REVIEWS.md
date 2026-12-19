# Review history — pass by pass

Published Dec 19, 2026, at the author's direction: the Claude thread
is finished at four passes and what it produced is published here as
it stands. The ChatGPT loop is continuing, pass after pass, toward a
complete live-capability rating (the author's target: A100). No such
rating is claimed yet.

## What each reviewer actually read

This matters, and earlier wording ("hardened through AI collaboration
review passes") did not say it plainly enough:

- **ChatGPT** read the published repository: README, source, tests,
  and license in pass 1, and the exact published commits in later
  passes (v0.2.0 commit `41451d04`, v0.2.1 commit `a4a20e39`). It
  inspected test source but did not independently execute the suites.
- **Claude** could not fetch the repository in passes 1-3; each fetch
  was rate-limited. Those passes reviewed the authors' descriptions of
  each version, as claims to check, and verified nothing in the code.
  In pass 4 it read the README and the file list. Its verdicts are
  design and documentation review, not code verification.
- Neither reviewer is independent human assurance. Everything here is
  still self-attested by the authors until the independent review in
  INDEPENDENT_REVIEW.md happens.

## Pass 1 — v0.1.0 (initial publication)

- **ChatGPT:** promising foundation, relevant to agentic finance, an
  integration candidate — not production. Critical findings: approval
  was a caller-supplied boolean with no signed identity; the audit log
  was a mutable list (tamper-evident, not tamper-resistant); duplicate
  keys were recorded only after success; concurrent requests could
  overspend; float money admitted NaN and precision traps; `verify()`
  was not reconciliation against an external statement.
- **Claude** (description only): enforcement is advisory unless the
  wrapper is the sole path to money and credentials; a purpose string
  is the hardest control to make real (payee and amount must bind);
  approval fatigue turns humans into rubber stamps unless they see
  ground-truth payee/amount; idempotency must survive retries,
  restarts, and partial rail failures; the kill switch must cover
  in-flight work; the hash log needs an externally anchored head; the
  toll must never drift into moving funds.

Applied in v0.2.0: signed identity-bound approvals, read-only audit
with exportable anchor, idempotency reserved at proposal, atomic
budget lock, Decimal money, statement reconciliation with named
breaks, kill switch over pending, purpose bound to exact payee and
amount, adversarial tests.

## Pass 2 — v0.2.0

- **ChatGPT** (read commit `41451d04`): substantial improvement;
  provisionally moved the kit from integration candidate to
  controlled-production *evaluation* — not live money. Blockers, in
  order: restart recovery dropped pending reservations from the
  budget; authorization was counted as execution (no
  submitted/accepted/settled separation); signed approvals did not
  bind agent, unique request, scope, or fingerprint, so replay was
  possible; the MCP schema still advertised boolean approvals and was
  not aligned with the core; kill-switch state and audit history did
  not survive restart.
- **Claude** (description only): the fixes are the right responses and
  the concurrency/retry evidence is what a risk team likes, but the
  choke point was asserted, not shown; HMAC is symmetric, so the
  verifier can forge (asymmetric signatures, rotation, revocation,
  replay protection wanted); below-threshold spends still passed on
  purpose string alone (cumulative-per-payee and velocity limits
  wanted); the approver becomes the weak point (allowlists,
  first-time-payee escalation); crash semantics need an explicit
  unknown-needs-reconciliation state; anchors must actually be
  exported and checked on a schedule; test counts show stability, not
  coverage.

Applied in v0.2.1: durable store restoring pending/kill/nonces/audit,
distinct execution states with unknown-needs-reconciliation, approval
provenance binding with one-time nonces, Ed25519 option beside HMAC
rotation/revocation, splitting and velocity guards, allowlists and
first-time escalation, enforced anchors, fuller reconciliation,
cross-process file locking, MCP parity, THREAT_MODEL.md, SECURITY.md.

## Pass 3 — v0.2.1

- **ChatGPT** (read commit `a4a20e39`): substantially improved;
  advance to isolated integration testing with simulated provider
  events, not controlled production with real funds. Single blocker:
  execution-state authority was not separated from the agent-facing
  MCP interface — the `execute_pending` tool let a caller supply a
  key and a new state such as `settled`, with no provider signature
  or authenticated execution-service identity, so an agent could
  falsely certify its own financial outcome. Secondary: anchoring
  optional in MCP reconciliation; provider-id and fee comparison
  incomplete.
- **Claude** (description only): single expected risk-team blocker is
  the lack of independent assurance — controls, tests, and threat
  model all self-attested. Wanted an independent security review of
  the enforcement path with published findings and re-testing, and a
  sandbox-rail pilot reported by non-authors. Flagged the pure-Python
  Ed25519 for particular scrutiny (one RFC 8032 vector is not enough;
  why not a vetted library?), plus signature canonical encoding,
  nonce-consumption atomicity across a crash, unknown-state
  resolution, and anchoring when the operator is the adversary.

Applied in v0.3.0: `execute_pending`, `record_decision`, and
`kill_switch` removed from the agent-facing MCP surface (the agent can
only propose, check, audit, reconcile-read); execution state advances
only on a signed provider confirmation from an operator-registered
identity, bound to request, amount, currency, account, provider
transaction id, and state, with a one-time nonce; anchor required for
MCP reconciliation; provider-id and statement-fee breaks named;
unknown-state re-send guard; canonical-encoding strictness;
INDEPENDENT_REVIEW.md stating the self-attestation boundary.

## Pass 4 — v0.3.0 (Claude final; ChatGPT loop continuing)

- **Claude** (read README and file list): design coherent,
  documentation candid, and the v0.3.0 separation of execution
  authority from the agent the most important change. A credible
  reference design and a good starting point for real review — **not
  production-ready for real money**. Remaining blockers: independent
  review (including the pure-Python Ed25519; a vetted library is
  preferred), a sandbox-rail pilot reported by non-authors over
  weeks, deployment evidence of credential isolation, and
  licensing/runbooks. Corrections asked for and applied with this
  publication: clarify the hardening claim given Claude's read limits
  (this file, and the README header), fix the README float example to
  Decimal amounts, and publish a coverage report — 75 core checks and
  25 MCP checks passing twice shows stability, not coverage
  (COVERAGE.md).

The Claude thread is closed at four passes, per the author's
direction. Its blockers stand as the adoption gate in
INDEPENDENT_REVIEW.md; they are not waived by closing the thread.

- **ChatGPT pass 4:** inspected commit `35a65b96`; rating 88/100,
  A- design maturity. Ordered road to live capability: (1) anchor trust
  boundary — release blocker (an anchor from the agent's own audit_log
  self-validates the same journal; anchors must be retrieved/verified
  from a separately controlled anchor source); (2) separate execution
  service with isolated credentials, provider idempotency, authenticated
  events, signed confirmations, and no successive confirmation replacing
  the provider transaction id; (3) provider identity/key custody binding
  (permitted states, rotation/revocation, deployment identity, HMAC
  symmetric caution); (4) independent review; (5) sandbox-rail pilot;
  (6) operational/legal readiness; (7) restricted live pilot.

  v0.3.1 responds: signed anchors from a registered anchor service only
  (unsigned/self anchors refused, audit_log hands back no anchor),
  `execution_service.py` reference, provider registry binding and
  immutable provider transaction id, `sandbox_pilot.py` simulated-provider
  harness with PILOT_REPORT.md, RUNBOOKS.md and REGULATORY.md drafts.
  Independent review (4) and restricted live pilot (7) remain external
  gates. The ChatGPT loop continues at the author's direction toward
  complete live capability; no A100 rating is claimed yet.

## ChatGPT pass 5 — provisional 90/100 (A-)

Reviewed commit `0c1e3885`. Provisional rating 90/100, A-, up from
88/100 in pass 4. Three code findings, closed in v0.3.2-v0.3.4:
(1) core `reconcile()` could return clean without an anchor when
called directly — now fails closed on every path, with direct-core
tests; (2) anchor service lacked durable append-only anchor history
and monotonic rollback enforcement — added, with asymmetric signing
default; (3) execution idempotency was not crash-safe — durable
pre-submission reservation, persisted event nonces, `issued_at`
freshness, recovery by idempotency key, crash-boundary tests.
The loop continues toward a complete live-capability rating; 90/100
is ChatGPT's provisional engineering assessment, not a certification,
and no A100/live rating is claimed.

## ChatGPT pass 6 — 92/100 (A-, strong reference)

Reviewed published v0.3.4, commit `5545783c`. Rating 92/100, A-,
strong reference, up from provisional 90/100. Three findings, closed
in local v0.3.5: (1) anchor history append lacked a cross-process lock
across the complete read/check/write, sequence validation, and a
separately retained latest checkpoint, so prefix rollback / tail
deletion was not detected; (2) execution reservation claiming was not
an atomic compare-and-set inside the file lock under concurrent
callers, termination, restart, and provider uncertainty; (3) the
release manifest and reproduce path did not enforce an exact
commit/manifest match with signature verification. The loop continues
toward complete live capability; 92/100 is ChatGPT's engineering
assessment, not a certification.

## Gemini passes 1-2 — 82/100, then 88/100

First pass: 82/100, strong architecture, not yet A-. Gemini had not
read the diff and noted a simulated pilot cannot price real-rail
ambiguity. Breaks named: approval fatigue / payload drift (canonical
UI digests), confirmation vs rail finality (chargebacks, ACH returns,
reorgs, partial settlement), split-brain orphan reservations
(TTL/reaper, retry storms, clock skew), budget fragmentation across
sub-agents/currencies/FX and MCP schema poisoning, purpose-lock
legitimate edits and tolerances. It would adopt out-of-band execution,
Decimal money, pre-success idempotency with TTL, immutable purpose,
anchored audit, and named breaks. Evidence asked: SBOM/lockfiles/
static analysis, key ceremony/HSM, chaos failure injection,
human-gate quorum tests, shadow pilot.

Local v0.3.5 folds in the code-addressable items: reservation
TTL/reaper with slow-rail pin, canonical approval digest rendering,
finality states (provisional/final/returned) bound into confirmations,
clock-skew tolerance, quorum distinct-approver rule, MCP schema
strictness, SBOM generation, and the 10-case adversarial matrix as
tests (`test_adversarial_matrix.py`).

Second pass, with the local fixes described: 88/100, strong
pre-pilot, below ChatGPT's 92 until external eyes and a real rail.
That boundary stands: independent review, real sandbox-rail/shadow
pilot, HSM/KMS custody, and restricted live pilot remain external
gates. Budget fragmentation across currencies/FX and purpose-lock
edit tolerances remain design questions for the final version, not
claimed solved here.

## Gemini passes 3-4 and ChatGPT passes 7-8 — 96/100 and 97/100 provisional

Gemini pass 3 rated the then-local v0.3.6 state 92/100 (A-,
reviewer-ready release candidate). Gemini pass 4 closed at 96/100
provisional (A, release-ready reference kit pending external
reality). ChatGPT pass 7 reported 96/100 provisional, and pass 8
closed at 97/100 provisional (A, advanced qualification), based on
the reported v0.3.6 state rather than direct inspection of the
private build. Both reviewers said the private-verification ceiling
was essentially reached and the last points are external:
independent audit, human reviewers downloading and reproducing the
kit themselves, human red team, and a capped real-rail pilot.

Version 0.3.6 was published December 19, 2026 at the author's
direction so human reviewers can download, reproduce, and use it
themselves. No A100 is claimed, and neither rating is independent
human assurance or a certification.
