# Release notes — v0.3.6 (published December 19, 2026)

Dec 19, 2026. Author: Johnathon Lewis Vasquez-Berg. Apache License 2.0
open core; commercial pipeline licensing in LICENSING.md / SUPPORT.md.
Built on published v0.3.4 commit `5545783c` and published at the
author's direction so human reviewers can download, reproduce, and
use it themselves.

Reference controls for AI agents that move money: budget, cap, expiry,
purpose lock, signed human/collective approval, kill switch, duplicate
refusal, toll accounting, hash-chained audit, signed-anchor
reconciliation, separated execution authority, MCP server. Moves no
money; decides and records.

## What's new in v0.3.5

- **Anchor integrity.** Cross-process lock across read/check/append,
  sequence validation, separately retained signed latest checkpoint;
  tail deletion / prefix rollback detected, append onto truncated
  history refused.
- **Atomic execution claiming.** Compare-and-set claim with lease
  inside the durable lock; one concurrent caller touches the provider;
  terminated claims recover after lease expiry with the same provider
  idempotency key; provider uncertainty is marked, never assumed.
- **Reservation TTL/reaper, canonical approval digest, rail finality
  (provisional/final/returned), clock-skew tolerance, quorum
  distinct-approver rule, MCP schema strictness, SBOM generation,
  manifest exact-commit/signature enforcement, and Gemini's 10-case
  adversarial matrix as tests.**

## What's in this release (v0.3.4 base)

- **Fail-closed reconciliation (v0.3.2).** Core `reconcile()` can never
  return clean without a signed anchor from a registered, separately
  controlled anchor source — direct core calls included.
- **Durable anchoring (v0.3.3).** Append-only, hash-chained anchor
  history with monotonic count enforcement; rollback and fork refused;
  asymmetric Ed25519 signing by default.
- **Crash-safe execution (v0.3.4).** Durable pre-submission
  reservations, recovery by provider idempotency key, journaled
  provider events with persisted nonces, `issued_at` freshness.
- **Vetted Ed25519 path.** Optional PyNaCl/cryptography backend
  (`pip install "./mcp[crypto]"`), pure-Python fallback clearly
  labeled, strict canonical checks before either backend.
- **Evidence.** Seeded fuzz/property tests; 30 simulated pilot days,
  150 proposals, zero unexplained breaks (PILOT_EVIDENCE_LOG.md);
  three-process deployment evidence with inspected credential
  isolation (DEPLOYMENT_EVIDENCE.md); release manifest with sha256
  pinning and one-command reproduction (`python3 reproduce.py`).
- **Public usability.** QUICKSTART.md, runnable examples, package
  install from `./mcp`, licensing and support paths published.

## Review history, precisely

AI collaboration review (Dec 2026): ChatGPT closed pass 8 at 97/100
provisional (A, advanced qualification), based on the reported
v0.3.6 state; Gemini closed pass 4 at 96/100 provisional (A,
release-ready reference kit pending external reality); Claude
reviewed authors' descriptions in passes 1-3 (fetch rate-limited),
then the README/file list in its fourth and final pass, thread closed
at four. Both ChatGPT and Gemini said the last points are external.
No A100 is claimed, and no AI review is independent human assurance.
REVIEWS.md.

## Honest gates — not production-ready for real money

Independent human security review, a real sandbox-rail pilot reported
by non-authors over weeks, HSM/KMS key custody, and a restricted live
pilot remain external gates. The review-ready package is complete and
pinned (INDEPENDENT_REVIEW.md); engaging the reviewer is the remaining
step. Do not authorize real money on the strength of this release
alone.

## What's new in v0.3.6

Clean-room reviewer onboarding dry-run; signer-custody compromise
drill (facade cannot read seeds/forge quorum; revocation + rotation);
human-gate red-team harness (lookalikes, decimal shifts, injected
summaries; 100% harness catch rate); sub-agent shared budget pool
with FX/multi-asset caps (no fragmentation); fee/tax purpose
tolerance (itemized delta only); Ed25519 signed release attestation;
replayable incident bundle with anchor export; endurance checks
(restarts, interrupted writes, concurrency, clock, storage failure).
Gemini pass 3: 92/100 A- reviewer-ready RC; pass 4: 96/100
provisional. ChatGPT pass 7: 96/100 provisional; pass 8: 97/100
provisional, based on the reported state. No A100 claimed. Published
December 19, 2026 at the author's direction for human download,
reproduction, and use.
