# Release notes — v0.3.4 (draft for GitHub release)

Dec 19, 2026. Author: Johnathon Lewis Vasquez-Berg. Apache License 2.0
open core; commercial pipeline licensing in LICENSING.md / SUPPORT.md.

Reference controls for AI agents that move money: budget, cap, expiry,
purpose lock, signed human/collective approval, kill switch, duplicate
refusal, toll accounting, hash-chained audit, signed-anchor
reconciliation, separated execution authority, MCP server. Moves no
money; decides and records.

## What's in this release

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

AI collaboration review (Dec 2026): ChatGPT read published commits and
source across five passes, provisional rating 90/100 (A-) at pass 5;
Claude reviewed authors' descriptions in passes 1-3 (fetch
rate-limited), then the README/file list in its fourth and final pass,
thread closed at four. Neither is independent human assurance.
Pass-by-pass verdicts: REVIEWS.md.

## Honest gates — not production-ready for real money

Independent human security review, a real sandbox-rail pilot reported
by non-authors over weeks, HSM/KMS key custody, and a restricted live
pilot remain external gates. The review-ready package is complete and
pinned (INDEPENDENT_REVIEW.md); engaging the reviewer is the remaining
step. Do not authorize real money on the strength of this release
alone.
