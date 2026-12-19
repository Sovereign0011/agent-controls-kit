# Regulatory mapping — draft for attorney review

**Draft only. This is not legal advice and not a compliance claim.**
Prepared Dec 19, 2026 so a qualified attorney can review the control
shape against the rules that would apply to a real deployment. Nothing
here asserts that any deployment is licensed, exempt, or compliant.

## What this kit is, factually

- A dependency-free reference implementation of spend controls for AI
  agents: budget, cap, expiry, purpose lock, signed human/collective
  approvals, kill switch, idempotency, hash-chained audit, signed-anchor
  reconciliation, and an execution-service reference that submits only
  authorized proposals and advances state only on authenticated provider
  events.
- It moves no money, holds no customer funds, and connects to no rail.
  The sandbox pilot (`sandbox_pilot.py`, PILOT_REPORT.md) uses a
  simulated provider.

## Questions an attorney review must answer before live use

1. **Money transmission.** If a deployment submits payments for others,
   does the operator become a money transmitter under federal law
   (FinCEN MSB registration) or state licensing regimes (including
   Texas Finance Code money-services rules), or does a bank/partner-bank
   or licensed-provider structure carry that obligation? Agent-initiated
   payments on a principal's own account vs. third-party funds change
   the analysis.
2. **Rail rules.** Nacha rules for ACH origination (originator/ODFI
   obligations, authorization, returns, error resolution), card-network
   rules, and wire/FedNow operating rules each impose duties the control
   shape must evidence: who authorized, exact payee/amount, duplicate
   prevention, return handling.
3. **Consumer protection.** Regulation E error-resolution duties if
   consumer accounts are involved; who bears loss when an agent acts
   within or outside its authorization; disclosure of agent authority.
4. **Recordkeeping / BSA-AML.** If the operator is a financial
   institution or MSB: CIP/KYC, transaction monitoring, SAR obligations,
   record retention. The hash-chained audit and signed anchors are
   evidence mechanisms, not a compliance program.
5. **Agency and liability.** The human account holder's responsibility
   for agent actions (banks are drawing this line now), approver
   authority, and how signed approvals document that authority.
6. **Licensing of the kit itself.** Apache 2.0 open core; commercial
   licensing of the fuller pipeline is a contract matter (see the
   licensing terms offered by the author), separate from regulatory
   licensing of any deployment.

## Control-to-duty mapping (for the review, not a conclusion)

| Control in this kit | Duty it is shaped to evidence |
|---|---|
| Signed approval bound to payee/amount/purpose/agent/request | Authorization provenance; who approved exactly what |
| Purpose lock, allowlist, cumulative/velocity caps | Mandate limits; splitting/fraud controls |
| Idempotency reserved at proposal; provider idempotency key | Duplicate-payment prevention |
| Execution-state separation; authenticated provider events | No self-certified settlement; return/unknown handling |
| Hash-chained audit + signed external anchor | Tamper-evident records; truncation detection |
| Reconciliation with named breaks, zero unexplained | Books-and-records accuracy; break escalation |
| Kill switch, key revocation, separation of duties | Incident containment; credential compromise response |

## Remaining external gates, stated plainly

Independent security review, a real sandbox-rail pilot with a licensed
provider, attorney review of this mapping, and only then a restricted
live pilot with capped budgets. None of those have happened yet, and
this draft does not claim otherwise.
