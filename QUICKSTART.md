# Quickstart — five minutes to your first authorize / check / audit

Agent Controls Kit is reference controls for AI agents that move money:
budget, per-transaction cap, expiry, purpose lock, signed human
approval, kill switch, duplicate refusal, and a hash-chained audit log.
It moves no money. It decides whether a proposed spend is allowed and
records the decision so the record can be checked later.

## 1. Get it

```bash
git clone https://github.com/Sovereign0011/agent-controls-kit
cd agent-controls-kit
```

Python 3.10 or newer. The core is dependency-free.

## 2. Run the first example (no install needed)

```bash
python3 examples/01_first_authorize.py
```

You will see a spend checked, authorized, a duplicate refused, and the
audit chain verified. Authorization is not execution: `spent` stays 0
until a signed provider confirmation settles the proposal.

## 3. Signed approval above a threshold

```bash
python3 examples/02_signed_approval.py
```

Above the human-approval threshold, a boolean never counts. Only a
signed record bound to the exact payee, amount, agent, and request id
does, and it can be used once.

## 4. Install the package + MCP server

```bash
pip install ./mcp
agent-controls-kit        # MCP server over stdio; Ctrl-C to stop
```

Or run it the uvx way from the local package (verified; PyPI
publication is still pending, so use the local path today):

```bash
uvx --from ./mcp agent-controls-kit
```

Talk to it like an MCP client does:

```bash
python3 examples/03_mcp_stdio.py
```

Tools: `check_spend`, `authorize`, `reconcile`, `audit_log`. There is
no execution tool on the agent surface — an agent can propose, check,
audit, and reconcile-read, but it can never certify its own outcome.
Operator configuration is by environment variable (see
`mcp/src/agent_controls_kit/server.py` header); the agent calling the
tools never sets its own limits.

Optional vetted Ed25519 backend (recommended for production; the
built-in pure-Python implementation is a labeled fallback):

```bash
pip install "./mcp[crypto]"
AGENT_CONTROLS_ED25519_BACKEND=vetted agent-controls-kit
```

## 5. Run the tests

```bash
python3 test_agent_controls.py     # core + adversarial + crash boundaries
python3 mcp/test_mcp_server.py     # MCP surface
python3 sandbox_pilot.py           # simulated-provider pilot
python3 deployment_check.py        # three-process reference deployment
python3 reproduce.py               # auditor one-command reproduction
```

## License, plainly

The open core in this repository is Apache License 2.0: use it, copy
it, modify it, sell it, keep the copyright notice. The full pipeline
behind it — reconciliation discipline, evidence records, operating
paperwork, support — is licensed commercially. See LICENSING.md and
SUPPORT.md.

## Honest gates

This is a reference design with AI collaboration review, not
independent human assurance. It is not production-ready for real money
until an independent security review and a real sandbox-rail pilot are
done. The status, scope, and evidence are in INDEPENDENT_REVIEW.md,
REVIEWS.md, PILOT_EVIDENCE_LOG.md, and DEPLOYMENT_EVIDENCE.md. Do not
authorize real money on the strength of this repository alone.
