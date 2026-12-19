# Test coverage — honestly measured

Dec 19, 2026. Published because a reviewer said it plainly: 75 core
checks and 25 MCP checks passing twice shows **stability, not
coverage**. This file is the coverage number, with its method and its
limits stated.

## Result

- `agent_controls.py`: **581 of 629 executable lines executed by
  `test_agent_controls.py` — 92.4% line coverage.**
- The MCP package copy (`mcp/src/agent_controls_kit/agent_controls.py`)
  is byte-identical to the core file, so the same number describes it.
- `mcp/src/agent_controls_kit/server.py` is **not** included in that
  number. The MCP suite (25 checks) runs the server as a subprocess,
  and the tracing below only counts the parent process, so no server
  coverage percentage is claimed. The server is exercised end to end
  by `mcp/test_mcp_server.py`; how much of it that covers is unmeasured
  here, not assumed.

## Method

No third-party coverage tool is used (the `coverage` package is not
installed, and this kit is dependency-free). The number comes from the
Python standard library:

1. `trace.Trace(count=1, trace=0)` runs `test_agent_controls.py` as
   `__main__` in-process and counts executed lines.
2. Executable lines are the distinct line numbers in the compiled
   code objects of `agent_controls.py` (`co_lines()`, walked
   recursively). One-liners joined by semicolons count once, so this
   is line coverage, not statement or branch coverage.
3. Coverage = executed executable lines / executable lines.

Reproduce it with a short script along those lines; there is no
coverage configuration in this repository to tune the result.

## Limits of this number

- **Branch coverage is not measured.** A line executed once says
  nothing about the other side of its condition. Several uncovered
  lines below are the refusal branches of checks whose allow branch is
  covered, and the reverse also exists inside covered lines.
- **Child processes are not traced.** The cross-process test spawns
  worker processes that execute `agent_controls.py` lines the parent
  tracer never sees, so true line coverage is somewhat higher than
  92.4%. The undercount is not estimated; the measured number is the
  one published.
- **`preview()` (lines 478-489) shows as uncovered here** because the
  core suite does not call it directly; it is exercised through the
  MCP `check_spend` tool in the subprocess suite. That is a gap in
  the core suite, named rather than hidden.
- Passing twice, or any number of times, is a stability signal. It is
  not evidence of correctness, and it is not independent assurance
  (see INDEPENDENT_REVIEW.md).

## Uncovered executable lines in `agent_controls.py`

48 lines: 50, 128, 131-132, 161, 165, 169-170, 181, 187, 191,
225-228, 241-244, 270, 272, 275, 277-279, 284, 289, 293, 397, 432,
478-489, 541, 552, 561, 696, 727-728.

In plain terms, mostly: float-amount conversion (line 50 — the README
now teaches Decimal/string amounts; float input is tolerated by
`to_money` but untested), Ed25519 small-order and malformed-input
refusals (128, 131-132), approval scheme/fingerprint/amount encoding
and binding refusals (161-191), Ed25519 approval/confirmation
fingerprint construction on some paths (225-244), provider-confirmation
scheme and encoding refusals (270-293), approval key from environment
(397), a store key-rotation restore path (432), `preview()` in the
core suite (478-489, covered via MCP), unknown-state and
confirmation-binding refusals (541, 552, 561), and two reconciliation
breaks (account mismatch 696, statement-total completeness 727-728).

These are the first lines new tests should aim at. Fuzzing and
property-based testing remain open work, as the reviewers said.
