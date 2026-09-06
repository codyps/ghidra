# Maintained access analysis — 2026-09-05

## Implemented path

1. **Reporting first.** Public `Access.audit()` separates rooted/unreached coverage,
   pointer precision, and mapper precision. Opaque runtime placeholders no longer
   look like proved affine relationships in audit summaries. Persisted candidates
   are canonicalized; old access-property encodings remain readable. Unvisited
   instructions retain literal logical pointers without an invented bank.
2. **Bounded context-sensitive return summaries.** Forward abstract execution
   separates roots and call sites, joins overflow contexts conservatively, caches
   exit states, and replays only summaries matching a concrete return continuation.
   Shared instructions still expose unions where different callers legitimately
   supply different values. Mapper state remains joined per instruction.
3. **Joint flow/value refinement.** Computed jump targets feed mapper traversal;
   bank-write refinement and target discovery iterate up to eight rounds. Recovered
   targets are non-primary computed-flow references. An ownership property map
   permits reruns without deleting user-owned references.
4. **Scoped memory forwarding.** Constant byte cells support mixed-width accesses,
   partial overwrites and reassembly. A stable but ambiguous RAM selection can
   forward a local store to a subsequent load. Every candidate byte must be RAM;
   arbitrary symbolic banks might select ROM and cannot justify that forwarding.
   I/O writes and control transfers end the scope. Other windows, concrete memory,
   and distinct live-in pointers remain potentially aliasing. Unknown stores
   invalidate may-alias facts; ordinary stores do not replace immutable ROM bytes.
5. **Control-flow and failure diagnostics.** Persisted frontiers identify unknown
   computed targets, returns, and bank-qualified branch/fallthrough destinations.
   Reports expose context merges, summary counts, refinement rounds, truncation
   and unexpected p-code fallbacks. Corpus tests reject unexpected fallback
   exceptions rather than silently accepting an unknown result.

The interpreter now admits wrapped default-memory accesses through its Z80-specific
range check. The memory resolver still qualifies each byte independently. This
fixes direct-memory p-code COPY reads at FFFF without changing generic Ghidra range
semantics for other processors.

## Maintained audit interface

- Production API: `TiBankedMemoryAccessInfo.Access.audit()`.
- Program properties: `TI Analysis Flow Frontiers`, `TI Analysis Refinement Rounds`,
  `TI Abstract Execution Diagnostics`. `TI Owned Computed Flows` is the internal
  reference-ownership ledger.
- Corpus JSON: `auditSchemaVersion: 1`, per-access `audit`, independent `auditCounts`,
  `flowFrontiers`, `executionDiagnostics`, `refinementRounds`, and default-on
  `instructionsDetail`. The original access records and denominators remain.
- `auditScriptTest` exercises synthetic fixtures without copyrighted ROMs.
- `auditRomAccesses` reads generated reports and hash-matched ROMs, validates audit
  counts, classifies FF-run candidates and unvisited functions, and emits
  `build/access-audit.json`. It is separate from import so an audit can be repeated
  cheaply. Node.js is required for these explicit audit tasks, not normal Java tests.

See [README.md](README.md#maintained-access-audit) for commands. The classifier
never suppresses instructions or treats padding candidates as proven non-code.

## Safety checks exercised

- Caller-specific helper returns, shared call targets and existing nested-call,
  saved-bank and conditional-return regressions.
- Computed-jump reachability, published references, rerun idempotence and retention
  of user-defined flow references.
- Byte/word reloads, partial writes, wrapped words, unknown-store invalidation,
  physical RAM aliases, dynamic-bank non-alias assumptions and immutable ROM stores.
- Successful local forwarding across a finite ambiguous RAM selection; rejection
  across I/O, branches, other possibly aliased windows, or a possibly-ROM selection.
- Independent audit dimensions, opaque versus relative values, canonical candidates,
  preserved unvisited literal pointers, malformed audit counts and ROM hash mismatch.

Two validation findings were fixed rather than allowlisted: generic range checking
rejected the wrapped COPY, and comparing an unknown memory key to an affine key
could throw inside alias checking. Another run found that retrying an already-known
disassembly conflict overwrote its bookmark wording; existing bad-instruction
targets are now left intact instead of repeatedly disassembled.

## Deliberate limits

This is not full symbolic execution or runtime emulation. Caller-sensitive pointer
states do not make instruction-joined mapper states caller-sensitive. A matching
return cannot be assumed after an unproved stack overwrite. General versioned
symbolic-memory forwarding across calls, loops or bank changes is not enabled.
Function-local assumptions are not used to manufacture rooted reachability.

More finite destinations can be a real precision improvement over an opaque symbol,
not a regression in bank correctness. Conversely, fewer symbolic accesses in
padding-like code do not demonstrate useful executable-code coverage. Final
comparisons must keep coverage, concrete/finite values, symbolic relationships,
runtime placeholders and code-likelihood separate.

## Validated corpus results

The 41 hash-matched ROMs produced 158,773 instructions, 5,797 functions and
109,267 access records. The 24 existing disassembly errors matched the exact
reviewed baseline; no new errors, unexpected p-code fallbacks or execution
truncations were reported. Thirty images needed one refinement round; eleven
needed two. The summed per-image analysis time was 285.153 seconds versus
304.564 seconds in the diagnostic baseline. These are single-run timings, not a
repeatable performance benchmark; timings varied substantially between runs.

| Access result | Baseline | Updated |
| --- | ---: | ---: |
| UNIQUE | 5,323 | 5,619 |
| AMBIGUOUS | 152 | 464 |
| RELATIONAL | 19,351 | 18,743 |
| UNKNOWN / UNREACHED | 84,441 | 84,441 |

The per-access comparison, not just the totals, shows:

- 308 formerly relational accesses became unique: 53 ordinary memory, 94 stack,
  and 161 control-stack records.
- 300 formerly relational accesses became finite alternatives: 90 ordinary
  memory, 120 stack, and 90 control-stack records.
- 12 previously unique ordinary-memory accesses now retain multiple concrete
  pointers. This corrects over-specific results at shared code.
- 4,762 unvisited accesses retain a literal logical pointer while remaining
  explicitly UNREACHED with their bank unevaluated.
- Opaque runtime-pointer records fell from 3,916 to 3,764. The 88 finite bank
  ambiguities and 4,581 primary symbolic-mapper records did not change.

For example, in `ti81v18k.bin` (SHA-256
`50b5a72aaccae5f56fc5c46542b4a2fddc4ca6b4aefb2c770f7c05da617811d4`),
`2DB8 LD (HL),A` now resolves to E315 instead of an opaque runtime HL. At
`3B00 LD A,(HL)`, the previous E31C-only result becomes E31C/E326: the normal
path sets HL at 3AFD, while another path sets E326 at 3ADE and jumps from 3AE1
directly into 3B00. Selecting one value globally would be incorrect.

There is **no corpus-wide rooted-coverage gain** in this pass. The new computed
flow capability is exercised by focused tests, but the real-ROM frontiers still
include 31 unknown computed targets, 738 unknown return-address sites, and three
unknown fallthrough mappings (counts include ROM versions). The 63,633 long-FF
padding candidates and 20,808 other unreached records remain distinct in the audit.
The next substantive focus is proving targets/return-stack non-alias conditions at
these frontiers and separating mapper contexts—not adding speculative roots or
forwarding through possibly-ROM banks.

### Validation runs and artifacts

- Full corpus and ROM-loader corpus tests passed against `build/uncertainty-audit`.
  Reports are in `build/access-analysis-validated/<sha256>.json`.
- A subsequent focused run covers the final partial-program adjustment: omitted
  backing blocks do not erase a model's hardware-fixed RAM writability. Normal ROM
  imports create those RAM blocks. This adjustment repaired two synthetic tests;
  it did not relax the ROM-only or mixed-word forwarding guards.
- Validation comprises 16 model tests, five audit API tests, 83 analyzer tests,
  five loader tests, two corpus tests, and the Node audit fixture test. Corpus and
  final focused verification were separate invocations.
- `build/access-audit.json` is the maintained, regenerated aggregate. The baseline
  review is preserved in `UNCERTAINTY_REVIEW.md`; it is not the updated result.

All changes remain local and uncommitted. No extension was installed or published.
