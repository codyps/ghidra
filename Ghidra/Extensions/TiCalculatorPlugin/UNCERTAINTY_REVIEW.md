# ROM analysis uncertainty review — 2026-09-05

> The sections below preserve the pre-implementation baseline. The maintained
> implementation and its follow-up validation are documented in
> [ACCESS_ANALYSIS_VALIDATION.md](ACCESS_ANALYSIS_VALIDATION.md). Do not interpret
> this baseline's counts as results from the newer analyzer.

## Summary

The largest remaining issue is **analysis coverage**, not failure to evaluate another
form of bank-switch instruction. All 84,441 `UNKNOWN` access records are
`UNREACHED`. Of these, 63,633 are `FF` instructions within contiguous ROM `FF`
runs of at least 16 bytes: strong padding candidates decoded as `RST 38h`.
The remaining 20,808 deserve control-flow and code/data investigation.

The visited-code results contain 152 finite ambiguities and 19,351 symbolic
relationships. Neither category is automatically a defect: shared routines can
have multiple legitimate inputs, and a frame-relative stack address is often the
right answer. Conversely, naming an unknown register `$runtime@site.REG` does not
prove anything about its value. Current headline resolution counts conflate these
different confidence levels.

Recommended substantive next implementation: a bounded, joint control-flow,
pointer, mapper, and return-summary worklist, starting with computed jumps and
banked call wrappers. Add better uncertainty provenance/coverage metrics first so
we can measure the improvement honestly. Do not seed every function with reset
banks or discard alternatives simply to reduce the unknown count.

## Evidence and validation

- Reanalyzed all 41 local ROM images, matched by complete SHA-256, with the normal
  full-analysis test plus optional instruction diagnostics.
- 158,773 instructions; 5,797 functions; 109,267 memory-access records, including
  implicit stack/control-stack operations and separate p-code read/write records.
- Full corpus integration test passed. The 24 existing error bookmarks match the
  previous baseline; none added. No safety-limit warning appeared in this run.
- Compared every access record against `build/review-baseline-check`: identical
  after normalizing set/list ordering. Instruction/function/coverage counts and
  error details also match. Some candidate arrays have nondeterministic ordering.
- Raw diagnostic reports: `build/uncertainty-audit/<sha256>.json`. These include
  instruction bytes/text, flow information, containing function, and access mapper
  state. The directory is a local build artifact, not checked-in ROM material.
- This review added optional test diagnostics and a read-only classifier, not
  production analyzer behavior. Other worktree changes predate this review.

Counts are per access site per ROM version, not dynamic executions or unique OS
algorithms. The audit covers disassembled instructions, **not all executable code
in every ROM page**. Passing regression gates does not prove all flows are correct.

| Result | Records | Interpretation |
| --- | ---: | --- |
| UNIQUE | 5,323 | One concrete destination per byte |
| AMBIGUOUS / MULTIPLE_MAPPINGS | 88 | Finite bank alternatives, TI-82/TI-83 |
| AMBIGUOUS / MULTIPLE_POINTERS | 64 | Finite pointer alternatives, TI-81 |
| RELATIONAL / SYMBOLIC_MAPPER | 4,581 | Includes an unknown/symbolic bank |
| RELATIONAL / SYMBOLIC_POINTER | 14,770 | Symbolic pointer or frame relationship |
| UNKNOWN / UNREACHED | 84,441 | Listing access never visited by mapper traversal |

## 1. Unvisited disassembly and padding

| Model family | Unreached | In long FF runs | Relational | Ambiguous |
| --- | ---: | ---: | ---: | ---: |
| TI-81 | 0 | 0 | 11,003 | 64 |
| TI-82 | 3,621 | 1,537 | 652 | 16 |
| TI-83 | 5,640 | 0 | 1,632 | 72 |
| TI-85 | 3,619 | 75 | 1,696 | 0 |
| TI-86 | 1,577 | 244 | 767 | 0 |
| TI-83 Plus | 36,033 | 29,683 | 2,733 | 0 |
| TI-83 Plus SE | 584 | 3 | 258 | 0 |
| TI-84 Plus | 16,712 | 16,046 | 323 | 0 |
| TI-84 Plus SE | 16,655 | 16,045 | 287 | 0 |

The 63,633 long-run records are 75.4% of all unknowns. For example,
`ti83psev116.bin:ram:40fa` lies in an 8,192-byte FF run; `ram:7960` and
`ram:7c42` lie in an 8,159-byte run. These are not credible evidence of tens of
thousands of independent mapper failures. But `FF` is a valid instruction: run
length alone must not override explicit flow evidence or declare code unreachable.

Of the remaining records, 4 are short/isolated FF instructions in TI-86 images;
20,804 are non-FF. Using current Ghidra function membership, the latter divide into:

- 18,750 in functions with no visited access records;
- 1,978 outside a recognized function;
- 76 in functions with both visited and unvisited accesses.

This is a function-membership classification, not a proof that every byte in such
a function is unreachable or that every non-FF instruction is genuine code.

### Mechanisms that lose coverage

`TiBankSwitchAnalyzer.discoverMapperStates` starts from reset and maskable IRQ
entry, then follows listing flows/fallthrough. `mapTarget` returns no targets for
a switchable window whose pages are unknown. This is soundly conservative but
terminates exploration until more mapping evidence is available.

`TiPcodeAbstractInterpreter.propagateSuccessors` uses existing flow references or
`getFlows()` for jumps. It uses computed PC values for returns, but does not use
them to discover `BRANCHIND` targets. Its `propagate` also requires the target to
be in the mapper's existing reachable set. Finally, the analyzer reruns mapper
discovery after bank-write refinement only once; it is not a joint flow/value
fixed point. These dependencies can prevent one analysis from supplying the
evidence another needs.

A concrete unvisited wrapper in the TI-83 Plus image with SHA-256
`13c609db30c4029f68cd3eb0315a491a493e2ca25a37e930291c3af449531f3c`:

```text
0787 IN A,(06)
0789 PUSH AF
078a LD A,(8599)
078d CALL 0638
0790 CALL 07a9
0793 POP AF
0794 CALL 0638
0797 RET
07a9 JP (HL)
```

The wrapper has the save/select/indirect-call/restore shape that requires a
matched return continuation and caller mapper snapshot. Its access records are
currently UNREACHED. This is a concrete target for improvement, not proof that
this one missing edge accounts for all nearby unvisited code.

**Improvements:** report stopped traversal edges with cause and source state;
feed bounded computed targets back into mapper traversal/disassembly; model
tail calls and return continuations; iterate affected states to convergence.
Separately analyze confidently identified unvisited functions with symbolic
entry state to obtain conditional facts, while keeping them explicitly unproven
reachable. Even `LD (constant),A` currently loses its syntactic pointer information
in the blanket UNREACHED record.

## 2. Finite bank ambiguity — 88 records

All occur in TI-82/TI-83: 56 ordinary memory, 20 control-stack, 12 stack records.
They are real alternative physical destinations under the current abstract state,
not duplicate overlay names for one physical location. Across all ambiguities,
candidate counts range from 2 to 18 per byte.

Example: `ti83v104.bin:00d9 OUT (04),A` follows `LD A,36`. At `00db
RES 2,(IY+18)`, the logical pointer is known (`857F`) but there are 18 candidate
pages: ROM 00–0F and RAM 00–01. The same applies at `00df` (`857D`). A known
mode write is insufficient to reconstruct other unknown mapper latches.
IRQ entry deliberately admits the mapping of interrupted code; later merges and
unproved call effects can preserve or broaden that uncertainty.

**Improvements:** distinguish reset, interrupt and caller contexts; retain
correlated latch tuples and per-port entry/save snapshots across calls; attach
the first widening/havoc/unknown-input site to each result. Then use branch
conditions to eliminate infeasible tuples when provable. Do not assume that IRQ
entry resets mapping, or that an OS flag pointer guarantees RAM is selected.
Writes to a mapped ROM page must not simply be filtered out as impossible.

Not all 88 are proven avoidable: this review establishes the class and a concrete
latch dependency, not feasibility of every candidate under every interrupt path.

## 3. Finite pointer ambiguity — 64 records

All are ordinary memory accesses in TI-81 ROMs. A representative shared-tail case
in `ti81v18k.bin`:

```text
0980 LD HL,E315
0983 JR 0988
0985 LD HL,E31F
0988 LD (HL),A
0989 CALL 3F2E
098c LD (HL),81
...
0995 DEC (HL)
```

At `098c` and `0995`, both E315 and E31F are reported. Two entry paths explicitly
provide different pointers. Ghidra assigns the shared tail to function 0985, but
function membership does not remove the incoming path from 0980.

**Improvement:** caller/entry-parameterized summaries and bounded disjunctive
contexts can make the answer unique *per context*, while preserving the two-value
union at the shared instruction. Predicate correlation may prune other cases,
but choosing one global address here would make the answer less correct. Tests
must cover tail entry across Ghidra function boundaries.

## 4. Symbolic bank and pointer relationships — 19,351 records

Primary reasons conceal overlapping uncertainty: 952 records have both `bank[...]`
and `memory[...]` expressions. Report pointer precision and mapper precision as
independent dimensions.

- 4,581 have primary SYMBOLIC_MAPPER (3,894 memory, 406 stack, 281 control-stack).
  Unknown interrupted/caller mappings and runtime port selectors belong here.
- 14,770 have primary SYMBOLIC_POINTER (1,718 memory, 3,914 stack, 9,138
  control-stack). Absolute stack addresses often depend on a caller's SP.
- Non-exclusive expression tags: 13,922 mention SP, 975 HL, 315 DE, 309 IY,
  195 IX, 6 BC. Counts can overlap; they do not sum to the primary reasons.
- 8,732 records mention function-relative expressions; 3,916 mention a
  `$runtime` expression. These too are non-exclusive.

`analyzeMemoryAccesses` creates `$runtime@site.REG` when both its resolver and
forward interpreter lack a complete pointer. This is useful provenance, but can
turn an otherwise unknown pointer into a RELATIONAL record without recovering its
value. Therefore “no unknowns in visited code” is **not** a completeness claim.

**Improvements:** distinguish proven affine frame/entry relationships, finite
values plus unknown alternatives, and opaque runtime placeholders. Represent
stack-frame objects and matched control-stack tokens rather than trying to make
all SPs absolute. Preserve pointer and mapper context together; a pointer known
under one bank path cannot safely be combined with an unrelated path's bank.

For memory-loaded pointers/selectors, the current ban on forwarding through a
symbolic bank is intentionally conservative. Reintroducing it safely needs
versioned symbolic bank identities, byte-level memory cells, may-alias invalidation
and proved bank equality—not string equality of provenance descriptions. Runtime
RAM, user programs, keyboard/input-dependent indices and unresolved indirect
targets may remain intrinsically nonconstant. Their relationship or bounded set
is the desired result, not an invented constant.

## Ranked implementation options

| Order | Work | Expected benefit / limitation |
| --- | --- | --- |
| 1 | Orthogonal coverage/pointer/bank confidence, padding candidates, first-loss provenance and stable report ordering | Makes the denominator honest; exposes why each fact was lost. Does not itself resolve code. |
| 2 | Joint mapper/value/control-flow worklist; computed-target and matched banked-call return summaries | Best substantive coverage opportunity among the 20,808 non-padding-candidate unknowns. Recoverable subset must be measured, not assumed. |
| 3 | Conditional local analysis of unvisited functions | Recovers fixed pointers/frame relationships without claiming reachability or reset mapping. Keep separate from rooted results. |
| 4 | Bounded reset/IRQ/caller contexts with correlated latches and save snapshots | Targets the 88 bank ambiguities and part of the 4,581 symbolic-bank records; some IRQ uncertainty is genuine. |
| 5 | Parameterized shared-tail and frame summaries, selective predicate splitting | Makes TI-81 pointer alternatives and stack relationships precise per context, not necessarily globally unique. |
| 6 | Versioned symbolic-memory identities and selective byte-value forwarding | Helps memory-derived pointers/bank selectors; highest aliasing/soundness risk. |

Use changed-state worklists and cached summaries rather than repeatedly scanning
the whole listing. Do not start by increasing the 32-atom, nesting, or execution
budgets: this run gives no safety-limit evidence that blanket larger budgets are
the main remedy. Add explicit counters for every widening and summary fallback.
Targeted execution traces or solver checks can validate suspected paths, but a
trace's observed bank is not proof that other banks are impossible.

### Validation required for the next implementation

1. Small tests for indirect call/JP/RET continuations, return-address stack edits,
   bank save/restore, recursion and context overflow with conservative fallback.
2. Reset/IRQ joins where each context is unique but the global union is not; test
   correlated pointer/bank tuples and a genuine runtime two-destination case.
3. Cross-function shared tails; stable frame offsets without an absolute SP.
4. Real FF instructions adjacent to filler: reporting must not suppress explicit
   reachable code. Unvisited-function analysis must not imply rooted reachability.
5. If memory forwarding changes: overlapping byte stores, bank changes, aliases,
   unknown stores, partial words, and wraparound at FFFF.
6. Repeat all 41 images; compare normalized per-access sets, flow coverage,
   first-loss classes, instruction/function changes, errors and runtime. A smaller
   unknown count alone is not sufficient validation.

## Reproduction

From the repository root, run the full corpus test with Java 25 and
`TI_Z80_FULL_ANALYSIS=/Users/cody/Downloads/ti-z80-roms`,
`TI_Z80_AUDIT_INSTRUCTIONS=1`, and an absolute `TI_Z80_ANALYSIS_REPORT_DIR`.
The test selector is `:TiCalculatorPlugin:integrationTest --tests
'*TiCalculatorFullRomAnalysisTest'`. Set `TI_Z80_ANALYSIS_BASELINE_DIR` to the
previous report directory to enable its regression checks.

```sh
node Ghidra/Extensions/TiCalculatorPlugin/scripts/classify_rom_uncertainty.mjs \
  Ghidra/Extensions/TiCalculatorPlugin/build/uncertainty-audit \
  /Users/cody/Downloads/ti-z80-roms \
  Ghidra/Extensions/TiCalculatorPlugin/src/main/java/com/codyps/ghidra/ticalc/TiCalculatorModel.java
```

The classifier reads ROM bytes only to match hashes and identify physical FF runs;
it does not execute or alter ROMs or Ghidra programs. Its 16-byte threshold is a
triage heuristic, not an instruction-validity rule.
