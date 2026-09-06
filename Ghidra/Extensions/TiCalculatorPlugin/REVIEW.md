# TI calculator ROM import and analysis review

Reviewed 2026-09-05 against commit `195a0adab9`.

## Remediation (2026-09-05 working tree)

The findings below describe the pre-fix revision. The working tree now addresses
them as follows; conservative unknown results are intentional, not claimed
concrete recoveries.

| Finding | Resolution |
| --- | --- |
| 1 | Byte-footprint overlap invalidation; unknown/may-alias stores discard stale facts; missing stack facts at joins remain unknown; only a single destination permits a strong update. Mixed-width loads may conservatively lose precision. |
| 2 | Canonical physical RAM backing with byte-mapped CPU views; physical page/byte keys in the interpreter, including TI-81 mirrors. |
| 3 | Merge conditional-call untaken state with the returned state. |
| 4 | Comments no longer authorize preservation; restore writes count as effects; summaries traverse return paths. Comments describe restore candidates rather than promise whole-function preservation. |
| 5 | Call-frame projection and actual IN save-site snapshots; unproved stack restoration remains symbolic. Software RSTs no longer receive independent register seeds. |
| 6 | Remap mapper and interpreter fetch edges; discover newly exposed overlay OUT effects before propagating their fallthrough. |
| 7 | Correlate bytes within a window; explicit overflow produces unknown rather than silently discarding candidates. |
| 8 | Remove symbolic display provenance as an authority for forwarding memory values. Symbolic-bank memory remains unknown until a versioned identity can be proved; this deliberately chooses soundness over speculative alias recovery. |
| 9 | Shared size predicates; raw length matches are non-preferred and require explicit selection. |
| 10 | Warn about opaque trailing bytes; record mapped/unmapped counts, model-selection explanation, format policy, and SHA-256. |
| 11 | Enumerate finite legacy latch domains to retain independently known windows; preserve symbolic flash latches and mixed concrete/symbolic modes. Unmodeled high-page writes invalidate retained knowledge. |
| 12 | Independent eligible-access denominator; explicit UNREACHED records; symbolic results excluded from concrete-resolution counts; per-ROM JSON; optional coverage-baseline comparison; hash-keyed exact diagnostic allowlist; test failures fail Gradle. |

Regression cases cover overlap/unknown stores, RAM aliasing, conditional calls
and returns, forged preservation comments, IN after a bank change, nested
restoration, self-bank-switch instruction fetch, correlated candidate overflow,
repeated dynamic register descriptions, import boundaries, and opaque trailers.

No ROM images were added to the repository. The diagnostic allowlist contains
only input hashes and Ghidra error descriptions. Known disassembly conflicts are
not silently removed. Decompiler rewriting, runtime RAM/flash emulation, and a
versioned symbolic-bank memory domain remain explicitly documented capabilities
outside this fix; the analyzer must not claim those semantics through comments.

Validation results are recorded after the original findings at the end of this file.

## Scope and evidence

This is a static correctness review of the loader, model selection, bank-switch
analyzer, abstract memory interpreter, and corpus tests. No implementation was
changed and no ROM analysis or test suite was rerun for this review. Examples
below are proposed regression cases derived from the source, not newly executed
ROM reproductions. Their frequency in the local ROM corpus remains to be measured.

P1 means the implementation can report an incorrect concrete result or omit a
possible execution. P2 means an import, precision, or validation limitation.
Source locations below refer to the reviewed revision.

## Findings

### 1. P1 — Overlapping and unknown stores leave stale memory facts

Source: `TiPcodeAbstractInterpreter.java:398–443`, `storeMemory` / `loadMemory`.

Memory stores update exact keys that include access size. They do not invalidate
overlapping differently sized cells. A store through an unknown pointer only
updates enumerated keys; when there are none, previously tracked memory remains
unchanged. A later load can therefore recover a constant that is no longer true.

Regression cases:

- Store word `4010h` at `C100h`, store byte `20h` at `C100h`, then reload the word.
  The result must be `4020h`, or conservatively unknown, not `4010h`.
- Store a known bank selector in RAM, write an unknown value through an unknown
  pointer that might alias it, then reload the selector. The old constant must
  not survive as the only possible value.

Use a byte-addressed memory domain with overlapping-store invalidation, explicit
may-alias handling, and sound weak updates. Unknown stores should invalidate
potentially affected mutable regions, while provably immutable ROM can remain
constant. Test both byte/word directions and accesses wrapping at `FFFFh`.

### 2. P1 — RAM identities are tied to windows, not physical storage

Sources: `TiCalculatorLoader.java:205–267`, `TiBankSwitchAnalyzer.java:1257–1317`.

The loader creates separate uninitialized RAM blocks for reset and overlay
windows. Abstract memory keys concatenate mapped Ghidra addresses, including the
window/overlay identity. The same physical RAM page mapped at two CPU addresses
does not share its tracked contents. TI-81 byte-mapped mirrors also need
canonicalization in the abstract memory domain, even though the loader represents
the mirror in Ghidra memory.

For example, with RAM page 0 in both windows, a write to `WIN1_RAM_00:4010` must
affect a read from `WIN2_RAM_00:8010`. Missing alias updates can retain an obsolete
value as well as lose useful recovery.

Separate physical storage identity `(kind, page, offset)` from CPU execution/view
identity `(window, logical address, mapping)`. Canonicalize memory facts and
references through the former; retain the latter for disassembly presentation.
Add same-page, reset/overlay, mirror, and remap-away/remap-back tests.

### 3. P1 — Conditional calls lose the not-taken mapper state

Source: `TiBankSwitchAnalyzer.java:1148–1190`, `discoverMapperStates`.

The global pass always applies `stateAfterCall` to call fallthrough. Unlike
`summarizeMapperCall`, it does not also merge the pre-call state when the call is
conditional.

Regression: select page 1; conditionally call a helper that selects page 2; read
from the switched window. Unless the condition is proved true, the destination
must include pages 1 and 2. Merge the untaken state in the global pass and test
conditional CALL and conditional return behavior consistently across both passes.

### 4. P1 — Restore comments are treated as proof of whole-function preservation

Sources: `TiBankSwitchAnalyzer.java:425`, `:1444–1450`, `:1520–1540`.

`markRestoringFunction` annotates a containing function after recognizing a
restore write. `functionMapperEffect` then treats a generated-prefix comment
containing “restores” or “preserves” as proof that the function preserves mapper
state. `summarizeMapperCall` returns its input without examining the body.

Restoring one port on one path does not prove that all ports are preserved on all
returns. Another port may change, a later instruction may switch again, or an
early return may bypass restoration. Restore writes are also excluded from the
effect's port set, creating another preservation shortcut for leaf functions.
Editable presentation text should not be an analysis authority.

Replace this with structured per-port summaries proved over every returning path.
Include restore writes in effects until their equivalence to the relevant saved
value is established. Generate comments from the summary, never the reverse.
Test partial restoration, multiple returns, restoration followed by another
write, and edits/removal of generated comments.

### 5. P1 — Entry snapshots are not scoped to call frames or save sites

Sources: `TiBankSwitchAnalyzer.java:699`, `:1460–1517`, `:1185–1189`.

Local summaries use `withEntrySnapshot()` but return the resulting state directly
without restoring the caller's entry snapshot fields. A nested summary can
replace the enclosing function's snapshot. Conversely, global propagation to a
call target passes `after` without establishing a new function-entry snapshot.
Restoration can consequently refer to an ancestor or nested entry, rather than
the intended saved bank.

There is also a semantic distinction between the bank at function entry and the
bank sampled by an IN instruction later in that function. They need not match.

Use explicit call-frame snapshot scoping and project callee returns into the
caller frame. Prefer saved selector values with provenance tied to the actual
read/save site over a generic ENTRY label. Test outer save/change, nested
changing call, outer restore; also test a save taken after an initial bank change.

### 6. P1 — Instruction fallthrough is not remapped after a bank change

Sources: `TiBankSwitchAnalyzer.java:1177–1189`, `:1499–1507`.

Explicit flow targets are passed through `mapTarget`, but ordinary fallthrough
uses the listing's literal address. If an OUT changes the window containing the
executing instruction, the next CPU fetch comes from the new page, not the old
overlay. The current traversal can continue analyzing old-page bytes under the
new mapper state. Crossing a window boundary by fallthrough needs the same care.

Resolve instruction-fetch destinations under the post-instruction mapping for
all edges. Disassemble the resulting concrete targets; retain uncertainty when
the next fetch is not uniquely known. Test OUT followed by different bytes at the
same logical PC in the old and new pages, plus window-boundary fallthrough.

### 7. P1 — Multi-byte candidate enumeration silently truncates possibilities

Source: `TiBankSwitchAnalyzer.java:1257–1333`.

`buildAddressCombinations` stops at `MAX_VALUES` without reporting overflow.
Consumers receive a finite candidate list that omits possible values, rather
than a list plus an unknown remainder. This can produce falsely narrow values.
The independent per-byte Cartesian product also invents combinations of bytes
from mutually exclusive pages within one window.

Enumerate correlated mapping assignments, then read all bytes under each
assignment. Preserve an explicit unknown/truncated alternative when a budget is
exceeded. Test enough possible pages to exceed the current cap, correlated word
reads, and reads spanning windows or wrapping `FFFFh`.

### 8. P1 risk — Human-readable symbolic provenance is used as alias identity

Sources: `TiBankSwitchAnalyzer.java:560`, `:1269–1274`.

Symbolic mapping relation keys incorporate descriptive provenance. Repeated
dynamic writes described by the same source register/expression can receive the
same identity even when that source has changed. For example, two different
values loaded into DE should not establish equal dynamic banks just because
both writes are described using DE.

This is a source-level soundness risk; its ROM incidence has not been measured.
Use versioned value identities or expression nodes with definition-site/frame
identity. Keep display provenance separate. Test two dynamic selections from the
same register before and after redefining it, with a store before and load after.

### 9. P2 — ROM discovery and accepted lengths disagree

Sources: `TiCalculatorModel.java:367–432`, `TiCalculatorLoader.java:54–110`.

`acceptsLength` allows a nominal ROM size through just under an extra `C000h`
bytes. Discovery/detection use different ranges: the 1 MiB and 2 MiB ranges extend
by `24000h`, while TI-81 discovery extends only to `9000h`.

- A `110000h`-byte file can be discovered/detected as TI-84 Plus but rejected by
  that model's length validation.
- A `9000h`-byte TI-81 image can pass explicit model length validation but is not
  discovered by the automatic length gate.

Discovery also advertises a preferred TI loader based on length alone. A generic
binary of a recognized size can be misidentified; shared-size models depend on
heuristics rather than an unambiguous container signature.

Define one format/size policy shared by discovery, model selection, validation,
and loading. Treat weak matches as non-preferred/ambiguous and expose why a model
was selected. Add boundary tests for every accepted interval and unrelated files
of common ROM sizes.

### 10. P2 — Accepted trailing data is not interpreted or clearly explained

Sources: `TiCalculatorLoader.java:108–145`, `TiCalculatorModel.java:367`.

The loader retains the complete input as FileBytes but maps only nominal ROM
pages. Extra accepted bytes are not a parsed RAM snapshot or recognized trailer.
Users could reasonably mistake successful import for restoration of that state.

Distinguish raw ROMs from explicitly supported snapshot/container formats.
Reject unexplained tails or warn with the exact mapped and unmapped byte counts.
Record detected/selected model, ROM hash, size policy, and any ignored trailer in
program metadata and the import log. Test exact ROMs, recognized trailers,
arbitrary tails, truncation, and explicit model overrides.

### 11. P2 — Legacy mapping recomputation discards independently known windows

Source: `TiBankSwitchAnalyzer.java:840`, `recomputeLegacyWindow`.

The routine requires mode, port 2, and high-bit information before deriving a
window. Some cases do not depend on all of them: the fixed RAM window in the
applicable mode, or a RAM selection that does not use the ROM high bit. Losing an
irrelevant latch unnecessarily turns a known destination into unknown.

Evaluate dependencies per mode and window. Keep concrete alternatives alongside
symbolic ones, and retain symbolic latch expressions across later mode writes.
Test known mode with unknown irrelevant latches, RAM versus ROM selections, and
mode changes following dynamic selector writes. Hardware-specific high-page
ports should receive separate emulator/manual-backed coverage before claiming
complete support for later ASIC variants.

### 12. P2 — Corpus success metrics do not establish complete or concrete analysis

Sources: `TiCalculatorFullRomAnalysisTest.java:39`, `:180–244`, `:310–317`;
`gradle/javaTestProject.gradle:160`; `TiBankSwitchAnalyzer.java:1148–1167`.

- `resolvedIndirect` counts every resolution other than UNKNOWN, including
  RELATIONAL results whose physical bank or pointer is still unknown.
- Access counts are collected only when structured access metadata is present.
  An eligible instruction with no annotation is absent from the denominator.
- The corpus assertions largely require nonzero results and structurally valid
  metadata, not expected destinations or a stable coverage floor. Reported
  analysis errors are not a zero-error assertion.
- Corpus tests are opt-in and can be skipped. The shared Gradle test task ignores
  failures, so a successful shell exit is insufficient validation evidence.
- Mapper roots currently include reset and IRQ 38h, not every disassembled
  external entry. Correctly avoiding reset assumptions at software RST targets
  must not make unvisited instructions silently disappear from coverage metrics.

Historical aggregate improvements must be compared on the same instruction set.
A lower uncertainty count can reflect fewer annotated accesses, not better
recovery. Do not describe relational coverage as “all pointers/banks resolved.”

Emit per-ROM machine-readable results keyed by input hash/model. Count every
eligible LOAD/STORE independently of annotation presence. Separate uncovered,
unknown, relational, finite-candidate, and unique-physical results; record root
reachability, error bookmarks, and changed destinations. Fail on unexpected
coverage loss and new errors, using explicit reviewed baselines where necessary.
Read JUnit XML rather than relying on Gradle exit status.

## Additional improvements and boundaries

- **Decompiler integration:** bank-aware comments, references, and property maps
  are valuable listing metadata, but do not themselves change LOAD/STORE p-code
  semantics. Document what consumers use `TiBankedMemoryAccessInfo`. Any future
  decompiler integration must preserve multiple/unknown destinations instead of
  substituting one convenient bank.
- **Executable RAM and flash:** executable RAM is necessary for copied code, but
  uninitialized RAM does not supply those bytes. Flash is treated as immutable ROM
  by constant recovery. Document the absence of runtime RAM/snapshot and flash
  programming semantics; do not solve this just by marking all flash writable.
- **Entry policy:** document reset versus interrupt versus software RST behavior.
  README/help wording about all restart entries starting symbolic is stale.
  The fallback that seeds address zero with reset state when the actual flash
  reset entry is missing should be an explicit partial-image policy, not an
  implicit hardware assertion. Test fixtures should normally use the real reset PC.
- **I/O naming:** audit labels against each model's actual decoded ports. TI-83
  port 0 participates in mapping but lacks a corresponding bank label; the
  TI-83 Plus port-5 bank label does not agree with its bank-control predicate.
- **Performance:** measure time/memory by import, overlay disassembly, mapper
  fixpoint, abstract interpretation, and markup. Correlated candidate enumeration
  avoids unnecessary Cartesian products. Consider demand-driven executable views
  after physical RAM identities are fixed. Parallelize independent ROM runs;
  do not share mutable Ghidra Program state across analyzer workers casually.

## Recommended implementation order

1. Add regression cases for findings 1–8 and establish the independent coverage
   denominator from finding 12. Expect soundness fixes to increase unknown counts.
2. Fix memory overlap/alias semantics and versioned symbolic identities together.
3. Fix call-path joins, proven per-port summaries, and save/call-frame scoping.
4. Fix instruction-fetch remapping and bounded correlated candidate enumeration.
5. Unify import format/length policy and add explicit ambiguity/trailer reporting.
6. Improve latch dependency precision, then evaluate decompiler consumers and
   performance with trustworthy coverage measurements.

For each stage, run focused synthetic tests and the complete local ROM corpus,
compare identical instruction/access identities, and inspect changed concrete
destinations. Emulator traces are useful positive-path oracles for selected
bank-switch/save/restore sequences, but do not prove coverage of unexecuted paths.
Do not ship copyrighted ROMs in the repository; use synthetic fixtures and local
hash-based corpus manifests.

## Completed validation

Final source validated with Java 25 and
`:TiCalculatorPlugin:test :TiCalculatorPlugin:integrationTest`, enabling both
`TI_Z80_ROMS` and `TI_Z80_FULL_ANALYSIS` against the local 41-image corpus.
`TI_Z80_ANALYSIS_BASELINE_DIR` pointed at the preceding successful run, with a
separate output directory. Gradle succeeded; JUnit XML confirms 16 model tests,
71 analyzer tests, 5 loader tests, and both corpus tests passed with no skips
(94 tests total). `git diff --check` also passed.

Final per-ROM coverage/error gates passed. Aggregate results:

| Metric | Result |
| --- | ---: |
| ROM images | 41 |
| Instructions / functions | 158,773 / 5,797 |
| Eligible and recorded memory accesses | 109,267 |
| Unique physical results | 5,323 |
| Finite ambiguous results | 152 |
| Relational results (not concrete resolution) | 19,351 |
| Unknown, explicitly unreached accesses | 84,441 |
| Existing allowlisted disassembly diagnostics | 24 |
| New disassembly diagnostics | 0 |

The final complete build/test run took 3m06s. Reports are in the ignored
`build/review-baseline-check/` directory, one JSON file per input SHA-256;
the comparison run is in `build/review-verified/`. Exact diagnostic identities
are persisted in `src/test.slow/resources/ti-rom-known-errors.json`.

The newly visible unreached denominator is a significant remaining analysis
coverage limitation, not proof that those instructions cannot execute. Likewise,
the relational count must not be advertised as resolved physical banks. The
previous review's potential false-certainty mechanisms now have regression
coverage and conservative fallbacks; improving dynamic execution coverage and
proving symbolic-bank identities remain further precision work.
