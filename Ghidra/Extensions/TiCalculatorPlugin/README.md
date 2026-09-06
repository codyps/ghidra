# TI Calculator Plugin

Imports raw ROM or flash dumps from Z80-based TI-81, TI-82, TI-83, TI-85,
TI-86, TI-83 Plus, TI-84 Plus, TI-83 Plus Silver Edition, and TI-84 Plus
Silver Edition calculators.

The loader creates the calculator's reset-time 64 KiB map plus named overlay
blocks for every ROM and RAM page that can occupy a switchable 16 KiB window.
The model is inferred using ROM size and identifying strings (following TilEm's
rules) and can be overridden with the `Calculator Model` import option.

Raw dumps have no reliable signature, so the loader advertises a non-preferred
load specification. Select it explicitly; headless imports should specify both
`-loader "TI Z80 Calculator ROM"` and `-processor z80:LE:16:default`. Discovery,
detection, and validation share the same size policy: a nominal ROM plus an
optional opaque trailer smaller than `0xC000` bytes. Trailers are retained in
FileBytes but are **not** restored RAM/snapshot state; the import log warns with
exact mapped/unmapped byte counts. Program information records the selected and
heuristically detected models, size policy, and complete input SHA-256.

Reset and the fixed Z80 restart vectors (`0000` through `0038`) are marked as
entry points so auto-analysis follows the ROM dispatch table. `0038` is also
the interrupt-mode-1 handler used by calculator timer, key, and link interrupts.
Interrupt acceptance does not change mapper state: window 0 remains ROM page 0
and the current selections in the switchable windows are preserved. NMI `0066`
is not marked because these calculators do not expose an NMI source; IM2 targets
are runtime table lookups rather than fixed entry points.

The enabled-by-default `TI Calculator Bank Switches` analyzer identifies mapper
writes from the Z80 p-code `io` address space and abstractly executes p-code
backward through bounded control flow to resolve their port and byte values.
This covers immediate-port and register-port `OUT` instructions, register and
ALU value construction, branch joins, bounded return-value summaries for small
helpers, and the Z80 block-output instructions. Unknown bytes loaded from RAM
or through register-indirect operands retain their provenance, while masks and
other transformations retain any statically known bits and candidate values.
Bank values saved with `IN` and restored through registers or balanced stack
operations are recognized, including the TI-83's split mode/page restore
through ports 0 and 2. The analyzer also discovers pushed synthetic return
trampolines used by the Plus-family ROMs and creates named functions for their
`POP AF; OUT; RET` restore stubs. It adds references from each resolvable write
to candidate overlay blocks and records decoded, restored, or dynamic mapping
changes in an end-of-line comment.
References conservatively include every mapping made possible by a model's mode
register when that register's current value cannot be established statically.

A complementary forward p-code interpreter carries a bounded abstract machine
state through the reachable control-flow graph. It tracks constants and affine
entry-register expressions through registers, instruction-local temporaries,
writable RAM, mapper-qualified memory, stack slots, calls, and returns. This
recovers values that the demand-driven resolver cannot see, such as a bank byte
or pointer spilled to RAM and reloaded after a helper returns. Results from the
forward pass refine mapper writes, after which mapper propagation and abstract
execution are repeated once with the improved bank state. A function-local
p-code pass uses canonical live-in registers and stack pointers, so unrelated
call contexts cannot destroy balanced stack offsets or TI-OS IY relationships.
Only the final interpreter runs this local pass; a preliminary pass used solely
to refine bank writes does not repeat that work.

The analyzer also propagates the selected pages forward through control flow.
Reads, writes, calls, and jumps into a switchable window receive bank-qualified
references and `TI banked` comments; a unique overlay reference is made primary,
and reachable ROM overlay targets are disassembled. This applies to references
made by overlay-resident code as well as reset-map code. Mapper-changing callees
are summarized path-sensitively, including nested calls: exact effects are
applied at the caller, while only genuinely dynamic affected windows become
symbolic. Only the hardware interrupt entry at `0038` independently begins with
a symbolic entry mapping; software RST targets inherit caller state. Interrupt
acceptance preserves whichever pages were active at runtime. Consequently, unresolved banked flows do
not retain a misleading concrete reference into the reset-mapped page.

Every direct or computed RAM-space p-code access reached by the analyzer is also
stored in the persistent `TI Banked Memory Accesses` instruction property. The
public `TiBankedMemoryAnalysis.getAccessInfo` API reports the logical address
candidates, symbolic address expressions, mapper state, access role, unresolved reason, and byte-level
physical destinations. Mapper states use `$entry`, `$saved`, or `$dynamic` for
relational values that are preserved on entry, restored from saved state, or
selected by a runtime mapper value. Access roles
separate ordinary memory from explicit stack and control-stack traffic.
Entry-relative stack and register-indirect accesses, and accesses through a
symbolic mapper page, are reported as `RELATIONAL` instead of being collapsed
into `UNKNOWN`; their expression strings preserve the runtime relationship for
downstream analyzers. If a concrete or function-relative pointer cannot be
recovered, instruction-live-in register provenance is retained as a
`$runtime@address.REG` relationship rather than discarded.
Byte-level results preserve accesses that cross a 16 KiB window
boundary or wrap from `ffff` to `0000`; ambiguous and unknown accesses remain
queryable even when no single Ghidra reference can represent them.

Register-indirect address recovery distinguishes call-target edges from call
returns. Wide registers use interprocedural register-transfer summaries, so
nested preserving calls, constant-returning helpers, and values saved and
restored with balanced `PUSH`/`POP` operations retain their pointer value. The
`TI-OS IY recovery` analyzer option defaults to `Auto-detect TI-OS`: the analyzer
requires a disassembled `LD IY,flags` initialization matching the calculator
family before applying the official TI-OS flags-base ABI at restart, interrupt,
and analyzed function entries. `Proof only` disables that ABI seed, while `Assume TI-OS ABI`
enables it explicitly. Z80 reset itself always leaves IY unknown. A recovered
logical IY address remains useful when mapper state is unknown; in that case the
property records the logical address but does not invent a physical overlay
destination.

Analysis distinguishes proof from presentation: generated comments are never
used as preservation summaries. Conditional calls retain their untaken path;
return summaries join all returning paths and scope nested call snapshots.
Concrete selector restoration requires a tracked IN save site. A recognized
stack restore without that proof remains symbolic. Symbolic bank descriptions
are provenance, not equality proofs, and are not used to forward memory values
between unknown bank selections. Overlapping stores invalidate stale wider or
narrower cells; stores through unproved pointers invalidate may-alias facts.
Constant bytes are retained alongside whole cells, allowing mixed-width reloads
and reassembly after partial writes. Wrapped data words at FFFF are resolved per
byte, including the direct-memory p-code COPY form.

Memory with multiple possible RAM banks can be forwarded within a straight-line execution scope.
Any I/O write or control-flow boundary ends that scope; other windows and concrete
storage are treated as potentially aliasing. This is not a persistent symbolic
bank identity, and does not justify forwarding across a bank change or loop.
Every byte must be proved to select RAM: a completely unknown bank might be ROM,
where a CPU store does not establish the subsequently loaded value.

Forward execution separates reset/IRQ roots and bounded call-site contexts, caches
return states per context, and applies them only to matching return continuations.
An unknown return address is an unresolved frontier, not an assumed normal return.
Context overflow merges callers conservatively. Mapper state is still joined by
instruction, so this does not promise unique banks for every caller context.

Mapper/value refinement and computed-jump discovery iterate together, bounded at
eight rounds. Recovered targets are published as non-primary computed-flow
references for other Ghidra consumers; an ownership ledger allows reruns to remove
only this analyzer's references, preserving user-owned flows. Discovery does not
emulate runtime-generated code or prove that an enumerated target set is exhaustive.

RAM windows share canonical physical backing blocks, while CPU addresses remain
separate disassembly views. Mapper-qualified abstract memory uses physical RAM
page/offset identities, including TI-81 mirrors. Instruction fetches after bank
changes are remapped as well as explicit branches. Candidate word reads use one
page choice per window; exceeding their bound yields unknown, never a truncated
list presented as exhaustive.

Disassembled accesses outside the propagated graph are recorded as `UNKNOWN`
with reason `UNREACHED`. Literal pointer operands are retained even there, without
claiming a bank or rooted reachability. These are not proven dead code. The actual reset PC is
used by default; the program-information boolean `TI Partial Image Reset At Zero`
is an explicit opt-in for partial images/test fixtures lacking the flash reset
page. Production ROM imports do not enable it.

Bank-qualified references and `TiBankedMemoryAnalysis` metadata do not rewrite
decompiler LOAD/STORE semantics. Consumers must handle UNIQUE, AMBIGUOUS,
RELATIONAL, and UNKNOWN separately. RELATIONAL does not mean a concrete pointer
or physical bank has been resolved. General runtime code, snapshot restoration,
and flash programming are not emulated. A narrow verified summary handles the
seven-byte boot copy (`LD A,n; OUT (04),A; JP nn`) without modifying RAM's global
listing or contents. It rejects partial copies, alternate entries and a mapper
change that would replace the remaining stub bytes. Later-ASIC high-page bits
are masked by the supported flash chip capacities; original TI-83 Plus port
aliases retain their ordinary mapper semantics. Proved synthetic RET targets
participate in joint mapper/control-flow refinement, without assuming an unknown
stack contains a valid return continuation.

## Validation

Use the JDK required by this checkout (currently Java 25):

```sh
./gradlew :TiCalculatorPlugin:test :TiCalculatorPlugin:integrationTest
TI_Z80_FULL_ANALYSIS=/path/to/local/roms \
TI_Z80_ROMS=/path/to/local/roms \
TI_Z80_ANALYSIS_REPORT_DIR=/path/to/reports \
./gradlew :TiCalculatorPlugin:integrationTest
```

The extension's test tasks fail the build on test failures. The proprietary ROM
suite is opt-in; a routine run can skip it. Read the JUnit results to verify which
tests ran. Per-input-hash JSON reports include all eligible accesses, unreached
counts, destinations, errors, and elapsed analysis time. To enforce a reviewed
coverage baseline, set `TI_Z80_ANALYSIS_BASELINE_DIR` to a previous report
directory, separate from the new output directory. This rejects loss or removal
of a previously rooted access using stable p-code identity; it permits removal
of unvisited disassembly and independently audits newly exposed accesses. Compare
changed destinations as well as aggregate uncertainty counts. Capture a baseline
explicitly when none exists; that run is not evidence of regression-free coverage.
New disassembly diagnostics always fail the corpus test: the reviewed 29 are
allowlisted by exact input hash and diagnostic text in the test resources. This
includes five diagnostics for the corrected TI-86 v1.5 dump, identical to the
existing v1.6 diagnostics. The known one-byte-shifted v1.5 input is rejected before
import, with backup/repair instructions and the expected corrected SHA-256.
Only that exact malformed hash is rejected; other ROMs beginning with 00 are
not treated as corrupt. Set `TI_Z80_SHIFTED_ROM_TEST` to the original backup
path to enable the loader's real-input rejection regression test.

TI-81's 8 KiB RAM mirror is represented with a byte-mapped block. The flash
models use their reset-time top-of-flash map and expose ports 4 through 7 with
model-specific ROM/RAM page decoding. Their mapper state retains the port 5/6/7
page latches and port 4 mode bit, allowing a mode change to recompute all three
windows instead of erasing otherwise known pages. TI-73, TI-Nspire's TI-84 Plus mode, and
the eZ80-based TI-84 Plus CE family are not currently supported.

The opt-in full-ROM integration test reads images from `TI_Z80_FULL_ANALYSIS`.
Large local or CI corpora can be divided safely among independent Gradle
processes or CI jobs by setting `TI_Z80_FULL_ANALYSIS_SHARD=INDEX/COUNT`, with a
zero-based index. Sharding is deliberately performed between ROMs rather than
by running concurrent analyzers against one mutable Ghidra program.

### Maintained access audit

`Access.audit()` exposes independent coverage, pointer precision, and mapper
precision. `OPAQUE` runtime placeholders are distinct from `RELATIVE` frame/entry
relationships. The legacy resolution/reason fields and persisted property schema
remain readable. Candidate lists are canonicalized for stable comparisons.

Corpus reports use `auditSchemaVersion: 1` and include `audit`, `auditCounts`,
`flowFrontiers`, refinement rounds, and execution diagnostics. Instruction detail
is on by default; `TI_Z80_AUDIT_INSTRUCTIONS=0` disables the larger instruction
section. The public `TI Analysis Flow Frontiers` string-property map records
unresolved computed targets, return addresses, and branch target mappings. These
are conservative static frontiers, not proof that code beyond them executes.

Reachability diagnostics also distinguish mapped-but-undecoded targets, missing
backing blocks, writable-code targets and calls without continuations. A
`SUMMARIZED_COPIED_BOOT` entry records a verified boot-copy transfer, not an
unresolved frontier. The audit separately counts hardware-listing paths,
service-vector-listing paths, disconnected instructions, padding candidates and
unvisited aliases whose physical access has already been analyzed. Listing-path
membership is not a bank-aware execution proof or a new analysis root.

Backward value recovery has a per-query work bound. Reports expose
`backwardRecoveryBudgetExhaustions` (program option `TI Backward Recovery Budget
Exhaustions`); exhausted queries remain conservative and may subsequently be
refined by forward p-code execution.

Mapper-call summaries also share a work limit across the entire nested call tree,
not a separate allowance multiplied at every depth. Exhaustion is reported as
`MAPPER_SUMMARY_WORK_LIMIT` and `mapperSummaryBudgetExhaustions`; the affected
summary conservatively invalidates its possible mapper effects. See
[the reachability implementation notes](REACHABILITY_IMPLEMENTATION.md) for the
recovery mechanisms, validation status, and remaining boundaries.

To compare complete report sets by ROM hash and access identity:

```sh
node scripts/compare_rom_accesses.mjs /path/to/baseline /path/to/updated
```

The comparison reports gained/lost coverage separately from newly reported or
removed accesses. It refuses mismatched ROM sets, so a partial validation run
cannot silently stand in for the complete corpus. Both audit scripts are covered
by `auditScriptTest`.

With Node.js available, audit the generated reports using:

```sh
TI_Z80_FULL_ANALYSIS=/path/to/local/roms \
TI_Z80_ANALYSIS_REPORT_DIR=/path/to/reports \
./gradlew :TiCalculatorPlugin:auditRomAccesses
```

This runs the classifier's synthetic-fixture tests and writes
`build/access-audit.json`. It does not rerun the corpus import; add
`:TiCalculatorPlugin:integrationTest` before it for a fresh analysis. The audit
matches complete ROM hashes, distinguishes long-FF padding candidates from other
unvisited disassembly, reports unvisited-function groups, and aggregates the
independent confidence dimensions and frontier classes. Padding is a reporting
heuristic only: no FF instruction is suppressed or declared dead. Counts include
separate p-code accesses and multiple ROM versions; compare the same hashes and
inspect changed destinations, not just the total number of UNIQUE records.
