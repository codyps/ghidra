# Why accesses are unvisited — 2026-09-05

## Meaning and measured partition

`UNREACHED` means the instruction has no **mapper traversal state**. It does not
mean the pointer evaluator failed, that the instruction is dead, or even that its
physical ROM bytes have never been analyzed through another address space.
`MapperStateAnalyzer.analyze()` assigns this reason in a final pass over every
disassembled instruction absent from `states`.

Examined the 41 existing `build/access-analysis-validated` reports against the
hash-matched local ROMs and current source. No new ROM analysis or implementation
change was performed for this diagnosis.

| Unvisited access records | Count | Interpretation |
| --- | ---: | --- |
| FF instruction inside a contiguous FF run of at least 16 bytes | 63,633 | Padding candidates inflated by disassembly; not proven executable code |
| Other records on listing paths introduced by software-vector roots | 16,981 | Ghidra discovers these paths, but the bank analyzer does not seed those roots |
| Other records disconnected from reset/IRQ and software vectors in the listing graph | 3,811 | Missing incoming edges or other disassembly origins; not all individually attributed |
| Other records on reset/IRQ listing paths | 16 | Eight copies of the TI-83 Plus default-space `80F8 LDIR`; their overlay counterpart is analyzed |
| Total | 84,441 | Access records, not unique instructions or physical ROM locations |

Method: traverse `instructionsDetail.flows` and nonempty `fallThrough` strings
from the model reset (`0000` or `8000`) plus `0038`; repeat with `0000,0008,...,0038`.
Classify UNREACHED records by membership in these closures, with the FF-run class
taking precedence. Resolve ROM offsets using the model reset map and overlay page
names, and verify ROM SHA-256. This is a **listing-graph comparison**, not a
bank-aware execution proof: listing targets can name obsolete reset aliases.
The remaining four short/isolated FF records are in the non-padding categories.

## Concrete causes

### 1. Different discovery roots, compounded by missing OS dispatch edges

The loader registers every software restart vector as an external entry point.
Ghidra therefore disassembles their reachable functions. Mapper discovery seeds
only hardware reset and the independent maskable interrupt at `0038` (plus the
explicit partial-image fallback). Software RST targets deliberately inherit a
caller's bank state rather than receiving an invented reset state.

Consequently a software service that boot/IRQ traversal has not called is
unvisited even when its local listing control flow is complete. This accounts for
the listing relationship of 16,981 non-padding records, about 82% of non-padding
unvisited records. It is not proof that these routines are unreachable at runtime.
For example, `ti83v104.bin` has `0030 JP 0896`; the routine at `0896` is unvisited.
Simply treating every function or vector as a reset-state root would erase the
distinction and introduce false bank precision. Separate service-entry analysis
with symbolic incoming mapper/register state would be legitimate, but must not be
reported as rooted execution coverage.

### 2. Stack-built bank calls are not exported into mapper reachability

In `ti83/ti83v104.bin` (SHA-256
`1e4b3144defa48b102e91818b0ee3b53a7e06906ba5394d7bd3ab3e8161b2e15`):

- `0817 CALL 3F2B` reaches a bank-call stub.
- `3F2B CALL 2E8B` is followed by an inline descriptor: target `49DF`, page `06`.
- `2E8B` saves registers, obtains the descriptor pointer from the control stack,
  builds a target and the `2ECE` restoration continuation on the stack, and writes
  the mapping ports.
- `2ECD RET` transfers control using that constructed stack, rather than returning
  to the bytes following the stub's CALL.

Current reports mark these calls `CALL_TERMINATOR` with no fallthrough. The inline
descriptor is data, so blindly adding ordinary fallthrough would be wrong.
The mapper walk follows listed targets and fallthrough, not a RET's stack value.
The interpreter can attempt synthetic RET propagation, but only to instructions
already in mapper `reachable`; unlike computed jumps, synthetic RET targets are
not added to `computedTargets` for the next mapper-refinement round. This is a
structural reachability gap even if the stack target becomes concrete. Here the
return site also appears among unknown return-address frontiers, so stack/value
recovery is needed as well. Generic no-return annotations must be re-evaluated
against these nonstandard calling conventions, not globally removed.

### 3. Known high-page writes unnecessarily destroy the boot mapping

All three reported unknown fallthrough mappings are at overlay `800A OUT (0E),A`:

- `ti83psev116.bin`: `WIN2_ROM_7F::800A`.
- `ti84pb100v255mp.bin`: `WIN2_ROM_3F::800A`.
- `ti84sev241.bin`: `WIN2_ROM_7F::800A`.

The preceding instructions establish A=3. `applyFlash()` intentionally treats
ports 0E/0F as unmodeled, replaces flash latches with symbolic values, and loses
the mapping needed to fetch `800C`. This is not a dynamic-value recovery problem.

Local emulator evidence: Wabbitemu `hardware/83psehw.c` stores the two high bits,
combines them with port06/07 and masks by `flash_pages - 1`; TilEm
`emu/xs/xs_io.c` stores PORTE/PORTF without invalidating its current page mapping.
The supported ROM capacities have at most 128 pages, so the extension bits do
not justify throwing away their low-page selection. Exact model-specific latch
semantics should replace the blanket invalidation.

### 4. Boot copies executable bytes to RAM; static listing does not follow them

In `ti83p/ti83pv116.bin` (SHA-256
`13c609db30c4029f68cd3eb0315a491a493e2ca25a37e930291c3af449531f3c`),
the analyzed overlay code does:

```text
80EF  LD BC,7
80F2  LD HL,80FD
80F5  LD DE,FFF8
80F8  LDIR
80FA  JP FFF8
```

The seven ROM bytes at page 1F offset 00FD decode as `LD A,76; OUT (04),A;
JP 4104`. The runtime RAM stub changes the mapping and enters another ROM window.
The analyzer evaluates data accesses but does not materialize/decode executable
RAM snapshots. `disassembleOverlayTarget()` rejects writable blocks;
`propagate()` silently ignores destinations without a listing instruction.
The report's default `ram:FFF8` is instead FF decoded as RST38 from the reset ROM
alias, not the copied runtime RAM code. No frontier records this missing code.

The 16 non-padding reset-listing-path records above are the default `80F8`
duplicates across eight versions; the `WIN2_ROM_1F::80F8` accesses are already
unique. They should be identified as alternate-address coverage, not “fixed” by
assigning the default alias a bank state that never reached it.

### 5. Padding and incomplete frontier diagnostics distort the picture

FF decodes as RST38 and produces control-stack accesses. Large erased ROM regions
therefore dominate the denominator once disassembled. Keep them visible but
separate from useful code coverage; FF alone is not proof of padding.

The existing 31 unknown computed targets and 738 unknown return sites do not
provide a complete explanation of UNREACHED. They mix mapper and pointer-execution
frontiers. TI-81 has unknown computed jumps but zero UNREACHED accesses, showing
that these totals cannot be equated. Missing instructions, writable-code targets,
and call-termination cutoffs need separate reporting. Much of the 3,811 residual
disconnected records still needs individual incoming-edge attribution; do not
claim all of it belongs to any single dispatcher.

## Best next implementation order

1. Report mapped-but-undecoded destinations, executable-RAM transfers, and
   no-fallthrough calls, with root and physical-address provenance. Preserve the
   maintained audit's independent denominator and distinguish alias coverage.
2. Model ports 0E/0F precisely for the supported hardware; this is a small,
   concrete boot blocker with three real-ROM reproductions.
3. Add bounded, provenance-checked copied-code handling (or a verified small-stub
   summary) for the RAM boot transfer. Do not decode arbitrary uninitialized RAM
   or overwrite global RAM bytes from one execution context.
4. Feed proved synthetic RET targets, together with their mapper/calling context,
   into joint reachability refinement. Recover inline bank-call descriptors and
   restoration continuations; do not invent ordinary CALL fallthrough over data.
5. Re-audit rooted coverage, then offer explicitly separate symbolic service-entry
   coverage for routines still lacking proved callers. Continue with table-driven
   dispatch recovery only after these concrete boot and bank-call gaps.

No analyzer code was changed, tests rerun, or commits created for this diagnosis.
