# Reachability implementation — 2026-09-06

This implements the concrete recovery work proposed in `UNVISITED_REVIEW.md`.
It does not redefine an unvisited instruction as visited merely because Ghidra
disassembled it, or assume software services begin in the hardware reset map.

## Changes

1. The maintained audit distinguishes hardware-listing paths, software-service
   listing paths, disconnected code, long-FF padding candidates, and physical
   aliases of already analyzed accesses. These are reporting classifications,
   not execution proofs. New frontier reasons expose missing backing blocks,
   undecoded writable/read-only destinations, and calls without continuations.
2. Later-ASIC high-page ports 0E/0F retain the low-page mapping for the supported
   flash capacities. Original TI-83 Plus port aliases are unchanged.
3. A provenance-checked summary follows the seven-byte RAM boot copy without
   modifying global RAM contents. Partial copies, alternate entries, ambiguous
   destinations, and replacement of the still-executing RAM bytes are rejected.
4. Fully known stack-built RET destinations participate in mapper refinement.
   Register-pair byte lanes survive individual byte writes and push/pop, allowing
   descriptor-loaded DE/HL targets to become concrete. Unknown stack values are
   not converted into flow targets. CPU RETURN p-code remains authoritative even
   when subsequent Ghidra analysis labels the discovered edge as a computed call.
5. Newly decoded ROM callees can obtain bounded summaries before queued function
   analysis runs, without creating or restructuring function definitions. Calls
   into function interiors start at the actual target, not the containing entry.
   Mapper summaries normalize irrelevant caller snapshots in their
   cache keys. Duplicate mapper work is coalesced; backward queries memoize repeated
   subproblems and expose conservative work-budget exhaustion in the audit.
6. Physical overlay fetches narrow the active window to that overlay's bank.
   A union of possible incoming banks is not propagated unchanged into every
   candidate's instruction. Other windows and saved entry state remain
   conservative; this is not an assumption that every code bank was reached.
7. Missing/unknown call-bank mappings no longer fall back to executing a default
   reset alias or a stale overlay reference. Such a callee cannot establish a
   concrete return mapping without evidence of which bytes were actually called.
8. Newly discovered overlay code is decoded one instruction at a time under the
   mapper traversal, rather than blindly following listing flow through old-bank
   bytes or inline descriptors. Changes in the amount of disassembled code must
   be reported separately from changes in coverage of matching accesses.
9. Persistent execution states discard instruction-local p-code temporaries.
   Forwarded memory snapshots use copy-on-write sharing; stores and invalidations
   cannot modify an earlier state or another control-flow branch's memory.
   Fully unknown register cells are represented by absence, but explicit unknown
   memory stores remain present so they cannot reveal stale backing bytes.
10. Encoded instruction-prototype targets survive temporary loss of listing
    references and are republished for other Ghidra analysis. Original CPU p-code,
    not inferred thunk/call labels, determines call-frame creation; a tail JP does
    not push another return address.
11. Forward execution carries an immutable mapper snapshot alongside registers
    and stack/memory cells. Contextual I/O writes update that snapshot, concrete
    memory reads consult it, and synthetic returns retain the physical target and
    the mapping that proved it. A joined return-PC set and a joined bank set are
    not exported as a Cartesian product: a synthetic return requires a uniquely
    qualified destination within its context. Ambiguity remains diagnostic loss.
12. Large reachability snapshots use a hash-spread `HashSet`, avoiding the severe
    linear-probe clustering of `Set.copyOf` on dense Ghidra overlay addresses.
    Refinement releases the prior interpreter graph before constructing the next.
13. Mapper return summaries do not disassemble speculative paths. Missing decoded
    instructions make a summary conservative; normal rooted discovery owns code
    creation, and listing growth triggers another bounded refinement round.
14. An ambiguous I/O-port expression merges alternative single-port writes,
    including the unchanged mapping when a non-mapper port is possible. Forwarded
    memory is bounded to 256 cells per execution state; widening forgets ordinary
    RAM first and then oversized stacks. `forwardedMemoryWidenings` exposes that
    precision loss rather than claiming retained values after the limit.
15. Enumerating an unknown legacy latch's hardware domain does not seed new code.
    Known finite bank choices remain supported. Context-qualified calls, branches,
    and matched returns can extend discovery, but normal return edges are not
    published as jumps into callers. Missing bank blocks cannot make a joined
    return appear uniquely mapped.
16. Synthetic return publication requires a singleton, fully known PC; joined
    byte lanes can otherwise form spurious cross-products. Known p-code branch
    conditions prune infeasible paths. Within-instruction copy identity recovers
    the XOR-zero idiom without equating unrelated opaque registers.

17. Verified fixed-ROM TI-85/86 inline-descriptor tail dispatchers receive owned
    CALL_RETURN overrides. Both direct and bank-restoring forms consume the
    descriptor return slot; decoding ordinary call fallthrough would interpret
    data as instructions. Recognition checks all helper bytes and the embedded
    restoration address, rejects writable/banked helpers, and preserves user
    overrides. Valid annotations are retained without emitting repeated change
    events; changed helpers invalidate only the analyzer-owned annotation.

## Regression coverage

Focused fixtures cover high-page masking and original-model aliases; copied boot
code and its rejection cases; synthetic returns, inline descriptors, restoration
continuations, and unknown register lanes; pending function creation; and repeated
backward-control-flow diamonds. The audit fixtures check root classification,
physical aliases, and matched-access comparisons with denominator changes.

Real-ROM assertions require recovery of the TI-83 Plus v1.16 copied boot path
and removal of the three known high-page-write boot frontiers. Existing reviewed
disassembly errors are not generalized or silently re-allowlisted.

## Validation status

The latest focused run passes 114 analyzer tests and 5 loader tests. The model and
access-audit unit suites pass 22 tests, and the maintained JavaScript audit and
comparison fixtures pass 4 tests. The comparison treats recovered operand
attribution as metadata, not a new p-code access identity.
An additional baseline-coverage fixture verifies that deleting a visited access
or making it unvisited fails, while removal of unvisited disassembly and changed
operand attribution do not. The optional full-ROM baseline check uses this same
stable identity rather than requiring instruction-count growth.

All 41 local images were fully analyzed and audited. Forty pass the full-ROM
assertions; the one-byte-shifted TI-86 v1.5 input described below fails with two
new disassembly diagnostics. The existing error allowlist is unchanged. TI-83
Plus v1.16 passes the copied-boot assertion, and all three later-ASIC images pass
the 800A high-page-write regression check.

The reviewed report collection is `build/reachability-reviewed`. It combines the
20 `reachability-flow-proof` reports, two `reachability-flow-proof-flash` reports,
seven `reachability-tail-plus` reports, and twelve `reachability-tail-legacy`
reports. TI-85/86 were rerun after the model-specific tail-dispatch fix; that fix
does not change execution behavior for the other models. The subsequent baseline
fixture change affects test assertions only. Earlier stage/final directories and
the partial `reachability-validated` collection are diagnostic snapshots, not the
complete reviewed set.

Generated maintained artifacts:

- `build/reachability-audit.json`: all 41 hash-matched reports and classifications.
- `build/reachability-comparison.json`: complete 41-image baseline comparison,
  including the failing input (24 old errors versus 26 current errors).
- `build/reachability-comparison-valid-inputs.json`: explicitly excludes only the
  shifted input hash; its 40 passing images retain the original 24 diagnostics.

For the 40 passing inputs, 77,063 access identities match the baseline: 2,399
previously unvisited accesses become rooted, and zero matched accesses lose
rooted coverage. There are 8,088 newly reported accesses, counted separately.
The 32,093 removed records are all previously unvisited TI-84 records; 32,087
are FF-byte decodes. Removing them is not counted as a recovery gain. Eleven
previously UNIQUE records become less specific (two symbolic stack reads and
nine multi-pointer returns); those precision losses remain visible in the
comparison rather than being hidden by the coverage improvement.

Across all 41 reports, 50,384 access records remain UNREACHED: 31,546 in long-FF
padding candidates, 14,449 other software-service listing-path records, 4,119
other disconnected records, and 270 other hardware-listing-path records. Sixteen
have an analyzed physical alias. These are classifications, not proofs of dead
code. Eight copied-boot summaries and 32 verified tail-dispatch summaries are
reported separately from unresolved frontiers.

No final abstract-execution run hit its step truncation limit. Eight Plus images
hit the eight-round joint-refinement limit, and all three TI-81 images exhausted
one bounded backward query. No mapper-summary query exhausted its budget. These
limits remain exposed; the result is not claimed to be a complete fixed point.

Intermediate heap failures and speculative cross-bank disassembly errors drove
the context-qualified return/fetch and bounded-memory fixes. They were resolved
in the affected inputs rather than added to the reviewed error allowlist. The
two-caller fixture explicitly forbids invented bank/target cross-pairs.

## Input-integrity finding

The supplied `ti86/ti86v15.bin` (SHA-256
`3c3d3e51cff0ef5fc18ba7daa463d49f80d71714db98c18564f3a74211d34423`)
has strong evidence of a one-byte shift: its prefix is `00 3E 57 D3 04`, its
restart-vector JP instructions occur one byte after their expected boundaries,
and 252,884 of 262,143 compared bytes (96.47%) match the local v1.6 image with
that shift removed. Fourteen complete 16 KiB ranges match under that shift;
the first byte and the differing version-specific ranges are not assumed fixed.

Newly reached page-0A calls to 13B9 and 133B conflict with paths decoding JR
instructions at 13B8 and 133A. The corresponding routine entries are one byte
late in the supplied fixed-ROM bytes. These two new diagnostics remain failures
of that historical full-ROM run, not newly allowlisted analyzer errors.

Subsequent user-authorized correction removed the leading 00 and appended one
FF byte of erased padding, preserving the original as
`ti86v15.bin.original-shifted.bak`. The corrected 262144-byte image has SHA-256
`dfb25d07efc7c8ba61b059b75f5e719c0ef54be1cdd6cbe596016cd1dd003486`.
Its two shift-related conflicts disappear. Its five remaining diagnostics
exactly match the reviewed TI-86 v1.6 diagnostics and are now allowlisted only
for the corrected hash. The malformed hash remains unallowlisted and is rejected
by the loader before memory creation, with explicit backup/repair instructions
and the expected corrected digest. There is no automatic repair or broad
prefix-based rejection. The 41-image tables above describe the earlier input
set; its old hash must not be silently replaced in historical reports.
Full analysis of the corrected image passes with the updated allowlist; its
report is in `build/ti86v15-corrected-analysis`. The loader regression suite also
exercises the preserved malformed backup through the import API and requires
the instructive rejection rather than a later disassembly failure.

## Remaining boundaries

Separate symbolic service-entry execution is not merged into rooted coverage.
The maintained report now identifies its candidate population; a future opt-in
service analysis must retain separate provenance and symbolic incoming state.
Arbitrary runtime-generated/copied code, unconstrained table dispatch, and unknown
stack contents remain conservative frontiers. A new access exposed by improved
disassembly is not automatically an improvement in pointer or bank precision.
Partial flag-bit knowledge is not a separate lattice component: some conditions
remain unknown even when a richer bit-mask domain could prove them. Preserving
word/byte correlation would permit more finite return-PC sets without the current
singleton safeguard. The specific TI-83 v1.04 page-6 target at 49DF still lacks a
qualified incoming context; other calls through the same dispatcher are recovered.

Newly exposed unknown fallthrough mappings are predominantly call continuations
whose callee has not established a usable return mapping, not recurrences of the
known 800A high-page-port bug. Examples include TI-84 Plus page 2F calls at 41B6,
4332, and 5B59 (page 6F on the Silver Edition). A known incoming code bank does
not prove that the callee returns in that bank. These need stronger return-effect
summaries or qualified matched-return edges, not default-bank fallbacks.

The current implementation also has a substantial runtime cost on several flash
images. A larger reachable context graph makes repeated abstract execution and
state joins expensive; work bounds and widening prevent unbounded state growth,
but do not constitute a performance improvement over the original corpus run.
The validation runs use normal JIT compilation and 4 GiB heaps in separate JVMs;
the earlier baseline used different JVM settings, so elapsed-time totals are not
a controlled benchmark. Follow-up performance work should measure per-round
steps and state joins, then optimize fixed-point reuse without sharing mutable
Ghidra program state between workers.
