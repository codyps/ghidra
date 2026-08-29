# TI Calculator Plugin

Imports raw ROM or flash dumps from Z80-based TI-81, TI-82, TI-83, TI-85,
TI-86, TI-83 Plus, TI-84 Plus, TI-83 Plus Silver Edition, and TI-84 Plus
Silver Edition calculators.

The loader creates the calculator's reset-time 64 KiB map plus named overlay
blocks for every ROM and RAM page that can occupy a switchable 16 KiB window.
The model is inferred using ROM size and identifying strings (following TilEm's
rules) and can be overridden with the `Calculator Model` import option.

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

The analyzer also propagates the selected pages forward through control flow.
Reads, writes, calls, and jumps into a switchable window receive bank-qualified
references and `TI banked` comments; a unique overlay reference is made primary,
and reachable ROM overlay targets are disassembled. This applies to references
made by overlay-resident code as well as reset-map code. Mapper-changing callees
invalidate the affected state unless they are recognized as preserving or
restoring it. Restart and interrupt entry points begin with a symbolic entry
mapping because interrupt acceptance preserves whichever pages were active at
runtime, rather than resetting them. Consequently, unresolved banked flows do
not retain a misleading concrete reference into the reset-mapped page.

Every direct or computed RAM-space p-code access reached by the analyzer is also
stored in the persistent `TI Banked Memory Accesses` instruction property. The
public `TiBankedMemoryAnalysis.getAccessInfo` API reports the logical address
candidates, mapper state, access role, unresolved reason, and byte-level
physical destinations. Mapper states use `$entry` or `$saved` for relational
values that are known to be restored but are not concrete pages. Access roles
separate ordinary memory from explicit stack and control-stack traffic.
Byte-level results preserve accesses that cross a 16 KiB window
boundary or wrap from `ffff` to `0000`; ambiguous and unknown accesses remain
queryable even when no single Ghidra reference can represent them.

Register-indirect address recovery distinguishes call-target edges from call
returns. Wide registers use interprocedural register-transfer summaries, so
nested preserving calls, constant-returning helpers, and values saved and
restored with balanced `PUSH`/`POP` operations retain their pointer value. The
`TI-OS IY recovery` analyzer option defaults to `Auto-detect TI-OS`: the analyzer
requires a disassembled `LD IY,flags` initialization matching the calculator
family before applying the official TI-OS flags-base ABI at restart and
interrupt entries. `Proof only` disables that ABI seed, while `Assume TI-OS ABI`
enables it explicitly. Z80 reset itself always leaves IY unknown. A recovered
logical IY address remains useful when mapper state is unknown; in that case the
property records the logical address but does not invent a physical overlay
destination.

TI-81's 8 KiB RAM mirror is represented with a byte-mapped block. The flash
models use their reset-time top-of-flash map and expose ports 4 through 7 with
model-specific ROM/RAM page decoding. TI-73, TI-Nspire's TI-84 Plus mode, and
the eZ80-based TI-84 Plus CE family are not currently supported.
