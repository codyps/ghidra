/* ###
 * IP: GHIDRA
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package com.codyps.ghidra.ticalc;

import static com.codyps.ghidra.ticalc.Ti68kFirmware.*;

import java.util.HexFormat;

import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.app.services.*;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.*;
import ghidra.program.model.data.WordDataType;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.*;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** Recovers inline Line-F ROM calls when the imported OS implements their dispatcher. */
public class Ti68kLineFAnalyzer extends AbstractAnalyzer {
	// The native handler subtracts $f800, bounds the index and scales it by four.
	private static final byte[] LOOKUP = HexFormat.of().parseHex(
		"02400fff0c4008006d0000460c400ff06c0000265488024007ff4e6923084e61207c");

	public Ti68kLineFAnalyzer() {
		super("TI 68k Line-F Calls", "Recovers Line-F words reached through verified firmware code.",
			AnalyzerType.INSTRUCTION_ANALYZER);
		setPriority(AnalysisPriority.REFERENCE_ANALYSIS.after());
		setDefaultEnablement(true);
	}

	@Override
	public boolean canAnalyze(Program program) {
		var model = model(program);
		return model != null && model != Ti68kLoader.Model.TI92;
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
			throws CancelledException {
		try {
			var firmware = firmwareBlock(program);
			var os = osImage(program, model(program), firmware);
			var table = os == null ? null : romCallTable(program, os);
			if (table != null && supportsLineF(program, os, table, monitor)) {
				mark(program, firmware, program, firmware, table, set, monitor);
			}
			return true;
		}
		catch (Exception e) {
			if (e instanceof CancelledException cancelled) {
				throw cancelled;
			}
			log.appendException(e);
			return false;
		}
	}

	static boolean supportsLineF(Program program, OsImage os, RomCallTable table, TaskMonitor monitor)
			throws MemoryAccessException, CancelledException {
		var memory = program.getMemory();
		long pointer = readLongword(memory, os.vectors().add(0x2c));
		if (pointer < os.start().getOffset() || pointer > os.end().getOffset() - 4) {
			return false;
		}
		var handler = os.start().getAddressSpace().getAddress(pointer);
		var bound = handler.add(Math.min(0x90, os.end().subtract(handler)));
		var lookup = memory.findBytes(handler, bound, LOOKUP, null, true, monitor);
		monitor.checkCancelled();
		return lookup != null && os.end().subtract(lookup) >= LOOKUP.length + 3 &&
			readLongword(memory, lookup.add(LOOKUP.length)) == table.start().getOffset();
	}

	static void mark(Program listingProgram, MemoryBlock code, Program firmware,
			MemoryBlock rom, RomCallTable table, AddressSetView set, TaskMonitor monitor)
			throws Exception {
		var listing = listingProgram.getListing();
		var instructions = listing.getInstructions(set.intersectRange(code.getStart(), code.getEnd()), true);
		var candidates = new AddressSet();
		while (instructions.hasNext()) {
			monitor.checkCancelled();
			var fallThrough = instructions.next().getFallThrough();
			if (fallThrough != null && code.contains(fallThrough)) {
				candidates.add(fallThrough);
			}
		}
		if (listingProgram != firmware) {
			candidates.add(code.getStart());
		}
		var manager = AutoAnalysisManager.getAnalysisManager(listingProgram);
		var memory = listingProgram.getMemory();
		var references = listingProgram.getReferenceManager();
		var continuations = new AddressSet();
		for (var candidate : candidates.getAddresses(true)) {
			var at = candidate;
			while ((at.getOffset() & 1) == 0 && code.contains(at.add(1)) &&
				listing.isUndefined(at, at.add(1))) {
				monitor.checkCancelled();
				int word = Short.toUnsignedInt(memory.getShort(at));
				int index = word - 0xf800;
				// FFF0 and above use other encodings. _bcd_math consumes an inline operand.
				if (index < 0 || index >= Math.min(0x7f0, table.count()) || index == 0xb5 ||
					Ti68kRomCallAnalyzer.isDataSlot(index)) {
					break;
				}
				var target = Ti68kRomCallAnalyzer.target(firmware, table, index);
				if (!canSeedCode(firmware, rom, target) ||
					firmware.getMemory().getShort(target) == (short) 0xffff) {
					break;
				}
				listing.createData(at, WordDataType.dataType);
				Ti68kCallSiteAnalyzer.putIndex(listingProgram, at, index);
				if (listingProgram == firmware) {
					references.addMemoryReference(at, target, RefType.COMPUTED_CALL,
						SourceType.ANALYSIS, Reference.MNEMONIC);
				}
				at = at.add(2);
			}
			if (!at.equals(candidate) && code.contains(at) && listing.getUndefinedDataAt(at) != null) {
				continuations.add(at);
			}
		}
		if (!continuations.isEmpty()) {
			manager.disassemble(continuations);
		}
	}
}
