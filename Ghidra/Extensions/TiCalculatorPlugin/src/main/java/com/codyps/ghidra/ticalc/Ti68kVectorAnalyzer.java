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

import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.app.services.*;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.*;
import ghidra.program.model.data.DWordDataType;
import ghidra.program.model.data.PointerDataType;
import ghidra.program.model.data.Undefined;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** Recovers exception handlers and startup code from the firmware's vector templates. */
public class Ti68kVectorAnalyzer extends AbstractAnalyzer {
	private static final String[] EXCEPTIONS = {
		"INITIAL_SP", "RESET_PC", "BUS_ERROR", "ADDRESS_ERROR", "ILLEGAL_INSTRUCTION",
		"DIVIDE_BY_ZERO", "CHK", "TRAPV", "PRIVILEGE_VIOLATION", "TRACE", "LINE_A",
		"LINE_F"
	};

	public Ti68kVectorAnalyzer() {
		super("TI 68k Vectors", "Marks firmware vectors, handlers, and memory-mapped hardware.",
			AnalyzerType.BYTE_ANALYZER);
		setPriority(AnalysisPriority.BLOCK_ANALYSIS.before());
		setDefaultEnablement(true);
	}

	@Override
	public boolean canAnalyze(Program program) {
		return model(program) != null;
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
			throws CancelledException {
		var firmware = firmwareBlock(program);
		if (firmware == null || !firmware.isInitialized()) {
			return true;
		}
		try {
			var model = model(program);
			if (set.intersects(firmware.getStart(), firmware.getEnd())) {
				Ti68kHardware.markRegisters(program, model, firmware);
			}
			var os = osImage(program, model, firmware);
			var handlers = new AddressSet();
			if (firmware.getName().equals("ROM") &&
				set.intersects(firmware.getStart(), firmware.getStart().add(0xbf))) {
				var boot = firmware.getStart();
				var memory = program.getMemory();
				// Some dumps start in AMS and mirror its vectors at the ROM base. The
				// copies can retain stale addresses, including pointers into erased flash.
				boolean mirror = os != null &&
					memory.getInt(boot.add(4)) == memory.getInt(os.vectors().add(4));
				collectVectors(program, firmware, boot, "BOOT", "RESET_ENTRY",
					mirror ? os.vectors() : null, handlers, monitor);
			}
			if (os != null && set.intersects(os.vectors(), os.vectors().add(0xbf))) {
				collectVectors(program, firmware, os.vectors(), "OS", "OS_ENTRY", null, handlers,
					monitor);
			}
			if (!handlers.isEmpty()) {
				var manager = AutoAnalysisManager.getAnalysisManager(program);
				manager.disassemble(handlers);
				manager.createFunction(handlers, false);
			}
			return true;
		}
		catch (CancelledException e) {
			throw e;
		}
		catch (Exception e) {
			log.appendException(e);
			return false;
		}
	}

	private static void collectVectors(Program program, MemoryBlock firmware, Address vectors,
			String prefix, String entryName, Address mirroredFrom, AddressSet handlers,
			TaskMonitor monitor) throws Exception {
		var memory = program.getMemory();
		markVectorTable(program, vectors, prefix + "_VECTORS", entryName);
		for (int index = 0; index < 48; index++) {
			monitor.checkCancelled();
			var slot = vectors.add(index * 4L);
			String name = vectorName(index);
			boolean stale = mirroredFrom != null &&
				memory.getInt(slot) != memory.getInt(mirroredFrom.add(index * 4L));
			defineData(program, slot,
				name == null || stale ? DWordDataType.dataType : PointerDataType.dataType);
			if (name != null) {
				label(program, slot, prefix + "_" + name + "_VECTOR", SourceType.ANALYSIS);
			}
		}
		if (mirroredFrom != null) {
			return;
		}
		for (int index = 1; index < 48; index++) {
			monitor.checkCancelled();
			String name = vectorName(index);
			if (name == null) {
				continue;
			}
			var slot = vectors.add(index * 4L);
			var target = vectors.getAddressSpace().getAddress(readLongword(memory, slot));
			if (index == 1 && (target.getOffset() & 1) == 0 && firmware.contains(target) &&
				firmware.getEnd().subtract(target) >= 1 && memory.getShort(target) != (short) 0xffff) {
				clearResetPlaceholder(program, firmware, target, monitor);
			}
			if (!canSeedCode(program, firmware, target) ||
				Short.toUnsignedInt(memory.getShort(target)) == 0xffff) {
				continue;
			}
			if (index > 1) {
				label(program, target, prefix + "_" + name, SourceType.ANALYSIS);
			}
			handlers.add(target);
		}
	}

	private static void clearResetPlaceholder(Program program, MemoryBlock firmware, Address target,
			TaskMonitor monitor) throws CancelledException {
		var listing = program.getListing();
		var data = listing.getDefinedDataAt(target);
		// Older analysis can infer an access size at the reset PC before discovering code.
		if (data == null || !(data.getDataType() instanceof Undefined) ||
			!firmware.isExecute() || !firmware.contains(data.getMaxAddress())) {
			return;
		}
		for (var reference : data.getReferencesFrom()) {
			if (reference.getSource() == SourceType.USER_DEFINED ||
				reference.getSource() == SourceType.IMPORTED) {
				return;
			}
		}
		listing.clearCodeUnits(target, data.getMaxAddress(), false, monitor);
	}

	static String vectorName(int index) {
		if (index < EXCEPTIONS.length) {
			return EXCEPTIONS[index];
		}
		if (index >= 32) {
			return "TRAP_" + (index - 32);
		}
		if (index == 24) {
			return "SPURIOUS_IRQ";
		}
		return index >= 25 ? "IRQ" + (index - 24) : null;
	}
}
