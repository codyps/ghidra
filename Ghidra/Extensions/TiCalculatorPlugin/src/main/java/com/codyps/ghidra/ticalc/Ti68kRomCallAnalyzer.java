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

import java.util.HashSet;
import java.util.Map;
import java.util.Set;

import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.app.services.*;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.data.PointerDataType;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** Names documented AMS exports and seeds disassembly at callable exports. */
public class Ti68kRomCallAnalyzer extends AbstractAnalyzer {
	// Public AMS ABI indices documented by GCC4TI and TiEmu's misc/romcalls.lst.
	private static final Map<Integer, String> ROUTINES = Map.ofEntries(
		Map.entry(0x01e, "WinOpen"), Map.entry(0x051, "ngetchx"), Map.entry(0x052, "kbhit"),
		Map.entry(0x05c, "SymAdd"), Map.entry(0x05e, "SymDel"), Map.entry(0x060, "SymFind"),
		Map.entry(0x06c, "SymFindFirst"), Map.entry(0x086, "VarStore"),
		Map.entry(0x090, "HeapAlloc"), Map.entry(0x096, "HeapDeref"), Map.entry(0x097, "HeapFree"),
		Map.entry(0x09a, "HeapLock"), Map.entry(0x09d, "HeapRealloc"), Map.entry(0x09f, "HeapUnlock"),
		Map.entry(0x0c8, "EV_getc"), Map.entry(0x0ce, "EV_sendEvent"), Map.entry(0x0e2, "ST_busy"),
		Map.entry(0x0e6, "ST_helpMsg"), Map.entry(0x153, "ER_throwVar"), Map.entry(0x154, "ER_catch"),
		Map.entry(0x158, "EV_eventLoop"), Map.entry(0x15e, "AB_getGateArrayVersion"),
		Map.entry(0x17e, "GKeyIn"), Map.entry(0x187, "BitmapPut"), Map.entry(0x18f, "FontSetSys"),
		Map.entry(0x1a2, "PortSet"), Map.entry(0x1a7, "DrawLine"), Map.entry(0x1a8, "DrawPix"),
		Map.entry(0x1a9, "DrawStr"), Map.entry(0x1b4, "DlgMessage"),
		Map.entry(0x26a, "memcpy"), Map.entry(0x26b, "memmove"), Map.entry(0x26c, "strcpy"),
		Map.entry(0x270, "memcmp"), Map.entry(0x271, "strcmp"), Map.entry(0x27c, "memset"),
		Map.entry(0x27e, "strlen"), Map.entry(0x294, "OSReset"), Map.entry(0x296, "OSContrastUp"),
		Map.entry(0x297, "OSContrastDn"), Map.entry(0x29a, "off"), Map.entry(0x29b, "idle"),
		Map.entry(0x29c, "OSSetSR"), Map.entry(0x2ee, "push_quantum"),
		Map.entry(0x3ca, "push_parse_text"));

	private static final Map<Integer, String> DATA = Map.of(
		0x02f, "ScrRect", 0x109, "top_estack", 0x441, "HeapTable");

	public Ti68kRomCallAnalyzer() {
		super("TI 68k AMS ROM Calls", "Names AMS routines and data from documented ROM-call indices.",
			AnalyzerType.BYTE_ANALYZER);
		setPriority(AnalysisPriority.BLOCK_ANALYSIS.before());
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
			var os = osImage(program, model(program), firmwareBlock(program));
			if (os == null || !set.intersects(os.start(), os.end())) {
				return true;
			}
			var table = romCallTable(program, os);
			if (table == null) {
				return true;
			}
			var memory = program.getMemory();
			var pointer = table.start().getAddressSpace().getAddress(ROM_CALL_POINTER);
			if (memory.contains(pointer)) {
				defineData(program, pointer, PointerDataType.dataType);
				label(program, pointer, "AMS_ROM_CALL_TABLE_PTR", SourceType.ANALYSIS);
			}
			var entries = markRoutines(program, table, ROUTINES, SourceType.ANALYSIS, monitor);
			var ram = memory.getBlock("RAM");
			for (var entry : DATA.entrySet()) {
				monitor.checkCancelled();
				if (entry.getKey() >= table.count()) {
					continue;
				}
				var target = target(program, table, entry.getKey());
				if (ram != null && ram.contains(target) && target.getOffset() >= 0x100 &&
					program.getListing().getInstructionContaining(target) == null) {
					label(program, target, entry.getValue(), SourceType.ANALYSIS);
				}
			}
			if (!entries.isEmpty()) {
				var manager = AutoAnalysisManager.getAnalysisManager(program);
				manager.disassemble(entries);
				manager.createFunction(entries, false);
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

	static AddressSet markRoutines(Program program, RomCallTable table, Map<Integer, String> names,
			SourceType source, TaskMonitor monitor) throws Exception {
		var firmware = firmwareBlock(program);
		var memory = program.getMemory();
		Set<Long> seen = new HashSet<>();
		Set<Long> shared = new HashSet<>();
		for (int i = 0; i < table.count(); i++) {
			monitor.checkCancelled();
			long value = readLongword(memory, table.slot(i));
			if (!seen.add(value)) {
				shared.add(value);
			}
		}

		var entries = new AddressSet();
		for (var entry : names.entrySet()) {
			monitor.checkCancelled();
			if (entry.getKey() >= table.count()) {
				continue;
			}
			var target = target(program, table, entry.getKey());
			if (shared.contains(target.getOffset()) || !canSeedCode(program, firmware, target) ||
				Short.toUnsignedInt(memory.getShort(target)) == 0xffff) {
				continue;
			}
			label(program, target, entry.getValue(), source);
			program.getSymbolTable().addExternalEntryPoint(target);
			entries.add(target);
		}
		return entries;
	}

	static boolean isDataSlot(int index) {
		return DATA.containsKey(index);
	}

	static String routineName(int index) {
		return ROUTINES.get(index);
	}

	static Address target(Program program, RomCallTable table, int index)
			throws MemoryAccessException {
		return table.start().getAddressSpace()
			.getAddress(readLongword(program.getMemory(), table.slot(index)));
	}
}
