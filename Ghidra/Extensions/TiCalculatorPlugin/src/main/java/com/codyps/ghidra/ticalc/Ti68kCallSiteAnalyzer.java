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
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.util.IntPropertyMap;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** Recovers a ROM call when the listing establishes an unambiguous table lookup. */
public class Ti68kCallSiteAnalyzer extends AbstractAnalyzer {
	public static final String ROM_CALL_INDEX = "TI AMS ROM Call Index";

	public Ti68kCallSiteAnalyzer() {
		super("TI 68k AMS Call Sites", "Resolves verified indirect AMS call sites.",
			AnalyzerType.INSTRUCTION_ANALYZER);
		setPriority(AnalysisPriority.REFERENCE_ANALYSIS.after());
		setDefaultEnablement(true);
	}

	@Override
	public boolean canAnalyze(Program program) {
		var model = model(program);
		return (model != null && model != Ti68kLoader.Model.TI92) ||
			TiNativeProgramLoader.isAmsApplication(program);
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
			throws CancelledException {
		try {
			var firmware = firmwareBlock(program);
			var os = osImage(program, model(program), firmware);
			var table = os == null ? null : romCallTable(program, os);
			var block = firmware == null ?
				program.getMemory().getBlock(TiNativeProgramLoader.PROGRAM_BLOCK) : firmware;
			if (block == null || (table == null && !TiNativeProgramLoader.isAmsApplication(program))) {
				return true;
			}
			var instructions = program.getListing()
				.getInstructions(set.intersectRange(block.getStart(), block.getEnd()), true);
			var entries = new AddressSet();
			while (instructions.hasNext()) {
				monitor.checkCancelled();
				var instruction = instructions.next();
				if (!instruction.getFlowType().isCall() || !instruction.getFlowType().isComputed()) {
					continue;
				}
				int index = indexOfCall(program, instruction);
				if (index < 0 || (table != null && index >= table.count())) {
					continue;
				}
				putIndex(program, instruction.getAddress(), index);
				if (table == null || Ti68kRomCallAnalyzer.isDataSlot(index)) {
					continue;
				}
				var target = Ti68kRomCallAnalyzer.target(program, table, index);
				if (canSeedCode(program, firmware, target) &&
					program.getMemory().getShort(target) != (short) 0xffff &&
					TiFlowEvidence.addReference(program, instruction, target, RefType.COMPUTED_CALL)) {
					entries.add(target);
				}
			}
			if (!entries.isEmpty()) {
				var manager = AutoAnalysisManager.getAnalysisManager(program);
				manager.disassemble(entries);
				manager.createFunction(entries, false);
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

	static void putIndex(Program program, Address address, int index) throws Exception {
		var manager = program.getUsrPropertyManager();
		IntPropertyMap property = manager.getIntPropertyMap(ROM_CALL_INDEX);
		if (property == null) {
			property = manager.createIntPropertyMap(ROM_CALL_INDEX);
		}
		property.add(address, index);
	}

	private static int indexOfCall(Program program, Instruction call) throws Exception {
		int opcode = word(program, call.getAddress());
		// JSR (An). JSR d16(An) calls the table storage itself, so it is excluded.
		if ((opcode & 0xfff8) != 0x4e90) {
			return -1;
		}
		int calleeRegister = opcode & 7;
		Instruction load = TiFlowEvidence.registerDefinition(program, call,
			addressRegister(program, calleeRegister));
		if (load == null) {
			return -1;
		}
		opcode = word(program, load.getAddress());
		// MOVEA.L (An),Am or MOVEA.L d16(An),Am.
		int mode = opcode & 0xf1f8;
		if ((mode != 0x2050 && mode != 0x2068) || ((opcode >> 9) & 7) != calleeRegister) {
			return -1;
		}
		int tableRegister = opcode & 7;
		int displacement = mode == 0x2050 ? 0 :
			word(program, load.getAddress().add(2));
		if (displacement >= 0x8000 || (displacement & 3) != 0) {
			return -1;
		}
		Instruction base = TiFlowEvidence.registerDefinition(program, load,
			addressRegister(program, tableRegister));
		if (base == null) {
			return -1;
		}
		opcode = word(program, base.getAddress());
		if (((opcode >> 9) & 7) != tableRegister) {
			return -1;
		}
		return switch (opcode & 0xf1ff) {
			case 0x2078 -> word(program, base.getAddress().add(2)) == ROM_CALL_POINTER ?
				displacement / 4 : -1;
			case 0x2079 -> readLongword(program.getMemory(), base.getAddress().add(2)) ==
				ROM_CALL_POINTER ? displacement / 4 : -1;
			default -> -1;
		};
	}

	private static Register addressRegister(Program program, int number) {
		return program.getRegister(number == 7 ? "SP" : "A" + number);
	}

	private static int word(Program program, Address at) throws Exception {
		return Short.toUnsignedInt(program.getMemory().getShort(at));
	}
}
