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

import ghidra.app.services.*;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.data.PointerDataType;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** Gives TRAP instructions references to their mutable exception vector slots in RAM. */
public class Ti68kTrapAnalyzer extends AbstractAnalyzer {
	public Ti68kTrapAnalyzer() {
		super("TI 68k Trap References", "Links TRAP instructions to their RAM vector slots.",
			AnalyzerType.INSTRUCTION_ANALYZER);
		setPriority(AnalysisPriority.REFERENCE_ANALYSIS);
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
		var ram = program.getMemory().getBlock("RAM");
		if (firmware == null || ram == null || ram.getStart().getOffset() != 0 ||
			ram.getSize() < 0xc0) {
			return true;
		}
		var references = program.getReferenceManager();
		var instructions = program.getListing()
			.getInstructions(set.intersect(new AddressSet(firmware.getStart(), firmware.getEnd())), true);
		try {
			while (instructions.hasNext()) {
				monitor.checkCancelled();
				var instruction = instructions.next();
				if (!instruction.getMnemonicString().equals("trap")) {
					continue;
				}
				var scalar = instruction.getScalar(0);
				if (scalar == null || scalar.getUnsignedValue() > 15) {
					continue;
				}
				long vector = scalar.getUnsignedValue();
				var slot = ram.getStart().add(0x80 + 4 * vector);
				defineData(program, slot, PointerDataType.dataType);
				label(program, slot, "RAM_TRAP_" + vector + "_VECTOR", SourceType.ANALYSIS);
				var from = instruction.getAddress();
				if (references.getReference(from, slot, CodeUnit.MNEMONIC) == null) {
					references.addMemoryReference(from, slot, RefType.READ, SourceType.ANALYSIS,
						CodeUnit.MNEMONIC);
				}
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
}
