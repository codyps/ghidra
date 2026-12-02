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

import static com.codyps.ghidra.ticalc.TiPlusLinkServiceAnalyzer.*;

import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.app.services.*;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.FlowOverride;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.RefType;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** Resolves banked calls wherever analysis has already reached an RST 28h instruction. */
public class TiPlusBankCallAnalyzer extends AbstractAnalyzer {
	public TiPlusBankCallAnalyzer() {
		super("TI Plus Bank Calls", "Resolves verified B_CALL dispatch into physical ROM pages.",
			AnalyzerType.INSTRUCTION_ANALYZER);
		setPriority(AnalysisPriority.CODE_ANALYSIS);
		setDefaultEnablement(false);
		setSupportsOneTimeAnalysis(true);
	}

	@Override
	public boolean canAnalyze(Program program) {
		return model(program) != null;
	}

	private static TiCalculatorModel model(Program program) {
		if (!program.getLanguage().getProcessor().toString().equals("Z80")) {
			return null;
		}
		var title = program.getOptions(Program.PROGRAM_INFO)
			.getString(TiCalculatorLoader.MODEL_PROPERTY, "");
		for (var model : new TiCalculatorModel[] { TiCalculatorModel.TI83P,
			TiCalculatorModel.TI83PSE, TiCalculatorModel.TI84P, TiCalculatorModel.TI84PSE }) {
			if (model.displayName().equals(title)) {
				return model;
			}
		}
		return null;
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
			throws CancelledException {
		var model = model(program);
		var memory = program.getMemory();
		int mask = pageMask(model);
		var osTable = bank(memory, 0x7b & mask);
		var bootTable = bank(memory, mask);
		boolean usb = model == TiCalculatorModel.TI84P || model == TiCalculatorModel.TI84PSE;
		if (osTable == null || bootTable == null) {
			return true;
		}
		try {
			var dispatcher = verifiedDispatcher(program, usb);
			if (dispatcher == null) {
				return true;
			}
			int osLimit = findOsLimit(memory, osTable, usb ? 0x54ac : 0x50e9);
			int bootLimit = usb ? 0x810e : 0x80d5;
			var listing = program.getListing();
			var instructions = listing.getInstructions(set, true);
			var targets = new AddressSet();
			var continuations = new AddressSet();
			while (instructions.hasNext()) {
				monitor.checkCancelled();
				var instruction = instructions.next();
				if (!instruction.getMnemonicString().equalsIgnoreCase("RST") ||
					instruction.getLength() != 1 || instruction.getFlowOverride() != FlowOverride.NONE) {
					continue;
				}
				var at = instruction.getAddress();
				var block = memory.getBlock(at);
				if (block == null || block.isWrite() || !block.isExecute()) {
					continue;
				}
				var call = decodeBankCall(memory, block, osTable, bootTable, at, mask, osLimit, bootLimit);
				if (call == null || call.target() == null ||
					!memory.getLoadedAndInitializedAddressSet().contains(call.target()) ||
					!memory.getBlock(call.target()).isExecute()) {
					continue;
				}
				if (instruction.isFallThroughOverridden() &&
					!call.continuation().equals(instruction.getFallThrough())) {
					continue;
				}
				if (TiFlowEvidence.addReference(program, instruction, call.target(),
					RefType.COMPUTED_CALL)) {
					targets.add(call.target());
				}
				markOperands(listing, call, log);
				if (!instruction.isFallThroughOverridden()) {
					instruction.setFallThrough(call.continuation());
					continuations.add(call.continuation());
				}
			}
			var manager = AutoAnalysisManager.getAnalysisManager(program);
			if (!targets.isEmpty()) {
				manager.disassemble(targets);
				manager.createFunction(targets, false);
			}
			if (!continuations.isEmpty()) {
				manager.disassemble(continuations);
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
	private static int findOsLimit(Memory memory, MemoryBlock table, int maximum)
			throws MemoryAccessException {
		int value = 0x4000;
		for (; value <= maximum; value += 3) {
			var entry = table.getStart().add(value - 0x4000);
			int address = Short.toUnsignedInt(memory.getShort(entry));
			int page = Byte.toUnsignedInt(memory.getByte(entry.add(2)));
			if (address == 0 || address >= 0x8000 || page >= 0x80 ||
				(address < 0x4000 && page != 0)) {
				break;
			}
		}
		return value - 3;
	}
}
