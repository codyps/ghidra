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

import java.util.*;

import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.app.services.*;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.disassemble.Disassembler;
import ghidra.program.model.address.*;
import ghidra.program.model.lang.Processor;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.*;
import ghidra.program.model.symbol.*;
import ghidra.util.exception.CancelledException;
import ghidra.util.exception.InvalidInputException;
import ghidra.util.task.TaskMonitor;

/** Discovers model-specific link code after verifying its fixed-ROM gateway ABI. */
abstract class TiBankedLinkServiceAnalyzer extends AbstractAnalyzer {
	private final TiCalculatorModel model;
	private final int linkBank;
	private final String linkBlock;

	private static final String FAR_CALL =
		"e5 e5 f5 d5 e5 21 0b 00 39 56 2b 5e db 05 77 2b 36 ?? 2b 36 ?? " +
			"2b 2b 1a 13 77 23 1a 13 77 1a d3 05 e1 d1 f1 c9 e3 f5 7d d3 05 f1 e1 c9";

	protected record Routine(String name, String signature, String gatewayName) {
		Routine(String name, String signature) {
			this(name, signature, null);
		}
	}

	protected TiBankedLinkServiceAnalyzer(String name, TiCalculatorModel model, int bank) {
		super(name, "Finds verified link routines and their fixed-ROM gateways.", AnalyzerType.BYTE_ANALYZER);
		this.model = model;
		linkBank = bank;
		linkBlock = "WIN1_ROM_%02X".formatted(bank);
		setPriority(AnalysisPriority.DISASSEMBLY.after());
		setDefaultEnablement(false);
	}

	protected abstract List<Routine> routines(byte[] linkPage);

	protected Address linkCodeEnd(MemoryBlock page, Address lastEntry) {
		return lastEntry.add(6);
	}

	@Override
	public boolean canAnalyze(Program program) {
		return Processor.findOrPossiblyCreateProcessor("Z80").equals(program.getLanguage().getProcessor()) &&
			model.displayName().equals(program.getOptions(Program.PROGRAM_INFO)
				.getString(TiCalculatorLoader.MODEL_PROPERTY, null)) &&
			program.getMemory().getBlock(linkBlock) != null;
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
			throws CancelledException {
		var memory = program.getMemory();
		var page = memory.getBlock(linkBlock);
		Address fixedStart = program.getAddressFactory().getDefaultAddressSpace().getAddress(0);
		byte[] fixed = new byte[TiCalculatorModel.PAGE_SIZE];
		byte[] link = new byte[TiCalculatorModel.PAGE_SIZE];
		try {
			if (page == null || !page.isInitialized() || page.isWrite() ||
				memory.getBytes(fixedStart, fixed) != fixed.length ||
				memory.getBytes(page.getStart(), link) != link.length) {
				return false;
			}
		}
		catch (MemoryAccessException e) {
			log.appendMsg(getName(), e.getMessage());
			return false;
		}
		int dispatcher = uniqueMatch(fixed, FAR_CALL);
		if (dispatcher < 0 || word(fixed[dispatcher + 20], fixed[dispatcher + 17]) != dispatcher + 37) {
			log.appendMsg(getName(), "Fixed ROM bank-call dispatcher could not be verified");
			return false;
		}

		Map<Routine, Address> entries = new LinkedHashMap<>();
		Map<Routine, Address> gateways = new LinkedHashMap<>();
		List<Routine> routines = routines(link);
		for (Routine routine : routines) {
			monitor.checkCancelled();
			int offset = uniqueMatch(link, routine.signature());
			if (offset < 0) {
				log.appendMsg(getName(),
					"ROM page %X did not uniquely match %s".formatted(linkBank, routine.name()));
				return false;
			}
			Address entry = page.getStart().add(offset);
			entries.put(routine, entry);
			if (routine.gatewayName() != null) {
				long logical = entry.getOffset();
				int gateway = uniqueMatch(fixed, "cd %02x %02x %02x %02x %02x".formatted(
					dispatcher & 0xff, dispatcher >> 8, logical & 0xff, logical >> 8, linkBank));
				if (gateway < 0) {
					log.appendMsg(getName(), "Fixed ROM did not uniquely match " + routine.gatewayName());
					return false;
				}
				gateways.put(routine, fixedStart.add(gateway));
			}
		}

		Disassembler disassembler = Disassembler.getDisassembler(program, monitor,
			message -> log.appendMsg(getName(), message));
		AddressSet defined = new AddressSet();
		Address last = linkCodeEnd(page, entries.get(routines.getLast()));
		AddressSet linkRange = new AddressSet(page.getStart(), last);
		for (var entry : entries.entrySet()) {
			monitor.checkCancelled();
			Address start = entry.getValue();
			label(program, start, entry.getKey().name(), log);
			if (program.getListing().getInstructionAt(start) == null) {
				defined.add(disassembler.disassemble(start, linkRange, true));
			}
		}
		label(program, fixedStart.add(dispatcher), "LinkBankCallDispatcher", log);
		for (var gateway : gateways.entrySet()) {
			monitor.checkCancelled();
			Address at = gateway.getValue();
			label(program, at, gateway.getKey().gatewayName(), log);
			if (program.getListing().getInstructionAt(at) == null) {
				defined.add(disassembler.disassemble(at, new AddressSet(at, at.add(2)), false));
			}
			Instruction call = program.getListing().getInstructionAt(at);
			if (call != null && !call.isFallThroughOverridden() &&
				call.getFlowOverride() == FlowOverride.NONE && call.getFlowType().isCall()) {
				// This gateway consumes its three-byte descriptor and returns to the outer caller.
				call.setFlowOverride(FlowOverride.CALL_RETURN);
			}
			if (call == null || call.getFlowOverride() != FlowOverride.CALL_RETURN) {
				continue;
			}
			Address target = entries.get(gateway.getKey());
			if (Arrays.stream(call.getReferencesFrom()).noneMatch(r -> r.getToAddress().equals(target))) {
				program.getReferenceManager().addMemoryReference(at, target, RefType.COMPUTED_JUMP,
					SourceType.ANALYSIS, Reference.MNEMONIC);
			}
		}
		if (!defined.isEmpty()) {
			AutoAnalysisManager.getAnalysisManager(program).codeDefined(defined);
		}
		return true;
	}

	private void label(Program program, Address address, String name, MessageLog log) {
		var symbols = program.getSymbolTable();
		if (Arrays.stream(symbols.getSymbols(address)).anyMatch(s -> s.getName().equals(name))) {
			return;
		}
		try {
			symbols.createLabel(address, name, SourceType.ANALYSIS);
		}
		catch (InvalidInputException e) {
			log.appendMsg(getName(), e.getMessage());
		}
	}

	private static int word(byte low, byte high) {
		return (Byte.toUnsignedInt(high) << 8) | Byte.toUnsignedInt(low);
	}

	protected static int uniqueMatch(byte[] bytes, String signature) {
		String[] tokens = signature.split(" ");
		int[] pattern = Arrays.stream(tokens)
			.mapToInt(token -> token.equals("??") ? -1 : Integer.parseInt(token, 16)).toArray();
		int match = -1;
		scan: for (int offset = 0; offset <= bytes.length - pattern.length; offset++) {
			for (int i = 0; i < pattern.length; i++) {
				if (pattern[i] >= 0 && Byte.toUnsignedInt(bytes[offset + i]) != pattern[i]) {
					continue scan;
				}
			}
			if (match >= 0) {
				return -1;
			}
			match = offset;
		}
		return match;
	}
}
