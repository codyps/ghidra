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

import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.app.services.*;
import ghidra.app.util.importer.MessageLog;
import ghidra.framework.options.Options;
import ghidra.program.model.address.*;
import ghidra.program.disassemble.Disassembler;
import ghidra.program.model.lang.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.*;
import ghidra.program.model.pcode.*;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.*;
import ghidra.program.model.util.ObjectPropertyMap;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** Resolves Z80 bank-port writes to the bank overlay blocks created by the loader. */
public class TiBankSwitchAnalyzer extends AbstractAnalyzer {
	private static final String NAME = "TI Calculator Bank Switches";
	private static final String DESCRIPTION =
		"Finds TI calculator bank-port writes and adds references to resolvable bank overlays.";
	private static final int MAX_VALUE_DEPTH = 64;
	private static final int MAX_STACK_DEPTH = 256;
	private static final int MAX_NESTED_RESOLUTIONS = 8;
	private static final int MAX_VALUES = 32;
	private static final int MAX_DECODE_VALUES = 64;
	private static final int MAX_SUMMARY_BYTES = 128;
	private static final int MAX_DESCRIBED_VALUES = 8;
	private static final String BANK_EFFECT_PREFIX = "TI bank effect:";
	private static final String BANK_ACCESS_PREFIX = "TI banked ";
	private static final String IY_RECOVERY_OPTION = "TI-OS IY recovery";
	private IyRecoveryMode iyRecoveryMode = IyRecoveryMode.AUTO;

	public enum IyRecoveryMode {
		OFF("Proof only"),
		AUTO("Auto-detect TI-OS"),
		ASSUME_TI_OS("Assume TI-OS ABI");

		private final String display;

		IyRecoveryMode(String display) {
			this.display = display;
		}

		@Override
		public String toString() {
			return display;
		}
	}

	public TiBankSwitchAnalyzer() {
		super(NAME, DESCRIPTION, AnalyzerType.INSTRUCTION_ANALYZER);
		setPriority(AnalysisPriority.REFERENCE_ANALYSIS.after());
		setDefaultEnablement(true);
	}

	TiBankSwitchAnalyzer(IyRecoveryMode iyRecoveryMode) {
		this();
		this.iyRecoveryMode = iyRecoveryMode;
	}

	@Override
	public void registerOptions(Options options, Program program) {
		options.registerOption(IY_RECOVERY_OPTION, iyRecoveryMode, null,
			"Controls recovery of the official TI-OS IY flags-base convention. AUTO requires " +
				"a matching LD IY,flags instruction; reset state remains unknown.");
		optionsChanged(options, program);
	}

	@Override
	public void optionsChanged(Options options, Program program) {
		iyRecoveryMode = options.getEnum(IY_RECOVERY_OPTION, iyRecoveryMode);
	}

	@Override
	public boolean canAnalyze(Program program) {
		String model = program.getOptions(Program.PROGRAM_INFO)
				.getString(TiCalculatorLoader.MODEL_PROPERTY, null);
		return model != null &&
			Processor.findOrPossiblyCreateProcessor("Z80").equals(program.getLanguage().getProcessor());
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
			throws CancelledException {
		String modelName = program.getOptions(Program.PROGRAM_INFO)
				.getString(TiCalculatorLoader.MODEL_PROPERTY, "");
		TiCalculatorModel model;
		try {
			model = TiCalculatorModel.parse(modelName);
		}
		catch (IllegalArgumentException e) {
			return false;
		}

		Set<Address> restoreStubEntries = discoverRestoreStubs(program, model, monitor, log);
		boolean tiOsIyConvention = iyRecoveryMode == IyRecoveryMode.ASSUME_TI_OS ||
			(iyRecoveryMode == IyRecoveryMode.AUTO && hasTiOsIyInitialization(program, model));
		PcodeValueResolver resolver =
			new PcodeValueResolver(program, restoreStubEntries, model, tiOsIyConvention, monitor);
		Map<Address, BankWriteEffect> bankWriteEffects = new HashMap<>();
		// Rebuild the complete effect map on each invocation. Overlay disassembly can cause
		// the instruction analyzer to be reinvoked with only the newly defined address set;
		// retaining only that subset would lose the mapper writes that made it reachable.
		InstructionIterator instructions = program.getListing().getInstructions(true);
		for (Instruction instruction : instructions) {
			monitor.checkCancelled();
			List<PcodeOp> outputs = ioStores(program, instruction);
			if (outputs.isEmpty()) {
				continue;
			}
			clearPreviousMarkup(program, instruction);

			ValueSet ports = ValueSet.empty();
			ValueSet values = ValueSet.empty();
			for (PcodeOp output : outputs) {
				ports = ports.union(resolver.resolveAt(instruction, output.getInput(1), output));
				values = values.union(resolver.resolveAt(instruction, output.getInput(2), output));
			}
			List<Integer> bankPorts = ports.referenceValues().stream()
				.filter(model::isBankControlPort)
				.sorted()
				.toList();
			if (bankPorts.isEmpty()) {
				continue;
			}

			boolean ti83SplitRestore =
				isTi83SplitMappingRestore(program, instruction, model);
			if (ti83SplitRestore) {
				values = ValueSet.savedMappingFromStack();
			}
			LinkedHashSet<TiCalculatorModel.BankSelection> selections = new LinkedHashSet<>();
			for (int port : bankPorts) {
				for (int value : values.decodeValues()) {
					selections.addAll(model.decodeBankWrite(port, value));
				}
			}
			RestoreKind restoreKind = ports.possibleValues().size() == 1 ?
				values.restoreKind(bankPorts, model) : RestoreKind.NONE;
			Set<Integer> decodedValues = values.decodeValues();
			boolean completeValues = ports.possibleValues().size() == 1 &&
				decodedValues.size() == values.possibleValues().size();
			if (!completeValues) {
				selections.clear();
			}
			bankWriteEffects.put(instruction.getMinAddress(),
				new BankWriteEffect(bankPorts, decodedValues, completeValues, selections,
					restoreKind, bankWriteProvenance(bankPorts, values.origins()),
					values.origins().stream().filter(origin -> origin.startsWith("bank-read@"))
						.map(origin -> origin.substring("bank-read@".length())).collect(
							java.util.stream.Collectors.toSet())));
			markupSelections(program, instruction, bankPorts,
				ports.hasUnlistedPossibilities(), values,
				selections, restoreKind);
			if (restoreKind != RestoreKind.NONE) {
				markRestoringFunction(program, instruction,
					ti83SplitRestore ? List.of(0, 2) : bankPorts, restoreKind);
			}
		}
		new MapperStateAnalyzer(program, model, bankWriteEffects, resolver, tiOsIyConvention,
			monitor, log).analyze();
		return true;
	}

	private static boolean hasTiOsIyInitialization(Program program, TiCalculatorModel model) {
		Register iy = program.getRegister("IY");
		AddressSpace defaultSpace = program.getAddressFactory().getDefaultAddressSpace();
		if (iy == null) {
			return false;
		}
		InstructionIterator instructions = program.getListing().getInstructions(true);
		while (instructions.hasNext()) {
			Instruction instruction = instructions.next();
			if (!"LD".equalsIgnoreCase(instruction.getMnemonicString())) {
				continue;
			}
			Register destination = registerOperand(instruction, 0);
			Integer value = scalarOperand(instruction, 1);
			Address address = instruction.getMinAddress();
			if (address.getAddressSpace().equals(defaultSpace) &&
				address.getUnsignedOffset() < TiCalculatorModel.PAGE_SIZE && destination != null &&
				destination.equals(iy) && value != null &&
				(value & 0xffff) == model.tiOsIyBase()) {
				return true;
			}
		}
		return false;
	}

	private static List<PcodeOp> ioStores(Program program, Instruction instruction) {
		AddressSpace io = program.getAddressFactory().getAddressSpace("io");
		if (io == null) {
			return List.of();
		}
		List<PcodeOp> result = new ArrayList<>();
		for (PcodeOp op : instruction.getPcode()) {
			if (op.getOpcode() != PcodeOp.STORE || op.getNumInputs() != 3 ||
				!op.getInput(0).isConstant()) {
				continue;
			}
			AddressSpace storeSpace = program.getAddressFactory()
					.getAddressSpace((int) op.getInput(0).getOffset());
			if (io.equals(storeSpace)) {
				result.add(op);
			}
		}
		return result;
	}

	private static boolean isCpuCall(Instruction instruction) {
		return TiPcodeAbstractInterpreter.isCpuCall(instruction);
	}

	static Address[] instructionFlows(Instruction instruction) {
		Address[] flows = instruction.getFlows();
		if (flows.length != 0) return flows;
		// Rebuilding bank-qualified references must not erase the encoded CPU
		// destination before queued reference analysis runs again.
		Address[] encoded = instruction.getDefaultFlows();
		return encoded == null ? new Address[0] : Arrays.stream(encoded)
			.filter(address -> address != null && !address.equals(Address.NO_ADDRESS))
			.toArray(Address[]::new);
	}

	private static Integer scalarOperand(Instruction instruction, int operand) {
		if (instruction.getNumOperands() <= operand) {
			return null;
		}
		for (Object object : instruction.getOpObjects(operand)) {
			if (object instanceof Scalar scalar) {
				return (int) scalar.getUnsignedValue();
			}
		}
		return null;
	}

	private static Register registerOperand(Instruction instruction, int operand) {
		if (instruction.getNumOperands() <= operand) {
			return null;
		}
		for (Object object : instruction.getOpObjects(operand)) {
			if (object instanceof Register register) {
				return register;
			}
		}
		return null;
	}

	private static boolean isTi83SplitMappingRestore(Program program, Instruction output,
			TiCalculatorModel model) {
		if (model != TiCalculatorModel.TI83 || !"OUT".equalsIgnoreCase(output.getMnemonicString()) ||
			!Objects.equals(scalarOperand(output, 0), 2)) {
			return false;
		}
		Register accumulator = program.getRegister("A");
		Register pair = program.getRegister("AF");
		if (accumulator == null || pair == null ||
			!accumulator.equals(registerOperand(output, 1))) {
			return false;
		}

		Listing listing = program.getListing();
		Instruction clearModeBit = contiguousInstructionBefore(listing, output);
		Instruction restorePair = clearModeBit == null ? null :
			contiguousInstructionBefore(listing, clearModeBit);
		if (clearModeBit == null || !"RES".equalsIgnoreCase(clearModeBit.getMnemonicString()) ||
			!Objects.equals(scalarOperand(clearModeBit, 0), 4) ||
			!accumulator.equals(registerOperand(clearModeBit, 1)) || restorePair == null ||
			!"POP".equalsIgnoreCase(restorePair.getMnemonicString()) ||
			!pair.equals(registerOperand(restorePair, 0))) {
			return false;
		}

		Instruction current = restorePair;
		for (int i = 0; i < 12; i++) {
			current = listing.getInstructionBefore(current.getMinAddress());
			if (current == null ||
				output.getMinAddress().subtract(current.getMinAddress()) > 24) {
				return false;
			}
			if (!"PUSH".equalsIgnoreCase(current.getMnemonicString()) ||
				!pair.equals(registerOperand(current, 0))) {
				continue;
			}
			return containsTi83ModeRestore(program, current.getMinAddress(),
				restorePair.getMinAddress(), accumulator);
		}
		return false;
	}

	private static Instruction contiguousInstructionBefore(Listing listing,
			Instruction instruction) {
		Instruction previous = listing.getInstructionBefore(instruction.getMinAddress());
		return previous != null && Objects.equals(previous.getFallThrough(),
			instruction.getMinAddress()) ? previous : null;
	}

	private static boolean containsTi83ModeRestore(Program program, Address start, Address end,
			Register accumulator) {
		boolean testsModeBit = false;
		Set<Integer> modeValues = new HashSet<>();
		InstructionIterator instructions = program.getListing()
			.getInstructions(new AddressSet(start, end), true);
		while (instructions.hasNext()) {
			Instruction instruction = instructions.next();
			if ("BIT".equalsIgnoreCase(instruction.getMnemonicString()) &&
				Objects.equals(scalarOperand(instruction, 0), 4) &&
				accumulator.equals(registerOperand(instruction, 1))) {
				testsModeBit = true;
			}
			if ("OUT".equalsIgnoreCase(instruction.getMnemonicString()) &&
				Objects.equals(scalarOperand(instruction, 0), 0)) {
				Instruction load = contiguousInstructionBefore(program.getListing(), instruction);
				if (load == null || !"LD".equalsIgnoreCase(load.getMnemonicString()) ||
					!accumulator.equals(registerOperand(load, 0))) {
					return false;
				}
				Integer value = scalarOperand(load, 1);
				if (value == null) {
					return false;
				}
				modeValues.add(value);
			}
		}
		return testsModeBit && modeValues.equals(Set.of(0xc0, 0xd0));
	}

	private static Set<Address> discoverRestoreStubs(Program program, TiCalculatorModel model,
			TaskMonitor monitor, MessageLog log) throws CancelledException {
		Set<Address> entries = new LinkedHashSet<>();
		Listing listing = program.getListing();
		InstructionIterator instructions = listing.getInstructions(true);
		while (instructions.hasNext()) {
			monitor.checkCancelled();
			Instruction push = instructions.next();
			if (!"PUSH".equalsIgnoreCase(push.getMnemonicString())) {
				continue;
			}
			Register pushedRegister = registerOperand(push, 0);
			Instruction load = listing.getInstructionBefore(push.getMinAddress());
			if (load == null || !"LD".equalsIgnoreCase(load.getMnemonicString()) ||
				!Objects.equals(load.getFallThrough(), push.getMinAddress()) ||
				pushedRegister == null || !pushedRegister.equals(registerOperand(load, 0))) {
				continue;
			}
			Integer targetOffset = scalarOperand(load, 1);
			if (targetOffset == null) {
				continue;
			}
			Address target = program.getAddressFactory().getDefaultAddressSpace()
				.getAddress(targetOffset & 0xffffL);
			Integer port = restoreStubPort(program, target, model);
			if (port == null) {
				continue;
			}
			CodeUnit existing = listing.getCodeUnitContaining(target);
			if (existing instanceof Data data && data.isDefined()) {
				log.appendMsg(NAME, "Saved-bank return target %s conflicts with defined data"
					.formatted(target));
				continue;
			}

			AddressSet stubSet = new AddressSet(target, target.add(3));
			if (listing.getInstructionAt(target) == null) {
				AddressSet disassembled = Disassembler.getDisassembler(program, monitor,
					message -> log.appendMsg(NAME, message))
					.disassemble(target, stubSet);
				if (disassembled.isEmpty()) {
					log.appendMsg(NAME,
						"Could not disassemble saved-bank return stub at " + target);
					continue;
				}
				AutoAnalysisManager.getAnalysisManager(program).codeDefined(disassembled);
			}
			entries.add(target);
			String functionName = "TI_BANK_RESTORE_%02X_%04X".formatted(port,
				target.getUnsignedOffset());
			Function function = listing.getFunctionAt(target);
			if (function == null) {
				new CreateFunctionCmd(functionName, target, null, SourceType.ANALYSIS)
					.applyTo(program, monitor);
				function = listing.getFunctionAt(target);
			}
			markFunctionEffect(function,
				" restores bank port 0x%02X from the saved entry value before return."
					.formatted(port));
			markFunctionEffect(listing.getFunctionContaining(push.getMinAddress()),
				" preserves bank port 0x%02X through %s after the indirect callee returns."
					.formatted(port, functionName));
			addAnalysisReference(program, load, target);
			String comment = push.getComment(CommentType.EOL);
			if (comment == null || comment.startsWith("TI synthetic return ")) {
				push.setComment(CommentType.EOL,
					"TI synthetic return to %s; restores bank port 0x%02X"
						.formatted(functionName, port));
			}
		}
		return entries;
	}

	private static Integer restoreStubPort(Program program, Address target,
			TiCalculatorModel model) {
		try {
			if ((program.getMemory().getByte(target) & 0xff) != 0xf1 ||
				(program.getMemory().getByte(target.add(1)) & 0xff) != 0xd3 ||
				(program.getMemory().getByte(target.add(3)) & 0xff) != 0xc9) {
				return null;
			}
			int port = program.getMemory().getByte(target.add(2)) & 0xff;
			return model.isBankControlPort(port) ? port : null;
		}
		catch (MemoryAccessException | AddressOutOfBoundsException e) {
			return null;
		}
	}

	private static void addAnalysisReference(Program program, Instruction from, Address target) {
		for (Reference reference : from.getReferencesFrom()) {
			if (reference.getToAddress().equals(target)) {
				return;
			}
		}
		program.getReferenceManager().addMemoryReference(from.getMinAddress(), target,
			RefType.DATA, SourceType.ANALYSIS, 1);
	}

	private static void markRestoringFunction(Program program, Instruction output,
			List<Integer> ports, RestoreKind restoreKind) {
		String portText = ports.stream().map(port -> "0x%02X".formatted(port))
			.collect(java.util.stream.Collectors.joining(", "));
		String portLabel = ports.size() == 1 ? "port" : "ports";
		markFunctionEffect(program.getListing().getFunctionContaining(output.getMinAddress()),
			" contains a saved-selector write to bank %s %s; whole-function preservation is not implied."
				.formatted(portLabel, portText));

		Instruction next = output;
		for (int i = 0; i < 4; i++) {
			Address fallThrough = next.getFallThrough();
			next = fallThrough == null ? null : program.getListing().getInstructionAt(fallThrough);
			if (next == null) {
				return;
			}
			if (next.getFlowType().isTerminal()) {
				String comment = next.getComment(CommentType.EOL);
				if (comment == null || comment.startsWith("TI bank mapping restored")) {
					next.setComment(CommentType.EOL,
						"TI bank mapping restored before return (%s %s)"
							.formatted(portLabel, portText));
				}
				return;
			}
			if (!ioStores(program, next).isEmpty()) {
				return;
			}
		}
	}

	private static void markFunctionEffect(Function function, String effect) {
		if (function == null) {
			return;
		}
		String comment = function.getRepeatableComment();
		if (comment == null || comment.startsWith(BANK_EFFECT_PREFIX)) {
			function.setRepeatableComment(BANK_EFFECT_PREFIX + effect);
		}
	}

	private static void clearPreviousMarkup(Program program, Instruction instruction) {
		String comment = instruction.getComment(CommentType.EOL);
		if (comment != null && comment.startsWith("TI bank ")) {
			instruction.setComment(CommentType.EOL, null);
		}
		ReferenceManager references = program.getReferenceManager();
		for (Reference reference : instruction.getReferencesFrom()) {
			if (reference.getSource() != SourceType.ANALYSIS ||
				!reference.getReferenceType().isData()) {
				continue;
			}
			var block = program.getMemory().getBlock(reference.getToAddress());
			if (block != null && block.getName().matches("WIN[123]_(ROM|RAM)_[0-9A-F]{2}")) {
				references.delete(reference);
			}
		}
	}

	private static void markupSelections(Program program, Instruction instruction,
			List<Integer> ports, boolean unknownPort, ValueSet values,
			Collection<TiCalculatorModel.BankSelection> selections,
			RestoreKind restoreKind) {
		List<String> targets = new ArrayList<>();
		Set<Address> referenced = new HashSet<>();
		for (TiCalculatorModel.BankSelection selection : selections) {
			String blockName = TiCalculatorLoader.overlayName(selection.window(), selection.page());
			var block = program.getMemory().getBlock(blockName);
			if (block == null) {
				continue;
			}
			Address target = block.getStart();
			if (referenced.add(target)) {
				program.getReferenceManager().addMemoryReference(instruction.getMinAddress(), target,
					RefType.DATA, SourceType.ANALYSIS, 0);
				targets.add(blockName);
			}
		}

		String portText = ports.size() == 1 ? "0x%02X".formatted(ports.get(0)) :
			"{%s}".formatted(ports.stream().map(value -> "0x%02X".formatted(value))
				.collect(java.util.stream.Collectors.joining(", ")));
		if (unknownPort) {
			portText += " or dynamic";
		}
		String valueText = values.describe();
		String suffix;
		if (restoreKind != RestoreKind.NONE) {
			suffix = " (restores saved selector; mapping requires save-site proof)";
		}
		else {
			suffix = targets.isEmpty() ? " (mapping state changed)" :
				targets.size() <= MAX_DESCRIBED_VALUES ? " -> " + String.join(", ", targets) :
					" -> " + targets.size() + " candidate overlays";
		}
		instruction.setComment(CommentType.EOL,
			"TI bank port %s = %s%s".formatted(portText, valueText, suffix));
	}

	private record BankWriteEffect(List<Integer> ports, Set<Integer> values,
			boolean completeValues,
			Set<TiCalculatorModel.BankSelection> selections, RestoreKind restoreKind,
			String provenance, Set<String> saveSites) {
		BankWriteEffect {
			ports = List.copyOf(ports);
			values = Set.copyOf(values);
			selections = Set.copyOf(selections);
			saveSites = Set.copyOf(saveSites);
		}

		SymbolicMapping dynamicMapping() {
			return SymbolicMapping.dynamic(provenance);
		}
	}

	private enum SymbolicMappingKind { ENTRY, SAVED, DYNAMIC }

	private record SymbolicMapping(SymbolicMappingKind kind, String provenance) {
		private static final SymbolicMapping ENTRY =
			new SymbolicMapping(SymbolicMappingKind.ENTRY, "");
		private static final SymbolicMapping SAVED =
			new SymbolicMapping(SymbolicMappingKind.SAVED, "");
		private static final SymbolicMapping DYNAMIC =
			new SymbolicMapping(SymbolicMappingKind.DYNAMIC, "");

		SymbolicMapping {
			provenance = provenance == null ? "" : provenance;
		}

		static SymbolicMapping dynamic(String provenance) {
			return provenance == null || provenance.isBlank() ? DYNAMIC :
				new SymbolicMapping(SymbolicMappingKind.DYNAMIC, provenance);
		}

	}

	private static String symbolicMappingName(SymbolicMapping mapping) {
		return switch (mapping.kind()) {
			case ENTRY -> "$entry";
			case SAVED -> "$saved";
			case DYNAMIC -> mapping.provenance().isEmpty() ? "$dynamic" :
				"$dynamic{" + mapping.provenance() + "}";
		};
	}

	private static String bankWriteProvenance(Collection<Integer> ports,
			Collection<String> origins) {
		String portText = ports.stream().map(port -> "p%02X".formatted(port & 0xff))
			.sorted().collect(java.util.stream.Collectors.joining("+"));
		List<String> sources = origins.stream().map(TiBankSwitchAnalyzer::compactBankOrigin)
			.filter(value -> !value.isBlank()).distinct().sorted().toList();
		return sources.isEmpty() ? portText : portText + ":" + String.join("|", sources);
	}

	private static String compactBankOrigin(String origin) {
		String result = origin == null ? "" : origin.trim();
		if (result.startsWith("runtime byte (") && result.endsWith(")")) {
			result = result.substring("runtime byte (".length(), result.length() - 1);
			if (result.startsWith("0x")) {
				result = "mem@" + result;
			}
		}
		else if (result.startsWith("runtime byte ")) {
			result = result.substring("runtime byte ".length());
		}
		result = result.replace("abstract memory/stack value", "memory-stack");
		return result.replaceAll("[^A-Za-z0-9_.@+-]+", "_");
	}

	private record MapperValue(Set<TiCalculatorModel.Page> pages,
			Set<SymbolicMapping> symbolic) {
		MapperValue {
			pages = Set.copyOf(pages);
			symbolic = Set.copyOf(symbolic);
		}

		static MapperValue concrete(TiCalculatorModel.Page page) {
			return new MapperValue(Set.of(page), Set.of());
		}

		static MapperValue symbolic(SymbolicMapping value) {
			return new MapperValue(Set.of(), Set.of(value));
		}

		MapperValue merge(MapperValue other) {
			if (this == other || equals(other)) return this;
			LinkedHashSet<TiCalculatorModel.Page> mergedPages = new LinkedHashSet<>(pages);
			mergedPages.addAll(other.pages);
			LinkedHashSet<SymbolicMapping> mergedSymbolic = new LinkedHashSet<>(symbolic);
			mergedSymbolic.addAll(other.symbolic);
			if (mergedPages.size() + mergedSymbolic.size() > MAX_VALUES) {
				return null;
			}
			return new MapperValue(mergedPages, mergedSymbolic);
		}
	}

	private record MapperState(Map<Integer, MapperValue> mappings,
			Map<Integer, MapperValue> entryMappings,
			Map<Integer, Set<Integer>> mapperRegisters,
			Map<Integer, MapperValue> flashLatches, Set<Integer> flashModes,
			Map<Integer, Set<Integer>> entryMapperRegisters,
			Map<Integer, MapperValue> entryFlashLatches, Set<Integer> entryFlashModes) {
		MapperState {
			mappings = Map.copyOf(mappings);
			entryMappings = Map.copyOf(entryMappings);
			mapperRegisters = copyRegisterMap(mapperRegisters);
			flashLatches = Map.copyOf(flashLatches);
			flashModes = Set.copyOf(flashModes);
			entryMapperRegisters = copyRegisterMap(entryMapperRegisters);
			entryFlashLatches = Map.copyOf(entryFlashLatches);
			entryFlashModes = Set.copyOf(entryFlashModes);
		}

		private static Map<Integer, Set<Integer>> copyRegisterMap(
				Map<Integer, Set<Integer>> registers) {
			Map<Integer, Set<Integer>> result = new HashMap<>();
			registers.forEach((port, values) -> result.put(port, Set.copyOf(values)));
			return Map.copyOf(result);
		}

		static MapperState reset(TiCalculatorModel model) {
			Map<Integer, MapperValue> mappings = new HashMap<>();
			for (int window : model.switchableWindows()) {
				mappings.put(window, MapperValue.concrete(model.resetPage(window)));
			}
			Map<Integer, MapperValue> latches = new HashMap<>();
			Map<Integer, Set<Integer>> registers = new HashMap<>();
			if (model.hasLegacyMapperLatches()) {
				for (int port : model.retainedMapperPorts()) {
					Integer value = model.resetMapperRegister(port);
					if (value != null) {
						registers.put(port, Set.of(value));
					}
				}
			}
			if (model.hasFlashMapperLatches()) {
				for (int port : List.of(5, 6, 7)) {
					TiCalculatorModel.Page page = model.resetFlashLatch(port);
					if (page != null) {
						latches.put(port, MapperValue.concrete(page));
					}
				}
			}
			Set<Integer> modes = model.hasFlashMapperLatches() ? Set.of(1) :
				model.hasLegacyMapperLatches() ? Set.of(0) : Set.of();
			return new MapperState(mappings, mappings, registers, latches, modes,
				registers, latches, modes);
		}

		static MapperState entry(TiCalculatorModel model) {
			Map<Integer, MapperValue> mappings = new HashMap<>();
			for (int window : model.switchableWindows()) {
				mappings.put(window, MapperValue.symbolic(SymbolicMapping.ENTRY));
			}
			Set<Integer> modes = model.hasRetainedMapperState() ? Set.of(0, 1) : Set.of();
			return new MapperState(mappings, mappings, Map.of(), Map.of(), modes,
				Map.of(), Map.of(), modes);
		}

		Set<TiCalculatorModel.Page> pages(int window) {
			MapperValue mapping = mappings.get(window);
			return mapping == null ? null : mapping.pages();
		}

		Set<SymbolicMapping> symbolic(int window) {
			MapperValue mapping = mappings.get(window);
			return mapping == null ? Set.of() : mapping.symbolic();
		}

		MapperState withEntrySnapshot() {
			return new MapperState(mappings, mappings, mapperRegisters, flashLatches, flashModes,
				mapperRegisters, flashLatches, flashModes);
		}

		MapperState inCallerFrame(MapperState caller) {
			return new MapperState(mappings, caller.entryMappings, mapperRegisters,
				flashLatches, flashModes, caller.entryMapperRegisters,
				caller.entryFlashLatches, caller.entryFlashModes);
		}

		MapperState apply(BankWriteEffect effect, TiCalculatorModel model) {
			if (effect.restoreKind() != RestoreKind.NONE) {
				return applyRestore(effect, model);
			}
			if (model.hasFlashMapperLatches()) {
				return applyFlash(effect, model);
			}
			if (model.hasLegacyMapperLatches()) {
				return applyLegacy(effect, model);
			}
			if (effect.selections().isEmpty()) {
				return invalidatePorts(effect.ports(), model, effect.dynamicMapping());
			}
			Map<Integer, MapperValue> result = new HashMap<>(mappings);
			Map<Integer, LinkedHashSet<TiCalculatorModel.Page>> selected = new HashMap<>();
			for (TiCalculatorModel.BankSelection selection : effect.selections()) {
				selected.computeIfAbsent(selection.window(), ignored -> new LinkedHashSet<>())
					.add(selection.page());
			}
			selected.forEach((window, values) -> {
				if (values.size() <= MAX_VALUES) {
					result.put(window, new MapperValue(values, Set.of()));
				}
				else {
					result.put(window, MapperValue.symbolic(effect.dynamicMapping()));
				}
			});
			return new MapperState(result, entryMappings, mapperRegisters, flashLatches,
				flashModes, entryMapperRegisters, entryFlashLatches, entryFlashModes);
		}

		private MapperState applyRestore(BankWriteEffect effect, TiCalculatorModel model) {
			Map<Integer, MapperValue> result = new HashMap<>(mappings);
			Map<Integer, Set<Integer>> registers = new HashMap<>(mapperRegisters);
			Map<Integer, MapperValue> latches = new HashMap<>(flashLatches);
			Set<Integer> modes = new LinkedHashSet<>(flashModes);
			LinkedHashSet<Integer> affected = new LinkedHashSet<>();
			for (int rawPort : effect.ports()) {
				int port = model.normalizedBankPort(rawPort);
				Arrays.stream(model.affectedWindows(port)).forEach(affected::add);
				if (model.hasLegacyMapperLatches()) {
					if (port == 4) {
						modes = effect.restoreKind() == RestoreKind.ENTRY ?
							new LinkedHashSet<>(entryFlashModes) :
							new LinkedHashSet<>(Set.of(0, 1));
					}
					else if (port == 0 || port == 2) {
						Set<Integer> entryValues = entryMapperRegisters.get(port);
						if (effect.restoreKind() == RestoreKind.ENTRY && entryValues != null) {
							registers.put(port, entryValues);
						}
						else {
							registers.remove(port);
						}
					}
				}
				else if (model.hasFlashMapperLatches()) {
					if (port == 4) {
						modes = effect.restoreKind() == RestoreKind.ENTRY ?
							new LinkedHashSet<>(entryFlashModes) :
							new LinkedHashSet<>(Set.of(0, 1));
					}
					else if (port >= 5 && port <= 7) {
						MapperValue entryValue = entryFlashLatches.get(port);
						if (effect.restoreKind() == RestoreKind.ENTRY && entryValue != null) {
							latches.put(port, entryValue);
						}
						else {
							latches.remove(port);
						}
					}
				}
			}

			for (int window : affected) {
				MapperValue restored;
				if (effect.restoreKind() == RestoreKind.SAVED) {
					restored = MapperValue.symbolic(SymbolicMapping.SAVED);
				}
				else if (model.hasLegacyMapperLatches()) {
					restored = recomputeLegacyWindow(window, modes, registers, model);
				}
				else if (model.hasFlashMapperLatches()) {
					restored = recomputeFlashWindow(window, modes, latches, model);
				}
				else {
					restored = entryMappings.get(window);
				}
				result.put(window, restored == null ?
					MapperValue.symbolic(SymbolicMapping.ENTRY) : restored);
			}
			return new MapperState(result, entryMappings, registers, latches, modes,
				entryMapperRegisters, entryFlashLatches, entryFlashModes);
		}

		private MapperState applyLegacy(BankWriteEffect effect, TiCalculatorModel model) {
			Map<Integer, Set<Integer>> registers = new HashMap<>(mapperRegisters);
			Set<Integer> modes = new LinkedHashSet<>(flashModes);
			for (int rawPort : effect.ports()) {
				int port = model.normalizedBankPort(rawPort);
				if (port == 4) {
					modes = effect.completeValues() && !effect.values().isEmpty() ?
						effect.values().stream().map(value -> value & 1)
							.collect(java.util.stream.Collectors.toCollection(LinkedHashSet::new)) :
						new LinkedHashSet<>(Set.of(0, 1));
					continue;
				}
				if (port != 2 && !(port == 0 && model == TiCalculatorModel.TI83)) {
					continue;
				}
				if (effect.completeValues() && !effect.values().isEmpty()) {
					LinkedHashSet<Integer> values = effect.values().stream()
						.map(value -> port == 0 ? value & 0x10 : value & 0xff)
						.collect(java.util.stream.Collectors.toCollection(LinkedHashSet::new));
					if (values.size() <= MAX_VALUES) {
						registers.put(port, values);
					}
					else {
						registers.remove(port);
					}
				}
				else {
					registers.remove(port);
				}
			}

			Map<Integer, MapperValue> result = new HashMap<>(mappings);
			for (int window : model.switchableWindows()) {
				MapperValue recomputed = recomputeLegacyWindow(window, modes, registers, model);
				result.put(window, recomputed == null ?
					MapperValue.symbolic(effect.dynamicMapping()) : recomputed);
			}
			return new MapperState(result, entryMappings, registers, flashLatches, modes,
				entryMapperRegisters, entryFlashLatches, entryFlashModes);
		}

		private static MapperValue recomputeLegacyWindow(int window, Set<Integer> modes,
				Map<Integer, Set<Integer>> registers, TiCalculatorModel model) {
			Set<Integer> port2Values = registers.get(2);
			Set<Integer> highValues = model == TiCalculatorModel.TI83 ? registers.get(0) : Set.of(0);
			if (modes.isEmpty()) {
				return null;
			}
			// Enumerate the finite hardware domain, including irrelevant unknown latches.
			// This preserves independently fixed windows and RAM selections.
			if (port2Values == null) {
				port2Values = java.util.stream.IntStream.range(0, 256).boxed()
					.collect(java.util.stream.Collectors.toSet());
			}
			if (highValues == null) {
				highValues = Set.of(0, 0x10);
			}
			LinkedHashSet<TiCalculatorModel.Page> pages = new LinkedHashSet<>();
			for (int mode : modes) {
				for (int port2 : port2Values) {
					for (int high : highValues) {
						TiCalculatorModel.Page page =
							model.legacyMappedPage(window, port2, mode, (high & 0x10) != 0 ? 8 : 0);
						if (page != null) {
							pages.add(page);
						}
					}
				}
			}
			return pages.isEmpty() || pages.size() > MAX_VALUES ? null :
				new MapperValue(pages, Set.of());
		}

		private MapperState applyFlash(BankWriteEffect effect, TiCalculatorModel model) {
			Map<Integer, MapperValue> latches = new HashMap<>(flashLatches);
			Set<Integer> modes = new LinkedHashSet<>(flashModes);
			LinkedHashSet<Integer> affected = new LinkedHashSet<>();
			LinkedHashSet<Integer> dynamic = new LinkedHashSet<>();
			for (int rawPort : effect.ports()) {
				int port = model.normalizedBankPort(rawPort);
				if (model.isMaskedHighPagePort(port)) {
					continue;
				}
				for (int window : model.affectedWindows(port)) {
					affected.add(window);
				}
				if (port == 4) {
					modes = effect.completeValues() && !effect.values().isEmpty() ?
						effect.values().stream().map(value -> value & 1)
							.collect(java.util.stream.Collectors.toCollection(LinkedHashSet::new)) :
						new LinkedHashSet<>(Set.of(0, 1));
					continue;
				}
				if (port < 5 || port > 7 || (port == 5 && model == TiCalculatorModel.TI83P)) {
					// Until high-page registers are modeled, a later mode write must not
					// resurrect low-page latch constants invalidated by them.
					if (port == 0x0e || port == 0x0f) {
						latches.replaceAll((key, value) -> MapperValue.symbolic(effect.dynamicMapping()));
					}
					for (int window : model.affectedWindows(port)) {
						dynamic.add(window);
					}
					continue;
				}
				LinkedHashSet<TiCalculatorModel.Page> pages = new LinkedHashSet<>();
				if (effect.completeValues()) {
					for (int value : effect.values()) {
						TiCalculatorModel.Page page = model.decodeFlashLatch(port, value);
						if (page != null) {
							pages.add(page);
						}
					}
				}
				if (!pages.isEmpty() && pages.size() <= MAX_VALUES) {
					latches.put(port, new MapperValue(pages, Set.of()));
				}
				else {
					latches.put(port, MapperValue.symbolic(effect.dynamicMapping()));
				}
			}

			Map<Integer, MapperValue> result = new HashMap<>(mappings);
			for (int window : affected) {
				if (dynamic.contains(window)) {
					result.put(window, MapperValue.symbolic(effect.dynamicMapping()));
					continue;
				}
				MapperValue recomputed = recomputeFlashWindow(window, modes, latches, model);
				if (recomputed == null) {
					result.put(window, MapperValue.symbolic(effect.dynamicMapping()));
				}
				else {
					result.put(window, recomputed);
				}
			}
			return new MapperState(result, entryMappings, mapperRegisters, latches, modes,
				entryMapperRegisters, entryFlashLatches, entryFlashModes);
		}

		private static MapperValue recomputeFlashWindow(int window, Set<Integer> modes,
				Map<Integer, MapperValue> latches, TiCalculatorModel model) {
			if (modes.isEmpty()) {
				return null;
			}
			MapperValue pageA = latches.get(6);
			MapperValue pageB = latches.get(7);
			MapperValue pageC = latches.get(5);
			LinkedHashSet<TiCalculatorModel.Page> result = new LinkedHashSet<>();
			LinkedHashSet<SymbolicMapping> symbolic = new LinkedHashSet<>();
			for (int mode : modes) {
				Set<TiCalculatorModel.Page> pagesA = pageA == null ? Set.of() : pageA.pages();
				Set<TiCalculatorModel.Page> pagesB = pageB == null ? Set.of() : pageB.pages();
				Set<TiCalculatorModel.Page> pagesC = pageC == null ? Set.of() : pageC.pages();
				if (window == 3 && mode == 0 && model == TiCalculatorModel.TI83P) {
					result.add(TiCalculatorModel.ram(0));
					continue;
				}
				boolean needsA = (mode == 0 && window == 1) ||
					(mode == 1 && (window == 1 || window == 2));
				boolean needsB = (mode == 0 && window == 2) ||
					(mode == 1 && window == 3);
				boolean needsC = mode == 0 && window == 3 && model != TiCalculatorModel.TI83P;
				MapperValue required = needsA ? pageA : needsB ? pageB : needsC ? pageC : null;
				if (required == null) {
					symbolic.add(SymbolicMapping.DYNAMIC);
					continue;
				}
				symbolic.addAll(required.symbolic());
				if (required.pages().isEmpty()) {
					continue;
				}
				Collection<TiCalculatorModel.Page> as = pagesA.isEmpty() ?
					Collections.singletonList(null) : pagesA;
				Collection<TiCalculatorModel.Page> bs = pagesB.isEmpty() ?
					Collections.singletonList(null) : pagesB;
				Collection<TiCalculatorModel.Page> cs = pagesC.isEmpty() ?
					Collections.singletonList(null) : pagesC;
				for (TiCalculatorModel.Page a : as) {
					for (TiCalculatorModel.Page b : bs) {
						for (TiCalculatorModel.Page c : cs) {
							TiCalculatorModel.Page page = model.flashMappedPage(window, mode, a, b, c);
							if (page != null) {
								result.add(page);
							}
						}
					}
				}
			}
			return result.size() + symbolic.size() > MAX_VALUES ?
				MapperValue.symbolic(SymbolicMapping.DYNAMIC) : new MapperValue(result, symbolic);
		}

		MapperState invalidate(int[] windows) {
			Map<Integer, MapperValue> result = new HashMap<>(mappings);
			for (int window : windows) {
				result.put(window, MapperValue.symbolic(SymbolicMapping.DYNAMIC));
			}
			return new MapperState(result, entryMappings, mapperRegisters, flashLatches,
				flashModes, entryMapperRegisters, entryFlashLatches, entryFlashModes);
		}

		MapperState invalidatePorts(Collection<Integer> ports, TiCalculatorModel model) {
			return invalidatePorts(ports, model, SymbolicMapping.DYNAMIC);
		}

		private MapperState invalidatePorts(Collection<Integer> ports, TiCalculatorModel model,
				SymbolicMapping dynamicMapping) {
			LinkedHashSet<Integer> windows = new LinkedHashSet<>();
			Map<Integer, Set<Integer>> registers = new HashMap<>(mapperRegisters);
			Map<Integer, MapperValue> latches = new HashMap<>(flashLatches);
			Set<Integer> modes = new LinkedHashSet<>(flashModes);
			for (int rawPort : ports) {
				int port = model.normalizedBankPort(rawPort);
				if (model.isMaskedHighPagePort(port)) {
					continue;
				}
				for (int window : model.affectedWindows(port)) {
					windows.add(window);
				}
				if (model.hasFlashMapperLatches()) {
					if (port == 4) {
						modes = new LinkedHashSet<>(Set.of(0, 1));
					}
					else if (port >= 5 && port <= 7) {
						latches.remove(port);
					}
					else if (port == 0x0e || port == 0x0f) {
						latches.clear();
					}
				}
				else if (model.hasLegacyMapperLatches()) {
					if (port == 4) {
						modes = new LinkedHashSet<>(Set.of(0, 1));
					}
					else if (port == 2 || port == 0) {
						registers.remove(port);
					}
				}
			}
			Map<Integer, MapperValue> result = new HashMap<>(mappings);
			windows.forEach(window ->
				result.put(window, MapperValue.symbolic(dynamicMapping)));
			return new MapperState(result, entryMappings, registers, latches, modes,
				entryMapperRegisters, entryFlashLatches, entryFlashModes);
		}

		MapperState merge(MapperState other, TiCalculatorModel model) {
			if (this == other || equals(other)) return this;
			Set<Integer> modes = new LinkedHashSet<>(flashModes);
			modes.addAll(other.flashModes);
			Set<Integer> entryModes = new LinkedHashSet<>(entryFlashModes);
			entryModes.addAll(other.entryFlashModes);
			return new MapperState(mergeMappings(mappings, other.mappings, model),
				mergeMappings(entryMappings, other.entryMappings, model),
				mergeRegisterMaps(mapperRegisters, other.mapperRegisters),
				mergeValueMaps(flashLatches, other.flashLatches), modes,
				mergeRegisterMaps(entryMapperRegisters, other.entryMapperRegisters),
				mergeValueMaps(entryFlashLatches, other.entryFlashLatches), entryModes);
		}

		private static Map<Integer, Set<Integer>> mergeRegisterMaps(
				Map<Integer, Set<Integer>> left, Map<Integer, Set<Integer>> right) {
			Map<Integer, Set<Integer>> result = new HashMap<>();
			for (Map.Entry<Integer, Set<Integer>> entry : left.entrySet()) {
				Set<Integer> otherValues = right.get(entry.getKey());
				if (otherValues == null) {
					continue;
				}
				LinkedHashSet<Integer> merged = new LinkedHashSet<>(entry.getValue());
				merged.addAll(otherValues);
				if (merged.size() <= MAX_VALUES) {
					result.put(entry.getKey(), merged);
				}
			}
			return result;
		}

		private static Map<Integer, MapperValue> mergeValueMaps(
				Map<Integer, MapperValue> left, Map<Integer, MapperValue> right) {
			Map<Integer, MapperValue> result = new HashMap<>();
			for (Map.Entry<Integer, MapperValue> entry : left.entrySet()) {
				MapperValue otherValue = right.get(entry.getKey());
				if (otherValue == null) {
					continue;
				}
				MapperValue merged = entry.getValue().merge(otherValue);
				if (merged != null) {
					result.put(entry.getKey(), merged);
				}
			}
			return result;
		}

		private static Map<Integer, MapperValue> mergeMappings(
				Map<Integer, MapperValue> leftMappings,
				Map<Integer, MapperValue> rightMappings, TiCalculatorModel model) {
			Map<Integer, MapperValue> result = new HashMap<>();
			for (int window : model.switchableWindows()) {
				MapperValue left = leftMappings.get(window);
				MapperValue right = rightMappings.get(window);
				if (left == null || right == null) {
					continue;
				}
				MapperValue merged = left.merge(right);
				if (merged != null) {
					result.put(window, merged);
				}
			}
			return result;
		}
	}

	private static final class MapperStateAnalyzer {
		private final Program program;
		private final TiCalculatorModel model;
		private final Map<Address, BankWriteEffect> bankWriteEffects;
		private final PcodeValueResolver resolver;
		private final boolean tiOsIyConvention;
		private final TaskMonitor monitor;
		private final MessageLog log;
		private final Listing listing;
		private final Disassembler disassembler;
		private final ReferenceManager references;
		private final AddressSpace defaultSpace;
		private final ObjectPropertyMap<TiBankedMemoryAccessInfo> accessProperties;
		private final Map<Address, MapperState> states = new HashMap<>();
		private final ArrayDeque<Address> work = new ArrayDeque<>();
		private final Map<Address, FunctionMapperEffect> functionMapperEffects = new HashMap<>();
		private final Map<MapperCallKey, MapperState> mapperCallSummaries = new HashMap<>();
		private final Set<Address> inspectedNewEffects = new HashSet<>();
		private final Map<Address, Set<Address>> computedFlows = new HashMap<>();
		private final Map<Address, Map<Address, MapperState>> syntheticFlows = new HashMap<>();
		private final Map<Address, Set<Address>> syntheticJumpTargets = new HashMap<>();
		private final Map<Address, Boolean> tailDispatchStubs = new HashMap<>();
		private final Map<Address, Set<String>> frontiers = new TreeMap<>();
		private final Map<Address, TiPcodeAbstractInterpreter.CopiedBootTransfer> copiedBootTransfers = new HashMap<>();
		private final Set<Address> queuedMapperWork = new HashSet<>();
		private int mapperSummaryWork;
		private long mapperSummaryBudgetExhaustions;
		private boolean discoveryExpanded;

		MapperStateAnalyzer(Program program, TiCalculatorModel model,
				Map<Address, BankWriteEffect> bankWriteEffects, PcodeValueResolver resolver,
				boolean tiOsIyConvention, TaskMonitor monitor,
				MessageLog log) {
			this.program = program;
			this.model = model;
			this.bankWriteEffects = bankWriteEffects;
			this.resolver = resolver;
			this.tiOsIyConvention = tiOsIyConvention;
			this.monitor = monitor;
			this.log = log;
			listing = program.getListing();
			disassembler = Disassembler.getDisassembler(program, monitor,
				message -> log.appendMsg(NAME, message));
			references = program.getReferenceManager();
			defaultSpace = program.getAddressFactory().getDefaultAddressSpace();
			accessProperties = TiBankedMemoryAnalysis.getOrCreateMap(program);
		}

		void analyze() throws CancelledException {
			clearOwnedTailDispatchCalls();
			clearOwnedComputedFlows();
			clearPreviousMarkup();
			accessProperties.clear();
			discoverMapperStates();
			TiPcodeAbstractInterpreter abstractInterpreter = runAbstractInterpreter();
			int rounds = 1;
			while (rounds < 8 && !abstractInterpreter.wasTruncated()) {
				boolean changed = discoveryExpanded;
				changed |= refineBankWriteEffects(abstractInterpreter);
				changed |= refineComputedFlows(abstractInterpreter);
				if (!changed) {
					break;
				}
				// The old interpreter's state graph is no longer needed once its facts
				// have been incorporated. Do not retain two complete graphs during rerun.
				abstractInterpreter = null;
				discoverMapperStates();
				abstractInterpreter = runAbstractInterpreter();
				rounds++;
			}
			program.getOptions(Program.PROGRAM_INFO).setInt("TI Analysis Refinement Rounds", rounds);
			if (rounds == 8) {
				log.appendMsg(NAME, "Joint flow/value refinement reached its round limit");
			}
			abstractInterpreter.analyzeFunctionContexts(tiOsIyConvention, model.tiOsIyBase(),
				model.resetProgramCounter());
			program.getOptions(Program.PROGRAM_INFO).setString("TI Abstract Execution Diagnostics",
				new TreeMap<>(abstractInterpreter.diagnostics()).toString());
			abstractInterpreter.flowFrontiers().forEach((address, reasons) ->
				frontiers.computeIfAbsent(address, k -> new TreeSet<>()).addAll(reasons));
			if (abstractInterpreter.wasTruncated()) {
				log.appendMsg(NAME,
					"P-code abstract execution reached its safety limit; " +
						"remaining results are conservative");
			}

			List<Address> analyzed = new ArrayList<>(states.keySet());
			analyzed.sort(Address::compareTo);
			for (Address address : analyzed) {
				monitor.checkCancelled();
				Instruction instruction = listing.getInstructionAt(address);
				if (instruction != null) {
					annotateReferences(instruction, states.get(address), abstractInterpreter);
				}
			}
			// Keep an independent denominator: disassembled but unvisited accesses are
			// explicit unknowns, not silently absent from the public property map.
			for (Instruction instruction : listing.getInstructions(true)) {
				monitor.checkCancelled();
				if (states.containsKey(instruction.getMinAddress())) {
					continue;
				}
				List<TiBankedMemoryAccessInfo.Access> missing = new ArrayList<>();
				PcodeOp[] ops = instruction.getPcode();
				for (int index = 0; index < ops.length; index++) {
					for (PcodeMemoryAccess access : pcodeMemoryAccesses(instruction, ops[index])) {
						List<Integer> literal = access.logicalValues() != null ?
							new ArrayList<>(access.logicalValues().values()) :
							access.pointer() != null && access.pointer().isConstant() ?
								List.of((int) access.pointer().getOffset() & 0xffff) : List.of();
						missing.add(new TiBankedMemoryAccessInfo.Access(index, Reference.MNEMONIC,
							access.kind(), access.role(), access.size(), access.indirect(),
							TiBankedMemoryAccessInfo.Resolution.UNKNOWN,
							TiBankedMemoryAccessInfo.Reason.UNREACHED, literal, List.of(), List.of()));
					}
				}
				if (!missing.isEmpty()) {
					accessProperties.add(instruction.getMinAddress(),
						new TiBankedMemoryAccessInfo(Map.of(), missing));
				}
			}
			publishComputedFlows();
			var frontierProperties = TiBankedMemoryAnalysis.stringMap(program,
				TiBankedMemoryAnalysis.FLOW_FRONTIERS);
			frontierProperties.clear();
			frontiers.forEach((address, reasons) -> frontierProperties.add(address, String.join(";", reasons)));
			program.getOptions(Program.PROGRAM_INFO).setLong("TI Backward Recovery Budget Exhaustions",
				resolver.budgetExhaustions);
			program.getOptions(Program.PROGRAM_INFO).setLong("TI Mapper Summary Budget Exhaustions",
				mapperSummaryBudgetExhaustions);
		}

		private void clearOwnedComputedFlows() {
			var owned = TiBankedMemoryAnalysis.stringMap(program, TiBankedMemoryAnalysis.COMPUTED_FLOWS);
			AddressIterator addresses = owned.getPropertyIterator();
			while (addresses.hasNext()) {
				Address source = addresses.next();
				for (String text : owned.getString(source).split(";")) {
					Address target = program.getAddressFactory().getAddress(text);
					for (Reference reference : references.getReferencesFrom(source)) {
						if (reference.getSource() == SourceType.ANALYSIS &&
							reference.getOperandIndex() == Reference.MNEMONIC &&
							reference.getReferenceType() == RefType.COMPUTED_JUMP &&
							reference.getToAddress().equals(target)) {
							references.delete(reference);
						}
					}
				}
			}
			owned.clear();
		}

		private void clearOwnedTailDispatchCalls() {
			var owned = TiBankedMemoryAnalysis.stringMap(program, TiBankedMemoryAnalysis.TAIL_DISPATCH_CALLS);
			AddressIterator addresses = owned.getPropertyIterator();
			List<Address> stale = new ArrayList<>();
			while (addresses.hasNext()) {
				Address address = addresses.next();
				Instruction call = listing.getInstructionAt(address);
				if (call != null && call.getFlowOverride() == FlowOverride.CALL_RETURN) {
					Address[] targets = instructionFlows(call);
					// Keep valid overrides untouched: clearing and reapplying one emits
					// analysis events forever, even though the resulting flow is identical.
					if ((model == TiCalculatorModel.TI85 || model == TiCalculatorModel.TI86) &&
						isCpuCall(call) && !call.getFlowType().isConditional() &&
						!call.isFallThroughOverridden() && targets.length == 1 &&
						tailDispatchStubs.computeIfAbsent(targets[0], this::isTailDispatchStub)) continue;
					call.setFlowOverride(FlowOverride.NONE);
				}
				stale.add(address);
			}
			stale.forEach(owned::remove);
		}

		private void markTailDispatchCall(Instruction call) {
			if ((model != TiCalculatorModel.TI85 && model != TiCalculatorModel.TI86) ||
				!isCpuCall(call) || call.getFlowType().isConditional() ||
				call.getFlowOverride() != FlowOverride.NONE || call.isFallThroughOverridden()) return;
			Address[] targets = instructionFlows(call);
			if (targets.length != 1 || !tailDispatchStubs.computeIfAbsent(targets[0], this::isTailDispatchStub)) return;
			call.setFlowOverride(FlowOverride.CALL_RETURN);
			TiBankedMemoryAnalysis.stringMap(program, TiBankedMemoryAnalysis.TAIL_DISPATCH_CALLS)
				.add(call.getMinAddress(), targets[0].toString());
		}

		private boolean isTailDispatchStub(Address entry) {
			// Verified fixed-ROM TI-85/86 calling conventions, not an instruction-name
			// interpreter. Both consume the descriptor's return slot and tail-transfer;
			// the longer form installs a bank-restoring continuation before doing so.
			if (isSwitchableWindow((int) (entry.getUnsignedOffset() / TiCalculatorModel.PAGE_SIZE))) return false;
			MemoryBlock block = program.getMemory().getBlock(entry);
			if (block == null || block.isWrite() || !block.isInitialized()) return false;
			byte[] direct = HexFormat.of().parseHex("e3f5d55e2356237ed305ebd1f1e3c9");
			byte[] restore = HexFormat.of().parseHex("e5e5f5d5e5210b0039562b5edb05772b36002b36002b2b1a1377231a13771ad305e1d1f1c9e3f57dd305f1e1c9");
			long continuation = entry.getUnsignedOffset() + 37;
			restore[17] = (byte) (continuation >> 8);
			restore[20] = (byte) continuation;
			for (byte[] expected : List.of(direct, restore)) {
				try {
					if (entry.getUnsignedOffset() % TiCalculatorModel.PAGE_SIZE + expected.length > TiCalculatorModel.PAGE_SIZE) continue;
					byte[] actual = new byte[expected.length];
					if (!block.contains(entry.add(expected.length - 1))) continue;
					if (program.getMemory().getBytes(entry, actual) == actual.length && Arrays.equals(actual, expected)) return true;
				}
				catch (MemoryAccessException | AddressOutOfBoundsException e) {
					return false;
				}
			}
			return false;
		}

		private void publishComputedFlows() {
			var owned = TiBankedMemoryAnalysis.stringMap(program, TiBankedMemoryAnalysis.COMPUTED_FLOWS);
			for (var entry : syntheticJumpTargets.entrySet()) {
				Instruction source = listing.getInstructionAt(entry.getKey());
				if (source == null || (!TiPcodeAbstractInterpreter.isCpuReturn(source) &&
					!source.getFlowType().isComputed())) continue;
				Set<String> created = new TreeSet<>();
				for (Address target : entry.getValue()) {
					boolean exists = Arrays.stream(references.getReferencesFrom(entry.getKey()))
						.anyMatch(r -> r.getToAddress().equals(target) && r.getReferenceType().isFlow());
					if (!exists) {
						Reference reference = references.addMemoryReference(entry.getKey(), target,
							RefType.COMPUTED_JUMP, SourceType.ANALYSIS, Reference.MNEMONIC);
						references.setPrimary(reference, false);
						created.add(target.toString());
					}
				}
				if (!created.isEmpty()) owned.add(entry.getKey(), String.join(";", created));
			}
			for (var entry : computedFlows.entrySet()) {
				MapperState state = states.get(entry.getKey());
				Instruction instruction = listing.getInstructionAt(entry.getKey());
				if (state == null || instruction == null) {
					continue;
				}
				Set<String> created = new TreeSet<>();
				for (Address logical : entry.getValue()) {
					for (Address target : mapTarget(logical, transfer(state, instruction))) {
						boolean exists = Arrays.stream(references.getReferencesFrom(entry.getKey()))
							.anyMatch(r -> r.getToAddress().equals(target) && r.getReferenceType().isFlow());
						if (!exists) {
							Reference reference = references.addMemoryReference(entry.getKey(), target,
								RefType.COMPUTED_JUMP, SourceType.ANALYSIS, Reference.MNEMONIC);
							references.setPrimary(reference, false);
							created.add(target.toString());
						}
					}
				}
				if (!created.isEmpty()) {
					owned.add(entry.getKey(), String.join(";", created));
				}
			}
		}

		private void discoverMapperStates() throws CancelledException {
			discoveryExpanded = false;
			states.clear();
			copiedBootTransfers.clear();
			frontiers.clear();
			work.clear();
			queuedMapperWork.clear();
			functionMapperEffects.clear();
			mapperCallSummaries.clear();
			Address reset = defaultSpace.getAddress(model.resetProgramCounter());
			seed(reset, MapperState.reset(model));
			// Keep useful analysis for truncated flash images and small test programs that
			// contain the fixed page at zero but omit the ASIC's 8000h reset entry.
			Address zero = defaultSpace.getAddress(0);
			if (program.getOptions(Program.PROGRAM_INFO)
					.getBoolean("TI Partial Image Reset At Zero", false) &&
				listing.getInstructionAt(reset) == null && listing.getInstructionAt(zero) != null) {
				seed(zero, MapperState.reset(model));
			}
			// RST 08h through RST 30h are ordinary software call targets and therefore
			// inherit the caller's mapper state.  Only RST 38h is also the maskable
			// interrupt entry point, which can be reached independently with whichever
			// mapping was active in interrupted code.
			if (model.resetProgramCounter() != 0x38) {
				seed(defaultSpace.getAddress(0x38), MapperState.entry(model));
			}

			while (!work.isEmpty()) {
				monitor.checkCancelled();
				Address address = work.removeFirst();
				queuedMapperWork.remove(address);
				Instruction instruction = listing.getInstructionAt(address);
				if (instruction == null) {
					continue;
				}
				MapperState before = states.get(address);
				markTailDispatchCall(instruction);
				MapperState after = transfer(before, instruction);
				var copied = copiedBootTransfer(instruction, before);
				copiedBootTransfers.remove(address);
				if (copied != null) {
					copiedBootTransfers.put(address, copied);
					after = afterCopiedBoot(after, copied);
					frontiers.computeIfAbsent(address, k -> new TreeSet<>()).add(
						"SUMMARIZED_COPIED_BOOT:" + defaultSpace.getAddress(copied.destination()) +
						"->" + defaultSpace.getAddress(copied.target()));
				}

				Address fallThrough = instruction.getFallThrough();
				if (fallThrough == null && isCpuCall(instruction)) {
					String tail = TiBankedMemoryAnalysis.stringMap(program,
						TiBankedMemoryAnalysis.TAIL_DISPATCH_CALLS).getString(address);
					frontiers.computeIfAbsent(address, k -> new TreeSet<>()).add(
						tail == null ? "CALL_WITHOUT_CONTINUATION" : "SUMMARIZED_TAIL_DISPATCH:" + tail);
				}
				if (fallThrough != null) {
					MapperState fallState = isCpuCall(instruction) ?
						stateAfterCall(instruction, after) : after;
					if (isCpuCall(instruction) &&
						instruction.getFlowType().isConditional()) {
						fallState = fallState.merge(before, model);
					}
					List<Address> mappedFallThrough = mapTarget(fallThrough, fallState);
					if (mappedFallThrough.isEmpty()) {
						frontiers.computeIfAbsent(address, k -> new TreeSet<>()).add(
							"UNKNOWN_FALLTHROUGH_MAPPING:" + fallThrough);
					}
					for (Address mapped : mappedFallThrough) {
						if (canDecodeFetch(mapped, fallState)) disassembleOverlayTarget(mapped);
						propagate(address, mapped, fallState);
					}
				}
				Set<Address> flowTargets = new LinkedHashSet<>(List.of(instructionFlows(instruction)));
				// A physical RET reference belongs to the context that proved it. Never
				// reinterpret it using a union of unrelated callers' current banks.
				if (TiPcodeAbstractInterpreter.isCpuReturn(instruction)) flowTargets.clear();
				if (copied != null) {
					flowTargets.clear();
					flowTargets.add(defaultSpace.getAddress(copied.target()));
				}
				flowTargets.addAll(computedFlows.getOrDefault(address, Set.of()));
				for (var flow : syntheticFlows.getOrDefault(address, Map.of()).entrySet()) {
					disassembleOverlayTarget(flow.getKey());
					propagate(address, flow.getKey(), flow.getValue());
				}
				if (instruction.getFlowType().isComputed() && instruction.getFlowType().isJump() && flowTargets.isEmpty()) {
					frontiers.computeIfAbsent(address, k -> new TreeSet<>()).add("UNKNOWN_COMPUTED_TARGET");
				}
				for (Address target : flowTargets) {
					List<Address> mappedTargets = mapTarget(target, after);
					if (mappedTargets.isEmpty()) {
						frontiers.computeIfAbsent(address, k -> new TreeSet<>()).add("UNKNOWN_TARGET_MAPPING:" + target);
					}
					for (Address mapped : mappedTargets) {
						if (canDecodeFetch(mapped, after)) disassembleOverlayTarget(mapped);
						propagate(address, mapped, isCpuCall(instruction) ?
							after.withEntrySnapshot() : after);
					}
				}
			}

		}

		private boolean refineComputedFlows(TiPcodeAbstractInterpreter interpreter) {
			boolean changed = false;
			for (var flow : interpreter.syntheticFlows()) {
				if (flow.publishJump()) syntheticJumpTargets.computeIfAbsent(flow.source(),
					k -> new HashSet<>()).add(flow.target());
				MapperState incoming = ((ContextMapping) flow.mapping()).state;
				Map<Address, MapperState> targets = syntheticFlows.computeIfAbsent(flow.source(), k -> new HashMap<>());
				MapperState previous = targets.get(flow.target());
				MapperState merged = previous == null ? incoming : previous.merge(incoming, model);
				if (!merged.equals(previous)) {
					targets.put(flow.target(), merged);
					MapperState reached = states.get(flow.target());
					changed |= reached == null || !reached.merge(atFetch(flow.target(), merged), model).equals(reached);
				}
			}
			var valueFrontiers = interpreter.flowFrontiers();
			for (var entry : interpreter.computedTargets().entrySet()) {
				if (!entry.getValue().isEmpty() && !valueFrontiers.getOrDefault(entry.getKey(), Set.of())
						.contains("UNKNOWN_COMPUTED_TARGET")) {
					frontiers.getOrDefault(entry.getKey(), new TreeSet<>()).remove("UNKNOWN_COMPUTED_TARGET");
				}
				Set<Address> targets = computedFlows.computeIfAbsent(entry.getKey(), k -> new LinkedHashSet<>());
				Instruction source = listing.getInstructionAt(entry.getKey());
				MapperState before = states.get(entry.getKey());
				MapperState incoming = source == null || before == null ? null : transfer(before, source);
				for (int value : entry.getValue()) {
					Address target = defaultSpace.getAddress(value);
					if (!targets.add(target)) continue;
					List<Address> mapped = incoming == null ? List.of() : mapTarget(target, incoming);
					// Forward execution already follows the edge inside its calling context.
					// Re-run the whole interpreter only if mapper reachability can grow.
					// Still retain the edge for publication and subsequent mapper rounds.
					changed |= mapped.isEmpty() || mapped.stream().anyMatch(address -> {
						MapperState previous = states.get(address);
						return previous == null || !previous.merge(atFetch(address, incoming), model).equals(previous);
					});
				}
			}
			return changed;
		}

		private TiPcodeAbstractInterpreter runAbstractInterpreter() throws CancelledException {
			TiPcodeAbstractInterpreter result = new TiPcodeAbstractInterpreter(program,
				this::resolveAbstractMemory, monitor);
			result.setCopiedBootTransfers(copiedBootTransfers);
			result.setMappingSeeds(root -> new ContextMapping(root.getUnsignedOffset() == 0x38 ?
				MapperState.entry(model) : MapperState.reset(model)));
			result.setFlowResolver((source, target) -> {
				MapperState state = source == null ? null : states.get(source);
				Instruction instruction = source == null ? null : listing.getInstructionAt(source);
				if (state == null || instruction == null) {
					return List.of();
				}
				MapperState after = transfer(state, instruction);
				var copied = copiedBootTransfers.get(source);
				return mapTarget(target, copied == null ? after : afterCopiedBoot(after, copied));
			});
			result.analyze(states.keySet(), analysisRoots(), tiOsIyConvention, model.tiOsIyBase());
			return result;
		}

		private final class ContextMapping implements TiPcodeAbstractInterpreter.ExecutionMapping {
			private final MapperState state;
			ContextMapping(MapperState state) { this.state = state; }
			@Override
			public ContextMapping merge(TiPcodeAbstractInterpreter.ExecutionMapping other) {
				MapperState merged = state.merge(((ContextMapping) other).state, model);
				return merged.equals(state) ? this : new ContextMapping(merged);
			}
			@Override
			public ContextMapping atFetch(Address address) {
				MapperState selected = MapperStateAnalyzer.this.atFetch(address, state);
				return selected.equals(state) ? this : new ContextMapping(selected);
			}
			@Override
			public ContextMapping write(Set<Integer> ports, Set<Integer> values,
					boolean unknownPort, boolean unknownValue) {
				List<Integer> bankPorts = (unknownPort ? java.util.stream.IntStream.range(0, 256).boxed() : ports.stream())
					.filter(model::isBankControlPort).map(model::normalizedBankPort).distinct().sorted().toList();
				if (bankPorts.isEmpty()) return this;
				if (unknownPort) return new ContextMapping(state.invalidatePorts(bankPorts, model, SymbolicMapping.DYNAMIC));
				MapperState result = ports.stream().anyMatch(port -> !model.isBankControlPort(port)) ? state : null;
				for (int port : bankPorts) {
					Set<TiCalculatorModel.BankSelection> selections = new HashSet<>();
					if (!unknownValue) for (int value : values) selections.addAll(model.decodeBankWrite(port, value));
					MapperState candidate = state.apply(new BankWriteEffect(List.of(port), values,
						!unknownValue, selections, RestoreKind.NONE, "context-pcode", Set.of()), model);
					result = result == null ? candidate : result.merge(candidate, model);
				}
				return new ContextMapping(result);
			}
			@Override
			public List<Address> targets(Address target) {
				Address logical = logicalAddress(target);
				List<Address> mapped = mapTarget(target, state);
				if (logical != null) {
					int window = (int) (logical.getUnsignedOffset() / TiCalculatorModel.PAGE_SIZE);
					if (isSwitchableWindow(window) && (!state.symbolic(window).isEmpty() ||
						state.pages(window) == null || mapped.size() != state.pages(window).size())) return List.of();
				}
				return mapped;
			}
			@Override
			public List<TiPcodeAbstractInterpreter.MemoryCell> memory(int logical, int size) {
				return resolveAbstractMemory(state, logical, size);
			}
			@Override
			public boolean equals(Object other) {
				return other instanceof ContextMapping mapping && state.equals(mapping.state);
			}
			@Override
			public int hashCode() { return state.hashCode(); }
		}

		private boolean refineBankWriteEffects(TiPcodeAbstractInterpreter abstractInterpreter) {
			boolean changed = false;
			for (Map.Entry<Address, BankWriteEffect> entry :
					new ArrayList<>(bankWriteEffects.entrySet())) {
				TiPcodeAbstractInterpreter.IoWrite output = abstractInterpreter.ioWriteAt(entry.getKey());
				if (output == null) {
					continue;
				}
				List<Integer> ports = output.ports().stream().filter(model::isBankControlPort)
					.sorted().toList();
				if (ports.size() != 1 || output.values().isEmpty() ||
					output.unknownPort() || output.unknownValue()) {
					continue;
				}
				LinkedHashSet<TiCalculatorModel.BankSelection> selections = new LinkedHashSet<>();
				for (int port : ports) {
					for (int value : output.values()) {
						selections.addAll(model.decodeBankWrite(port, value));
					}
				}
				BankWriteEffect previous = entry.getValue();
				if (previous.restoreKind() != RestoreKind.NONE) {
					continue;
				}
				BankWriteEffect refined = new BankWriteEffect(ports, output.values(),
					!output.unknownValue(), selections, previous.restoreKind(), previous.provenance(),
					previous.saveSites());
				if (refined.equals(previous)) {
					continue;
				}
				bankWriteEffects.put(entry.getKey(), refined);
				Instruction instruction = listing.getInstructionAt(entry.getKey());
				if (instruction != null) {
					TiBankSwitchAnalyzer.clearPreviousMarkup(program, instruction);
					ValueSet values = ValueSet.abstractValues(output.values(), output.unknownValue(),
						"abstract memory/stack value");
					markupSelections(program, instruction, ports, output.unknownPort(), values,
						selections, refined.restoreKind());
				}
				changed = true;
			}
			return changed;
		}

		private Collection<Address> analysisRoots() {
			LinkedHashSet<Address> roots = new LinkedHashSet<>();
			roots.add(defaultSpace.getAddress(model.resetProgramCounter()));
			roots.add(defaultSpace.getAddress(0x38));
			if (program.getOptions(Program.PROGRAM_INFO)
				.getBoolean("TI Partial Image Reset At Zero", false)) {
				roots.add(defaultSpace.getAddress(0));
			}
			AddressIterator entries = program.getSymbolTable().getExternalEntryPointIterator();
			while (entries.hasNext()) {
				Address entry = entries.next();
				long offset = entry.getUnsignedOffset();
				if (!entry.getAddressSpace().equals(defaultSpace) || offset > 0x38 || (offset & 7) != 0) {
					roots.add(entry);
				}
			}
			return roots;
		}

		private List<TiPcodeAbstractInterpreter.MemoryCell> resolveAbstractMemory(
				Address instructionAddress, int logicalStart, int size) {
			MapperState state = states.get(instructionAddress);
			return resolveAbstractMemory(state, logicalStart, size);
		}

		private List<TiPcodeAbstractInterpreter.MemoryCell> resolveAbstractMemory(
				MapperState state, int logicalStart, int size) {
			if (state == null) {
				return List.of();
			}
			boolean scoped = false;
			boolean allRam = true;
			for (int i = 0; i < size; i++) {
				int window = ((logicalStart + i) & 0xffff) / TiCalculatorModel.PAGE_SIZE;
				if (!isSwitchableWindow(window)) {
					allRam &= model.resetPage(window).ram();
					continue;
				}
				Set<TiCalculatorModel.Page> pages = state.pages(window);
				if (pages == null || !state.symbolic(window).isEmpty()) {
					// A symbolic selection may be ROM: the CPU store need not take effect.
					return List.of(new TiPcodeAbstractInterpreter.MemoryCell("unknown", null));
				}
				allRam &= !pages.isEmpty() && pages.stream().allMatch(TiCalculatorModel.Page::ram);
				if (pages.size() > 1) {
					if (pages.stream().anyMatch(page -> !page.ram())) {
						continue;
					}
					scoped = true;
				}
			}
			if (scoped && allRam) {
				// This is NOT a persistent bank identity. The interpreter discards these
				// cells on every I/O write and control-flow boundary and treats other
				// windows/concrete storage as may-alias. It only proves local reloads.
				List<String> bytes = new ArrayList<>();
				for (int i = 0; i < size; i++) {
					int logical = (logicalStart + i) & 0xffff;
					bytes.add("scoped:%d:%04X".formatted(logical / TiCalculatorModel.PAGE_SIZE, logical));
				}
				return List.of(new TiPcodeAbstractInterpreter.MemoryCell(String.join(",", bytes), null));
			}
			List<List<Address>> byteCandidates = new ArrayList<>();
			for (int byteOffset = 0; byteOffset < size; byteOffset++) {
				int logical = (logicalStart + byteOffset) & 0xffff;
				List<Address> mapped = mapMemoryByte(logical, state);
				int window = logical / TiCalculatorModel.PAGE_SIZE;
				Set<SymbolicMapping> symbolic = state.symbolic(window);
				if (isSwitchableWindow(window) && (state.pages(window) == null ||
					mapped.size() != state.pages(window).size())) {
					return List.of(new TiPcodeAbstractInterpreter.MemoryCell("unknown", null));
				}
				// Display provenance is not a versioned storage identity. Do not use it
				// to forward stores across an unproved bank selection (including loops).
				if (!symbolic.isEmpty()) {
					return List.of(new TiPcodeAbstractInterpreter.MemoryCell("unknown", null));
				}
				if (mapped.isEmpty()) {
					return List.of();
				}
				byteCandidates.add(mapped);
			}

			List<TiPcodeAbstractInterpreter.MemoryCell> result = new ArrayList<>();
			List<List<Address>> combinations = new ArrayList<>();
			buildAddressCombinations(byteCandidates, 0, new ArrayList<>(), combinations);
			if (combinations.size() > MAX_VALUES) {
				return List.of(new TiPcodeAbstractInterpreter.MemoryCell("unknown", null));
			}
			for (List<Address> combination : combinations) {
				String key = combination.stream().map(this::physicalMemoryByteKey)
					.collect(java.util.stream.Collectors.joining(","));
				byte[] concrete = new byte[size];
				boolean immutable = true;
				boolean writable = true;
				for (int index = 0; index < combination.size(); index++) {
					Address address = combination.get(index);
					MemoryBlock block = program.getMemory().getBlock(address);
					if (block == null) {
						immutable = false;
						int window = ((int) address.getUnsignedOffset() & 0xffff) /
							TiCalculatorModel.PAGE_SIZE;
						// Partial programs can omit backing blocks for hardware-fixed RAM.
						// Its writability is still a model fact, not a guessed bank selection.
						writable &= !isSwitchableWindow(window) && model.resetPage(window).ram();
						continue;
					}
					writable &= block.isWrite();
					if (block.isWrite()) {
						immutable = false;
						continue;
					}
					try {
						concrete[index] = program.getMemory().getByte(address);
					}
					catch (MemoryAccessException e) {
						immutable = false;
					}
				}
				result.add(new TiPcodeAbstractInterpreter.MemoryCell(key,
					immutable ? concrete : null, writable));
			}
			return result;
		}

		private String physicalMemoryByteKey(Address address) {
			int logical = (int) address.getUnsignedOffset() & 0xffff;
			MemoryBlock block = program.getMemory().getBlock(address);
			if (model == TiCalculatorModel.TI81 && logical >= 0xc000) {
				return "RAM_00:%04X".formatted(logical & 0x1fff);
			}
			String name = block == null ? "" : block.getName();
			java.util.regex.Matcher page = java.util.regex.Pattern
				.compile("(?:RESET_)?WIN[0-3]_((?:ROM|RAM)_[0-9A-Fa-f]+)")
				.matcher(name);
			if (page.matches()) {
				return page.group(1) + ":%04X".formatted(logical & 0x3fff);
			}
			return address.toString();
		}

		private static void buildAddressCombinations(List<List<Address>> candidates, int index,
				List<Address> current, List<List<Address>> result) {
			if (result.size() > MAX_VALUES) {
				return;
			}
			if (index == candidates.size()) {
				result.add(List.copyOf(current));
				return;
			}
			for (Address address : candidates.get(index)) {
				boolean compatible = true;
				for (Address previous : current) {
					if (previous.getUnsignedOffset() / TiCalculatorModel.PAGE_SIZE ==
						address.getUnsignedOffset() / TiCalculatorModel.PAGE_SIZE &&
						!previous.getAddressSpace().equals(address.getAddressSpace())) {
						compatible = false;
						break;
					}
				}
				if (!compatible) {
					continue;
				}
				current.add(address);
				buildAddressCombinations(candidates, index + 1, current, result);
				current.remove(current.size() - 1);
			}
		}

		private void seed(Address address, MapperState state) {
			if (listing.getInstructionAt(address) != null) {
				merge(address, state);
			}
		}

		private MapperState afterCopiedBoot(MapperState state,
				TiPcodeAbstractInterpreter.CopiedBootTransfer copied) {
			return state.apply(new BankWriteEffect(List.of(copied.port()), Set.of(copied.value()),
				true, Set.of(), RestoreKind.NONE, "copied-boot", Set.of()), model);
		}

		/** Narrow verified summary, not a general assembler interpreter or RAM decoder. */
		private TiPcodeAbstractInterpreter.CopiedBootTransfer copiedBootTransfer(
				Instruction jump, MapperState state) {
			try {
				byte[] jp = jump.getBytes();
				if (jp.length != 3 || (jp[0] & 0xff) != 0xc3) return null;
				Instruction[] chain = new Instruction[4];
				Instruction next = jump;
				for (int i = 3; i >= 0; i--) {
					MemoryBlock code = program.getMemory().getBlock(next.getMinAddress());
					if (code == null || code.isWrite()) return null;
					Instruction prev = listing.getInstructionBefore(next.getMinAddress());
					if (prev == null || !next.getMinAddress().equals(prev.getFallThrough())) return null;
					if (program.getSymbolTable().isExternalEntryPoint(next.getMinAddress())) return null;
					for (Reference ref : references.getReferencesTo(next.getMinAddress())) {
						if (ref.getReferenceType().isFlow()) return null;
					}
					chain[i] = prev;
					next = prev;
				}
				if (!Arrays.equals(chain[0].getBytes(), new byte[] { 1, 7, 0 }) ||
					!Arrays.equals(chain[3].getBytes(), new byte[] { (byte) 0xed, (byte) 0xb0 })) return null;
				if (program.getMemory().getBlock(chain[0].getMinAddress()).isWrite()) return null;
				byte[] hl = chain[1].getBytes(), de = chain[2].getBytes();
				if (hl.length != 3 || hl[0] != 0x21 || de.length != 3 || de[0] != 0x11) return null;
				int src = (hl[1] & 255) | ((hl[2] & 255) << 8);
				int dst = (de[1] & 255) | ((de[2] & 255) << 8);
				if (dst != ((jp[1] & 255) | ((jp[2] & 255) << 8)) || dst > 0xfff9) return null;
				// All source bytes must be immutable and all destination bytes definitely RAM.
				byte[] stub = new byte[7];
				for (int i = 0; i < 7; i++) {
					int window = (dst + i) / TiCalculatorModel.PAGE_SIZE;
					Set<TiCalculatorModel.Page> pages = state.pages(window);
					if (isSwitchableWindow(window) ? pages == null || pages.size() != 1 ||
						!state.symbolic(window).isEmpty() || pages.stream().anyMatch(p -> !p.ram()) :
						!model.resetPage(window).ram()) return null;
					List<Address> sources = mapTarget(defaultSpace.getAddress((src + i) & 0xffff), state);
					if (sources.size() != 1) return null;
					MemoryBlock block = program.getMemory().getBlock(sources.get(0));
					if (block == null || block.isWrite() || !block.isInitialized()) return null;
					stub[i] = program.getMemory().getByte(sources.get(0));
				}
				if ((stub[0] & 255) != 0x3e || (stub[2] & 255) != 0xd3 ||
					(stub[4] & 255) != 0xc3 || (stub[3] & 255) != 4) return null;
				var summary = new TiPcodeAbstractInterpreter.CopiedBootTransfer(src, dst, 4, stub[1] & 255,
					(stub[5] & 255) | ((stub[6] & 255) << 8));
				MapperState after = afterCopiedBoot(state, summary);
				// The OUT must leave the remaining JP bytes in the same physical RAM.
				for (int i = 4; i < 7; i++) {
					int window = (dst + i) / TiCalculatorModel.PAGE_SIZE;
					if (isSwitchableWindow(window) && (!state.pages(window).equals(after.pages(window)) ||
						!after.symbolic(window).isEmpty())) return null;
				}
				return summary;
			}
			catch (MemoryAccessException e) {
				return null;
			}
		}

		private void propagate(Address source, Address address, MapperState state) {
			if (listing.getInstructionAt(address) != null) {
				merge(address, state);
			}
			else {
				MemoryBlock block = program.getMemory().getBlock(address);
				String reason = block == null ? "MISSING_TARGET_BLOCK" :
					block.isWrite() ? "UNDECODED_WRITABLE_TARGET" : "UNDECODED_TARGET";
				frontiers.computeIfAbsent(source, k -> new TreeSet<>()).add(reason + ":" + address);
			}
		}

		private void merge(Address address, MapperState incoming) {
			incoming = atFetch(address, incoming);
			MapperState previous = states.get(address);
			MapperState merged = previous == null ? incoming : previous.merge(incoming, model);
			if (!merged.equals(previous)) {
				states.put(address, merged);
				if (queuedMapperWork.add(address)) work.addLast(address);
			}
		}

		private MapperState atFetch(Address address, MapperState incoming) {
			if (!address.getAddressSpace().isOverlaySpace()) return incoming;
			int window = (int) (address.getUnsignedOffset() / TiCalculatorModel.PAGE_SIZE);
			Set<TiCalculatorModel.Page> pages = incoming.pages(window);
			if (pages == null || pages.size() == 1 && incoming.symbolic(window).isEmpty()) return incoming;
			for (TiCalculatorModel.Page page : pages) {
				if (address.equals(overlayAddress(window, page, address))) {
					// Fetching this physical overlay selects this candidate of the incoming
					// disjunction. Other banks cannot execute this very instruction. Keep
					// entry snapshots/latches conservative; only narrow the active window.
					Map<Integer, MapperValue> mappings = new HashMap<>(incoming.mappings);
					mappings.put(window, MapperValue.concrete(page));
					return new MapperState(mappings, incoming.entryMappings, incoming.mapperRegisters,
						incoming.flashLatches, incoming.flashModes, incoming.entryMapperRegisters,
						incoming.entryFlashLatches, incoming.entryFlashModes);
				}
			}
			return incoming;
		}

		private boolean canDecodeFetch(Address target, MapperState state) {
			int window = (int) (target.getUnsignedOffset() / TiCalculatorModel.PAGE_SIZE);
			if (!isSwitchableWindow(window)) return true;
			if (!state.symbolic(window).isEmpty()) return false;
			// Legacy recomputation enumerates the hardware domain when a latch is
			// unknown. That useful finite mapping bound is not a code-discovery seed.
			if (model.hasLegacyMapperLatches() && (!state.mapperRegisters.containsKey(2) ||
				model == TiCalculatorModel.TI83 && !state.mapperRegisters.containsKey(0))) return false;
			return !model.hasRetainedMapperState() || state.flashModes.size() == 1;
		}

		private MapperState transfer(MapperState state, Instruction instruction) {
			return transfer(state, instruction, states);
		}

		private MapperState transfer(MapperState state, Instruction instruction,
				Map<Address, MapperState> context) {
			BankWriteEffect effect = bankWriteEffects.get(instruction.getMinAddress());
			if (effect == null && inspectedNewEffects.add(instruction.getMinAddress())) {
				// Overlay discovery can expose an OUT after the initial effect scan.
				// Interpret it before propagating its next instruction fetch.
				ValueSet ports = ValueSet.empty();
				ValueSet values = ValueSet.empty();
				for (PcodeOp output : ioStores(program, instruction)) {
					ports = ports.union(resolver.resolveAt(instruction, output.getInput(1), output));
					values = values.union(resolver.resolveAt(instruction, output.getInput(2), output));
				}
				List<Integer> bankPorts = ports.possibleValues().stream()
					.filter(model::isBankControlPort).sorted().toList();
				if (!bankPorts.isEmpty()) {
					Set<Integer> decoded = values.decodeValues();
					boolean complete = ports.possibleValues().size() == 1 &&
						decoded.size() == values.possibleValues().size();
					Set<TiCalculatorModel.BankSelection> selections = new LinkedHashSet<>();
					if (complete) {
						for (int value : decoded) {
							selections.addAll(model.decodeBankWrite(bankPorts.get(0), value));
						}
					}
					effect = new BankWriteEffect(bankPorts, complete ? decoded : Set.of(), complete,
						selections, RestoreKind.NONE, bankWriteProvenance(bankPorts, values.origins()), Set.of());
					bankWriteEffects.put(instruction.getMinAddress(), effect);
					functionMapperEffects.clear();
					mapperCallSummaries.clear();
				}
			}
			if (effect != null && effect.restoreKind() != RestoreKind.NONE) {
				MapperState saved = null;
				if (effect.saveSites().size() == 1) {
					Address site = program.getAddressFactory().getAddress(effect.saveSites().iterator().next());
					saved = context.get(site);
				}
				// Stack-pattern recognition alone does not prove which call frame supplied
				// a selector. Only restore a concrete snapshot from a tracked IN save site.
				if (saved == null) {
					return state.invalidatePorts(effect.ports(), model, SymbolicMapping.SAVED);
				}
				MapperState snapshot = new MapperState(state.mappings, saved.mappings,
					state.mapperRegisters, state.flashLatches, state.flashModes,
					saved.mapperRegisters, saved.flashLatches, saved.flashModes);
				return snapshot.apply(effect, model).inCallerFrame(state);
			}
			return effect == null ? state : state.apply(effect, model);
		}

		private record FunctionMapperEffect(boolean hasCalls,
				Set<Integer> ports) {
			FunctionMapperEffect {
				ports = Set.copyOf(ports);
			}
		}

		private record MapperCallKey(Address entry, MapperState state) {}

		private static class IncompleteMapperSummary extends RuntimeException {
			private static final long serialVersionUID = 1L;
		}

		private MapperState stateAfterCall(Instruction call, MapperState state) {
			if (model.switchableWindows().length == 0) return state;
			// Bound the whole call tree, not each nested summary independently.
			mapperSummaryWork = 16384;
			MapperState result = stateAfterCall(call, state, new HashSet<>(), 0);
			if (mapperSummaryWork <= 0) {
				mapperSummaryBudgetExhaustions++;
				frontiers.computeIfAbsent(call.getMinAddress(), k -> new TreeSet<>()).add(
					"MAPPER_SUMMARY_WORK_LIMIT");
			}
			return result;
		}

		private MapperState stateAfterCall(Instruction call, MapperState state,
				Set<Address> active, int depth) {
			LinkedHashSet<Address> targets = new LinkedHashSet<>();
			for (Reference reference : call.getReferencesFrom()) {
				if (reference.getReferenceType().isCall()) {
					targets.add(reference.getToAddress());
				}
			}
			if (targets.isEmpty()) Collections.addAll(targets, instructionFlows(call));
			LinkedHashSet<Address> mappedTargets = new LinkedHashSet<>();
			boolean hasSymbolicTarget = false;
			for (Address target : targets) {
				Address logical = logicalAddress(target);
				int window = logical == null ? -1 :
					(int) (logical.getUnsignedOffset() / TiCalculatorModel.PAGE_SIZE);
				boolean symbolicTarget = isSwitchableWindow(window) &&
					(state.pages(window) == null || !state.symbolic(window).isEmpty());
				hasSymbolicTarget |= symbolicTarget;
				List<Address> mapped = mapTarget(target, state);
				if (mapped.isEmpty()) {
					// An unresolved bank (or missing bank block) is not permission to
					// execute the reset alias or an old overlay reference as the callee.
					hasSymbolicTarget = true;
				}
				else {
					for (Address candidate : mapped) {
						mappedTargets.add(candidate);
					}
				}
			}
			targets = mappedTargets;
			if (targets.stream().anyMatch(address -> address.getAddressSpace().isOverlaySpace())) {
				targets.removeIf(address -> !address.getAddressSpace().isOverlaySpace() &&
					isSwitchableWindow((int) (address.getUnsignedOffset() /
						TiCalculatorModel.PAGE_SIZE)));
			}
			if (targets.isEmpty()) {
				return model.hasRetainedMapperState() ?
					state.invalidatePorts(Arrays.stream(model.retainedMapperPorts()).boxed().toList(), model) :
					state.invalidate(model.switchableWindows());
			}
			MapperState result = null;
			for (Address target : targets) {
				Function function = listing.getFunctionAt(target);
				if (function == null && listing.getInstructionAt(target) != null) {
					MemoryBlock block = program.getMemory().getBlock(target);
					if (block != null && !block.isWrite()) {
						// Summarize the actual decoded entry without creating/restructuring
						// Ghidra functions during discovery. In particular, a call into the
						// middle of a function must not execute that function's earlier entry.
						MapperState returned = summarizeMapperCall(target,
							new FunctionMapperEffect(true, Set.of()), state, active, depth);
						result = result == null ? returned : result.merge(returned, model);
						continue;
					}
				}
				if (function == null) {
					Instruction targetInstruction = listing.getInstructionAt(target);
					if (targetInstruction != null && targetInstruction.getMnemonicString()
							.toUpperCase(Locale.ROOT).startsWith("RET")) {
						result = result == null ? state : result.merge(state, model);
						continue;
					}
					return model.hasRetainedMapperState() ?
						state.invalidatePorts(Arrays.stream(model.retainedMapperPorts()).boxed().toList(), model) :
						state.invalidate(model.switchableWindows());
				}
				MapperState returned = summarizeMapperCall(function.getEntryPoint(),
					functionMapperEffect(function), state, active, depth);
				result = result == null ? returned : result.merge(returned, model);
			}
			if (hasSymbolicTarget) {
				MapperState unknown = model.hasRetainedMapperState() ?
					state.invalidatePorts(Arrays.stream(model.retainedMapperPorts()).boxed().toList(), model) :
					state.invalidate(model.switchableWindows());
				result = result == null ? unknown : result.merge(unknown, model);
			}
			return result == null ? state : result;
		}

		private MapperState summarizeMapperCall(Address entryPoint, FunctionMapperEffect effect, MapperState entry,
				Set<Address> active, int depth) {
			if (!effect.hasCalls() && effect.ports().isEmpty()) {
				return entry;
			}
			if (mapperSummaryWork <= 0 || monitor.isCancelled()) {
				return invalidateMapperEffect(entry, effect);
			}
			if (depth >= MAX_NESTED_RESOLUTIONS || !active.add(entryPoint)) {
				return invalidateMapperEffect(entry, effect);
			}
			// Callee execution replaces the caller's entry snapshot. Keeping that
			// irrelevant snapshot in the cache key duplicates summaries across callers.
			MapperState functionEntry = atFetch(entryPoint, entry).withEntrySnapshot();
			MapperCallKey key = new MapperCallKey(entryPoint, functionEntry);
			MapperState cached = mapperCallSummaries.get(key);
			if (cached != null) {
				active.remove(entryPoint);
				return cached.inCallerFrame(entry);
			}

			Map<Address, MapperState> localStates = new HashMap<>();
			ArrayDeque<Address> localWork = new ArrayDeque<>();
			Set<Address> localQueued = new HashSet<>();
			localStates.put(entryPoint, functionEntry);
			localWork.add(entryPoint);
			localQueued.add(entryPoint);
			MapperState returned = null;
			int visited = 0;
			try {
				while (!localWork.isEmpty() && visited++ < 16384) {
					if (--mapperSummaryWork < 0 || monitor.isCancelled()) {
						throw new IncompleteMapperSummary();
					}
					Address address = localWork.removeFirst();
					localQueued.remove(address);
					Instruction instruction = listing.getInstructionAt(address);
					if (instruction == null) {
						returned = returned == null ? invalidateMapperEffect(entry, effect) :
							returned.merge(invalidateMapperEffect(entry, effect), model);
						continue;
					}
					MapperState before = localStates.get(address);
					MapperState after = transfer(before, instruction, localStates);
					String mnemonic = instruction.getMnemonicString().toUpperCase(Locale.ROOT);
					Address fallThrough = instruction.getFallThrough();
					if (mnemonic.startsWith("RET")) {
						returned = returned == null ? after : returned.merge(after, model);
						if (instruction.getFlowType().isConditional() && fallThrough != null) {
							mergeMapperSummaryState(fallThrough, before, localStates,
								localWork, localQueued);
						}
						continue;
					}
					if (isCpuCall(instruction)) {
						if (fallThrough != null) {
							MapperState fallState = stateAfterCall(instruction, after, active, depth + 1);
							mergeMapperSummaryState(fallThrough, fallState, localStates,
								localWork, localQueued);
							if (instruction.getFlowType().isConditional()) {
								mergeMapperSummaryState(fallThrough, before, localStates,
									localWork, localQueued);
							}
						}
						continue;
					}
					if (fallThrough != null) {
						mergeMapperSummaryState(fallThrough, after, localStates,
							localWork, localQueued);
					}
					for (Address target : instructionFlows(instruction)) {
						for (Address mapped : mapTarget(target, after)) {
							mergeMapperSummaryState(mapped, after, localStates, localWork,
								localQueued);
						}
					}
				}
			}
			catch (IncompleteMapperSummary e) {
				returned = invalidateMapperEffect(entry, effect);
			}
			active.remove(entryPoint);
			if (returned == null || visited >= 16384) {
				returned = invalidateMapperEffect(entry, effect);
			}
			mapperCallSummaries.put(key, returned.inCallerFrame(functionEntry));
			return returned.inCallerFrame(entry);
		}

		private FunctionMapperEffect functionMapperEffect(Function function) {
			return functionMapperEffects.computeIfAbsent(function.getEntryPoint(), ignored -> {
				LinkedHashSet<Integer> ports = new LinkedHashSet<>();
				boolean hasCalls = false;
				AddressSetView body = function.getBody();
				InstructionIterator instructions = listing.getInstructions(body, true);
				while (instructions.hasNext()) {
					Instruction instruction = instructions.next();
					hasCalls |= isCpuCall(instruction);
					BankWriteEffect write = bankWriteEffects.get(instruction.getMinAddress());
					// A newly disassembled IO write has not yet been classified. Do not
					// bypass its transfer via the no-effects leaf shortcut.
					hasCalls |= write == null && !ioStores(program, instruction).isEmpty();
					hasCalls |= Arrays.stream(instructionFlows(instruction))
						.anyMatch(target -> !body.contains(target));
					// A nonlocal effect already requires the full contextual summary and
					// conservative invalidation of all ports on failure. Scanning the rest
					// of a potentially enormous listing body cannot strengthen this result.
					if (hasCalls) return new FunctionMapperEffect(true, Set.of());
					if (write != null) {
						ports.addAll(write.ports());
					}
				}
				return new FunctionMapperEffect(hasCalls, ports);
			});
		}

		private MapperState invalidateMapperEffect(MapperState entry,
				FunctionMapperEffect effect) {
			if (!effect.hasCalls() && !effect.ports().isEmpty()) {
				return entry.invalidatePorts(effect.ports(), model);
			}
			return model.hasRetainedMapperState() ?
				entry.invalidatePorts(Arrays.stream(model.retainedMapperPorts()).boxed().toList(), model) :
				entry.invalidate(model.switchableWindows());
		}

		private void mergeMapperSummaryState(Address address, MapperState incoming,
				Map<Address, MapperState> localStates,
				ArrayDeque<Address> localWork, Set<Address> localQueued) {
			if (address == null) {
				return;
			}
			List<Address> mappedTargets = mapTarget(address, incoming);
			int window = (int) (address.getUnsignedOffset() / TiCalculatorModel.PAGE_SIZE);
			if (mappedTargets.isEmpty() || !incoming.symbolic(window).isEmpty()) {
				throw new IncompleteMapperSummary();
			}
			for (Address mapped : mappedTargets) {
				// A summary is a query, not an independent speculative code-discovery
				// root. Retry it after normal traversal has decoded the callee's path.
				if (listing.getInstructionAt(mapped) == null) throw new IncompleteMapperSummary();
				MapperState fetched = atFetch(mapped, incoming);
				MapperState previous = localStates.get(mapped);
				MapperState merged = previous == null ? fetched : previous.merge(fetched, model);
				if (!merged.equals(previous)) {
					localStates.put(mapped, merged);
					if (localQueued.add(mapped)) {
						localWork.addLast(mapped);
					}
				}
			}
		}

		private List<Address> mapTarget(Address target, MapperState state) {
			Address logical = logicalAddress(target);
			if (logical == null) {
				return List.of(target);
			}
			int window = (int) (logical.getUnsignedOffset() / TiCalculatorModel.PAGE_SIZE);
			Set<TiCalculatorModel.Page> pages = state.pages(window);
			if (pages == null || !isSwitchableWindow(window)) {
				return isSwitchableWindow(window) ? List.of() : List.of(target);
			}
			List<Address> result = new ArrayList<>();
			for (TiCalculatorModel.Page page : pages) {
				Address mapped = overlayAddress(window, page, logical);
				if (mapped != null) {
					result.add(mapped);
				}
			}
			return result;
		}

		private void annotateReferences(Instruction instruction, MapperState state,
				TiPcodeAbstractInterpreter abstractInterpreter) {
			LinkedHashSet<String> targets = new LinkedHashSet<>();
			LinkedHashSet<String> kinds = new LinkedHashSet<>();
			FlowType encodedType = instruction.getFlowType();
			if (instruction.getFlows().length == 0 && (encodedType.isCall() || encodedType.isJump())) {
				for (Address target : instructionFlows(instruction)) {
					references.addMemoryReference(instruction.getMinAddress(), target, encodedType,
						SourceType.ANALYSIS, Reference.MNEMONIC);
				}
			}
			for (Reference reference : instruction.getReferencesFrom()) {
				if (!reference.getReferenceType().isFlow()) {
					continue;
				}
				if (TiPcodeAbstractInterpreter.isCpuReturn(instruction)) continue;
				Address logical = logicalAddress(reference.getToAddress());
				if (logical == null) {
					continue;
				}
				int window = (int) (logical.getUnsignedOffset() / TiCalculatorModel.PAGE_SIZE);
				if (!isSwitchableWindow(window)) {
					continue;
				}
				RefType type = reference.getReferenceType();
				Set<TiCalculatorModel.Page> pages = state.pages(window);
				Set<SymbolicMapping> symbolic = state.symbolic(window);
				List<Reference> mappedReferences = new ArrayList<>();
				if (pages != null) {
					for (TiCalculatorModel.Page page : pages) {
						Address mapped = overlayAddress(window, page, logical);
						if (mapped == null) {
							continue;
						}
						MemoryBlock block = program.getMemory().getBlock(mapped);
						targets.add("%s:%04X".formatted(block.getName(),
							logical.getUnsignedOffset()));
						// Keep ambiguous, undecoded fetch candidates in the annotation;
						// publishing executable flow references would ask other analyzers
						// to disassemble the same speculative cross-bank paths again.
						if (listing.getInstructionAt(mapped) != null) {
							mappedReferences.add(addOverlayReference(instruction, reference, mapped));
						}
					}
				}
				for (SymbolicMapping mapping : symbolic) {
					targets.add("bank[%s,win%d,0x%04X]".formatted(
						symbolicMappingName(mapping), window, logical.getUnsignedOffset()));
				}
				if ((reference.getSource() == SourceType.DEFAULT ||
					reference.getSource() == SourceType.ANALYSIS) &&
					reference.getToAddress().getAddressSpace().equals(defaultSpace)) {
					references.delete(reference);
				}
				if (mappedReferences.size() == 1 && symbolic.isEmpty()) {
					references.setPrimary(mappedReferences.get(0), true);
				}
				if (type.isCall()) {
					kinds.add("call");
				}
				else if (type.isFlow()) {
					kinds.add("flow");
				}
			}

			List<TiBankedMemoryAccessInfo.Access> accesses =
				analyzeMemoryAccesses(instruction, state, targets, kinds, abstractInterpreter);
			if (!accesses.isEmpty()) {
				accessProperties.add(instruction.getMinAddress(),
					new TiBankedMemoryAccessInfo(describeMapperState(state), accesses));
			}
			if (!targets.isEmpty()) {
				String targetText = targets.size() <= MAX_DESCRIBED_VALUES ?
					String.join(", ", targets) : targets.size() + " candidate overlays";
				String comment = instruction.getComment(CommentType.EOL);
				if (comment == null || comment.startsWith(BANK_ACCESS_PREFIX)) {
					instruction.setComment(CommentType.EOL,
						BANK_ACCESS_PREFIX + String.join("/", kinds) + " -> " + targetText);
				}
			}
		}

		private List<TiBankedMemoryAccessInfo.Access> analyzeMemoryAccesses(
				Instruction instruction, MapperState state, Set<String> targets, Set<String> kinds,
				TiPcodeAbstractInterpreter abstractInterpreter) {
			List<TiBankedMemoryAccessInfo.Access> result = new ArrayList<>();
			PcodeOp[] ops = instruction.getPcode();
			for (int pcodeIndex = 0; pcodeIndex < ops.length; pcodeIndex++) {
				PcodeOp op = ops[pcodeIndex];
				for (PcodeMemoryAccess pcodeAccess : pcodeMemoryAccesses(instruction, op)) {
					TiBankedMemoryAccessInfo.Kind kind = pcodeAccess.kind();
					int size = pcodeAccess.size();
					AddressValueSet logicalValues = pcodeAccess.logicalValues() != null ?
						pcodeAccess.logicalValues() :
						resolver.resolveAddressAt(instruction, pcodeAccess.pointer(), op);
					TiPcodeAbstractInterpreter.Pointer forwardPointer =
						abstractInterpreter.pointerAt(instruction.getMinAddress(), pcodeIndex);
					List<String> expressions = new ArrayList<>();
					boolean forwardHasCompleteConstants = forwardPointer != null &&
						!forwardPointer.constants().isEmpty() && !forwardPointer.unknown();
					List<String> pointerExpressions = new ArrayList<>();
					if (forwardPointer != null && !forwardHasCompleteConstants) {
						pointerExpressions.addAll(forwardPointer.expressions());
					}
					if (logicalValues.unknown() &&
						(forwardPointer == null || forwardPointer.unknown())) {
						for (Register register : addressRegisters(instruction, op)) {
							pointerExpressions.add("$runtime@%s.%s".formatted(
								instruction.getMinAddress(), register.getName()));
						}
					}
					pointerExpressions = pointerExpressions.stream().distinct().sorted().toList();
					if (forwardPointer != null) {
						if (!forwardPointer.constants().isEmpty() &&
							(!forwardPointer.unknown() || logicalValues.values().isEmpty())) {
							logicalValues = new AddressValueSet(forwardPointer.constants(),
								forwardPointer.unknown(), 2);
						}
					}
					int operandIndex = findOperandIndex(instruction, op, logicalValues, kind);
					boolean indirect = pcodeAccess.indirect();
					List<TiBankedMemoryAccessInfo.ByteDestination> destinations = new ArrayList<>();
					boolean pointerUnknown = logicalValues.unknown() && pointerExpressions.isEmpty();
					boolean unknownMapping = pointerUnknown;
					boolean symbolicMapping = false;
					boolean touchesSwitchable = false;
					for (int logicalStart : logicalValues.values()) {
						for (int byteOffset = 0; byteOffset < size; byteOffset++) {
							int logicalOffset = (logicalStart + byteOffset) & 0xffff;
							int window = logicalOffset / TiCalculatorModel.PAGE_SIZE;
							if (isSwitchableWindow(window)) {
								touchesSwitchable = true;
							}
							List<Address> mapped = mapMemoryByte(logicalOffset, state);
							Set<SymbolicMapping> symbolic = state.symbolic(window);
							if (!symbolic.isEmpty()) {
								symbolicMapping = true;
								for (SymbolicMapping mapping : symbolic) {
									expressions.add("bank[%s,win%d,0x%04X]".formatted(
										symbolicMappingName(mapping), window, logicalOffset));
								}
							}
							if (mapped.isEmpty() && symbolic.isEmpty()) {
								unknownMapping = true;
								continue;
							}
							for (Address address : mapped) {
								destinations.add(new TiBankedMemoryAccessInfo.ByteDestination(
									byteOffset, logicalOffset, address.toString()));
							}
						}
					}
					for (String pointerExpression : pointerExpressions) {
						for (int byteOffset = 0; byteOffset < size; byteOffset++) {
							expressions.add("memory[%s%s]".formatted(pointerExpression,
								byteOffset == 0 ? "" : "+0x%X".formatted(byteOffset)));
						}
					}
					expressions = expressions.stream().distinct().sorted().toList();
					TiBankedMemoryAccessInfo.Resolution resolution = unknownMapping ?
						TiBankedMemoryAccessInfo.Resolution.UNKNOWN :
						!expressions.isEmpty() ? TiBankedMemoryAccessInfo.Resolution.RELATIONAL :
						isUniqueAccess(logicalValues, size, destinations) ?
							TiBankedMemoryAccessInfo.Resolution.UNIQUE :
							TiBankedMemoryAccessInfo.Resolution.AMBIGUOUS;
					TiBankedMemoryAccessInfo.Reason reason;
					if (resolution == TiBankedMemoryAccessInfo.Resolution.RELATIONAL) {
						reason = symbolicMapping ? TiBankedMemoryAccessInfo.Reason.SYMBOLIC_MAPPER :
							TiBankedMemoryAccessInfo.Reason.SYMBOLIC_POINTER;
					}
					else if (logicalValues.values().isEmpty()) {
						reason = TiBankedMemoryAccessInfo.Reason.UNKNOWN_POINTER;
					}
					else if (pointerUnknown) {
						reason = TiBankedMemoryAccessInfo.Reason.PARTIAL_POINTER;
					}
					else if (symbolicMapping) {
						reason = TiBankedMemoryAccessInfo.Reason.SYMBOLIC_MAPPER;
					}
					else if (resolution == TiBankedMemoryAccessInfo.Resolution.UNKNOWN) {
						reason = TiBankedMemoryAccessInfo.Reason.UNKNOWN_MAPPER;
					}
					else if (resolution == TiBankedMemoryAccessInfo.Resolution.AMBIGUOUS) {
						reason = logicalValues.values().size() > 1 ?
							TiBankedMemoryAccessInfo.Reason.MULTIPLE_POINTERS :
							TiBankedMemoryAccessInfo.Reason.MULTIPLE_MAPPINGS;
					}
					else {
						reason = TiBankedMemoryAccessInfo.Reason.NONE;
					}
					TiBankedMemoryAccessInfo.Access access = new TiBankedMemoryAccessInfo.Access(
						pcodeIndex, operandIndex, kind, pcodeAccess.role(), size, indirect,
						resolution, reason,
						new ArrayList<>(logicalValues.values()), expressions, destinations);
					result.add(access);
					if (touchesSwitchable) {
						addMemoryAccessReferences(instruction, access, targets);
						kinds.add(kind == TiBankedMemoryAccessInfo.Kind.READ ? "read" : "write");
						if (destinations.isEmpty() && logicalValues.values().size() == 1) {
							targets.add("unknown mapping for %04X".formatted(
								logicalValues.values().iterator().next()));
						}
					}
				}
			}
			return result;
		}

		private List<PcodeMemoryAccess> pcodeMemoryAccesses(Instruction instruction, PcodeOp op) {
			TiBankedMemoryAccessInfo.Role role = accessRole(instruction);
			if (op.getOpcode() == PcodeOp.LOAD && op.getNumInputs() == 2 &&
				isDefaultMemorySpace(op.getInput(0))) {
				return List.of(new PcodeMemoryAccess(TiBankedMemoryAccessInfo.Kind.READ,
					role, op.getInput(1), null, op.getOutput().getSize(), true));
			}
			if (op.getOpcode() == PcodeOp.STORE && op.getNumInputs() == 3 &&
				isDefaultMemorySpace(op.getInput(0))) {
				return List.of(new PcodeMemoryAccess(TiBankedMemoryAccessInfo.Kind.WRITE,
					role, op.getInput(1), null, op.getInput(2).getSize(), true));
			}
			if (isFlowPcode(op.getOpcode())) {
				return List.of();
			}
			List<PcodeMemoryAccess> result = new ArrayList<>();
			for (Varnode input : op.getInputs()) {
				if (isDirectDefaultMemory(input)) {
					result.add(new PcodeMemoryAccess(TiBankedMemoryAccessInfo.Kind.READ, role,
						null, AddressValueSet.known((int) input.getOffset(), 2),
						input.getSize(), false));
				}
			}
			Varnode output = op.getOutput();
			if (output != null && isDirectDefaultMemory(output)) {
				result.add(new PcodeMemoryAccess(TiBankedMemoryAccessInfo.Kind.WRITE, role,
					null, AddressValueSet.known((int) output.getOffset(), 2),
					output.getSize(), false));
			}
			return result;
		}

		private static TiBankedMemoryAccessInfo.Role accessRole(Instruction instruction) {
			String mnemonic = instruction.getMnemonicString().toUpperCase(Locale.ROOT);
			if (isCpuCall(instruction) || mnemonic.startsWith("RET") ||
				mnemonic.startsWith("RST")) {
				return TiBankedMemoryAccessInfo.Role.CONTROL_STACK;
			}
			if ("PUSH".equals(mnemonic) || "POP".equals(mnemonic) ||
				("EX".equals(mnemonic) && instruction.toString().toUpperCase(Locale.ROOT)
						.contains("(SP)"))) {
				return TiBankedMemoryAccessInfo.Role.STACK;
			}
			return TiBankedMemoryAccessInfo.Role.MEMORY;
		}

		private boolean isDirectDefaultMemory(Varnode varnode) {
			return varnode.isAddress() && defaultSpace.equals(varnode.getAddress().getAddressSpace());
		}

		private static boolean isFlowPcode(int opcode) {
			return opcode == PcodeOp.BRANCH || opcode == PcodeOp.CBRANCH ||
				opcode == PcodeOp.BRANCHIND || opcode == PcodeOp.CALL ||
				opcode == PcodeOp.CALLIND || opcode == PcodeOp.RETURN;
		}

		private record PcodeMemoryAccess(TiBankedMemoryAccessInfo.Kind kind,
				TiBankedMemoryAccessInfo.Role role, Varnode pointer,
				AddressValueSet logicalValues, int size, boolean indirect) {}

		private boolean isDefaultMemorySpace(Varnode spaceId) {
			if (!spaceId.isConstant()) {
				return false;
			}
			AddressSpace space = program.getAddressFactory()
					.getAddressSpace((int) spaceId.getOffset());
			return defaultSpace.equals(space);
		}

		private List<Address> mapMemoryByte(int logicalOffset, MapperState state) {
			int window = logicalOffset / TiCalculatorModel.PAGE_SIZE;
			Address logical = defaultSpace.getAddress(logicalOffset);
			if (!isSwitchableWindow(window)) {
				return List.of(logical);
			}
			Set<TiCalculatorModel.Page> pages = state.pages(window);
			if (pages == null) {
				return List.of();
			}
			List<Address> result = new ArrayList<>();
			for (TiCalculatorModel.Page page : pages) {
				Address mapped = overlayAddress(window, page, logical);
				if (mapped != null) {
					result.add(mapped);
				}
			}
			return result;
		}

		private static boolean isUniqueAccess(AddressValueSet logicalValues, int size,
				List<TiBankedMemoryAccessInfo.ByteDestination> destinations) {
			if (logicalValues.values().size() != 1 || destinations.size() != size) {
				return false;
			}
			for (int byteOffset = 0; byteOffset < size; byteOffset++) {
				int candidateOffset = byteOffset;
				if (destinations.stream()
						.filter(destination -> destination.byteOffset() == candidateOffset).count() != 1) {
					return false;
				}
			}
			return true;
		}

		private int findOperandIndex(Instruction instruction, PcodeOp target,
				AddressValueSet logicalValues, TiBankedMemoryAccessInfo.Kind kind) {
			for (Reference reference : instruction.getReferencesFrom()) {
				RefType type = reference.getReferenceType();
				if ((kind == TiBankedMemoryAccessInfo.Kind.READ ? type.isRead() : type.isWrite()) &&
					logicalValues.values().contains((int) reference.getToAddress().getUnsignedOffset())) {
					return reference.getOperandIndex();
				}
			}
			for (int operand = 0; operand < instruction.getNumOperands(); operand++) {
				for (PcodeOp candidate : instruction.getPcode(operand)) {
					if (samePcodeOperation(target, candidate)) {
						return operand;
					}
				}
			}
			if (target.getOpcode() == PcodeOp.LOAD || target.getOpcode() == PcodeOp.STORE) {
				Set<Register> addressRegisters = addressRegisters(instruction, target);
				for (int operand = 0; operand < instruction.getNumOperands(); operand++) {
					for (Object object : instruction.getOpObjects(operand)) {
						if (object instanceof Register operandRegister && addressRegisters.stream()
								.anyMatch(register -> operandRegister.contains(register) ||
									register.contains(operandRegister))) {
							return operand;
						}
					}
				}
			}
			return Reference.MNEMONIC;
		}

		private Set<Register> addressRegisters(Instruction instruction, PcodeOp access) {
			Map<Varnode, PcodeOp> definitions = new HashMap<>();
			for (PcodeOp op : instruction.getPcode()) {
				if (op.getSeqnum().equals(access.getSeqnum())) {
					break;
				}
				if (op.getOutput() != null) {
					definitions.put(op.getOutput(), op);
				}
			}
			LinkedHashSet<Register> result = new LinkedHashSet<>();
			collectAddressRegisters(access.getInput(1), definitions, new HashSet<>(), result);
			return result;
		}

		private void collectAddressRegisters(Varnode value, Map<Varnode, PcodeOp> definitions,
				Set<Varnode> visited, Set<Register> result) {
			if (!visited.add(value)) {
				return;
			}
			Register register = program.getRegister(value);
			if (register != null) {
				result.add(register);
				return;
			}
			PcodeOp definition = definitions.get(value);
			if (definition == null) {
				return;
			}
			for (Varnode input : definition.getInputs()) {
				collectAddressRegisters(input, definitions, visited, result);
			}
		}

		private static boolean samePcodeOperation(PcodeOp first, PcodeOp second) {
			if (first.getOpcode() != second.getOpcode() ||
				first.getNumInputs() != second.getNumInputs()) {
				return false;
			}
			if (first.getOpcode() == PcodeOp.LOAD) {
				return first.getInput(0).equals(second.getInput(0)) &&
				first.getOutput().getSize() == second.getOutput().getSize();
			}
			if (first.getOpcode() == PcodeOp.STORE) {
				return first.getInput(0).equals(second.getInput(0)) &&
				first.getInput(2).getSize() == second.getInput(2).getSize();
			}
			for (int index = 0; index < first.getNumInputs(); index++) {
				if (!first.getInput(index).equals(second.getInput(index))) {
					return false;
				}
			}
			return first.getOutput() == null ? second.getOutput() == null :
				first.getOutput().equals(second.getOutput());
		}

		private void addMemoryAccessReferences(Instruction instruction,
				TiBankedMemoryAccessInfo.Access access, Set<String> targets) {
			List<Reference> mappedReferences = new ArrayList<>();
			for (TiBankedMemoryAccessInfo.ByteDestination destination : access.destinations()) {
				Address mapped = destination.address(program);
				if (mapped == null || !mapped.getAddressSpace().isOverlaySpace() ||
					!isSegmentStart(access.destinations(), destination)) {
					continue;
				}
				RefType type = access.kind() == TiBankedMemoryAccessInfo.Kind.READ ?
					(access.indirect() ? RefType.READ_IND : RefType.READ) :
					(access.indirect() ? RefType.WRITE_IND : RefType.WRITE);
				mappedReferences.add(addOverlayReference(instruction, mapped, type,
					access.operandIndex()));
				MemoryBlock block = program.getMemory().getBlock(mapped);
				targets.add("%s:%04X".formatted(block.getName(), destination.logicalAddress()));
			}
			if (access.resolution() == TiBankedMemoryAccessInfo.Resolution.UNIQUE &&
				mappedReferences.size() == 1 && access.destinations().stream()
					.anyMatch(destination -> destination.byteOffset() == 0 &&
						destination.address(program).equals(mappedReferences.get(0).getToAddress()))) {
				references.setPrimary(mappedReferences.get(0), true);
			}
		}

		private static boolean isSegmentStart(
				List<TiBankedMemoryAccessInfo.ByteDestination> destinations,
				TiBankedMemoryAccessInfo.ByteDestination candidate) {
			if (candidate.byteOffset() == 0) {
				return true;
			}
			for (TiBankedMemoryAccessInfo.ByteDestination previous : destinations) {
				if (previous.byteOffset() != candidate.byteOffset() - 1) {
					continue;
				}
				String prefix = previous.addressText();
				int separator = prefix.lastIndexOf(':');
				String candidatePrefix = candidate.addressText();
				int candidateSeparator = candidatePrefix.lastIndexOf(':');
				if (separator >= 0 && candidateSeparator >= 0 &&
					prefix.substring(0, separator).equals(candidatePrefix.substring(0, candidateSeparator)) &&
					candidate.logicalAddress() == ((previous.logicalAddress() + 1) & 0xffff)) {
					return false;
				}
			}
			return true;
		}

		private Map<Integer, Set<String>> describeMapperState(MapperState state) {
			LinkedHashMap<Integer, Set<String>> result = new LinkedHashMap<>();
			for (int window : model.switchableWindows()) {
				Set<TiCalculatorModel.Page> pages = state.pages(window);
				if (pages == null) {
					result.put(window, Set.of());
					continue;
				}
				LinkedHashSet<String> names = new LinkedHashSet<>();
				for (TiCalculatorModel.Page page : pages) {
					names.add((page.ram() ? "RAM_" : "ROM_") + "%02X".formatted(page.number()));
				}
				for (SymbolicMapping symbolic : state.symbolic(window)) {
					names.add(symbolicMappingName(symbolic));
				}
				result.put(window, names);
			}
			return result;
		}

		private Reference addOverlayReference(Instruction instruction, Reference original,
				Address mapped) {
			return addOverlayReference(instruction, mapped, original.getReferenceType(),
				original.getOperandIndex());
		}

		private Reference addOverlayReference(Instruction instruction, Address mapped, RefType type,
				int operandIndex) {
			for (Reference existing : instruction.getReferencesFrom()) {
				if (existing.getToAddress().equals(mapped) &&
					existing.getReferenceType().equals(type) &&
					existing.getOperandIndex() == operandIndex) {
					return existing;
				}
			}
			return references.addMemoryReference(instruction.getMinAddress(), mapped,
				type, SourceType.ANALYSIS, operandIndex);
		}

		private Address logicalAddress(Address address) {
			AddressSpace space = address.getAddressSpace();
			if (space != defaultSpace && !space.isOverlaySpace()) {
				return null;
			}
			try {
				return defaultSpace.getAddress(address.getUnsignedOffset());
			}
			catch (AddressOutOfBoundsException e) {
				return null;
			}
		}

		private Address overlayAddress(int window, TiCalculatorModel.Page page,
				Address logical) {
			MemoryBlock block = program.getMemory().getBlock(
				TiCalculatorLoader.overlayName(window, page));
			if (block == null) {
				return null;
			}
			long offset = logical.getUnsignedOffset() -
				(long) window * TiCalculatorModel.PAGE_SIZE;
			return block.getStart().add(offset);
		}

		private boolean isSwitchableWindow(int window) {
			for (int candidate : model.switchableWindows()) {
				if (candidate == window) {
					return true;
				}
			}
			return false;
		}

		private void disassembleOverlayTarget(Address target) {
			MemoryBlock block = program.getMemory().getBlock(target);
			if (block == null || block.isWrite() || (!block.isOverlay() && !block.isExecute()) ||
				listing.getInstructionContaining(target) != null ||
				listing.getDefinedDataContaining(target) != null ||
				program.getBookmarkManager().getBookmark(target, BookmarkType.ERROR, "Bad Instruction") != null) {
				return;
			}
			// Let mapper traversal choose each subsequent fetch. Blindly following
			// listing flows here decodes old-bank bytes after OUT and inline CALL
			// descriptors before the callee's real continuation has been established.
			AddressSet restricted = new AddressSet(target);
			AddressSet disassembled = disassembler.disassemble(target, restricted, false);
			if (!disassembled.isEmpty()) {
				discoveryExpanded = true;
				AutoAnalysisManager.getAnalysisManager(program).codeDefined(disassembled);
			}
		}

		private void clearPreviousMarkup() throws CancelledException {
			InstructionIterator instructions = listing.getInstructions(true);
			while (instructions.hasNext()) {
				monitor.checkCancelled();
				Instruction instruction = instructions.next();
				if (!ioStores(program, instruction).isEmpty()) {
					continue;
				}
				String comment = instruction.getComment(CommentType.EOL);
				if (comment != null && comment.startsWith(BANK_ACCESS_PREFIX)) {
					instruction.setComment(CommentType.EOL, null);
				}
				Set<Integer> affectedOperands = new HashSet<>();
				for (Reference reference : instruction.getReferencesFrom()) {
					if (reference.getSource() != SourceType.ANALYSIS) {
						continue;
					}
					MemoryBlock block = program.getMemory().getBlock(reference.getToAddress());
					if (block != null && block.isOverlay() &&
						block.getName().matches("WIN[123]_(ROM|RAM)_[0-9A-F]{2}")) {
						affectedOperands.add(reference.getOperandIndex());
						references.delete(reference);
					}
				}
				for (Reference reference : instruction.getReferencesFrom()) {
					if (affectedOperands.contains(reference.getOperandIndex()) &&
						logicalAddress(reference.getToAddress()) != null) {
						references.setPrimary(reference, true);
					}
				}
			}
		}
	}

	private static final class PcodeValueResolver {
		private final Program program;
		private final Listing listing;
		private final ReferenceManager references;
		private final Set<Address> restoreStubEntries;
		private final TiCalculatorModel model;
		private final boolean tiOsIyConvention;
		private final TaskMonitor monitor;
		private final Map<CallSummaryQuery, ValueSet> callSummaries = new HashMap<>();
		private final Map<WideAccessQuery, AddressValueSet> wideAddressMemo = new HashMap<>();
		private final Map<WideQuery, WideMemo> wideRegisterMemo = new HashMap<>();
		private final Map<FunctionRegisterQuery, Boolean> preservedRegisterMemo = new HashMap<>();
		private final Map<FunctionRegisterQuery, WideFunctionSummary> wideFunctionSummaries =
			new HashMap<>();
		private final Set<Register> summarizedWideRegisters = new HashSet<>();
		private final Set<CallSummaryQuery> activeCallSummaries = new HashSet<>();
		private final Deque<Address> functionBoundaries = new ArrayDeque<>();
		private int nestedResolutions;
		private int recoveryWork;
		private long budgetExhaustions;
		private static final int MAX_RECOVERY_WORK = 4096;
		private final Map<RecoveryQuery, ValueSet> recoveryMemo = new HashMap<>();

		private void beginRecovery() {
			if (nestedResolutions++ == 0) {
				recoveryWork = MAX_RECOVERY_WORK;
				recoveryMemo.clear();
			}
		}

		private boolean spendRecoveryWork() {
			if (recoveryWork == 0) budgetExhaustions++;
			return recoveryWork-- > 0;
		}

		PcodeValueResolver(Program program, Set<Address> restoreStubEntries,
				TiCalculatorModel model, boolean tiOsIyConvention, TaskMonitor monitor) {
			this.program = program;
			listing = program.getListing();
			references = program.getReferenceManager();
			this.restoreStubEntries = restoreStubEntries;
			this.model = model;
			this.tiOsIyConvention = tiOsIyConvention;
			this.monitor = monitor;
		}

		ValueSet resolveBefore(Instruction instruction, Register register) {
			if (nestedResolutions >= MAX_NESTED_RESOLUTIONS) {
				return ValueSet.dynamic();
			}
			beginRecovery();
			try {
				return resolveBefore(instruction, register, MAX_VALUE_DEPTH, new HashSet<>());
			}
			finally {
				nestedResolutions--;
			}
		}

		ValueSet resolveAt(Instruction instruction, Varnode varnode, PcodeOp before) {
			beginRecovery();
			try {
				return resolveAt(instruction, varnode, before, MAX_VALUE_DEPTH, new HashSet<>());
			}
			finally {
				nestedResolutions--;
			}
		}

		AddressValueSet resolveAddressAt(Instruction instruction, Varnode varnode,
				PcodeOp before) {
			beginRecovery();
			try {
				return resolveAddressAtInternal(instruction, varnode, before);
			}
			finally {
				nestedResolutions--;
			}
		}

		private AddressValueSet resolveAddressAtInternal(Instruction instruction, Varnode varnode,
				PcodeOp before) {
			PcodeOp[] ops = instruction.getPcode();
			int beforeIndex = ops.length;
			for (int index = 0; index < ops.length; index++) {
				if (ops[index].getSeqnum().equals(before.getSeqnum())) {
					beforeIndex = index;
					break;
				}
			}
			WideAccessQuery query =
				new WideAccessQuery(instruction.getMinAddress(), varnode, beforeIndex);
			AddressValueSet cached = wideAddressMemo.get(query);
			if (cached != null) {
				return cached;
			}
			AddressValueSet result = new WidePcodeEvaluation(instruction, ops, MAX_VALUE_DEPTH,
				new HashSet<>()).evaluate(varnode, beforeIndex);
			wideAddressMemo.put(query, result);
			return result;
		}

		private ValueSet resolveBefore(Instruction instruction, Register register, int remaining,
				Set<Query> path) {
			if (remaining <= 0 || !spendRecoveryWork()) {
				return ValueSet.dynamic();
			}
			if (!functionBoundaries.isEmpty() &&
				functionBoundaries.peek().equals(instruction.getMinAddress())) {
				return ValueSet.dynamic();
			}
			Query query = new Query(instruction.getMinAddress(), register);
			if (!path.add(query)) {
				return ValueSet.dynamic();
			}
			try {
				RecoveryQuery memoKey = new RecoveryQuery(query, List.copyOf(functionBoundaries));
				ValueSet cached = recoveryMemo.get(memoKey);
				if (cached != null) return cached;
				List<Instruction> predecessors = predecessors(instruction);
				if (predecessors.isEmpty()) {
					return ValueSet.dynamic();
				}
				ValueSet result = ValueSet.empty();
				for (Instruction predecessor : predecessors) {
					result = result.union(valueAfter(predecessor, instruction, register,
						remaining - 1, path));
				}
				recoveryMemo.put(memoKey, result);
				return result;
			}
			finally {
				path.remove(query);
			}
		}

		private AddressValueSet resolveWideBefore(Instruction instruction, Register register,
				int remaining, Set<WideQuery> path) {
			if (remaining <= 0) {
				return AddressValueSet.unresolved();
			}
			WideQuery query = new WideQuery(instruction.getMinAddress(), register);
			boolean topLevel = path.isEmpty();
			WideMemo cached = wideRegisterMemo.get(query);
			if (cached != null && (cached.topLevel() || !topLevel)) {
				return cached.value();
			}
			if (!path.add(query)) {
				return AddressValueSet.unresolved();
			}
			try {
				List<WideFlowEdge> predecessors = widePredecessors(instruction);
				AddressValueSet result = externalEntrySeed(instruction, register);
				for (WideFlowEdge predecessor : predecessors) {
					AddressValueSet edgeValue = predecessor.callTarget() ?
						resolveWideBefore(predecessor.instruction(), register, remaining - 1, path) :
						wideValueAfter(predecessor.instruction(), register, remaining - 1, path);
					result = result.union(edgeValue);
				}
				if (predecessors.isEmpty() && result.isEmpty()) {
					result = AddressValueSet.unresolved();
				}
				if (cached == null || topLevel) {
					wideRegisterMemo.put(query, new WideMemo(result, topLevel));
				}
				return result;
			}
			finally {
				path.remove(query);
			}
		}

		private AddressValueSet wideValueAfter(Instruction instruction, Register register,
				int remaining, Set<WideQuery> path) {
			if (isCpuCall(instruction)) {
				AddressValueSet input =
					resolveWideBefore(instruction, register, remaining, path);
				return wideFunctionSummaryAtCall(instruction, register).apply(input);
			}
			PcodeOp[] ops = instruction.getPcode();
			for (int index = ops.length - 1; index >= 0; index--) {
				Varnode output = ops[index].getOutput();
				Register written = output == null ? null : program.getRegister(output);
				if (written != null && written.equals(register)) {
					return new WidePcodeEvaluation(instruction, ops, remaining, path)
							.evaluate(output, index + 1);
				}
			}
			if (writes(instruction, register)) {
				return resolveWideFromBytes(instruction, register);
			}
			return resolveWideBefore(instruction, register, remaining, path);
		}

		private WideFunctionSummary wideFunctionSummaryAtCall(Instruction call,
				Register register) {
			Address[] flows = call.getFlows();
			if (flows.length != 1) {
				return WideFunctionSummary.unknown();
			}
			Function function = listing.getFunctionAt(flows[0]);
			if (function == null) {
				function = listing.getFunctionContaining(flows[0]);
			}
			if (function == null) {
				return WideFunctionSummary.unknown();
			}
			ensureWideFunctionSummaries(register);
			return wideFunctionSummaries.getOrDefault(
				new FunctionRegisterQuery(function.getEntryPoint(), register),
				WideFunctionSummary.unknown());
		}

		private AddressValueSet externalEntrySeed(Instruction instruction, Register register) {
			Address address = instruction.getMinAddress();
			if (!program.getSymbolTable().isExternalEntryPoint(address)) {
				return AddressValueSet.empty();
			}
			Register iy = program.getRegister("IY");
			long offset = address.getUnsignedOffset();
			boolean restartOrInterrupt = address.getAddressSpace().equals(
				program.getAddressFactory().getDefaultAddressSpace()) && offset >= 8 &&
				offset <= 0x38 && (offset & 7) == 0;
			if (tiOsIyConvention && restartOrInterrupt && register.equals(iy)) {
				return AddressValueSet.known(model.tiOsIyBase(), register.getMinimumByteSize());
			}
			return AddressValueSet.unresolved();
		}

		private void ensureWideFunctionSummaries(Register register) {
			if (!summarizedWideRegisters.add(register)) {
				return;
			}
			List<Function> functions = new ArrayList<>();
			Map<Address, Set<Function>> callers = new HashMap<>();
			FunctionIterator iterator = program.getFunctionManager().getFunctions(true);
			while (iterator.hasNext()) {
				if (monitor.isCancelled()) {
					return;
				}
				Function function = iterator.next();
				functions.add(function);
				wideFunctionSummaries.put(
					new FunctionRegisterQuery(function.getEntryPoint(), register),
					WideFunctionSummary.unknown());
				InstructionIterator instructions = listing.getInstructions(function.getBody(), true);
				while (instructions.hasNext()) {
					Instruction instruction = instructions.next();
					if (!isCpuCall(instruction)) {
						continue;
					}
					Address[] flows = instruction.getFlows();
					if (flows.length == 1) {
						Function callee = listing.getFunctionAt(flows[0]);
						if (callee == null) {
							callee = listing.getFunctionContaining(flows[0]);
						}
						if (callee != null) {
							callers.computeIfAbsent(callee.getEntryPoint(),
								ignored -> new LinkedHashSet<>()).add(function);
						}
					}
				}
			}

			ArrayDeque<Function> work = new ArrayDeque<>(functions);
			Set<Address> queued = new HashSet<>();
			for (Function function : functions) {
				queued.add(function.getEntryPoint());
			}
			while (!work.isEmpty()) {
				if (monitor.isCancelled()) {
					return;
				}
				Function function = work.removeFirst();
				queued.remove(function.getEntryPoint());
				FunctionRegisterQuery query =
					new FunctionRegisterQuery(function.getEntryPoint(), register);
				WideFunctionSummary summary = analyzeWideFunction(function, register);
				if (summary.equals(wideFunctionSummaries.get(query))) {
					continue;
				}
				wideFunctionSummaries.put(query, summary);
				for (Function caller : callers.getOrDefault(function.getEntryPoint(), Set.of())) {
					if (queued.add(caller.getEntryPoint())) {
						work.add(caller);
					}
				}
			}
		}

		private WideFunctionSummary analyzeWideFunction(Function function, Register register) {
			Instruction entry = listing.getInstructionAt(function.getEntryPoint());
			if (entry == null) {
				return WideFunctionSummary.unknown();
			}
			WideFunctionSummary fast = fastWideFunctionSummary(function, register);
			if (fast != null) {
				return fast;
			}
			Map<Address, WideRegisterState> inputs = new HashMap<>();
			ArrayDeque<Instruction> work = new ArrayDeque<>();
			inputs.put(entry.getMinAddress(), WideRegisterState.entry());
			work.add(entry);
			WideAbstractValue returned = null;
			int visited = 0;
			while (!work.isEmpty() && visited++ < 16384) {
				Instruction instruction = work.removeFirst();
				WideRegisterState before = inputs.get(instruction.getMinAddress());
				WideRegisterState after = transferWideState(instruction, before, register);
				String mnemonic = instruction.getMnemonicString().toUpperCase(Locale.ROOT);
				boolean returns = mnemonic.startsWith("RET");
				if (returns) {
					returned = returned == null ? after.value() : returned.merge(after.value());
				}

				for (Instruction successor : functionSuccessors(function, instruction, returns)) {
					WideRegisterState previous = inputs.get(successor.getMinAddress());
					WideRegisterState merged = previous == null ? after : previous.merge(after);
					if (!merged.equals(previous)) {
						inputs.put(successor.getMinAddress(), merged);
						work.add(successor);
					}
				}
			}
			return returned == null || visited >= 16384 ? WideFunctionSummary.unknown() :
				WideFunctionSummary.from(returned);
		}

		private WideFunctionSummary fastWideFunctionSummary(Function function,
				Register register) {
			InstructionIterator instructions = listing.getInstructions(function.getBody(), true);
			while (instructions.hasNext()) {
				Instruction instruction = instructions.next();
				if (writesAnyPart(instruction, register)) {
					return null;
				}
				if (isCpuCall(instruction) &&
					!currentWideFunctionSummary(instruction, register).isIdentity()) {
					return null;
				}
			}
			return WideFunctionSummary.identity();
		}

		private WideRegisterState transferWideState(Instruction instruction,
				WideRegisterState before, Register register) {
			String mnemonic = instruction.getMnemonicString().toUpperCase(Locale.ROOT);
			Register operand = registerOperand(instruction, 0);
			if ("PUSH".equals(mnemonic)) {
				WideAbstractValue saved = sameRegister(operand, register) ? before.value() :
					WideAbstractValue.unknown();
				return before.push(saved);
			}
			if ("POP".equals(mnemonic)) {
				WideRegisterState popped = before.pop();
				return sameRegister(operand, register) ? popped.withValue(popped.popped()) :
					popped;
			}
			if ("EX".equals(mnemonic) && instruction.toString().toUpperCase(Locale.ROOT)
					.contains("(SP)") && instructionUsesRegister(instruction, register)) {
				return before.exchangeTop();
			}

			WideRegisterState result = before;
			if (isCpuCall(instruction)) {
				WideFunctionSummary callee = currentWideFunctionSummary(instruction, register);
				WideAbstractValue called = callee.apply(before.value());
				if (instruction.getFlowType().isConditional()) {
					called = called.merge(before.value());
				}
				result = before.withValue(called);
			}
			else if (writesAnyPart(instruction, register)) {
				Integer immediate = "LD".equals(mnemonic) && sameRegister(operand, register) ?
					scalarOperand(instruction, 1) : null;
				result = before.withValue(immediate == null ? WideAbstractValue.unknown() :
					WideAbstractValue.constant(immediate, register.getMinimumByteSize()));
			}

			Register sp = program.getRegister("SP");
			if (sp != null && !isCpuCall(instruction) &&
				!mnemonic.startsWith("RET") && writes(instruction, sp)) {
				result = result.invalidateStack();
			}
			return result;
		}

		private WideFunctionSummary currentWideFunctionSummary(Instruction call,
				Register register) {
			Address[] flows = call.getFlows();
			if (flows.length != 1) {
				return WideFunctionSummary.unknown();
			}
			Function callee = listing.getFunctionAt(flows[0]);
			if (callee == null) {
				callee = listing.getFunctionContaining(flows[0]);
			}
			return callee == null ? WideFunctionSummary.unknown() :
				wideFunctionSummaries.getOrDefault(
					new FunctionRegisterQuery(callee.getEntryPoint(), register),
					WideFunctionSummary.unknown());
		}

		private List<Instruction> functionSuccessors(Function function, Instruction instruction,
				boolean returns) {
			LinkedHashMap<Address, Instruction> result = new LinkedHashMap<>();
			Address fallThrough = instruction.getFallThrough();
			if (fallThrough != null && (!returns || instruction.getFlowType().isConditional()) &&
				function.getBody().contains(fallThrough)) {
				Instruction successor = listing.getInstructionAt(fallThrough);
				if (successor != null) {
					result.put(successor.getMinAddress(), successor);
				}
			}
			if (!isCpuCall(instruction) && !returns) {
				for (Address flow : instruction.getFlows()) {
					if (!function.getBody().contains(flow)) {
						continue;
					}
					Instruction successor = listing.getInstructionAt(flow);
					if (successor != null) {
						result.put(successor.getMinAddress(), successor);
					}
				}
			}
			return new ArrayList<>(result.values());
		}

		private static boolean sameRegister(Register first, Register second) {
			return first != null && second != null &&
				(first.equals(second) || first.contains(second) || second.contains(first));
		}

		private static boolean instructionUsesRegister(Instruction instruction,
				Register register) {
			for (Object object : instruction.getInputObjects()) {
				if (object instanceof Register input && sameRegister(input, register)) {
					return true;
				}
			}
			return false;
		}

		private AddressValueSet resolveWideFromBytes(Instruction instruction, Register register) {
			if (register.getMinimumByteSize() == 1) {
				return AddressValueSet.fromByte(resolveBefore(instruction, register));
			}
			if (register.getMinimumByteSize() != 2) {
				return AddressValueSet.unresolved();
			}
			Register low = byteRegister(register, 0);
			Register high = byteRegister(register, 1);
			if (low == null || high == null) {
				return AddressValueSet.unresolved();
			}
			return AddressValueSet.combineBytes(resolveBefore(instruction, low),
				resolveBefore(instruction, high));
		}

		private static Register byteRegister(Register container, int byteOffset) {
			if (container.getMinimumByteSize() == 1) {
				return byteOffset == 0 ? container : null;
			}
			int bitOffset = container.getLeastSignificantBitInBaseRegister() + byteOffset * 8;
			for (Register child : container.getChildRegisters()) {
				if (child.getBitLength() == 8 &&
					child.getLeastSignificantBitInBaseRegister() == bitOffset) {
					return child;
				}
			}
			return null;
		}

		private List<WideFlowEdge> widePredecessors(Instruction instruction) {
			LinkedHashMap<WideFlowEdgeKey, WideFlowEdge> result = new LinkedHashMap<>();
			Address fallFrom = instruction.getFallFrom();
			if (fallFrom != null) {
				Instruction predecessor = listing.getInstructionAt(fallFrom);
				if (predecessor != null) {
					WideFlowEdge edge = new WideFlowEdge(predecessor, false);
					result.put(new WideFlowEdgeKey(predecessor.getMinAddress(), false), edge);
				}
			}
			ReferenceIterator iterator = references.getReferencesTo(instruction.getMinAddress());
			while (iterator.hasNext()) {
				Reference reference = iterator.next();
				if (!reference.getReferenceType().isFlow()) {
					continue;
				}
				Instruction predecessor = listing.getInstructionContaining(reference.getFromAddress());
				if (predecessor != null && predecessor.getMinAddress().getAddressSpace() ==
						instruction.getMinAddress().getAddressSpace()) {
					boolean callTarget = reference.getReferenceType().isCall();
					WideFlowEdge edge = new WideFlowEdge(predecessor, callTarget);
					result.put(new WideFlowEdgeKey(predecessor.getMinAddress(), callTarget), edge);
				}
			}
			return new ArrayList<>(result.values());
		}

		private List<Instruction> predecessors(Instruction instruction) {
			LinkedHashMap<Address, Instruction> result = new LinkedHashMap<>();
			Address fallFrom = instruction.getFallFrom();
			if (fallFrom != null) {
				Instruction predecessor = listing.getInstructionAt(fallFrom);
				if (predecessor != null) {
					result.put(predecessor.getMinAddress(), predecessor);
				}
			}
			ReferenceIterator iterator = references.getReferencesTo(instruction.getMinAddress());
			while (iterator.hasNext()) {
				Reference reference = iterator.next();
				if (!reference.getReferenceType().isFlow()) {
					continue;
				}
				Instruction predecessor = listing.getInstructionContaining(reference.getFromAddress());
				if (predecessor != null && predecessor.getMinAddress().getAddressSpace() ==
						instruction.getMinAddress().getAddressSpace()) {
					result.put(predecessor.getMinAddress(), predecessor);
				}
			}
			return new ArrayList<>(result.values());
		}

		private ValueSet valueAfter(Instruction predecessor, Instruction successor,
				Register register, int remaining, Set<Query> path) {
			if (predecessor.getFlowType().isCall()) {
				ValueSet result = resolveCallResult(predecessor, register);
				if (predecessor.getFlowType().isConditional()) {
					result = result.union(resolveBefore(predecessor, register, remaining, path));
				}
				return result;
			}

			String mnemonic = predecessor.getMnemonicString().toUpperCase(Locale.ROOT);
			Register destination = registerOperand(predecessor, 0);
			if ("POP".equals(mnemonic) && destination != null &&
				destination.contains(register)) {
				return resolvePoppedValue(predecessor, register);
			}
			if ("LD".equals(mnemonic) && destination != null && destination.contains(register)) {
				if (isMemoryOperand(predecessor, 1)) {
					return resolveMemoryLoad(predecessor, register, destination);
				}
			}

			ValueSet pcodeValue = pcodeValueAfter(predecessor, register, remaining, path);
			if (pcodeValue != null) {
				return pcodeValue;
			}
			if (writes(predecessor, register)) {
				return ValueSet.dynamic();
			}
			return resolveBefore(predecessor, register, remaining, path);
		}

		private ValueSet resolveCallResult(Instruction call, Register register) {
			Address[] flows = call.getFlows();
			if (flows.length != 1) {
				return ValueSet.dynamic();
			}
			Function function = listing.getFunctionAt(flows[0]);
			if (function == null) {
				function = listing.getFunctionContaining(flows[0]);
			}
			if (function == null || function.getBody().getNumAddresses() > MAX_SUMMARY_BYTES) {
				return ValueSet.dynamic();
			}
			if (preservesRegister(function, register)) {
				return resolveBefore(call, register);
			}

			CallSummaryQuery query = new CallSummaryQuery(function.getEntryPoint(), register);
			ValueSet cached = callSummaries.get(query);
			if (cached != null) {
				return cached.withOrigin("return from " + function.getName());
			}
			if (!activeCallSummaries.add(query)) {
				return ValueSet.dynamic();
			}
			try {
				ValueSet result = ValueSet.empty();
				functionBoundaries.push(function.getEntryPoint());
				try {
					InstructionIterator instructions =
						listing.getInstructions(function.getBody(), true);
					while (instructions.hasNext()) {
						Instruction instruction = instructions.next();
						String mnemonic = instruction.getMnemonicString().toUpperCase(Locale.ROOT);
						if (instruction.getFlowType().isTerminal() && mnemonic.startsWith("RET")) {
							result = result.union(resolveBefore(instruction, register));
						}
					}
				}
				finally {
					functionBoundaries.pop();
				}
				if (result.isEmpty()) {
					result = ValueSet.dynamic();
				}
				callSummaries.put(query, result);
				return result.withOrigin("return from " + function.getName());
			}
			finally {
				activeCallSummaries.remove(query);
			}
		}

		private boolean preservesRegister(Function function, Register register) {
			FunctionRegisterQuery query =
				new FunctionRegisterQuery(function.getEntryPoint(), register);
			Boolean cached = preservedRegisterMemo.get(query);
			if (cached != null) {
				return cached;
			}
			InstructionIterator instructions = listing.getInstructions(function.getBody(), true);
			while (instructions.hasNext()) {
				Instruction instruction = instructions.next();
				if (isCpuCall(instruction) || writes(instruction, register)) {
					preservedRegisterMemo.put(query, false);
					return false;
				}
			}
			preservedRegisterMemo.put(query, true);
			return true;
		}

		private ValueSet resolveMemoryLoad(Instruction instruction, Register register,
				Register destination) {
			String representation = memoryOperandRepresentation(instruction, 1);
			Address address = addressOperand(instruction, 1);
			String origin = "runtime byte " + representation;
			if (address == null || register.getBitLength() > 8 || destination.getBitLength() > 8) {
				return ValueSet.memorySource(origin);
			}
			var block = program.getMemory().getBlock(address);
			if (block == null || block.isWrite() || address.getUnsignedOffset() >= 0x4000) {
				return ValueSet.memorySource(origin);
			}
			try {
				return ValueSet.knownFromSource(program.getMemory().getByte(address) & 0xff,
					"ROM byte " + representation);
			}
			catch (MemoryAccessException e) {
				return ValueSet.memorySource(origin);
			}
		}

		private static boolean isMemoryOperand(Instruction instruction, int operand) {
			int type = instruction.getOperandType(operand);
			if (OperandType.isIndirect(type) || OperandType.isDataReference(type)) {
				return true;
			}
			// The Z80 language does not consistently set the indirect operand bit for
			// register-indirect forms such as (HL), (DE), (IX+d), and (IY+d).
			String before = instruction.getSeparator(operand);
			String after = instruction.getSeparator(operand + 1);
			return (before != null && before.contains("(")) ||
				(after != null && after.contains(")"));
		}

		private static String memoryOperandRepresentation(Instruction instruction, int operand) {
			String representation = instruction.getDefaultOperandRepresentation(operand);
			String before = instruction.getSeparator(operand);
			String after = instruction.getSeparator(operand + 1);
			if (before != null && before.contains("(") && !representation.startsWith("(")) {
				representation = "(" + representation;
			}
			if (after != null && after.contains(")") && !representation.endsWith(")")) {
				representation += ")";
			}
			return representation;
		}

		private static Address addressOperand(Instruction instruction, int operand) {
			for (Object object : instruction.getOpObjects(operand)) {
				if (object instanceof Address address) {
					return address;
				}
			}
			return null;
		}

		private ValueSet resolvePoppedValue(Instruction pop, Register register) {
			ValueSet value =
				resolveStackBefore(pop, register, 0, MAX_STACK_DEPTH, new HashSet<>());
			if (value.isOnlyDynamic() && looksLikeSavedMappingReturn(pop)) {
				return ValueSet.savedMappingFromStack();
			}
			return value;
		}

		private boolean looksLikeSavedMappingReturn(Instruction pop) {
			Instruction current = pop;
			boolean sawOutput = false;
			for (int i = 0; i < 4; i++) {
				Address fallThrough = current.getFallThrough();
				current = fallThrough == null ? null : listing.getInstructionAt(fallThrough);
				if (current == null) {
					return false;
				}
				if (current.getFlowType().isTerminal()) {
					return sawOutput;
				}
				if (!ioStores(program, current).isEmpty()) {
					if (sawOutput) {
						return false;
					}
					sawOutput = true;
				}
			}
			return false;
		}

		private ValueSet resolveStackBefore(Instruction instruction, Register register,
				int stackDepth, int remaining, Set<StackQuery> path) {
			if (remaining <= 0) {
				return ValueSet.dynamic();
			}
			StackQuery query =
				new StackQuery(instruction.getMinAddress(), register, stackDepth);
			if (!path.add(query)) {
				return ValueSet.dynamic();
			}
			try {
				List<Instruction> predecessors = predecessors(instruction);
				if (predecessors.isEmpty()) {
					return stackDepth == 0 && restoreStubEntries.contains(instruction.getMinAddress()) ?
						ValueSet.savedStackValue() : ValueSet.dynamic();
				}
				ValueSet result = ValueSet.empty();
				for (Instruction predecessor : predecessors) {
					result = result.union(stackValueAfter(predecessor, register, stackDepth,
						remaining - 1, path));
				}
				return result;
			}
			finally {
				path.remove(query);
			}
		}

		private ValueSet stackValueAfter(Instruction predecessor, Register register,
				int stackDepth, int remaining, Set<StackQuery> path) {
			String mnemonic = predecessor.getMnemonicString().toUpperCase(Locale.ROOT);
			if ("PUSH".equals(mnemonic)) {
				if (stackDepth > 0) {
					return resolveStackBefore(predecessor, register, stackDepth - 1,
						remaining, path);
				}
				Register source = registerOperand(predecessor, 0);
				return source != null && source.contains(register) ?
					resolveBefore(predecessor, register) : ValueSet.dynamic();
			}
			if ("POP".equals(mnemonic)) {
				return resolveStackBefore(predecessor, register, stackDepth + 1, remaining,
					path);
			}
			if ("EX".equals(mnemonic) && usesStackPointer(predecessor)) {
				return stackDepth == 0 ? ValueSet.dynamic() :
					resolveStackBefore(predecessor, register, stackDepth, remaining, path);
			}
			if (changesStackPointer(predecessor)) {
				return ValueSet.dynamic();
			}
			return resolveStackBefore(predecessor, register, stackDepth, remaining, path);
		}

		private boolean changesStackPointer(Instruction instruction) {
			Register stackPointer = program.getRegister("SP");
			return stackPointer != null && writes(instruction, stackPointer) &&
				!isCpuCall(instruction);
		}

		private boolean usesStackPointer(Instruction instruction) {
			Register stackPointer = program.getRegister("SP");
			if (stackPointer == null) {
				return false;
			}
			for (int operand = 0; operand < instruction.getNumOperands(); operand++) {
				for (Object object : instruction.getOpObjects(operand)) {
					if (object instanceof Register used && used.equals(stackPointer)) {
						return true;
					}
				}
			}
			return false;
		}

		private ValueSet resolveAt(Instruction instruction, Varnode target, PcodeOp before,
				int remaining, Set<Query> path) {
			PcodeOp[] ops = instruction.getPcode();
			int beforeIndex = ops.length;
			for (int index = 0; index < ops.length; index++) {
				if (ops[index].getSeqnum().equals(before.getSeqnum())) {
					beforeIndex = index;
					break;
				}
			}
			return new PcodeEvaluation(instruction, ops, remaining, path)
				.evaluate(target, beforeIndex);
		}

		private ValueSet pcodeValueAfter(Instruction instruction, Register register,
				int remaining, Set<Query> path) {
			PcodeOp[] ops = instruction.getPcode();
			Varnode result = null;
			int resultIndex = -1;
			for (int index = 0; index < ops.length; index++) {
				PcodeOp op = ops[index];
				Varnode output = op.getOutput();
				if (output == null) {
					continue;
				}
				Register written = program.getRegister(output);
				if (written != null && written.contains(register)) {
					result = output;
					resultIndex = index;
				}
			}
			return result == null ? null :
				new PcodeEvaluation(instruction, ops, remaining, path)
					.evaluate(result, resultIndex + 1,
						registerByteOffset(program.getRegister(result), register));
		}

		private static int registerByteOffset(Register container, Register register) {
			if (container == null || register == null) {
				return 0;
			}
			int bitOffset = register.getLeastSignificantBitInBaseRegister() -
				container.getLeastSignificantBitInBaseRegister();
			return Math.max(0, bitOffset / 8);
		}

		private final class PcodeEvaluation {
			private final Instruction instruction;
			private final PcodeOp[] ops;
			private final int remaining;
			private final Set<Query> path;
			private final Map<PcodeQuery, ValueSet> memo = new HashMap<>();
			private final Map<PcodeQuery, ValueSet> inputs = new HashMap<>();
			private final Set<PcodeQuery> active = new HashSet<>();

			PcodeEvaluation(Instruction instruction, PcodeOp[] ops, int remaining,
					Set<Query> path) {
				this.instruction = instruction;
				this.ops = ops;
				this.remaining = remaining;
				this.path = path;
			}

			ValueSet evaluate(Varnode varnode, int beforeIndex) {
				return evaluate(varnode, beforeIndex, 0);
			}

			ValueSet evaluate(Varnode varnode, int beforeIndex, int byteOffset) {
				if (!spendRecoveryWork()) return ValueSet.dynamic();
				if (varnode.isConstant()) {
					return ValueSet.known((int) (varnode.getOffset() >>> (byteOffset * 8)));
				}
				if (byteOffset < 0 || byteOffset >= varnode.getSize()) {
					return ValueSet.dynamic();
				}
				PcodeQuery query = new PcodeQuery(varnode, beforeIndex, byteOffset);
				ValueSet cached = memo.get(query);
				if (cached != null) {
					return cached;
				}
				if (!active.add(query)) {
					return ValueSet.dynamic();
				}
				try {
					for (int index = beforeIndex - 1; index >= 0; index--) {
						if (varnode.equals(ops[index].getOutput())) {
							ValueSet value = evaluateOp(ops[index], index, byteOffset);
							memo.put(query, value);
							return value;
						}
					}
					if (varnode.isRegister()) {
						Register register = program.getRegister(varnode);
						if (register != null) {
							register = byteRegister(register, byteOffset);
							if (register == null) {
								return ValueSet.dynamic();
							}
							Register resolvedRegister = register;
							return inputs.computeIfAbsent(
								new PcodeQuery(varnode, -1, byteOffset),
								ignored -> resolveBefore(instruction, resolvedRegister, remaining, path));
						}
					}
					return ValueSet.dynamic();
				}
				finally {
					active.remove(query);
				}
			}

			private Register byteRegister(Register container, int byteOffset) {
				if (container.getMinimumByteSize() == 1) {
					return byteOffset == 0 ? container : null;
				}
				int bitOffset = container.getLeastSignificantBitInBaseRegister() +
					byteOffset * 8;
				for (Register child : container.getChildRegisters()) {
					if (child.getBitLength() == 8 &&
						child.getLeastSignificantBitInBaseRegister() == bitOffset) {
						return child;
					}
				}
				return byteOffset == 0 ? container : null;
			}

			private ValueSet evaluateOp(PcodeOp op, int opIndex, int byteOffset) {
				java.util.function.IntFunction<ValueSet> input = index ->
					evaluate(op.getInput(index), opIndex, byteOffset);
				return switch (op.getOpcode()) {
				case PcodeOp.COPY -> input.apply(0);
				case PcodeOp.INT_ZEXT -> byteOffset < op.getInput(0).getSize() ?
					input.apply(0) : ValueSet.known(0);
				case PcodeOp.INT_SEXT -> byteOffset < op.getInput(0).getSize() ?
					input.apply(0) : ValueSet.dynamic();
				case PcodeOp.LOAD -> byteOffset == 0 ? evaluateLoad(op, opIndex) :
					ValueSet.dynamic();
				case PcodeOp.INT_ADD -> byteOffset == 0 ?
					input.apply(0).combine(input.apply(1), (a, b) -> a + b) : ValueSet.dynamic();
				case PcodeOp.INT_SUB -> {
					if (byteOffset != 0) {
						yield ValueSet.dynamic();
					}
					ValueSet left = input.apply(0);
					ValueSet right = input.apply(1);
					yield op.getInput(0).equals(op.getInput(1)) || left == right ?
						ValueSet.known(0) : left.combine(right, (a, b) -> a - b);
				}
				case PcodeOp.INT_MULT -> byteOffset == 0 ?
					input.apply(0).combine(input.apply(1), (a, b) -> a * b) : ValueSet.dynamic();
				case PcodeOp.INT_AND, PcodeOp.INT_OR -> {
					ValueSet left = input.apply(0);
					ValueSet right = input.apply(1);
					yield op.getInput(0).equals(op.getInput(1)) || left == right ? left :
						left.combine(right, op.getOpcode() == PcodeOp.INT_AND ?
							(a, b) -> a & b : (a, b) -> a | b);
				}
				case PcodeOp.INT_XOR -> {
					ValueSet left = input.apply(0);
					ValueSet right = input.apply(1);
					yield op.getInput(0).equals(op.getInput(1)) || left == right ?
						ValueSet.known(0) : left.combine(right, (a, b) -> a ^ b);
				}
				case PcodeOp.INT_LEFT -> byteOffset == 0 ?
					input.apply(0).combine(evaluate(op.getInput(1), opIndex),
						(a, b) -> a << (b & 7)) : ValueSet.dynamic();
				case PcodeOp.INT_RIGHT -> byteOffset == 0 ?
					input.apply(0).combine(evaluate(op.getInput(1), opIndex),
						(a, b) -> a >>> (b & 7)) : ValueSet.dynamic();
				case PcodeOp.INT_SRIGHT -> byteOffset == 0 ?
					input.apply(0).combine(evaluate(op.getInput(1), opIndex),
						(a, b) -> (byte) a >> (b & 7)) : ValueSet.dynamic();
				case PcodeOp.INT_NEGATE -> input.apply(0).map(value -> ~value);
				case PcodeOp.INT_2COMP -> byteOffset == 0 ?
					input.apply(0).map(value -> -value) : ValueSet.dynamic();
				case PcodeOp.PIECE -> byteOffset < op.getInput(1).getSize() ?
					evaluate(op.getInput(1), opIndex, byteOffset) :
					evaluate(op.getInput(0), opIndex,
						byteOffset - op.getInput(1).getSize());
				case PcodeOp.SUBPIECE -> op.getInput(1).isConstant() ?
					evaluate(op.getInput(0), opIndex,
						byteOffset + (int) op.getInput(1).getOffset()) : ValueSet.dynamic();
				default -> ValueSet.dynamic();
				};
			}

			private ValueSet evaluateLoad(PcodeOp op, int opIndex) {
				if (op.getNumInputs() != 2 || !op.getInput(0).isConstant()) {
					return ValueSet.dynamic();
				}
				AddressSpace space = program.getAddressFactory()
						.getAddressSpace((int) op.getInput(0).getOffset());
				if (space != null && "io".equals(space.getName())) {
					ValueSet ports = evaluate(op.getInput(1), opIndex);
					return ValueSet.savedBanks(ports.referenceValues(),
						ports.hasUnlistedPossibilities()).withOrigin("bank-read@" + instruction.getMinAddress());
				}
				String source = describePcodeAddress(instruction, op.getInput(1), op);
				return ValueSet.memorySource(source == null ? "runtime byte from p-code LOAD" :
					"runtime byte (" + source + ")");
			}
		}

		private final class WidePcodeEvaluation {
			private final Instruction instruction;
			private final PcodeOp[] ops;
			private final int remaining;
			private final Set<WideQuery> path;
			private final Map<WidePcodeQuery, AddressValueSet> memo = new HashMap<>();
			private final Set<WidePcodeQuery> active = new HashSet<>();

			WidePcodeEvaluation(Instruction instruction, PcodeOp[] ops, int remaining,
					Set<WideQuery> path) {
				this.instruction = instruction;
				this.ops = ops;
				this.remaining = remaining;
				this.path = path;
			}

			AddressValueSet evaluate(Varnode varnode, int beforeIndex) {
				if (!spendRecoveryWork()) return AddressValueSet.unresolved();
				if (varnode.getSize() > 2) {
					return AddressValueSet.unresolved();
				}
				if (varnode.isConstant()) {
					return AddressValueSet.known((int) varnode.getOffset(), varnode.getSize());
				}
				WidePcodeQuery query = new WidePcodeQuery(varnode, beforeIndex);
				AddressValueSet cached = memo.get(query);
				if (cached != null) {
					return cached;
				}
				if (!active.add(query)) {
					return AddressValueSet.unresolved();
				}
				try {
					for (int index = beforeIndex - 1; index >= 0; index--) {
						if (varnode.equals(ops[index].getOutput())) {
							AddressValueSet value = evaluateOp(ops[index], index);
							memo.put(query, value);
							return value;
						}
					}
					if (varnode.isRegister()) {
						Register register = program.getRegister(varnode);
						if (register != null) {
							return resolveWideBefore(instruction, register, remaining, path);
						}
					}
					return AddressValueSet.unresolved();
				}
				finally {
					active.remove(query);
				}
			}

			private AddressValueSet evaluateOp(PcodeOp op, int opIndex) {
				java.util.function.IntFunction<AddressValueSet> input =
					index -> evaluate(op.getInput(index), opIndex);
				int outputSize = op.getOutput() == null ? 2 : op.getOutput().getSize();
				return switch (op.getOpcode()) {
					case PcodeOp.COPY -> input.apply(0).resize(outputSize, false);
					case PcodeOp.INT_ZEXT -> input.apply(0).resize(outputSize, false);
					case PcodeOp.INT_SEXT -> input.apply(0).resize(outputSize, true);
					case PcodeOp.INT_ADD -> input.apply(0).combine(input.apply(1),
						(a, b) -> a + b, outputSize);
					case PcodeOp.INT_SUB -> input.apply(0).combine(input.apply(1),
						(a, b) -> a - b, outputSize);
					case PcodeOp.INT_MULT -> input.apply(0).combine(input.apply(1),
						(a, b) -> a * b, outputSize);
					case PcodeOp.INT_AND -> input.apply(0).combine(input.apply(1),
						(a, b) -> a & b, outputSize);
					case PcodeOp.INT_OR -> input.apply(0).combine(input.apply(1),
						(a, b) -> a | b, outputSize);
					case PcodeOp.INT_XOR -> input.apply(0).combine(input.apply(1),
						(a, b) -> a ^ b, outputSize);
					case PcodeOp.INT_LEFT -> input.apply(0).combine(input.apply(1),
						(a, b) -> a << (b & 0x1f), outputSize);
					case PcodeOp.INT_RIGHT -> input.apply(0).combine(input.apply(1),
						(a, b) -> a >>> (b & 0x1f), outputSize);
					case PcodeOp.INT_SRIGHT -> input.apply(0).signedCombine(input.apply(1),
						(a, b) -> a >> (b & 0x1f), op.getInput(0).getSize(), outputSize);
					case PcodeOp.INT_NEGATE -> input.apply(0).map(value -> ~value, outputSize);
					case PcodeOp.INT_2COMP -> input.apply(0).map(value -> -value, outputSize);
					case PcodeOp.PIECE -> AddressValueSet.piece(input.apply(0),
						input.apply(1), op.getInput(1).getSize(), outputSize);
					case PcodeOp.SUBPIECE -> op.getInput(1).isConstant() ?
						input.apply(0).subpiece((int) op.getInput(1).getOffset(), outputSize) :
						AddressValueSet.unresolved();
					default -> AddressValueSet.unresolved();
				};
			}
		}

		private String describePcodeAddress(Instruction instruction, Varnode address,
				PcodeOp before) {
			Map<Varnode, PcodeOp> definitions = new HashMap<>();
			for (PcodeOp op : instruction.getPcode()) {
				if (op.getSeqnum().equals(before.getSeqnum())) {
					break;
				}
				if (op.getOutput() != null) {
					definitions.put(op.getOutput(), op);
				}
			}
			Set<Varnode> visited = new HashSet<>();
			while (visited.add(address)) {
				Register register = program.getRegister(address);
				if (register != null) {
					return register.getName();
				}
				PcodeOp definition = definitions.get(address);
				if (definition == null || (definition.getOpcode() != PcodeOp.COPY &&
					definition.getOpcode() != PcodeOp.INT_ZEXT &&
					definition.getOpcode() != PcodeOp.INT_SEXT)) {
					return null;
				}
				address = definition.getInput(0);
			}
			return null;
		}

		private static boolean writes(Instruction instruction, Register register) {
			for (Object object : instruction.getResultObjects()) {
				if (object instanceof Register result && result.contains(register)) {
					return true;
				}
			}
			return false;
		}

		private static boolean writesAnyPart(Instruction instruction, Register register) {
			for (Object object : instruction.getResultObjects()) {
				if (object instanceof Register result &&
					(result.contains(register) || register.contains(result))) {
					return true;
				}
			}
			return false;
		}
	}

	private record Query(Address address, Register register) {}
	private record RecoveryQuery(Query query, List<Address> boundaries) {}
	private record WideQuery(Address address, Register register) {}
	private record WideMemo(AddressValueSet value, boolean topLevel) {}
	private record WideFlowEdge(Instruction instruction, boolean callTarget) {}
	private record WideFlowEdgeKey(Address address, boolean callTarget) {}
	private record WidePcodeQuery(Varnode varnode, int beforeIndex) {}
	private record WideAccessQuery(Address address, Varnode varnode, int beforeIndex) {}
	private record PcodeQuery(Varnode varnode, int beforeIndex, int byteOffset) {}
	private record StackQuery(Address address, Register register, int stackDepth) {}
	private record CallSummaryQuery(Address entry, Register register) {}
	private record FunctionRegisterQuery(Address entry, Register register) {}
	private enum RestoreKind { NONE, SAVED, ENTRY }

	private enum WideAbstractKind { INPUT, CONSTANT, UNKNOWN }

	private record WideAbstractValue(WideAbstractKind kind, AddressValueSet constants) {
		static WideAbstractValue input() {
			return new WideAbstractValue(WideAbstractKind.INPUT, AddressValueSet.empty());
		}

		static WideAbstractValue constant(int value, int size) {
			return new WideAbstractValue(WideAbstractKind.CONSTANT,
				AddressValueSet.known(value, size));
		}

		static WideAbstractValue constant(AddressValueSet values) {
			return values.unknown() ? unknown() :
				new WideAbstractValue(WideAbstractKind.CONSTANT, values);
		}

		static WideAbstractValue unknown() {
			return new WideAbstractValue(WideAbstractKind.UNKNOWN,
				AddressValueSet.unresolved());
		}

		WideAbstractValue merge(WideAbstractValue other) {
			if (equals(other)) {
				return this;
			}
			if (kind == WideAbstractKind.CONSTANT && other.kind == WideAbstractKind.CONSTANT) {
				return constant(constants.union(other.constants));
			}
			return unknown();
		}
	}

	private record WideFunctionSummary(WideAbstractKind kind, AddressValueSet constants) {
		static WideFunctionSummary identity() {
			return new WideFunctionSummary(WideAbstractKind.INPUT, AddressValueSet.empty());
		}

		static WideFunctionSummary unknown() {
			return new WideFunctionSummary(WideAbstractKind.UNKNOWN,
				AddressValueSet.unresolved());
		}

		static WideFunctionSummary from(WideAbstractValue value) {
			return new WideFunctionSummary(value.kind(), value.constants());
		}

		boolean isIdentity() {
			return kind == WideAbstractKind.INPUT;
		}

		AddressValueSet apply(AddressValueSet input) {
			return switch (kind) {
				case INPUT -> input;
				case CONSTANT -> constants;
				case UNKNOWN -> AddressValueSet.unresolved();
			};
		}

		WideAbstractValue apply(WideAbstractValue input) {
			return switch (kind) {
				case INPUT -> input;
				case CONSTANT -> WideAbstractValue.constant(constants);
				case UNKNOWN -> WideAbstractValue.unknown();
			};
		}
	}

	private record WideRegisterState(WideAbstractValue value,
			List<WideAbstractValue> stack, boolean stackKnown, WideAbstractValue popped) {
		WideRegisterState {
			stack = List.copyOf(stack);
		}

		static WideRegisterState entry() {
			return new WideRegisterState(WideAbstractValue.input(), List.of(), true,
				WideAbstractValue.unknown());
		}

		WideRegisterState withValue(WideAbstractValue newValue) {
			return new WideRegisterState(newValue, stack, stackKnown, popped);
		}

		WideRegisterState push(WideAbstractValue saved) {
			if (!stackKnown) {
				return this;
			}
			ArrayList<WideAbstractValue> values = new ArrayList<>(stack);
			values.add(saved);
			return new WideRegisterState(value, values, true, popped);
		}

		WideRegisterState pop() {
			if (!stackKnown || stack.isEmpty()) {
				return new WideRegisterState(value, List.of(), false,
					WideAbstractValue.unknown());
			}
			ArrayList<WideAbstractValue> values = new ArrayList<>(stack);
			WideAbstractValue top = values.remove(values.size() - 1);
			return new WideRegisterState(value, values, true, top);
		}

		WideRegisterState exchangeTop() {
			if (!stackKnown || stack.isEmpty()) {
				return new WideRegisterState(WideAbstractValue.unknown(), List.of(), false,
					WideAbstractValue.unknown());
			}
			ArrayList<WideAbstractValue> values = new ArrayList<>(stack);
			WideAbstractValue top = values.set(values.size() - 1, value);
			return new WideRegisterState(top, values, true, popped);
		}

		WideRegisterState invalidateStack() {
			return new WideRegisterState(value, List.of(), false, popped);
		}

		WideRegisterState merge(WideRegisterState other) {
			WideAbstractValue mergedValue = value.merge(other.value);
			if (!stackKnown || !other.stackKnown || stack.size() != other.stack.size()) {
				return new WideRegisterState(mergedValue, List.of(), false,
					WideAbstractValue.unknown());
			}
			ArrayList<WideAbstractValue> mergedStack = new ArrayList<>(stack.size());
			for (int index = 0; index < stack.size(); index++) {
				mergedStack.add(stack.get(index).merge(other.stack.get(index)));
			}
			return new WideRegisterState(mergedValue, mergedStack, true,
				popped.merge(other.popped));
		}
	}

	private record AddressValueSet(Set<Integer> values, boolean unknown, int size) {
		AddressValueSet {
			int mask = mask(size);
			LinkedHashSet<Integer> normalized = values.stream()
					.map(value -> value & mask)
					.collect(java.util.stream.Collectors.toCollection(LinkedHashSet::new));
			if (normalized.size() > MAX_VALUES) {
				normalized.clear();
				unknown = true;
			}
			values = Collections.unmodifiableSet(normalized);
		}

		static AddressValueSet empty() {
			return new AddressValueSet(Set.of(), false, 2);
		}

		static AddressValueSet unresolved() {
			return new AddressValueSet(Set.of(), true, 2);
		}

		static AddressValueSet known(int value, int size) {
			return new AddressValueSet(Set.of(value), false, size);
		}

		boolean isEmpty() {
			return values.isEmpty() && !unknown;
		}

		static AddressValueSet fromByte(ValueSet value) {
			Set<Integer> candidates = value.referenceValues();
			return new AddressValueSet(candidates,
				value.hasUnlistedPossibilities() || candidates.isEmpty(), 1);
		}

		static AddressValueSet combineBytes(ValueSet low, ValueSet high) {
			Set<Integer> lows = low.referenceValues();
			Set<Integer> highs = high.referenceValues();
			LinkedHashSet<Integer> result = new LinkedHashSet<>();
			for (int highByte : highs) {
				for (int lowByte : lows) {
					result.add(((highByte & 0xff) << 8) | (lowByte & 0xff));
				}
			}
			boolean unknown = low.hasUnlistedPossibilities() || high.hasUnlistedPossibilities() ||
				lows.isEmpty() || highs.isEmpty();
			return new AddressValueSet(result, unknown, 2);
		}

		AddressValueSet union(AddressValueSet other) {
			if (values.isEmpty() && !unknown) {
				return other;
			}
			if (other.values.isEmpty() && !other.unknown) {
				return this;
			}
			LinkedHashSet<Integer> result = new LinkedHashSet<>(values);
			result.addAll(other.values);
			return new AddressValueSet(result, unknown || other.unknown, Math.max(size, other.size));
		}

		AddressValueSet resize(int newSize, boolean signed) {
			if (newSize > 2) {
				return unresolved();
			}
			LinkedHashSet<Integer> result = new LinkedHashSet<>();
			for (int value : values) {
				int resized = value;
				if (signed && newSize > size) {
					int signBit = 1 << (size * 8 - 1);
					if ((value & signBit) != 0) {
						resized |= ~mask(size);
					}
				}
				result.add(resized);
			}
			return new AddressValueSet(result, unknown, newSize);
		}

		AddressValueSet combine(AddressValueSet other,
				java.util.function.IntBinaryOperator operation, int outputSize) {
			LinkedHashSet<Integer> result = new LinkedHashSet<>();
			for (int left : values) {
				for (int right : other.values) {
					result.add(operation.applyAsInt(left, right));
				}
			}
			return new AddressValueSet(result, unknown || other.unknown, outputSize);
		}

		AddressValueSet signedCombine(AddressValueSet other,
				java.util.function.IntBinaryOperator operation, int inputSize, int outputSize) {
			LinkedHashSet<Integer> result = new LinkedHashSet<>();
			int signBit = 1 << (inputSize * 8 - 1);
			for (int left : values) {
				int signedLeft = (left & signBit) == 0 ? left : left | ~mask(inputSize);
				for (int right : other.values) {
					result.add(operation.applyAsInt(signedLeft, right));
				}
			}
			return new AddressValueSet(result, unknown || other.unknown, outputSize);
		}

		AddressValueSet map(java.util.function.IntUnaryOperator operation, int outputSize) {
			return new AddressValueSet(values.stream().map(operation::applyAsInt)
					.collect(java.util.stream.Collectors.toCollection(LinkedHashSet::new)), unknown,
				outputSize);
		}

		static AddressValueSet piece(AddressValueSet high, AddressValueSet low, int lowSize,
				int outputSize) {
			return high.combine(low, (highValue, lowValue) ->
				(highValue << (lowSize * 8)) | lowValue, outputSize);
		}

		AddressValueSet subpiece(int byteOffset, int outputSize) {
			return map(value -> value >>> (byteOffset * 8), outputSize);
		}

		private static int mask(int size) {
			return size >= 4 ? -1 : (1 << (size * 8)) - 1;
		}
	}

	private record ValueSet(Set<Integer> values, int knownMask, int knownValue,
			boolean implicitValues, Set<String> origins, Set<Integer> savedBankPorts,
			boolean savedStackEntry, boolean savedStackMapping) {
		ValueSet {
			values = Collections.unmodifiableSet(new LinkedHashSet<>(values.stream()
				.map(value -> value & 0xff).toList()));
			knownMask &= 0xff;
			knownValue &= knownMask;
			origins = Collections.unmodifiableSet(new LinkedHashSet<>(origins));
			savedBankPorts =
				Collections.unmodifiableSet(new LinkedHashSet<>(savedBankPorts));
		}

		static ValueSet empty() {
			return new ValueSet(Set.of(), 0, 0, false, Set.of(), Set.of(), false, false);
		}

		static ValueSet known(int value) {
			value &= 0xff;
			return new ValueSet(Set.of(value), 0xff, value, false, Set.of(), Set.of(),
				false, false);
		}

		static ValueSet knownFromSource(int value, String origin) {
			return known(value).withOrigin(origin);
		}

		static ValueSet abstractValues(Set<Integer> values, boolean unknown, String origin) {
			return new ValueSet(values, 0, 0, unknown, Set.of(origin), Set.of(), false, false);
		}

		static ValueSet dynamic() {
			return new ValueSet(Set.of(), 0, 0, true, Set.of(), Set.of(), false, false);
		}

		static ValueSet memorySource(String origin) {
			return new ValueSet(Set.of(), 0, 0, true, Set.of(origin), Set.of(), false,
				false);
		}

		static ValueSet savedBanks(Collection<Integer> ports, boolean unknown) {
			return new ValueSet(Set.of(), 0, 0, true, Set.of(), new LinkedHashSet<>(ports),
				false, false);
		}

		static ValueSet savedStackValue() {
			return new ValueSet(Set.of(), 0, 0, true, Set.of(), Set.of(), true, false);
		}

		static ValueSet savedMappingFromStack() {
			return new ValueSet(Set.of(), 0, 0, true, Set.of(), Set.of(), false, true);
		}

		ValueSet withOrigin(String origin) {
			if (origin == null || origin.isBlank() || origins.contains(origin)) {
				return this;
			}
			LinkedHashSet<String> result = new LinkedHashSet<>(origins);
			result.add(origin);
			return new ValueSet(values, knownMask, knownValue, implicitValues, result,
				savedBankPorts, savedStackEntry, savedStackMapping);
		}

		ValueSet union(ValueSet other) {
			if (isEmpty()) {
				return other;
			}
			if (other.isEmpty()) {
				return this;
			}
			LinkedHashSet<Integer> candidates = new LinkedHashSet<>(possibleValues());
			candidates.addAll(other.possibleValues());
			LinkedHashSet<String> resultOrigins = new LinkedHashSet<>(origins);
			resultOrigins.addAll(other.origins);
			LinkedHashSet<Integer> savedPorts = new LinkedHashSet<>(savedBankPorts);
			savedPorts.retainAll(other.savedBankPorts);
			return fromCandidates(candidates, resultOrigins, savedPorts,
				savedStackEntry && other.savedStackEntry,
				savedStackMapping && other.savedStackMapping);
		}

		ValueSet map(java.util.function.IntUnaryOperator operation) {
			LinkedHashSet<Integer> result = new LinkedHashSet<>();
			for (int value : possibleValues()) {
				result.add(operation.applyAsInt(value) & 0xff);
			}
			return fromCandidates(result, transformedOrigins(), Set.of(), false, false);
		}

		ValueSet combine(ValueSet other, java.util.function.IntBinaryOperator operation) {
			LinkedHashSet<Integer> result = new LinkedHashSet<>();
			Set<Integer> rightValues = other.possibleValues();
			boolean[] seen = new boolean[256];
			combinations:
			for (int left : possibleValues()) {
				for (int right : rightValues) {
					int value = operation.applyAsInt(left, right) & 0xff;
					if (!seen[value]) {
						seen[value] = true;
						result.add(value);
						// The byte-domain result is already complete; no precision is lost.
						if (result.size() == 256) break combinations;
					}
				}
			}
			LinkedHashSet<String> resultOrigins = new LinkedHashSet<>(transformedOrigins());
			resultOrigins.addAll(other.transformedOrigins());
			return fromCandidates(result, resultOrigins, Set.of(), false, false);
		}

		private Set<String> transformedOrigins() {
			LinkedHashSet<String> result = new LinkedHashSet<>(origins);
			for (int port : savedBankPorts) {
				result.add("bank port 0x%02X readback".formatted(port));
			}
			if (savedStackEntry) {
				result.add("saved entry bank");
			}
			if (savedStackMapping) {
				result.add("saved stack bank");
			}
			return result;
		}

		private static ValueSet fromCandidates(Collection<Integer> candidates,
				Collection<String> origins, Collection<Integer> savedPorts,
				boolean savedEntry, boolean savedMapping) {
			LinkedHashSet<Integer> normalized = candidates.stream()
				.map(value -> value & 0xff)
				.collect(java.util.stream.Collectors.toCollection(LinkedHashSet::new));
			int[] bits = commonBits(normalized);
			boolean implicit = normalized.size() > MAX_VALUES;
			Set<Integer> explicit = implicit ? Set.of() : normalized;
			return new ValueSet(explicit, bits[0], bits[1], implicit,
				new LinkedHashSet<>(origins), new LinkedHashSet<>(savedPorts), savedEntry,
				savedMapping);
		}

		private static int[] commonBits(Collection<Integer> candidates) {
			if (candidates.isEmpty()) {
				return new int[] { 0, 0 };
			}
			int ones = 0xff;
			int zeros = 0xff;
			for (int value : candidates) {
				ones &= value;
				zeros &= ~value;
			}
			return new int[] { (ones | zeros) & 0xff, ones & 0xff };
		}

		Set<Integer> possibleValues() {
			LinkedHashSet<Integer> result = new LinkedHashSet<>(values);
			if (implicitValues) {
				for (int value = 0; value <= 0xff; value++) {
					if ((value & knownMask) == knownValue) {
						result.add(value);
					}
				}
			}
			return result;
		}

		Set<Integer> referenceValues() {
			Set<Integer> candidates = possibleValues();
			return candidates.size() <= MAX_VALUES ? candidates : Set.of();
		}

		Set<Integer> decodeValues() {
			Set<Integer> candidates = possibleValues();
			return candidates.size() <= MAX_DECODE_VALUES ? candidates : Set.of();
		}

		boolean hasUnlistedPossibilities() {
			return possibleValues().size() > MAX_VALUES;
		}

		RestoreKind restoreKind(List<Integer> outputPorts, TiCalculatorModel model) {
			if (savedStackEntry) {
				return RestoreKind.ENTRY;
			}
			for (int savedPort : savedBankPorts) {
				for (int outputPort : outputPorts) {
					if (model.sameBankControlPort(savedPort, outputPort)) {
						return RestoreKind.ENTRY;
					}
				}
			}
			return savedStackMapping ? RestoreKind.SAVED : RestoreKind.NONE;
		}

		boolean isOnlyDynamic() {
			return implicitValues && knownMask == 0 && values.isEmpty() && origins.isEmpty() &&
				savedBankPorts.isEmpty() && !savedStackEntry && !savedStackMapping;
		}

		boolean isEmpty() {
			return values.isEmpty() && !implicitValues && origins.isEmpty() &&
				savedBankPorts.isEmpty() && !savedStackEntry && !savedStackMapping;
		}

		String describe() {
			List<String> parts = new ArrayList<>();
			Set<Integer> candidates = possibleValues();
			boolean hasSymbol = !savedBankPorts.isEmpty() || savedStackEntry || savedStackMapping;
			if (!candidates.isEmpty() && (!implicitValues || knownMask != 0) && !hasSymbol) {
				if (candidates.size() <= MAX_DESCRIBED_VALUES) {
					parts.add(candidates.stream().sorted()
						.map(value -> "0x%02X".formatted(value))
						.collect(java.util.stream.Collectors.joining(" or ")));
				}
				else {
					parts.add("%d possible values (bits %s)".formatted(candidates.size(),
						bitPattern()));
				}
			}
			if (!savedBankPorts.isEmpty() || savedStackEntry) {
				for (int port : savedBankPorts.stream().sorted().toList()) {
					parts.add("saved bank port 0x%02X".formatted(port));
				}
				if (savedStackEntry) {
					parts.add("saved entry bank");
				}
			}
			if (savedStackMapping) {
				parts.add("saved stack bank");
			}
			String description = parts.isEmpty() ? "" : String.join(" or ", parts);
			List<String> displayOrigins = origins.stream()
				.filter(origin -> !origin.startsWith("bank-read@")).toList();
			if (!displayOrigins.isEmpty()) {
				String provenance = String.join(" or ", displayOrigins);
				description = description.isEmpty() ? provenance : description + " from " + provenance;
			}
			return description.isEmpty() ? "dynamic" : description;
		}

		private String bitPattern() {
			StringBuilder result = new StringBuilder(8);
			for (int bit = 7; bit >= 0; bit--) {
				int mask = 1 << bit;
				result.append((knownMask & mask) == 0 ? 'x' :
					(knownValue & mask) == 0 ? '0' : '1');
			}
			return result.toString();
		}
	}
}
