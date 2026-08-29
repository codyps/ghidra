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
import ghidra.program.model.address.*;
import ghidra.program.disassemble.Disassembler;
import ghidra.program.model.lang.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.*;
import ghidra.program.model.pcode.*;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.*;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** Resolves Z80 bank-port writes to the bank overlay blocks created by the loader. */
public class TiBankSwitchAnalyzer extends AbstractAnalyzer {
	private static final String NAME = "TI Calculator Bank Switches";
	private static final String DESCRIPTION =
		"Finds TI calculator bank-port writes and adds references to resolvable bank overlays.";
	private static final int MAX_VALUE_DEPTH = 64;
	private static final int MAX_STACK_DEPTH = 256;
	private static final int MAX_VALUES = 32;
	private static final int MAX_DECODE_VALUES = 64;
	private static final int MAX_SUMMARY_BYTES = 128;
	private static final int MAX_DESCRIBED_VALUES = 8;
	private static final String BANK_EFFECT_PREFIX = "TI bank effect:";
	private static final String BANK_ACCESS_PREFIX = "TI banked ";

	public TiBankSwitchAnalyzer() {
		super(NAME, DESCRIPTION, AnalyzerType.INSTRUCTION_ANALYZER);
		setPriority(AnalysisPriority.REFERENCE_ANALYSIS.after());
		setDefaultEnablement(true);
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
		PcodeValueResolver resolver =
			new PcodeValueResolver(program, restoreStubEntries);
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
			RestoreKind restoreKind = values.restoreKind(bankPorts, model);
			bankWriteEffects.put(instruction.getMinAddress(),
				new BankWriteEffect(bankPorts, selections, restoreKind));
			markupSelections(program, instruction, bankPorts,
				ports.hasUnlistedPossibilities(), values,
				selections, restoreKind);
			if (restoreKind != RestoreKind.NONE) {
				markRestoringFunction(program, instruction,
					ti83SplitRestore ? List.of(0, 2) : bankPorts, restoreKind);
			}
		}
		new MapperStateAnalyzer(program, model, bankWriteEffects, monitor, log).analyze();
		return true;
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
		String source = restoreKind == RestoreKind.ENTRY ? "saved entry" : "saved";
		markFunctionEffect(program.getListing().getFunctionContaining(output.getMinAddress()),
			" restores bank %s %s from its %s value before return."
				.formatted(portLabel, portText, source));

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
			suffix = restoreKind == RestoreKind.ENTRY ? " (restores entry mapping)" :
				" (restores saved mapping)";
		}
		else {
			suffix = targets.isEmpty() ? " (mapping state changed)" :
				targets.size() <= MAX_DESCRIBED_VALUES ? " -> " + String.join(", ", targets) :
					" -> " + targets.size() + " candidate overlays";
		}
		instruction.setComment(CommentType.EOL,
			"TI bank port %s = %s%s".formatted(portText, valueText, suffix));
	}

	private record BankWriteEffect(List<Integer> ports,
			Set<TiCalculatorModel.BankSelection> selections, RestoreKind restoreKind) {
		BankWriteEffect {
			ports = List.copyOf(ports);
			selections = Set.copyOf(selections);
		}
	}

	private record MapperState(Map<Integer, Set<TiCalculatorModel.Page>> pages) {
		MapperState {
			Map<Integer, Set<TiCalculatorModel.Page>> copy = new HashMap<>();
			pages.forEach((window, values) -> copy.put(window, Set.copyOf(values)));
			pages = Map.copyOf(copy);
		}

		static MapperState reset(TiCalculatorModel model) {
			Map<Integer, Set<TiCalculatorModel.Page>> pages = new HashMap<>();
			for (int window : model.switchableWindows()) {
				pages.put(window, Set.of(model.resetPage(window)));
			}
			return new MapperState(pages);
		}

		static MapperState unknown() {
			return new MapperState(Map.of());
		}

		Set<TiCalculatorModel.Page> pages(int window) {
			return pages.get(window);
		}

		MapperState apply(BankWriteEffect effect, TiCalculatorModel model) {
			if (effect.restoreKind() != RestoreKind.NONE || effect.selections().isEmpty()) {
				return invalidate(model.switchableWindows());
			}
			Map<Integer, Set<TiCalculatorModel.Page>> result = new HashMap<>(pages);
			Map<Integer, LinkedHashSet<TiCalculatorModel.Page>> selected = new HashMap<>();
			for (TiCalculatorModel.BankSelection selection : effect.selections()) {
				selected.computeIfAbsent(selection.window(), ignored -> new LinkedHashSet<>())
					.add(selection.page());
			}
			selected.forEach((window, values) -> {
				if (values.size() <= MAX_VALUES) {
					result.put(window, Set.copyOf(values));
				}
				else {
					result.remove(window);
				}
			});
			return new MapperState(result);
		}

		MapperState invalidate(int[] windows) {
			Map<Integer, Set<TiCalculatorModel.Page>> result = new HashMap<>(pages);
			for (int window : windows) {
				result.remove(window);
			}
			return new MapperState(result);
		}

		MapperState merge(MapperState other, TiCalculatorModel model) {
			Map<Integer, Set<TiCalculatorModel.Page>> result = new HashMap<>();
			for (int window : model.switchableWindows()) {
				Set<TiCalculatorModel.Page> left = pages.get(window);
				Set<TiCalculatorModel.Page> right = other.pages.get(window);
				if (left == null || right == null) {
					continue;
				}
				LinkedHashSet<TiCalculatorModel.Page> merged = new LinkedHashSet<>(left);
				merged.addAll(right);
				if (merged.size() <= MAX_VALUES) {
					result.put(window, Set.copyOf(merged));
				}
			}
			return new MapperState(result);
		}
	}

	private static final class MapperStateAnalyzer {
		private final Program program;
		private final TiCalculatorModel model;
		private final Map<Address, BankWriteEffect> bankWriteEffects;
		private final TaskMonitor monitor;
		private final MessageLog log;
		private final Listing listing;
		private final ReferenceManager references;
		private final AddressSpace defaultSpace;
		private final Map<Address, MapperState> states = new HashMap<>();
		private final ArrayDeque<Address> work = new ArrayDeque<>();

		MapperStateAnalyzer(Program program, TiCalculatorModel model,
				Map<Address, BankWriteEffect> bankWriteEffects, TaskMonitor monitor,
				MessageLog log) {
			this.program = program;
			this.model = model;
			this.bankWriteEffects = bankWriteEffects;
			this.monitor = monitor;
			this.log = log;
			listing = program.getListing();
			references = program.getReferenceManager();
			defaultSpace = program.getAddressFactory().getDefaultAddressSpace();
		}

		void analyze() throws CancelledException {
			clearPreviousMarkup();
			seed(defaultSpace.getAddress(model.resetProgramCounter()), MapperState.reset(model));
			for (int vector = 0; vector <= 0x38; vector += 8) {
				if (vector != model.resetProgramCounter()) {
					seed(defaultSpace.getAddress(vector), MapperState.unknown());
				}
			}

			while (!work.isEmpty()) {
				monitor.checkCancelled();
				Address address = work.removeFirst();
				Instruction instruction = listing.getInstructionAt(address);
				if (instruction == null) {
					continue;
				}
				MapperState before = states.get(address);
				annotateReferences(instruction, before);
				MapperState after = transfer(before, instruction);

				Address fallThrough = instruction.getFallThrough();
				if (fallThrough != null) {
					MapperState fallState = instruction.getFlowType().isCall() ?
						stateAfterCall(instruction, after) : after;
					propagate(fallThrough, fallState);
				}
				for (Address target : instruction.getFlows()) {
					for (Address mapped : mapTarget(target, after)) {
						disassembleOverlayTarget(mapped);
						propagate(mapped, after);
					}
				}
			}
		}

		private void seed(Address address, MapperState state) {
			if (listing.getInstructionAt(address) != null) {
				merge(address, state);
			}
		}

		private void propagate(Address address, MapperState state) {
			if (listing.getInstructionAt(address) != null) {
				merge(address, state);
			}
		}

		private void merge(Address address, MapperState incoming) {
			MapperState previous = states.get(address);
			MapperState merged = previous == null ? incoming : previous.merge(incoming, model);
			if (!merged.equals(previous)) {
				states.put(address, merged);
				work.addLast(address);
			}
		}

		private MapperState transfer(MapperState state, Instruction instruction) {
			BankWriteEffect effect = bankWriteEffects.get(instruction.getMinAddress());
			return effect == null ? state : state.apply(effect, model);
		}

		private MapperState stateAfterCall(Instruction call, MapperState state) {
			LinkedHashSet<Address> targets = new LinkedHashSet<>();
			for (Reference reference : call.getReferencesFrom()) {
				if (reference.getReferenceType().isCall()) {
					targets.add(reference.getToAddress());
				}
			}
			if (targets.isEmpty()) {
				return state.invalidate(model.switchableWindows());
			}
			for (Address target : targets) {
				Function function = listing.getFunctionAt(target);
				if (function == null) {
					function = listing.getFunctionContaining(target);
				}
				if (function == null) {
					continue;
				}
				String effect = function.getRepeatableComment();
				if (effect != null && effect.startsWith(BANK_EFFECT_PREFIX) &&
					(effect.contains(" restores ") || effect.contains(" preserves "))) {
					continue;
				}
				InstructionIterator instructions =
					listing.getInstructions(function.getBody(), true);
				while (instructions.hasNext()) {
					String comment = instructions.next().getComment(CommentType.EOL);
					if (comment != null && comment.startsWith("TI bank port ")) {
						return state.invalidate(model.switchableWindows());
					}
				}
			}
			return state;
		}

		private List<Address> mapTarget(Address target, MapperState state) {
			Address logical = logicalAddress(target);
			if (logical == null) {
				return List.of(target);
			}
			int window = (int) (logical.getUnsignedOffset() / TiCalculatorModel.PAGE_SIZE);
			Set<TiCalculatorModel.Page> pages = state.pages(window);
			if (pages == null || !isSwitchableWindow(window)) {
				return List.of(target);
			}
			List<Address> result = new ArrayList<>();
			for (TiCalculatorModel.Page page : pages) {
				Address mapped = overlayAddress(window, page, logical);
				if (mapped != null) {
					result.add(mapped);
				}
			}
			return result.isEmpty() ? List.of(target) : result;
		}

		private void annotateReferences(Instruction instruction, MapperState state) {
			LinkedHashSet<String> targets = new LinkedHashSet<>();
			LinkedHashSet<String> kinds = new LinkedHashSet<>();
			for (Reference reference : instruction.getReferencesFrom()) {
				Address logical = logicalAddress(reference.getToAddress());
				if (logical == null) {
					continue;
				}
				int window = (int) (logical.getUnsignedOffset() / TiCalculatorModel.PAGE_SIZE);
				if (!isSwitchableWindow(window)) {
					continue;
				}
				Set<TiCalculatorModel.Page> pages = state.pages(window);
				if (pages == null) {
					continue;
				}
				List<Reference> mappedReferences = new ArrayList<>();
				for (TiCalculatorModel.Page page : pages) {
					Address mapped = overlayAddress(window, page, logical);
					if (mapped == null) {
						continue;
					}
					mappedReferences.add(addOverlayReference(instruction, reference, mapped));
					MemoryBlock block = program.getMemory().getBlock(mapped);
					targets.add("%s:%04X".formatted(block.getName(),
						logical.getUnsignedOffset()));
					if (reference.getReferenceType().isFlow()) {
						disassembleOverlayTarget(mapped);
					}
				}
				if (mappedReferences.size() == 1) {
					references.setPrimary(mappedReferences.get(0), true);
				}
				RefType type = reference.getReferenceType();
				if (type.isCall()) {
					kinds.add("call");
				}
				else if (type.isFlow()) {
					kinds.add("flow");
				}
				else if (type.isWrite()) {
					kinds.add("write");
				}
				else if (type.isRead()) {
					kinds.add("read");
				}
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

		private Reference addOverlayReference(Instruction instruction, Reference original,
				Address mapped) {
			for (Reference existing : instruction.getReferencesFrom()) {
				if (existing.getToAddress().equals(mapped) &&
					existing.getReferenceType().equals(original.getReferenceType())) {
					return existing;
				}
			}
			return references.addMemoryReference(instruction.getMinAddress(), mapped,
				original.getReferenceType(), SourceType.ANALYSIS, original.getOperandIndex());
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
			if (block == null || !block.isOverlay() || block.isWrite() ||
				listing.getInstructionContaining(target) != null ||
				listing.getDefinedDataContaining(target) != null) {
				return;
			}
			AddressSet restricted = new AddressSet(block.getStart(), block.getEnd());
			AddressSet disassembled = Disassembler.getDisassembler(program, monitor,
				message -> log.appendMsg(NAME, message)).disassemble(target, restricted);
			if (!disassembled.isEmpty()) {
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
		private final Map<CallSummaryQuery, ValueSet> callSummaries = new HashMap<>();
		private final Set<CallSummaryQuery> activeCallSummaries = new HashSet<>();
		private final Deque<Address> functionBoundaries = new ArrayDeque<>();

		PcodeValueResolver(Program program, Set<Address> restoreStubEntries) {
			this.program = program;
			listing = program.getListing();
			references = program.getReferenceManager();
			this.restoreStubEntries = restoreStubEntries;
		}

		ValueSet resolveBefore(Instruction instruction, Register register) {
			return resolveBefore(instruction, register, MAX_VALUE_DEPTH, new HashSet<>());
		}

		ValueSet resolveAt(Instruction instruction, Varnode varnode, PcodeOp before) {
			return resolveAt(instruction, varnode, before, MAX_VALUE_DEPTH, new HashSet<>());
		}

		private ValueSet resolveBefore(Instruction instruction, Register register, int remaining,
				Set<Query> path) {
			if (remaining <= 0) {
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
				List<Instruction> predecessors = predecessors(instruction);
				if (predecessors.isEmpty()) {
					return ValueSet.dynamic();
				}
				ValueSet result = ValueSet.empty();
				for (Instruction predecessor : predecessors) {
					result = result.union(valueAfter(predecessor, instruction, register,
						remaining - 1, path));
				}
				return result;
			}
			finally {
				path.remove(query);
			}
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
			InstructionIterator instructions = listing.getInstructions(function.getBody(), true);
			while (instructions.hasNext()) {
				Instruction instruction = instructions.next();
				if (instruction.getFlowType().isCall() || writes(instruction, register)) {
					return false;
				}
			}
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
				!instruction.getFlowType().isCall();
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
						ports.hasUnlistedPossibilities());
				}
				String source = describePcodeAddress(instruction, op.getInput(1), op);
				return ValueSet.memorySource(source == null ? "runtime byte from p-code LOAD" :
					"runtime byte (" + source + ")");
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
	}

	private record Query(Address address, Register register) {}
	private record PcodeQuery(Varnode varnode, int beforeIndex, int byteOffset) {}
	private record StackQuery(Address address, Register register, int stackDepth) {}
	private record CallSummaryQuery(Address entry, Register register) {}
	private enum RestoreKind { NONE, SAVED, ENTRY }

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
			savedPorts.addAll(other.savedBankPorts);
			return fromCandidates(candidates, resultOrigins, savedPorts,
				savedStackEntry || other.savedStackEntry,
				savedStackMapping || other.savedStackMapping);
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
			for (int left : possibleValues()) {
				for (int right : other.possibleValues()) {
					result.add(operation.applyAsInt(left, right) & 0xff);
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
			if (!origins.isEmpty()) {
				String provenance = String.join(" or ", origins);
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
