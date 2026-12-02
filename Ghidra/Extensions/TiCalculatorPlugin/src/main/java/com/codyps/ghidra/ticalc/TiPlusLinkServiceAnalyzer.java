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
import ghidra.app.util.PseudoDisassembler;
import ghidra.app.util.PseudoInstruction;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.disassemble.Disassembler;
import ghidra.program.model.address.*;
import ghidra.program.model.data.ByteDataType;
import ghidra.program.model.data.WordDataType;
import ghidra.program.model.lang.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.*;
import ghidra.program.model.symbol.*;
import ghidra.program.model.util.CodeUnitInsertionException;
import ghidra.util.exception.CancelledException;
import ghidra.util.exception.InvalidInputException;
import ghidra.util.task.TaskMonitor;

/** Common bank-aware link code discovery for the TI-83 Plus SE and TI-84 Plus family. */
abstract class TiPlusLinkServiceAnalyzer extends AbstractAnalyzer {
	private static final byte[] DISPATCH_PREFIX = HexFormat.of().parseHex(
		"e5e5e5f5c5d5e5210f0039562b5e1313732372db064f");
	private static final byte[] TI83_EARLY_TABLE_SELECT =
		HexFormat.of().parseHex("cbb43e1b1811cbbc3e1f");
	private static final byte[] TI83_TABLE_SELECT = HexFormat.of().parseHex("cbb43e7b181bcbbc3e7f");
	private static final byte[] TI84_TABLE_SELECT = HexFormat.of().parseHex("cbb23e7b1809cbba3e7f");
	private static final String JUMP_DISPATCH =
		"e5 e5 f5 d5 e5 21 0b 00 39 56 2b 5e db 06 77 2b 36 ?? 2b 36 ?? 2b 2b 1a 13 77";
	private static final String USB_POLL =
		"fb cd ?? ?? fd cb 41 6e 28 f6 fd cb 12 d6 cd ?? ?? c0 22 78 84 ed 53 7a 84 3a a5 90 cd";
	private static final byte[] USB_DISPATCH_TAIL = HexFormat.of().parseHex("7e23666fed5b7884e9");
	private static final byte[] USB_MODE_LOOKUP = HexFormat.of().parseHex("875f1600197e23666fd1c9");

	private static final Map<Integer, String> API_ENTRIES = Map.of(
		0x4a14, "LinkSendVarCommand",
		0x4ee5, "LinkSendByte",
		0x4efa, "LinkReceiveFirstByte",
		0x4efd, "LinkReceiveFirstByteNC",
		0x4f03, "LinkReceiveByte");

	private static final Map<Integer, String> USB_API = Map.of(
		0x50f2, "UsbSendData",
		0x5254, "UsbInitDeviceCallback",
		0x525a, "UsbSetConfiguration",
		0x525d, "UsbRequestData",
		0x5290, "UsbInitDevice",
		0x5293, "UsbKillPeripheral");

	private static final Map<Integer, String> USB_BOOT_API = Map.of(
		0x80e4, "UsbAttemptOsReceive",
		0x80f6, "UsbReceiveOs",
		0x8105, "UsbBootErrorCleanup",
		0x8108, "UsbBootInit");

	private static final Map<Integer, String> USB_COMMANDS = Map.of(
		0x0001, "UsbSetMode",
		0x0002, "UsbBeginOsTransfer",
		0x0007, "UsbGetParameters",
		0x0009, "UsbGetDirectory",
		0x000b, "UsbOfferVariable",
		0x000c, "UsbRequestVariable",
		0x000e, "UsbSetParameter",
		0x0010, "UsbModifyVariable",
		0x0011, "UsbRemoteControl");

	private static final Map<String, String> INTERNAL_ENTRIES = Map.of(
		"LinkSendPacket", "06 00 eb cd ?? ?? eb 22 db 84 ed 53 76 86 67",
		"LinkSendHeader", "cd ?? ?? 21 fa 00 2b 7c b5 20 fb cd ?? ?? 28 ?? 3e 00 d3 00 db 00",
		"LinkReceiveBody", "ed 4b 76 86 11 00 00 ed 53 78 86 79 b0 28 ?? 21 3a 98 22 36 98",
		"LinkReceiveHeader", "cd ?? ?? 32 74 86 fd cb 1b 4e 28 04 fe 95",
		"LinkPollSilent", "f3 fd cb 16 86 cd ?? ?? 20 08 47 3a af 9c");
	private static final String TI83_DIRECTORY =
		"cd ?? ?? 21 ?? ?? cd ?? ?? fd cb 12 d6 cd ?? ?? 22 7d 86 3e 15";

	record BankCall(Address operands, Address continuation, Address target) {}
	private record UsbServices(Address bankJumpDispatcher, Address commandJump,
			Set<Address> commandHandlers) {}
	private final List<TiCalculatorModel> models;

	TiPlusLinkServiceAnalyzer(String name, String description, TiCalculatorModel... models) {
		super(name, description, AnalyzerType.BYTE_ANALYZER);
		this.models = List.of(models);
		setPriority(AnalysisPriority.DISASSEMBLY.after());
		setDefaultEnablement(false);
	}

	@Override
	public boolean canAnalyze(Program program) {
		TiCalculatorModel model = getModel(program);
		return Processor.findOrPossiblyCreateProcessor("Z80").equals(program.getLanguage().getProcessor()) &&
			model != null && bank(program.getMemory(), 0x7c & pageMask(model)) != null;
	}

	private TiCalculatorModel getModel(Program program) {
		String name = program.getOptions(Program.PROGRAM_INFO)
			.getString(TiCalculatorLoader.MODEL_PROPERTY, null);
		return models.stream().filter(model -> model.displayName().equals(name)).findFirst().orElse(null);
	}

	static int pageMask(TiCalculatorModel model) {
		return model.romPages() - 1;
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
			throws CancelledException {
		TiCalculatorModel model = getModel(program);
		if (model == null) {
			return false;
		}
		boolean usb = model != TiCalculatorModel.TI83PSE;
		int mask = pageMask(model);
		var memory = program.getMemory();
		var page = bank(memory, 0x7c & mask);
		var osTable = bank(memory, 0x7b & mask);
		var bootTable = bank(memory, mask);
		AddressSpace fixed = program.getAddressFactory().getDefaultAddressSpace();
		Address dispatcher;
		UsbServices usbServices = null;
		var roots = new TreeMap<Address, String>();
		if (page == null || osTable == null || bootTable == null || page.isWrite()) {
			return false;
		}
		Set<MemoryBlock> codeBanks = new HashSet<>();
		codeBanks.add(page);
		Map<Address, BankCall> fixedBridges = new TreeMap<>();
		try {
			dispatcher = verifiedDispatcher(program, usb);
			if (dispatcher == null) {
				log.appendMsg(getName(), "Could not verify the fixed-ROM B_CALL dispatcher");
				return false;
			}
			var linkApi = new HashMap<>(API_ENTRIES);
			linkApi.put(0x50e9, usb ? "LinkReceiveKeyboardFrame" : "LinkPollHardware");
			if (usb) {
				linkApi.put(0x50fb, "LinkGetVariableUsb");
			}
			if (!collectApi(memory, osTable, page, mask, linkApi, roots, log)) {
				return false;
			}
			byte[] linkBytes = new byte[TiCalculatorModel.PAGE_SIZE];
			if (memory.getBytes(page.getStart(), linkBytes) != linkBytes.length) {
				return false;
			}
			var internalEntries = new HashMap<>(INTERNAL_ENTRIES);
			if (!usb) {
				internalEntries.put("LinkSendDirectory", TI83_DIRECTORY);
			}
			for (var internal : internalEntries.entrySet()) {
				monitor.checkCancelled();
				int offset = TiBankedLinkServiceAnalyzer.uniqueMatch(linkBytes, internal.getValue());
				if (offset < 0) {
					log.appendMsg(getName(), "Could not locate " + internal.getKey());
					return false;
				}
				roots.put(page.getStart().add(offset), internal.getKey());
			}
			if (usb) {
				usbServices = collectUsb(memory, model, fixed, osTable, bootTable, mask, roots,
					codeBanks, fixedBridges, monitor, log);
				if (usbServices == null) {
					return false;
				}
			}
		}
		catch (MemoryAccessException e) {
			log.appendMsg(getName(), e.getMessage());
			return false;
		}

		PseudoDisassembler pseudo = new PseudoDisassembler(program);
		AddressSet code = new AddressSet();
		AddressSet starts = new AddressSet();
		Map<Address, BankCall> calls = new TreeMap<>();
		Deque<Address> pending = new ArrayDeque<>(roots.keySet());
		pending.addAll(fixedBridges.keySet());
		while (!pending.isEmpty()) {
			monitor.checkCancelled();
			Address at = pending.removeFirst();
			MemoryBlock caller = memory.getBlock(at);
			BankCall bridge = fixedBridges.get(at);
			if ((bridge == null && !codeBanks.contains(caller)) || code.contains(at)) {
				continue;
			}
			PseudoInstruction instruction;
			try {
				instruction = pseudo.disassemble(at);
			}
			catch (InsufficientBytesException | UnknownInstructionException | UnknownContextException e) {
				continue;
			}
			if (instruction == null || !caller.contains(instruction.getMaxAddress())) {
				continue;
			}
			if (code.intersects(at, instruction.getMaxAddress())) {
				continue;
			}
			code.add(at, instruction.getMaxAddress());
			starts.add(at);
			BankCall call = bridge != null ? bridge :
				decodeBankCall(memory, caller, osTable, bootTable, at, mask, usb);
			if (call != null) {
				calls.put(at, call);
				if (call.continuation() != null) {
					pending.add(call.continuation());
				}
				if (call.target() != null) {
					pending.add(call.target());
				}
				continue;
			}
			Collections.addAll(pending, instruction.getFlows());
			Address fallThrough = instruction.getFallThrough();
			if (fallThrough != null) {
				pending.add(fallThrough);
			}
		}

		Disassembler disassembler = Disassembler.getDisassembler(program, monitor,
			message -> log.appendMsg(getName(), message));
		AddressSet defined = disassembler.disassemble(starts, code, true);
		var listing = program.getListing();
		for (var entry : calls.entrySet()) {
			monitor.checkCancelled();
			Address at = entry.getKey();
			BankCall call = entry.getValue();
			var instruction = listing.getInstructionAt(at);
			if (instruction == null || instruction.getFlowOverride() != FlowOverride.NONE) {
				continue;
			}
			if (instruction.isFallThroughOverridden() &&
				!Objects.equals(call.continuation(), instruction.getFallThrough())) {
				continue;
			}
			markOperands(listing, call, log);
			instruction.setFallThrough(call.continuation());
			if (call.target() != null) {
				addFlowReference(program, instruction, call.target(), RefType.COMPUTED_CALL);
			}
		}
		label(program, dispatcher, "TiOsBankCallDispatcher", log);
		if (usbServices != null) {
			label(program, usbServices.bankJumpDispatcher(), "TiOsBankJumpDispatcher", log);
			var jump = listing.getInstructionAt(usbServices.commandJump());
			if (jump != null && jump.getFlowOverride() == FlowOverride.NONE) {
				for (Address handler : usbServices.commandHandlers()) {
					addFlowReference(program, jump, handler, RefType.COMPUTED_JUMP);
				}
			}
		}
		for (var entry : roots.entrySet()) {
			label(program, entry.getKey(), entry.getValue(), log);
		}
		if (!defined.isEmpty()) {
			AutoAnalysisManager.getAnalysisManager(program).codeDefined(defined);
		}
		return true;
	}

	private boolean collectApi(Memory memory, MemoryBlock table, MemoryBlock expected, int mask,
			Map<Integer, String> api, Map<Address, String> roots, MessageLog log)
			throws MemoryAccessException {
		for (var entry : api.entrySet()) {
			Address target = readEntry(memory, table, entry.getKey(), null, mask);
			if (target == null || !expected.contains(target)) {
				log.appendMsg(getName(), "API selector %04X did not point into %s"
					.formatted(entry.getKey(), expected.getName()));
				return false;
			}
			roots.put(target, entry.getValue());
		}
		return true;
	}

	private UsbServices collectUsb(Memory memory, TiCalculatorModel model, AddressSpace fixed,
			MemoryBlock osTable, MemoryBlock bootTable, int mask, Map<Address, String> roots,
			Set<MemoryBlock> codeBanks, Map<Address, BankCall> fixedBridges, TaskMonitor monitor,
			MessageLog log)
			throws MemoryAccessException, CancelledException {
		int controllerPage = model == TiCalculatorModel.TI84P ? 0x35 : 0x74;
		MemoryBlock controller = bank(memory, controllerPage);
		MemoryBlock protocol = bank(memory, 0x76 & mask);
		MemoryBlock boot = bank(memory, 0x6f & mask);
		if (controller == null || protocol == null || boot == null ||
			!collectApi(memory, osTable, controller, mask, USB_API, roots, log) ||
			!collectApi(memory, bootTable, boot, mask, USB_BOOT_API, roots, log)) {
			return null;
		}

		Address base = fixed.getAddress(0);
		byte[] fixedBytes = new byte[TiCalculatorModel.PAGE_SIZE];
		if (memory.getBytes(base, fixedBytes) != fixedBytes.length) {
			return null;
		}
		int offset = TiBankedLinkServiceAnalyzer.uniqueMatch(fixedBytes, JUMP_DISPATCH);
		if (offset < 0) {
			log.appendMsg(getName(), "Could not verify the fixed-ROM B_JUMP dispatcher");
			return null;
		}
		Address dispatcher = base.add(offset);
		var handlers = new TreeMap<Address, String>();
		Address commandJump = collectUsbCommands(memory, protocol, roots, handlers, log);
		if (commandJump == null) {
			return null;
		}
		roots.putAll(handlers);
		Set<MemoryBlock> usbBanks = Set.of(controller, protocol, boot);
		codeBanks.addAll(usbBanks);
		// Firmware exposes USB entry points through six-byte bank-jump stubs in fixed ROM.
		for (int index = 0; index <= fixedBytes.length - 6; index++) {
			monitor.checkCancelled();
			if ((fixedBytes[index] & 0xff) != 0xcd || (fixedBytes[index + 1] & 0xff) != (offset & 0xff) ||
				(fixedBytes[index + 2] & 0xff) != (offset >> 8)) {
				continue;
			}
			Address at = base.add(index);
			BankCall bridge = decodeBankJump(memory, at, dispatcher, mask);
			if (bridge != null && bridge.target() != null && usbBanks.contains(memory.getBlock(bridge.target()))) {
				fixedBridges.put(at, bridge);
			}
		}
		return new UsbServices(dispatcher, commandJump, handlers.keySet());
	}

	private Address collectUsbCommands(Memory memory, MemoryBlock protocol, Map<Address, String> roots,
			Map<Address, String> handlers, MessageLog log) throws MemoryAccessException {
		Address start = protocol.getStart();
		byte[] bytes = new byte[TiCalculatorModel.PAGE_SIZE];
		if (memory.getBytes(start, bytes) != bytes.length) {
			return null;
		}
		int pollOffset = TiBankedLinkServiceAnalyzer.uniqueMatch(bytes, USB_POLL);
		if (pollOffset < 0) {
			log.appendMsg(getName(), "Could not locate the DUSB command dispatcher");
			return null;
		}
		Address poll = start.add(pollOffset);
		Address tail = poll.add(0x40);
		Address modeLookup = inBank(protocol, Short.toUnsignedInt(memory.getShort(poll.add(0x1d))));
		if (modeLookup == null || memory.getByte(modeLookup) != (byte) 0xd5 ||
			memory.getByte(modeLookup.add(1)) != (byte) 0x21 ||
			!matches(memory, modeLookup.add(4), USB_MODE_LOOKUP) ||
			!matches(memory, tail, USB_DISPATCH_TAIL)) {
			log.appendMsg(getName(), "Could not verify the DUSB mode lookup and indirect branch");
			return null;
		}
		Address table = inBank(protocol, Short.toUnsignedInt(memory.getShort(modeLookup.add(2))));
		if (table == null || !protocol.contains(table.add(7)) || memory.getShort(table.add(6)) != 0) {
			return null;
		}
		List<Set<Integer>> modeOpcodes = List.of(Set.of(1), Set.of(1, 2, 7),
			Set.of(1, 7, 9, 0x0b, 0x0c, 0x0e, 0x10, 0x11));
		Map<Integer, Address> targets = new HashMap<>();
		for (int mode = 0; mode < modeOpcodes.size(); mode++) {
			Address modeTable = inBank(protocol, Short.toUnsignedInt(memory.getShort(table.add(mode * 2))));
			Set<Integer> opcodes = new HashSet<>(modeOpcodes.get(mode));
			if (modeTable == null || memory.getShort(modeTable) != mode + 1 ||
				memory.getShort(modeTable.add(2)) != 1 || memory.getShort(modeTable.add(4)) != 0) {
				return null;
			}
			Address row = modeTable.add(6);
			while (!opcodes.isEmpty()) {
				int opcode = Short.toUnsignedInt(memory.getShort(row));
				Address target = inBank(protocol, Short.toUnsignedInt(memory.getShort(row.add(2))));
				if (target == null || !opcodes.remove(opcode)) {
					return null;
				}
				Address previous = targets.putIfAbsent(opcode, target);
				if (previous != null && !previous.equals(target)) {
					return null;
				}
				row = row.add(4);
			}
			if (memory.getShort(row) != 0) {
				return null;
			}
		}
		for (var entry : targets.entrySet()) {
			handlers.put(entry.getValue(), USB_COMMANDS.get(entry.getKey()));
		}
		roots.put(poll, "UsbPollCommands");
		return tail.add(USB_DISPATCH_TAIL.length - 1);
	}

	private static Address inBank(MemoryBlock block, int address) {
		return address >= 0x4000 && address < 0x8000 ? block.getStart().add(address - 0x4000) : null;
	}

	private static void addFlowReference(Program program, Instruction instruction, Address target,
			RefType type) {
		if (Arrays.stream(instruction.getReferencesFrom()).noneMatch(ref -> ref.getToAddress().equals(target))) {
			program.getReferenceManager().addMemoryReference(instruction.getAddress(), target, type,
				SourceType.ANALYSIS, Reference.MNEMONIC);
		}
	}

	static void markOperands(Listing listing, BankCall call, MessageLog log) {
		Address operand = call.operands();
		int length = call.continuation() == null ? 3 : 2;
		if (!listing.isUndefined(operand, operand.add(length - 1))) {
			return;
		}
		try {
			listing.createData(operand, WordDataType.dataType);
			if (length == 3) {
				listing.createData(operand.add(2), ByteDataType.dataType);
			}
		}
		catch (CodeUnitInsertionException e) {
			log.appendMsg(e.getMessage());
		}
	}

	private static BankCall decodeBankJump(Memory memory, Address at, Address dispatcher, int mask)
			throws MemoryAccessException {
		if (memory.getByte(at) != (byte) 0xcd ||
			Short.toUnsignedInt(memory.getShort(at.add(1))) != dispatcher.getOffset()) {
			return null;
		}
		Address operands = at.add(3);
		return new BankCall(operands, null, readTarget(memory, operands, null, mask));
	}

	static Address verifiedDispatcher(Program program, boolean usb) throws MemoryAccessException {
		var fixed = program.getAddressFactory().getDefaultAddressSpace();
		var memory = program.getMemory();
		Address vector = fixed.getAddress(0x28);
		if (!memory.getLoadedAndInitializedAddressSet().contains(vector, vector.add(2)) ||
			memory.getByte(vector) != (byte) 0xc3) {
			return null;
		}
		var dispatcher = fixed.getAddress(Short.toUnsignedInt(memory.getShort(vector.add(1))));
		if (dispatcher.getOffset() > 0x3f80 ||
			!memory.getLoadedAndInitializedAddressSet().contains(dispatcher, dispatcher.add(0x39)) ||
			!matches(memory, dispatcher, DISPATCH_PREFIX) ||
			!matches(memory, dispatcher.add(usb ? 0x2f : 0x30),
				usb ? TI84_TABLE_SELECT : TI83_TABLE_SELECT) &&
				(usb || !matches(memory, dispatcher.add(0x30), TI83_EARLY_TABLE_SELECT))) {
			return null;
		}
		return dispatcher;
	}

	static BankCall decodeBankCall(Memory memory, MemoryBlock page, MemoryBlock osTable,
			MemoryBlock bootTable, Address at, int mask, boolean usb) {
		return decodeBankCall(memory, page, osTable, bootTable, at, mask,
			usb ? 0x531d : 0x50e9, usb ? 0x810e : 0x80d5);
	}

	static BankCall decodeBankCall(Memory memory, MemoryBlock page, MemoryBlock osTable,
			MemoryBlock bootTable, Address at, int mask, int osLimit, int bootLimit) {
		if (!page.contains(at.add(3))) {
			return null;
		}
		try {
			if (memory.getByte(at) != (byte) 0xef) {
				return null;
			}
			Address selector = at.add(1);
			int value = Short.toUnsignedInt(memory.getShort(selector));
			// Resolve only selectors in the table ranges shared by the supported firmware.
			MemoryBlock table = value >= 0x4000 && value <= osLimit ? osTable :
				value >= 0x8018 && value <= bootLimit ? bootTable : null;
			Address target = table == null || (value & 0x3fff) % 3 != 0 ? null :
				readEntry(memory, table, value,
					page.getName().startsWith("WIN1_ROM_") ? page : null, mask);
			return new BankCall(selector, at.add(3), target);
		}
		catch (MemoryAccessException e) {
			return null;
		}
	}

	private static Address readEntry(Memory memory, MemoryBlock table, int selector,
			MemoryBlock caller, int mask) throws MemoryAccessException {
		return readTarget(memory, table.getStart().add(selector & 0x3fff), caller, mask);
	}

	private static Address readTarget(Memory memory, Address entry, MemoryBlock caller, int mask)
			throws MemoryAccessException {
		int address = Short.toUnsignedInt(memory.getShort(entry));
		int bank = Byte.toUnsignedInt(memory.getByte(entry.add(2)));
		if (address < 0x4000 && bank == 0) {
			return memory.getProgram().getAddressFactory().getDefaultAddressSpace().getAddress(address);
		}
		if (address < 0x4000 || address >= 0x8000 || bank >= 0x80) {
			return null;
		}
		MemoryBlock targetBlock = bank == 0 ? caller : bank(memory, bank & mask);
		return targetBlock == null ? null : targetBlock.getStart().add(address - 0x4000);
	}

	static MemoryBlock bank(Memory memory, int page) {
		return memory.getBlock("WIN1_ROM_%02X".formatted(page));
	}

	private static boolean matches(Memory memory, Address address, byte[] expected)
			throws MemoryAccessException {
		byte[] bytes = new byte[expected.length];
		return memory.getBytes(address, bytes) == bytes.length && Arrays.equals(bytes, expected);
	}

	private static void label(Program program, Address at, String name, MessageLog log) {
		try {
			var symbols = program.getSymbolTable();
			if (Arrays.stream(symbols.getSymbols(at)).noneMatch(symbol -> symbol.getName().equals(name))) {
				symbols.createLabel(at, name, SourceType.ANALYSIS);
			}
		}
		catch (InvalidInputException e) {
			log.appendMsg(e.getMessage());
		}
	}
}
