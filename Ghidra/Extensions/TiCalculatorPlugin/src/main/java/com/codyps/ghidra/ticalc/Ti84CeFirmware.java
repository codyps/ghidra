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

import java.io.*;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.util.*;

import ghidra.app.util.opinion.AbstractProgramLoader;
import ghidra.framework.Application;
import ghidra.program.model.address.*;
import ghidra.program.model.data.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.*;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.*;
import ghidra.util.task.TaskMonitor;

/** Markup supported by the CE flash layout and its fixed OS and boot ABI. */
final class Ti84CeFirmware {
	static final String MODEL = "TI-84 Plus CE";
	static final int OS_BASE = 0x020100;
	private static final int OS_SIZE_SLOT = OS_BASE + 4;
	private static final int FIRST_OS_JUMP = OS_BASE + 8;
	private static final int JP = 0xc3;
	private static final int FIRST_BOOT_CALL = 0x84;
	private static final int END_BOOT_CALLS = 0x63c;

	record Jump(Address entry, Address target) {}

	private record Device(String name, int port, int mapped) {}

	// The ASIC decodes the two MMIO ranges E0–E3 and F0–FA. Every window
	// aliases its 4 KiB port page. Individual devices may mirror further.
	private static final List<Device> DEVICES = List.of(
		new Device("CONTROL",    0x0000, 0),
		new Device("FLASH_IF",   0x1000, 0xe00000),
		new Device("SHA256",     0x2000, 0xe10000),
		new Device("USB",        0x3000, 0xe20000),
		new Device("LCD",        0x4000, 0xe30000),
		new Device("INTERRUPTS", 0x5000, 0xf00000),
		new Device("WATCHDOG",   0x6000, 0xf10000),
		new Device("TIMERS",     0x7000, 0xf20000),
		new Device("RTC",        0x8000, 0xf30000),
		new Device("PROTECTED",  0x9000, 0xf40000),
		new Device("KEYPAD",     0xa000, 0xf50000),
		new Device("BACKLIGHT",  0xb000, 0xf60000),
		new Device("PORT_C",     0xc000, 0xf70000),
		new Device("SPI",        0xd000, 0xf80000),
		new Device("UART",       0xe000, 0xf90000),
		new Device("PORT_F",     0xf000, 0xfa0000));

	private record HardwareRegister(int port, String name) {}

	private static final List<HardwareRegister> REGISTERS = List.of(
		new HardwareRegister(0x0001, "CPU_SPEED"),
		new HardwareRegister(0x0003, "HARDWARE_ID"),
		new HardwareRegister(0x3010, "USB_COMMAND"),
		new HardwareRegister(0x3014, "USB_STATUS"),
		new HardwareRegister(0x3018, "USB_INTERRUPT_ENABLE"),
		new HardwareRegister(0x4010, "LCD_FRAMEBUFFER"),
		new HardwareRegister(0x4018, "LCD_CONTROL"),
		new HardwareRegister(0x401c, "LCD_INTERRUPT_MASK"),
		new HardwareRegister(0x4020, "LCD_INTERRUPT_RAW"),
		new HardwareRegister(0x4024, "LCD_INTERRUPT_MASKED"),
		new HardwareRegister(0x4028, "LCD_INTERRUPT_CLEAR"),
		new HardwareRegister(0x4200, "LCD_PALETTE"),
		new HardwareRegister(0x5000, "INTERRUPT_STATUS"),
		new HardwareRegister(0x5004, "INTERRUPT_MASK"),
		new HardwareRegister(0x5008, "INTERRUPT_ACK"),
		new HardwareRegister(0x7000, "TIMER1_COUNTER"),
		new HardwareRegister(0x7010, "TIMER2_COUNTER"),
		new HardwareRegister(0x7020, "TIMER3_COUNTER"),
		new HardwareRegister(0x7030, "TIMER_CONTROL"),
		new HardwareRegister(0xa000, "KEYPAD_MODE"),
		new HardwareRegister(0xa008, "KEYPAD_INTERRUPT_STATUS"),
		new HardwareRegister(0xa00c, "KEYPAD_INTERRUPT_MASK"),
		new HardwareRegister(0xa010, "KEYPAD_DATA"),
		new HardwareRegister(0xb024, "BACKLIGHT_LEVEL"),
		new HardwareRegister(0xd000, "SPI_CONTROL0"));

	private Ti84CeFirmware() {
	}

	static boolean isCeProgram(Program program) {
		return Ti84CeLoader.LANGUAGE.equals(program.getLanguageID().getIdAsString()) &&
			MODEL.equals(program.getOptions(Program.PROGRAM_INFO)
				.getString(TiCalculatorLoader.MODEL_PROPERTY, null));
	}

	static void markHardware(Program program, TaskMonitor monitor) throws Exception {
		var ram = program.getAddressFactory().getDefaultAddressSpace();
		var io = program.getAddressFactory().getAddressSpace("io");
		for (Device device : DEVICES) {
			monitor.checkCancelled();
			mapDevice(program, io.getAddress(device.port()), 0x1000, "IO_" + device.name());
			if (device.mapped() != 0) {
				mapDevice(program, ram.getAddress(device.mapped()), 0x10000, "MMIO_" + device.name());
			}
		}
		for (HardwareRegister register : REGISTERS) {
			Device device = DEVICES.get(register.port() >> 12);
			label(program, io.getAddress(register.port()), "PORT_" + register.name());
			if (device.mapped() != 0) {
				int offset = register.port() & 0xfff;
				label(program, ram.getAddress(device.mapped() + offset), "MMIO_" + register.name());
			}
		}
		label(program, ram.getAddress(0xd00080), "OS_FLAGS");
		label(program, ram.getAddress(0xd40000), "LCD_VRAM");
	}

	private static void mapDevice(Program program, Address start, int length, String name)
			throws Exception {
		var memory = program.getMemory();
		if (!memory.intersects(start, start.add(length - 1))) {
			var block = memory.createUninitializedBlock(name, start, length, false);
			block.setPermissions(true, true, false);
			block.setVolatile(true);
		}
	}

	static void markFlash(Program program, MemoryBlock flash, boolean seedContext,
			TaskMonitor monitor) throws Exception {
		boolean update = flash.getStart().getOffset() == OS_BASE;
		long flashEnd = flash.getEnd().getOffset() + 1;
		if (!flash.isInitialized() || (!update &&
			(flash.getStart().getOffset() != 0 || flashEnd != Ti84CeLoader.FLASH_SIZE))) {
			return;
		}
		var space = flash.getStart().getAddressSpace();
		var memory = program.getMemory();
		var osStart = space.getAddress(OS_BASE);
		if (update && seedContext) {
			setAdl(program, osStart, flash.getEnd());
		}
		if (flashEnd < FIRST_OS_JUMP + 8) {
			return;
		}

		long osEnd = osEnd(program, flash);
		if (osEnd < 0) {
			return;
		}
		int sizeRecord = memory.getInt(space.getAddress(OS_SIZE_SLOT), false);

		List<Jump> jumps = readOsJumps(memory, space, osEnd, monitor);
		if (jumps.size() < 2) {
			return;
		}
		if (!update && seedContext) {
			setAdl(program, osStart, space.getAddress(osEnd - 1));
		}

		Map<Integer, String> names = readAbiNames();
		if (update) {
			markBootImports(program, space, names, monitor);
		}
		if ((sizeRecord & 0xff) == JP && (sizeRecord >>> 8) == osEnd) {
			var sizeAddress = space.getAddress(OS_SIZE_SLOT);
			label(program, sizeAddress, "OSSize");
			var listing = program.getListing();
			if (listing.isUndefined(sizeAddress, sizeAddress.add(3))) {
				var record = new StructureDataType("TiCeOsSize", 0);
				record.add(ByteDataType.dataType, "tag", null);
				record.add(UnsignedInteger3DataType.dataType, "endExclusive", null);
				listing.createData(sizeAddress, record);
				if (listing.getComment(CommentType.EOL, sizeAddress) == null) {
					listing.setComment(sizeAddress, CommentType.EOL,
						"JP-shaped size record. OS ends before %06Xh.".formatted(osEnd));
				}
			}
		}

		var symbols = program.getSymbolTable();
		for (Jump jump : jumps) {
			monitor.checkCancelled();
			var entry = jump.entry();
			int offset = (int) entry.getOffset();
			label(program, entry, names.getOrDefault(offset, "OSJump_%06X".formatted(offset)));
			symbols.addExternalEntryPoint(entry);
			markCode(program, entry, seedContext);
			markCode(program, jump.target(), seedContext);
		}
		Ti84CeUsbDescriptors.mark(program, osStart, space.getAddress(osEnd - 1), seedContext, monitor);
	}

	static long osEnd(Program program, MemoryBlock flash) throws MemoryAccessException {
		long flashEnd = flash.getEnd().getOffset() + 1;
		if (flashEnd < FIRST_OS_JUMP + 8 || !flash.isInitialized()) {
			return -1;
		}
		if (flash.getStart().getOffset() == OS_BASE) {
			return flashEnd;
		}
		var sizeSlot = flash.getStart().getAddressSpace().getAddress(OS_SIZE_SLOT);
		if (flash.getStart().getOffset() != 0 || flashEnd != Ti84CeLoader.FLASH_SIZE) {
			return -1;
		}
		int sizeRecord = program.getMemory().getInt(sizeSlot, false);
		long end = sizeRecord >>> 8;
		return (sizeRecord & 0xff) == JP && end >= FIRST_OS_JUMP + 8 && end <= flashEnd ? end : -1;
	}

	static List<Jump> readOsJumps(Memory memory, AddressSpace space, long osEnd,
			TaskMonitor monitor) throws MemoryAccessException, CancelledException {
		var jumps = new ArrayList<Jump>();
		long limit = osEnd;
		for (long slot = FIRST_OS_JUMP; slot + 4 <= limit; slot += 4) {
			monitor.checkCancelled();
			var entry = space.getAddress(slot);
			int word = memory.getInt(entry, false);
			long target = word >>> 8;
			if ((word & 0xff) != JP || target < slot + 4 || target >= osEnd) {
				break;
			}
			jumps.add(new Jump(entry, space.getAddress(target)));
			// A forward jump into code also bounds how far its table can extend.
			limit = Math.min(limit, target);
		}
		return jumps;
	}

	static void markCode(Program program, Address entry, boolean seedContext)
			throws ContextChangeException {
		if (!seedContext && program.getListing().getUndefinedDataAt(entry) != null &&
			program.getProgramContext().getNonDefaultValue(program.getRegister("ADL"), entry) == null) {
			setAdl(program, entry, entry);
		}
		AbstractProgramLoader.markProperty(program, entry, Program.CODE_MAP_NAME);
	}

	private static void setAdl(Program program, Address start, Address end)
			throws ContextChangeException {
		program.getProgramContext().setValue(program.getRegister("ADL"), start, end, BigInteger.ONE);
	}

	private static void markBootImports(Program program, AddressSpace space, Map<Integer, String> names,
			TaskMonitor monitor) throws Exception {
		var memory = program.getMemory();
		var first = space.getAddress(8);
		if (!memory.intersects(first, space.getAddress(END_BOOT_CALLS - 1))) {
			// The .8eu has no boot bytes. Ghidra's EXTERNAL block lets flows end
			// at the ABI address without trying to decode missing flash.
			var block = memory.createUninitializedBlock(MemoryBlock.EXTERNAL_BLOCK_NAME, first,
				END_BOOT_CALLS - first.getOffset(), false);
			block.setPermissions(true, false, false);
			block.setArtificial(true);
			block.setComment("TI-84 Plus CE boot ROM entry addresses. The OS update supplies no boot bytes.");
		}
		for (int vector = 8; vector <= 0x38; vector += 8) {
			label(program, space.getAddress(vector), "Boot_RST_%02X".formatted(vector));
		}
		label(program, space.getAddress(0x66), "Boot_NMI");
		for (var name : names.entrySet()) {
			monitor.checkCancelled();
			if (name.getKey() >= FIRST_BOOT_CALL && name.getKey() < END_BOOT_CALLS) {
				label(program, space.getAddress(name.getKey()), name.getValue());
			}
		}
	}

	static void markApplicationImports(Program program, TaskMonitor monitor) throws Exception {
		var memory = program.getMemory();
		var space = program.getAddressFactory().getDefaultAddressSpace();
		var imports = memory.createUninitializedBlock(MemoryBlock.EXTERNAL_BLOCK_NAME,
			space.getAddress(8), Ti84CeLoader.FLASH_SIZE - 8, false);
		imports.setPermissions(true, false, false);
		imports.setArtificial(true);
		for (var name : readAbiNames().entrySet()) {
			monitor.checkCancelled();
			var address = space.getAddress(name.getKey());
			if (imports.contains(address)) {
				label(program, address, name.getValue());
			}
		}
	}

	static void label(Program program, Address address, String name)
			throws InvalidInputException {
		var symbols = program.getSymbolTable();
		if (symbols.getGlobalSymbol(name, address) == null) {
			symbols.createLabel(address, name, SourceType.IMPORTED);
		}
	}

	static Map<Integer, String> readAbiNames() throws IOException {
		var names = new TreeMap<Integer, String>();
		var source = Application.getModuleDataFile("TiCalculatorPlugin", "ti84ce-abi.tsv");
		try (var reader = new BufferedReader(new InputStreamReader(source.getInputStream(),
			StandardCharsets.UTF_8))) {
			for (String line; (line = reader.readLine()) != null;) {
				if (!line.isBlank() && !line.startsWith("#")) {
					int tab = line.indexOf('\t');
					names.put(Integer.parseUnsignedInt(line.substring(0, tab), 16),
						line.substring(tab + 1));
				}
			}
		}
		return names;
	}
}
