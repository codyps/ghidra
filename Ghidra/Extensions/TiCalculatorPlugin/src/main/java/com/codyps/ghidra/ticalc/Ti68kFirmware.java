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

import ghidra.program.model.address.Address;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.PointerDataType;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.util.CodeUnitInsertionException;
import ghidra.util.exception.InvalidInputException;

final class Ti68kFirmware {
	static final int AMS_OFFSET = 0x12000;
	static final int OS_VECTOR_OFFSET = 0x88;
	static final int ROM_CALL_POINTER = 0xc8;

	record OsImage(Address start, Address end) {
		Address vectors() {
			return start.add(OS_VECTOR_OFFSET);
		}
	}

	static Ti68kLoader.Model model(Program program) {
		if (!program.getLanguageID().getIdAsString().equals(Ti68kLoader.LANGUAGE)) {
			return null;
		}
		String title = program.getOptions(Program.PROGRAM_INFO)
			.getString(TiCalculatorLoader.MODEL_PROPERTY, "");
		for (var model : Ti68kLoader.Model.values()) {
			if (model.title.equals(title)) {
				return model;
			}
		}
		return null;
	}

	static MemoryBlock firmwareBlock(Program program) {
		var memory = program.getMemory();
		var rom = memory.getBlock("ROM");
		return rom != null ? rom : memory.getBlock("AMS");
	}

	static OsImage osImage(Program program, Ti68kLoader.Model model, MemoryBlock firmware)
			throws MemoryAccessException {
		if (model == Ti68kLoader.Model.TI92 || firmware == null || !firmware.isInitialized()) {
			return null;
		}
		var start = firmware.getStart().getAddressSpace().getAddress(model.base + AMS_OFFSET);
		var memory = program.getMemory();
		if (!firmware.contains(start) || !firmware.contains(start.add(0x187)) ||
			Short.toUnsignedInt(memory.getShort(start)) != 0x800f ||
			Short.toUnsignedInt(memory.getShort(start.add(6))) != 0x8011 ||
			Byte.toUnsignedInt(memory.getByte(start.add(8))) != model.id) {
			return null;
		}
		long size = 6 + readLongword(memory, start.add(2));
		if (size < 0x188 || size > firmware.getEnd().subtract(start) + 1) {
			return null;
		}
		var vectors = start.add(OS_VECTOR_OFFSET);
		long sp = readLongword(memory, vectors);
		long pc = readLongword(memory, vectors.add(4));
		if (sp == 0 || sp > 0x40000 || (sp & 1) != 0 || (pc & 1) != 0 ||
			pc < start.getOffset() || pc >= start.getOffset() + size - 1) {
			return null;
		}
		return new OsImage(start, start.add(size - 1));
	}

	record RomCallTable(Address start, int count) {
		Address slot(int index) {
			return start.add(4L * index);
		}
	}

	static RomCallTable romCallTable(Program program, OsImage os) throws MemoryAccessException {
		var memory = program.getMemory();
		long table = readLongword(memory, os.vectors().add(ROM_CALL_POINTER));
		long first = os.vectors().getOffset() + 0x100;
		long end = os.end().getOffset();
		if ((table & 1) != 0 || table < first + 4 || table > end - 3) {
			return null;
		}
		var start = os.start().getAddressSpace().getAddress(table);
		long count = readLongword(memory, start.subtract(4));
		if (count == 0 || count > (end - table + 1) / 4 || count > 0x10000) {
			return null;
		}
		return new RomCallTable(start, (int) count);
	}

	static long readLongword(Memory memory, Address address) throws MemoryAccessException {
		return Integer.toUnsignedLong(memory.getInt(address));
	}

	static void label(Program program, Address address, String name, SourceType source)
			throws InvalidInputException {
		var symbols = program.getSymbolTable();
		if (symbols.getSymbol(name, address, program.getGlobalNamespace()) == null) {
			symbols.createLabel(address, name, source);
		}
	}

	static void defineData(Program program, Address address, DataType type)
			throws CodeUnitInsertionException {
		var listing = program.getListing();
		if (listing.isUndefined(address, address.add(type.getLength() - 1))) {
			listing.createData(address, type);
		}
	}

	static void markVectorTable(Program program, Address vectors, String tableName,
			String entryName) throws MemoryAccessException, InvalidInputException,
			CodeUnitInsertionException {
		label(program, vectors, tableName, SourceType.IMPORTED);
		defineData(program, vectors, PointerDataType.dataType);
		defineData(program, vectors.add(4), PointerDataType.dataType);
		var entry = vectors.getAddressSpace()
			.getAddress(readLongword(program.getMemory(), vectors.add(4)));
		label(program, entry, entryName, SourceType.IMPORTED);
		program.getSymbolTable().addExternalEntryPoint(entry);
	}

	static boolean canSeedCode(Program program, MemoryBlock firmware, Address target) {
		if (!firmware.isExecute() || !firmware.contains(target) ||
			firmware.getEnd().subtract(target) < 1 || (target.getOffset() & 1) != 0) {
			return false;
		}
		var listing = program.getListing();
		var instruction = listing.getInstructionAt(target);
		var function = program.getFunctionManager().getFunctionContaining(target);
		return (instruction != null || listing.isUndefined(target, target.add(1))) &&
			(function == null || function.getEntryPoint().equals(target));
	}
}
