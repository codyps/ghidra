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

import java.io.IOException;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Collection;
import java.util.List;

import ghidra.app.util.MemoryBlockUtils;
import ghidra.app.util.bin.BinaryReader;
import ghidra.app.util.bin.ByteProvider;
import ghidra.app.util.opinion.*;
import ghidra.program.model.address.Address;
import ghidra.program.model.lang.*;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.CancelledException;

/** Loads the linear flash image of a TI-84 Plus CE. */
public class Ti84CeLoader extends AbstractProgramWrapperLoader {
	static final int FLASH_SIZE = 0x400000;
	static final String LANGUAGE = "ez80:LE:24:default";

	private static final int OS_BASE = 0x020100;
	private static final int HEADER = 0x4e;
	private static final int OS_OFFSET = HEADER + 0x100;
	private static final byte[] TIFL = "**TIFL**".getBytes(StandardCharsets.US_ASCII);

	private record Image(int address, int offset, int size) {}

	private static Image identify(ByteProvider provider) throws IOException {
		long size = provider.length();
		if (size < HEADER) {
			return null;
		}
		if (!Arrays.equals(provider.readBytes(0, TIFL.length), TIFL)) {
			return size == FLASH_SIZE ? new Image(0, 0, FLASH_SIZE) : null;
		}

		// Binary CE basecode update. The flash header's size is little endian.
		var le = new BinaryReader(provider, true);
		if (size < OS_OFFSET + 12 || size > FLASH_SIZE || le.readUnsignedInt(0x4a) != size - HEADER ||
			le.readUnsignedByte(0x30) != 0x73 || le.readUnsignedByte(0x31) != 0x23 ||
			le.readUnsignedByte(0x49) != 0x13) {
			return null;
		}
		// The signed container and its program-image field have big-endian lengths.
		var be = new BinaryReader(provider, false);
		long length = be.readUnsignedInt(OS_OFFSET - 4);
		if (be.readUnsignedShort(HEADER) != 0x800f ||
			be.readUnsignedShort(OS_OFFSET - 6) != 0x807f ||
			be.readUnsignedInt(HEADER + 2) != OS_OFFSET - HEADER - 6 + length ||
			length < 12 || length > FLASH_SIZE - OS_BASE || length > size - OS_OFFSET ||
			be.readUnsignedByte(OS_OFFSET + 4) != 0xc3 || be.readUnsignedByte(OS_OFFSET + 8) != 0xc3) {
			return null;
		}
		return new Image(OS_BASE, OS_OFFSET, (int) length);
	}

	private static void markOsEntries(Program program, Address start, Address end) throws Exception {
		for (String name : List.of("ADL", "mode_l", "mode_il")) {
			program.getProgramContext().setValue(program.getRegister(name), start, end, BigInteger.ONE);
		}
		markJump(program, start, end, 0x20108, "BootOS");
		markJump(program, start, end, 0x2010c, "InterruptHandler");
		markJump(program, start, end, 0x21700, "InitUSBDeviceCallback");
		markJump(program, start, end, 0x21704, "KillUSBDevice");
		markJump(program, start, end, 0x21708, "SetUSBConfiguration");
		markJump(program, start, end, 0x2170c, "RequestUSBData");
		markJump(program, start, end, 0x21710, "StopReceivingUSBData");
	}

	private static void markJump(Program program, Address start, Address end, int offset, String name)
			throws Exception {
		Address entry = start.getNewAddress(offset);
		if (entry.add(3).compareTo(end) > 0) {
			return;
		}
		int jump = program.getMemory().getInt(entry);
		int target = jump >>> 8;
		if ((jump & 0xff) == 0xc3 && target >= start.getOffset() && target <= end.getOffset()) {
			program.getSymbolTable().createLabel(entry, name, SourceType.IMPORTED);
			program.getSymbolTable().addExternalEntryPoint(entry);
		}
	}

	@Override
	public String getName() {
		return "TI-84 Plus CE Flash";
	}

	@Override
	public LoaderTier getTier() {
		return LoaderTier.SPECIALIZED_TARGET_LOADER;
	}

	@Override
	public Collection<LoadSpec> findSupportedLoadSpecs(ByteProvider provider) throws IOException {
		Image image = identify(provider);
		if (image == null) {
			return List.of();
		}
		var language = new LanguageCompilerSpecPair(LANGUAGE, "default");
		try {
			language.getLanguageDescription(getLanguageService());
		}
		catch (LanguageNotFoundException e) {
			return List.of();
		}
		// Full raw flash images have no identifying container header.
		return List.of(new LoadSpec(this, 0, language, image.offset() != 0));
	}

	@Override
	protected void load(Program program, ImporterSettings settings)
			throws IOException, CancelledException {
		Image image = identify(settings.provider());
		if (image == null ||
			!program.getLanguageID().getIdAsString().equals(LANGUAGE)) {
			throw new IOException("TI-84 Plus CE requires raw flash or a binary CE OS update and " + LANGUAGE);
		}
		var bytes = MemoryBlockUtils.createFileBytes(program, settings.provider(), settings.monitor());
		var space = program.getAddressFactory().getDefaultAddressSpace();
		var start = space.getAddress(image.address());
		var memory = program.getMemory();
		try {
			var flash = memory.createInitializedBlock("FLASH", start, bytes, image.offset(), image.size(), false);
			flash.setPermissions(true, false, true);
			var ram = memory.createUninitializedBlock("RAM", space.getAddress(0xd00000), 0x40000, false);
			ram.setPermissions(true, true, true);
			var vram = memory.createUninitializedBlock("VRAM", space.getAddress(0xd40000), 0x25800, false);
			vram.setPermissions(true, true, false);
			if (image.offset() == 0) {
				program.getSymbolTable().createLabel(start, "RESET_ENTRY", SourceType.IMPORTED);
				program.getSymbolTable().addExternalEntryPoint(start);
			}
			else {
				markOsEntries(program, start, flash.getEnd());
			}
			program.getOptions(Program.PROGRAM_INFO)
					.setString(TiCalculatorLoader.MODEL_PROPERTY, "TI-84 Plus CE");
		}
		catch (Exception e) {
			throw new IOException("Unable to create TI-84 Plus CE memory map", e);
		}
	}
}
