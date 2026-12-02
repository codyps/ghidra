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
import java.util.*;

import ghidra.app.util.MemoryBlockUtils;
import ghidra.app.util.bin.BinaryReader;
import ghidra.app.util.bin.ByteProvider;
import ghidra.app.util.opinion.*;
import ghidra.program.model.lang.LanguageCompilerSpecPair;
import ghidra.program.model.lang.LanguageNotFoundException;
import ghidra.program.model.listing.Program;
import ghidra.program.model.reloc.Relocation;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.CancelledException;

/** Imports single-variable CE and AMS native executables. */
public class TiNativeProgramLoader extends AbstractProgramWrapperLoader {
	static final String PROGRAM_BLOCK = "TI_APP";
	static final String APP_FORMAT = "TI Application Format";
	static final String CE = "CE 8xp";
	static final String AMS = "AMS native";
	private static final int CE_LOAD = 0xd1a881;
	private static final int AMS_LOAD = 0x10000;

	private record Image(String format, String model, String language, int offset, int length,
			int load, Map<Integer, Integer> relocations) {}

	private static Image inspect(ByteProvider provider) throws IOException {
		long length = provider.length();
		if (length < 0x4e || length > 0x10000 + 0x60) {
			return null;
		}
		var magic = new String(provider.readBytes(0, 8), StandardCharsets.US_ASCII);
		return switch (magic) {
			case "**TI83F*" -> inspectCe(provider, (int) length);
			case "**TI89**", "**TI92P*" -> inspectAms(provider, (int) length, magic);
			default -> null;
		};
	}

	private static Image inspectCe(ByteProvider provider, int length) throws IOException {
		var reader = new BinaryReader(provider, true);
		if (length <= 0x4e || reader.readUnsignedShort(8) != 0x0a1a ||
			reader.readUnsignedShort(0x35) != length - 0x39 ||
			reader.readUnsignedShort(0x37) != 13 ||
			(reader.readUnsignedByte(0x3b) != 5 && reader.readUnsignedByte(0x3b) != 6) ||
			reader.readUnsignedShort(0x39) != length - 0x4a ||
			reader.readUnsignedShort(0x46) != length - 0x4a ||
			reader.readUnsignedShort(0x48) != length - 0x4c ||
			reader.readUnsignedShort(0x4a) != 0x7bef ||
			!checksum(provider, reader, 0x37, length - 2)) {
			return null;
		}
		return new Image(CE, Ti84CeFirmware.MODEL, Ti84CeLoader.LANGUAGE, 0x4c, length - 0x4e,
			CE_LOAD, Map.of());
	}

	private static Image inspectAms(ByteProvider provider, int length, String magic)
			throws IOException {
		int section = 0x58;
		int tag = length - 3;
		if (tag < section + 4) {
			return null;
		}
		var le = new BinaryReader(provider, true);
		var be = new BinaryReader(provider, false);
		if (le.readUnsignedShort(8) != 1 || le.readUnsignedShort(0x3a) != 1 ||
			le.readUnsignedInt(0x3c) != 0x52 || le.readUnsignedByte(0x48) != 0x21 ||
			le.readUnsignedInt(0x4c) != length || le.readUnsignedShort(0x50) != 0x5aa5 ||
			be.readUnsignedShort(section - 2) != tag - section + 1 ||
			be.readUnsignedByte(tag) != 0xf3 || !checksum(provider, le, section - 2, length - 2)) {
			return null;
		}
		// The linker writes the target/site pairs backwards after a zero site.
		var relocations = new TreeMap<Integer, Integer>();
		int cursor = tag - 2;
		while (cursor >= section + 2) {
			int site = be.readUnsignedShort(cursor);
			if (site == 0) {
				break;
			}
			if (cursor < section + 4 || (site & 1) != 0 ||
				relocations.put(site, be.readUnsignedShort(cursor - 2)) != null) {
				return null;
			}
			cursor -= 4;
		}
		int size = cursor - section;
		if (size < 2) {
			return null;
		}
		int lastEnd = 0;
		for (var relocation : relocations.entrySet()) {
			int site = relocation.getKey();
			if (site < lastEnd || site > size - 4 || relocation.getValue() > size) {
				return null;
			}
			lastEnd = site + 4;
		}
		String model = magic.equals("**TI89**") ? "TI-89 family application" :
			"TI-92 Plus / Voyage 200 application";
		return new Image(AMS, model, Ti68kLoader.LANGUAGE, section, size, AMS_LOAD, relocations);
	}

	private static boolean checksum(ByteProvider provider, BinaryReader littleEndian, int start,
			int end) throws IOException {
		int sum = 0;
		for (byte value : provider.readBytes(start, end - start)) {
			sum += Byte.toUnsignedInt(value);
		}
		return (sum & 0xffff) == littleEndian.readUnsignedShort(end);
	}

	@Override
	public String getName() {
		return "TI Calculator Native Program";
	}

	@Override
	public LoaderTier getTier() {
		return LoaderTier.SPECIALIZED_TARGET_LOADER;
	}

	@Override
	public Collection<LoadSpec> findSupportedLoadSpecs(ByteProvider provider) throws IOException {
		Image image = inspect(provider);
		if (image == null) {
			return List.of();
		}
		var language = new LanguageCompilerSpecPair(image.language(), "default");
		try {
			language.getLanguageDescription(getLanguageService());
		}
		catch (LanguageNotFoundException e) {
			return List.of();
		}
		return List.of(new LoadSpec(this, image.load(), language, true));
	}

	@Override
	protected void load(Program program, ImporterSettings settings)
			throws IOException, CancelledException {
		Image image = inspect(settings.provider());
		if (image == null || !program.getLanguageID().getIdAsString().equals(image.language())) {
			throw new IOException("Unsupported TI native program container or processor");
		}
		var bytes = MemoryBlockUtils.createFileBytes(program, settings.provider(), settings.monitor());
		var memory = program.getMemory();
		var entry = program.getAddressFactory().getDefaultAddressSpace().getAddress(image.load());
		try {
			var block = memory.createInitializedBlock(PROGRAM_BLOCK, entry, bytes, image.offset(),
				image.length(), false);
			block.setPermissions(true, true, true);
			for (var relocation : image.relocations().entrySet()) {
				settings.monitor().checkCancelled();
				var address = entry.add(relocation.getKey());
				byte[] original = new byte[4];
				memory.getBytes(address, original);
				memory.setInt(address, image.load() + relocation.getValue());
				program.getRelocationTable().add(address, Relocation.Status.APPLIED, 1,
					new long[] { relocation.getValue() }, original, null);
			}
			if (image.format().equals(CE)) {
				program.getProgramContext().setValue(program.getRegister("ADL"), entry, entry,
					BigInteger.ONE);
				Ti84CeFirmware.markHardware(program, settings.monitor());
				Ti84CeFirmware.markApplicationImports(program, settings.monitor());
			}
			var symbols = program.getSymbolTable();
			symbols.createLabel(entry, "APP_ENTRY", SourceType.IMPORTED);
			symbols.addExternalEntryPoint(entry);
			markProperty(program, entry, Program.CODE_MAP_NAME);
			var info = program.getOptions(Program.PROGRAM_INFO);
			info.setString(TiCalculatorLoader.MODEL_PROPERTY, image.model());
			info.setString(APP_FORMAT, image.format());
			program.getOptions(Program.ANALYSIS_PROPERTIES)
				.setBoolean("Non-Returning Functions - Discovered", false);
		}
		catch (CancelledException e) {
			throw e;
		}
		catch (Exception e) {
			throw new IOException("Unable to map TI native program", e);
		}
	}

	static boolean isAmsApplication(Program program) {
		return program.getLanguageID().getIdAsString().equals(Ti68kLoader.LANGUAGE) &&
			AMS.equals(program.getOptions(Program.PROGRAM_INFO).getString(APP_FORMAT, ""));
	}
}
