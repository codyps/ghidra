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
import java.util.*;

import ghidra.app.util.MemoryBlockUtils;
import ghidra.app.util.Option;
import ghidra.app.util.bin.ByteProvider;
import ghidra.app.util.opinion.*;
import ghidra.framework.model.DomainObject;
import ghidra.program.database.mem.FileBytes;
import ghidra.program.model.address.*;
import ghidra.program.model.lang.LanguageCompilerSpecPair;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.*;
import ghidra.util.exception.CancelledException;

/** Loads raw ROM/flash dumps from Z80-based TI graphing calculators. */
public class TiCalculatorLoader extends AbstractProgramWrapperLoader {
	public static final String LOADER_NAME = "TI Z80 Calculator ROM";
	public static final String MODEL_OPTION = "Calculator Model";
	public static final String MODEL_PROPERTY = "TI Calculator Model";
	public static final String BANKED_MEMORY_PROPERTY = "TI Calculator Banked Memory";

	private static final String LANGUAGE_ID = "z80:LE:16:default";
	private static final String COMPILER_ID = "default";

	static String knownInputError(String sha256) {
		if (!"3c3d3e51cff0ef5fc18ba7daa463d49f80d71714db98c18564f3a74211d34423".equals(sha256)) return null;
		return "Known byte-shifted TI-86 v1.5 ROM dump (SHA-256 " + sha256 + "). " +
			"Do not analyze this image: an extra leading 00 shifts the code and restart vectors. " +
			"Back up the original, remove the first byte, and append one FF erased-padding byte " +
			"to retain 262144 bytes. The corrected SHA-256 must be " +
			"dfb25d07efc7c8ba61b059b75f5e719c0ef54be1cdd6cbe596016cd1dd003486. " +
			"This repair applies only to this exact input hash; the loader does not modify files.";
	}

	private static String inputSha256(ByteProvider provider, ghidra.util.task.TaskMonitor monitor)
			throws IOException, CancelledException {
		try {
			var digest = java.security.MessageDigest.getInstance("SHA-256");
			for (long offset = 0; offset < provider.length(); offset += 65536) {
				monitor.checkCancelled();
				digest.update(provider.readBytes(offset, Math.min(65536, provider.length() - offset)));
			}
			return HexFormat.of().formatHex(digest.digest());
		}
		catch (java.security.NoSuchAlgorithmException e) {
			throw new IOException("SHA-256 unavailable", e);
		}
	}

	@Override
	public String getName() {
		return LOADER_NAME;
	}

	@Override
	public LoaderTier getTier() {
		return LoaderTier.SPECIALIZED_TARGET_LOADER;
	}

	@Override
	public Collection<LoadSpec> findSupportedLoadSpecs(ByteProvider provider) throws IOException {
		if (!TiCalculatorModel.isSupportedLength(provider.length())) {
			return List.of();
		}
		LanguageCompilerSpecPair pair =
			new LanguageCompilerSpecPair(LANGUAGE_ID, COMPILER_ID);
		// Raw dumps have no reliable container signature. Size/string heuristics are
		// suggestions, not sufficient evidence to take precedence over other loaders.
		return List.of(new LoadSpec(this, 0, pair, false));
	}

	@Override
	public List<Option> getDefaultOptions(ByteProvider provider, LoadSpec loadSpec,
			DomainObject domainObject, boolean loadIntoProgram, boolean mirrorFsLayout) {
		List<Option> options = new ArrayList<>();
		try {
			TiCalculatorModel detected = TiCalculatorModel.detect(provider);
			String value = detected != null ? detected.displayName() : "";
			options.add(Option.newString(MODEL_OPTION)
					.value(value)
					.commandLineArgument("-model")
					.description("Z80 TI calculator model, from TI-81 through TI-84 Plus SE")
					.build());
		}
		catch (IOException e) {
			options.add(Option.newString(MODEL_OPTION).value("").build());
		}
		options.addAll(super.getDefaultOptions(provider, loadSpec, domainObject, loadIntoProgram,
			mirrorFsLayout));
		return options;
	}

	@Override
	public String validateOptions(ByteProvider provider, LoadSpec loadSpec, List<Option> options,
			Program program) {
		String baseError = super.validateOptions(provider, loadSpec, options, program);
		if (baseError != null) {
			return baseError;
		}
		try {
			TiCalculatorModel model = getModel(options);
			if (!model.acceptsLength(provider.length())) {
				return "%s expects a 0x%x-byte ROM; input length is 0x%x".formatted(
					model.displayName(), model.romSize(), provider.length());
			}
			String inputError = knownInputError(inputSha256(provider, ghidra.util.task.TaskMonitor.DUMMY));
			if (inputError != null) return inputError;
		}
		catch (IllegalArgumentException e) {
			return e.getMessage();
		}
		catch (IOException | CancelledException e) {
			return "Unable to validate TI ROM input: " + e.getMessage();
		}
		return null;
	}

	@Override
	protected void load(Program program, ImporterSettings settings)
			throws CancelledException, IOException {
		TiCalculatorModel model = getModel(settings.options());
		if (!model.acceptsLength(settings.provider().length())) {
			throw new IOException("ROM size does not match " + model.displayName());
		}
		String inputHash = inputSha256(settings.provider(), settings.monitor());
		String inputError = knownInputError(inputHash);
		if (inputError != null) throw new IOException(inputError);

		settings.monitor().initialize(
			(model.romPages() + model.ramPages()) * model.switchableWindows().length,
			"Creating TI calculator bank overlays");
		FileBytes fileBytes = MemoryBlockUtils.createFileBytes(program, settings.provider(),
			settings.monitor());
		AddressSpace space = program.getAddressFactory().getDefaultAddressSpace();

		for (int window = 0; window < 4; window++) {
			if (model == TiCalculatorModel.TI81 && window == 3) {
				createTi81Ram(program, space);
			}
			else {
				createResetBlock(program, space, fileBytes, model, window, settings);
			}
		}
		createResetEntryPoint(program, space.getAddress(model.resetProgramCounter()));
		createZ80VectorEntryPoints(program, space);

		for (int window : model.switchableWindows()) {
			for (int page = 0; page < model.romPages(); page++) {
				settings.monitor().checkCancelled();
				createOverlay(program, space, fileBytes, model, window,
					TiCalculatorModel.rom(page), settings);
				settings.monitor().increment();
			}
			for (int page = 0; page < model.ramPages(); page++) {
				settings.monitor().checkCancelled();
				createOverlay(program, space, fileBytes, model, window,
					TiCalculatorModel.ram(page), settings);
				settings.monitor().increment();
			}
		}

		program.getOptions(Program.PROGRAM_INFO).setString(MODEL_PROPERTY, model.displayName());
		long trailing = settings.provider().length() - model.romSize();
		var info = program.getOptions(Program.PROGRAM_INFO);
		info.setLong("TI ROM mapped bytes", model.romSize());
		info.setLong("TI ROM unmapped trailing bytes", trailing);
		info.setString("TI ROM format", "Raw ROM; optional opaque trailer smaller than 0xC000");
		TiCalculatorModel detected = TiCalculatorModel.detect(settings.provider());
		info.setString("TI ROM detection", detected == null ? "Ambiguous; model selected explicitly" :
			"Size/string heuristic: " + detected.displayName() + "; selected: " + model.displayName());
		info.setString("TI ROM input SHA-256", inputHash);
		settings.log().appendMsg("TI ROM model selection is heuristic: " + info.getString("TI ROM detection", ""));
		if (trailing != 0) {
			settings.log().appendMsg("WARNING: mapped " + model.romSize() + " ROM bytes; " +
				trailing + " trailing bytes retained in FileBytes but not interpreted as RAM or snapshot state.");
		}
		program.getOptions(Program.PROGRAM_INFO).setBoolean(BANKED_MEMORY_PROPERTY,
			model.switchableWindows().length != 0);
		createIoPortLabels(program, model);
	}

	private static void createResetEntryPoint(Program program, Address address) throws IOException {
		try {
			program.getSymbolTable().createLabel(address, "RESET_ENTRY", null,
				ghidra.program.model.symbol.SourceType.IMPORTED);
			program.getSymbolTable().addExternalEntryPoint(address);
		}
		catch (Exception e) {
			throw new IOException("Failed to create calculator reset entry point", e);
		}
	}

	private static void createZ80VectorEntryPoints(Program program, AddressSpace space)
			throws IOException {
		try {
			for (int vector = 0; vector <= 0x30; vector += 8) {
				Address address = space.getAddress(vector);
				program.getSymbolTable().createLabel(address, "Z80_RST_%02X".formatted(vector),
					null, ghidra.program.model.symbol.SourceType.IMPORTED);
				program.getSymbolTable().addExternalEntryPoint(address);
				program.getListing().setComment(address, CommentType.PLATE,
					"Z80 restart vector 0x%02x".formatted(vector));
			}

			Address irq = space.getAddress(0x38);
			program.getSymbolTable().createLabel(irq, "Z80_RST_38_IRQ_IM1", null,
				ghidra.program.model.symbol.SourceType.IMPORTED);
			program.getSymbolTable().addExternalEntryPoint(irq);
			program.getListing().setComment(irq, CommentType.PLATE,
				"Z80 RST 38h and interrupt-mode-1 entry. TI calculator hardware preserves " +
					"the current bank mapping when accepting an interrupt; window 0 remains " +
					"ROM page 0 and switched windows retain their selections.");
		}
		catch (Exception e) {
			throw new IOException("Failed to create Z80 vector entry points", e);
		}
	}

	private static void createTi81Ram(Program program, AddressSpace space) throws IOException {
		try {
			Address ramStart = space.getAddress(0xc000);
			MemoryBlock ram = program.getMemory().createUninitializedBlock(
				"RESET_WIN3_RAM_00", ramStart, 0x2000, false);
			setAttributes(ram,
				"TI-81 reset mapping: logical 0xc000-0xdfff is the physical 8 KiB RAM", true);
			MemoryBlock mirror = program.getMemory().createByteMappedBlock(
				"RESET_WIN3_RAM_00_MIRROR", space.getAddress(0xe000), ramStart, 0x2000, false);
			setAttributes(mirror,
				"TI-81 reset mapping: logical 0xe000-0xffff mirrors RAM at 0xc000-0xdfff", true);
		}
		catch (Exception e) {
			throw new IOException("Failed to create TI-81 mirrored RAM", e);
		}
	}

	private void createResetBlock(Program program, AddressSpace space, FileBytes fileBytes,
			TiCalculatorModel model, int window, ImporterSettings settings) throws IOException {
		TiCalculatorModel.Page page = model.resetPage(window);
		Address start = space.getAddress((long) window * TiCalculatorModel.PAGE_SIZE);
		String name = "RESET_WIN%d_%s_%02X".formatted(window, page.typeName(), page.number());
		String comment = "%s reset mapping: logical 0x%04x-0x%04x is %s page 0x%02x".formatted(
			model.displayName(), start.getOffset(), start.getOffset() + TiCalculatorModel.PAGE_SIZE - 1,
			page.typeName(), page.number());
		MemoryBlock block;
		try {
			if (page.ram()) {
				block = createRamView(program, name, start, page.number(), false);
			}
			else {
				block = program.getMemory().createInitializedBlock(name, start, fileBytes,
					(long) page.number() * TiCalculatorModel.PAGE_SIZE,
					TiCalculatorModel.PAGE_SIZE, false);
			}
			setAttributes(block, comment, page.ram());
		}
		catch (Exception e) {
			throw new IOException("Failed to create reset memory block " + name, e);
		}
	}

	private void createOverlay(Program program, AddressSpace space, FileBytes fileBytes,
			TiCalculatorModel model, int window, TiCalculatorModel.Page page,
			ImporterSettings settings) throws IOException {
		Address start = space.getAddress((long) window * TiCalculatorModel.PAGE_SIZE);
		String name = overlayName(window, page);
		String comment = "%s candidate mapping for logical window %d: %s page 0x%02x".formatted(
			model.displayName(), window, page.typeName(), page.number());
		MemoryBlock block;
		try {
			if (page.ram()) {
				block = createRamView(program, name, start, page.number(), true);
			}
			else {
				block = program.getMemory().createInitializedBlock(name, start, fileBytes,
					(long) page.number() * TiCalculatorModel.PAGE_SIZE,
					TiCalculatorModel.PAGE_SIZE, true);
			}
			setAttributes(block, comment, page.ram());
		}
		catch (Exception e) {
			settings.log().appendException(e);
			throw new IOException("Failed to create bank overlay " + name, e);
		}
	}

	static String overlayName(int window, TiCalculatorModel.Page page) {
		return "WIN%d_%s_%02X".formatted(window, page.typeName(), page.number());
	}

	private static MemoryBlock createRamView(Program program, String name, Address start,
			int page, boolean overlay) throws Exception {
		String physicalName = "PHYSICAL_RAM_%02X".formatted(page);
		MemoryBlock backing = program.getMemory().getBlock(physicalName);
		if (backing == null) {
			backing = program.getMemory().createUninitializedBlock(physicalName,
				program.getAddressFactory().getDefaultAddressSpace().getAddress(0),
				TiCalculatorModel.PAGE_SIZE, true);
			backing.setRead(true);
			backing.setWrite(true);
			backing.setExecute(false);
			backing.setComment("Canonical physical RAM storage; CPU windows are byte-mapped views");
		}
		return program.getMemory().createByteMappedBlock(name, start, backing.getStart(),
			TiCalculatorModel.PAGE_SIZE, overlay);
	}

	private static void setAttributes(MemoryBlock block, String comment, boolean ram) {
		block.setComment(comment);
		block.setSourceName(LOADER_NAME);
		block.setRead(true);
		block.setWrite(ram);
		block.setExecute(true);
	}

	private static void createIoPortLabels(Program program, TiCalculatorModel model) {
		AddressSpace io = program.getAddressFactory().getAddressSpace("io");
		if (io == null) {
			return;
		}
		try {
			for (var port : model.peripheralPorts().entrySet()) {
				program.getSymbolTable().createLabel(io.getAddress(port.getKey()), port.getValue(),
					null, ghidra.program.model.symbol.SourceType.IMPORTED);
			}
			switch (model) {
				case TI82, TI83 -> {
					if (model == TiCalculatorModel.TI83) {
						program.getSymbolTable().createLabel(io.getAddress(0), "BANK_ROM_HIGH", null,
							ghidra.program.model.symbol.SourceType.IMPORTED);
					}
					program.getSymbolTable().createLabel(io.getAddress(2), "BANK_SELECT", null,
						ghidra.program.model.symbol.SourceType.IMPORTED);
					program.getSymbolTable().createLabel(io.getAddress(4), "BANK_MODE", null,
						ghidra.program.model.symbol.SourceType.IMPORTED);
				}
				case TI85, TI86 -> {
					program.getSymbolTable().createLabel(io.getAddress(5), "BANK_WINDOW_1", null,
						ghidra.program.model.symbol.SourceType.IMPORTED);
					program.getSymbolTable().createLabel(io.getAddress(6), "BANK_WINDOW_2", null,
						ghidra.program.model.symbol.SourceType.IMPORTED);
				}
				case TI83P, TI84P, TI83PSE, TI84PSE -> {
					program.getSymbolTable().createLabel(io.getAddress(4), "BANK_MODE", null,
						ghidra.program.model.symbol.SourceType.IMPORTED);
					if (model.isBankControlPort(5)) {
						program.getSymbolTable().createLabel(io.getAddress(5), "BANK_RAM_WINDOW_3", null,
							ghidra.program.model.symbol.SourceType.IMPORTED);
					}
					program.getSymbolTable().createLabel(io.getAddress(6), "BANK_PAGE_A", null,
						ghidra.program.model.symbol.SourceType.IMPORTED);
					program.getSymbolTable().createLabel(io.getAddress(7), "BANK_PAGE_B", null,
						ghidra.program.model.symbol.SourceType.IMPORTED);
				}
				default -> {
					// TI-81 has no program-memory bank selector.
				}
			}
		}
		catch (Exception e) {
			// Labels are useful markup, but failure must not invalidate an otherwise sound import.
		}
	}

	private static TiCalculatorModel getModel(List<Option> options) {
		if (options != null) {
			for (Option option : options) {
				if (MODEL_OPTION.equals(option.getName()) && option.getValue() instanceof String value) {
					return TiCalculatorModel.parse(value);
				}
			}
		}
		throw new IllegalArgumentException("The Calculator Model option is required");
	}
}
