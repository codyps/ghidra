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
import java.io.InputStream;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;

import ghidra.app.util.Option;
import ghidra.app.util.OptionUtils;
import ghidra.app.util.bin.ByteProvider;
import ghidra.app.util.importer.MessageLog;
import ghidra.app.util.opinion.AbstractProgramWrapperLoader;
import ghidra.app.util.opinion.LoadSpec;
import ghidra.framework.model.DomainObject;
import ghidra.framework.store.LockException;
import ghidra.program.model.address.AddressOverflowException;
import ghidra.program.model.lang.Language;
import ghidra.program.model.lang.LanguageCompilerSpecPair;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryConflictException;
import ghidra.util.exception.CancelledException;
import ghidra.util.exception.DuplicateNameException;
import ghidra.util.exception.InvalidInputException;
import ghidra.util.task.TaskMonitor;
import ghidra.app.util.opinion.LoaderTier;
import ghidra.app.util.MemoryBlockUtils;

/**
 * Loader for TI-86 calculator ROM files.
 */
public class Ti86Loader extends AbstractProgramWrapperLoader {
    public static final String LOADER_NAME = "TI-86 ROM";

    @Override
    public LoaderTier getTier() {
        return LoaderTier.SPECIALIZED_TARGET_LOADER;
    }

    @Override
    public String getName() {
        return LOADER_NAME;
    }

    /*
        TI-81 memory map

            CPU: Z80 2MHz
                0000-7fff ROM
                8000-ffff RAM (?)

        TI-82 memory map

            CPU: Z80 6MHz
                0000-3fff ROM 0
                4000-7fff ROM 1-7 (switched)
                8000-ffff RAM

        TI-83 memory map

            CPU: Z80 6MHz
                0000-3fff ROM 0
                4000-7fff ROM 1-15 (switched)
                8000-ffff RAM

        TI-83Plus memory map

            CPU: Z80 8MHz (running at 6 MHz)
                0000-3fff ROM 0
                4000-7fff ROM 0-31 or RAM 0-1 (switched)
                7000-bfff ROM 0-31 or RAM 0-1 (switched)
                c000-ffff RAM 0-31 or RAM 0-1 (switched)

        TI-85 memory map

            CPU: Z80 6MHz
                0000-3fff ROM 0
                4000-7fff ROM 1-7 (switched)
                8000-ffff RAM

        TI-86 memory map

            CPU: Z80 6MHz
                0000-3fff ROM 0
                4000-7fff ROM 0-15 or RAM 0-7 (switched)
                7000-bfff ROM 0-15 or RAM 0-7 (switched)
                c000-ffff RAM 0
    */
	@Override
	protected void createDefaultMemoryBlocks(Program program, Language language, MessageLog log) {
        

        int ramPermissions =
            MemoryBlockDescription.READ | MemoryBlockDescription.WRITE | MemoryBlockDescription.EXECUTE;
        int romPermissions =
            MemoryBlockDescription.READ | MemoryBlockDescription.EXECUTE;

        

		// NOTE: We skip the default memory blocks because Ghidra's default 6502 memory map
		// differs from the NES's memory map
		//		super.createDefaultMemoryBlocks(program, language, log);
		// TODO: consider creating an NES "language" with the correct memory map

        MemoryBlockDescription.

		try {
			// TODO: Refactor mirrored sections!
			MemoryBlockDescription.uninitialized(0x0000, 0x0800, "RAM", ramPermissions, false)
				.create(program);
			if (wantMirrors) {
				MemoryBlockDescription.byteMapped(0x0800, 0x0800, "RAM_MIRROR_1", ramPermissions, 0x0000)
					.create(program);
				MemoryBlockDescription.byteMapped(0x1000, 0x0800, "RAM_MIRROR_2", ramPermissions, 0x0000)
					.create(program);
				MemoryBlockDescription.byteMapped(0x1800, 0x0800, "RAM_MIRROR_3", ramPermissions, 0x0000)
					.create(program);
			}
			MemoryBlockDescription.uninitialized(0x2000, 0x0008, "PPU", ppuPermissions, false)
				.create(program);
			if (wantMirrors) {
				MemoryBlockDescription.byteMapped(0x2008, 0x0008, "PPU_MIRROR_1", ppuPermissions, 0x2000)
					.create(program);
				MemoryBlockDescription.byteMapped(0x2010, 0x0010, "PPU_MIRROR_2", ppuPermissions, 0x2000)
					.create(program);
				MemoryBlockDescription.byteMapped(0x2020, 0x0020, "PPU_MIRROR_3", ppuPermissions, 0x2000)
					.create(program);
				MemoryBlockDescription.byteMapped(0x2040, 0x0040, "PPU_MIRROR_4", ppuPermissions, 0x2000)
					.create(program);
				MemoryBlockDescription.byteMapped(0x2080, 0x0080, "PPU_MIRROR_5", ppuPermissions, 0x2000)
					.create(program);
				MemoryBlockDescription.byteMapped(0x2100, 0x0100, "PPU_MIRROR_6", ppuPermissions, 0x2000)
					.create(program);
				MemoryBlockDescription.byteMapped(0x2200, 0x0200, "PPU_MIRROR_7", ppuPermissions, 0x2000)
					.create(program);
				MemoryBlockDescription.byteMapped(0x2400, 0x0400, "PPU_MIRROR_8", ppuPermissions, 0x2000)
					.create(program);
				MemoryBlockDescription.byteMapped(0x2800, 0x0800, "PPU_MIRROR_9", ppuPermissions, 0x2000)
					.create(program);
				MemoryBlockDescription.byteMapped(0x3000, 0x1000, "PPU_MIRROR_10", ppuPermissions, 0x2000)
					.create(program);
			}
			MemoryBlockDescription.uninitialized(0x4000, 0x0018, "APU_IO", apuIoPermissions, false)
				.create(program);
		} catch (LockException e) {
			throw new RuntimeException(e);
		} catch (DuplicateNameException e) {
			throw new RuntimeException(e);
		} catch (MemoryConflictException e) {
			throw new RuntimeException(e);
		} catch (AddressOverflowException e) {
			throw new RuntimeException(e);
		} catch (CancelledException e) {
			throw new RuntimeException(e);
		}
	}

	@Override
	public Collection<LoadSpec> findSupportedLoadSpecs(ByteProvider provider) throws IOException {
		List<LoadSpec> loadSpecs = new ArrayList<>();

		InputStream bytes = provider.getInputStream(0);

		try {
			// Try to parse the ROM header (will throw an exception if parsing fails)
			rom = new NesRom(bytes);

			// If successful, add the load spec
			LanguageCompilerSpecPair languageCompilerSpecPair = new LanguageCompilerSpecPair("6502:LE:16:default", "default");
			LoadSpec loadSpec = new LoadSpec(this, 0, languageCompilerSpecPair, true);
			loadSpecs.add(loadSpec);
		}
		catch (NesRomException e) {
			// If parsing failed, do not add the load spec
		}
		return loadSpecs;
	}

    /*
	public static MemoryBlock createByteMappedBlock(Program program, String name, Address start,
			Address base, int length, String comment, String source, boolean r, boolean w,
			boolean x, boolean overlay, MessageLog log)

	public static MemoryBlock createInitializedBlock(Program program, boolean isOverlay,
			String name, Address start, FileBytes fileBytes, long offset, long length,
			String comment, String source, boolean r, boolean w, boolean x, MessageLog log)
			throws AddressOverflowException

	public static MemoryBlock createUninitializedBlock(Program program, boolean isOverlay,
			String name, Address start, long length, String comment, String source, boolean r,
			boolean w, boolean x, MessageLog log) {
    
    */
	@Override
	protected void load(ByteProvider provider, LoadSpec loadSpec, List<Option> options,
			Program program, TaskMonitor monitor, MessageLog log)
			throws CancelledException, IOException {
        
        AddressSpace asp = program.getAddressFactory().getDefaultAddressSpace();
        Address fixedRomStart = asp.getAddress(0x0000);
        Address bank1Start = asp.getAddress(0x4000);
        Address bank2Start = asp.getAddress(0x7000);
        Address fixedRamStart = asp.getAddress(0xC000);
        int bankSize = 0x4000;

        // fixed rom bank 0
        MemoryBlockUtils.createInitializedBlock(
            program,
            false,
            "ROM0_FIXED",
            fixedRomStart,
            provider, 0x0000, bankSize,
            "TI-86 Fixed ROM Bank 0",
            "TI-86 Loader",
            true,
            false,
            true,
            log);

        // banked versions
        MemoryBlockUtils.createByteMappedBlock(
            program,
            "ROM_LOW_0",
            bank1Start,
            fixedRomStart, bankSize,
            "TI-86 Low ROM Bank 0",
            "TI-86 Loader",
            true, // r
            false, // w
            true, // x
            true, // overlay
            log);

        MemoryBlockUtils.createByteMappedBlock(
            program,
            "ROM_HIGH_0",
            bank2Start,
            fixedRomStart, bankSize,
            "TI-86 High ROM Bank 0",
            "TI-86 Loader",
            true, // r
            false, // w
            true, // x
            true, // overlay
            log);

        // fixed ram bank 0
        MemoryBlockUtils.createUninitializedBlock(
            program,
            false,
            "RAM0_FIXED",
            fixedRamStart, bankSize,
            "TI-86 Fixed RAM Bank 0",
            "TI-86 Loader",
            true,
            true,
            true,
            log);

        // banked versions
        MemoryBlockUtils.createByteMappedBlock(
            program,
            "RAM_LOW_0",
            bank1Start,
            fixedRamStart,
            size,
            "TI-86 Low RAM Bank 0",
            "TI-86 Loader",
            true, // r
            true, // w
            true, // x
            true, // overlay
            log);

        MemoryBlockUtils.createByteMappedBlock(
            program,
            "RAM_HIGH_0",
            bank2Start,
            fixedRamStart,
            size,
            "TI-86 High RAM Bank 0",
            "TI-86 Loader",
            true, // r
            true, // w
            true, // x
            true, // overlay
            log);

        // create rom banks
        for (int i = 1; i < 16; i++) {
            int fileOffset = (i * bankSize);

            MemoryBlockUtils.createInitializedBlock(
                program,
                true,
                String.format("ROM_LOW_%02X", i),
                bank1Start,
                provider, (i * bankSize), bankSize,
                "TI-86 Low ROM Bank " + i,
                "TI-86 Loader",
                true,
                false,
                true,
                log);

            blockName = String.format("ROM_HIGH_%02X", i);

            MemoryBlockUtils.createByteMappedBlock(
                program,
                blockName,
                bank2Start,
                fixedRomStart,
                bankSize,
                "TI-86 High ROM Bank " + i,
                "TI-86 Loader",
                true, // r
                false, // w
                true, // x
                true, // overlay
                log);
        }

        // create ram banks
        for (int i = 1; i < 8; i++) {
            MemoryBlockUtils.createUninitializedBlock(
                program,
                false,
                "RAM_LOW_" + i,
                bank1Start, bankSize,
                "TI-86 Fixed RAM Bank " + i,
                "TI-86 Loader",
                true,
                true,
                true,
                log);

            // banked versions
            MemoryBlockUtils.createByteMappedBlock(
                program,
                "RAM_LOW_" + i,
                bank1Start,
                fixedRamStart,
                size,
                "TI-86 Low RAM Bank " + i,
                "TI-86 Loader",
                true, // r
                true, // w
                true, // x
                true, // overlay
                log);

            MemoryBlockUtils.createByteMappedBlock(
                program,
                "RAM_HIGH_" + i,
                bank2Start,
                fixedRamStart,
                size,
                "TI-86 High RAM Bank 0",
                "TI-86 Loader",
                true, // r
                true, // w
                true, // x
                true, // overlay
                log);
            }
	}
}
