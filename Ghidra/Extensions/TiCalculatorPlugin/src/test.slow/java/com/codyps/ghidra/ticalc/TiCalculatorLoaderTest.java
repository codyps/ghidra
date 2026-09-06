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

import static org.junit.Assert.*;

import java.util.Arrays;

import org.junit.Test;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.util.importer.ProgramLoader;
import ghidra.app.util.opinion.LoadResults;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.*;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.test.AbstractGhidraHeadedIntegrationTest;

public class TiCalculatorLoaderTest extends AbstractGhidraHeadedIntegrationTest {
	@Test
	public void shiftedInputDiagnosticIsHashSpecificAndInstructive() {
		String error = TiCalculatorLoader.knownInputError(
			"3c3d3e51cff0ef5fc18ba7daa463d49f80d71714db98c18564f3a74211d34423");
		assertTrue(error.contains("byte-shifted"));
		assertTrue(error.contains("Back up the original"));
		assertTrue(error.contains("remove the first byte"));
		assertTrue(error.contains("FF"));
		assertTrue(error.contains("dfb25d07efc7c8ba61b059b75f5e719c0ef54be1cdd6cbe596016cd1dd003486"));
		assertNull(TiCalculatorLoader.knownInputError(
			"dfb25d07efc7c8ba61b059b75f5e719c0ef54be1cdd6cbe596016cd1dd003486"));
		assertNull(TiCalculatorLoader.knownInputError("0".repeat(64)));
	}

	@Test
	public void rejectsConfiguredShiftedRomBeforeImport() throws Exception {
		String configured = System.getenv("TI_Z80_SHIFTED_ROM_TEST");
		org.junit.Assume.assumeTrue("Provide the original shifted dump to test rejection",
			configured != null && !configured.isBlank());
		byte[] image = java.nio.file.Files.readAllBytes(java.nio.file.Path.of(configured));
		Exception failure = assertThrows(Exception.class, () -> {
			try (var ignored = ProgramLoader.builder().source(image).name("shifted-ti86.bin")
				.language("z80:LE:16:default").loaders(TiCalculatorLoader.class)
				.addLoaderArg("-model", "TI-86").load()) {
				fail("Byte-shifted image was imported");
			}
		});
		String messages = "";
		for (Throwable cause = failure; cause != null; cause = cause.getCause()) {
			messages += cause.getMessage() + "\n";
		}
		assertTrue(messages, messages.contains("Known byte-shifted TI-86 v1.5 ROM dump"));
		assertTrue(messages, messages.contains("remove the first byte"));
	}

	@Test
	public void rawLengthMatchIsNotPreferredAndTrailerIsReported() throws Exception {
		byte[] image = new byte[0x9000];
		try (var provider = new ghidra.app.util.bin.ByteArrayProvider(image)) {
			var specs = new TiCalculatorLoader().findSupportedLoadSpecs(provider);
			assertEquals(1, specs.size());
			assertFalse(specs.iterator().next().isPreferred());
		}
		try (LoadResults<Program> results = ProgramLoader.builder().source(image)
				.name("ti81-with-opaque-tail.bin").language("z80:LE:16:default")
				.loaders(TiCalculatorLoader.class).addLoaderArg("-model", "TI-81").load()) {
			Program program = results.getPrimaryDomainObject(this);
			try {
				var info = program.getOptions(Program.PROGRAM_INFO);
				assertEquals(0x8000, info.getLong("TI ROM mapped bytes", -1));
				assertEquals(0x1000, info.getLong("TI ROM unmapped trailing bytes", -1));
				assertEquals(64, info.getString("TI ROM input SHA-256", "").length());
			}
			finally {
				program.release(this);
			}
		}
	}

	@Test
	public void importsTi86ResetMapAndEveryCandidateBank() throws Exception {
		byte[] rom = new byte[0x40000];
		for (int page = 0; page < 16; page++) {
			Arrays.fill(rom, page * TiCalculatorModel.PAGE_SIZE,
				(page + 1) * TiCalculatorModel.PAGE_SIZE, (byte) page);
		}

		try (LoadResults<Program> results = ProgramLoader.builder()
				.source(rom)
				.name("synthetic-ti86.bin")
				.language("z80:LE:16:default")
				.loaders(TiCalculatorLoader.class)
				.addLoaderArg("-model", "TI-86")
				.load()) {
			Program program = results.getPrimaryDomainObject(this);
			try {
				Memory memory = program.getMemory();
				assertEquals("TI-86", program.getOptions(Program.PROGRAM_INFO)
					.getString(TiCalculatorLoader.MODEL_PROPERTY, null));
				assertEquals(60, memory.getBlocks().length);
				assertEquals(MemoryBlockType.BYTE_MAPPED,
					memory.getBlock("WIN1_RAM_00").getType());
				assertEquals(MemoryBlockType.BYTE_MAPPED,
					memory.getBlock("WIN2_RAM_00").getType());
				int tx = program.startTransaction("Test physical RAM alias");
				try {
					memory.convertToInitialized(memory.getBlock("PHYSICAL_RAM_00"), (byte) 0);
					memory.setByte(memory.getBlock("WIN1_RAM_00").getStart().add(0x10), (byte) 0x42);
					assertEquals(0x42, memory.getByte(memory.getBlock("WIN2_RAM_00").getStart().add(0x10)));
					assertEquals(0x42, memory.getByte(memory.getBlock("RESET_WIN3_RAM_00").getStart().add(0x10)));
				}
				finally {
					program.endTransaction(tx, false);
				}
				assertEquals(0x8000, memory.getBlock("RESET_WIN2_ROM_00").getStart().getOffset());
				assertTrue(program.getSymbolTable().isExternalEntryPoint(
					program.getAddressFactory().getDefaultAddressSpace().getAddress(0)));
				assertZ80VectorEntryPoints(program);

				MemoryBlock lastRom = memory.getBlock("WIN2_ROM_0F");
				assertNotNull(lastRom);
				assertTrue(lastRom.isOverlay());
				assertEquals(15, Byte.toUnsignedInt(memory.getByte(lastRom.getStart())));
				assertFalse(lastRom.isWrite());
				assertTrue(memory.getBlock("WIN1_RAM_07").isWrite());
			}
			finally {
				program.release(this);
			}
		}
	}

	@Test
	public void importsTi81RamAsAnEightKiBMirror() throws Exception {
		try (LoadResults<Program> results = ProgramLoader.builder()
				.source(new byte[0x8000])
				.name("synthetic-ti81.bin")
				.language("z80:LE:16:default")
				.loaders(TiCalculatorLoader.class)
				.addLoaderArg("-model", "TI-81")
				.load()) {
			Program program = results.getPrimaryDomainObject(this);
			try {
				MemoryBlock ram = program.getMemory().getBlock("RESET_WIN3_RAM_00");
				MemoryBlock mirror = program.getMemory().getBlock("RESET_WIN3_RAM_00_MIRROR");
				assertEquals(0x2000, ram.getSize());
				assertEquals(0xc000, ram.getStart().getOffset());
				assertEquals(0xe000, mirror.getStart().getOffset());
				assertEquals(MemoryBlockType.BYTE_MAPPED, mirror.getType());
			}
			finally {
				program.release(this);
			}
		}
	}

	@Test
	public void importsLargeFlashModelWithTopOfFlashResetMap() throws Exception {
		byte[] flash = new byte[0x200000];
		for (int page = 0; page < 128; page++) {
			Arrays.fill(flash, page * TiCalculatorModel.PAGE_SIZE,
				(page + 1) * TiCalculatorModel.PAGE_SIZE, (byte) page);
		}
		try (LoadResults<Program> results = ProgramLoader.builder()
				.source(flash)
				.name("synthetic-ti84pse.bin")
				.language("z80:LE:16:default")
				.loaders(TiCalculatorLoader.class)
				.addLoaderArg("-model", "TI-84 Plus Silver Edition")
				.load()) {
			Program program = results.getPrimaryDomainObject(this);
			try {
				Memory memory = program.getMemory();
				assertEquals(420, memory.getBlocks().length);
				assertEquals(0x7e, Byte.toUnsignedInt(memory.getByte(
					memory.getBlock("RESET_WIN1_ROM_7E").getStart())));
				assertTrue(program.getSymbolTable().isExternalEntryPoint(
					program.getAddressFactory().getDefaultAddressSpace().getAddress(0x8000)));
				assertZ80VectorEntryPoints(program);
				assertNotNull(memory.getBlock("WIN3_ROM_7F"));
				assertNotNull(memory.getBlock("WIN3_RAM_07"));
			}
			finally {
				program.release(this);
			}
		}
	}

	@Test
	public void disassemblesFinalAddressWithoutInvalidFallthrough() throws Exception {
		byte[] flash = new byte[0x80000];
		flash[flash.length - 1] = (byte) 0xff;
		try (LoadResults<Program> results = ProgramLoader.builder()
				.source(flash)
				.name("synthetic-ti83p.bin")
				.language("z80:LE:16:default")
				.loaders(TiCalculatorLoader.class)
				.addLoaderArg("-model", "TI-83 Plus")
				.load()) {
			Program program = results.getPrimaryDomainObject(this);
			try {
				int transaction = program.startTransaction("disassemble final address");
				try {
					var top =
						program.getAddressFactory().getDefaultAddressSpace().getAddress(0xffff);
					assertNull(program.getListing().getDefinedDataAt(top));
					assertTrue(new DisassembleCommand(top, null, false).applyTo(program));
					Instruction instruction = program.getListing().getInstructionAt(top);
					assertNotNull(instruction);
					assertNull(instruction.getFallThrough());
					assertEquals(0,
						program.getBookmarkManager().getBookmarks(top, BookmarkType.ERROR).length);
					PcodeOp[] pcode = instruction.getPcode();
					assertTrue(pcode.length > 0);
					assertFalse(Arrays.stream(pcode)
						.anyMatch(op -> op.getOpcode() == PcodeOp.UNIMPLEMENTED));
					assertTrue("RST must push the wrapped 0x0000 return address",
						Arrays.stream(pcode).anyMatch(op -> op.getOpcode() == PcodeOp.STORE &&
							op.getNumInputs() == 3 && op.getInput(2).isConstant() &&
							op.getInput(2).getOffset() == 0));
				}
				finally {
					program.endTransaction(transaction, true);
				}
			}
			finally {
				program.release(this);
			}
		}
	}

	private static void assertZ80VectorEntryPoints(Program program) {
		var space = program.getAddressFactory().getDefaultAddressSpace();
		for (int vector = 0; vector <= 0x38; vector += 8) {
			assertTrue("Missing Z80 vector 0x%02x".formatted(vector),
				program.getSymbolTable().isExternalEntryPoint(space.getAddress(vector)));
		}
		assertFalse("TI calculator hardware has no NMI source",
			program.getSymbolTable().isExternalEntryPoint(space.getAddress(0x66)));
		assertTrue(program.getListing().getComment(CommentType.PLATE, space.getAddress(0x38))
			.contains("preserves the current bank mapping"));
	}
}
