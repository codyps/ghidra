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

import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;

import org.junit.Test;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.util.importer.MessageLog;
import ghidra.app.util.importer.ProgramLoader;
import ghidra.app.util.opinion.LoadResults;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.*;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.test.AbstractGhidraHeadedIntegrationTest;
import ghidra.util.task.TaskMonitor;

public class TiCalculatorLoaderTest extends AbstractGhidraHeadedIntegrationTest {
	@Test
	public void resolvesTi84PlusLinkAndUsb() throws Exception {
		assertTi84LinkRom("ti84pb100v255mp.bin", "3C", "35", "36", "3F",
			0x2e0b, 0x6f19, 0x54d3);
	}

	@Test
	public void resolvesTi84PlusSilverEditionLinkAndUsb() throws Exception {
		assertTi84LinkRom("ti84sev241.bin", "7C", "74", "76", "7F",
			0x2e33, 0x6ed7, 0x54cc);
	}

	private void assertTi84LinkRom(String romFile, String linkPage, String usbPage, String protocolPage,
			String bootPage, int bridgeOffset, int versionCallOffset, int directoryOffset) throws Exception {
		String configured = System.getenv("TI_Z80_ROMS");
		org.junit.Assume.assumeNotNull(configured);
		Path rom = Path.of(configured, romFile);
		org.junit.Assume.assumeTrue(java.nio.file.Files.isRegularFile(rom));
		try (var results = ProgramLoader.builder().source(rom.toFile())
			.language("z80:LE:16:default").loaders(TiCalculatorLoader.class).load()) {
			Program program = results.getPrimaryDomainObject(this);
			int tx = program.startTransaction("Discover TI-84 Plus link and USB code");
			try {
				var analyzer = new Ti84PlusLinkServiceAnalyzer();
				var log = new MessageLog();
				assertTrue(analyzer.canAnalyze(program));
				assertFalse(analyzer.getDefaultEnablement(program));
				assertFalse(new Ti83PseLinkServiceAnalyzer().canAnalyze(program));
				boolean found = analyzer.added(program, program.getMemory(), TaskMonitor.DUMMY, log);
				assertTrue(log.toString(), found);
				var factory = program.getAddressFactory();
				var listing = program.getListing();
				var references = program.getReferenceManager();
				var bridge = factory.getDefaultAddressSpace().getAddress(bridgeOffset);
				var bridgeTarget = factory.getAddress("WIN1_ROM_" + usbPage + "::4280");
				assertNull(listing.getInstructionAt(bridge).getFallThrough());
				assertEquals(2, listing.getDataAt(bridge.add(3)).getLength());
				assertEquals(1, listing.getDataAt(bridge.add(5)).getLength());
				assertEquals(RefType.COMPUTED_CALL,
					references.getReference(bridge, bridgeTarget, Reference.MNEMONIC).getReferenceType());

				var version = factory.getAddress("WIN1_ROM_%s::%04x".formatted(linkPage, versionCallOffset));
				var versionTarget = factory.getAddress("WIN1_ROM_" + bootPage + "::477c");
				assertEquals(version.add(3), listing.getInstructionAt(version).getFallThrough());
				assertEquals(RefType.COMPUTED_CALL,
					references.getReference(version, versionTarget, Reference.MNEMONIC).getReferenceType());

				var dispatch = factory.getAddress("WIN1_ROM_" + protocolPage + "::40a7");
				var directory = factory.getAddress("WIN1_ROM_%s::%04x".formatted(protocolPage, directoryOffset));
				assertEquals("UsbGetDirectory", program.getSymbolTable().getPrimarySymbol(directory).getName());
				assertFalse(program.getSymbolTable().isExternalEntryPoint(directory));
				assertEquals(RefType.COMPUTED_JUMP,
					references.getReference(dispatch, directory, Reference.MNEMONIC).getReferenceType());

				var fifo = factory.getAddressSpace("io").getAddress(0xa2);
				var write = factory.getAddress("WIN1_ROM_" + usbPage + "::4e1f");
				assertEquals("USB_FIFO_2", program.getSymbolTable().getPrimarySymbol(fifo).getName());
				assertTrue(new TiBankSwitchAnalyzer().added(program, new AddressSet(write),
					TaskMonitor.DUMMY, log));
				assertEquals(RefType.WRITE, references.getReference(write, fifo, 0).getReferenceType());
			}
			finally {
				program.endTransaction(tx, false);
				program.release(this);
			}
		}
	}

	@Test
	public void resolvesTi83PlusSilverEditionLinkBankCalls() throws Exception {
		String configured = System.getenv("TI_Z80_ROMS");
		org.junit.Assume.assumeNotNull(configured);
		Path rom = Path.of(configured, "ti83psev116.bin");
		org.junit.Assume.assumeTrue(java.nio.file.Files.isRegularFile(rom));
		try (var results = ProgramLoader.builder().source(rom.toFile())
			.language("z80:LE:16:default").loaders(TiCalculatorLoader.class).load()) {
			Program program = results.getPrimaryDomainObject(this);
			int tx = program.startTransaction("Discover TI-83 Plus Silver Edition link code");
			try {
				var analyzer = new Ti83PseLinkServiceAnalyzer();
				var log = new MessageLog();
				assertTrue(analyzer.canAnalyze(program));
				assertFalse(analyzer.getDefaultEnablement(program));
				boolean found = analyzer.added(program, program.getMemory(), TaskMonitor.DUMMY, log);
				assertTrue(log.toString(), found);
				var factory = program.getAddressFactory();
				var call = factory.getAddress("WIN1_ROM_7C::514d");
				var target = factory.getAddress("WIN1_ROM_7F::46c9");
				var listing = program.getListing();
				assertEquals(call.add(3), listing.getInstructionAt(call).getFallThrough());
				assertNull(listing.getInstructionAt(call.add(1)));
				assertEquals(2, listing.getDataAt(call.add(1)).getLength());
				assertEquals(RefType.COMPUTED_CALL, program.getReferenceManager()
					.getReference(call, target, Reference.MNEMONIC).getReferenceType());
				var poll = factory.getAddress("WIN1_ROM_7C::707f");
				var linkPort = factory.getAddressSpace("io").getAddress(0);
				assertEquals("LinkPollHardware",
					program.getSymbolTable().getPrimarySymbol(poll).getName());
				assertFalse(program.getSymbolTable().isExternalEntryPoint(poll));
				assertTrue(new TiBankSwitchAnalyzer().added(program, new AddressSet(poll),
					TaskMonitor.DUMMY, log));
				assertEquals(RefType.READ, program.getReferenceManager()
					.getReference(poll, linkPort, 1).getReferenceType());
			}
			finally {
				program.endTransaction(tx, false);
				program.release(this);
			}
		}
	}

	@Test
	public void discoversLinkRoutinesInBothTi85FirmwareFamilies() throws Exception {
		String configured = System.getenv("TI_Z80_ROMS");
		org.junit.Assume.assumeNotNull(configured);
		for (String version : List.of("30a", "40", "50", "60", "80", "90", "100")) {
			Path rom = Path.of(configured, "ti85", "ti85v" + version + ".bin");
			if (!java.nio.file.Files.isRegularFile(rom)) {
				continue;
			}
			try (var results = ProgramLoader.builder().source(rom.toFile())
				.language("z80:LE:16:default").loaders(TiCalculatorLoader.class).load()) {
				Program program = results.getPrimaryDomainObject(this);
				int tx = program.startTransaction("Discover TI-85 link services");
				try {
					var analyzer = new Ti85LinkServiceAnalyzer();
					assertFalse(analyzer.getDefaultEnablement(program));
					assertTrue(analyzer.canAnalyze(program));
					assertFalse(new Ti86LinkServiceAnalyzer().canAnalyze(program));
					var log = new MessageLog();
					assertTrue(log.toString(),
						analyzer.added(program, program.getMemory(), TaskMonitor.DUMMY, log));
					var factory = program.getAddressFactory();
					boolean hasVariableRequest = version.equals("90") || version.equals("100");
					var poll = factory.getAddress(hasVariableRequest ?
						"WIN1_ROM_05::6ae8" : "WIN1_ROM_05::6ba9");
					var symbols = program.getSymbolTable();
					assertEquals("LinkPollSilent", symbols.getPrimarySymbol(poll).getName());
					assertFalse(symbols.isExternalEntryPoint(poll));
					var gateway = symbols.getSymbols("LinkPollGateway").next().getAddress();
					assertEquals(FlowOverride.CALL_RETURN,
						program.getListing().getInstructionAt(gateway).getFlowOverride());
					assertEquals(RefType.COMPUTED_JUMP, program.getReferenceManager()
						.getReference(gateway, poll, Reference.MNEMONIC).getReferenceType());
					assertEquals(hasVariableRequest,
						symbols.getSymbols("LinkRequestVariableGateway").hasNext());
					var linkPort = factory.getAddressSpace("io").getAddress(7);
					assertEquals("LINK_PORT", symbols.getPrimarySymbol(linkPort).getName());
					assertTrue(new TiBankSwitchAnalyzer().added(program, new AddressSet(poll),
						TaskMonitor.DUMMY, log));
					assertEquals(RefType.READ, program.getReferenceManager()
						.getReference(poll.add(7), linkPort, 1).getReferenceType());
				}
				finally {
					program.endTransaction(tx, false);
					program.release(this);
				}
			}
		}
	}

	@Test
	public void discoversLinkRoutinesInConfiguredTi86Roms() throws Exception {
		String configured = System.getenv("TI_Z80_ROMS");
		org.junit.Assume.assumeNotNull(configured);
		for (int version = 12; version <= 16; version++) {
			Path rom = Path.of(configured, "ti86", "ti86v" + version + ".bin");
			if (!java.nio.file.Files.isRegularFile(rom)) {
				continue;
			}
			try (var results = ProgramLoader.builder().source(rom.toFile())
				.language("z80:LE:16:default").loaders(TiCalculatorLoader.class).load()) {
				Program program = results.getPrimaryDomainObject(this);
				int tx = program.startTransaction("Discover verified link routines");
				try {
					var analyzer = new Ti86LinkServiceAnalyzer();
					assertFalse(analyzer.getDefaultEnablement(program));
					assertTrue(analyzer.canAnalyze(program));
					var log = new MessageLog();
					assertTrue(log.toString(),
						analyzer.added(program, program.getMemory(), TaskMonitor.DUMMY, log));
					var factory = program.getAddressFactory();
					var linkPort = factory.getAddressSpace("io").getAddress(7);
					assertEquals("LINK_PORT", program.getSymbolTable().getPrimarySymbol(linkPort).getName());
					var poll = factory.getAddress(version == 12 ?
						"WIN1_ROM_09::484d" : "WIN1_ROM_09::4855");
					assertEquals("LinkPollSilent", program.getSymbolTable().getPrimarySymbol(poll).getName());
					assertFalse(program.getSymbolTable().isExternalEntryPoint(poll));
					var incoming = program.getReferenceManager().getReferencesTo(poll);
					assertTrue(incoming.hasNext());
					var gateway = incoming.next();
					assertEquals(factory.getDefaultAddressSpace(), gateway.getFromAddress().getAddressSpace());
					assertEquals(RefType.COMPUTED_JUMP, gateway.getReferenceType());
					var gatewayCall = program.getListing().getInstructionAt(gateway.getFromAddress());
					assertEquals(FlowOverride.CALL_RETURN, gatewayCall.getFlowOverride());
					assertNull(gatewayCall.getFallThrough());
					assertTrue(new TiBankSwitchAnalyzer().added(program, new AddressSet(poll),
						TaskMonitor.DUMMY, log));
					assertEquals(RefType.READ, program.getReferenceManager()
						.getReference(poll.add(11), linkPort, 1).getReferenceType());
				}
				finally {
					program.endTransaction(tx, false);
					program.release(this);
				}
			}
		}
	}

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
