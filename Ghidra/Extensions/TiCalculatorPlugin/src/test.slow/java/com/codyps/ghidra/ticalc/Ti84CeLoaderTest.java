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

import java.io.File;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.HexFormat;

import org.junit.Assume;
import org.junit.Test;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.util.bin.ByteArrayProvider;
import ghidra.app.util.importer.ProgramLoader;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.util.DefaultLanguageService;
import ghidra.test.AbstractGhidraHeadedIntegrationTest;
import ghidra.util.task.TaskMonitor;

public class Ti84CeLoaderTest extends AbstractGhidraHeadedIntegrationTest {
	/** Optional regression for the published 5.8.5.0074 CE update. */
	@Test
	public void importsRealCeOsAndDecodesUsbRecords() throws Exception {
		String path = System.getenv("TI84CE_OS_585");
		Assume.assumeNotNull(path);
		try (var results = ProgramLoader.builder().source(new File(path))
				.loaders(Ti84CeLoader.class).language(Ti84CeLoader.LANGUAGE).load()) {
			Program program = results.getPrimaryDomainObject(this);
			int tx = program.startTransaction("Trace CE USB");
			try {
				assertEquals("20b4a565db0d0c9531f54a574248c5e3bf3b6aa9a015daf38ee4a4986c3a1457",
					program.getExecutableSHA256());
				var memory = program.getMemory();
				var flash = memory.getBlock("FLASH");
				assertEquals(0x20100, flash.getStart().getOffset());
				assertEquals(0x9d7d2, flash.getSize());
				var space = flash.getStart().getAddressSpace();
				assertNull(memory.getBlock(space.getAddress(0)));
				// Each ADL getter loads HL with the descriptor address, then returns.
				int[] descriptors = { 0xbcb6c, 0xbcb9e, 0xbcc30, 0xbcc72, 0xbccb5, 0xbccf8 };
				String[] prefixes = { "1201000200000040510408e0200201020003",
					"1201000200000040510410e0200201020001", "09022200010100a0fa",
					"0902230001010080fa", "09022300010200c000", "090223000103008032" };
				for (int i = 0; i < descriptors.length; i++) {
					var address = space.getAddress(descriptors[i]);
					var load = disassemble(program, descriptors[i] - 9, 4);
					assertEquals("LD", load.getMnemonicString());
					assertEquals(descriptors[i], load.getScalar(1).getUnsignedValue());
					var expected = HexFormat.of().parseHex(prefixes[i]);
					byte[] actual = new byte[expected.length];
					assertEquals(actual.length, memory.getBytes(address, actual));
					assertArrayEquals(expected, actual);
				}
				for (int base : new int[] { 0xbcc72, 0xbccb5, 0xbccf8 }) {
					byte[] subordinate = new byte[26];
					memory.getBytes(space.getAddress(base + 9), subordinate);
					assertArrayEquals(HexFormat.of().parseHex(
						"0904000002ff0100000705810240000007050202400000030903"), subordinate);
				}
				int[][] usbCalls = { {0x2b080, 0xbcb54}, {0x2b25c, 0xbcb86},
					{0x2b100, 0xbcc5a}, {0x2b152, 0xbcc9d}, {0x2b1a4, 0xbcce0},
					{0x2b2ab, 0xbcc18} };
				for (var call : usbCalls) {
					assertEquals(call[1], disassemble(program, call[0], 4).getFlows()[0].getOffset());
				}
				var jump = disassemble(program, 0x21708, 4);
				assertEquals(0x4aca8, jump.getFlows()[0].getOffset());
				// Virtual header builders pass payload length and opcode to boot helper 03F0.
				int[][] records = { {0x6a930, 10, 1}, {0x6a4ea, 4, 0x12},
					{0x6a450, 1, 0xaa00}, {0x6a377, 4, 0xbb00} };
				for (var record : records) {
					assertEquals(record[1], disassemble(program, record[0], 4).getScalar(1).getUnsignedValue());
					assertEquals(record[2], disassemble(program, record[0] + 0x23, 4).getScalar(1).getUnsignedValue());
					assertEquals(0x3f0, disassemble(program, record[0] + 0x28, 4).getFlows()[0].getOffset());
				}
			}
			finally {
				program.endTransaction(tx, false);
				program.release(this);
			}
		}
	}

	private Instruction disassemble(Program program, int pc, int size) {
		var address = program.getAddressFactory().getDefaultAddressSpace().getAddress(pc);
		var scope = new AddressSet(address, address.add(size - 1));
		assertTrue(new DisassembleCommand(address, scope, false).applyTo(program, TaskMonitor.DUMMY));
		return program.getListing().getInstructionAt(address);
	}

	@Test
	public void rejectsTruncatedProgramField() throws Exception {
		byte[] update = new byte[0x14e + 12];
		var fields = ByteBuffer.wrap(update);
		fields.put(HexFormat.of().parseHex("2a2a5449464c2a2a"));
		fields.put(0x30, (byte) 0x73).put(0x31, (byte) 0x23).put(0x49, (byte) 0x13);
		fields.order(ByteOrder.LITTLE_ENDIAN).putInt(0x4a, update.length - 0x4e);
		fields.order(ByteOrder.BIG_ENDIAN).putShort(0x4e, (short) 0x800f).putInt(0x50, 263);
		fields.putShort(0x148, (short) 0x807f).putInt(0x14a, 13);
		fields.put(0x152, (byte) 0xc3).put(0x156, (byte) 0xc3);
		try (var provider = new ByteArrayProvider(update)) {
			assertTrue(new Ti84CeLoader().findSupportedLoadSpecs(provider).isEmpty());
		}
	}

	@Test
	public void ignoresClassicPlusImageSize() throws Exception {
		try (var classic = new ByteArrayProvider(new byte[0x100000])) {
			assertTrue(new Ti84CeLoader().findSupportedLoadSpecs(classic).isEmpty());
		}
	}

	@Test
	public void followsLongJumpIntoAdlMode() throws Exception {
		Assume.assumeTrue("Install the optional eZ80 language to run this test",
			DefaultLanguageService.getLanguageService().getLanguageDescriptions(false).stream()
				.anyMatch(d -> d.getLanguageID().getIdAsString().equals(Ti84CeLoader.LANGUAGE)));
		byte[] image = new byte[Ti84CeLoader.FLASH_SIZE];
		// LD HL,1234h in reset mode, then JP.LIL 012345h.
		var resetCode = HexFormat.of().parseHex("2134125bc3452301");
		System.arraycopy(resetCode, 0, image, 0, resetCode.length);
		// LD HL,D40000h in ADL mode, then RET.
		var longCode = HexFormat.of().parseHex("210000d4c9");
		System.arraycopy(longCode, 0, image, 0x12345, longCode.length);
		try (var results = ProgramLoader.builder().source(image).name("synthetic-ce.rom")
				.loaders(Ti84CeLoader.class).language(Ti84CeLoader.LANGUAGE).load()) {
			Program program = results.getPrimaryDomainObject(this);
			int tx = program.startTransaction("Decode CE reset");
			try {
				var mem = program.getMemory();
				var reset = mem.getBlock("FLASH").getStart();
				assertEquals(0, reset.getOffset());
				assertEquals(image.length, mem.getBlock("FLASH").getSize());
				assertEquals(0xd00000, mem.getBlock("RAM").getStart().getOffset());
				assertEquals(0xd657ff, mem.getBlock("VRAM").getEnd().getOffset());
				assertFalse(mem.getBlock("RAM").isInitialized());
				assertFalse(new TiBankSwitchAnalyzer().canAnalyze(program));
				assertTrue(program.getSymbolTable().isExternalEntryPoint(reset));
				assertTrue(new DisassembleCommand(reset, null, true).applyTo(program, TaskMonitor.DUMMY));
				var listing = program.getListing();
				assertEquals(3, listing.getInstructionAt(reset).getLength());
				var jump = listing.getInstructionAt(reset.add(3));
				assertEquals(5, jump.getLength());
				assertArrayEquals(new Object[] { reset.add(0x12345) }, jump.getFlows());
				var load = listing.getInstructionAt(reset.add(0x12345));
				assertEquals(4, load.getLength());
				assertEquals(0xd40000, load.getScalar(1).getUnsignedValue());
			}
			finally {
				program.endTransaction(tx, false);
				program.release(this);
			}
		}
	}
}
