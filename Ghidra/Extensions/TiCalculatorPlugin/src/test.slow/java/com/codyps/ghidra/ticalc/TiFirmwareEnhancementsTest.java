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

import java.math.BigInteger;
import java.nio.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.HexFormat;

import org.junit.Test;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.app.util.bin.ByteArrayProvider;
import ghidra.app.util.importer.ProgramLoader;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.*;
import ghidra.test.AbstractGhidraHeadedIntegrationTest;
import ghidra.util.task.TaskMonitor;

public class TiFirmwareEnhancementsTest extends AbstractGhidraHeadedIntegrationTest {
	private static final int OS = 0x212000;
	private static final int CE_APP = 0xd1a881;

	@Test
	public void resolvesAndTypesTwoAmsLayoutsAndDistinguishesAmbiguousFlow() throws Exception {
		for (int target : new int[] { 0x650, 0x670 }) {
			try (var loaded = ProgramLoader.builder().source(ams(target)).name("fixture.tib")
					.loaders(Ti68kLoader.class).load()) {
				var program = loaded.getPrimaryDomainObject(this);
				int tx = program.startTransaction("Analyze AMS fixture");
				try {
					var symbolTable = program.getSymbolTable();
					symbolTable.addExternalEntryPoint(address(program, OS + 0x1a0));
					var lineFPredecessor = address(program, OS + 0x1c0);
					assertTrue(new DisassembleCommand(lineFPredecessor,
						new AddressSet(lineFPredecessor, lineFPredecessor.add(1)), false)
							.applyTo(program, TaskMonitor.DUMMY));
					analyze(program);
					var destination = address(program, OS + target);
					var call = address(program, OS + 0x190);
					assertTrue(hasFlow(program, call, destination, RefType.COMPUTED_CALL));
					var function = program.getFunctionManager().getFunctionAt(destination);
					assertEquals("HeapAlloc", function.getName());
					assertEquals("size", function.getParameter(0).getName());
					assertEquals(4, function.getParameter(0).getStackOffset());
					assertEquals(2, function.getReturnType().getLength());
					assertFalse(hasFlow(program, address(program, OS + 0x1aa), destination,
						RefType.COMPUTED_CALL));
					assertTrue("Line-F unit " + program.getListing().getCodeUnitAt(address(program, OS + 0x1c2)) +
						", previous " + program.getListing().getInstructionAt(address(program, OS + 0x1c0)),
						hasFlow(program, address(program, OS + 0x1c2), destination, RefType.COMPUTED_CALL));
					assertNotNull(program.getListing().getInstructionAt(address(program, OS + 0x1c4)));
					var report = Files.createTempFile("ti-68k-analysis", ".tsv");
					try {
						TiFirmwareReport.write(program, report, TaskMonitor.DUMMY);
						String content = Files.readString(report);
						assertTrue(content.contains("ams_export\t090\t"));
						assertTrue(content.contains("vector\tos/01\t"));
						assertTrue(content.contains("slot=090"));
					}
					finally {
						Files.deleteIfExists(report);
					}
				}
				finally {
					program.endTransaction(tx, false);
					program.release(this);
				}
			}
		}
	}

	@Test
	public void linksNativeAmsApplicationAndAppliesRelocations() throws Exception {
		byte[] bytes = amsApplication("**TI89**", 2);
		try (var loaded = ProgramLoader.builder().source(bytes).name("app.89z")
				.loaders(TiNativeProgramLoader.class).load();
				var firmwareLoaded = ProgramLoader.builder().source(ams(0x670)).name("fixture.tib")
					.loaders(Ti68kLoader.class).load()) {
			var program = loaded.getPrimaryDomainObject(this);
			var firmware = firmwareLoaded.getPrimaryDomainObject(this);
			int tx = program.startTransaction("Link AMS application");
			try {
				long base = symbol(program, "APP_ENTRY").getOffset();
				var location = address(program, base + 2);
				assertEquals(base + 0x14, program.getMemory().getInt(location));
				assertTrue(program.getRelocationTable().hasRelocation(location));
				analyze(program);
				assertEquals(1, TiAmsProgramLinker.link(program, firmware, "/AMS", TaskMonitor.DUMMY));
				assertEquals(1, TiAmsProgramLinker.link(program, firmware, "/AMS", TaskMonitor.DUMMY));
				var refs = program.getReferenceManager().getReferencesFrom(address(program, base + 14));
				int matches = 0;
				for (var reference : refs) {
					if (reference instanceof ExternalReference ext) {
						matches++;
						assertEquals("/AMS", program.getExternalManager().getExternalLibraryPath(
							ext.getLibraryName()));
						assertEquals(OS + 0x670, ext.getExternalLocation().getAddress().getOffset());
						assertEquals("HeapAlloc", ext.getExternalLocation().getFunction().getName());
					}
				}
				assertEquals(1, matches);
			}
			finally {
				program.endTransaction(tx, false);
				program.release(this);
				firmware.release(this);
			}
		}
		assertLoadsNative(amsApplication("**TI92P*", 2), true);
		assertLoadsNative(amsApplication("**TI89**", 0x100), false);
		bytes[0x58] ^= 1;
		assertLoadsNative(bytes, false);
	}

	@Test
	public void acceptsUncompressedCeProgramFromConvbin() throws Exception {
		// convbin -j bin -k 8xp -n INDEP, with EF 7B 3E 2A C9 as input.
		assertLoadsNative(hex(
			"2a2a54493833462a1a0a00000000000000000000000000000000000000000000000000000000000000000000" +
			"00000000000000000018000d00070006494e444550000000000007000500ef7b3e2ac93104"), true);
	}

	@Test
	public void recoversCeIndirectModeAndMixedReturnInNativeProgram() throws Exception {
		// LD A,D1; LD MB,A; LD HL,D1A88D; JP.SIS (HL); padding.
		// Short-mode leaf caller uses CALL.LIL and must return to short mode.
		byte[] ce = ceApplication("3ed1ed6d218da8d140e90000" +
			"5bcd97a8d1213412c9005bc9");
		assertLoadsNative(ce, true);
		try (var loaded = ProgramLoader.builder().source(ce).name("mode.8xp")
				.loaders(TiNativeProgramLoader.class).load()) {
			var program = loaded.getPrimaryDomainObject(this);
			int tx = program.startTransaction("Analyze CE fixture");
			try {
				assertEquals(CE_APP, symbol(program, "APP_ENTRY").getOffset());
				analyze(program);
				var jump = address(program, CE_APP + 8);
				var target = address(program, CE_APP + 12);
				assertTrue(hasFlow(program, jump, target, RefType.COMPUTED_JUMP));
				var context = program.getProgramContext();
				var adl = program.getRegister("ADL");
				assertEquals(BigInteger.ZERO, context.getValue(adl, target, false));
				var continuation = address(program, CE_APP + 17);
				assertEquals(BigInteger.ZERO, context.getValue(adl, continuation, false));
				assertEquals(3, program.getListing().getInstructionAt(continuation).getLength());
				assertNotNull(program.getUsrPropertyManager().getStringPropertyMap(Ti84CeModeAnalyzer.RETURN_MODE)
					.getString(target));
			}
			finally {
				program.endTransaction(tx, false);
				program.release(this);
			}
		}
		ce[0x4a] ^= 1;
		addChecksum(ce, 0x37);
		assertLoadsNative(ce, false);
	}

	@Test
	public void followsComputedCeCallToShortModeAndRestoresAdl() throws Exception {
		// LD A,D1; LD MB,A; CALL.SIS A88E; ADL LD HL,123456; RET.
		// The callee runs LD A,1 then RET.L and gets no direct SLEIGH flow edge.
		byte[] ce = ceApplication("3ed1ed6d40cd8ea821563412c93e015bc9");
		try (var loaded = ProgramLoader.builder().source(ce).name("call.8xp")
				.loaders(TiNativeProgramLoader.class).load()) {
			var program = loaded.getPrimaryDomainObject(this);
			int tx = program.startTransaction("Analyze CE MB call");
			try {
				analyze(program);
				var call = address(program, CE_APP + 4);
				var helper = address(program, CE_APP + 13);
				assertTrue(hasFlow(program, call, helper, RefType.COMPUTED_CALL));
				assertEquals(BigInteger.ZERO, program.getProgramContext()
					.getValue(program.getRegister("ADL"), helper, false));
				assertEquals(4, program.getListing().getInstructionAt(address(program, CE_APP + 8))
					.getLength());
				assertNotNull(program.getUsrPropertyManager().getStringPropertyMap(Ti84CeModeAnalyzer.RETURN_MODE)
					.getString(call));
			}
			finally {
				program.endTransaction(tx, false);
				program.release(this);
			}
		}
	}

	@Test
	public void resolvesZ80CallOutsideLinkServicePage() throws Exception {
		byte[] flash = new byte[0x100000];
		var bytes = ByteBuffer.wrap(flash);
		bytes.put(0x28, hex("c30001"));
		bytes.put(0x100, hex("e5e5e5f5c5d5e5210f0039562b5e1313732372db064f"));
		bytes.put(0x12f, hex("cbb23e7b1809cbba3e7f"));
		bytes.put(0x200, hex("ef0040c9"));
		bytes.put(0x3b * 0x4000, hex("004125"));
		bytes.put(0x25 * 0x4000 + 0x100, (byte) 0xc9);
		try (var loaded = ProgramLoader.builder().source(flash).name("ti84p-fixture.bin")
				.loaders(TiCalculatorLoader.class).addLoaderArg("-model", "TI-84 Plus").language("z80:LE:16:default").load()) {
			var program = loaded.getPrimaryDomainObject(this);
			int tx = program.startTransaction("Analyze Z80 fixture");
			try {
				var origin = address(program, 0x200);
				new DisassembleCommand(origin, new AddressSet(origin), false)
					.applyTo(program, TaskMonitor.DUMMY);
				var log = new ghidra.app.util.importer.MessageLog();
				assertTrue(new TiPlusBankCallAnalyzer().added(program, new AddressSet(origin),
					TaskMonitor.DUMMY, log));
				var target = program.getMemory().getBlock("WIN1_ROM_25").getStart().add(0x100);
				assertTrue(hasFlow(program, origin, target, RefType.COMPUTED_CALL));
				assertEquals(origin.add(3), program.getListing().getInstructionAt(origin).getFallThrough());
				assertEquals(2, program.getListing().getDataAt(origin.add(1)).getLength());
			}
			finally {
				program.endTransaction(tx, false);
				program.release(this);
			}
		}
	}

	private static byte[] ams(int target) {
		byte[] image = new byte[0x900];
		var bytes = ByteBuffer.wrap(image);
		bytes.putShort(0, (short) 0x800f).putInt(2, image.length - 6)
			.putShort(6, (short) 0x8011).put(8, (byte) 3)
			.putInt(0x88, 0x4c00).putInt(0x8c, OS + 0x188)
			.putInt(0x88 + 0x2c, OS + 0x700)
			.putInt(0x88 + 0xc8, OS + 0x200).putInt(0x1fc, 0xa0);
		bytes.put(0x188, hex("207800c8226802404e914e75"));
		bytes.put(0x1a0, hex("6604207800c8226802404e914e75"));
		bytes.put(0x1c0, hex("4e71f8904e75"));
		bytes.putInt(0x200 + 4 * 0x90, OS + target);
		bytes.putShort(target, (short) 0x4e75);
		bytes.putShort(0x700, (short) 0x4e73);
		var lookup = hex("02400fff0c4008006d0000460c400ff06c0000265488024007ff4e6923084e61207c");
		bytes.put(0x728, lookup).putInt(0x728 + lookup.length, OS + 0x200);
		return image;
	}

	private static byte[] amsApplication(String magic, int relocationSite) {
		byte[] code = hex("4eb900000000207800c8226802404e914e754e714e75");
		byte[] image = new byte[0x58 + code.length + 9];
		var le = ByteBuffer.wrap(image).order(ByteOrder.LITTLE_ENDIAN);
		le.put(0, magic.getBytes(StandardCharsets.US_ASCII));
		le.putShort(8, (short) 1).putShort(0x3a, (short) 1).putInt(0x3c, 0x52)
			.put(0x48, (byte) 0x21).putInt(0x4c, image.length).putShort(0x50, (short) 0x5aa5);
		var be = ByteBuffer.wrap(image);
		be.putShort(0x56, (short) (code.length + 7)).put(0x58, code)
			.putShort(0x58 + code.length + 2, (short) 0x14)
			.putShort(0x58 + code.length + 4, (short) relocationSite)
			.put(image.length - 3, (byte) 0xf3);
		addChecksum(image, 0x56);
		return image;
	}

	private static byte[] ceApplication(String assembly) {
		byte[] code = hex(assembly);
		byte[] image = new byte[0x4e + code.length];
		var le = ByteBuffer.wrap(image).order(ByteOrder.LITTLE_ENDIAN);
		le.put(0, hex("2a2a54493833462a1a0a00")).putShort(0x35, (short) (image.length - 0x39))
			.putShort(0x37, (short) 13).putShort(0x39, (short) (image.length - 0x4a))
			.put(0x3b, (byte) 6).putShort(0x46, (short) (image.length - 0x4a))
			.putShort(0x48, (short) (image.length - 0x4c)).putShort(0x4a, (short) 0x7bef)
			.put(0x4c, code);
		addChecksum(image, 0x37);
		return image;
	}

	private static void addChecksum(byte[] data, int start) {
		int sum = 0;
		for (int offset = start; offset < data.length - 2; offset++) {
			sum += Byte.toUnsignedInt(data[offset]);
		}
		ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN)
			.putShort(data.length - 2, (short) sum);
	}

	private static boolean hasFlow(Program program, Address from, Address to, RefType type) {
		for (var ref : program.getReferenceManager().getReferencesFrom(from)) {
			if (ref.getToAddress().equals(to) && ref.getReferenceType() == type) {
				return true;
			}
		}
		return false;
	}

	private static void analyze(Program program) {
		var manager = AutoAnalysisManager.getAnalysisManager(program);
		manager.initializeOptions();
		manager.reAnalyzeAll(null);
		manager.startAnalysis(TaskMonitor.DUMMY);
	}

	private static byte[] hex(String assembly) {
		return HexFormat.of().parseHex(assembly);
	}

	private static Address address(Program p, long address) {
		return p.getAddressFactory().getDefaultAddressSpace().getAddress(address);
	}

	private static Address symbol(Program p, String name) {
		return p.getSymbolTable().getSymbols(name).next().getAddress();
	}

	private static void assertLoadsNative(byte[] contents, boolean accepted) throws Exception {
		try (var provider = new ByteArrayProvider(contents)) {
			assertEquals(accepted, !new TiNativeProgramLoader().findSupportedLoadSpecs(provider).isEmpty());
		}
	}
}
