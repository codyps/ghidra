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

import java.nio.ByteBuffer;
import java.nio.file.*;
import java.util.*;
import org.junit.*;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.util.bin.ByteArrayProvider;
import ghidra.app.util.importer.ProgramLoader;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.test.AbstractGhidraHeadedIntegrationTest;
import ghidra.util.task.TaskMonitor;

public class Ti68kLoaderTest extends AbstractGhidraHeadedIntegrationTest {
	@Test
	public void ignoresUnrelatedRawAndTruncatedUpdate() throws Exception {
		byte[] input = new byte[0x200000];
		var loader = new Ti68kLoader();
		try (var provider = new ByteArrayProvider(input)) {
			assertTrue(loader.findSupportedLoadSpecs(provider).isEmpty());
			input[0] = (byte) 0x80;
			input[1] = 0x0f;
			Arrays.fill(input, 2, 6, (byte) 0xff);
			assertTrue(loader.findSupportedLoadSpecs(provider).isEmpty());
		}
	}

	@Test
	public void discoversUpdateAfterLicenseAndValidatesBounds() throws Exception {
		// A three-byte license record, followed by TI-89 Titanium basecode.
		byte[] input = new byte[81 + 78 + 0x200];
		var b = ByteBuffer.wrap(input);
		byte[] magic = HexFormat.of().parseHex("2a2a5449464c2a2a");
		b.put(0, magic).put(49, (byte) 0x3e).put(74, (byte) 3);
		b.put(81, magic).put(81 + 48, (byte) 0x98).put(81 + 49, (byte) 0x23)
			.put(81 + 75, (byte) 2);
		int os = 81 + 78;
		b.putShort(os, (short) 0x800f).putInt(os + 2, 0x1fa)
			.putShort(os + 6, (short) 0x8011).put(os + 8, (byte) 9)
			.putInt(os + 0x88, 0x4c00).putInt(os + 0x8c, 0x812188);
		try (var provider = new ByteArrayProvider(input)) {
			var loader = new Ti68kLoader();
			assertEquals(0x812000, loader.findSupportedLoadSpecs(provider).iterator().next()
				.getDesiredImageBase());
			b.putInt(os + 2, 0x200);
			assertTrue(loader.findSupportedLoadSpecs(provider).isEmpty());
		}
	}

	@Test
	public void skipsUnresolvedLinkTargetsAndPartialUsbDescriptors() throws Exception {
		byte[] update = new byte[0x600];
		var b = ByteBuffer.wrap(update);
		int start = 0x812000;
		b.putShort(0, (short) 0x800f).putInt(2, update.length - 6)
			.putShort(6, (short) 0x8011).put(8, (byte) 9)
			.putInt(0x88, 0x4c00).putInt(0x8c, start + 0x180)
			.putInt(0x88 + 0x70, 0x800100) // Boot address absent from the update.
			.putInt(0x88 + 0xc8, start + 0x200).putInt(0x1fc, 0x5c);
		b.putInt(0x200 + 4 * 0x56, start + 0x400).putInt(0x200 + 4 * 0x57, start + 0x400)
			.putInt(0x200 + 4 * 0x58, start + 0x420).putInt(0x200 + 4 * 0x5a, start + 0x401);
		b.put(0x500, HexFormat.of().parseHex("1201000200000040510404e0000301020001"));
		try (var results = ProgramLoader.builder().source(update).name("synthetic.tib")
				.loaders(Ti68kLoader.class).load()) {
			var program = results.getPrimaryDomainObject(this);
			try {
				assertEquals(0x60000f, symbol(program, "DBUS_DATA").getOffset());
				assertEquals(start + 0x420, symbol(program, "LIO_Receive").getOffset());
				for (String name : List.of("DBUS_IRQ4", "USB_DEVICE_DESCRIPTOR", "LIO_Send",
					"LIO_Get", "LIO_SendData")) {
					assertFalse(name, program.getSymbolTable().getSymbols(name).hasNext());
				}
			}
			finally {
				program.release(this);
			}
		}
	}

	private static Address symbol(Program program, String name) {
		var matches = program.getSymbolTable().getSymbols(name);
		assertTrue(name, matches.hasNext());
		return matches.next().getAddress();
	}

	private static List<Instruction> disassemble(Program program, Address start, int length) {
		var range = new AddressSet(start, start.add(length - 1));
		assertTrue(start.toString(), new DisassembleCommand(start, range, true)
			.applyTo(program, TaskMonitor.DUMMY));
		var result = new ArrayList<Instruction>();
		program.getListing().getInstructions(range, true).forEach(result::add);
		return result;
	}

	private static boolean usesImmediate(List<Instruction> code, long immediate) {
		return code.stream().map(i -> i.getScalar(0))
			.anyMatch(s -> s != null && s.getUnsignedValue() == immediate);
	}

	// Representative ROM addresses independently traced from command 0x6d to
	// the block which emits ACK and DATA followed by a 3840-byte screen.
	private static final Map<String, List<Integer>> SCREEN = Map.of(
		"ti92v111.rom", List.of(0x2f9c3c, 0x2f9ce8),
		"ti92pv209.rom", List.of(0x446a92, 0x446b78),
		"ti89v209.rom", List.of(0x246eea, 0x246fd0),
		"voyage200v310.rom", List.of(0x2caef2, 0x2cafbc),
		"ti89tv300.rom", List.of(0x848d86, 0x848e50),
		"ti89tv310.rom", List.of(0x8d2258, 0x8d2322),
		"ti89t-os301-usbsnoop.tib", List.of(0x848d92, 0x848e5c));

	// Device descriptor selection, virtual header decoding, and negotiated buffer limit.
	private static final Map<String, List<Integer>> USB = Map.of(
		"ti89tv300.rom", List.of(0x9488b2, 0x94b96e, 0x94bfa8),
		"ti89t-os301-usbsnoop.tib", List.of(0x94909a, 0x94c132, 0x94c76c),
		"ti89tv310.rom", List.of(0x941ee6, 0x865876, 0x865eb0));

	private static void checkLink(Program program, String model, String file) {
		var space = program.getAddressFactory().getDefaultAddressSpace();
		var ports = program.getMemory().getBlock("DBUS");
		assertTrue(ports.isVolatile() && ports.isWrite() && !ports.isExecute());
		var irq = symbol(program, "DBUS_IRQ4");
		var irqCode = disassemble(program, irq, 96);
		assertTrue(file, usesImmediate(irqCode, symbol(program, "DBUS_CONTROL").getOffset()));
		assertTrue(file, usesImmediate(irqCode, symbol(program, "DBUS_DATA").getOffset()));
		boolean flash = !model.equals("TI-92");
		assertEquals(flash, program.getSymbolTable().getSymbols("OSLinkCmd").hasNext());
		assertEquals(flash, program.getSymbolTable().getSymbols("LIO_SendData").hasNext());
		if (!flash) {
			var compare = symbol(program, "DBUS_SCREEN_COMPARE");
			var reply = symbol(program, "DBUS_SCREEN_REPLY");
			assertTrue(file, disassemble(program, compare, 12).stream()
				.flatMap(i -> Arrays.stream(i.getFlows())).anyMatch(reply::equals));
		}
		boolean titanium = model.equals("TI-89 Titanium");
		assertEquals(titanium, program.getSymbolTable().getSymbols("USB_DEVICE_DESCRIPTOR").hasNext());
		if (titanium) {
			var device = symbol(program, "USB_DEVICE_DESCRIPTOR");
			assertEquals(device.add(18), symbol(program, "USB_CONFIGURATION_DESCRIPTOR"));
			assertEquals(7, program.getListing().getDataAt(symbol(program, "USB_BULK_IN_DESCRIPTOR"))
				.getLength());
		}
		if (USB.containsKey(file)) {
			var addresses = USB.get(file);
			var select = disassemble(program, space.getAddress(addresses.get(0)), 16);
			assertTrue(file, usesImmediate(select, symbol(program, "USB_DEVICE_DESCRIPTOR").getOffset()));
			assertTrue(file, usesImmediate(select, 18));
			var header = disassemble(program, space.getAddress(addresses.get(1)), 28);
			assertTrue(file, usesImmediate(header, 0xbb00));
			assertTrue(file, usesImmediate(header, 0xee00));
			var limit = disassemble(program, space.getAddress(addresses.get(2)), 8);
			assertTrue(file, usesImmediate(limit, 1023));
		}
		if (SCREEN.containsKey(file)) {
			var addresses = SCREEN.get(file);
			var compare = space.getAddress(addresses.get(0));
			var handler = space.getAddress(addresses.get(1));
			var dispatch = disassemble(program, compare, 16);
			assertEquals(0x6d, dispatch.get(0).getScalar(0).getUnsignedValue());
			assertTrue(file, dispatch.stream().flatMap(i -> Arrays.stream(i.getFlows()))
				.anyMatch(handler::equals));
			var code = disassemble(program, handler, 96);
			for (int value : List.of(0x56, 0xf00, 0x15)) assertTrue(file, usesImmediate(code, value));
			if (flash) assertTrue(file, code.stream().flatMap(i -> Arrays.stream(i.getFlows()))
				.anyMatch(symbol(program, "LIO_SendData")::equals));
		}
	}

	@Test
	public void importLocalCorpus() throws Exception {
		String dir = System.getenv("TI_68K_FIRMWARE");
		Assume.assumeNotNull(dir);
		try (var files = Files.list(Path.of(dir))) {
			var inputs = files.filter(Files::isRegularFile).sorted().toList();
			assertFalse(inputs.isEmpty());
			for (var input : inputs) {
				try (var results = ProgramLoader.builder().source(input.toFile())
						.loaders(Ti68kLoader.class).load()) {
					Program program = results.getPrimaryDomainObject(this);
					int tx = program.startTransaction("Verify entry");
					try {
						var entry = symbol(program, program.getMemory().getBlock("ROM") == null ?
							"OS_ENTRY" : "RESET_ENTRY");
						var block = program.getMemory().getBlock(entry);
						assertTrue(block.isInitialized() && block.isExecute());
						var vector = block.getStart().add(block.getName().equals("ROM") ? 4 : 0x8c);
						assertEquals(entry.getOffset(), program.getMemory().getInt(vector));
						assertTrue(new DisassembleCommand(entry, new AddressSet(entry, entry.add(31)),
							false).applyTo(program, TaskMonitor.DUMMY));
						var first = program.getListing().getInstructionAt(entry);
						assertNotNull(input.toString(), first);
						var tables = program.getSymbolTable().getSymbols("AMS_ROM_CALL_TABLE");
						int count = tables.hasNext() ? program.getListing().getDataAt(
							tables.next().getAddress()).getNumComponents() : 0;
						String model = program.getOptions(Program.PROGRAM_INFO)
							.getString(TiCalculatorLoader.MODEL_PROPERTY, "");
						assertEquals(input.toString(), !model.equals("TI-92"), count > 0);
						checkLink(program, model, input.getFileName().toString());
						System.out.printf("TI68K\t%s\t%s\t%s\t%s\t%s\t%d%n", input.getFileName(),
							model,
							block.getStart(), entry, first, count);
					}
					finally {
						program.endTransaction(tx, false);
						program.release(this);
					}
				}
			}
		}
	}
}
