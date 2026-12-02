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
import java.nio.charset.StandardCharsets;
import java.util.*;

import ghidra.app.util.MemoryBlockUtils;
import ghidra.app.util.bin.*;
import ghidra.app.util.opinion.*;
import ghidra.program.model.data.ArrayDataType;
import ghidra.program.model.data.ByteDataType;
import ghidra.program.model.data.DWordDataType;
import ghidra.program.model.data.PointerDataType;
import ghidra.program.model.lang.LanguageCompilerSpecPair;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** Raw ROM dumps and AMS basecode upgrades for the Motorola TI calculators. */
public class Ti68kLoader extends AbstractProgramWrapperLoader {
	static final String LANGUAGE = "68000:BE:32:MC68020";
	private static final byte[] TIFL = "**TIFL**".getBytes(StandardCharsets.US_ASCII);
	private static final int SPP = 0x12000;
	private static final int OS_VECTORS = 0x88;

	private enum Model {
		TI92("TI-92", 0, 0, 0), TI92P("TI-92 Plus", 1, 0x400000, 0x200000),
		TI89("TI-89", 3, 0x200000, 0x200000), V200("Voyage 200", 8, 0x200000, 0x400000),
		TI89T("TI-89 Titanium", 9, 0x800000, 0x400000);

		final String title;
		final int id, base, capacity;
		Model(String title, int id, int base, int capacity) {
			this.title = title;
			this.id = id;
			this.base = base;
			this.capacity = capacity;
		}
		static Model identify(long id, long base) {
			for (var model : values()) {
				if (model.id == id && model.base == base) return model;
			}
			return null;
		}
	}

	private record Image(Model model, long start, long offset, long size, int vectors) {}

	@Override
	public String getName() { return "TI 68k Calculator Firmware"; }

	@Override
	public LoaderTier getTier() { return LoaderTier.SPECIALIZED_TARGET_LOADER; }

	private static Image inspect(ByteProvider file) throws IOException {
		long length = file.length();
		if (length < 0x110 || length > 0x800000) return null;
		var r = new BinaryReader(file, false);
		long off = 0, available = length;
		int device = -1;
		while (available >= 78 && Arrays.equals(file.readBytes(off, 8), TIFL)) {
			long n = Integer.toUnsignedLong(Integer.reverseBytes(r.readInt(off + 74)));
			if (n == 0 || n > available - 78) return null;
			int type = r.readUnsignedByte(off + 49);
			if (type == 0x23) {
				device = r.readUnsignedByte(off + 48);
				if (n != available - 78) return null;
				off += 78;
				available = n;
				break;
			}
			if (type != 0x3e) return null;
			off += 78 + n;
			available -= 78 + n;
		}
		if (available < 0x110) return null;
		if (r.readUnsignedShort(off) == 0x800f) {
			long size = 6 + r.readUnsignedInt(off + 2);
			long pc = r.readUnsignedInt(off + OS_VECTORS + 4);
			long base = pc & 0xfff00000L;
			var model = Model.identify(r.readUnsignedByte(off + 8), base);
			if (model == null || r.readUnsignedShort(off + 6) != 0x8011 ||
				(device != -1 && device != (model == Model.TI89 || model == Model.TI89T ? 0x98 : 0x88)) ||
				size > available || size > model.capacity - SPP || size < 0x188 ||
				!validVectors(r, off + OS_VECTORS, base + SPP, size)) return null;
			return new Image(model, base + SPP, off, size, OS_VECTORS);
		}
		if (off != 0 || (length != 0x100000 && length != 0x200000 && length != 0x400000)) return null;
		long pc = r.readUnsignedInt(4);
		long base = pc & 0xfff00000L;
		if (!validVectors(r, 0, base, length)) return null;
		if ((r.readUnsignedByte(0x65) & 15) != 0) {
			if ((base == 0x200000 || base == 0x400000) && length <= 0x200000 &&
				pc == base + 0x100 && (r.readUnsignedInt(8) & 0xfff00000L) == base) {
				return new Image(Model.TI92, base, 0, length, 0);
			}
			return null;
		}
		long hw = r.readUnsignedInt(0x104) - base;
		if (hw < 0x108 || hw + 6 > length) return null;
		int fields = r.readUnsignedShort(hw);
		if (fields < 4 || hw + 2 + fields > length) return null;
		var model = Model.identify(r.readUnsignedInt(hw + 2), base);
		return model != null && model.capacity == length ? new Image(model, base, 0, length, 0) : null;
	}

	private static boolean validVectors(BinaryReader r, long off, long start, long size) throws IOException {
		long sp = r.readUnsignedInt(off), pc = r.readUnsignedInt(off + 4);
		return sp > 0 && sp <= 0x40000 && (sp & 1) == 0 &&
			pc >= start && pc < start + size && (pc & 1) == 0;
	}

	// Indices in the published AMS ROM-call ABI, shared by the four flash models.
	private static final Map<Integer, String> LINK_CALLS = Map.ofEntries(
		Map.entry(0x56, "LIO_Send"), Map.entry(0x57, "LIO_Get"), Map.entry(0x58, "LIO_Receive"),
		Map.entry(0x59, "LIO_GetMultiple"), Map.entry(0x5a, "LIO_SendData"),
		Map.entry(0x5b, "LIO_RecvData"), Map.entry(0x24a, "OSCheckSilentLink"),
		Map.entry(0x24b, "OSLinkCmd"), Map.entry(0x24c, "OSLinkReset"),
		Map.entry(0x24d, "OSLinkOpen"), Map.entry(0x24e, "OSLinkClose"),
		Map.entry(0x24f, "OSReadLinkBlock"), Map.entry(0x250, "OSWriteLinkBlock"),
		Map.entry(0x251, "OSLinkTxQueueInquire"), Map.entry(0x252, "OSLinkTxQueueActive"),
		Map.entry(0x5e3, "OSCheckLinkOpen"));

	private static void markDbus(Program program, Image image, BinaryReader reader) throws Exception {
		var space = program.getAddressFactory().getDefaultAddressSpace();
		var control = space.getAddress(0x60000c);
		var ports = program.getMemory().createUninitializedBlock("DBUS", control, 4, false);
		ports.setPermissions(true, true, false);
		ports.setVolatile(true);
		String[] names = { "DBUS_CONTROL", "DBUS_STATUS", "DBUS_LINES", "DBUS_DATA" };
		var listing = program.getListing();
		var symbols = program.getSymbolTable();
		for (int i = 0; i < names.length; i++) {
			listing.createData(control.add(i), ByteDataType.dataType);
			symbols.createLabel(control.add(i), names[i], SourceType.IMPORTED);
		}
		long vectors = image.model == Model.TI92 ? image.start : image.model.base + SPP + OS_VECTORS;
		long slot = vectors + 0x70;
		if (slot < image.start || slot + 4 > image.start + image.size) return;
		long target = reader.readUnsignedInt(image.offset + slot - image.start);
		if ((target & 1) != 0 || target < image.start || target + 2 > image.start + image.size) return;
		listing.createData(space.getAddress(slot), PointerDataType.dataType);
		symbols.createLabel(space.getAddress(target), "DBUS_IRQ4", SourceType.IMPORTED);
		symbols.addExternalEntryPoint(space.getAddress(target));
	}

	// The original TI-92 has no AMS ROM calls. Verify the 6D compare/BEQ
	// and both calls to the same header writer before naming its screen case.
	private static void markTi92Screen(Program program, Image image, TaskMonitor monitor)
			throws Exception {
		var memory = program.getMemory();
		var rom = memory.getBlock("ROM");
		var compare = memory.findBytes(rom.getStart(), rom.getEnd(),
			HexFormat.of().parseHex("0c40006d6e1c6700"), null, true, monitor);
		monitor.checkCancelled();
		if (compare == null || (compare.getOffset() & 1) != 0 ||
			compare.getOffset() + 10 > image.start + image.size) return;
		long offset = compare.getOffset() + 8 + memory.getShort(compare.add(8));
		if ((offset & 1) != 0 || offset < image.start || offset + 38 > image.start + image.size) return;
		var handler = compare.getAddressSpace().getAddress(offset);
		if (memory.getInt(handler.add(4)) != 0x3f3c0056 ||
			memory.getInt(handler.add(20)) != 0x3d7c0f00 ||
			memory.getInt(handler.add(30)) != 0x3f3c0015 ||
			memory.getShort(handler.add(8)) != 0x4eba ||
			memory.getShort(handler.add(34)) != 0x4eba ||
			10 + memory.getShort(handler.add(10)) != 36 + memory.getShort(handler.add(36))) return;
		var symbols = program.getSymbolTable();
		symbols.createLabel(compare, "DBUS_SCREEN_COMPARE", SourceType.IMPORTED);
		symbols.createLabel(handler, "DBUS_SCREEN_REPLY", SourceType.IMPORTED);
	}

	// The tested Titanium OS releases place a full-speed device descriptor
	// immediately before this particular 35-byte configuration. Ignore bcdDevice.
	private static void markTitaniumUsb(Program program, Image image, TaskMonitor monitor)
			throws Exception {
		var signature = HexFormat.of().parseHex("1201000200000040510404e0000001020001" +
			"09022300010100e0000904000002ff0100000705810240000007050202400000030903");
		byte[] mask = new byte[signature.length];
		Arrays.fill(mask, (byte) 0xff);
		mask[12] = mask[13] = 0;
		var space = program.getAddressFactory().getDefaultAddressSpace();
		var address = program.getMemory().findBytes(space.getAddress(image.start),
			space.getAddress(image.start + image.size - 1), signature, mask, true, monitor);
		monitor.checkCancelled();
		if (address == null) return;
		String[] names = { "USB_DEVICE_DESCRIPTOR", "USB_CONFIGURATION_DESCRIPTOR",
			"USB_INTERFACE_DESCRIPTOR", "USB_BULK_IN_DESCRIPTOR", "USB_BULK_OUT_DESCRIPTOR",
			"USB_OTG_DESCRIPTOR" };
		for (String name : names) {
			int size = Byte.toUnsignedInt(program.getMemory().getByte(address));
			program.getListing().createData(address, new ArrayDataType(ByteDataType.dataType, size, 1));
			program.getSymbolTable().createLabel(address, name, SourceType.IMPORTED);
			address = address.add(size);
		}
	}

	// The OS vector template initializes the RAM pointer at 0xc8. The preceding
	// longword gives the number of slots, including entries for data and routines.
	private static void markRomCalls(Program program, Image image, BinaryReader r) throws Exception {
		if (image.model == Model.TI92) return;
		long osVectors = (long) image.model.base + SPP + OS_VECTORS;
		long slot = osVectors + 0xc8 - image.start;
		if (slot + 4 > image.size) return;
		long table = r.readUnsignedInt(image.offset + slot);
		long offset = table - image.start;
		if ((table & 1) != 0 || offset < 4 || offset >= image.size) return;
		long count = r.readUnsignedInt(image.offset + offset - 4);
		if (count == 0 || count > (image.size - offset) / 4 || count > 0x10000) return;
		var space = program.getAddressFactory().getDefaultAddressSpace();
		var listing = program.getListing();
		listing.createData(space.getAddress(osVectors + 0xc8), PointerDataType.dataType);
		listing.createData(space.getAddress(table - 4), DWordDataType.dataType);
		listing.createData(space.getAddress(table),
			new ArrayDataType(PointerDataType.dataType, (int) count, 4));
		program.getSymbolTable().createLabel(space.getAddress(table), "AMS_ROM_CALL_TABLE", SourceType.IMPORTED);
		var seen = new HashSet<Long>();
		var shared = new HashSet<Long>();
		for (int i = 0; i < count; i++) {
			long target = r.readUnsignedInt(image.offset + offset + 4L * i);
			if (!seen.add(target)) shared.add(target);
		}
		for (var call : LINK_CALLS.entrySet()) {
			if (call.getKey() >= count) continue;
			long target = r.readUnsignedInt(image.offset + offset + 4L * call.getKey());
			if ((target & 1) != 0 || target < image.start || target + 2 > image.start + image.size ||
				shared.contains(target)) continue;
			program.getSymbolTable().createLabel(space.getAddress(target), call.getValue(), SourceType.IMPORTED);
			program.getSymbolTable().addExternalEntryPoint(space.getAddress(target));
		}
	}

	@Override
	public Collection<LoadSpec> findSupportedLoadSpecs(ByteProvider file) throws IOException {
		var image = inspect(file);
		if (image == null) return List.of();
		return List.of(new LoadSpec(this, image.start, new LanguageCompilerSpecPair(LANGUAGE, "default"), true));
	}

	@Override
	protected void load(Program program, ImporterSettings settings) throws IOException, CancelledException {
		var image = inspect(settings.provider());
		if (image == null) throw new IOException("Unrecognized TI 68k firmware layout");
		var bytes = MemoryBlockUtils.createFileBytes(program, settings.provider(), settings.monitor());
		var memory = program.getMemory();
		var space = program.getAddressFactory().getDefaultAddressSpace();
		var symbols = program.getSymbolTable();
		var r = new BinaryReader(settings.provider(), false);
		var start = space.getAddress(image.start);
		boolean upgrade = image.vectors != 0;
		try {
			memory.createInitializedBlock(upgrade ? "AMS" : "ROM", start, bytes, image.offset,
				image.size, false).setPermissions(true, false, true);
			int ramSize = image.model == Model.TI92 && image.size == 0x100000 ? 0x20000 : 0x40000;
			memory.createUninitializedBlock("RAM", space.getAddress(0), ramSize, false)
				.setPermissions(true, true, true);
			var table = start.add(image.vectors);
			symbols.createLabel(table, upgrade ? "OS_VECTORS" : "BOOT_VECTORS", SourceType.IMPORTED);
			program.getListing().createData(table, PointerDataType.dataType);
			program.getListing().createData(table.add(4), PointerDataType.dataType);
			var entry = space.getAddress(r.readUnsignedInt(image.offset + image.vectors + 4));
			symbols.createLabel(entry, upgrade ? "OS_ENTRY" : "RESET_ENTRY", SourceType.IMPORTED);
			symbols.addExternalEntryPoint(entry);
			markRomCalls(program, image, r);
			markDbus(program, image, r);
			if (image.model == Model.TI92) markTi92Screen(program, image, settings.monitor());
			if (image.model == Model.TI89T) markTitaniumUsb(program, image, settings.monitor());
			program.getOptions(Program.PROGRAM_INFO).setString(TiCalculatorLoader.MODEL_PROPERTY, image.model.title);
		}
		catch (CancelledException e) {
			throw e;
		}
		catch (Exception e) {
			throw new IOException("Unable to map " + image.model.title, e);
		}
	}
}
