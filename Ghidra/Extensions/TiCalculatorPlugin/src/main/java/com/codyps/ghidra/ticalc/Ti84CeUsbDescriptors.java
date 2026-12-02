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

import java.util.*;

import ghidra.program.model.address.Address;
import ghidra.program.model.data.*;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.*;
import ghidra.util.task.TaskMonitor;

/** Recognizes the inline descriptors returned by the CE OS's USB getters. */
final class Ti84CeUsbDescriptors {
	// The getter sets up an IX frame, loads HL with the inline descriptor,
	// restores SP and IX, and returns immediately before the descriptor.
	private static final byte[] GETTER =
		HexFormat.of().parseHex("21fdffffcd2c010001000000dd0ffd21000000ddf9dde1c9");
	private static final int POINTER_OFFSET = 16;
	private static final byte[] GETTER_MASK = getterMask();

	private static final Structure DEVICE = device();
	private static final Structure CONFIG = configuration();
	private static final Structure INTERFACE = usbInterface();
	private static final Structure ENDPOINT = endpoint();
	private static final Structure HID = hid();
	private static final Structure OTG = descriptor("USB_OTG_Descriptor", "bmAttributes");

	private record Part(int offset, int length, DataType type) {}

	private Ti84CeUsbDescriptors() {
	}

	static void mark(Program program, Address start, Address end, boolean seedContext,
			TaskMonitor monitor) throws Exception {
		var memory = program.getMemory();
		for (var cursor = start; cursor.getOffset() + GETTER.length + 2 <= end.getOffset() + 1;) {
			monitor.checkCancelled();
			var getter = memory.findBytes(cursor, end, GETTER, GETTER_MASK, true, monitor);
			if (getter == null || getter.getOffset() + GETTER.length + 2 > end.getOffset() + 1) {
				return;
			}
			var data = getter.add(GETTER.length);
			// Verify the relocated operand rather than anchoring the pattern to a ROM revision.
			int pointer = memory.getInt(getter.add(POINTER_OFFSET - 1), false) >>> 8;
			if (pointer == data.getOffset()) {
				markDescriptor(program, getter, data, end, seedContext);
			}
			cursor = getter.add(1);
		}
	}

	private static byte[] getterMask() {
		byte[] mask = new byte[GETTER.length];
		Arrays.fill(mask, (byte) 0xff);
		Arrays.fill(mask, POINTER_OFFSET, POINTER_OFFSET + 3, (byte) 0);
		return mask;
	}

	private static void markDescriptor(Program program, Address getter, Address data, Address end,
			boolean seedContext) throws Exception {
		var memory = program.getMemory();
		int type = Byte.toUnsignedInt(memory.getByte(data.add(1)));
		int length = Byte.toUnsignedInt(memory.getByte(data));
		long available = end.getOffset() - data.getOffset() + 1;
		List<Part> parts;
		String name;
		if (type == 1 && length == DEVICE.getLength() && length <= available) {
			byte[] bytes = readBytes(memory, data, length);
			if (u16(bytes, 8) != 0x0451 || u8(bytes, 17) == 0 ||
				!Set.of(8, 16, 32, 64).contains(u8(bytes, 7))) {
				return;
			}
			parts = List.of(new Part(0, length, DEVICE));
			name = "UsbDeviceDescriptor_%04X".formatted(u16(bytes, 10));
		}
		else if (type == 2 && length == CONFIG.getLength() && length <= available) {
			int total = Short.toUnsignedInt(memory.getShort(data.add(2), false));
			if (total < length || total > available) {
				return;
			}
			byte[] bytes = readBytes(memory, data, total);
			parts = configurationParts(bytes);
			if (parts.isEmpty()) {
				return;
			}
			name = "UsbConfiguration_%d_%06X".formatted(u8(bytes, 5), data.getOffset());
		}
		else {
			return;
		}
		var listing = program.getListing();
		for (Part part : parts) {
			var addr = data.add(part.offset());
			if (listing.isUndefined(addr, addr.add(part.length() - 1))) {
				listing.createData(addr, part.type());
			}
		}
		Ti84CeFirmware.label(program, data, name);
		Ti84CeFirmware.label(program, getter, "Get" + name);
		Ti84CeFirmware.markCode(program, getter, seedContext);
	}

	private static List<Part> configurationParts(byte[] bytes) {
		int interfacesDeclared = u8(bytes, 4);
		if (interfacesDeclared == 0 || u8(bytes, 5) == 0 || (bytes[7] & 0x80) == 0) {
			return List.of();
		}
		var parts = new ArrayList<Part>();
		parts.add(new Part(0, CONFIG.getLength(), CONFIG));
		var interfaces = new HashSet<Integer>();
		int endpointsRemaining = 0;
		for (int offset = CONFIG.getLength(); offset < bytes.length;) {
			int length = u8(bytes, offset);
			if (length < 2 || offset + length > bytes.length) {
				return List.of();
			}
			DataType type;
			switch (u8(bytes, offset + 1)) {
				case 4:
					if (length != INTERFACE.getLength() || endpointsRemaining != 0) {
						return List.of();
					}
					interfaces.add(u8(bytes, offset + 2));
					endpointsRemaining = u8(bytes, offset + 4);
					type = INTERFACE;
					break;
				case 5:
					if (length != ENDPOINT.getLength() || endpointsRemaining == 0 ||
						(bytes[offset + 2] & 0x0f) == 0) {
						return List.of();
					}
					endpointsRemaining--;
					type = ENDPOINT;
					break;
				case 9:
					type = length == OTG.getLength() ? OTG : byteArray(length);
					break;
				case 0x21:
					type = length == HID.getLength() && u8(bytes, offset + 5) == 1 ?
						HID : byteArray(length);
					break;
				default:
					type = byteArray(length);
					break;
			}
			parts.add(new Part(offset, length, type));
			offset += length;
		}
		return interfaces.size() == interfacesDeclared && endpointsRemaining == 0 ? parts : List.of();
	}

	private static byte[] readBytes(Memory memory, Address address, int length)
			throws MemoryAccessException {
		byte[] bytes = new byte[length];
		if (memory.getBytes(address, bytes) != length) {
			throw new MemoryAccessException("Incomplete USB descriptor at " + address);
		}
		return bytes;
	}

	private static int u8(byte[] bytes, int offset) {
		return Byte.toUnsignedInt(bytes[offset]);
	}

	private static int u16(byte[] bytes, int offset) {
		return u8(bytes, offset) | (u8(bytes, offset + 1) << 8);
	}

	private static DataType byteArray(int length) {
		return new ArrayDataType(ByteDataType.dataType, length, 1);
	}

	private static Structure descriptor(String name, String... byteFields) {
		var structure = new StructureDataType(new CategoryPath("/TI-84 Plus CE/USB"), name, 0);
		addBytes(structure, "bLength", "bDescriptorType");
		addBytes(structure, byteFields);
		return structure;
	}

	private static void addBytes(Structure structure, String... names) {
		for (String name : names) {
			structure.add(ByteDataType.dataType, name, null);
		}
	}

	private static void addWord(Structure structure, String name) {
		structure.add(WordDataType.dataType, name, null);
	}

	private static Structure device() {
		var structure = descriptor("USB_Device_Descriptor");
		addWord(structure, "bcdUSB");
		addBytes(structure, "bDeviceClass", "bDeviceSubClass", "bDeviceProtocol", "bMaxPacketSize0");
		addWord(structure, "idVendor");
		addWord(structure, "idProduct");
		addWord(structure, "bcdDevice");
		addBytes(structure, "iManufacturer", "iProduct", "iSerialNumber", "bNumConfigurations");
		return structure;
	}

	private static Structure configuration() {
		var structure = descriptor("USB_Configuration_Descriptor");
		addWord(structure, "wTotalLength");
		addBytes(structure, "bNumInterfaces", "bConfigurationValue", "iConfiguration",
			"bmAttributes", "bMaxPower");
		return structure;
	}

	private static Structure usbInterface() {
		return descriptor("USB_Interface_Descriptor", "bInterfaceNumber", "bAlternateSetting",
			"bNumEndpoints", "bInterfaceClass", "bInterfaceSubClass", "bInterfaceProtocol", "iInterface");
	}

	private static Structure endpoint() {
		var structure = descriptor("USB_Endpoint_Descriptor", "bEndpointAddress", "bmAttributes");
		addWord(structure, "wMaxPacketSize");
		addBytes(structure, "bInterval");
		return structure;
	}

	private static Structure hid() {
		var structure = descriptor("USB_HID_Descriptor");
		addWord(structure, "bcdHID");
		addBytes(structure, "bCountryCode", "bNumDescriptors", "bClassDescriptorType");
		addWord(structure, "wDescriptorLength");
		return structure;
	}
}
