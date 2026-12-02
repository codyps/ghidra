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

import static com.codyps.ghidra.ticalc.Ti68kFirmware.*;

import ghidra.program.model.data.ByteDataType;
import ghidra.program.model.data.DWordDataType;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.WordDataType;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.SourceType;

final class Ti68kHardware {
	static void markRegisters(Program program, Ti68kLoader.Model model, MemoryBlock firmware)
			throws Exception {
		// Preserve the existing DBUS block and symbols when adding the adjacent ports.
		mapIo(program, "TI_IO_SYSTEM", 0x600000, 0x0c);
		mapIo(program, "DBUS", 0x60000c, 4);
		mapIo(program, "TI_IO_DISPLAY_KEYS", 0x600010, 0x10);
		markPort(program, 0x600001, "MEMORY_CONTROL");
		markPort(program, 0x600003, "BUS_WAIT_STATES");
		markPort(program, 0x600005, "CPU_IDLE_CONTROL");
		markPort(program, 0x60000c, "DBUS_CONTROL");
		markPort(program, 0x60000d, "DBUS_STATUS");
		markPort(program, 0x60000e, "DBUS_LINES");
		markPort(program, 0x60000f, "DBUS_DATA");
		markPort(program, 0x600012, "LCD_LOGICAL_WIDTH");
		markPort(program, 0x600013, "LCD_LOGICAL_HEIGHT");
		markPort(program, 0x600015, "TIMER_CONTROL");
		markPort(program, 0x600017, "TIMER_COUNTER");
		markPort(program, 0x600019, "KEYBOARD_ROW_SELECT");
		markPort(program, 0x60001a, "ON_KEY_STATUS");
		markPort(program, 0x60001b, "KEYBOARD_COLUMN_STATUS");
		markPort(program, 0x60001c, "LCD_ROW_SYNC");
		markPort(program, 0x60001d, "LCD_CONTRAST");

		boolean titanium = model == Ti68kLoader.Model.TI89T;
		if (hasSecondIoBank(program, model, firmware)) {
			mapIo(program, "TI_IO_HW2", 0x700000, titanium ? 0x100 : 0x20);
			markPort(program, 0x700017, "LCD_BUFFER_SELECT");
			markPort(program, 0x70001d, "LCD_POWER_STATUS");
			if (!titanium) {
				markPort(program, 0x700014, "RTC_COUNTER", WordDataType.dataType);
			}
		}
		if (titanium) {
			mapIo(program, "TI_IO_HW3", 0x710000, 0x100);
			markPort(program, 0x710040, "RTC_SECONDS_LOAD", DWordDataType.dataType);
			markPort(program, 0x710044, "RTC_FRACTION_LOAD");
			markPort(program, 0x710045, "RTC_FRACTION");
			markPort(program, 0x710046, "RTC_SECONDS", DWordDataType.dataType);
			markPort(program, 0x71005f, "RTC_CONTROL");
		}
	}

	private static boolean hasSecondIoBank(Program program, Ti68kLoader.Model model,
			MemoryBlock firmware) throws MemoryAccessException {
		return switch (model) {
			case TI92 -> false;
			case V200, TI89T -> true;
			case TI89, TI92P -> {
				// Updates may contain code paths for both HW1 and HW2.
				if (firmware.getName().equals("AMS")) {
					yield true;
				}
				var start = firmware.getStart();
				var memory = program.getMemory();
				long offset = readLongword(memory, start.add(0x104)) - start.getOffset();
				if (offset < 0x108 || offset > firmware.getSize() - 26) {
					yield false;
				}
				var params = start.add(offset);
				yield Short.toUnsignedInt(memory.getShort(params)) >= 24 &&
					readLongword(memory, params.add(22)) == 2;
			}
		};
	}

	private static void mapIo(Program program, String name, long offset, int size)
			throws Exception {
		var memory = program.getMemory();
		var start = program.getAddressFactory().getDefaultAddressSpace().getAddress(offset);
		if (memory.intersects(start, start.add(size - 1))) {
			return;
		}
		var block = memory.createUninitializedBlock(name, start, size, false);
		block.setPermissions(true, true, false);
		block.setVolatile(true);
	}

	private static void markPort(Program program, long offset, String name) throws Exception {
		markPort(program, offset, name, ByteDataType.dataType);
	}

	private static void markPort(Program program, long offset, String name, DataType type)
			throws Exception {
		var address = program.getAddressFactory().getDefaultAddressSpace().getAddress(offset);
		var block = program.getMemory().getBlock(address);
		if (block != null && block.isVolatile() && block.contains(address.add(type.getLength() - 1))) {
			defineData(program, address, type);
			label(program, address, name, SourceType.IMPORTED);
		}
	}
}
