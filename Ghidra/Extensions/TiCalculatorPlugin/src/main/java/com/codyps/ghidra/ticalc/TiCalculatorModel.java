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

import ghidra.app.util.bin.ByteProvider;

/** Hardware properties needed to lay out Z80 TI calculator ROM and flash images. */
enum TiCalculatorModel {
	TI81("TI-81", 0x08000, 1, new int[0], new Page[] {
		rom(0), rom(1), rom(0), ram(0)
	}),
	TI82("TI-82", 0x20000, 2, new int[] { 1, 2, 3 }, new Page[] {
		rom(0), rom(0), ram(1), ram(0)
	}),
	TI83("TI-83", 0x40000, 2, new int[] { 1, 2, 3 }, new Page[] {
		rom(0), rom(0), ram(1), ram(0)
	}),
	TI85("TI-85", 0x20000, 2, new int[] { 1, 2 }, new Page[] {
		rom(0), rom(0), ram(0), ram(0)
	}),
	TI86("TI-86", 0x40000, 8, new int[] { 1, 2 }, new Page[] {
		rom(0), rom(0), rom(0), ram(0)
	}),
	TI83P("TI-83 Plus", 0x80000, 2, new int[] { 1, 2, 3 }, new Page[] {
		rom(0), rom(0x1e), rom(0x1f), rom(0x1f)
	}),
	TI84P("TI-84 Plus", 0x100000, 8, new int[] { 1, 2, 3 }, new Page[] {
		rom(0), rom(0x3e), rom(0x3f), rom(0x3f)
	}),
	TI83PSE("TI-83 Plus Silver Edition", 0x200000, 8, new int[] { 1, 2, 3 }, new Page[] {
		rom(0), rom(0x7e), rom(0x7f), rom(0x7f)
	}),
	TI84PSE("TI-84 Plus Silver Edition", 0x200000, 8, new int[] { 1, 2, 3 }, new Page[] {
		rom(0), rom(0x7e), rom(0x7f), rom(0x7f)
	});

	static final int PAGE_SIZE = 0x4000;

	private final String displayName;
	private final int romSize;
	private final int ramPages;
	private final int[] switchableWindows;
	private final Page[] resetMap;

	TiCalculatorModel(String displayName, int romSize, int ramPages, int[] switchableWindows,
			Page[] resetMap) {
		this.displayName = displayName;
		this.romSize = romSize;
		this.ramPages = ramPages;
		this.switchableWindows = switchableWindows;
		this.resetMap = resetMap;
	}

	String displayName() {
		return displayName;
	}

	int romSize() {
		return romSize;
	}

	int romPages() {
		return romSize / PAGE_SIZE;
	}

	int ramPages() {
		return ramPages;
	}

	int[] switchableWindows() {
		return switchableWindows.clone();
	}

	Page resetPage(int window) {
		return resetMap[window];
	}

	int resetProgramCounter() {
		return switch (this) {
			case TI83P, TI84P, TI83PSE, TI84PSE -> 0x8000;
			default -> 0;
		};
	}

	/**
	 * Conventional IY base used by the official TI operating system for its flag bytes.
	 * This is an OS ABI property, not a Z80 reset-state or hardware property; callers must
	 * separately establish that the loaded image follows the TI-OS convention.
	 */
	int tiOsIyBase() {
		return switch (this) {
			case TI81 -> 0xe301;
			case TI82 -> 0x8528;
			case TI83 -> 0x8567;
			case TI85 -> 0x8346;
			case TI86 -> 0xc3e5;
			case TI83P, TI84P, TI83PSE, TI84PSE -> 0x89f0;
		};
	}

	List<BankSelection> decodeBankWrite(int port, int value) {
		port = normalizeBankPort(port);
		value &= 0xff;
		return switch (this) {
			case TI81 -> List.of();
			case TI82 -> port == 2 ? decodeTi82(value) : List.of();
			case TI83 -> port == 2 ? decodeTi83(value) : List.of();
			case TI85 -> decodeSinglePortBank(port, value, 0x07, 0x01);
			case TI86 -> decodeSinglePortBank(port, value, 0x0f, 0x07);
			case TI83P -> decodeFlashBankWrite(port, value, 0x1f, 0x40, false);
			case TI84P -> decodeFlashBankWrite(port, value, 0x3f, 0x80, true);
			case TI83PSE, TI84PSE -> decodeFlashBankWrite(port, value, 0x7f, 0x80, true);
		};
	}

	boolean isBankControlPort(int port) {
		port = normalizeBankPort(port);
		return switch (this) {
			case TI81 -> false;
			case TI82 -> port == 2 || port == 4;
			case TI83 -> port == 0 || port == 2 || port == 4;
			case TI85, TI86 -> port == 5 || port == 6;
			case TI83P -> port == 4 || port == 6 || port == 7;
			case TI84P, TI83PSE, TI84PSE ->
				port == 4 || port == 5 || port == 6 || port == 7 || port == 0x0e ||
					port == 0x0f;
		};
	}

	private static final Map<Integer, String> LINK_PORTS = Map.of(0x00, "LINK_PORT",
		0x08, "LINK_ASSIST_CONTROL", 0x09, "LINK_ASSIST_STATUS", 0x0a, "LINK_ASSIST_RX",
		0x0b, "LINK_ASSIST_0B", 0x0c, "LINK_ASSIST_0C", 0x0d, "LINK_ASSIST_TX");

	private static final Map<Integer, String> USB_PORTS = Map.ofEntries(
		Map.entry(0x4a, "USB_PHY_CONTROL"), Map.entry(0x4b, "USB_POWER_CONTROL"),
		Map.entry(0x4c, "USB_CONTROLLER_STATUS"), Map.entry(0x4d, "USB_LINE_STATE"),
		Map.entry(0x54, "USB_CONTROL_54"), Map.entry(0x55, "USB_INTERRUPT_STATUS"),
		Map.entry(0x56, "USB_LINE_EVENTS"), Map.entry(0x57, "USB_EVENT_CONTROL"),
		Map.entry(0x5a, "USB_PRESENTATION_CONTROL"), Map.entry(0x5b, "USB_PROTOCOL_CONTROL"),
		Map.entry(0x80, "USB_DEVICE_ADDRESS"), Map.entry(0x81, "USB_POWER_STATUS"),
		Map.entry(0x82, "USB_TX_EVENTS"), Map.entry(0x84, "USB_RX_EVENTS"),
		Map.entry(0x86, "USB_BUS_EVENTS"), Map.entry(0x87, "USB_TX_EVENT_ENABLE"),
		Map.entry(0x89, "USB_RX_EVENT_ENABLE"), Map.entry(0x8b, "USB_BUS_EVENT_ENABLE"),
		Map.entry(0x8c, "USB_FRAME_LOW"), Map.entry(0x8d, "USB_FRAME_HIGH"),
		Map.entry(0x8e, "USB_PIPE_INDEX"), Map.entry(0x8f, "USB_DEVICE_CONTROL"),
		Map.entry(0x90, "USB_TX_MAX_PACKET"), Map.entry(0x91, "USB_PIPE_TX_STATUS"),
		Map.entry(0x92, "USB_PIPE_TX_CONTROL"), Map.entry(0x93, "USB_RX_MAX_PACKET"),
		Map.entry(0x94, "USB_PIPE_RX_STATUS"), Map.entry(0x95, "USB_PIPE_RX_CONTROL"),
		Map.entry(0x96, "USB_RX_COUNT_LOW"), Map.entry(0x97, "USB_RX_COUNT_HIGH"),
		Map.entry(0x98, "USB_TX_PIPE_TYPE"), Map.entry(0x99, "USB_TX_INTERVAL"),
		Map.entry(0x9a, "USB_RX_PIPE_TYPE"), Map.entry(0x9b, "USB_RX_INTERVAL"),
		Map.entry(0xa0, "USB_FIFO_0"), Map.entry(0xa1, "USB_FIFO_1"),
		Map.entry(0xa2, "USB_FIFO_2"));

	private static final Map<Integer, String> TI84_LINK_PORTS;
	static {
		Map<Integer, String> ports = new HashMap<>(LINK_PORTS);
		ports.putAll(USB_PORTS);
		TI84_LINK_PORTS = Map.copyOf(ports);
	}

	Map<Integer, String> peripheralPorts() {
		return switch (this) {
			case TI85, TI86 -> Map.of(0x07, "LINK_PORT");
			case TI83PSE -> LINK_PORTS;
			case TI84P, TI84PSE -> TI84_LINK_PORTS;
			default -> Map.of();
		};
	}

	boolean sameBankControlPort(int first, int second) {
		return normalizeBankPort(first) == normalizeBankPort(second);
	}

	boolean hasFlashMapperLatches() {
		return switch (this) {
			case TI83P, TI84P, TI83PSE, TI84PSE -> true;
			default -> false;
		};
	}

	boolean hasLegacyMapperLatches() {
		return this == TI82 || this == TI83;
	}

	boolean hasRetainedMapperState() {
		return hasFlashMapperLatches() || hasLegacyMapperLatches();
	}

	int[] retainedMapperPorts() {
		if (this == TI82) {
			return new int[] { 2, 4 };
		}
		if (this == TI83) {
			return new int[] { 0, 2, 4 };
		}
		return hasFlashMapperLatches() ? new int[] { 4, 5, 6, 7 } : new int[0];
	}

	Integer resetMapperRegister(int port) {
		port = normalizeBankPort(port);
		if (hasLegacyMapperLatches()) {
			return switch (port) {
				case 0 -> this == TI83 ? 0 : null;
				case 2 -> 0xf8;
				default -> null;
			};
		}
		return null;
	}

	Page legacyMappedPage(int window, int port2, int mode, int romHigh) {
		if (!hasLegacyMapperLatches() || window < 1 || window > 3) {
			return null;
		}
		Page pageA = (port2 & 0x40) != 0 ? ram(port2 & 1) :
			rom((port2 & 7) | (this == TI83 ? romHigh : 0));
		Page pageB = (port2 & 0x80) != 0 ? ram((port2 >> 3) & 1) :
			rom(((port2 >> 3) & 7) | (this == TI83 ? romHigh : 0));
		if ((mode & 1) == 0) {
			return switch (window) {
				case 1 -> pageA;
				case 2 -> pageB;
				case 3 -> ram(0);
				default -> null;
			};
		}
		return switch (window) {
			case 1 -> new Page(pageA.ram(), pageA.number() & ~1);
			case 2 -> new Page(pageA.ram(), pageA.number() | 1);
			case 3 -> pageB;
			default -> null;
		};
	}

	int normalizedBankPort(int port) {
		return normalizeBankPort(port);
	}

	int[] affectedWindows(int port) {
		port = normalizeBankPort(port);
		if (isMaskedHighPagePort(port)) {
			return new int[0];
		}
		if (hasFlashMapperLatches()) {
			return switch (port) {
				case 4 -> new int[] { 1, 2, 3 };
				case 5 -> new int[] { 3 };
				case 6 -> new int[] { 1, 2 };
				case 7 -> new int[] { 2, 3 };
				default -> switchableWindows();
			};
		}
		return switch (this) {
			case TI85, TI86 -> port == 5 ? new int[] { 1 } :
				port == 6 ? new int[] { 2 } : switchableWindows();
			default -> switchableWindows();
		};
	}

	// The high ROM address bits lie above every supported monochrome flash chip.
	// Normalize first: on the original 83 Plus these ports alias ordinary ports.
	boolean isMaskedHighPagePort(int port) {
		port = normalizeBankPort(port);
		return hasFlashMapperLatches() && this != TI83P &&
			(port == 0x0e || port == 0x0f) && romSize / PAGE_SIZE <= 128;
	}

	Page decodeFlashLatch(int port, int value) {
		if (!hasFlashMapperLatches()) {
			return null;
		}
		port = normalizeBankPort(port);
		value &= 0xff;
		if (port == 5 && this != TI83P) {
			return ram(value & 7);
		}
		if (port != 6 && port != 7) {
			return null;
		}
		int romMask = switch (this) {
			case TI83P -> 0x1f;
			case TI84P -> 0x3f;
			case TI83PSE, TI84PSE -> 0x7f;
			default -> throw new AssertionError(this);
		};
		int ramFlag = this == TI83P ? 0x40 : 0x80;
		int ramMask = this == TI83P ? 1 : 7;
		return (value & ramFlag) != 0 ? ram(value & ramMask) : rom(value & romMask);
	}

	Page resetFlashLatch(int port) {
		if (!hasFlashMapperLatches()) {
			return null;
		}
		return switch (normalizeBankPort(port)) {
			case 5 -> ram(0);
			case 6 -> resetPage(2);
			case 7 -> resetPage(3);
			default -> null;
		};
	}

	Page flashMappedPage(int window, int mode, Page pageA, Page pageB, Page pageC) {
		if (!hasFlashMapperLatches() || window < 1 || window > 3) {
			return null;
		}
		if ((mode & 1) == 0) {
			return switch (window) {
				case 1 -> pageA;
				case 2 -> pageB;
				case 3 -> this == TI83P ? ram(0) : pageC;
				default -> null;
			};
		}
		return switch (window) {
			case 1 -> pageA == null ? null :
				new Page(pageA.ram(), pageA.number() & ~1);
			case 2 -> pageA == null ? null : this == TI83P ? pageA :
				new Page(pageA.ram(), pageA.number() | 1);
			case 3 -> pageB;
			default -> null;
		};
	}

	private int normalizeBankPort(int port) {
		port &= 0xff;
		if (this == TI82 || this == TI83) {
			return port & 0x1f;
		}
		// Only the original TI-83 Plus aliases 0Ch-0Fh to 04h-07h.  On the
		// later ASICs 0Eh/0Fh are distinct high-page latches (and 0Ch/0Dh
		// belong to link assist), so folding those ports creates false banks.
		if (this == TI83P && port >= 0x0c && port <= 0x0f) {
			return port - 8;
		}
		return port;
	}

	private List<BankSelection> decodeSinglePortBank(int port, int value, int romMask,
			int ramMask) {
		int window = port == 5 ? 1 : port == 6 ? 2 : -1;
		if (window < 0) {
			return List.of();
		}
		boolean ram = (value & 0x40) != 0;
		return List.of(new BankSelection(window,
			new Page(ram, value & (ram ? ramMask : romMask))));
	}

	private static List<BankSelection> decodeTi82(int value) {
		Page pageA = (value & 0x40) != 0 ? ram(value & 1) : rom(value & 7);
		Page pageB = (value & 0x80) != 0 ? ram((value >> 3) & 1) : rom((value >> 3) & 7);
		return modeDependentSelections(pageA, pageB);
	}

	private static List<BankSelection> decodeTi83(int value) {
		Page pageA = (value & 0x40) != 0 ? ram(value & 1) : rom(value & 7);
		Page pageB = (value & 0x80) != 0 ? ram((value >> 3) & 1) : rom((value >> 3) & 7);
		List<BankSelection> selections = modeDependentSelections(pageA, pageB);
		if (!pageA.ram() || !pageB.ram()) {
			selections.addAll(modeDependentSelections(
				pageA.ram() ? pageA : rom(pageA.number() | 8),
				pageB.ram() ? pageB : rom(pageB.number() | 8)));
		}
		return selections.stream().distinct().toList();
	}

	private static List<BankSelection> modeDependentSelections(Page pageA, Page pageB) {
		List<BankSelection> result = new ArrayList<>(5);
		// Normal mode: A and B occupy windows 1 and 2; RAM page zero is fixed in window 3.
		result.add(new BankSelection(1, pageA));
		result.add(new BankSelection(2, pageB));
		// Mode 1: an even/odd pair derived from A occupies windows 1 and 2, B occupies window 3.
		result.add(new BankSelection(1, new Page(pageA.ram(), pageA.number() & ~1)));
		result.add(new BankSelection(2, new Page(pageA.ram(), pageA.number() | 1)));
		result.add(new BankSelection(3, pageB));
		return result;
	}

	private static List<BankSelection> decodeFlashBankWrite(int port, int value, int romMask,
			int ramFlag, boolean oddPair) {
		if (port == 5 && ramFlag == 0x80) {
			return List.of(new BankSelection(3, ram(value & 7)));
		}
		if (port != 6 && port != 7) {
			return List.of();
		}
		Page page = (value & ramFlag) != 0 ? ram(value & (ramFlag == 0x40 ? 1 : 7))
				: rom(value & romMask);
		if (port == 7) {
			return List.of(new BankSelection(2, page), new BankSelection(3, page));
		}
		List<BankSelection> result = new ArrayList<>(3);
		result.add(new BankSelection(1, page));
		result.add(new BankSelection(1, new Page(page.ram(), page.number() & ~1)));
		result.add(new BankSelection(2,
			new Page(page.ram(), oddPair ? page.number() | 1 : page.number())));
		return result.stream().distinct().toList();
	}

	boolean acceptsLength(long length) {
		return length >= romSize && length < romSize + 0xc000;
	}

	static TiCalculatorModel parse(String text) {
		for (TiCalculatorModel model : values()) {
			if (model.name().equalsIgnoreCase(text) || model.displayName.equalsIgnoreCase(text)) {
				return model;
			}
		}
		throw new IllegalArgumentException("Unsupported TI calculator model: " + text);
	}

	/**
	 * Uses the same size and identifying-string rules as TilEm. Ambiguous images remain
	 * user-selectable through the loader's Model option.
	 */
	static TiCalculatorModel detect(ByteProvider provider) throws IOException {
		long length = provider.length();
		if (TI81.acceptsLength(length)) {
			return TI81;
		}
		if (TI82.acceptsLength(length)) {
			return contains(provider, "CATALOG", 0, 0x20000) ? TI85 : TI82;
		}
		if (TI83.acceptsLength(length)) {
			return contains(provider, "TI82", 0, 0x40000) ? TI83 : TI86;
		}
		if (TI83P.acceptsLength(length)) {
			return contains(provider, "TI-83 Plus", 0, 8 * PAGE_SIZE) ? TI83P : null;
		}
		if (TI84P.acceptsLength(length)) {
			return TI84P;
		}
		if (TI84PSE.acceptsLength(length)) {
			if (contains(provider, new byte[] { (byte) 0xed, (byte) 0xef }, 0x1fc000,
				PAGE_SIZE)) {
				return null;
			}
			return contains(provider, "Operating", 0x1fc000, PAGE_SIZE) ? TI84PSE : TI83PSE;
		}
		return null;
	}

	static boolean isSupportedLength(long length) {
		return java.util.Arrays.stream(values()).anyMatch(model -> model.acceptsLength(length));
	}

	private static boolean contains(ByteProvider provider, String needle, long start, int length)
			throws IOException {
		return contains(provider, needle.getBytes(StandardCharsets.US_ASCII), start, length);
	}

	private static boolean contains(ByteProvider provider, byte[] pattern, long start, int length)
			throws IOException {
		long available = Math.min(length, provider.length() - start);
		if (available < pattern.length) {
			return false;
		}
		byte[] bytes = provider.readBytes(start, available);
		outer: for (int i = 0; i <= bytes.length - pattern.length; i++) {
			for (int j = 0; j < pattern.length; j++) {
				if (bytes[i + j] != pattern[j]) {
					continue outer;
				}
			}
			return true;
		}
		return false;
	}

	static Page rom(int number) {
		return new Page(false, number);
	}

	static Page ram(int number) {
		return new Page(true, number);
	}

	record Page(boolean ram, int number) {
		String typeName() {
			return ram ? "RAM" : "ROM";
		}
	}

	record BankSelection(int window, Page page) {
	}
}
