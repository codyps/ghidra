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

import java.nio.charset.StandardCharsets;
import java.util.List;

import org.junit.Test;

import ghidra.app.util.bin.ByteArrayProvider;

public class TiCalculatorModelTest {
	@Test
	public void highPageBitsAreMaskedOnlyOnLaterSupportedFlashChips() {
		for (TiCalculatorModel model : List.of(TiCalculatorModel.TI84P,
			TiCalculatorModel.TI83PSE, TiCalculatorModel.TI84PSE)) {
			assertTrue(model.isMaskedHighPagePort(0x0e));
			assertTrue(model.isMaskedHighPagePort(0x0f));
			assertEquals(0, model.affectedWindows(0x0e).length);
			assertEquals(0, model.affectedWindows(0x0f).length);
		}
		assertFalse(TiCalculatorModel.TI83P.isMaskedHighPagePort(0x0e));
		assertArrayEquals(TiCalculatorModel.TI83P.affectedWindows(6),
			TiCalculatorModel.TI83P.affectedWindows(0x0e));
	}
	@Test
	public void discoveryAndValidationShareLengthBoundaries() throws Exception {
		for (TiCalculatorModel model : TiCalculatorModel.values()) {
			for (long length : new long[] { model.romSize(), model.romSize() + 0xbfff }) {
				assertTrue(model.acceptsLength(length));
				assertTrue(TiCalculatorModel.isSupportedLength(length));
				TiCalculatorModel detected = TiCalculatorModel.detect(
					new ByteArrayProvider(new byte[(int) length]));
				assertTrue(detected == null || detected.acceptsLength(length));
			}
			assertFalse(model.acceptsLength(model.romSize() - 1));
			assertFalse(model.acceptsLength(model.romSize() + 0xc000));
		}
		assertNull(TiCalculatorModel.detect(new ByteArrayProvider(new byte[0x110000])));
		assertEquals(TiCalculatorModel.TI81,
			TiCalculatorModel.detect(new ByteArrayProvider(new byte[0x9000])));
	}

	@Test
	public void detectsTi81BySize() throws Exception {
		assertEquals(TiCalculatorModel.TI81,
			TiCalculatorModel.detect(new ByteArrayProvider(new byte[0x8000])));
	}

	@Test
	public void distinguishesTi82AndTi85Images() throws Exception {
		byte[] ti82 = new byte[0x20000];
		byte[] ti85 = new byte[0x20000];
		put(ti85, 0x1234, "CATALOG");
		assertEquals(TiCalculatorModel.TI82,
			TiCalculatorModel.detect(new ByteArrayProvider(ti82)));
		assertEquals(TiCalculatorModel.TI85,
			TiCalculatorModel.detect(new ByteArrayProvider(ti85)));
	}

	@Test
	public void distinguishesTi83AndTi86Images() throws Exception {
		byte[] ti83 = new byte[0x40000];
		byte[] ti86 = new byte[0x40000];
		put(ti83, 0x2345, "TI82");
		assertEquals(TiCalculatorModel.TI83,
			TiCalculatorModel.detect(new ByteArrayProvider(ti83)));
		assertEquals(TiCalculatorModel.TI86,
			TiCalculatorModel.detect(new ByteArrayProvider(ti86)));
	}

	@Test
	public void detectsFlashCalculatorImages() throws Exception {
		byte[] ti83p = new byte[0x80000];
		byte[] ti84p = new byte[0x100000];
		byte[] ti83pse = new byte[0x200000];
		byte[] ti84pse = new byte[0x200000];
		put(ti83p, 0x1234, "TI-83 Plus");
		put(ti84pse, 0x1fc123, "Operating");
		assertEquals(TiCalculatorModel.TI83P,
			TiCalculatorModel.detect(new ByteArrayProvider(ti83p)));
		assertEquals(TiCalculatorModel.TI84P,
			TiCalculatorModel.detect(new ByteArrayProvider(ti84p)));
		assertEquals(TiCalculatorModel.TI83PSE,
			TiCalculatorModel.detect(new ByteArrayProvider(ti83pse)));
		assertEquals(TiCalculatorModel.TI84PSE,
			TiCalculatorModel.detect(new ByteArrayProvider(ti84pse)));
	}

	@Test
	public void leavesTiNspireTi84ModeImageUnclassified() throws Exception {
		byte[] image = new byte[0x200000];
		image[0x1fc123] = (byte) 0xed;
		image[0x1fc124] = (byte) 0xef;
		assertNull(TiCalculatorModel.detect(new ByteArrayProvider(image)));
	}

	@Test
	public void modelsMatchEmulatorPageCountsAndResetMap() {
		assertEquals(16, TiCalculatorModel.TI86.romPages());
		assertEquals(8, TiCalculatorModel.TI86.ramPages());
		assertEquals(TiCalculatorModel.rom(0), TiCalculatorModel.TI86.resetPage(1));
		assertEquals(TiCalculatorModel.ram(0), TiCalculatorModel.TI86.resetPage(3));

		assertEquals(TiCalculatorModel.rom(0), TiCalculatorModel.TI81.resetPage(2));
		assertEquals(TiCalculatorModel.ram(0), TiCalculatorModel.TI81.resetPage(3));

		assertEquals(32, TiCalculatorModel.TI83P.romPages());
		assertEquals(2, TiCalculatorModel.TI83P.ramPages());
		assertEquals(TiCalculatorModel.rom(0x1e), TiCalculatorModel.TI83P.resetPage(1));
		assertEquals(128, TiCalculatorModel.TI84PSE.romPages());
		assertEquals(8, TiCalculatorModel.TI84PSE.ramPages());
	}

	@Test
	public void everyModelKeepsInterruptVectorsInFixedRomPageZero() {
		for (TiCalculatorModel model : TiCalculatorModel.values()) {
			assertEquals(model.displayName(), TiCalculatorModel.rom(0), model.resetPage(0));
		}
	}

	@Test
	public void recordsOfficialTiOsIyFlagBasesSeparatelyFromResetState() {
		assertEquals(0xe301, TiCalculatorModel.TI81.tiOsIyBase());
		assertEquals(0x8528, TiCalculatorModel.TI82.tiOsIyBase());
		assertEquals(0x8567, TiCalculatorModel.TI83.tiOsIyBase());
		assertEquals(0x8346, TiCalculatorModel.TI85.tiOsIyBase());
		assertEquals(0xc3e5, TiCalculatorModel.TI86.tiOsIyBase());
		for (TiCalculatorModel model : List.of(TiCalculatorModel.TI83P,
			TiCalculatorModel.TI84P, TiCalculatorModel.TI83PSE,
			TiCalculatorModel.TI84PSE)) {
			assertEquals(model.displayName(), 0x89f0, model.tiOsIyBase());
		}
	}

	@Test
	public void overlayNamesIdentifyLogicalWindowAndPhysicalPage() {
		assertEquals("WIN1_ROM_0A",
			TiCalculatorLoader.overlayName(1, TiCalculatorModel.rom(10)));
		assertEquals("WIN2_RAM_03",
			TiCalculatorLoader.overlayName(2, TiCalculatorModel.ram(3)));
	}

	@Test
	public void decodesTi86RomAndRamBankPorts() {
		assertEquals(List.of(new TiCalculatorModel.BankSelection(1,
			TiCalculatorModel.rom(3))), TiCalculatorModel.TI86.decodeBankWrite(5, 0x13));
		assertEquals(List.of(new TiCalculatorModel.BankSelection(2,
			TiCalculatorModel.ram(5))), TiCalculatorModel.TI86.decodeBankWrite(6, 0x45));
	}

	@Test
	public void ti83DecodeIncludesBothMappingModesAndRomBankStates() {
		List<TiCalculatorModel.BankSelection> selections =
			TiCalculatorModel.TI83.decodeBankWrite(2, 0x1a);
		assertTrue(selections.contains(new TiCalculatorModel.BankSelection(1,
			TiCalculatorModel.rom(2))));
		assertTrue(selections.contains(new TiCalculatorModel.BankSelection(2,
			TiCalculatorModel.rom(3))));
		assertTrue(selections.contains(new TiCalculatorModel.BankSelection(3,
			TiCalculatorModel.rom(3))));
		assertTrue(selections.contains(new TiCalculatorModel.BankSelection(1,
			TiCalculatorModel.rom(10))));
	}

	@Test
	public void ti83DecodeAppliesHighRomBitWhenOnlyPageBIsRom() {
		List<TiCalculatorModel.BankSelection> selections =
			TiCalculatorModel.TI83.decodeBankWrite(2, 0x42);
		assertTrue(selections.contains(new TiCalculatorModel.BankSelection(2,
			TiCalculatorModel.rom(8))));
		assertTrue(selections.contains(new TiCalculatorModel.BankSelection(3,
			TiCalculatorModel.rom(8))));
	}

	@Test
	public void decodesFlashFamilyBankPorts() {
		assertEquals(List.of(new TiCalculatorModel.BankSelection(2,
			TiCalculatorModel.ram(1)), new TiCalculatorModel.BankSelection(3,
				TiCalculatorModel.ram(1))),
			TiCalculatorModel.TI83P.decodeBankWrite(7, 0x41));

		List<TiCalculatorModel.BankSelection> selections =
			TiCalculatorModel.TI84PSE.decodeBankWrite(6, 0x25);
		assertTrue(selections.contains(new TiCalculatorModel.BankSelection(1,
			TiCalculatorModel.rom(0x25))));
		assertTrue(selections.contains(new TiCalculatorModel.BankSelection(1,
			TiCalculatorModel.rom(0x24))));
		assertTrue(selections.contains(new TiCalculatorModel.BankSelection(2,
			TiCalculatorModel.rom(0x25))));

		assertEquals(List.of(new TiCalculatorModel.BankSelection(3,
			TiCalculatorModel.ram(6))),
			TiCalculatorModel.TI84P.decodeBankWrite(5, 6));
		assertEquals(TiCalculatorModel.TI83P.decodeBankWrite(6, 0x11),
			TiCalculatorModel.TI83P.decodeBankWrite(0x0e, 0x11));
		assertTrue(TiCalculatorModel.TI84P.decodeBankWrite(0x0e, 0x21).isEmpty());
	}

	@Test
	public void recomputesFlashWindowsFromModeAndRetainedLatches() {
		TiCalculatorModel model = TiCalculatorModel.TI84P;
		var pageA = model.decodeFlashLatch(6, 3);
		var pageB = model.decodeFlashLatch(7, 4);
		var pageC = model.decodeFlashLatch(5, 2);
		assertEquals(TiCalculatorModel.rom(2), model.flashMappedPage(1, 1,
			pageA, pageB, pageC));
		assertEquals(TiCalculatorModel.rom(3), model.flashMappedPage(2, 1,
			pageA, pageB, pageC));
		assertEquals(TiCalculatorModel.rom(4), model.flashMappedPage(3, 1,
			pageA, pageB, pageC));
		assertEquals(TiCalculatorModel.rom(3), model.flashMappedPage(1, 0,
			pageA, pageB, pageC));
		assertEquals(TiCalculatorModel.rom(4), model.flashMappedPage(2, 0,
			pageA, pageB, pageC));
		assertEquals(TiCalculatorModel.ram(2), model.flashMappedPage(3, 0,
			pageA, pageB, pageC));
	}

	@Test
	public void identifiesEveryMapperControlPortWithoutFoldingLaterAsicRegisters() {
		assertTrue(TiCalculatorModel.TI82.isBankControlPort(4));
		assertTrue(TiCalculatorModel.TI83.isBankControlPort(0));
		assertTrue(TiCalculatorModel.TI83.isBankControlPort(0x22));
		assertTrue(TiCalculatorModel.TI83P.isBankControlPort(0x0e));
		assertTrue(TiCalculatorModel.TI84P.isBankControlPort(0x0e));
		assertFalse(TiCalculatorModel.TI84P.isBankControlPort(0x0c));
		assertFalse(TiCalculatorModel.TI84P.isBankControlPort(0x0d));
	}

	private static void put(byte[] bytes, int offset, String text) {
		byte[] value = text.getBytes(StandardCharsets.US_ASCII);
		System.arraycopy(value, 0, bytes, offset, value.length);
	}
}
