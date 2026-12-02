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
import java.util.HexFormat;

import org.junit.Before;
import org.junit.Test;

import ghidra.pcode.emu.PcodeEmulator;
import ghidra.pcode.emu.PcodeThread;
import ghidra.program.model.address.Address;
import ghidra.program.model.lang.*;
import ghidra.program.util.DefaultLanguageService;
import ghidra.test.AbstractGhidraHeadlessIntegrationTest;

public class Ez80LanguageTest extends AbstractGhidraHeadlessIntegrationTest {
	private Language language;
	private PcodeEmulator emulator;
	private PcodeThread<byte[]> thread;

	@Before
	public void setUp() throws Exception {
		language = DefaultLanguageService.getLanguageService()
				.getLanguage(new LanguageID(Ti84CeLoader.LANGUAGE));
		emulator = new PcodeEmulator(language);
		thread = emulator.newThread();
	}

	@Test
	public void suffixOverridesOperandAndImmediateWidthsIndependently() {
		// LD.LIS HL,1234h; LD.SIL DE,AB5678h; LD BC,9ABCh.
		start(0x100, false, "4921341252117856ab01bc9a");
		thread.stepInstruction();
		assertEquals(address(0x104), thread.getCounter());
		assertEquals(0x1234, register("HL24"));
		thread.stepInstruction();
		assertEquals(address(0x109), thread.getCounter());
		assertEquals(0x5678, register("DE16"));
		thread.stepInstruction();
		assertEquals(address(0x10c), thread.getCounter());
		assertEquals(0x9abc, register("BC16"));

		// A short override within ADL leaves the following instruction long.
		start(0x200, true, "40217856110000d4");
		thread.stepInstruction(2);
		assertEquals(address(0x208), thread.getCounter());
		assertEquals(0xd40000, register("DE24"));
	}

	@Test
	public void readsAdlFromSavedLegacyContext() {
		put(0x100, "210000d4");
		thread.overrideCounter(address(0x100));
		// Version 1.0 stored ADL plus both effective widths in the base context.
		BigInteger saved = BigInteger.valueOf(0x43000000);
		thread.overrideContext(new RegisterValue(language.getContextBaseRegister(), saved, saved));
		thread.stepInstruction();
		assertEquals(address(0x104), thread.getCounter());
		assertEquals(0xd40000, register("HL24"));
	}

	@Test
	public void shortMemoryWrapsWithinMbAndIndexedAluUsesDisplacement() {
		// LD (FFFFh),HL; ADC A,(IX-2).
		start(0x120100, false, "22ffffdd8efe");
		setRegister("MB", 0x12);
		setRegister("HL16", 0xabcd);
		setRegister("IX24", 0x780001);
		setRegister("A", 0x32);
		setRegister("F", 1);
		thread.stepInstruction(2);
		assertArrayEquals(new byte[] { (byte) 0xcd }, read(0x12ffff, 1));
		assertArrayEquals(new byte[] { (byte) 0xab }, read(0x120000, 1));
		assertEquals(0, register("A"));
		assertEquals(0x51, register("F"));
	}

	@Test
	public void mixedCallAndReturnUseTheCallersModeAndCorrectStack() {
		// CALL.SIL 023400h from short mode. The return PC has only two bytes.
		start(0x120100, false, "52cd003402");
		put(0x23400, "213412d45bc9"); // LD HL,D41234h; RET.LIL
		setRegister("MB", 0x12);
		setRegister("MADL", 1);
		setRegister("SPL", 0xd40000);
		setRegister("SPS", 0x4567);
		thread.stepInstruction();
		assertEquals(address(0x23400), thread.getCounter());
		assertEquals(0xd3fffd, register("SPL"));
		assertEquals(0x4567, register("SPS"));
		assertArrayEquals(new byte[] { 2, 5, 1 }, read(0xd3fffd, 3));
		thread.stepInstruction(2);
		assertEquals(0xd41234, register("HL24"));
		assertEquals(address(0x120105), thread.getCounter());
		assertEquals(0xd40000, register("SPL"));
		assertEquals(0, register("ADLmode"));
	}

	@Test
	public void mixedCallFromAdlSavesTheHighReturnByteOnSpl() {
		// CALL.LIS 3400h from ADL mode; RET.LIS at MB:3400h.
		start(0x230100, true, "49cd0034");
		put(0x123400, "49c9");
		setRegister("MB", 0x12);
		setRegister("MADL", 1);
		setRegister("SPL", 0xd40000);
		setRegister("SPS", 0x4567);
		thread.stepInstruction();
		assertEquals(address(0x123400), thread.getCounter());
		assertEquals(0xd3fffe, register("SPL"));
		assertEquals(0x4565, register("SPS"));
		assertArrayEquals(new byte[] { 3, 0x23 }, read(0xd3fffe, 2));
		assertArrayEquals(new byte[] { 4, 1 }, read(0x124565, 2));

		// Supply the short decode context at the computed bank address.
		thread.overrideContext(new RegisterValue(language.getRegister("ADL"), BigInteger.ZERO));
		thread.stepInstruction();
		assertEquals(address(0x230104), thread.getCounter());
		assertEquals(0xd40000, register("SPL"));
		assertEquals(0x4567, register("SPS"));
		assertEquals(1, register("ADLmode"));
	}

	@Test
	public void untakenMixedCallLeavesShortFallthroughAndStackIntact() {
		// CALL.LIL NZ,023400h; LD HL,1234h.
		start(0x100, false, "5bc4003402213412");
		setRegister("F", 0x40);
		setRegister("SPL", 0xd40000);
		setRegister("SPS", 0x4567);
		thread.stepInstruction(2);
		assertEquals(address(0x108), thread.getCounter());
		assertEquals(0x1234, register("HL16"));
		assertEquals(0xd40000, register("SPL"));
		assertEquals(0x4567, register("SPS"));
	}

	@Test
	public void adlLeaPeaAndPushAfUseThreeByteValues() {
		// LEA HL,IX-2; PEA IX-2; PUSH AF.
		start(0x100, true, "ed22feed65fef5");
		setRegister("IX24", 0xd40000);
		setRegister("AF16", 0x5342);
		setRegister("SPL", 0xd01000);
		thread.stepInstruction(3);
		assertEquals(0xd3fffe, register("HL24"));
		assertEquals(0xd00ffa, register("SPL"));
		assertArrayEquals(new byte[] { 0x42, 0x53, 0, (byte) 0xfe, (byte) 0xff, (byte) 0xd3 },
			read(0xd00ffa, 6));
	}

	private void start(long pc, boolean adl, String code) {
		put(pc, code);
		thread.overrideCounter(address(pc));
		thread.overrideContext(new RegisterValue(language.getRegister("ADL"),
			adl ? BigInteger.ONE : BigInteger.ZERO));
	}

	private void put(long address, String data) {
		byte[] bytes = HexFormat.of().parseHex(data);
		emulator.getSharedState().setVar(address(address), bytes.length, false, bytes);
	}

	private byte[] read(long address, int size) {
		return emulator.getSharedState().inspectConcrete(address(address), size);
	}

	private Address address(long offset) {
		return language.getDefaultSpace().getAddress(offset);
	}

	private void setRegister(String name, long value) {
		Register register = language.getRegister(name);
		thread.getState().setRegisterValue(new RegisterValue(register, BigInteger.valueOf(value)));
	}

	private long register(String name) {
		return thread.getState().inspectRegisterValue(language.getRegister(name))
				.getUnsignedValue().longValueExact();
	}
}
