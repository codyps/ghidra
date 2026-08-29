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

import java.util.Set;

import org.junit.*;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.Reference;
import ghidra.test.AbstractGhidraHeadedIntegrationTest;
import ghidra.util.task.TaskMonitor;

public class TiBankSwitchAnalyzerTest extends AbstractGhidraHeadedIntegrationTest {
	private Program program;
	private int transaction;

	@Before
	public void setUp() throws Exception {
		program = createDefaultProgram(testName.getMethodName(), "z80:LE:16:default", this);
		transaction = program.startTransaction("TI bank analyzer test");
	}

	@After
	public void tearDown() {
		program.endTransaction(transaction, true);
		program.release(this);
	}

	@Test
	public void resolvesImmediateTi86BankWriteToOverlay() throws Exception {
		AddressSpace space = program.getAddressFactory().getDefaultAddressSpace();
		Address start = installCode(new byte[] { (byte) 0x3e, 0x03, (byte) 0xd3, 0x05 },
			"TI-86");
		var overlay = program.getMemory().createInitializedBlock("WIN1_ROM_03",
			space.getAddress(0x4000), 0x4000, (byte) 0, TaskMonitor.DUMMY, true);
		overlay.setExecute(true);
		analyze(start, 4);

		Instruction out = program.getListing().getInstructionAt(start.add(2));
		assertNotNull(out);
		Reference[] references = out.getReferencesFrom();
		assertEquals(1, references.length);
		assertEquals(overlay.getStart(), references[0].getToAddress());
		assertEquals("TI bank port 0x05 = 0x03 -> WIN1_ROM_03",
			out.getComment(CommentType.EOL));
	}

	@Test
	public void mapsReadsAndCallsToTheSelectedRomOverlay() throws Exception {
		AddressSpace space = program.getAddressFactory().getDefaultAddressSpace();
		byte[] code = { 0x3e, 0x03, (byte) 0xd3, 0x05, 0x3a, 0x10, 0x40,
			(byte) 0xcd, 0x20, 0x40, 0x3a, 0x10, 0x40, (byte) 0xc9 };
		Address start = installCode(code, "TI-86");
		program.getMemory().createInitializedBlock("RESET_WIN1_ROM_00",
			space.getAddress(0x4000), 0x4000, (byte) 0, TaskMonitor.DUMMY, false);
		var overlay = program.getMemory().createInitializedBlock("WIN1_ROM_03",
			space.getAddress(0x4000), 0x4000, (byte) 0, TaskMonitor.DUMMY, true);
		overlay.putByte(overlay.getStart().add(0x20), (byte) 0xc9);
		analyze(start, code.length);

		Instruction load = program.getListing().getInstructionAt(start.add(4));
		Address mappedRead = overlay.getStart().add(0x10);
		assertTrue(java.util.Arrays.stream(load.getReferencesFrom())
			.anyMatch(reference -> mappedRead.equals(reference.getToAddress()) &&
				reference.getReferenceType().isRead() && reference.isPrimary()));
		assertTrue(load.getComment(CommentType.EOL).contains("WIN1_ROM_03:4010"));

		Instruction call = program.getListing().getInstructionAt(start.add(7));
		Address mappedCall = overlay.getStart().add(0x20);
		assertTrue(java.util.Arrays.stream(call.getReferencesFrom())
			.anyMatch(reference -> mappedCall.equals(reference.getToAddress()) &&
				reference.getReferenceType().isCall() && reference.isPrimary()));
		assertNotNull("selected overlay call target was not disassembled",
			program.getListing().getInstructionAt(mappedCall));

		Instruction loadAfterCall = program.getListing().getInstructionAt(start.add(10));
		assertTrue(java.util.Arrays.stream(loadAfterCall.getReferencesFrom())
			.anyMatch(reference -> mappedRead.equals(reference.getToAddress()) &&
				reference.getReferenceType().isRead() && reference.isPrimary()));
	}

	@Test
	public void invalidatesSelectedPageAfterMapperChangingCallee() throws Exception {
		AddressSpace space = program.getAddressFactory().getDefaultAddressSpace();
		byte[] bytes = new byte[0x106];
		byte[] caller = { 0x3e, 0x03, (byte) 0xd3, 0x05, (byte) 0xcd, 0x00, 0x01,
			0x3a, 0x10, 0x40, (byte) 0xc9 };
		byte[] callee = { 0x3e, 0x04, (byte) 0xd3, 0x05, (byte) 0xc9 };
		System.arraycopy(caller, 0, bytes, 0, caller.length);
		System.arraycopy(callee, 0, bytes, 0x100, callee.length);
		Address start = installCode(bytes, "TI-86");
		program.getMemory().createInitializedBlock("RESET_WIN1_ROM_00",
			space.getAddress(0x4000), 0x4000, (byte) 0, TaskMonitor.DUMMY, false);
		program.getMemory().createInitializedBlock("WIN1_ROM_03",
			space.getAddress(0x4000), 0x4000, (byte) 0, TaskMonitor.DUMMY, true);
		AddressSet codeSet = new AddressSet(start, start.add(bytes.length - 1));
		assertTrue(new DisassembleCommand(codeSet, codeSet).applyTo(program));
		assertTrue(new CreateFunctionCmd(start.add(0x100)).applyTo(program));
		assertTrue(new TiBankSwitchAnalyzer().added(program, codeSet, TaskMonitor.DUMMY,
			new MessageLog()));

		Instruction load = program.getListing().getInstructionAt(start.add(7));
		assertFalse(java.util.Arrays.stream(load.getReferencesFrom())
			.anyMatch(reference -> reference.getToAddress().getAddressSpace().isOverlaySpace()));
	}

	@Test
	public void mapsCrossWindowReadFromOverlayCode() throws Exception {
		AddressSpace space = program.getAddressFactory().getDefaultAddressSpace();
		byte[] code = { 0x3e, 0x03, (byte) 0xd3, 0x05, (byte) 0xcd, 0x20, 0x40,
			(byte) 0xc9 };
		Address start = installCode(code, "TI-86");
		program.getMemory().createInitializedBlock("RESET_WIN1_ROM_00",
			space.getAddress(0x4000), 0x4000, (byte) 0, TaskMonitor.DUMMY, false);
		program.getMemory().createInitializedBlock("RESET_WIN2_ROM_00",
			space.getAddress(0x8000), 0x4000, (byte) 0, TaskMonitor.DUMMY, false);
		var codeOverlay = program.getMemory().createInitializedBlock("WIN1_ROM_03",
			space.getAddress(0x4000), 0x4000, (byte) 0, TaskMonitor.DUMMY, true);
		var dataOverlay = program.getMemory().createInitializedBlock("WIN2_ROM_00",
			space.getAddress(0x8000), 0x4000, (byte) 0, TaskMonitor.DUMMY, true);
		codeOverlay.putBytes(codeOverlay.getStart().add(0x20),
			new byte[] { 0x3a, 0x10, (byte) 0x80, (byte) 0xc9 });
		analyze(start, code.length);

		Instruction load = program.getListing().getInstructionAt(codeOverlay.getStart().add(0x20));
		assertNotNull(load);
		Address mappedRead = dataOverlay.getStart().add(0x10);
		assertTrue(java.util.Arrays.stream(load.getReferencesFrom())
			.anyMatch(reference -> mappedRead.equals(reference.getToAddress()) &&
				reference.getReferenceType().isRead() && reference.isPrimary()));
		assertTrue(load.getComment(CommentType.EOL).contains("WIN2_ROM_00:8010"));
	}

	@Test
	public void mapsWritesToTheSelectedRamOverlay() throws Exception {
		AddressSpace space = program.getAddressFactory().getDefaultAddressSpace();
		byte[] code = { 0x3e, (byte) 0x88, (byte) 0xd3, 0x02, 0x32, 0x10,
			(byte) 0x80, (byte) 0xc9 };
		Address start = installCode(code, "TI-82");
		program.getMemory().createUninitializedBlock("RESET_WIN2_RAM_01",
			space.getAddress(0x8000), 0x4000, false);
		var overlay = program.getMemory().createUninitializedBlock("WIN2_RAM_01",
			space.getAddress(0x8000), 0x4000, true);
		analyze(start, code.length);

		Instruction store = program.getListing().getInstructionAt(start.add(4));
		Address mappedWrite = overlay.getStart().add(0x10);
		assertTrue(java.util.Arrays.stream(store.getReferencesFrom())
			.anyMatch(reference -> mappedWrite.equals(reference.getToAddress()) &&
				reference.getReferenceType().isWrite()));
		assertTrue(store.getComment(CommentType.EOL).contains("WIN2_RAM_01:8010"));
	}

	@Test
	public void doesNotAssumeResetBankAtInterruptEntry() throws Exception {
		AddressSpace space = program.getAddressFactory().getDefaultAddressSpace();
		Address start = space.getAddress(0);
		byte[] bytes = new byte[0x3c];
		bytes[0x38] = 0x3a;
		bytes[0x39] = 0x10;
		bytes[0x3a] = 0x40;
		bytes[0x3b] = (byte) 0xc9;
		var code = program.getMemory().createInitializedBlock("RESET_WIN0_ROM_00", start,
			bytes.length, (byte) 0, TaskMonitor.DUMMY, false);
		code.setExecute(true);
		code.putBytes(start, bytes);
		program.getMemory().createInitializedBlock("RESET_WIN1_ROM_00",
			space.getAddress(0x4000), 0x4000, (byte) 0, TaskMonitor.DUMMY, false);
		program.getMemory().createInitializedBlock("WIN1_ROM_00",
			space.getAddress(0x4000), 0x4000, (byte) 0, TaskMonitor.DUMMY, true);
		program.getOptions(Program.PROGRAM_INFO)
			.setString(TiCalculatorLoader.MODEL_PROPERTY, "TI-86");
		AddressSet vector = new AddressSet(start.add(0x38), start.add(0x3b));
		assertTrue(new DisassembleCommand(vector, vector).applyTo(program));
		assertTrue(new TiBankSwitchAnalyzer().added(program, vector, TaskMonitor.DUMMY,
			new MessageLog()));

		Instruction load = program.getListing().getInstructionAt(start.add(0x38));
		assertFalse(java.util.Arrays.stream(load.getReferencesFrom())
			.anyMatch(reference -> reference.getToAddress().getAddressSpace().isOverlaySpace()));
	}

	@Test
	public void invalidatesKnownPagesWhenMappingModeChanges() throws Exception {
		AddressSpace space = program.getAddressFactory().getDefaultAddressSpace();
		byte[] code = { 0x3e, 0x03, (byte) 0xd3, 0x06, 0x3e, 0x07,
			(byte) 0xd3, 0x04, 0x3a, 0x10, 0x40, (byte) 0xc9 };
		Address start = installCode(code, "TI-84 Plus");
		program.getMemory().createInitializedBlock("RESET_WIN1_ROM_3E",
			space.getAddress(0x4000), 0x4000, (byte) 0, TaskMonitor.DUMMY, false);
		program.getMemory().createInitializedBlock("WIN1_ROM_03",
			space.getAddress(0x4000), 0x4000, (byte) 0, TaskMonitor.DUMMY, true);
		analyze(start, code.length);

		Instruction load = program.getListing().getInstructionAt(start.add(8));
		assertFalse(java.util.Arrays.stream(load.getReferencesFrom())
			.anyMatch(reference -> reference.getToAddress().getAddressSpace().isOverlaySpace()));
	}

	@Test
	public void resolvesIndirectPortAndNonAccumulatorSourceUsedByTi82Rom() throws Exception {
		AddressSpace space = program.getAddressFactory().getDefaultAddressSpace();
		Address start = installCode(new byte[] { 0x06, (byte) 0x88, 0x0e, 0x02,
			(byte) 0xed, 0x41 }, "TI-82");
		var overlay = program.getMemory().createInitializedBlock("WIN2_RAM_01",
			space.getAddress(0x8000), 0x4000, (byte) 0, TaskMonitor.DUMMY, true);
		analyze(start, 6);

		Instruction out = program.getListing().getInstructionAt(start.add(4));
		assertTrue(java.util.Arrays.stream(out.getReferencesFrom())
			.anyMatch(reference -> overlay.getStart().equals(reference.getToAddress())));
		assertEquals("TI bank port 0x02 = 0x88 -> WIN2_RAM_01",
			out.getComment(CommentType.EOL));
	}

	@Test
	public void extractsHighAndLowBytesFromPcodeRegisterPair() throws Exception {
		AddressSpace space = program.getAddressFactory().getDefaultAddressSpace();
		Address start = installCode(new byte[] { 0x01, 0x02, (byte) 0x88,
			(byte) 0xed, 0x41 }, "TI-82");
		var overlay = program.getMemory().createInitializedBlock("WIN2_RAM_01",
			space.getAddress(0x8000), 0x4000, (byte) 0, TaskMonitor.DUMMY, true);
		analyze(start, 5);

		Instruction out = program.getListing().getInstructionAt(start.add(3));
		assertTrue(java.util.Arrays.stream(out.getReferencesFrom())
			.anyMatch(reference -> overlay.getStart().equals(reference.getToAddress())));
		assertEquals("TI bank port 0x02 = 0x88 -> WIN2_RAM_01",
			out.getComment(CommentType.EOL));
	}

	@Test
	public void resolvesAccumulatorArithmetic() throws Exception {
		AddressSpace space = program.getAddressFactory().getDefaultAddressSpace();
		Address start = installCode(new byte[] { (byte) 0xaf, (byte) 0xd3, 0x06 }, "TI-86");
		var overlay = program.getMemory().createInitializedBlock("WIN2_ROM_00",
			space.getAddress(0x8000), 0x4000, (byte) 0, TaskMonitor.DUMMY, true);
		analyze(start, 3);

		Instruction out = program.getListing().getInstructionAt(start.add(1));
		assertEquals(overlay.getStart(), out.getReferencesFrom()[0].getToAddress());
		assertEquals("TI bank port 0x06 = 0x00 -> WIN2_ROM_00",
			out.getComment(CommentType.EOL));
	}

	@Test
	public void resolvesAccumulatorRotationThroughPcode() throws Exception {
		AddressSpace space = program.getAddressFactory().getDefaultAddressSpace();
		Address start = installCode(new byte[] { 0x3e, (byte) 0x81, (byte) 0xcb, 0x07,
			(byte) 0xd3, 0x05 }, "TI-86");
		var overlay = program.getMemory().createInitializedBlock("WIN1_ROM_03",
			space.getAddress(0x4000), 0x4000, (byte) 0, TaskMonitor.DUMMY, true);
		analyze(start, 6);

		Instruction out = program.getListing().getInstructionAt(start.add(4));
		assertEquals(overlay.getStart(), out.getReferencesFrom()[0].getToAddress());
		assertEquals("TI bank port 0x05 = 0x03 -> WIN1_ROM_03",
			out.getComment(CommentType.EOL));
	}

	@Test
	public void mergesConstantsFromBothControlFlowPredecessors() throws Exception {
		AddressSpace space = program.getAddressFactory().getDefaultAddressSpace();
		Address start = installCode(new byte[] { 0x3e, 0x1f, 0x28, 0x02, 0x3e, 0x03,
			(byte) 0xd3, 0x05 }, "TI-86");
		var page3 = program.getMemory().createInitializedBlock("WIN1_ROM_03",
			space.getAddress(0x4000), 0x4000, (byte) 0, TaskMonitor.DUMMY, true);
		var page15 = program.getMemory().createInitializedBlock("WIN1_ROM_0F",
			space.getAddress(0x4000), 0x4000, (byte) 0, TaskMonitor.DUMMY, true);
		analyze(start, 8);

		Instruction out = program.getListing().getInstructionAt(start.add(6));
		assertEquals(Set.of(page3.getStart(), page15.getStart()),
			Set.of(out.getReferencesFrom()[0].getToAddress(),
				out.getReferencesFrom()[1].getToAddress()));
		assertTrue(out.getComment(CommentType.EOL).contains("0x03 or 0x1F"));
	}

	@Test
	public void annotatesDynamicPageWritesInsteadOfDroppingThem() throws Exception {
		Address start = installCode(new byte[] { 0x3a, 0x00, (byte) 0x80, (byte) 0xd3, 0x05 },
			"TI-86");
		program.getMemory().createInitializedBlock("RAM", start.getAddressSpace().getAddress(0x8000),
			1, (byte) 0, TaskMonitor.DUMMY, false);
		analyze(start, 5);

		Instruction out = program.getListing().getInstructionAt(start.add(3));
		assertEquals(0, out.getReferencesFrom().length);
		assertTrue(out.getComment(CommentType.EOL).contains("runtime byte"));
		assertTrue(out.getComment(CommentType.EOL).contains("0x8000"));
	}

	@Test
	public void constrainsRegisterIndirectRuntimeByteAfterMask() throws Exception {
		AddressSpace space = program.getAddressFactory().getDefaultAddressSpace();
		Address start = installCode(new byte[] { 0x1a, (byte) 0xe6, 0x1f,
			(byte) 0xd3, 0x06 }, "TI-84 Plus");
		var overlay = program.getMemory().createInitializedBlock("WIN1_ROM_03",
			space.getAddress(0x4000), 0x4000, (byte) 0, TaskMonitor.DUMMY, true);
		analyze(start, 5);

		Instruction out = program.getListing().getInstructionAt(start.add(3));
		assertTrue(java.util.Arrays.stream(out.getReferencesFrom())
			.anyMatch(reference -> overlay.getStart().equals(reference.getToAddress())));
		assertTrue(out.getComment(CommentType.EOL).contains("32 possible values"));
		assertTrue(out.getComment(CommentType.EOL).contains("runtime byte (DE)"));
	}

	@Test
	public void constrainsTransformedBankReadbackToKnownValues() throws Exception {
		AddressSpace space = program.getAddressFactory().getDefaultAddressSpace();
		Address start = installCode(new byte[] { (byte) 0xdb, 0x02, (byte) 0xe6, 0x47,
			(byte) 0xf6, (byte) 0x88, (byte) 0xd3, 0x02 }, "TI-82");
		var fixedPage = program.getMemory().createInitializedBlock("WIN2_RAM_01",
			space.getAddress(0x8000), 0x4000, (byte) 0, TaskMonitor.DUMMY, true);
		analyze(start, 8);

		Instruction out = program.getListing().getInstructionAt(start.add(6));
		assertEquals(fixedPage.getStart(), out.getReferencesFrom()[0].getToAddress());
		assertTrue(out.getComment(CommentType.EOL).contains("16 possible values"));
		assertTrue(out.getComment(CommentType.EOL).contains("bank port 0x02 readback"));
	}

	@Test
	public void readsConstantByteFromFixedRom() throws Exception {
		byte[] bytes = new byte[0x11];
		byte[] code = { 0x3a, 0x10, 0x00, (byte) 0xd3, 0x05, (byte) 0xc9 };
		System.arraycopy(code, 0, bytes, 0, code.length);
		bytes[0x10] = 0x03;
		Address start = installCode(bytes, "TI-86");
		program.getMemory().getBlock(start).setWrite(false);
		var overlay = program.getMemory().createInitializedBlock("WIN1_ROM_03",
			start.getAddressSpace().getAddress(0x4000), 0x4000, (byte) 0,
			TaskMonitor.DUMMY, true);
		AddressSet codeSet = new AddressSet(start, start.add(code.length - 1));
		assertTrue(new DisassembleCommand(codeSet, codeSet).applyTo(program));
		assertTrue(new TiBankSwitchAnalyzer().added(program, codeSet, TaskMonitor.DUMMY,
			new MessageLog()));

		Instruction out = program.getListing().getInstructionAt(start.add(3));
		assertEquals(overlay.getStart(), out.getReferencesFrom()[0].getToAddress());
		assertTrue(out.getComment(CommentType.EOL).contains("0x03 from ROM byte"));
	}

	@Test
	public void annotatesMappingModePortWithoutInventingPageReference() throws Exception {
		Address start = installCode(new byte[] { 0x3e, 0x07, (byte) 0xd3, 0x04 }, "TI-84 Plus");
		analyze(start, 4);

		Instruction out = program.getListing().getInstructionAt(start.add(2));
		assertEquals(0, out.getReferencesFrom().length);
		assertEquals("TI bank port 0x04 = 0x07 (mapping state changed)",
			out.getComment(CommentType.EOL));
	}

	@Test
	public void laterAsicHighPagePortIsNotTreatedAsPort6Alias() throws Exception {
		AddressSpace space = program.getAddressFactory().getDefaultAddressSpace();
		Address start = installCode(new byte[] { 0x3e, 0x21, (byte) 0xd3, 0x0e }, "TI-84 Plus");
		program.getMemory().createInitializedBlock("WIN1_ROM_21", space.getAddress(0x4000),
			0x4000, (byte) 0, TaskMonitor.DUMMY, true);
		analyze(start, 4);

		Instruction out = program.getListing().getInstructionAt(start.add(2));
		assertEquals(0, out.getReferencesFrom().length);
		assertEquals("TI bank port 0x0E = 0x21 (mapping state changed)",
			out.getComment(CommentType.EOL));
	}

	@Test
	public void recognizesBlockOutputToKnownBankPortAsDynamicWrite() throws Exception {
		Address start = installCode(new byte[] { 0x0e, 0x05, (byte) 0xed, (byte) 0xa3 }, "TI-86");
		analyze(start, 4);

		Instruction out = program.getListing().getInstructionAt(start.add(2));
		assertNotNull(out);
		assertEquals("TI bank port 0x05 = runtime byte (HL) (mapping state changed)",
			out.getComment(CommentType.EOL));
	}

	@Test
	public void tracksBankSavedOnStackAcrossCallAndRestoredBeforeReturn() throws Exception {
		Address start = installCode(new byte[] { (byte) 0xdb, 0x05, (byte) 0xf5,
			0x3e, 0x03, (byte) 0xd3, 0x05, (byte) 0xcd, 0x0e, 0x00,
			(byte) 0xf1, (byte) 0xd3, 0x05, (byte) 0xc9, (byte) 0xc9 }, "TI-86");
		AddressSet codeSet = new AddressSet(start, start.add(14));
		assertTrue(new DisassembleCommand(codeSet, codeSet).applyTo(program));
		assertTrue(new CreateFunctionCmd(start).applyTo(program));
		assertTrue(new TiBankSwitchAnalyzer().added(program, codeSet, TaskMonitor.DUMMY,
			new MessageLog()));

		Instruction restore = program.getListing().getInstructionAt(start.add(11));
		assertEquals("TI bank port 0x05 = saved bank port 0x05 (restores entry mapping)",
			restore.getComment(CommentType.EOL));
		assertEquals("TI bank mapping restored before return (port 0x05)",
			program.getListing().getInstructionAt(start.add(13)).getComment(CommentType.EOL));
		assertTrue(program.getListing().getFunctionAt(start).getRepeatableComment()
			.startsWith("TI bank effect: restores bank port 0x05"));
	}

	@Test
	public void tracksBankSavedInRegisterAndRestoredBeforeReturn() throws Exception {
		Address start = installCode(new byte[] { 0x06, 0x03, (byte) 0xdb, 0x06, 0x4f,
			0x78, (byte) 0xd3, 0x06, 0x79, (byte) 0xd3, 0x06, (byte) 0xc9 },
			"TI-84 Plus");
		analyze(start, 12);

		Instruction restore = program.getListing().getInstructionAt(start.add(9));
		assertEquals("TI bank port 0x06 = saved bank port 0x06 (restores entry mapping)",
			restore.getComment(CommentType.EOL));
	}

	@Test
	public void doesNotLeakCallerRegisterConstantsIntoCallee() throws Exception {
		Address start = installCode(new byte[] { 0x3e, 0x03, (byte) 0xcd, 0x08, 0x00,
			(byte) 0xc9, 0x00, 0x00, (byte) 0xd3, 0x05, (byte) 0xc9 }, "TI-86");
		analyze(start, 11);

		Instruction output = program.getListing().getInstructionAt(start.add(8));
		assertEquals("TI bank port 0x05 = dynamic (mapping state changed)",
			output.getComment(CommentType.EOL));
	}

	@Test
	public void summarizesSmallHelperReturnWithoutLeakingCallers() throws Exception {
		byte[] bytes = { (byte) 0xcd, 0x08, 0x00, (byte) 0xd3, 0x05, (byte) 0xc9,
			0x00, 0x00, (byte) 0xe6, 0x0f, (byte) 0xc9 };
		Address start = installCode(bytes, "TI-86");
		AddressSet codeSet = new AddressSet(start, start.add(bytes.length - 1));
		assertTrue(new DisassembleCommand(codeSet, codeSet).applyTo(program));
		assertTrue(new CreateFunctionCmd(start.add(8)).applyTo(program));
		var overlay = program.getMemory().createInitializedBlock("WIN1_ROM_03",
			start.getAddressSpace().getAddress(0x4000), 0x4000, (byte) 0,
			TaskMonitor.DUMMY, true);
		assertTrue(new TiBankSwitchAnalyzer().added(program, codeSet, TaskMonitor.DUMMY,
			new MessageLog()));

		Instruction out = program.getListing().getInstructionAt(start.add(3));
		assertTrue(java.util.Arrays.stream(out.getReferencesFrom())
			.anyMatch(reference -> overlay.getStart().equals(reference.getToAddress())));
		assertTrue(out.getComment(CommentType.EOL).contains("16 possible values"));
		assertTrue(out.getComment(CommentType.EOL).contains("return from"));
	}

	@Test
	public void discoversAndModelsSyntheticBankRestoreReturnStub() throws Exception {
		byte[] bytes = new byte[0x24];
		byte[] caller = { (byte) 0xdb, 0x06, (byte) 0xf5, 0x3a, 0x40, 0x00,
			(byte) 0xd3, 0x06, 0x21, 0x20, 0x00, (byte) 0xe5, 0x2a, 0x42, 0x00,
			(byte) 0xe9 };
		System.arraycopy(caller, 0, bytes, 0, caller.length);
		bytes[0x20] = (byte) 0xf1;
		bytes[0x21] = (byte) 0xd3;
		bytes[0x22] = 0x06;
		bytes[0x23] = (byte) 0xc9;
		Address start = installCode(bytes, "TI-84 Plus");
		AddressSet callerSet = new AddressSet(start, start.add(caller.length - 1));
		assertTrue(new DisassembleCommand(callerSet, callerSet).applyTo(program));
		assertNull(program.getListing().getInstructionAt(start.add(0x20)));
		assertTrue(new TiBankSwitchAnalyzer().added(program, callerSet, TaskMonitor.DUMMY,
			new MessageLog()));

		Address stub = start.add(0x20);
		assertNotNull("restore stub was not disassembled",
			program.getListing().getInstructionAt(stub));
		Function function = program.getListing().getFunctionAt(stub);
		assertNotNull(function);
		assertEquals("TI_BANK_RESTORE_06_0020", function.getName());
		assertTrue(function.getRepeatableComment().contains("saved entry value"));
		assertEquals(stub,
			program.getListing().getInstructionAt(start.add(8)).getReferencesFrom()[0]
				.getToAddress());
		assertTrue(program.getListing().getInstructionAt(start.add(11))
			.getComment(CommentType.EOL).startsWith("TI synthetic return to"));
		assertEquals("TI bank port 0x06 = saved entry bank (restores entry mapping)",
			program.getListing().getInstructionAt(stub.add(1)).getComment(CommentType.EOL));
		assertEquals("TI bank mapping restored before return (port 0x06)",
			program.getListing().getInstructionAt(stub.add(3)).getComment(CommentType.EOL));
	}

	@Test
	public void recognizesBankRestoredFromAnOlderStackFrame() throws Exception {
		Address start = installCode(new byte[] { (byte) 0xf1, (byte) 0xd3, 0x05,
			0x3a, 0x10, 0x00, (byte) 0xc9 }, "TI-85");
		analyze(start, 7);

		Instruction restore = program.getListing().getInstructionAt(start.add(1));
		assertEquals("TI bank port 0x05 = saved stack bank (restores saved mapping)",
			restore.getComment(CommentType.EOL));
		assertEquals("TI bank mapping restored before return (port 0x05)",
			program.getListing().getInstructionAt(start.add(6)).getComment(CommentType.EOL));
	}

	@Test
	public void recognizesTi83MappingRestoredAcrossPortsZeroAndTwo() throws Exception {
		Address start = installCode(new byte[] { (byte) 0xf1, (byte) 0xf5,
			(byte) 0xcb, 0x67, 0x28, 0x06, 0x3e, (byte) 0xd0, (byte) 0xd3, 0x00,
			0x18, 0x04, 0x3e, (byte) 0xc0, (byte) 0xd3, 0x00, (byte) 0xf1,
			(byte) 0xcb, (byte) 0xa7, (byte) 0xd3, 0x02, (byte) 0xc9 }, "TI-83");
		analyze(start, 22);

		Instruction restore = program.getListing().getInstructionAt(start.add(19));
		assertEquals("TI bank port 0x02 = saved stack bank (restores saved mapping)",
			restore.getComment(CommentType.EOL));
		assertEquals("TI bank mapping restored before return (ports 0x00, 0x02)",
			program.getListing().getInstructionAt(start.add(21)).getComment(CommentType.EOL));
	}

	private Address installCode(byte[] bytes, String model) throws Exception {
		Address start = program.getAddressFactory().getDefaultAddressSpace().getAddress(0);
		var code = program.getMemory().createInitializedBlock("RESET_WIN0_ROM_00", start,
			bytes.length, (byte) 0, TaskMonitor.DUMMY, false);
		code.setExecute(true);
		code.putBytes(start, bytes);
		program.getOptions(Program.PROGRAM_INFO)
			.setString(TiCalculatorLoader.MODEL_PROPERTY, model);
		return start;
	}

	private void analyze(Address start, int length) throws Exception {
		AddressSet codeSet = new AddressSet(start, start.add(length - 1));
		assertTrue(new DisassembleCommand(codeSet, codeSet).applyTo(program));
		assertTrue(new TiBankSwitchAnalyzer().added(program, codeSet, TaskMonitor.DUMMY,
			new MessageLog()));
	}
}
