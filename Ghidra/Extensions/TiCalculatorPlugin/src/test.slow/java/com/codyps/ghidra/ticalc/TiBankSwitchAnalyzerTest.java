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

import java.util.*;

import org.junit.*;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.SourceType;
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
	public void referencesTi86LinkPortForImmediateAndResolvedRegisterIo() throws Exception {
		byte[] bytes = { (byte) 0xed, 0x78, 0x0e, 7, (byte) 0xed, 0x78, (byte) 0xed, 0x79,
			(byte) 0xdb, 7, (byte) 0xd3, 7, (byte) 0xc9 };
		Address start = installCode(bytes, "TI-86");
		Address linkPort = program.getAddressFactory().getAddressSpace("io").getAddress(7);
		analyze(start, bytes.length);
		var references = program.getReferenceManager();
		assertNull(references.getReference(start, linkPort, Reference.MNEMONIC));
		assertEquals(RefType.READ,
			references.getReference(start.add(4), linkPort, Reference.MNEMONIC).getReferenceType());
		assertEquals(RefType.WRITE,
			references.getReference(start.add(6), linkPort, Reference.MNEMONIC).getReferenceType());
		assertEquals(RefType.READ,
			references.getReference(start.add(8), linkPort, 1).getReferenceType());
		assertEquals(RefType.WRITE,
			references.getReference(start.add(10), linkPort, 0).getReferenceType());
	}

	@Test
	public void rerunKeepsExistingCommentsAndReferencesAndRefreshesOwnedMarkup() throws Exception {
		byte[] bytes = { 0x3e, 3, (byte) 0xd3, 5, 0x3a, 0x10, 0x40, (byte) 0xc9 };
		Address start = installCode(bytes, "TI-86");
		Address window = start.add(0x4000);
		var bank3 = program.getMemory().createInitializedBlock("WIN1_ROM_03",
			window, 0x4000, (byte) 0, TaskMonitor.DUMMY, true);
		var bank4 = program.getMemory().createInitializedBlock("WIN1_ROM_04",
			window, 0x4000, (byte) 0, TaskMonitor.DUMMY, true);
		AddressSet code = new AddressSet(start, start.add(bytes.length - 1));
		assertTrue(new DisassembleCommand(code, code).applyTo(program));
		var listing = program.getListing();
		var references = program.getReferenceManager();
		Address output = start.add(2);
		Address read = start.add(4);
		Address unrelated = bank4.getStart().add(0x24);
		listing.getInstructionAt(output).setComment(CommentType.EOL, "TI bank notes from my testing");
		var existing = references.addMemoryReference(read, unrelated, RefType.DATA, SourceType.ANALYSIS, 1);
		references.setPrimary(existing, true);

		analyze(start, bytes.length);
		assertEquals("TI bank notes from my testing",
			listing.getInstructionAt(output).getComment(CommentType.EOL));
		assertTrue(references.getReference(read, unrelated, 1).isPrimary());
		assertNotNull(references.getReference(read, bank3.getStart().add(0x10), 1));
		listing.getInstructionAt(read).setComment(CommentType.EOL, "TI banked notes I added");

		listing.clearCodeUnits(start, start.add(1), false);
		program.getMemory().setByte(start.add(1), (byte) 4);
		analyze(start, bytes.length);
		assertEquals("TI bank notes from my testing",
			listing.getInstructionAt(output).getComment(CommentType.EOL));
		assertEquals("TI banked notes I added", listing.getInstructionAt(read).getComment(CommentType.EOL));
		assertTrue(references.getReference(read, unrelated, 1).isPrimary());
		assertNull(references.getReference(read, bank3.getStart().add(0x10), 1));
		assertNotNull(references.getReference(read, bank4.getStart().add(0x10), 1));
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
		TiBankedMemoryAccessInfo loadInfo =
			TiBankedMemoryAnalysis.getAccessInfo(program, load.getMinAddress()).orElseThrow();
		assertEquals(Set.of("ROM_03"), loadInfo.mapperState().get(1));
		assertEquals(1, loadInfo.accesses().size());
		assertEquals(TiBankedMemoryAccessInfo.Resolution.UNIQUE,
			loadInfo.accesses().get(0).resolution());
		assertEquals(TiBankedMemoryAccessInfo.Role.MEMORY,
			loadInfo.accesses().get(0).role());
		assertEquals(TiBankedMemoryAccessInfo.Reason.NONE,
			loadInfo.accesses().get(0).reason());
		assertEquals(List.of(0x4010), loadInfo.accesses().get(0).logicalAddresses());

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
	public void appliesExactMapperEffectFromCallee() throws Exception {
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
		var selected = program.getMemory().createInitializedBlock("WIN1_ROM_04",
			space.getAddress(0x4000), 0x4000, (byte) 0, TaskMonitor.DUMMY, true);
		AddressSet codeSet = new AddressSet(start, start.add(bytes.length - 1));
		assertTrue(new DisassembleCommand(codeSet, codeSet).applyTo(program));
		assertTrue(new CreateFunctionCmd(start.add(0x100)).applyTo(program));
		assertTrue(new TiBankSwitchAnalyzer().added(program, codeSet, TaskMonitor.DUMMY,
			new MessageLog()));

		Instruction load = program.getListing().getInstructionAt(start.add(7));
		assertTrue(java.util.Arrays.stream(load.getReferencesFrom())
			.anyMatch(reference -> selected.getStart().add(0x10).equals(reference.getToAddress())));
		assertEquals(Set.of("ROM_04"), TiBankedMemoryAnalysis.getAccessInfo(program,
			load.getMinAddress()).orElseThrow().mapperState().get(1));
	}

	@Test
	public void appliesExactMapperEffectThroughWrapperCallee() throws Exception {
		AddressSpace space = program.getAddressFactory().getDefaultAddressSpace();
		byte[] bytes = new byte[0x126];
		byte[] caller = { 0x3e, 0x03, (byte) 0xd3, 0x05, (byte) 0xcd, 0x00, 0x01,
			0x3a, 0x10, 0x40, (byte) 0xc9 };
		byte[] wrapper = { (byte) 0xcd, 0x20, 0x01, (byte) 0xc9 };
		byte[] helper = { 0x3e, 0x04, (byte) 0xd3, 0x05, (byte) 0xc9 };
		System.arraycopy(caller, 0, bytes, 0, caller.length);
		System.arraycopy(wrapper, 0, bytes, 0x100, wrapper.length);
		System.arraycopy(helper, 0, bytes, 0x120, helper.length);
		Address start = installCode(bytes, "TI-86");
		program.getMemory().createInitializedBlock("RESET_WIN1_ROM_00",
			space.getAddress(0x4000), 0x4000, (byte) 0, TaskMonitor.DUMMY, false);
		var selected = program.getMemory().createInitializedBlock("WIN1_ROM_04",
			space.getAddress(0x4000), 0x4000, (byte) 0, TaskMonitor.DUMMY, true);
		AddressSet codeSet = new AddressSet(start, start.add(bytes.length - 1));
		assertTrue(new DisassembleCommand(codeSet, codeSet).applyTo(program));
		assertTrue(new CreateFunctionCmd(start.add(0x100)).applyTo(program));
		assertTrue(new CreateFunctionCmd(start.add(0x120)).applyTo(program));
		assertTrue(new TiBankSwitchAnalyzer().added(program, codeSet, TaskMonitor.DUMMY,
			new MessageLog()));

		Instruction load = program.getListing().getInstructionAt(start.add(7));
		assertTrue(java.util.Arrays.stream(load.getReferencesFrom())
			.anyMatch(reference -> selected.getStart().add(0x10).equals(reference.getToAddress())));
		assertEquals(Set.of("ROM_04"), TiBankedMemoryAnalysis.getAccessInfo(program,
			load.getMinAddress()).orElseThrow().mapperState().get(1));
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
		var access = TiBankedMemoryAnalysis.getAccessInfo(program, store.getMinAddress())
				.orElseThrow().accesses().get(0);
		assertEquals(TiBankedMemoryAccessInfo.Kind.WRITE, access.kind());
		assertEquals(TiBankedMemoryAccessInfo.Resolution.UNIQUE, access.resolution());
		assertFalse(access.indirect());
	}

	@Test
	public void resolvesRegisterIndirectReadToSelectedOverlay() throws Exception {
		AddressSpace space = program.getAddressFactory().getDefaultAddressSpace();
		byte[] code = { 0x3e, 0x03, (byte) 0xd3, 0x05, 0x21, 0x10, 0x40, 0x7e,
			(byte) 0xc9 };
		Address start = installCode(code, "TI-86");
		program.getMemory().createInitializedBlock("RESET_WIN1_ROM_00",
			space.getAddress(0x4000), 0x4000, (byte) 0, TaskMonitor.DUMMY, false);
		var overlay = program.getMemory().createInitializedBlock("WIN1_ROM_03",
			space.getAddress(0x4000), 0x4000, (byte) 0, TaskMonitor.DUMMY, true);
		analyze(start, code.length);

		Instruction load = program.getListing().getInstructionAt(start.add(7));
		Address mapped = overlay.getStart().add(0x10);
		assertTrue(Arrays.stream(load.getReferencesFrom())
			.anyMatch(reference -> mapped.equals(reference.getToAddress()) &&
				reference.getReferenceType().isRead() &&
				reference.getReferenceType().isIndirect() && reference.isPrimary()));
		var access = TiBankedMemoryAnalysis.getAccessInfo(program, load.getMinAddress())
				.orElseThrow().accesses().get(0);
		assertTrue(access.indirect());
		assertEquals(1, access.operandIndex());
		assertEquals(List.of(0x4010), access.logicalAddresses());
		assertEquals(TiBankedMemoryAccessInfo.Resolution.UNIQUE, access.resolution());
		assertEquals(mapped, access.destinations().get(0).address(program));
	}

	@Test
	public void resolvesIndexedDisplacementAddressThroughPcode() throws Exception {
		AddressSpace space = program.getAddressFactory().getDefaultAddressSpace();
		byte[] code = { 0x3e, 0x03, (byte) 0xd3, 0x05, 0x00, (byte) 0xdd, 0x21, 0x08,
			0x40, (byte) 0xdd, 0x7e, 0x08, (byte) 0xc9 };
		Address start = installCode(code, "TI-86");
		program.getMemory().createInitializedBlock("RESET_WIN1_ROM_00",
			space.getAddress(0x4000), 0x4000, (byte) 0, TaskMonitor.DUMMY, false);
		var overlay = program.getMemory().createInitializedBlock("WIN1_ROM_03",
			space.getAddress(0x4000), 0x4000, (byte) 0, TaskMonitor.DUMMY, true);
		analyze(start, code.length);

		Instruction load = program.getListing().getInstructionAt(start.add(9));
		var access = TiBankedMemoryAnalysis.getAccessInfo(program, load.getMinAddress())
				.orElseThrow().accesses().get(0);
		assertEquals(1, access.operandIndex());
		assertEquals(List.of(0x4010), access.logicalAddresses());
		assertEquals(overlay.getStart().add(0x10), access.destinations().get(0).address(program));
	}

	@Test
	public void retainsEntryRelativeRegisterIndirectAccess() throws Exception {
		Address start = installCode(new byte[] { 0x7e, (byte) 0xc9 }, "TI-86");
		analyze(start, 2);

		var access = TiBankedMemoryAnalysis.getAccessInfo(program, start)
				.orElseThrow().accesses().get(0);
		assertTrue(access.indirect());
		assertEquals(TiBankedMemoryAccessInfo.Resolution.RELATIONAL, access.resolution());
		assertEquals(TiBankedMemoryAccessInfo.Role.MEMORY, access.role());
		assertEquals(TiBankedMemoryAccessInfo.Reason.SYMBOLIC_POINTER, access.reason());
		assertTrue(access.logicalAddresses().isEmpty());
		assertTrue(access.expressions().stream().anyMatch(value -> value.contains(".HL")));
		assertTrue(access.destinations().isEmpty());
	}

	@Test
	public void retainsRuntimeRegisterProvenanceWhenPointerValueIsUnknown() throws Exception {
		Address start = installCode(new byte[] { 0x2a, 0x00, (byte) 0xc0, 0x7e,
			(byte) 0xc9 }, "TI-86");
		program.getMemory().createUninitializedBlock("RAM_00",
			start.getAddressSpace().getAddress(0xc000), 0x4000, false).setWrite(true);
		analyze(start, 5);

		var access = TiBankedMemoryAnalysis.getAccessInfo(program, start.add(3))
			.orElseThrow().accesses().get(0);
		assertEquals(TiBankedMemoryAccessInfo.Resolution.RELATIONAL, access.resolution());
		assertEquals(TiBankedMemoryAccessInfo.Reason.SYMBOLIC_POINTER, access.reason());
		assertTrue(access.expressions().stream()
			.anyMatch(expression -> expression.contains("$runtime@ram:0003.HL")));
	}

	@Test
	public void distinguishesStackAndControlStackPcodeAccesses() throws Exception {
		Address start = installCode(new byte[] { (byte) 0xe5, (byte) 0xc9 }, "TI-86");
		analyze(start, 2);

		var push = TiBankedMemoryAnalysis.getAccessInfo(program, start).orElseThrow();
		assertTrue(push.accesses().stream()
			.anyMatch(access -> access.role() == TiBankedMemoryAccessInfo.Role.STACK &&
				access.resolution() == TiBankedMemoryAccessInfo.Resolution.RELATIONAL &&
				access.expressions().stream().anyMatch(value -> value.contains(".SP-0x2"))));
		var ret = TiBankedMemoryAnalysis.getAccessInfo(program, start.add(1)).orElseThrow();
		assertTrue(ret.accesses().stream()
			.anyMatch(access -> access.role() == TiBankedMemoryAccessInfo.Role.CONTROL_STACK &&
				access.resolution() == TiBankedMemoryAccessInfo.Resolution.RELATIONAL &&
				access.expressions().stream().anyMatch(value -> value.contains(".SP-0x2"))));
	}

	@Test
	public void recoversFunctionLocalStackWhenCallerStackIsUnknown() throws Exception {
		AddressSpace space = program.getAddressFactory().getDefaultAddressSpace();
		byte[] bytes = new byte[0x43];
		byte[] caller = { (byte) 0xed, 0x7b, 0x00, (byte) 0xc0,
			(byte) 0xcd, 0x40, 0x00, (byte) 0xc9 };
		System.arraycopy(caller, 0, bytes, 0, caller.length);
		bytes[0x40] = (byte) 0xe5;
		bytes[0x41] = (byte) 0xe1;
		bytes[0x42] = (byte) 0xc9;
		Address start = installCode(bytes, "TI-86");
		program.getMemory().createUninitializedBlock("RAM_00", space.getAddress(0xc000),
			0x4000, false).setWrite(true);
		AddressSet codeSet = new AddressSet(start, start.add(bytes.length - 1));
		assertTrue(new DisassembleCommand(codeSet, codeSet).applyTo(program));
		assertTrue(new CreateFunctionCmd(start.add(0x40)).applyTo(program));
		assertTrue(new TiBankSwitchAnalyzer().added(program, codeSet, TaskMonitor.DUMMY,
			new MessageLog()));

		var access = TiBankedMemoryAnalysis.getAccessInfo(program, start.add(0x40))
			.orElseThrow().accesses().stream()
			.filter(candidate -> candidate.role() == TiBankedMemoryAccessInfo.Role.STACK)
			.findFirst().orElseThrow();
		assertEquals(TiBankedMemoryAccessInfo.Resolution.RELATIONAL, access.resolution());
		assertTrue(access.expressions().stream()
			.anyMatch(expression -> expression.contains("$func@") && expression.contains(".SP-0x2")));
	}

	@Test
	public void retainsAllCandidateBanksAtControlFlowJoin() throws Exception {
		AddressSpace space = program.getAddressFactory().getDefaultAddressSpace();
		byte[] code = { 0x00, 0x28, 0x04, 0x3e, 0x03, 0x18, 0x02, 0x3e, 0x04,
			(byte) 0xd3, 0x05, 0x3a, 0x10, 0x40, (byte) 0xc9 };
		Address start = installCode(code, "TI-86");
		program.getMemory().createInitializedBlock("RESET_WIN1_ROM_00",
			space.getAddress(0x4000), 0x4000, (byte) 0, TaskMonitor.DUMMY, false);
		var page3 = program.getMemory().createInitializedBlock("WIN1_ROM_03",
			space.getAddress(0x4000), 0x4000, (byte) 0, TaskMonitor.DUMMY, true);
		var page4 = program.getMemory().createInitializedBlock("WIN1_ROM_04",
			space.getAddress(0x4000), 0x4000, (byte) 0, TaskMonitor.DUMMY, true);
		analyze(start, code.length);

		Instruction load = program.getListing().getInstructionAt(start.add(11));
		var access = TiBankedMemoryAnalysis.getAccessInfo(program, load.getMinAddress())
				.orElseThrow().accesses().get(0);
		assertEquals(TiBankedMemoryAccessInfo.Resolution.AMBIGUOUS, access.resolution());
		assertEquals(Set.of(page3.getStart().add(0x10), page4.getStart().add(0x10)),
			access.destinations().stream().map(destination -> destination.address(program))
				.collect(java.util.stream.Collectors.toSet()));
		assertEquals(2, Arrays.stream(load.getReferencesFrom())
			.filter(reference -> reference.getToAddress().getAddressSpace().isOverlaySpace())
			.count());
		assertFalse(Arrays.stream(load.getReferencesFrom())
			.filter(reference -> reference.getToAddress().getAddressSpace().isOverlaySpace())
			.anyMatch(Reference::isPrimary));
	}

	@Test
	public void splitsWordReadAcrossBankWindows() throws Exception {
		AddressSpace space = program.getAddressFactory().getDefaultAddressSpace();
		byte[] code = { 0x3e, 0x03, (byte) 0xd3, 0x05, 0x3e, 0x04, 0x00, (byte) 0xd3,
			0x06, 0x2a, (byte) 0xff, 0x7f, (byte) 0xc9 };
		Address start = installCode(code, "TI-86");
		program.getMemory().createInitializedBlock("RESET_WIN1_ROM_00",
			space.getAddress(0x4000), 0x4000, (byte) 0, TaskMonitor.DUMMY, false);
		program.getMemory().createInitializedBlock("RESET_WIN2_ROM_00",
			space.getAddress(0x8000), 0x4000, (byte) 0, TaskMonitor.DUMMY, false);
		var first = program.getMemory().createInitializedBlock("WIN1_ROM_03",
			space.getAddress(0x4000), 0x4000, (byte) 0, TaskMonitor.DUMMY, true);
		var second = program.getMemory().createInitializedBlock("WIN2_ROM_04",
			space.getAddress(0x8000), 0x4000, (byte) 0, TaskMonitor.DUMMY, true);
		analyze(start, code.length);

		Instruction load = program.getListing().getInstructionAt(start.add(9));
		var access = TiBankedMemoryAnalysis.getAccessInfo(program, load.getMinAddress())
				.orElseThrow().accesses().get(0);
		assertEquals(2, access.size());
		assertEquals(TiBankedMemoryAccessInfo.Resolution.UNIQUE, access.resolution());
		assertEquals(List.of(first.getEnd(), second.getStart()), access.destinations().stream()
			.map(destination -> destination.address(program)).toList());
		assertEquals(Set.of(first.getEnd(), second.getStart()), Arrays.stream(load.getReferencesFrom())
			.filter(reference -> reference.getToAddress().getAddressSpace().isOverlaySpace())
			.map(Reference::getToAddress).collect(java.util.stream.Collectors.toSet()));
	}

	@Test
	public void wrapsWordAccessAtEndOfZ80AddressSpace() throws Exception {
		Address start = installCode(new byte[] { 0x2a, (byte) 0xff, (byte) 0xff, (byte) 0xc9 },
			"TI-86");
		analyze(start, 4);

		var access = TiBankedMemoryAnalysis.getAccessInfo(program, start)
				.orElseThrow().accesses().get(0);
		assertEquals(TiBankedMemoryAccessInfo.Resolution.UNIQUE, access.resolution());
		assertEquals(List.of(0xffff, 0), access.destinations().stream()
			.map(TiBankedMemoryAccessInfo.ByteDestination::logicalAddress).toList());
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
		TiBankedMemoryAccessInfo info =
			TiBankedMemoryAnalysis.getAccessInfo(program, load.getMinAddress()).orElseThrow();
		assertEquals(Set.of("$entry"), info.mapperState().get(1));
		assertEquals(TiBankedMemoryAccessInfo.Resolution.RELATIONAL,
			info.accesses().get(0).resolution());
		assertEquals(TiBankedMemoryAccessInfo.Reason.SYMBOLIC_MAPPER,
			info.accesses().get(0).reason());
		assertEquals(List.of(0x4010), info.accesses().get(0).logicalAddresses());
		assertTrue(info.accesses().get(0).expressions().stream()
			.anyMatch(value -> value.contains("bank[$entry,win1,0x4010]")));
	}

	@Test
	public void recoversPointerSpilledThroughWritableRam() throws Exception {
		AddressSpace space = program.getAddressFactory().getDefaultAddressSpace();
		byte[] code = { 0x3e, 0x03, (byte) 0xd3, 0x05,
			0x21, 0x10, 0x40, 0x22, 0x00, (byte) 0xc1,
			0x21, 0x00, 0x00, 0x2a, 0x00, (byte) 0xc1, 0x7e, (byte) 0xc9 };
		Address start = installCode(code, "TI-86");
		program.getMemory().createInitializedBlock("RESET_WIN1_ROM_00",
			space.getAddress(0x4000), 0x4000, (byte) 0, TaskMonitor.DUMMY, false);
		var overlay = program.getMemory().createInitializedBlock("WIN1_ROM_03",
			space.getAddress(0x4000), 0x4000, (byte) 0, TaskMonitor.DUMMY, true);
		analyze(start, code.length);

		Instruction load = program.getListing().getInstructionAt(start.add(16));
		var access = TiBankedMemoryAnalysis.getAccessInfo(program, load.getMinAddress())
				.orElseThrow().accesses().get(0);
		assertEquals(TiBankedMemoryAccessInfo.Resolution.UNIQUE, access.resolution());
		assertEquals(List.of(0x4010), access.logicalAddresses());
		assertEquals(overlay.getStart().add(0x10), access.destinations().get(0).address(program));
	}

	@Test
	public void refinesBankWriteValueSpilledThroughWritableRam() throws Exception {
		AddressSpace space = program.getAddressFactory().getDefaultAddressSpace();
		byte[] code = { 0x3e, 0x03, 0x32, 0x00, (byte) 0xc1, (byte) 0xaf,
			0x3a, 0x00, (byte) 0xc1, (byte) 0xd3, 0x05, (byte) 0xc9 };
		Address start = installCode(code, "TI-86");
		var overlay = program.getMemory().createInitializedBlock("WIN1_ROM_03",
			space.getAddress(0x4000), 0x4000, (byte) 0, TaskMonitor.DUMMY, true);
		analyze(start, code.length);

		Instruction output = program.getListing().getInstructionAt(start.add(9));
		assertEquals("TI bank port 0x05 = 0x03 from abstract memory/stack value -> WIN1_ROM_03",
			output.getComment(CommentType.EOL));
		assertTrue(Arrays.stream(output.getReferencesFrom())
			.anyMatch(reference -> overlay.getStart().equals(reference.getToAddress())));
	}

	@Test
	public void refinesRamSpilledBankValueAfterCallAndReturn() throws Exception {
		AddressSpace space = program.getAddressFactory().getDefaultAddressSpace();
		byte[] code = new byte[0x42];
		byte[] caller = { 0x31, 0x00, (byte) 0xf0, 0x3e, 0x03, 0x32, 0x00, (byte) 0xc1,
			(byte) 0xcd, 0x40, 0x00,
			0x3a, 0x00, (byte) 0xc1, (byte) 0xd3, 0x05, (byte) 0xc9,
		};
		System.arraycopy(caller, 0, code, 0, caller.length);
		for (int vector = 0x10; vector <= 0x38; vector += 8) {
			code[vector] = (byte) 0xc9;
		}
		code[0x40] = (byte) 0xaf;
		code[0x41] = (byte) 0xc9;
		Address start = installCode(code, "TI-86");
		program.getMemory().createInitializedBlock("RAM_00", space.getAddress(0xc000),
			0x4000, (byte) 0, TaskMonitor.DUMMY, false).setWrite(true);
		var overlay = program.getMemory().createInitializedBlock("WIN1_ROM_03",
			space.getAddress(0x4000), 0x4000, (byte) 0, TaskMonitor.DUMMY, true);
		analyze(start, code.length);

		Instruction output = program.getListing().getInstructionAt(start.add(14));
		assertEquals("TI bank port 0x05 = 0x03 from abstract memory/stack value -> WIN1_ROM_03",
			output.getComment(CommentType.EOL));
		assertTrue(Arrays.stream(output.getReferencesFrom())
			.anyMatch(reference -> overlay.getStart().equals(reference.getToAddress())));
	}

	@Test
	public void doesNotKeepConcreteFlowForSymbolicInterruptBank() throws Exception {
		AddressSpace space = program.getAddressFactory().getDefaultAddressSpace();
		Address start = space.getAddress(0);
		byte[] bytes = new byte[0x3c];
		bytes[0x38] = (byte) 0xcd;
		bytes[0x39] = 0;
		bytes[0x3a] = 0x40;
		bytes[0x3b] = (byte) 0xc9;
		var code = program.getMemory().createInitializedBlock("RESET_WIN0_ROM_00", start,
			bytes.length, (byte) 0, TaskMonitor.DUMMY, false);
		code.setExecute(true);
		code.putBytes(start, bytes);
		program.getMemory().createInitializedBlock("RESET_WIN1_ROM_00",
			space.getAddress(0x4000), 0x4000, (byte) 0xff, TaskMonitor.DUMMY, false);
		program.getOptions(Program.PROGRAM_INFO)
			.setString(TiCalculatorLoader.MODEL_PROPERTY, "TI-86");
		AddressSet vector = new AddressSet(start.add(0x38), start.add(0x3b));
		assertTrue(new DisassembleCommand(vector, vector).applyTo(program));
		assertTrue(new TiBankSwitchAnalyzer().added(program, vector, TaskMonitor.DUMMY,
			new MessageLog()));

		Instruction call = program.getListing().getInstructionAt(start.add(0x38));
		assertFalse(Arrays.stream(call.getReferencesFrom())
			.anyMatch(reference -> reference.getToAddress().equals(space.getAddress(0x4000))));
		assertNull(program.getListing().getInstructionAt(space.getAddress(0x4000)));
	}

	@Test
	public void retainsSymbolicAlternativeWhenMergedWithConcreteBank() throws Exception {
		AddressSpace space = program.getAddressFactory().getDefaultAddressSpace();
		Address start = space.getAddress(0);
		byte[] bytes = new byte[0x3c];
		byte[] reset = { 0x3e, 0x03, (byte) 0xd3, 0x05, (byte) 0xc3, 0x38, 0x00 };
		System.arraycopy(reset, 0, bytes, 0, reset.length);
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
		var concrete = program.getMemory().createInitializedBlock("WIN1_ROM_03",
			space.getAddress(0x4000), 0x4000, (byte) 0, TaskMonitor.DUMMY, true);
		program.getOptions(Program.PROGRAM_INFO)
			.setString(TiCalculatorLoader.MODEL_PROPERTY, "TI-86");
		AddressSet codeSet = new AddressSet(start, start.add(bytes.length - 1));
		assertTrue(new DisassembleCommand(codeSet, codeSet).applyTo(program));
		assertTrue(new TiBankSwitchAnalyzer().added(program, codeSet, TaskMonitor.DUMMY,
			new MessageLog()));

		Instruction load = program.getListing().getInstructionAt(start.add(0x38));
		TiBankedMemoryAccessInfo info =
			TiBankedMemoryAnalysis.getAccessInfo(program, load.getMinAddress()).orElseThrow();
		assertEquals(Set.of("$entry", "ROM_03"), info.mapperState().get(1));
		var access = info.accesses().get(0);
		assertEquals(TiBankedMemoryAccessInfo.Resolution.RELATIONAL, access.resolution());
		assertEquals(TiBankedMemoryAccessInfo.Reason.SYMBOLIC_MAPPER, access.reason());
		assertTrue(access.expressions().contains("bank[$entry,win1,0x4010]"));
		assertTrue(access.destinations().stream()
			.anyMatch(destination -> concrete.getStart().add(0x10).equals(destination.address(program))));
		assertTrue(Arrays.stream(load.getReferencesFrom())
			.noneMatch(reference -> reference.isPrimary() &&
				concrete.getStart().add(0x10).equals(reference.getToAddress())));
	}

	@Test
	public void softwareRstInheritsCallerMapperState() throws Exception {
		AddressSpace space = program.getAddressFactory().getDefaultAddressSpace();
		byte[] code = new byte[0x0c];
		byte[] reset = { 0x3e, 0x03, (byte) 0xd3, 0x05, (byte) 0xcf, (byte) 0xc9 };
		System.arraycopy(reset, 0, code, 0, reset.length);
		code[0x08] = 0x3a;
		code[0x09] = 0x10;
		code[0x0a] = 0x40;
		code[0x0b] = (byte) 0xc9;
		Address start = installCode(code, "TI-86");
		program.getMemory().createInitializedBlock("RESET_WIN1_ROM_00",
			space.getAddress(0x4000), 0x4000, (byte) 0, TaskMonitor.DUMMY, false);
		var selected = program.getMemory().createInitializedBlock("WIN1_ROM_03",
			space.getAddress(0x4000), 0x4000, (byte) 0, TaskMonitor.DUMMY, true);
		analyze(start, code.length);

		Instruction load = program.getListing().getInstructionAt(start.add(0x08));
		var access = TiBankedMemoryAnalysis.getAccessInfo(program, load.getMinAddress())
				.orElseThrow().accesses().get(0);
		assertEquals(TiBankedMemoryAccessInfo.Resolution.UNIQUE, access.resolution());
		assertEquals(TiBankedMemoryAccessInfo.Reason.NONE, access.reason());
		assertEquals(selected.getStart().add(0x10), access.destinations().get(0).address(program));
	}

	@Test
	public void recomputesKnownPagesFromLatchesWhenMappingModeChanges() throws Exception {
		AddressSpace space = program.getAddressFactory().getDefaultAddressSpace();
		byte[] code = { 0x3e, 0x03, (byte) 0xd3, 0x06, 0x3e, 0x07,
			(byte) 0xd3, 0x04, 0x3a, 0x10, 0x40, (byte) 0xc9 };
		Address start = installCode(code, "TI-84 Plus");
		program.getMemory().createInitializedBlock("RESET_WIN1_ROM_3E",
			space.getAddress(0x4000), 0x4000, (byte) 0, TaskMonitor.DUMMY, false);
		var selected = program.getMemory().createInitializedBlock("WIN1_ROM_02",
			space.getAddress(0x4000), 0x4000, (byte) 0, TaskMonitor.DUMMY, true);
		analyze(start, code.length);

		Instruction load = program.getListing().getInstructionAt(start.add(8));
		assertTrue(java.util.Arrays.stream(load.getReferencesFrom())
			.anyMatch(reference -> selected.getStart().add(0x10).equals(reference.getToAddress())));
		var access = TiBankedMemoryAnalysis.getAccessInfo(program, load.getMinAddress())
				.orElseThrow().accesses().get(0);
		assertEquals(TiBankedMemoryAccessInfo.Resolution.UNIQUE, access.resolution());
		assertEquals(TiBankedMemoryAccessInfo.Reason.NONE, access.reason());
	}

	@Test
	public void ti82ModeWriteReusesRetainedPort2Latch() throws Exception {
		AddressSpace space = program.getAddressFactory().getDefaultAddressSpace();
		byte[] code = { 0x3e, 0x02, (byte) 0xd3, 0x02, 0x3e, 0x01,
			(byte) 0xd3, 0x04, 0x3a, 0x10, 0x40, (byte) 0xc9 };
		Address start = installCode(code, "TI-82");
		program.getMemory().createInitializedBlock("RESET_WIN1_ROM_00",
			space.getAddress(0x4000), 0x4000, (byte) 0, TaskMonitor.DUMMY, false);
		var selected = program.getMemory().createInitializedBlock("WIN1_ROM_02",
			space.getAddress(0x4000), 0x4000, (byte) 0, TaskMonitor.DUMMY, true);
		analyze(start, code.length);

		var access = TiBankedMemoryAnalysis.getAccessInfo(program, start.add(8))
			.orElseThrow().accesses().get(0);
		assertEquals(TiBankedMemoryAccessInfo.Resolution.UNIQUE, access.resolution());
		assertEquals(selected.getStart().add(0x10), access.destinations().get(0).address(program));
	}

	@Test
	public void ti83PortZeroHighBankBitRecomputesRetainedPort2Latch() throws Exception {
		AddressSpace space = program.getAddressFactory().getDefaultAddressSpace();
		byte[] code = { 0x3e, 0x10, (byte) 0xd3, 0x00, 0x3e, 0x02,
			(byte) 0xd3, 0x02, (byte) 0xaf, (byte) 0xd3, 0x04,
			0x3a, 0x10, 0x40, (byte) 0xc9 };
		Address start = installCode(code, "TI-83");
		program.getMemory().createInitializedBlock("RESET_WIN1_ROM_00",
			space.getAddress(0x4000), 0x4000, (byte) 0, TaskMonitor.DUMMY, false);
		var selected = program.getMemory().createInitializedBlock("WIN1_ROM_0A",
			space.getAddress(0x4000), 0x4000, (byte) 0, TaskMonitor.DUMMY, true);
		analyze(start, code.length);

		var access = TiBankedMemoryAnalysis.getAccessInfo(program, start.add(11))
			.orElseThrow().accesses().get(0);
		assertEquals(TiBankedMemoryAccessInfo.Resolution.UNIQUE, access.resolution());
		assertEquals(selected.getStart().add(0x10), access.destinations().get(0).address(program));
	}

	@Test
	public void normalFlashModeUsesAllThreeRetainedPageLatches() throws Exception {
		AddressSpace space = program.getAddressFactory().getDefaultAddressSpace();
		byte[] mapperCode = { 0x3e, 0x03, (byte) 0xd3, 0x06,
			0x3e, 0x04, (byte) 0xd3, 0x07,
			0x3e, 0x02, (byte) 0xd3, 0x05,
			(byte) 0xaf, (byte) 0xd3, 0x04,
			0x3a, 0x10, 0x40, 0x3a, 0x10, (byte) 0x80,
			0x3a, 0x10, (byte) 0xc0, (byte) 0xc9 };
		byte[] code = new byte[0x100 + mapperCode.length];
		code[0] = (byte) 0xc3;
		code[1] = 0;
		code[2] = 1;
		System.arraycopy(mapperCode, 0, code, 0x100, mapperCode.length);
		Address start = installCode(code, "TI-84 Plus");
		program.getMemory().createInitializedBlock("RESET_WIN1_ROM_3E",
			space.getAddress(0x4000), 0x4000, (byte) 0, TaskMonitor.DUMMY, false);
		program.getMemory().createInitializedBlock("RESET_WIN2_ROM_3F",
			space.getAddress(0x8000), 0x4000, (byte) 0, TaskMonitor.DUMMY, false);
		program.getMemory().createInitializedBlock("RESET_WIN3_ROM_3F",
			space.getAddress(0xc000), 0x4000, (byte) 0, TaskMonitor.DUMMY, false);
		var pageA = program.getMemory().createInitializedBlock("WIN1_ROM_03",
			space.getAddress(0x4000), 0x4000, (byte) 0, TaskMonitor.DUMMY, true);
		var pageB = program.getMemory().createInitializedBlock("WIN2_ROM_04",
			space.getAddress(0x8000), 0x4000, (byte) 0, TaskMonitor.DUMMY, true);
		var pageC = program.getMemory().createUninitializedBlock("WIN3_RAM_02",
			space.getAddress(0xc000), 0x4000, true);
		analyze(start, code.length);

		assertEquals(pageA.getStart().add(0x10), TiBankedMemoryAnalysis.getAccessInfo(program,
			start.add(0x100 + 15)).orElseThrow().accesses().get(0).destinations().get(0)
				.address(program));
		assertEquals(pageB.getStart().add(0x10), TiBankedMemoryAnalysis.getAccessInfo(program,
			start.add(0x100 + 18)).orElseThrow().accesses().get(0).destinations().get(0)
				.address(program));
		assertEquals(pageC.getStart().add(0x10), TiBankedMemoryAnalysis.getAccessInfo(program,
			start.add(0x100 + 21)).orElseThrow().accesses().get(0).destinations().get(0)
				.address(program));
	}

	@Test
	public void mapperChangingCalleeOnlyClobbersAffectedWindow() throws Exception {
		AddressSpace space = program.getAddressFactory().getDefaultAddressSpace();
		byte[] bytes = new byte[0x106];
		byte[] caller = { 0x3e, 0x03, (byte) 0xd3, 0x05, (byte) 0xcd, 0x00, 0x01,
			0x3a, 0x10, 0x40, (byte) 0xc9 };
		byte[] callee = { 0x3e, 0x04, (byte) 0xd3, 0x06, (byte) 0xc9 };
		System.arraycopy(caller, 0, bytes, 0, caller.length);
		System.arraycopy(callee, 0, bytes, 0x100, callee.length);
		Address start = installCode(bytes, "TI-86");
		program.getMemory().createInitializedBlock("RESET_WIN1_ROM_00",
			space.getAddress(0x4000), 0x4000, (byte) 0, TaskMonitor.DUMMY, false);
		var selected = program.getMemory().createInitializedBlock("WIN1_ROM_03",
			space.getAddress(0x4000), 0x4000, (byte) 0, TaskMonitor.DUMMY, true);
		AddressSet codeSet = new AddressSet(start, start.add(bytes.length - 1));
		assertTrue(new DisassembleCommand(codeSet, codeSet).applyTo(program));
		assertTrue(new CreateFunctionCmd(start.add(0x100)).applyTo(program));
		assertTrue(new TiBankSwitchAnalyzer().added(program, codeSet, TaskMonitor.DUMMY,
			new MessageLog()));

		var access = TiBankedMemoryAnalysis.getAccessInfo(program, start.add(7))
			.orElseThrow().accesses().get(0);
		assertEquals(selected.getStart().add(0x10),
			access.destinations().get(0).address(program));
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
	public void retainsDynamicMapperAsBankQualifiedRelationship() throws Exception {
		Address start = installCode(new byte[] { 0x3a, 0x00, (byte) 0x80,
			(byte) 0xd3, 0x05, 0x3a, 0x10, 0x40, (byte) 0xc9 }, "TI-86");
		AddressSpace space = start.getAddressSpace();
		program.getMemory().createInitializedBlock("RESET_WIN1_ROM_00",
			space.getAddress(0x4000), 0x4000, (byte) 0, TaskMonitor.DUMMY, false);
		program.getMemory().createUninitializedBlock("RAM", space.getAddress(0x8000),
			1, false).setWrite(true);
		analyze(start, 9);

		var access = TiBankedMemoryAnalysis.getAccessInfo(program, start.add(5))
			.orElseThrow().accesses().get(0);
		assertEquals(TiBankedMemoryAccessInfo.Resolution.RELATIONAL, access.resolution());
		assertEquals(TiBankedMemoryAccessInfo.Reason.SYMBOLIC_MAPPER, access.reason());
		assertEquals(Set.of("$dynamic{p05:mem@0x8000}"), TiBankedMemoryAnalysis.getAccessInfo(program,
			start.add(5)).orElseThrow().mapperState().get(1));
		assertTrue(access.expressions().stream()
			.anyMatch(expression ->
				expression.contains("bank[$dynamic{p05:mem@0x8000},win1,0x4010]")));
	}

	@Test
	public void retainsDynamicBankSelectorRegisterInMapperState() throws Exception {
		AddressSpace space = program.getAddressFactory().getDefaultAddressSpace();
		Address start = installCode(new byte[] { 0x1a, (byte) 0xd3, 0x05,
			0x3a, 0x10, 0x40, (byte) 0xc9 }, "TI-86");
		program.getMemory().createInitializedBlock("RESET_WIN1_ROM_00",
			space.getAddress(0x4000), 0x4000, (byte) 0, TaskMonitor.DUMMY, false);
		analyze(start, 7);

		var info = TiBankedMemoryAnalysis.getAccessInfo(program, start.add(3)).orElseThrow();
		assertEquals(Set.of("$dynamic{p05:DE}"), info.mapperState().get(1));
		assertTrue(info.accesses().get(0).expressions().stream()
			.anyMatch(expression -> expression.contains("$dynamic{p05:DE}")));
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
		Address start = installCode(new byte[] { 0x3e, 0x21, (byte) 0xd3, 0x0e,
			0x3a, 0x10, 0x40, (byte) 0xc9 }, "TI-84 Plus");
		program.getMemory().createInitializedBlock("WIN1_ROM_21", space.getAddress(0x4000),
			0x4000, (byte) 0, TaskMonitor.DUMMY, true);
		analyze(start, 8);

		Instruction out = program.getListing().getInstructionAt(start.add(2));
		assertEquals(0, out.getReferencesFrom().length);
		assertEquals("TI bank port 0x0E = 0x21 (mapping state changed)",
			out.getComment(CommentType.EOL));
		var accessInfo = TiBankedMemoryAnalysis.getAccessInfo(program, start.add(4)).orElseThrow();
		assertEquals(Set.of("ROM_3E"), accessInfo.mapperState().get(1));
		assertNotEquals(TiBankedMemoryAccessInfo.Reason.SYMBOLIC_MAPPER,
			accessInfo.accesses().get(0).reason());
	}

	@Test
	public void unknownHighPageWriteDoesNotEraseLowLatchAcrossModeChange() throws Exception {
		byte[] bytes = { 0x3e, 3, (byte) 0xd3, 6, (byte) 0xdb, 1,
			(byte) 0xd3, 0x0e, (byte) 0xd3, 0x0f, 0x3e, 0, (byte) 0xd3, 4,
			0x3a, 0x10, 0x40, (byte) 0xc9 };
		Address start = installCode(bytes, "TI-84 Plus");
		analyze(start, bytes.length);
		var info = TiBankedMemoryAnalysis.getAccessInfo(program, start.add(14)).orElseThrow();
		assertEquals(Set.of("ROM_03"), info.mapperState().get(1));
	}

	@Test
	public void reportsMappedButUndecodedRamTarget() throws Exception {
		byte[] bytes = { (byte) 0xc3, 0, (byte) 0xc1 };
		Address start = installCode(bytes, "TI-86");
		program.getMemory().createUninitializedBlock("runtime", start.getAddressSpace().getAddress(0xc000),
			0x4000, false).setWrite(true);
		analyze(start, bytes.length);
		assertTrue(TiBankedMemoryAnalysis.stringMap(program, TiBankedMemoryAnalysis.FLOW_FRONTIERS)
			.getString(start).contains("UNDECODED_WRITABLE_TARGET:ram:c100"));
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
		assertEquals("TI bank port 0x05 = saved bank port 0x05 (restores saved selector; mapping requires save-site proof)",
			restore.getComment(CommentType.EOL));
		assertEquals("TI bank mapping restored before return (port 0x05)",
			program.getListing().getInstructionAt(start.add(13)).getComment(CommentType.EOL));
		assertTrue(program.getListing().getFunctionAt(start).getRepeatableComment()
			.startsWith("TI bank effect: contains a saved-selector write to bank port 0x05"));
	}

	@Test
	public void restoringOneBankPortPreservesOtherSelectedWindows() throws Exception {
		AddressSpace space = program.getAddressFactory().getDefaultAddressSpace();
		byte[] code = { 0x3e, 0x04, (byte) 0xd3, 0x06, (byte) 0xdb, 0x05,
			(byte) 0xf5, 0x3e, 0x03, (byte) 0xd3, 0x05, (byte) 0xf1,
			(byte) 0xd3, 0x05, 0x3a, 0x10, (byte) 0x80, (byte) 0xc9 };
		Address start = installCode(code, "TI-86");
		program.getMemory().createInitializedBlock("RESET_WIN2_ROM_00",
			space.getAddress(0x8000), 0x4000, (byte) 0, TaskMonitor.DUMMY, false);
		var selected = program.getMemory().createInitializedBlock("WIN2_ROM_04",
			space.getAddress(0x8000), 0x4000, (byte) 0, TaskMonitor.DUMMY, true);
		analyze(start, code.length);

		var access = TiBankedMemoryAnalysis.getAccessInfo(program, start.add(14))
			.orElseThrow().accesses().get(0);
		assertEquals(TiBankedMemoryAccessInfo.Resolution.UNIQUE, access.resolution());
		assertEquals(selected.getStart().add(0x10), access.destinations().get(0).address(program));
	}

	@Test
	public void tracksBankSavedInRegisterAndRestoredBeforeReturn() throws Exception {
		Address start = installCode(new byte[] { 0x06, 0x03, (byte) 0xdb, 0x06, 0x4f,
			0x78, (byte) 0xd3, 0x06, 0x79, (byte) 0xd3, 0x06, (byte) 0xc9 },
			"TI-84 Plus");
		analyze(start, 12);

		Instruction restore = program.getListing().getInstructionAt(start.add(9));
		assertEquals("TI bank port 0x06 = saved bank port 0x06 (restores saved selector; mapping requires save-site proof)",
			restore.getComment(CommentType.EOL));
	}

	@Test
	public void forwardExecutionCarriesSoleCallerConstantIntoSoftwareRstTarget() throws Exception {
		Address start = installCode(new byte[] { 0x3e, 0x03, (byte) 0xcd, 0x08, 0x00,
			(byte) 0xc9, 0x00, 0x00, (byte) 0xd3, 0x05, (byte) 0xc9 }, "TI-86");
		analyze(start, 11);

		Instruction output = program.getListing().getInstructionAt(start.add(8));
		assertTrue(output.getComment(CommentType.EOL).startsWith(
			"TI bank port 0x05 = 0x03 from abstract memory/stack value"));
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
		assertTrue(function.getRepeatableComment().contains("whole-function preservation is not implied"));
		assertEquals(stub,
			program.getListing().getInstructionAt(start.add(8)).getReferencesFrom()[0]
				.getToAddress());
		assertTrue(program.getListing().getInstructionAt(start.add(11))
			.getComment(CommentType.EOL).startsWith("TI synthetic return to"));
		assertEquals("TI bank port 0x06 = saved entry bank (restores saved selector; mapping requires save-site proof)",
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
		assertEquals("TI bank port 0x05 = saved stack bank (restores saved selector; mapping requires save-site proof)",
			restore.getComment(CommentType.EOL));
		assertEquals("TI bank mapping restored before return (port 0x05)",
			program.getListing().getInstructionAt(start.add(6)).getComment(CommentType.EOL));
	}

	@Test
	public void boundsNestedStackValueRecovery() throws Exception {
		byte[] code = new byte[3 + 2 * 40 + 3];
		int offset = 0;
		code[offset++] = 0x3e;
		code[offset++] = 0x03;
		code[offset++] = (byte) 0xf5;
		for (int i = 0; i < 40; i++) {
			code[offset++] = (byte) 0xf1;
			code[offset++] = (byte) 0xf5;
		}
		code[offset++] = (byte) 0xf1;
		code[offset++] = (byte) 0xd3;
		code[offset] = 0x05;
		Address start = installCode(code, "TI-86");
		analyze(start, code.length);

		Instruction output = program.getListing().getInstructionAt(start.add(code.length - 2));
		assertNotNull(output);
		assertTrue(output.getComment(CommentType.EOL).startsWith("TI bank port 0x05 = "));
	}

	@Test
	public void recognizesTi83MappingRestoredAcrossPortsZeroAndTwo() throws Exception {
		Address start = installCode(new byte[] { (byte) 0xf1, (byte) 0xf5,
			(byte) 0xcb, 0x67, 0x28, 0x06, 0x3e, (byte) 0xd0, (byte) 0xd3, 0x00,
			0x18, 0x04, 0x3e, (byte) 0xc0, (byte) 0xd3, 0x00, (byte) 0xf1,
			(byte) 0xcb, (byte) 0xa7, (byte) 0xd3, 0x02, (byte) 0xc9 }, "TI-83");
		analyze(start, 22);

		Instruction restore = program.getListing().getInstructionAt(start.add(19));
		assertEquals("TI bank port 0x02 = saved stack bank (restores saved selector; mapping requires save-site proof)",
			restore.getComment(CommentType.EOL));
		assertEquals("TI bank mapping restored before return (ports 0x00, 0x02)",
			program.getListing().getInstructionAt(start.add(21)).getComment(CommentType.EOL));
	}

	@Test
	public void passesConcreteIyIntoCallTarget() throws Exception {
		byte[] bytes = new byte[0x15];
		byte[] caller = { (byte) 0xfd, 0x21, (byte) 0xf0, (byte) 0x89,
			(byte) 0xcd, 0x10, 0x00, (byte) 0xc9 };
		byte[] callee = { (byte) 0xfd, 0x7e, 0x01, (byte) 0xc9 };
		System.arraycopy(caller, 0, bytes, 0, caller.length);
		System.arraycopy(callee, 0, bytes, 0x10, callee.length);
		Address start = installCode(bytes, "TI-83 Plus");
		analyze(start, bytes.length);

		var access = TiBankedMemoryAnalysis.getAccessInfo(program, start.add(0x10))
				.orElseThrow().accesses().get(0);
		assertEquals(List.of(0x89f1), access.logicalAddresses());
	}

	@Test
	public void preservesIyAcrossNestedPreservingCalls() throws Exception {
		byte[] bytes = new byte[0x22];
		byte[] caller = { (byte) 0xfd, 0x21, (byte) 0xf0, (byte) 0x89,
			(byte) 0xcd, 0x10, 0x00, (byte) 0xfd, 0x7e, 0x02, (byte) 0xc9 };
		byte[] callee = { (byte) 0xcd, 0x20, 0x00, (byte) 0xc9 };
		bytes[0x20] = 0x00;
		bytes[0x21] = (byte) 0xc9;
		System.arraycopy(caller, 0, bytes, 0, caller.length);
		System.arraycopy(callee, 0, bytes, 0x10, callee.length);
		Address start = installCode(bytes, "TI-83 Plus");
		AddressSet codeSet = new AddressSet(start, start.add(bytes.length - 1));
		assertTrue(new DisassembleCommand(codeSet, codeSet).applyTo(program));
		assertTrue(new CreateFunctionCmd(start.add(0x10)).applyTo(program));
		assertTrue(new CreateFunctionCmd(start.add(0x20)).applyTo(program));
		assertTrue(new TiBankSwitchAnalyzer().added(program, codeSet, TaskMonitor.DUMMY,
			new MessageLog()));

		var access = TiBankedMemoryAnalysis.getAccessInfo(program, start.add(7))
				.orElseThrow().accesses().get(0);
		assertEquals(List.of(0x89f2), access.logicalAddresses());
	}

	@Test
	public void recognizesIyRestoredFromFunctionStack() throws Exception {
		byte[] bytes = new byte[0x19];
		byte[] caller = { (byte) 0xfd, 0x21, (byte) 0xf0, (byte) 0x89,
			(byte) 0xcd, 0x10, 0x00, (byte) 0xfd, 0x7e, 0x03, (byte) 0xc9 };
		byte[] callee = { (byte) 0xfd, (byte) 0xe5, (byte) 0xfd, 0x21, 0x34, 0x12,
			(byte) 0xfd, (byte) 0xe1, (byte) 0xc9 };
		System.arraycopy(caller, 0, bytes, 0, caller.length);
		System.arraycopy(callee, 0, bytes, 0x10, callee.length);
		Address start = installCode(bytes, "TI-83 Plus");
		AddressSet codeSet = new AddressSet(start, start.add(bytes.length - 1));
		assertTrue(new DisassembleCommand(codeSet, codeSet).applyTo(program));
		assertTrue(new CreateFunctionCmd(start.add(0x10)).applyTo(program));
		assertTrue(new TiBankSwitchAnalyzer().added(program, codeSet, TaskMonitor.DUMMY,
			new MessageLog()));

		var access = TiBankedMemoryAnalysis.getAccessInfo(program, start.add(7))
				.orElseThrow().accesses().get(0);
		assertEquals(List.of(0x89f3), access.logicalAddresses());
	}

	@Test
	public void propagatesConstantIyReturnedByCallee() throws Exception {
		byte[] bytes = new byte[0x15];
		byte[] caller = { (byte) 0xcd, 0x10, 0x00, (byte) 0xfd, 0x7e, 0x01,
			(byte) 0xc9 };
		byte[] callee = { (byte) 0xfd, 0x21, 0x34, 0x12, (byte) 0xc9 };
		System.arraycopy(caller, 0, bytes, 0, caller.length);
		System.arraycopy(callee, 0, bytes, 0x10, callee.length);
		Address start = installCode(bytes, "TI-86");
		AddressSet codeSet = new AddressSet(start, start.add(bytes.length - 1));
		assertTrue(new DisassembleCommand(codeSet, codeSet).applyTo(program));
		assertTrue(new CreateFunctionCmd(start.add(0x10)).applyTo(program));
		assertTrue(new TiBankSwitchAnalyzer().added(program, codeSet, TaskMonitor.DUMMY,
			new MessageLog()));

		var access = TiBankedMemoryAnalysis.getAccessInfo(program, start.add(3))
				.orElseThrow().accesses().get(0);
		assertEquals(List.of(0x1235), access.logicalAddresses());
	}

	@Test
	public void propagatesConstantHlReturnedByCallee() throws Exception {
		byte[] bytes = new byte[0x15];
		byte[] caller = { (byte) 0xcd, 0x10, 0x00, 0x7e, (byte) 0xc9 };
		byte[] callee = { 0x21, 0x34, 0x12, (byte) 0xc9 };
		System.arraycopy(caller, 0, bytes, 0, caller.length);
		System.arraycopy(callee, 0, bytes, 0x10, callee.length);
		Address start = installCode(bytes, "TI-86");
		AddressSet codeSet = new AddressSet(start, start.add(bytes.length - 1));
		assertTrue(new DisassembleCommand(codeSet, codeSet).applyTo(program));
		assertTrue(new CreateFunctionCmd(start.add(0x10)).applyTo(program));
		assertTrue(new TiBankSwitchAnalyzer().added(program, codeSet, TaskMonitor.DUMMY,
			new MessageLog()));

		var access = TiBankedMemoryAnalysis.getAccessInfo(program, start.add(3))
				.orElseThrow().accesses().get(0);
		assertEquals(List.of(0x1234), access.logicalAddresses());
	}

	@Test
	public void assumesTiOsIyOnlyAtRestartAndInterruptEntries() throws Exception {
		AddressSpace space = program.getAddressFactory().getDefaultAddressSpace();
		Address start = space.getAddress(0);
		byte[] bytes = new byte[0x3c];
		bytes[0x38] = (byte) 0xfd;
		bytes[0x39] = 0x7e;
		bytes[0x3a] = 0x01;
		bytes[0x3b] = (byte) 0xc9;
		var code = program.getMemory().createInitializedBlock("RESET_WIN0_ROM_00", start,
			bytes.length, (byte) 0, TaskMonitor.DUMMY, false);
		code.setExecute(true);
		code.putBytes(start, bytes);
		program.getOptions(Program.PROGRAM_INFO)
			.setString(TiCalculatorLoader.MODEL_PROPERTY, "TI-83 Plus");
		program.getSymbolTable().addExternalEntryPoint(start.add(0x38));
		AddressSet vector = new AddressSet(start.add(0x38), start.add(0x3b));
		assertTrue(new DisassembleCommand(vector, vector).applyTo(program));
		assertTrue(new TiBankSwitchAnalyzer(TiBankSwitchAnalyzer.IyRecoveryMode.ASSUME_TI_OS)
			.added(program, vector, TaskMonitor.DUMMY, new MessageLog()));

		var access = TiBankedMemoryAnalysis.getAccessInfo(program, start.add(0x38))
				.orElseThrow().accesses().get(0);
		assertEquals(List.of(0x89f1), access.logicalAddresses());
	}

	@Test
	public void assumedTiOsAbiSeedsIyAtFunctionEntry() throws Exception {
		byte[] bytes = new byte[0x44];
		bytes[0] = (byte) 0xcd;
		bytes[1] = 0x40;
		bytes[2] = 0;
		bytes[3] = (byte) 0xc9;
		bytes[0x40] = (byte) 0xfd;
		bytes[0x41] = 0x7e;
		bytes[0x42] = 0x02;
		bytes[0x43] = (byte) 0xc9;
		Address start = installCode(bytes, "TI-83 Plus");
		AddressSet codeSet = new AddressSet(start, start.add(bytes.length - 1));
		assertTrue(new DisassembleCommand(codeSet, codeSet).applyTo(program));
		assertTrue(new CreateFunctionCmd(start.add(0x40)).applyTo(program));
		assertTrue(new TiBankSwitchAnalyzer(TiBankSwitchAnalyzer.IyRecoveryMode.ASSUME_TI_OS)
			.added(program, codeSet, TaskMonitor.DUMMY, new MessageLog()));

		var access = TiBankedMemoryAnalysis.getAccessInfo(program, start.add(0x40))
			.orElseThrow().accesses().get(0);
		assertEquals(List.of(0x89f2), access.logicalAddresses());
	}

	@Test
	public void assumedTiOsAbiDoesNotInventIyAtHardwareReset() throws Exception {
		Address start = installCode(new byte[] { (byte) 0xfd, 0x7e, 0x01, (byte) 0xc9 },
			"TI-83 Plus");
		program.getSymbolTable().addExternalEntryPoint(start);
		AddressSet codeSet = new AddressSet(start, start.add(3));
		assertTrue(new DisassembleCommand(codeSet, codeSet).applyTo(program));
		assertTrue(new TiBankSwitchAnalyzer(TiBankSwitchAnalyzer.IyRecoveryMode.ASSUME_TI_OS)
			.added(program, codeSet, TaskMonitor.DUMMY, new MessageLog()));

		var access = TiBankedMemoryAnalysis.getAccessInfo(program, start)
				.orElseThrow().accesses().get(0);
		assertTrue(access.logicalAddresses().isEmpty());
	}

	@Test
	public void autoIyRecoveryDoesNotAssumeTiOsWithoutInitialization() throws Exception {
		AddressSpace space = program.getAddressFactory().getDefaultAddressSpace();
		Address start = space.getAddress(0);
		byte[] bytes = new byte[0x3c];
		bytes[0x38] = (byte) 0xfd;
		bytes[0x39] = 0x7e;
		bytes[0x3a] = 0x01;
		bytes[0x3b] = (byte) 0xc9;
		var code = program.getMemory().createInitializedBlock("RESET_WIN0_ROM_00", start,
			bytes.length, (byte) 0, TaskMonitor.DUMMY, false);
		code.setExecute(true);
		code.putBytes(start, bytes);
		program.getOptions(Program.PROGRAM_INFO)
			.setString(TiCalculatorLoader.MODEL_PROPERTY, "TI-83 Plus");
		program.getSymbolTable().addExternalEntryPoint(start.add(0x38));
		AddressSet vector = new AddressSet(start.add(0x38), start.add(0x3b));
		assertTrue(new DisassembleCommand(vector, vector).applyTo(program));
		assertTrue(new TiBankSwitchAnalyzer().added(program, vector, TaskMonitor.DUMMY,
			new MessageLog()));

		var access = TiBankedMemoryAnalysis.getAccessInfo(program, start.add(0x38))
				.orElseThrow().accesses().get(0);
		assertTrue(access.logicalAddresses().isEmpty());
	}

	@Test
	public void autoIyRecoveryRecognizesMatchingTiOsInitialization() throws Exception {
		AddressSpace space = program.getAddressFactory().getDefaultAddressSpace();
		Address start = space.getAddress(0);
		byte[] bytes = new byte[0x3c];
		bytes[0] = (byte) 0xfd;
		bytes[1] = 0x21;
		bytes[2] = (byte) 0xf0;
		bytes[3] = (byte) 0x89;
		bytes[4] = (byte) 0xc9;
		bytes[0x38] = (byte) 0xfd;
		bytes[0x39] = 0x7e;
		bytes[0x3a] = 0x01;
		bytes[0x3b] = (byte) 0xc9;
		var code = program.getMemory().createInitializedBlock("RESET_WIN0_ROM_00", start,
			bytes.length, (byte) 0, TaskMonitor.DUMMY, false);
		code.setExecute(true);
		code.putBytes(start, bytes);
		program.getOptions(Program.PROGRAM_INFO)
			.setString(TiCalculatorLoader.MODEL_PROPERTY, "TI-83 Plus");
		program.getSymbolTable().addExternalEntryPoint(start.add(0x38));
		AddressSet codeSet = new AddressSet(start, start.add(bytes.length - 1));
		assertTrue(new DisassembleCommand(codeSet, codeSet).applyTo(program));
		assertTrue(new TiBankSwitchAnalyzer().added(program, codeSet, TaskMonitor.DUMMY,
			new MessageLog()));

		var access = TiBankedMemoryAnalysis.getAccessInfo(program, start.add(0x38))
				.orElseThrow().accesses().get(0);
		assertEquals(List.of(0x89f1), access.logicalAddresses());
	}

	private Address installCode(byte[] bytes, String model) throws Exception {
		// These deliberately minimal fixtures place code at zero rather than loading
		// the actual flash reset page. Production imports never enable this policy.
		program.getOptions(Program.PROGRAM_INFO).setBoolean("TI Partial Image Reset At Zero", true);
		Address start = program.getAddressFactory().getDefaultAddressSpace().getAddress(0);
		var code = program.getMemory().createInitializedBlock("RESET_WIN0_ROM_00", start,
			bytes.length, (byte) 0, TaskMonitor.DUMMY, false);
		code.setExecute(true);
		code.putBytes(start, bytes);
		program.getOptions(Program.PROGRAM_INFO)
			.setString(TiCalculatorLoader.MODEL_PROPERTY, model);
		return start;
	}

	@Test
	public void overlappingByteStoreCannotLeaveStaleWord() throws Exception {
		// LD HL,4010; LD (C100),HL; LD A,20; LD (C100),A;
		// LD HL,(C100); LD A,L; OUT (5),A; RET
		var write = interpretMemoryTest(new byte[] { 0x21, 0x10, 0x40, 0x22, 0x00,
			(byte) 0xc1, 0x3e, 0x20, 0x32, 0x00, (byte) 0xc1, 0x2a, 0x00,
			(byte) 0xc1, 0x7d, (byte) 0xd3, 5, (byte) 0xc9 }, 15);
		assertTrue(write.unknownValue() || write.values().equals(Set.of(0x20)));
	}

	@Test
	public void conditionalCallKeepsUntakenBank() throws Exception {
		assertEquals(Set.of("ROM_03", "ROM_04"), callMapperTest((byte) 0xc4,
			new byte[] { 0x3e, 4, (byte) 0xd3, 5, (byte) 0xc9 }, null));
	}

	@Test
	public void selfSwitchFetchesNextInstructionFromNewPage() throws Exception {
		Address start = installCode(new byte[] { 0x3e, 1, (byte) 0xd3, 5,
			(byte) 0xc3, 0, 0x40 }, "TI-86");
		var memory = program.getMemory();
		var oldPage = memory.createInitializedBlock("WIN1_ROM_01", start.getAddressSpace()
			.getAddress(0x4000), 0x4000, (byte) 0, TaskMonitor.DUMMY, true);
		var newPage = memory.createInitializedBlock("WIN1_ROM_02", start.getAddressSpace()
			.getAddress(0x4000), 0x4000, (byte) 0, TaskMonitor.DUMMY, true);
		oldPage.setExecute(true);
		newPage.setExecute(true);
		oldPage.putBytes(oldPage.getStart(), new byte[] { 0x3e, 2, (byte) 0xd3, 5,
			0x3a, 0x10, 0x40, (byte) 0xc9 });
		newPage.putBytes(newPage.getStart().add(4), new byte[] { 0x3a, 0x10, 0x40, (byte) 0xc9 });
		assertNull(program.getListing().getInstructionAt(oldPage.getStart()));
		analyze(start, 7);
		assertEquals(Set.of("ROM_02"), TiBankedMemoryAnalysis.getAccessInfo(program,
			newPage.getStart().add(4)).orElseThrow().mapperState().get(1));
		assertNull(program.getListing().getInstructionAt(oldPage.getStart().add(4)));
		assertTrue(TiBankedMemoryAnalysis.getAccessInfo(program, oldPage.getStart().add(4)).isEmpty());
	}

	@Test
	public void wordCandidatesAreCorrelatedAndOverflowIsVisible() throws Exception {
		List<Address> low = new ArrayList<>();
		List<Address> high = new ArrayList<>();
		for (int page = 0; page < 33; page++) {
			var block = program.getMemory().createUninitializedBlock("candidate" + page,
				program.getAddressFactory().getDefaultAddressSpace().getAddress(0x4000), 2, true);
			low.add(block.getStart());
			high.add(block.getStart().add(1));
		}
		var method = Class.forName(TiBankSwitchAnalyzer.class.getName() + "$MapperStateAnalyzer")
			.getDeclaredMethod("buildAddressCombinations", List.class, int.class, List.class, List.class);
		method.setAccessible(true);
		List<List<Address>> result = new ArrayList<>();
		method.invoke(null, List.of(low.subList(0, 3), high.subList(0, 3)), 0, new ArrayList<>(), result);
		assertEquals(3, result.size());
		for (var word : result) {
			assertEquals(word.get(0).getAddressSpace(), word.get(1).getAddressSpace());
		}
		result.clear();
		method.invoke(null, List.of(low, high), 0, new ArrayList<>(), result);
		assertEquals("The caller must see overflow, not an apparently exhaustive 32", 33, result.size());
	}

	@Test
	public void generatedLookingCommentCannotProvePreservation() throws Exception {
		assertEquals(Set.of("ROM_04"), callMapperTest((byte) 0xcd,
			new byte[] { 0x3e, 4, (byte) 0xd3, 5, (byte) 0xc9 },
			"TI bank effect: restores bank port 0x05 from its saved entry value before return."));
	}

	@Test
	public void restoreUsesReadSiteRatherThanFunctionEntry() throws Exception {
		// Callee enters on page 3, selects 4, saves it in B, selects 5, restores B.
		assertEquals(Set.of("ROM_04"), callMapperTest((byte) 0xcd,
			new byte[] { 0x3e, 4, (byte) 0xd3, 5, (byte) 0xdb, 5, 0x47,
				0x3e, 5, (byte) 0xd3, 5, 0x78, (byte) 0xd3, 5, (byte) 0xc9 }, null));
	}

	@Test
	public void conditionalReturnBeforeRestoreDoesNotPreserveBank() throws Exception {
		assertEquals(Set.of("ROM_03", "ROM_04"), callMapperTest((byte) 0xcd,
			new byte[] { (byte) 0xdb, 5, 0x47, 0x3e, 4, (byte) 0xd3, 5,
				(byte) 0xc8, 0x78, (byte) 0xd3, 5, (byte) 0xc9 }, null));
	}

	@Test
	public void nestedCallCannotReplaceOuterSaveSnapshot() throws Exception {
		byte[] callee = new byte[0x25];
		byte[] outer = { (byte) 0xdb, 5, 0x47, 0x3e, 4, (byte) 0xd3, 5,
			(byte) 0xcd, 0x20, 1, 0x78, (byte) 0xd3, 5, (byte) 0xc9 };
		byte[] inner = { 0x3e, 5, (byte) 0xd3, 5, (byte) 0xc9 };
		System.arraycopy(outer, 0, callee, 0, outer.length);
		System.arraycopy(inner, 0, callee, 0x20, inner.length);
		assertEquals(Set.of("ROM_03"), callMapperTest((byte) 0xcd, callee, null));
	}

	@Test
	public void forwardsRamContentsAcrossPhysicalPageAliases() throws Exception {
		byte[] bytes = { 0x3e, 0x40, (byte) 0xd3, 5, 0x3e, 0x40, (byte) 0xd3, 6,
			0x3e, 3, 0x32, 0x10, 0x40, 0x3a, 0x10, (byte) 0x80,
			(byte) 0xd3, 5, (byte) 0xc9 };
		Address start = installCode(bytes, "TI-86");
		for (int window : List.of(1, 2)) {
			program.getMemory().createUninitializedBlock("WIN%d_RAM_00".formatted(window),
				start.getAddressSpace().getAddress(window * 0x4000), 0x4000, true).setWrite(true);
		}
		program.getMemory().createInitializedBlock("WIN1_ROM_03",
			start.getAddressSpace().getAddress(0x4000), 0x4000, (byte) 0, TaskMonitor.DUMMY, true);
		analyze(start, bytes.length);
		assertTrue(program.getListing().getInstructionAt(start.add(16)).getComment(CommentType.EOL)
			.contains("0x03 from abstract memory/stack value"));
	}

	@Test
	public void repeatedDynamicRegisterDescriptionDoesNotAliasBanks() throws Exception {
		byte[] bytes = { 0x1a, (byte) 0xd3, 5, 0x3e, 3, 0x32, 0x10, 0x40,
			0x13, 0x1a, (byte) 0xd3, 5, 0x3a, 0x10, 0x40, (byte) 0xd3, 6, (byte) 0xc9 };
		Address start = installCode(bytes, "TI-86");
		analyze(start, bytes.length);
		assertFalse(program.getListing().getInstructionAt(start.add(15)).getComment(CommentType.EOL)
			.contains("0x03 from abstract memory/stack value"));
	}

	private Set<String> callMapperTest(byte callOpcode, byte[] callee, String comment)
			throws Exception {
		byte[] bytes = new byte[0x100 + callee.length];
		byte[] caller = { 0x3e, 3, (byte) 0xd3, 5, callOpcode, 0, 1,
			0x3a, 0x10, 0x40, (byte) 0xc9 };
		System.arraycopy(caller, 0, bytes, 0, caller.length);
		System.arraycopy(callee, 0, bytes, 0x100, callee.length);
		Address start = installCode(bytes, "TI-86");
		AddressSpace space = start.getAddressSpace();
		for (int page : List.of(3, 4, 5)) {
			program.getMemory().createInitializedBlock("WIN1_ROM_%02X".formatted(page),
				space.getAddress(0x4000), 0x4000, (byte) 0, TaskMonitor.DUMMY, true);
		}
		AddressSet code = new AddressSet(start, start.add(bytes.length - 1));
		assertTrue(new DisassembleCommand(code, code).applyTo(program));
		assertTrue(new CreateFunctionCmd(start.add(0x100)).applyTo(program));
		program.getListing().getFunctionAt(start.add(0x100)).setRepeatableComment(comment);
		if (callee.length > 0x20) {
			assertTrue(new CreateFunctionCmd(start.add(0x120)).applyTo(program));
		}
		assertTrue(new TiBankSwitchAnalyzer().added(program, code, TaskMonitor.DUMMY, new MessageLog()));
		return TiBankedMemoryAnalysis.getAccessInfo(program, start.add(7)).orElseThrow()
			.mapperState().get(1);
	}

	@Test
	public void unknownStoreInvalidatesKnownRam() throws Exception {
		// DE is an unknown live-in address and may alias C100.
		var write = interpretMemoryTest(new byte[] { 0x3e, 3, 0x32, 0, (byte) 0xc1,
			0x3e, 4, 0x12, 0x3a, 0, (byte) 0xc1, (byte) 0xd3, 5, (byte) 0xc9 }, 11);
		assertTrue(write.unknownValue());
	}

	@Test
	public void longInitializerWidensForwardedMemoryConservatively() throws Exception {
		byte[] bytes = new byte[779];
		bytes[0] = 0x3e; bytes[1] = 3;
		for (int i = 0; i < 257; i++) {
			int at = 2 + i * 3;
			bytes[at] = 0x32; bytes[at + 1] = (byte) i; bytes[at + 2] = (byte) (0xc0 + (i >> 8));
		}
		System.arraycopy(new byte[] { 0x3a, 0, (byte) 0xc0, (byte) 0xd3, 5, (byte) 0xc9 }, 0, bytes, 773, 6);
		var interpreter = interpretMemoryProgram(bytes);
		assertTrue(interpreter.ioWriteAt(program.getAddressFactory().getDefaultAddressSpace()
			.getAddress(776)).unknownValue());
		assertTrue(interpreter.diagnostics().getOrDefault("forwardedMemoryWidenings", 0L) > 0);
	}

	private TiPcodeAbstractInterpreter.IoWrite interpretMemoryTest(byte[] bytes, int out)
			throws Exception {
		var interpreter = interpretMemoryProgram(bytes);
		return Objects.requireNonNull(interpreter.ioWriteAt(program.getAddressFactory()
			.getDefaultAddressSpace().getAddress(out)));
	}

	@Test
	public void callerContextsKeepHelperReturnValuesSeparate() throws Exception {
		var interpreter = interpretMemoryProgram(new byte[] {
			0x21, 3, 0, (byte) 0xcd, 19, 0, (byte) 0xd3, 5,
			0x21, 4, 0, (byte) 0xcd, 19, 0, (byte) 0xd3, 6,
			(byte) 0xc9, 0, 0, 0x7d, (byte) 0xc9 });
		var space = program.getAddressFactory().getDefaultAddressSpace();
		assertEquals(Set.of(3), interpreter.ioWriteAt(space.getAddress(6)).values());
		assertEquals(Set.of(4), interpreter.ioWriteAt(space.getAddress(14)).values());
		assertFalse(interpreter.ioWriteAt(space.getAddress(14)).unknownValue());
	}

	@Test
	public void knownPcodeConditionDoesNotExecuteFalseCall() throws Exception {
		byte[] bytes = new byte[25];
		// Establish the entire F byte, including undocumented bits, as Z=1.
		System.arraycopy(new byte[] { 1, 0x40, 0, (byte) 0xc5, (byte) 0xf1,
			(byte) 0xc4, 20, 0, 0x3e, 3, (byte) 0xd3, 5, (byte) 0xc9 }, 0, bytes, 0, 13);
		System.arraycopy(new byte[] { 0x3e, 4, (byte) 0xd3, 6, (byte) 0xc9 }, 0, bytes, 20, 5);
		var interpreter = interpretMemoryProgram(bytes);
		var space = program.getAddressFactory().getDefaultAddressSpace();
		assertNull(interpreter.ioWriteAt(space.getAddress(22)));
		assertEquals(Set.of(3), interpreter.ioWriteAt(space.getAddress(10)).values());
	}

	@Test
	public void knownPcodeConditionDoesNotPopFalseReturn() throws Exception {
		var interpreter = interpretMemoryProgram(new byte[] { 1, 0x40, 0, (byte) 0xc5,
			(byte) 0xf1, (byte) 0xc0, 0x3e, 3, (byte) 0xd3, 5, (byte) 0xc9 });
		var space = program.getAddressFactory().getDefaultAddressSpace();
		assertFalse(interpreter.flowFrontiers().containsKey(space.getAddress(5)));
		assertEquals(Set.of(3), interpreter.ioWriteAt(space.getAddress(8)).values());
	}

	@Test
	public void pcodeCopiesPreserveIdentityForXorZeroIdiom() throws Exception {
		var output = interpretMemoryTest(new byte[] { (byte) 0xaf, (byte) 0xd3, 5, (byte) 0xc9 }, 1);
		assertEquals(Set.of(0), output.values());
		assertFalse(output.unknownValue());
	}

	@Test
	public void distinctOpaqueRegistersAreNotAssumedEqualForXor() throws Exception {
		var output = interpretMemoryTest(new byte[] { (byte) 0xa8, (byte) 0xd3, 5, (byte) 0xc9 }, 1);
		assertTrue(output.unknownValue());
	}

	@Test
	public void forwardsWordAsBytesAndReassemblesAfterPartialWrite() throws Exception {
		var write = interpretMemoryTest(new byte[] { 0x21, 0x10, 0x40, 0x22, 0, (byte) 0xc1,
			0x3e, 0x20, 0x32, 0, (byte) 0xc1, 0x2a, 0, (byte) 0xc1, 0x7d,
			(byte) 0xd3, 5, (byte) 0xc9 }, 15);
		assertEquals(Set.of(0x20), write.values());
		assertFalse(write.unknownValue());
	}

	@Test
	public void registerByteWritePreservesOtherLaneAcrossPushPop() throws Exception {
		var interpreter = interpretMemoryProgram(new byte[] { 1, 0x34, 0x12, 0x0e, 0x56,
			(byte) 0xc5, (byte) 0xe1, 0x7c, (byte) 0xd3, 5, 0x7d, (byte) 0xd3, 6, (byte) 0xc9 });
		var space = program.getAddressFactory().getDefaultAddressSpace();
		assertEquals(Set.of(0x12), interpreter.ioWriteAt(space.getAddress(8)).values());
		assertEquals(Set.of(0x56), interpreter.ioWriteAt(space.getAddress(11)).values());
	}

	@Test
	public void unknownRegisterLaneCannotInventSyntheticReturnTarget() throws Exception {
		byte[] bytes = new byte[36];
		System.arraycopy(new byte[] { 0x1e, 32, (byte) 0xeb, (byte) 0xe5, (byte) 0xc9 }, 0, bytes, 0, 5);
		System.arraycopy(new byte[] { 0x3a, 0x10, (byte) 0xc0, (byte) 0xc9 }, 0, bytes, 32, 4);
		Address start = installCode(bytes, "TI-86");
		analyze(start, bytes.length);
		assertEquals(TiBankedMemoryAccessInfo.Reason.UNREACHED,
			TiBankedMemoryAnalysis.getAccessInfo(program, start.add(32)).orElseThrow().accesses().get(0).reason());
	}

	@Test
	public void byteStoresReassembleWrappedWord() throws Exception {
		var write = interpretMemoryTest(new byte[] { 0x3e, 3, 0x32, (byte) 0xff, (byte) 0xff,
			0x3e, 0, 0x32, 0, 0, 0x2a, (byte) 0xff, (byte) 0xff, 0x7d,
			(byte) 0xd3, 5, (byte) 0xc9 }, 14);
		assertEquals(Set.of(3), write.values());
		assertFalse(write.unknownValue());
	}

	@Test
	public void computedJumpFeedsMapperReachability() throws Exception {
		byte[] bytes = { 0x21, 8, 0, (byte) 0xe9, 0, 0, 0, 0,
			0x3a, 0x10, (byte) 0xc0, (byte) 0xc9 };
		Address start = installCode(bytes, "TI-86");
		analyze(start, bytes.length);
		var access = TiBankedMemoryAnalysis.getAccessInfo(program, start.add(8)).orElseThrow()
			.accesses().get(0);
		assertNotEquals(TiBankedMemoryAccessInfo.Reason.UNREACHED, access.reason());
		assertEquals(List.of(0xc010), access.logicalAddresses());
		var jump = program.getListing().getInstructionAt(start.add(3));
		assertTrue(Arrays.stream(jump.getReferencesFrom()).anyMatch(r ->
			r.getReferenceType().isComputed() && r.getToAddress().equals(start.add(8))));
		var references = program.getReferenceManager();
		references.addMemoryReference(start.add(3), start.add(5),
			ghidra.program.model.symbol.RefType.COMPUTED_JUMP,
			ghidra.program.model.symbol.SourceType.USER_DEFINED, 0);
		assertTrue(new TiBankSwitchAnalyzer().added(program, new AddressSet(start, start.add(bytes.length - 1)),
			TaskMonitor.DUMMY, new MessageLog()));
		assertTrue(Arrays.stream(jump.getReferencesFrom()).anyMatch(r ->
			r.getSource() == ghidra.program.model.symbol.SourceType.USER_DEFINED &&
			r.getToAddress().equals(start.add(5))));
		assertEquals(1, Arrays.stream(jump.getReferencesFrom()).filter(r ->
			r.getToAddress().equals(start.add(8)) && r.getReferenceType().isFlow()).count());
	}

	@Test
	public void computedJumpKeepsCallerBankPairedWithTarget() throws Exception {
		byte[] bytes = new byte[0x101];
		Arrays.fill(bytes, (byte) 0xc9);
		// The two sides of JR Z select a bank and load HL, then use separate call sites.
		byte[] callers = { 0x31, 0, (byte) 0xd0, (byte) 0xdb, 1, (byte) 0xb7, 0x28, 11,
			0x3e, 3, (byte) 0xd3, 5, 0x21, 0x10, 0x40, (byte) 0xcd, 0, 1, (byte) 0xc9,
			0x3e, 4, (byte) 0xd3, 5, 0x21, 0x20, 0x40, (byte) 0xcd, 0, 1, (byte) 0xc9 };
		System.arraycopy(callers, 0, bytes, 0, callers.length);
		bytes[0x100] = (byte) 0xe9; // JP (HL)
		Address start = installCode(bytes, "TI-86");
		Address window = start.add(0x4000);
		Address bank3 = program.getMemory().createInitializedBlock("WIN1_ROM_03",
			window, 0x4000, (byte) 0xc9, TaskMonitor.DUMMY, true).getStart();
		Address bank4 = program.getMemory().createInitializedBlock("WIN1_ROM_04",
			window, 0x4000, (byte) 0xc9, TaskMonitor.DUMMY, true).getStart();
		program.getMemory().createUninitializedBlock("RESET_WIN3_RAM_00", start.add(0xc000),
			0x4000, false).setWrite(true);
		analyze(start, bytes.length);

		var listing = program.getListing();
		var jump = listing.getInstructionAt(start.add(0x100));
		assertEquals(Set.of(bank3.add(0x10), bank4.add(0x20)),
			Arrays.stream(jump.getReferencesFrom()).filter(r -> r.getReferenceType().isFlow())
				.map(Reference::getToAddress).collect(java.util.stream.Collectors.toSet()));
		assertNotNull(listing.getInstructionAt(bank3.add(0x10)));
		assertNotNull(listing.getInstructionAt(bank4.add(0x20)));
		assertNull(listing.getInstructionAt(bank3.add(0x20)));
		assertNull(listing.getInstructionAt(bank4.add(0x10)));
		var info = program.getOptions(Program.PROGRAM_INFO);
		var profile = com.google.gson.JsonParser.parseString(
			info.getString(TiBankSwitchAnalyzer.REFINEMENT_PROFILE, "[]")).getAsJsonArray();
		assertEquals(info.getInt("TI Analysis Refinement Rounds", 0), profile.size());
		assertTrue(profile.get(0).getAsJsonObject().get("executionSteps").getAsLong() > 0);
	}

	@Test
	public void computedJumpWithUnpairedValuesAndBanksRemainsUnresolved() throws Exception {
		assertUnpairedComputedJump(false);
	}

	@Test
	public void computedJumpWithSymbolicAlternativeKeepsUnknownFrontier() throws Exception {
		assertUnpairedComputedJump(true);
	}

	private void assertUnpairedComputedJump(boolean symbolicAlternative) throws Exception {
		// The two sides of JR Z join at the same JP (HL) in one execution context.
		byte[] bytes = { (byte) 0xdb, 1, (byte) 0xb7, 0x28, 9,
			0x3e, 3, (byte) 0xd3, 5, 0x21, 0x10, 0x40, 0x18, 7,
			0x3e, 4, (byte) 0xd3, 5, 0x21, 0x20, 0x40, (byte) 0xe9 };
		if (symbolicAlternative) {
			Arrays.fill(bytes, 18, 21, (byte) 0); // Leave HL at its entry value on this path.
		}
		Address start = installCode(bytes, "TI-86");
		Address window = start.add(0x4000);
		program.getMemory().createInitializedBlock("WIN1_ROM_03",
			window, 0x4000, (byte) 0xc9, TaskMonitor.DUMMY, true);
		program.getMemory().createInitializedBlock("WIN1_ROM_04",
			window, 0x4000, (byte) 0xc9, TaskMonitor.DUMMY, true);
		analyze(start, bytes.length);

		Address jump = start.add(21);
		assertFalse(Arrays.stream(program.getListing().getInstructionAt(jump).getReferencesFrom())
			.anyMatch(r -> r.getReferenceType().isFlow()));
		String frontiers = program.getUsrPropertyManager()
			.getStringPropertyMap(TiBankedMemoryAnalysis.FLOW_FRONTIERS).getString(jump);
		assertTrue(frontiers.contains("AMBIGUOUS_COMPUTED_TARGET_MAPPING"));
		assertEquals(symbolicAlternative, frontiers.contains("UNKNOWN_COMPUTED_TARGET"));
	}

	@Test
	public void verifiedCopiedBootStubReachesContinuationWithoutWritingRamListing() throws Exception {
		copiedBootTest(7, false, true);
	}

	@Test
	public void syntheticReturnFeedsMapperReachability() throws Exception {
		byte[] bytes = { 0x21, 8, 0, (byte) 0xe5, (byte) 0xc9, 0, 0, 0,
			0x3a, 0x10, (byte) 0xc0, (byte) 0xc9 };
		Address start = installCode(bytes, "TI-86");
		analyze(start, bytes.length);
		assertNotEquals(TiBankedMemoryAccessInfo.Reason.UNREACHED,
			TiBankedMemoryAnalysis.getAccessInfo(program, start.add(8)).orElseThrow().accesses().get(0).reason());
		assertTrue(Arrays.stream(program.getListing().getInstructionAt(start.add(4)).getReferencesFrom())
			.anyMatch(r -> r.getReferenceType().isComputed() && r.getToAddress().equals(start.add(8))));
	}

	@Test
	public void verifiedInlineTailDispatcherHasNoDescriptorFallthrough() throws Exception {
		tailDispatcherTest(false, false);
	}

	@Test
	public void verifiedRestoringTailDispatcherHasNoDescriptorFallthrough() throws Exception {
		tailDispatcherTest(true, false);
	}

	@Test
	public void alteredTailDispatcherIsNotSummarized() throws Exception {
		tailDispatcherTest(false, true);
	}

	private void tailDispatcherTest(boolean restoring, boolean altered) throws Exception {
		byte[] helper = HexFormat.of().parseHex(restoring ?
			"e5e5f5d5e5210b0039562b5edb05772b36012b36252b2b1a1377231a13771ad305e1d1f1c9e3f57dd305f1e1c9" :
			"e3f5d55e2356237ed305ebd1f1e3c9");
		if (altered) helper[helper.length - 1] = (byte) 0xc0;
		byte[] bytes = new byte[0x100 + helper.length];
		System.arraycopy(new byte[] { (byte) 0xcd, 0, 1, 0x10, 0x40, 3, (byte) 0xc9 }, 0, bytes, 0, 7);
		System.arraycopy(helper, 0, bytes, 0x100, helper.length);
		Address start = installCode(bytes, "TI-85");
		analyze(start, bytes.length);
		Instruction call = program.getListing().getInstructionAt(start);
		assertEquals(altered ? FlowOverride.NONE : FlowOverride.CALL_RETURN, call.getFlowOverride());
		if (!altered) {
			assertNull(call.getFallThrough());
			assertTrue(new TiBankSwitchAnalyzer().added(program, new AddressSet(start), TaskMonitor.DUMMY, new MessageLog()));
			assertEquals(FlowOverride.CALL_RETURN, call.getFlowOverride());
			Address changed = start.add(0x100 + helper.length - 1);
			program.getListing().clearCodeUnits(changed, changed, false);
			program.getMemory().setByte(changed, (byte) 0xc0);
			assertTrue(new TiBankSwitchAnalyzer().added(program, new AddressSet(start), TaskMonitor.DUMMY, new MessageLog()));
			assertEquals(FlowOverride.NONE, call.getFlowOverride());
		}
	}

	@Test
	public void inlineDescriptorSyntheticReturnReachesBankedCallee() throws Exception {
		byte[] bytes = new byte[100];
		// Concrete control stack; caller -> inline-descriptor stub -> dispatcher.
		System.arraycopy(new byte[] { 0x31, 0, (byte) 0xc1, 0x3e, 1, (byte) 0xd3, 5,
			(byte) 0xcd, 16, 0, 0x3a, 0x10, 0x40, (byte) 0xc9 }, 0, bytes, 0, 14);
		System.arraycopy(new byte[] { (byte) 0xcd, 32, 0, 96, 0, 3 }, 0, bytes, 16, 6);
		// Read target/page from the descriptor, save the bank, build restore and target PCs.
		System.arraycopy(new byte[] { (byte) 0xe1, (byte) 0xdb, 5, (byte) 0xf5,
			0x5e, 0x23, 0x56, 0x23, 0x7e, (byte) 0xd3, 5,
			0x21, 80, 0, (byte) 0xe5, (byte) 0xeb, (byte) 0xe5, (byte) 0xc9 }, 0, bytes, 32, 18);
		System.arraycopy(new byte[] { (byte) 0xf1, (byte) 0xd3, 5, (byte) 0xc9 }, 0, bytes, 80, 4);
		System.arraycopy(new byte[] { 0x3a, 0x10, 0x40, (byte) 0xc9 }, 0, bytes, 96, 4);
		Address start = installCode(bytes, "TI-86");
		program.getMemory().createInitializedBlock("stack", start.getAddressSpace().getAddress(0xc000),
			0x4000, (byte) 0, TaskMonitor.DUMMY, false).setWrite(true);
		AddressSet codeSet = new AddressSet(start, start.add(99));
		assertTrue(new DisassembleCommand(codeSet, codeSet).applyTo(program));
		// The dispatcher does not return to the descriptor bytes. Preserve that fact.
		program.getListing().getInstructionAt(start.add(16)).setFlowOverride(FlowOverride.CALL_RETURN);
		assertTrue(new TiBankSwitchAnalyzer().added(program, codeSet, TaskMonitor.DUMMY, new MessageLog()));
		var callee = TiBankedMemoryAnalysis.getAccessInfo(program, start.add(96)).orElseThrow();
		assertNotEquals(TiBankedMemoryAccessInfo.Reason.UNREACHED, callee.accesses().get(0).reason());
		assertEquals(Set.of("ROM_03"), callee.mapperState().get(1));
	}

	@Test
	public void newlyDiscoveredCalleeDoesNotClobberMapperBecauseFunctionIsPending() throws Exception {
		byte[] bytes = { 0x3e, 3, (byte) 0xd3, 5, (byte) 0xcd, 11, 0,
			0x3a, 0x10, 0x40, (byte) 0xc9, 0x3e, 7, (byte) 0xc9 };
		Address start = installCode(bytes, "TI-86");
		assertNull(program.getListing().getFunctionAt(start.add(11)));
		analyze(start, bytes.length);
		assertNull(program.getListing().getFunctionAt(start.add(11)));
		assertEquals(Set.of("ROM_03"), TiBankedMemoryAnalysis.getAccessInfo(program, start.add(7))
			.orElseThrow().mapperState().get(1));
	}

	@Test
	public void syntheticReturnKeepsCallerBankPairedWithTarget() throws Exception {
		syntheticReturnPairingTest(false);
	}

	@Test
	public void syntheticReturnReadsDescriptorFromItsCallerBank() throws Exception {
		syntheticReturnPairingTest(true);
	}

	private void syntheticReturnPairingTest(boolean table) throws Exception {
		byte[] bytes = new byte[0x105];
		byte[] caller = { 0x3e, 3, (byte) 0xd3, 5, 0x21, 0x10, 0x40,
			(byte) 0xcd, 0, 1, 0x3e, 4, (byte) 0xd3, 5, 0x21, 0x20, 0x40,
			(byte) 0xcd, 0, 1, (byte) 0xc9 };
		System.arraycopy(caller, 0, bytes, 0, caller.length);
		if (table) {
			bytes[5] = bytes[15] = 0;
			bytes[6] = bytes[16] = 0x50;
			// Same logical table address, different contents in each caller's bank.
			System.arraycopy(new byte[] { 0x5e, 0x23, 0x56, (byte) 0xd5, (byte) 0xc9 }, 0, bytes, 0x100, 5);
		}
		else {
			bytes[0x100] = (byte) 0xe5; // PUSH HL; RET retains the real return PC.
			bytes[0x101] = (byte) 0xc9;
		}
		Address start = installCode(bytes, "TI-86");
		Map<Integer, Address> banks = new HashMap<>();
		for (int page : List.of(3, 4)) {
			var block = program.getMemory().createInitializedBlock("WIN1_ROM_%02X".formatted(page),
				start.getAddressSpace().getAddress(0x4000), 0x4000, (byte) 0, TaskMonitor.DUMMY, true);
			banks.put(page, block.getStart());
			program.getMemory().setByte(block.getStart().add(page == 3 ? 0x10 : 0x20), (byte) 0xc9);
			program.getMemory().setBytes(block.getStart().add(0x1000),
				new byte[] { (byte) (page == 3 ? 0x10 : 0x20), 0x40 });
		}
		analyze(start, bytes.length);
		assertNotNull(program.getListing().getInstructionAt(banks.get(3).add(0x10)));
		assertNotNull(program.getListing().getInstructionAt(banks.get(4).add(0x20)));
		assertNull(program.getListing().getInstructionAt(banks.get(3).add(0x20)));
		assertNull(program.getListing().getInstructionAt(banks.get(4).add(0x10)));
	}

	@Test
	public void ambiguousIoPortDoesNotWriteBothBankRegisters() throws Exception {
		byte[] bytes = { 0x3e, 1, (byte) 0xd3, 5, 0x3e, 2, (byte) 0xd3, 6,
			0x28, 4, 0x0e, 5, 0x18, 2, 0x0e, 6, 0x3e, 3, (byte) 0xed, 0x79,
			(byte) 0xd3, 5, 0x21, 0x10, 0x40, (byte) 0xe5, (byte) 0xc9 };
		Address start = installCode(bytes, "TI-86");
		var block = program.getMemory().createInitializedBlock("WIN1_ROM_03",
			start.getAddressSpace().getAddress(0x4000), 0x4000, (byte) 0, TaskMonitor.DUMMY, true);
		program.getMemory().setByte(block.getStart().add(0x10), (byte) 0xc9);
		analyze(start, bytes.length);
		// A final known OUT-5 selects the fetch bank; the earlier OUT-5 alternative
		// still leaves port 6 selecting bank 2.
		// Treating the joined port set as two writes would incorrectly select bank 3
		// in both windows and erase this valid alternative.
		assertTrue(TiBankedMemoryAnalysis.getAccessInfo(program, block.getStart().add(0x10))
			.orElseThrow().mapperState().get(2).contains("ROM_02"));
	}

	@Test
	public void missingBankBlockCannotMakeJoinedReturnLookUnique() throws Exception {
		byte[] bytes = { 0x28, 7, 0x3e, 1, 0x21, 0x10, 0x40, 0x18, 5,
			0x3e, 2, 0x21, 0x20, 0x40, (byte) 0xd3, 5, (byte) 0xe5, (byte) 0xc9 };
		Address start = installCode(bytes, "TI-86");
		var block = program.getMemory().createInitializedBlock("WIN1_ROM_01",
			start.getAddressSpace().getAddress(0x4000), 0x4000, (byte) 0, TaskMonitor.DUMMY, true);
		program.getMemory().setByte(block.getStart().add(0x10), (byte) 0xc9);
		analyze(start, bytes.length);
		assertNull(program.getListing().getInstructionAt(block.getStart().add(0x20)));
	}

	@Test
	public void physicalInstructionFetchSelectsItsIncomingBankCandidate() throws Exception {
		Address start = installCode(new byte[] { 0x3e, 1, 0x28, 2, 0x3e, 2,
			(byte) 0xd3, 5, (byte) 0xc3, 0, 0x40 }, "TI-86");
		List<Address> targets = new ArrayList<>();
		for (int page : List.of(1, 2)) {
			var block = program.getMemory().createInitializedBlock("WIN1_ROM_0" + page,
				start.getAddressSpace().getAddress(0x4000), 0x40, (byte) 0, TaskMonitor.DUMMY, true);
			block.setExecute(true);
			block.putBytes(block.getStart(), new byte[] { 0x3a, 0x10, 0x40, (byte) 0xc9 });
			targets.add(block.getStart());
		}
		analyze(start, 11);
		for (int i = 0; i < targets.size(); i++) {
			var info = TiBankedMemoryAnalysis.getAccessInfo(program, targets.get(i)).orElseThrow();
			assertEquals(Set.of("ROM_0" + (i + 1)), info.mapperState().get(1));
			assertEquals(TiBankedMemoryAccessInfo.Resolution.UNIQUE, info.accesses().get(0).resolution());
		}
	}

	@Test
	public void callIntoFunctionInteriorDoesNotExecuteEarlierBankWrite() throws Exception {
		byte[] bytes = new byte[21];
		System.arraycopy(new byte[] { 0x3e, 1, (byte) 0xd3, 5, (byte) 0xcd, 20, 0,
			0x3a, 0x10, 0x40, (byte) 0xc9 }, 0, bytes, 0, 11);
		System.arraycopy(new byte[] { 0x3e, 3, (byte) 0xd3, 5, (byte) 0xc9 }, 0, bytes, 16, 5);
		Address start = installCode(bytes, "TI-86");
		AddressSet code = new AddressSet(start, start.add(20));
		assertTrue(new DisassembleCommand(code, code).applyTo(program));
		AddressSet body = new AddressSet(start.add(16), start.add(20));
		List<Address> automaticEntries = new ArrayList<>();
		program.getFunctionManager().getFunctionsOverlapping(body)
			.forEachRemaining(f -> automaticEntries.add(f.getEntryPoint()));
		automaticEntries.forEach(program.getFunctionManager()::removeFunction);
		program.getFunctionManager().createFunction("containing", start.add(16),
			body, SourceType.USER_DEFINED);
		assertNull(program.getListing().getFunctionAt(start.add(20)));
		assertNotNull(program.getListing().getFunctionContaining(start.add(20)));
		assertTrue(new TiBankSwitchAnalyzer().added(program, code, TaskMonitor.DUMMY, new MessageLog()));
		assertEquals(Set.of("ROM_01"), TiBankedMemoryAnalysis.getAccessInfo(program, start.add(7))
			.orElseThrow().mapperState().get(1));
	}

	@Test
	public void encodedBranchSurvivesMissingListingReferences() throws Exception {
		byte[] bytes = new byte[20];
		System.arraycopy(new byte[] { 0x3e, 1, (byte) 0xd3, 5, (byte) 0xc3, 16, 0 }, 0, bytes, 0, 7);
		System.arraycopy(new byte[] { 0x3a, 0x10, 0x40, (byte) 0xc9 }, 0, bytes, 16, 4);
		Address start = installCode(bytes, "TI-86");
		AddressSet code = new AddressSet(start, start.add(19));
		assertTrue(new DisassembleCommand(code, code).applyTo(program));
		Instruction jump = program.getListing().getInstructionAt(start.add(4));
		for (Reference reference : jump.getReferencesFrom()) {
			if (reference.getReferenceType().isFlow()) program.getReferenceManager().delete(reference);
		}
		assertEquals(0, jump.getFlows().length);
		assertTrue(new TiBankSwitchAnalyzer().added(program, code, TaskMonitor.DUMMY, new MessageLog()));
		assertEquals(Set.of("ROM_01"), TiBankedMemoryAnalysis.getAccessInfo(program, start.add(16))
			.orElseThrow().mapperState().get(1));
		assertTrue(Arrays.stream(jump.getReferencesFrom()).anyMatch(reference ->
			reference.getReferenceType().isFlow() && reference.getToAddress().equals(start.add(16))));
	}

	@Test(timeout = 30000)
	public void denseOverlayReachabilitySnapshotAvoidsLinearProbeClustering() throws Exception {
		Set<Address> reachable = new HashSet<>();
		Address logical = program.getAddressFactory().getDefaultAddressSpace().getAddress(0x4000);
		for (int page = 0; page < 16; page++) {
			var block = program.getMemory().createUninitializedBlock("dense_" + page, logical, 0x4000, true);
			for (int offset = 0; offset < 0x4000; offset++) reachable.add(block.getStart().add(offset));
		}
		assertEquals(262144, reachable.size());
		var interpreter = new TiPcodeAbstractInterpreter(program,
			(instruction, address, size) -> List.of(), TaskMonitor.DUMMY);
		interpreter.analyze(reachable, List.of(), false, 0);
		assertFalse(interpreter.wasTruncated());
	}

	@Test
	public void tailJumpClassifiedAsCallDoesNotInventCallFrame() throws Exception {
		byte[] bytes = new byte[37];
		System.arraycopy(new byte[] { 0x31, 0, (byte) 0xc1, 0x3e, 1, (byte) 0xd3, 5,
			(byte) 0xcd, 16, 0, 0x3a, 0x10, 0x40, (byte) 0xc9 }, 0, bytes, 0, 14);
		System.arraycopy(new byte[] { (byte) 0xc3, 32, 0 }, 0, bytes, 16, 3);
		System.arraycopy(new byte[] { 0x3e, 3, (byte) 0xd3, 5, (byte) 0xc9 }, 0, bytes, 32, 5);
		Address start = installCode(bytes, "TI-86");
		AddressSet code = new AddressSet(start, start.add(36));
		assertTrue(new DisassembleCommand(code, code).applyTo(program));
		program.getListing().getInstructionAt(start.add(16)).setFlowOverride(FlowOverride.CALL_RETURN);
		assertTrue(new TiBankSwitchAnalyzer().added(program, code, TaskMonitor.DUMMY, new MessageLog()));
		assertEquals(Set.of("ROM_03"), TiBankedMemoryAnalysis.getAccessInfo(program, start.add(10))
			.orElseThrow().mapperState().get(1));
	}

	@Test(timeout = 30000)
	public void backwardRecoveryBoundsRepeatedDiamondExpansion() throws Exception {
		byte[] bytes = new byte[85];
		bytes[0] = 0x3e;
		for (int i = 0; i < 20; i++) {
			int offset = 2 + 4 * i;
			bytes[offset] = 0x3c; // INC A; JR NZ over NOP (two equivalent predecessors)
			bytes[offset + 1] = 0x20;
			bytes[offset + 2] = 1;
		}
		bytes[82] = (byte) 0xd3;
		bytes[83] = 5;
		bytes[84] = (byte) 0xc9;
		Address start = installCode(bytes, "TI-86");
		analyze(start, bytes.length);
		assertEquals(0, program.getOptions(Program.PROGRAM_INFO)
			.getLong("TI Backward Recovery Budget Exhaustions", 0));
		assertTrue(program.getListing().getInstructionAt(start.add(82))
			.getComment(CommentType.EOL).contains("0x14"));
	}

	@Test
	public void unknownCallBankCannotExecuteResetAliasSummary() throws Exception {
		byte[] bytes = new byte[0x4005];
		System.arraycopy(new byte[] { (byte) 0xdb, 0, (byte) 0xd3, 5,
			(byte) 0xcd, 0, 0x40, 0x3a, 0x10, 0x40, (byte) 0xc9 }, 0, bytes, 0, 11);
		bytes[0x38] = (byte) 0xc9;
		System.arraycopy(new byte[] { 0x3e, 3, (byte) 0xd3, 5, (byte) 0xc9 }, 0, bytes, 0x4000, 5);
		Address start = installCode(bytes, "TI-86");
		analyze(start, bytes.length);
		assertNotEquals(Set.of("ROM_03"), TiBankedMemoryAnalysis.getAccessInfo(program, start.add(7))
			.orElseThrow().mapperState().get(1));
	}

	@Test
	public void partialCopiedBootStubIsNotSummarized() throws Exception {
		copiedBootTest(6, false, false);
	}

	@Test(timeout = 30000)
	public void mapperSummaryBudgetBoundsWholeNestedCallTree() throws Exception {
		byte[] bytes = new byte[0x1403];
		bytes[0] = (byte) 0xcd; // CALL 0100; RET
		bytes[2] = 1;
		bytes[3] = (byte) 0xc9;
		bytes[0x38] = (byte) 0xc9;
		for (int i = 0; i < 20; i++) {
			int offset = 0x100 + 7 * i;
			// Each distinct mapper context calls the same 1 KiB non-leaf helper.
			byte[] call = { 0x3e, (byte) i, (byte) 0xd3, 5, (byte) 0xcd, 0, 0x10 };
			System.arraycopy(call, 0, bytes, offset, call.length);
		}
		bytes[0x100 + 140] = (byte) 0xc9;
		bytes[0x1400] = (byte) 0xd3;
		bytes[0x1401] = 6;
		bytes[0x1402] = (byte) 0xc9;
		Address start = installCode(bytes, "TI-86");
		analyze(start, bytes.length);
		assertTrue(program.getOptions(Program.PROGRAM_INFO)
			.getLong("TI Mapper Summary Budget Exhaustions", 0) > 0);
		assertTrue(TiBankedMemoryAnalysis.stringMap(program, TiBankedMemoryAnalysis.FLOW_FRONTIERS)
			.getString(start).contains("MAPPER_SUMMARY_WORK_LIMIT"));
	}

	@Test
	public void copiedBootStubWithAlternateEntryIsNotSummarized() throws Exception {
		copiedBootTest(7, true, false);
	}

	@Test
	public void copiedBootStubCannotFetchRemainingBytesFromDifferentRamPage() throws Exception {
		copiedBootTest(7, false, false, 0x41);
	}

	private void copiedBootTest(int count, boolean alternateEntry, boolean expected) throws Exception {
		copiedBootTest(count, alternateEntry, expected, 0x40);
	}

	private void copiedBootTest(int count, boolean alternateEntry, boolean expected, int ramLatch) throws Exception {
		byte[] bytes = new byte[71];
		byte[] code = { 0x3e, (byte) ramLatch, (byte) 0xd3, 7, 1, (byte) count, 0,
			0x21, 0x40, 0, 0x11, (byte) 0xf8, (byte) 0xff, (byte) 0xed, (byte) 0xb0,
			(byte) 0xc3, (byte) 0xf8, (byte) 0xff };
		System.arraycopy(code, 0, bytes, 0, code.length);
		System.arraycopy(new byte[] { 0x3a, 0x10, (byte) 0xc0, (byte) 0xc9 }, 0, bytes, 32, 4);
		System.arraycopy(new byte[] { 0x3e, 0, (byte) 0xd3, 4, (byte) 0xc3, 32, 0 }, 0, bytes, 64, 7);
		Address start = installCode(bytes, "TI-83 Plus");
		if (alternateEntry) program.getSymbolTable().addExternalEntryPoint(start.add(13));
		analyze(start, bytes.length);
		String frontier = TiBankedMemoryAnalysis.stringMap(program, TiBankedMemoryAnalysis.FLOW_FRONTIERS)
			.getString(start.add(15));
		assertEquals(expected, frontier != null && frontier.contains("SUMMARIZED_COPIED_BOOT"));
		if (expected) {
			assertNotEquals(TiBankedMemoryAccessInfo.Reason.UNREACHED,
				TiBankedMemoryAnalysis.getAccessInfo(program, start.add(32)).orElseThrow().accesses().get(0).reason());
		}
		assertNull(program.getListing().getInstructionAt(start.getAddressSpace().getAddress(0xfff8)));
	}

	@Test
	public void unreachedLiteralPointerIsNotLostOrClaimedRooted() throws Exception {
		byte[] bytes = { (byte) 0xc9, 0x3a, 0, (byte) 0xc1, (byte) 0xc9 };
		Address start = installCode(bytes, "TI-86");
		analyze(start, bytes.length);
		var access = TiBankedMemoryAnalysis.getAccessInfo(program, start.add(1)).orElseThrow()
			.accesses().get(0);
		assertEquals(TiBankedMemoryAccessInfo.Reason.UNREACHED, access.reason());
		assertEquals(List.of(0xc100), access.logicalAddresses());
		assertEquals(TiBankedMemoryAccessInfo.Coverage.UNREACHED, access.audit().coverage());
		assertEquals(TiBankedMemoryAccessInfo.Precision.SINGLE, access.audit().pointer());
		assertEquals(TiBankedMemoryAccessInfo.Precision.NOT_EVALUATED, access.audit().mapper());
	}

	private TiPcodeAbstractInterpreter interpretMemoryProgram(byte[] bytes) throws Exception {
		return interpretMemoryProgram(bytes, false);
	}

	@Test
	public void scopedBankReloadIsLimitedToStraightLineExecution() throws Exception {
		var interpreter = interpretMemoryProgram(new byte[] { 0x3e, 3, 0x32, 0, 0x40,
			0x3a, 0, 0x40, (byte) 0xd3, 5, 0x3a, 0, 0x40, (byte) 0xd3, 6,
			(byte) 0xc9 }, true);
		var space = program.getAddressFactory().getDefaultAddressSpace();
		assertEquals(Set.of(3), interpreter.ioWriteAt(space.getAddress(8)).values());
		assertFalse(interpreter.ioWriteAt(space.getAddress(8)).unknownValue());
		assertTrue(interpreter.ioWriteAt(space.getAddress(13)).unknownValue());
	}

	@Test
	public void scopedBanksInOtherWindowsMayAlias() throws Exception {
		var interpreter = interpretMemoryProgram(new byte[] { 0x3e, 3, 0x32, 0, 0x40,
			0x3e, 4, 0x32, 0, (byte) 0x80, 0x3a, 0, 0x40, (byte) 0xd3, 5,
			(byte) 0xc9 }, true);
		assertTrue(interpreter.ioWriteAt(program.getAddressFactory().getDefaultAddressSpace()
			.getAddress(13)).unknownValue());
	}

	@Test
	public void unknownBankMayBeRomSoStoreDoesNotProveReload() throws Exception {
		byte[] bytes = { (byte) 0xdb, 7, (byte) 0xd3, 5, 0x3e, 3,
			0x32, 0x10, 0x40, 0x3a, 0x10, 0x40, (byte) 0xd3, 6,
			0x3a, 0x10, (byte) 0x80, (byte) 0xc9 };
		Address start = installCode(bytes, "TI-86");
		analyze(start, bytes.length);
		var mapper = TiBankedMemoryAnalysis.getAccessInfo(program, start.add(14)).orElseThrow()
			.mapperState().get(2);
		assertTrue(mapper.isEmpty() || mapper.stream().anyMatch(value -> value.startsWith("$")));
		assertFalse(program.getOptions(Program.PROGRAM_INFO)
			.getString("TI Abstract Execution Diagnostics", "").contains("pcodeFallback/"));
	}

	@Test
	public void stableAmbiguousRamBankAllowsScopedReload() throws Exception {
		byte[] bytes = { (byte) 0xdb, 7, (byte) 0xb7, 0x28, 4, 0x3e, 0x40, 0x18, 2,
			0x3e, 0x41, (byte) 0xd3, 5, 0x3e, 3, 0x32, 0x10, 0x40,
			0x3a, 0x10, 0x40, (byte) 0xd3, 6, 0x3a, 0x10, (byte) 0x80, (byte) 0xc9 };
		Address start = installCode(bytes, "TI-86");
		var space = program.getAddressFactory().getDefaultAddressSpace();
		for (int page = 0; page < 2; page++) {
			var block = program.getMemory().createUninitializedBlock("WIN1_RAM_%02X".formatted(page),
				space.getAddress(0x4000), 0x4000, true);
			block.setWrite(true);
		}
		analyze(start, bytes.length);
		assertEquals(Set.of("RAM_00", "RAM_01"), TiBankedMemoryAnalysis.getAccessInfo(program,
			start.add(18)).orElseThrow().mapperState().get(1));
		assertEquals(Set.of("ROM_03"), TiBankedMemoryAnalysis.getAccessInfo(program,
			start.add(23)).orElseThrow().mapperState().get(2));
	}

	@Test
	public void scopedBankIdentityDoesNotCrossBranch() throws Exception {
		var interpreter = interpretMemoryProgram(new byte[] { 0x3e, 3, 0x32, 0, 0x40,
			0x18, 0, 0x3a, 0, 0x40, (byte) 0xd3, 5, (byte) 0xc9 }, true);
		assertTrue(interpreter.ioWriteAt(program.getAddressFactory().getDefaultAddressSpace()
			.getAddress(10)).unknownValue());
	}

	private TiPcodeAbstractInterpreter interpretMemoryProgram(byte[] bytes, boolean scoped) throws Exception {
		return interpretMemoryProgram(bytes, scoped, false);
	}

	@Test
	public void cpuStoreDoesNotReplaceImmutableRomContents() throws Exception {
		var interpreter = interpretMemoryProgram(new byte[] { 0x3e, 3, 0x32, 0x10, 0x40,
			0x3a, 0x10, 0x40, (byte) 0xd3, 5, (byte) 0xc9 }, false, true);
		var output = interpreter.ioWriteAt(program.getAddressFactory().getDefaultAddressSpace()
			.getAddress(8));
		assertEquals(Set.of(5), output.values());
		assertFalse(output.unknownValue());
	}

	private TiPcodeAbstractInterpreter interpretMemoryProgram(byte[] bytes, boolean scoped,
			boolean immutable) throws Exception {
		return interpretMemoryProgram(bytes, scoped, immutable, false);
	}

	@Test
	public void partlyReadOnlyWordStoreCannotForwardOrLeaveStaleBytes() throws Exception {
		var interpreter = interpretMemoryProgram(new byte[] { 0x3e, 3, 0x32, 0, (byte) 0xc1,
			0x21, 4, 0, 0x22, 0, (byte) 0xc1, 0x3a, 0, (byte) 0xc1,
			(byte) 0xd3, 5, (byte) 0xc9 }, false, false, true);
		var output = interpreter.ioWriteAt(program.getAddressFactory().getDefaultAddressSpace()
			.getAddress(14));
		assertTrue(output.unknownValue());
	}

	private TiPcodeAbstractInterpreter interpretMemoryProgram(byte[] bytes, boolean scoped,
			boolean immutable, boolean mixedWord) throws Exception {
		Address start = installCode(bytes, "TI-86");
		AddressSet code = new AddressSet(start, start.add(bytes.length - 1));
		assertTrue(new DisassembleCommand(code, code).applyTo(program));
		Set<Address> reachable = new HashSet<>();
		for (Instruction instruction : program.getListing().getInstructions(true)) {
			reachable.add(instruction.getMinAddress());
		}
		var interpreter = new TiPcodeAbstractInterpreter(program, (instruction, logical, size) -> {
			List<String> cells = new ArrayList<>();
			for (int i = 0; i < size; i++) {
				int offset = (logical + i) & 0xffff;
				cells.add(scoped ? "scoped:%d:%04X".formatted(offset / 0x4000, offset) :
					"RAM:%04X".formatted(offset));
			}
			byte[] contents = immutable ? new byte[size] : null;
			if (contents != null) {
				Arrays.fill(contents, (byte) 5);
			}
			return List.of(new TiPcodeAbstractInterpreter.MemoryCell(String.join(",", cells), contents,
				!immutable && !(mixedWord && size > 1)));
		}, TaskMonitor.DUMMY);
		interpreter.analyze(reachable, List.of(start), false, 0);
		return interpreter;
	}

	private void analyze(Address start, int length) throws Exception {
		AddressSet codeSet = new AddressSet(start, start.add(length - 1));
		assertTrue(new DisassembleCommand(codeSet, codeSet).applyTo(program));
		assertTrue(new TiBankSwitchAnalyzer().added(program, codeSet, TaskMonitor.DUMMY,
			new MessageLog()));
	}
}
