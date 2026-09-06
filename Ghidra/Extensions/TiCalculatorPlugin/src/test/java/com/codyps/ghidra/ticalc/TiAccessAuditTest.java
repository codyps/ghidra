/* ###
 * IP: GHIDRA
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy at http://www.apache.org/licenses/LICENSE-2.0
 * Unless required by applicable law or agreed to in writing, software distributed
 * under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR
 * CONDITIONS OF ANY KIND, either express or implied.
 */
package com.codyps.ghidra.ticalc;

import static org.junit.Assert.*;
import java.util.*;
import org.junit.Test;
import com.codyps.ghidra.ticalc.TiBankedMemoryAccessInfo.*;

public class TiAccessAuditTest {
	private Access access(Reason reason, List<String> expressions) {
		return new Access(0, 0, Kind.READ, Role.MEMORY, 1, true, Resolution.RELATIONAL,
			reason, List.of(), expressions, List.of());
	}

	@Test
	public void runtimePlaceholderIsNotAProvenRelationship() {
		Audit audit = access(Reason.SYMBOLIC_MAPPER,
			List.of("memory[$runtime@ram:0010.HL]", "bank[$entry,win1]")).audit();
		assertEquals(Precision.OPAQUE, audit.pointer());
		assertEquals(Precision.RELATIVE, audit.mapper());
		assertTrue(audit.runtimePlaceholder());
		assertTrue(audit.bankAndPointer());
	}

	@Test
	public void frameRelationshipAndUnreachedAreDistinct() {
		assertEquals(Precision.RELATIVE, access(Reason.SYMBOLIC_POINTER,
			List.of("memory[$func@ram:0010.SP-2]")).audit().pointer());
		assertEquals(Coverage.UNREACHED, access(Reason.UNREACHED, List.of()).audit().coverage());
		assertEquals(Precision.NOT_EVALUATED,
			access(Reason.UNREACHED, List.of()).audit().mapper());
	}

	@Test
	public void persistenceCandidatesAreCanonical() {
		Access a = new Access(0, 0, Kind.READ, Role.MEMORY, 1, true,
			Resolution.AMBIGUOUS, Reason.MULTIPLE_POINTERS, List.of(2, 1, 2),
			List.of("z", "a", "z"), List.of());
		assertEquals(List.of(1, 2), a.logicalAddresses());
		assertEquals(List.of("a", "z"), a.expressions());
	}

	@Test
	public void distinctPointersDoNotImplyDistinctBanks() {
		Access a = new Access(0, 0, Kind.READ, Role.MEMORY, 1, true,
			Resolution.AMBIGUOUS, Reason.MULTIPLE_POINTERS, List.of(0x4000, 0x4001),
			List.of(), List.of(new ByteDestination(0, 0x4000, "WIN1_RAM_00::4000"),
				new ByteDestination(0, 0x4001, "WIN1_RAM_00::4001")));
		assertEquals(Precision.FINITE, a.audit().pointer());
		assertEquals(Precision.SINGLE, a.audit().mapper());
	}

	@Test
	public void finiteBanksRemainIndependentOfConcretePointer() {
		Access a = new Access(0, 0, Kind.READ, Role.MEMORY, 1, true,
			Resolution.AMBIGUOUS, Reason.MULTIPLE_MAPPINGS, List.of(0x4000),
			List.of(), List.of(new ByteDestination(0, 0x4000, "WIN1_RAM_00::4000"),
				new ByteDestination(0, 0x4000, "WIN1_RAM_01::4000")));
		assertEquals(Precision.SINGLE, a.audit().pointer());
		assertEquals(Precision.FINITE, a.audit().mapper());
	}
}
