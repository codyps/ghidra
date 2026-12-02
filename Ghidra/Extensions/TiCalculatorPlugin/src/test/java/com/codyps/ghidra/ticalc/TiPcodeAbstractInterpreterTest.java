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

import java.util.Set;

import org.junit.Test;

import com.codyps.ghidra.ticalc.TiPcodeAbstractInterpreter.Value;

public class TiPcodeAbstractInterpreterTest {
	@Test
	public void agreeingLowBytesRemainKnown() {
		Value alternatives = Value.constant(0x1234, 2).merge(Value.constant(0x5634, 2));
		for (Value low : new Value[] { alternatives.resize(1), alternatives.extract(0, 1, false),
			alternatives.extract(1, 1, true) }) {
			assertEquals(Set.of(0x34), low.constants16());
			assertFalse(low.hasUnknown());
		}
	}

	@Test
	public void discardedSymbolicBytesRemainUnknown() {
		Value alternatives = Value.constant(0x1234, 2).merge(Value.affine("$entry.HL", 0, 2));
		for (Value low : new Value[] { alternatives.resize(1), alternatives.extract(0, 1, false) }) {
			assertEquals(Set.of(0x34), low.constants16());
			assertTrue(low.hasUnknown());
		}
	}
}
