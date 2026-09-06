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

import java.util.Optional;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Program;
import ghidra.program.model.util.*;
import ghidra.util.Saveable;
import ghidra.util.exception.DuplicateNameException;

/** Public query API for persisted TI bank-qualified p-code memory accesses. */
public final class TiBankedMemoryAnalysis {
	public static final String PROPERTY_MAP_NAME = "TI Banked Memory Accesses";
	public static final String FLOW_FRONTIERS = "TI Analysis Flow Frontiers";
	static final String COMPUTED_FLOWS = "TI Owned Computed Flows";
	static final String TAIL_DISPATCH_CALLS = "TI Owned Tail Dispatch Calls";

	private TiBankedMemoryAnalysis() {
	}

	static StringPropertyMap stringMap(Program program, String name) {
		StringPropertyMap existing = program.getUsrPropertyManager().getStringPropertyMap(name);
		if (existing != null) {
			return existing;
		}
		try {
			return program.getUsrPropertyManager().createStringPropertyMap(name);
		}
		catch (DuplicateNameException e) {
			throw new IllegalStateException(e);
		}
	}

	public static Optional<TiBankedMemoryAccessInfo> getAccessInfo(Program program,
			Address instructionAddress) {
		ObjectPropertyMap<? extends Saveable> map =
			program.getUsrPropertyManager().getObjectPropertyMap(PROPERTY_MAP_NAME);
		if (map == null || map.getValueClass() != TiBankedMemoryAccessInfo.class) {
			return Optional.empty();
		}
		Saveable value = map.get(instructionAddress);
		return value instanceof TiBankedMemoryAccessInfo info ? Optional.of(info) : Optional.empty();
	}

	@SuppressWarnings("unchecked")
	static ObjectPropertyMap<TiBankedMemoryAccessInfo> getOrCreateMap(Program program) {
		PropertyMapManager manager = program.getUsrPropertyManager();
		ObjectPropertyMap<? extends Saveable> existing =
			manager.getObjectPropertyMap(PROPERTY_MAP_NAME);
		if (existing != null) {
			if (existing.getValueClass() != TiBankedMemoryAccessInfo.class) {
				throw new IllegalStateException("Unexpected property type for " + PROPERTY_MAP_NAME);
			}
			return (ObjectPropertyMap<TiBankedMemoryAccessInfo>) existing;
		}
		try {
			return manager.createObjectPropertyMap(PROPERTY_MAP_NAME,
				TiBankedMemoryAccessInfo.class);
		}
		catch (DuplicateNameException e) {
			throw new IllegalStateException(e);
		}
	}
}
