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
import ghidra.program.model.listing.Program;
import ghidra.util.*;
import ghidra.util.classfinder.ExtensionPoint;

/**
 * Persisted, queryable description of the TI mapper state and p-code memory accesses at one
 * instruction.  References remain the primary Ghidra representation for resolved destinations;
 * this property preserves ambiguous and unresolved accesses that a reference cannot express.
 */
public final class TiBankedMemoryAccessInfo implements Saveable, ExtensionPoint {
	public enum Kind { READ, WRITE }
	public enum Resolution { UNIQUE, AMBIGUOUS, UNKNOWN }

	/** One possible physical destination for a byte within an access. */
	public record ByteDestination(int byteOffset, int logicalAddress, String addressText) {
		public ByteDestination {
			logicalAddress &= 0xffff;
			Objects.requireNonNull(addressText);
		}

		/** Resolve the persisted address using the supplied program's address factory. */
		public Address address(Program program) {
			return program.getAddressFactory().getAddress(addressText);
		}
	}

	/** A single direct or computed p-code memory access. */
	public record Access(int pcodeOpIndex, int operandIndex, Kind kind, int size,
			boolean indirect, Resolution resolution, List<Integer> logicalAddresses,
			List<ByteDestination> destinations) {
		public Access {
			Objects.requireNonNull(kind);
			Objects.requireNonNull(resolution);
			logicalAddresses = logicalAddresses.stream().map(value -> value & 0xffff).toList();
			destinations = List.copyOf(destinations);
		}
	}

	private static final Class<?>[] STORAGE_FIELDS = { String.class, String[].class };
	private String mapperState = "";
	private String[] encodedAccesses = new String[0];

	/** Required for property-map restoration. */
	public TiBankedMemoryAccessInfo() {
	}

	TiBankedMemoryAccessInfo(Map<Integer, Set<String>> mapperState, List<Access> accesses) {
		this.mapperState = encodeMapperState(mapperState);
		encodedAccesses = accesses.stream().map(TiBankedMemoryAccessInfo::encodeAccess)
				.toArray(String[]::new);
	}

	/**
	 * Return candidate pages for each switchable window.  An empty set denotes unknown state.
	 */
	public Map<Integer, Set<String>> mapperState() {
		LinkedHashMap<Integer, Set<String>> result = new LinkedHashMap<>();
		if (mapperState == null || mapperState.isEmpty()) {
			return result;
		}
		for (String windowText : mapperState.split(";")) {
			String[] parts = windowText.split("=", 2);
			if (parts.length != 2) {
				continue;
			}
			int window = Integer.parseInt(parts[0]);
			Set<String> pages = "?".equals(parts[1]) ? Set.of() :
				Collections.unmodifiableSet(new LinkedHashSet<>(List.of(parts[1].split(","))));
			result.put(window, pages);
		}
		return Collections.unmodifiableMap(result);
	}

	public List<Access> accesses() {
		if (encodedAccesses == null || encodedAccesses.length == 0) {
			return List.of();
		}
		return Arrays.stream(encodedAccesses).map(TiBankedMemoryAccessInfo::decodeAccess).toList();
	}

	private static String encodeMapperState(Map<Integer, Set<String>> state) {
		return state.entrySet().stream().sorted(Map.Entry.comparingByKey())
				.map(entry -> entry.getKey() + "=" +
					(entry.getValue().isEmpty() ? "?" : String.join(",", entry.getValue())))
				.collect(java.util.stream.Collectors.joining(";"));
	}

	private static String encodeAccess(Access access) {
		String logical = access.logicalAddresses().stream()
				.map(value -> "%04X".formatted(value)).collect(java.util.stream.Collectors.joining(","));
		String destinations = access.destinations().stream()
				.map(destination -> "%d,%04X,%s".formatted(destination.byteOffset(),
					destination.logicalAddress(), destination.addressText()))
				.collect(java.util.stream.Collectors.joining("~"));
		return "%d|%d|%s|%d|%s|%s|%s|%s".formatted(access.pcodeOpIndex(),
			access.operandIndex(), access.kind().name(), access.size(), access.indirect(),
			access.resolution().name(), logical, destinations);
	}

	private static Access decodeAccess(String text) {
		String[] fields = text.split("\\|", -1);
		if (fields.length != 8) {
			throw new IllegalArgumentException("Invalid TI banked-memory access property: " + text);
		}
		List<Integer> logical = fields[6].isEmpty() ? List.of() :
			Arrays.stream(fields[6].split(",")).map(value -> Integer.parseInt(value, 16)).toList();
		List<ByteDestination> destinations = fields[7].isEmpty() ? List.of() :
			Arrays.stream(fields[7].split("~")).map(value -> {
				String[] parts = value.split(",", 3);
				return new ByteDestination(Integer.parseInt(parts[0]),
					Integer.parseInt(parts[1], 16), parts[2]);
			}).toList();
		return new Access(Integer.parseInt(fields[0]), Integer.parseInt(fields[1]),
			Kind.valueOf(fields[2]), Integer.parseInt(fields[3]), Boolean.parseBoolean(fields[4]),
			Resolution.valueOf(fields[5]), logical, destinations);
	}

	@Override
	public Class<?>[] getObjectStorageFields() {
		return STORAGE_FIELDS.clone();
	}

	@Override
	public void save(ObjectStorage storage) {
		storage.putString(mapperState);
		storage.putStrings(encodedAccesses);
	}

	@Override
	public void restore(ObjectStorage storage) {
		mapperState = storage.getString();
		encodedAccesses = storage.getStrings();
	}

	@Override
	public int getSchemaVersion() {
		return 0;
	}

	@Override
	public boolean isUpgradeable(int oldSchemaVersion) {
		return false;
	}

	@Override
	public boolean upgrade(ObjectStorage oldStorage, int oldSchemaVersion,
			ObjectStorage currentStorage) {
		return false;
	}

	@Override
	public boolean isPrivate() {
		return false;
	}
}
