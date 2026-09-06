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
	public enum Role { MEMORY, STACK, CONTROL_STACK }
	public enum Resolution { UNIQUE, AMBIGUOUS, RELATIONAL, UNKNOWN }
	public enum Coverage { ROOTED, UNREACHED }
	public enum Precision { SINGLE, FINITE, RELATIVE, OPAQUE, UNKNOWN, NOT_EVALUATED }
	/** Orthogonal confidence dimensions; RELATIONAL alone is not a completeness claim. */
	public record Audit(Coverage coverage, Precision pointer, Precision mapper,
			boolean runtimePlaceholder, boolean bankAndPointer) {}
	public enum Reason {
		NONE, UNKNOWN_POINTER, PARTIAL_POINTER, SYMBOLIC_POINTER, UNKNOWN_MAPPER, SYMBOLIC_MAPPER,
		MULTIPLE_POINTERS, MULTIPLE_MAPPINGS, UNREACHED
	}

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
	public record Access(int pcodeOpIndex, int operandIndex, Kind kind, Role role, int size,
			boolean indirect, Resolution resolution, Reason reason,
			List<Integer> logicalAddresses, List<String> expressions,
			List<ByteDestination> destinations) {
		public Access {
			Objects.requireNonNull(kind);
			Objects.requireNonNull(role);
			Objects.requireNonNull(resolution);
			Objects.requireNonNull(reason);
			logicalAddresses = logicalAddresses.stream().map(value -> value & 0xffff)
				.distinct().sorted().toList();
			expressions = expressions.stream().distinct().sorted().toList();
			destinations = destinations.stream().distinct().sorted(Comparator
				.comparingInt(ByteDestination::byteOffset)
				.thenComparingInt(ByteDestination::logicalAddress)
				.thenComparing(ByteDestination::addressText)).toList();
		}

		public Audit audit() {
			if (reason == Reason.UNREACHED) {
				return new Audit(Coverage.UNREACHED, logicalAddresses.isEmpty() ? Precision.NOT_EVALUATED :
					logicalAddresses.size() == 1 ? Precision.SINGLE : Precision.FINITE,
					Precision.NOT_EVALUATED, false, false);
			}
			boolean runtime = expressions.stream().anyMatch(e -> e.contains("$runtime"));
			boolean pointerExpression = expressions.stream().anyMatch(e -> e.startsWith("memory["));
			boolean bankExpression = expressions.stream().anyMatch(e -> e.startsWith("bank["));
			Precision pointer = runtime ? Precision.OPAQUE : pointerExpression ? Precision.RELATIVE :
				reason == Reason.PARTIAL_POINTER || logicalAddresses.isEmpty() ? Precision.UNKNOWN :
				logicalAddresses.size() == 1 ? Precision.SINGLE : Precision.FINITE;
			Precision mapper;
			if (bankExpression) {
				mapper = expressions.stream().anyMatch(e -> e.startsWith("bank[") &&
					e.contains("$dynamic")) ? Precision.OPAQUE : Precision.RELATIVE;
			}
			else if (reason == Reason.UNKNOWN_MAPPER || destinations.isEmpty()) {
				mapper = Precision.UNKNOWN;
			}
			else {
				// Count alternatives for the same logical byte, not different pointer inputs.
				Map<String, Set<String>> candidates = new HashMap<>();
				for (ByteDestination destination : destinations) {
					candidates.computeIfAbsent(destination.byteOffset() + ":" +
						destination.logicalAddress(), k -> new HashSet<>()).add(destination.addressText());
				}
				mapper = candidates.values().stream().anyMatch(s -> s.size() > 1) ?
					Precision.FINITE : Precision.SINGLE;
			}
			return new Audit(Coverage.ROOTED, pointer, mapper, runtime,
				pointerExpression && bankExpression);
		}

		/** Compatibility constructor for callers without relational destinations. */
		public Access(int pcodeOpIndex, int operandIndex, Kind kind, Role role, int size,
				boolean indirect, Resolution resolution, Reason reason,
				List<Integer> logicalAddresses, List<ByteDestination> destinations) {
			this(pcodeOpIndex, operandIndex, kind, role, size, indirect, resolution, reason,
				logicalAddresses, List.of(), destinations);
		}

		/** Compatibility constructor for callers that do not distinguish access roles or causes. */
		public Access(int pcodeOpIndex, int operandIndex, Kind kind, int size,
				boolean indirect, Resolution resolution, List<Integer> logicalAddresses,
				List<ByteDestination> destinations) {
			this(pcodeOpIndex, operandIndex, kind, Role.MEMORY, size, indirect, resolution,
				legacyReason(resolution, logicalAddresses, destinations),
				logicalAddresses, List.of(), destinations);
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
	 * Return candidate mappings for each switchable window.  Concrete mappings use names such as
	 * {@code ROM_03}; {@code $entry} and {@code $saved} are relational mappings.  An empty set
	 * denotes completely unknown state.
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
					(entry.getValue().isEmpty() ? "?" : String.join(",", new TreeSet<>(entry.getValue()))))
				.collect(java.util.stream.Collectors.joining(";"));
	}

	private static String encodeAccess(Access access) {
		String logical = access.logicalAddresses().stream()
				.map(value -> "%04X".formatted(value)).collect(java.util.stream.Collectors.joining(","));
		String destinations = access.destinations().stream()
				.map(destination -> "%d,%04X,%s".formatted(destination.byteOffset(),
					destination.logicalAddress(), destination.addressText()))
				.collect(java.util.stream.Collectors.joining("~"));
		String expressions = String.join("~", access.expressions());
		return "%d|%d|%s|%s|%d|%s|%s|%s|%s|%s|%s".formatted(access.pcodeOpIndex(),
			access.operandIndex(), access.kind().name(), access.role().name(), access.size(),
			access.indirect(), access.resolution().name(), access.reason().name(), logical,
			expressions, destinations);
	}

	private static Access decodeAccess(String text) {
		String[] fields = text.split("\\|", -1);
		if (fields.length != 8 && fields.length != 10 && fields.length != 11) {
			throw new IllegalArgumentException("Invalid TI banked-memory access property: " + text);
		}
		boolean legacy = fields.length == 8;
		int logicalIndex = legacy ? 6 : 8;
		int expressionIndex = fields.length == 11 ? 9 : -1;
		int destinationIndex = legacy ? 7 : fields.length == 11 ? 10 : 9;
		List<Integer> logical = fields[logicalIndex].isEmpty() ? List.of() :
			Arrays.stream(fields[logicalIndex].split(","))
					.map(value -> Integer.parseInt(value, 16)).toList();
		List<ByteDestination> destinations = fields[destinationIndex].isEmpty() ? List.of() :
			Arrays.stream(fields[destinationIndex].split("~")).map(value -> {
				String[] parts = value.split(",", 3);
				return new ByteDestination(Integer.parseInt(parts[0]),
					Integer.parseInt(parts[1], 16), parts[2]);
			}).toList();
		List<String> expressions = expressionIndex < 0 || fields[expressionIndex].isEmpty() ?
			List.of() : List.of(fields[expressionIndex].split("~"));
		if (legacy) {
			Resolution resolution = Resolution.valueOf(fields[5]);
			return new Access(Integer.parseInt(fields[0]), Integer.parseInt(fields[1]),
				Kind.valueOf(fields[2]), Role.MEMORY, Integer.parseInt(fields[3]),
				Boolean.parseBoolean(fields[4]), resolution,
				legacyReason(resolution, logical, destinations),
				logical, List.of(), destinations);
		}
		return new Access(Integer.parseInt(fields[0]), Integer.parseInt(fields[1]),
			Kind.valueOf(fields[2]), Role.valueOf(fields[3]), Integer.parseInt(fields[4]),
			Boolean.parseBoolean(fields[5]), Resolution.valueOf(fields[6]),
			Reason.valueOf(fields[7]), logical, expressions, destinations);
	}

	private static Reason legacyReason(Resolution resolution, List<Integer> logical,
			List<ByteDestination> destinations) {
		if (resolution != Resolution.UNKNOWN) {
			return Reason.NONE;
		}
		if (logical.isEmpty()) {
			return Reason.UNKNOWN_POINTER;
		}
		return destinations.isEmpty() ? Reason.UNKNOWN_MAPPER : Reason.PARTIAL_POINTER;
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
