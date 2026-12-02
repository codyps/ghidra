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
import java.util.Map.Entry;
import java.util.stream.Stream;

import ghidra.app.plugin.processors.sleigh.SleighLanguage;
import ghidra.pcode.exec.*;
import ghidra.pcode.exec.PcodeExecutorStatePiece.Reason;
import ghidra.pcode.opbehavior.*;
import ghidra.pcode.utils.Utils;
import ghidra.program.model.address.*;
import ghidra.program.model.lang.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.*;
import ghidra.program.model.pcode.*;
import ghidra.program.model.symbol.*;
import ghidra.util.task.TaskMonitor;

/**
 * Bounded forward abstract execution for TI Z80 programs.
 * <p>
 * The existing bank analyzer has several precise demand-driven resolvers.  This interpreter
 * complements them with one coherent machine state, so values can travel through registers,
 * stack slots, writable RAM, calls, returns, and CFG joins.  It intentionally records symbolic
 * entry-relative addresses rather than inventing a concrete runtime stack pointer.
 */
final class TiPcodeAbstractInterpreter {
	private static final int MAX_ATOMS = 32;
	private static final int MAX_STEPS = 2_000_000;
	private static final int MAX_FORWARDED_CELLS = 256;

	/** A mapper-qualified abstract memory cell and, when immutable, its concrete contents. */
	record MemoryCell(String key, byte[] concrete, boolean writable) {
		MemoryCell(String key, byte[] concrete) {
			this(key, concrete, concrete == null);
		}
		MemoryCell {
			Objects.requireNonNull(key);
			concrete = concrete == null ? null : concrete.clone();
		}
	}

	@FunctionalInterface
	interface MemoryResolver {
		List<MemoryCell> resolve(Address instruction, int logicalAddress, int size);
	}

	/** Immutable mapper facts carried with a machine state, not a listing-wide union. */
	interface ExecutionMapping {
		ExecutionMapping merge(ExecutionMapping other);
		ExecutionMapping atFetch(Address address);
		ExecutionMapping write(Set<Integer> ports, Set<Integer> values, boolean unknownPort,
			boolean unknownValue);
		List<Address> targets(Address logical);
		boolean canDecode(Address target);
		List<MemoryCell> memory(int logical, int size);
	}

	record SyntheticFlow(Address source, Address target, ExecutionMapping mapping, boolean publishJump) {}
	private record ComputedJump(Set<SyntheticFlow> flows, Set<String> frontiers) {}
	private final Set<SyntheticFlow> syntheticFlows = new HashSet<>();
	private java.util.function.Function<Address, ExecutionMapping> mappingSeeds;
	void setMappingSeeds(java.util.function.Function<Address, ExecutionMapping> seeds) {
		mappingSeeds = seeds;
	}
	Set<SyntheticFlow> syntheticFlows() {
		Set<SyntheticFlow> result = new HashSet<>(syntheticFlows);
		computedJumps.values().forEach(jump -> result.addAll(jump.flows()));
		return result;
	}

	/** Constants and entry-relative affine expressions are the useful address atoms on Z80. */
	private sealed interface Atom permits ConstantAtom, AffineAtom {
		String describe();
	}

	private record ConstantAtom(long value) implements Atom {
		@Override
		public String describe() {
			return "0x%X".formatted(value);
		}
	}

	private record AffineAtom(String base, long delta) implements Atom {
		@Override
		public String describe() {
			if (delta == 0) {
				return base;
			}
			return delta > 0 ? "%s+0x%X".formatted(base, delta) :
				"%s-0x%X".formatted(base, -delta);
		}
	}

	/** Abstract p-code value.  {@code unknown} means the listed atoms are not exhaustive. */
	static final class Value {
		private final Set<Atom> atoms;
		private final boolean unknown;
		private final int size;

		private Value(Collection<? extends Atom> atoms, boolean unknown, int size) {
			LinkedHashSet<Atom> normalized = new LinkedHashSet<>();
			long mask = mask(size);
			for (Atom atom : atoms) {
				if (atom instanceof ConstantAtom constant) {
					normalized.add(new ConstantAtom(constant.value() & mask));
				}
				else {
					normalized.add(atom);
				}
			}
			if (normalized.size() > MAX_ATOMS) {
				normalized.clear();
				unknown = true;
			}
			this.atoms = Collections.unmodifiableSet(normalized);
			this.unknown = unknown;
			this.size = size;
		}

		static Value unknown(int size) {
			return new Value(Set.of(), true, size);
		}

		static Value constant(long value, int size) {
			return new Value(Set.of(new ConstantAtom(value)), false, size);
		}

		static Value affine(String base, long delta, int size) {
			return new Value(Set.of(new AffineAtom(base, delta)), false, size);
		}

		Value merge(Value other) {
			int mergedSize = Math.max(size, other.size);
			// Unknown denotes every value at a join.  Retaining a few observed atoms alongside top
			// causes a non-monotone grow/collapse/regrow cycle once the candidate cap is reached.
			if (unknown || other.unknown) {
				return unknown(mergedSize);
			}
			LinkedHashSet<Atom> result = new LinkedHashSet<>(resize(mergedSize).atoms);
			result.addAll(other.resize(mergedSize).atoms);
			return new Value(result, false, mergedSize);
		}

		Value resize(int newSize) {
			if (newSize == size) {
				return this;
			}
			LinkedHashSet<Atom> result = new LinkedHashSet<>();
			boolean lostAtom = false;
			for (Atom atom : atoms) {
				if (atom instanceof ConstantAtom constant) {
					result.add(new ConstantAtom(constant.value() & mask(newSize)));
				}
				else if (newSize >= size) {
					result.add(atom);
				}
				else {
					lostAtom = true;
				}
			}
			return new Value(result, unknown || lostAtom, newSize);
		}

		Value extract(int byteOffset, int newSize, boolean bigEndian) {
			if (byteOffset == 0 && newSize == size) {
				return this;
			}
			int shift = bigEndian ? (size - byteOffset - newSize) * 8 : byteOffset * 8;
			if (shift < 0) {
				return unknown(newSize);
			}
			LinkedHashSet<Atom> result = new LinkedHashSet<>();
			boolean lostAtom = false;
			for (Atom atom : atoms) {
				if (atom instanceof ConstantAtom constant) {
					result.add(new ConstantAtom((constant.value() >>> shift) & mask(newSize)));
				}
				else {
					lostAtom = true;
				}
			}
			return new Value(result, unknown || lostAtom, newSize);
		}

		Set<Integer> constants16() {
			LinkedHashSet<Integer> result = new LinkedHashSet<>();
			for (Atom atom : atoms) {
				if (atom instanceof ConstantAtom constant) {
					result.add((int) constant.value() & 0xffff);
				}
			}
			return Collections.unmodifiableSet(result);
		}

		List<String> expressions() {
			return atoms.stream()
				.filter(AffineAtom.class::isInstance)
				.map(Atom::describe)
				.sorted()
				.toList();
		}

		boolean hasUnknown() {
			return unknown;
		}

		boolean isOnlyConstant() {
			return !unknown && atoms.size() == 1 && atoms.iterator().next() instanceof ConstantAtom;
		}

		boolean isOnlyAffine() {
			return !unknown && !atoms.isEmpty() && atoms.stream().allMatch(AffineAtom.class::isInstance);
		}

		long onlyConstant() {
			return ((ConstantAtom) atoms.iterator().next()).value();
		}

		int size() {
			return size;
		}

		Set<Atom> atoms() {
			return atoms;
		}

		@Override
		public boolean equals(Object obj) {
			return obj instanceof Value other && size == other.size && unknown == other.unknown &&
				atoms.equals(other.atoms);
		}

		@Override
		public int hashCode() {
			return Objects.hash(atoms, unknown, size);
		}

		@Override
		public String toString() {
			List<String> parts = atoms.stream().map(Atom::describe).toList();
			return parts + (unknown ? "+?" : "");
		}
	}

	record Pointer(Set<Integer> constants, List<String> expressions, boolean unknown) {
		Pointer {
			constants = Collections.unmodifiableSet(new LinkedHashSet<>(constants));
			expressions = List.copyOf(expressions);
		}
	}

	record IoWrite(Set<Integer> ports, Set<Integer> values, boolean unknownPort,
			boolean unknownValue) {
		IoWrite {
			ports = Collections.unmodifiableSet(new LinkedHashSet<>(ports));
			values = Collections.unmodifiableSet(new LinkedHashSet<>(values));
		}
	}

	private record StorageKey(int spaceId, long offset, int size) {
		boolean overlaps(StorageKey other) {
			return spaceId == other.spaceId && offset < other.offset + other.size &&
				other.offset < offset + size;
		}
	}

	private record MemoryKey(String name, int size) {
		boolean overlaps(MemoryKey other) {
			if (name.startsWith("io:") != other.name.startsWith("io:")) {
				return false;
			}
			if (name.equals("unknown") || other.name.equals("unknown")) {
				return true;
			}
			if (name.startsWith("scoped:") || other.name.startsWith("scoped:")) {
				String first = name.split(",")[0];
				String second = other.name.split(",")[0];
				if (!first.substring(0, first.lastIndexOf(':')).equals(
					second.substring(0, second.lastIndexOf(':')))) {
					return true; // Unknown banks may alias any other window or concrete RAM.
				}
			}
			if (name.startsWith("affine:") || other.name.startsWith("affine:")) {
				String first = name.split(",")[0];
				String second = other.name.split(",")[0];
				// Distinct live-in pointers are not disjoint allocations.
				if (!first.substring(0, first.lastIndexOf(':')).equals(
					second.substring(0, second.lastIndexOf(':')))) {
					return true;
				}
			}
			return !Collections.disjoint(Arrays.asList(name.split(",")),
				Arrays.asList(other.name.split(",")));
		}
	}

	private record AccessKey(Address instruction, int pcodeIndex) {}
	private record Context(String root, String call) {}
	private record StateKey(Address address, Context context) {}
	private record Continuation(Context caller, Address address) {}

	private final class AbstractState implements PcodeExecutorState<Value> {
		private final Map<StorageKey, Value> storage;
		private Map<MemoryKey, Value> memory;
		private boolean sharedMemory;
		private Address instruction;
		private ExecutionMapping mapping;
		private Boolean takesConditionalFlow;

		AbstractState() {
			storage = new HashMap<>();
			memory = new HashMap<>();
		}

		private AbstractState(Map<StorageKey, Value> storage, Map<MemoryKey, Value> memory) {
			this.storage = storage;
			this.memory = memory;
		}

		AbstractState copy() {
			AbstractState copy = new AbstractState(new HashMap<>(storage), memory);
			sharedMemory = true;
			copy.sharedMemory = true;
			copy.instruction = instruction;
			copy.mapping = mapping;
			return copy;
		}

		private void writableMemory() {
			if (sharedMemory) {
				memory = new HashMap<>(memory);
				sharedMemory = false;
			}
		}

		void clearMemory() {
			memory = new HashMap<>();
			sharedMemory = false;
		}

		void beginInstruction(Address address) {
			instruction = address;
			takesConditionalFlow = null;
			clearUnique();
		}

		void clearUnique() {
			storage.keySet().removeIf(key -> {
				AddressSpace space = language.getAddressFactory().getAddressSpace(key.spaceId());
				return space != null && space.isUniqueSpace();
			});
		}

		void discardNonAffineMemory() {
			if (memory.keySet().stream().allMatch(key -> key.name().startsWith("affine:"))) return;
			writableMemory();
			memory.keySet().removeIf(key -> !key.name().startsWith("affine:"));
		}

		void discardScopedMemory() {
			if (memory.keySet().stream().noneMatch(key -> key.name().startsWith("scoped:"))) return;
			writableMemory();
			memory.keySet().removeIf(key -> key.name().startsWith("scoped:"));
		}

		AbstractState merge(AbstractState other) {
			Map<StorageKey, Value> mergedStorage = mergeMaps(storage, other.storage);
			mergedStorage.values().removeIf(value -> value.hasUnknown() && value.atoms().isEmpty());
			Map<MemoryKey, Value> mergedMemory = mergeMemory(memory, other.memory);
			AbstractState result = new AbstractState(mergedStorage, mergedMemory);
			result.mapping = mapping == null || other.mapping == null ? null : mapping.merge(other.mapping);
			return result;
		}

		private <K> Map<K, Value> mergeMaps(Map<K, Value> left, Map<K, Value> right) {
			Map<K, Value> result = new HashMap<>();
			for (Entry<K, Value> entry : left.entrySet()) {
				Value otherValue = right.get(entry.getKey());
				if (otherValue != null) {
					result.put(entry.getKey(), entry.getValue().merge(otherValue));
				}
			}
			return result;
		}

		private Map<MemoryKey, Value> mergeMemory(Map<MemoryKey, Value> left,
				Map<MemoryKey, Value> right) {
			// Absence on either path means unknown, including entry-relative stack cells.
			return mergeMaps(left, right);
		}

		@Override
		public Language getLanguage() {
			return language;
		}

		@Override
		public void checkRange(AddressSpace space, long offset, int size) {
			// Z80 data words wrap at FFFF. memoryKeys/resolver qualify each wrapped
			// byte independently; Ghidra's generic contiguous-range check must not
			// reject the direct-memory COPY form before it reaches that resolver.
			if (space.equals(defaultSpace) && offset >= 0 && offset <= 0xffff &&
				size > 0 && size <= 0x10000) {
				return;
			}
			PcodeExecutorState.super.checkRange(space, offset, size);
		}

		@Override
		public PcodeArithmetic<Value> getArithmetic() {
			return arithmetic;
		}

		@Override
		public Stream<PcodeExecutorStatePiece<?, ?>> streamPieces() {
			return Stream.of(this);
		}

		@Override
		public void setVar(AddressSpace space, Value offset, int size, boolean quantize, Value value) {
			if (space.isConstantSpace()) {
				throw new IllegalArgumentException("Cannot write constant space");
			}
			if (space.isRegisterSpace() || space.isUniqueSpace()) {
				if (!offset.isOnlyConstant()) {
					return;
				}
				StorageKey key = new StorageKey(space.getSpaceID(), offset.onlyConstant(), size);
				storage.keySet().removeIf(key::overlaps);
				// Missing register/unique storage already reads as top. Avoid retaining
				// thousands of identical unknown cells in instruction snapshots. Memory
				// cells are different: an explicit unknown store must mask backing bytes.
				if (value.hasUnknown() && value.atoms().isEmpty()) return;
				storage.put(key, value.resize(size));
				if (space.isRegisterSpace() && size > 1 && size <= 8) {
					// Keep unaffected byte lanes when a later instruction writes only D,
					// E, etc. Preserve the exact wide value too (notably affine SP/IY).
					for (int i = 0; i < size; i++) {
						Value lane = value.resize(size).extract(i, 1, language.isBigEndian());
						if (!lane.hasUnknown() || !lane.atoms().isEmpty()) {
							storage.put(new StorageKey(space.getSpaceID(), key.offset() + i, 1), lane);
						}
					}
				}
				return;
			}
			storeMemory(space, offset, size, value.resize(size));
		}

		@Override
		public void setVarInternal(AddressSpace space, Value offset, int size, Value value) {
			setVar(space, offset, size, false, value);
		}

		@Override
		public Value getVar(AddressSpace space, Value offset, int size, boolean quantize,
				Reason reason) {
			if (space.isConstantSpace()) {
				return offset.resize(size);
			}
			if (space.isRegisterSpace() || space.isUniqueSpace()) {
				return readStorage(space, offset, size);
			}
			return loadMemory(space, offset, size);
		}

		@Override
		public Value getVarInternal(AddressSpace space, Value offset, int size, Reason reason) {
			return getVar(space, offset, size, false, reason);
		}

		private Value readStorage(AddressSpace space, Value offset, int size) {
			if (!offset.isOnlyConstant()) {
				return Value.unknown(size);
			}
			long numericOffset = offset.onlyConstant();
			StorageKey exact = new StorageKey(space.getSpaceID(), numericOffset, size);
			Value value = storage.get(exact);
			if (value != null) {
				return value;
			}
			for (Entry<StorageKey, Value> entry : storage.entrySet()) {
				StorageKey key = entry.getKey();
				if (key.spaceId() != space.getSpaceID() || numericOffset < key.offset() ||
					numericOffset + size > key.offset() + key.size()) {
					continue;
				}
				return entry.getValue().extract((int) (numericOffset - key.offset()), size,
					language.isBigEndian());
			}
			if (size > 1 && size <= 8) {
				Set<Long> values = Set.of(0L);
				for (int i = 0; i < size; i++) {
					Value part = readStorage(space, Value.constant(numericOffset + i, offset.size()), 1);
					if (part.hasUnknown() || part.atoms().isEmpty() ||
						part.atoms().stream().anyMatch(a -> !(a instanceof ConstantAtom))) return Value.unknown(size);
					Set<Long> next = new HashSet<>();
					int shift = (language.isBigEndian() ? size - 1 - i : i) * 8;
					for (long prefix : values) {
						for (int b : part.constants16()) {
							next.add(prefix | ((long) b << shift));
							if (next.size() > MAX_ATOMS) return Value.unknown(size);
						}
					}
					values = next;
				}
				return new Value(values.stream().map(ConstantAtom::new).toList(), false, size);
			}
			return Value.unknown(size);
		}

		private void storeMemory(AddressSpace space, Value offset, int size, Value value) {
			if ("io".equals(space.getName())) {
				discardScopedMemory();
				if (mapping != null) {
					mapping = mapping.write(offset.constants16(), value.constants16(),
						offset.hasUnknown(), value.hasUnknown());
				}
			}
			List<MemoryKey> keys = memoryKeys(space, offset, size);
			if (offset.hasUnknown() || keys.isEmpty() ||
				keys.stream().anyMatch(key -> key.name().equals("unknown"))) {
				// A missing destination is not evidence that a store has no effect.
				clearMemory();
				return;
			}
			Map<MemoryKey, Value> writes = new HashMap<>();
			for (MemoryKey key : keys) {
				if (nonWritableMemory.contains(key)) {
					// A word containing even one ROM byte cannot be forwarded as wholly
					// written. Overlapping old cells are still invalidated below.
					continue;
				}
				writes.merge(key, value, Value::merge);
				String[] bytes = key.name().split(",");
				if (bytes.length == size && size > 1) {
					for (int i = 0; i < size; i++) {
						writes.merge(new MemoryKey(bytes[i], 1),
							value.extract(i, 1, language.isBigEndian()), Value::merge);
					}
				}
			}
			writableMemory();
			memory.keySet().removeIf(previous -> !writes.containsKey(previous) &&
				keys.stream().anyMatch(key -> key.overlaps(previous)));
			for (Entry<MemoryKey, Value> write : writes.entrySet()) {
				if (keys.size() == 1) {
					memory.put(write.getKey(), write.getValue());
				}
				else if (memory.containsKey(write.getKey())) {
					// A may-store cannot establish a new value at every candidate destination.
					memory.merge(write.getKey(), write.getValue(), Value::merge);
				}
			}
			if (memory.size() > MAX_FORWARDED_CELLS) {
				// Initializers and stack-changing loops must not grow every persistent
				// state without bound. Forget RAM first, preserving short control stacks.
				discardNonAffineMemory();
				if (memory.size() > MAX_FORWARDED_CELLS) clearMemory();
				losses.merge("forwardedMemoryWidenings", 1L, Long::sum);
			}
		}

		private Value loadMemory(AddressSpace space, Value offset, int size) {
			List<MemoryKey> keys = memoryKeys(space, offset, size);
			Value result = null;
			boolean unknown = offset.hasUnknown() || keys.isEmpty();
			for (MemoryKey key : keys) {
				Value value = memory.get(key);
				if (value == null && size > 1) {
					value = assembledMemoryValue(key, size);
				}
				if (value == null) {
					value = concreteMemoryValue(key, size);
				}
				if (value == null) {
					unknown = true;
					continue;
				}
				result = result == null ? value : result.merge(value);
			}
			if (result == null) {
				return Value.unknown(size);
			}
			return new Value(result.atoms(), result.hasUnknown() || unknown, size);
		}

		private Value assembledMemoryValue(MemoryKey key, int size) {
			String[] bytes = key.name().split(",");
			if (bytes.length != size || size > 8) {
				return null;
			}
			Set<Long> values = Set.of(0L);
			for (int i = 0; i < size; i++) {
				Value part = memory.get(new MemoryKey(bytes[i], 1));
				if (part == null || part.hasUnknown() || part.atoms().isEmpty() ||
					part.atoms().stream().anyMatch(a -> !(a instanceof ConstantAtom))) {
					return null;
				}
				Set<Long> next = new HashSet<>();
				int shift = (language.isBigEndian() ? size - 1 - i : i) * 8;
				for (long prefix : values) {
					for (int b : part.constants16()) {
						next.add(prefix | ((long) b << shift));
						if (next.size() > MAX_ATOMS) {
							return Value.unknown(size);
						}
					}
				}
				values = next;
			}
			return new Value(values.stream().map(ConstantAtom::new).toList(), false, size);
		}

		private Value concreteMemoryValue(MemoryKey key, int size) {
			// Only immutable cells enter this cache; CPU stores cannot replace them.
			// Unknown RAM reads must remain O(1), not scan every tracked stack slot.
			byte[] bytes = concreteMemory.get(key);
			return bytes == null ? null : Value.constant(
				Utils.bytesToLong(bytes, size, language.isBigEndian()), size);
		}

		private List<MemoryKey> memoryKeys(AddressSpace space, Value offset, int size) {
			LinkedHashSet<MemoryKey> result = new LinkedHashSet<>();
			for (Atom atom : offset.atoms()) {
				if (atom instanceof AffineAtom affine) {
					List<String> bytes = new ArrayList<>();
					for (int i = 0; i < size; i++) {
						bytes.add("affine:%s:%s:%04X".formatted(space.getName(), affine.base(),
							(affine.delta() + i) & 0xffff));
					}
					result.add(new MemoryKey(String.join(",", bytes), size));
					continue;
				}
				long numeric = ((ConstantAtom) atom).value();
				if (!space.equals(defaultSpace)) {
					List<String> bytes = new ArrayList<>();
					for (int i = 0; i < size; i++) {
						bytes.add("%s:%X".formatted(space.getName(), numeric + i));
					}
					result.add(new MemoryKey(String.join(",", bytes), size));
					continue;
				}
				List<MemoryCell> cells = mapping == null ?
					memoryResolver.resolve(instruction, (int) numeric & 0xffff, size) :
					mapping.memory((int) numeric & 0xffff, size);
				if (cells.isEmpty()) {
					result.add(new MemoryKey("unknown", size));
				}
				for (MemoryCell cell : cells) {
					MemoryKey key = new MemoryKey(cell.key(), size);
					result.add(key);
					if (!cell.writable()) {
						nonWritableMemory.add(key);
					}
					if (cell.concrete() != null) {
						concreteMemory.put(key, cell.concrete());
					}
				}
			}
			return new ArrayList<>(result);
		}

		@Override
		public Map<Register, Value> getRegisterValues() {
			Map<Register, Value> result = new HashMap<>();
			for (Entry<StorageKey, Value> entry : storage.entrySet()) {
				StorageKey key = entry.getKey();
				AddressSpace space = language.getAddressFactory().getAddressSpace(key.spaceId());
				if (space == null || !space.isRegisterSpace()) {
					continue;
				}
				Register register = language.getRegister(space.getAddress(key.offset()), key.size());
				if (register != null) {
					result.put(register, entry.getValue());
				}
			}
			return result;
		}

		@Override
		public MemBuffer getConcreteBuffer(Address address, PcodeArithmetic.Purpose purpose) {
			return new MemoryBufferImpl(program.getMemory(), address);
		}

		@Override
		public void clear() {
			storage.clear();
			clearMemory();
		}

		@Override
		public AbstractState fork(PcodeStateCallbacks callbacks) {
			return copy();
		}

		@Override
		public boolean equals(Object obj) {
			return obj instanceof TiPcodeAbstractInterpreter.AbstractState other &&
				storage.equals(other.storage) && memory.equals(other.memory) &&
				Objects.equals(mapping, other.mapping);
		}

		@Override
		public int hashCode() {
			return Objects.hash(storage, memory, mapping);
		}
	}

	private final class Arithmetic implements PcodeArithmetic<Value> {
		@Override
		public Class<Value> getDomain() {
			return Value.class;
		}

		@Override
		public Endian getEndian() {
			return language.isBigEndian() ? Endian.BIG : Endian.LITTLE;
		}

		@Override
		public Value unaryOp(int opcode, int sizeout, int sizein1, Value input) {
			LinkedHashSet<Atom> result = new LinkedHashSet<>();
			boolean lost = false;
			UnaryOpBehavior behavior = (UnaryOpBehavior) OpBehaviorFactory.getOpBehavior(opcode);
			for (Atom atom : input.atoms()) {
				if (atom instanceof ConstantAtom constant) {
					result.add(new ConstantAtom(behavior.evaluateUnary(sizeout, sizein1,
						constant.value()) & mask(sizeout)));
				}
				else if ((opcode == PcodeOp.COPY || opcode == PcodeOp.INT_ZEXT) &&
					sizeout >= sizein1) {
					result.add(atom);
				}
				else {
					lost = true;
				}
			}
			return new Value(result, input.hasUnknown() || lost, sizeout);
		}

		@Override
		public Value binaryOp(int opcode, int sizeout, int sizein1, Value left, int sizein2,
				Value right) {
			LinkedHashSet<Atom> result = new LinkedHashSet<>();
			boolean lost = false;
			BinaryOpBehavior behavior = (BinaryOpBehavior) OpBehaviorFactory.getOpBehavior(opcode);
			for (Atom leftAtom : left.atoms()) {
				for (Atom rightAtom : right.atoms()) {
					Atom evaluated = evaluatePair(opcode, sizeout, sizein1, leftAtom, rightAtom,
						behavior);
					if (evaluated == null) {
						lost = true;
					}
					else {
						result.add(evaluated);
					}
				}
			}
			return new Value(result, left.hasUnknown() || right.hasUnknown() || lost, sizeout);
		}

		private Atom evaluatePair(int opcode, int sizeout, int sizein1, Atom left, Atom right,
				BinaryOpBehavior behavior) {
			if (left instanceof ConstantAtom leftConstant && right instanceof ConstantAtom rightConstant) {
				return new ConstantAtom(behavior.evaluateBinary(sizeout, sizein1,
					leftConstant.value(), rightConstant.value()) & mask(sizeout));
			}
			if (left instanceof AffineAtom affine && right instanceof ConstantAtom constant) {
				return switch (opcode) {
					case PcodeOp.INT_ADD -> new AffineAtom(affine.base(),
						signedWrap(affine.delta() + constant.value(), sizeout));
					case PcodeOp.INT_SUB -> new AffineAtom(affine.base(),
						signedWrap(affine.delta() - constant.value(), sizeout));
					default -> null;
				};
			}
			if (left instanceof ConstantAtom constant && right instanceof AffineAtom affine &&
				opcode == PcodeOp.INT_ADD) {
				return new AffineAtom(affine.base(),
					signedWrap(affine.delta() + constant.value(), sizeout));
			}
			if (left instanceof AffineAtom leftAffine && right instanceof AffineAtom rightAffine &&
				opcode == PcodeOp.INT_SUB && leftAffine.base().equals(rightAffine.base())) {
				return new ConstantAtom((leftAffine.delta() - rightAffine.delta()) & mask(sizeout));
			}
			return null;
		}

		@Override
		public Value modBeforeStore(int sizeinOffset, AddressSpace space, Value inOffset,
				int sizeinValue, Value inValue) {
			return inValue;
		}

		@Override
		public Value modAfterLoad(int sizeinOffset, AddressSpace space, Value inOffset,
				int sizeinValue, Value inValue) {
			return inValue;
		}

		@Override
		public Value fromConst(byte[] value) {
			return Value.constant(Utils.bytesToLong(value, value.length, language.isBigEndian()),
				value.length);
		}

		@Override
		public byte[] toConcrete(Value value, Purpose purpose) {
			if (!value.isOnlyConstant()) {
				throw new ConcretionError("Abstract value is not constant: " + value, purpose);
			}
			return Utils.longToBytes(value.onlyConstant(), value.size(), language.isBigEndian());
		}

		@Override
		public long sizeOf(Value value) {
			return value.size();
		}
	}

	private final class Executor extends PcodeExecutor<Value> {
		Executor(AbstractState state) {
			super(TiPcodeAbstractInterpreter.this.language,
				TiPcodeAbstractInterpreter.this.arithmetic, state, Reason.EXECUTE_READ);
		}

		@Override
		public void executeBranch(PcodeOp op, PcodeFrame frame) {
			// The outer CFG worklist handles all instruction-level control flow.
		}

		@Override
		public void executeConditionalBranch(PcodeOp op, PcodeFrame frame) {
			// Execute the taken-path data effects; the outer worklist also retains fall-through.
		}

		@Override
		public void executeIndirectBranch(PcodeOp op, PcodeFrame frame) {
			state.setVar(pc, state.getVar(op.getInput(0), reason));
		}

		@Override
		public void executeCall(PcodeOp op, PcodeFrame frame, PcodeUseropLibrary<Value> library) {
			// CALL's explicit push p-code has already executed.  The CFG worklist follows the call.
		}

		@Override
		public void executeIndirectCall(PcodeOp op, PcodeFrame frame) {
			state.setVar(pc, state.getVar(op.getInput(0), reason));
		}

		@Override
		public void executeReturn(PcodeOp op, PcodeFrame frame) {
			state.setVar(pc, state.getVar(op.getInput(0), reason));
		}

		@Override
		public void executeCallother(PcodeOp op, PcodeFrame frame,
				PcodeUseropLibrary<Value> library) {
			// Z80 uses no stateful userops in the instructions accepted by the corpus test.
		}
	}

	private final Program program;
	private final Listing listing;
	private final SleighLanguage language;
	private final AddressSpace defaultSpace;
	private final MemoryResolver memoryResolver;
	private final TaskMonitor monitor;
	private final Arithmetic arithmetic = new Arithmetic();
	private final Map<StateKey, AbstractState> states = new HashMap<>();
	private final Map<Context, Set<Continuation>> continuations = new HashMap<>();
	private final Map<Context, Map<Address, AbstractState>> returnSummaries = new HashMap<>();
	private final Map<String, Set<String>> entryContexts = new HashMap<>();
	private final Map<StateKey, ComputedJump> computedJumps = new HashMap<>();
	private Context currentContext;
	// A verified, immutable seven-byte boot copy followed immediately by its jump.
	record CopiedBootTransfer(int source, int destination, int port, int value, int target) {}
	private Map<Address, CopiedBootTransfer> copiedBootTransfers = Map.of();

	void setCopiedBootTransfers(Map<Address, CopiedBootTransfer> transfers) {
		copiedBootTransfers = Map.copyOf(transfers);
	}
	private long contextMerges;
	private long stateJoins;
	private int executionSteps;
	private final Map<String, Long> losses = new TreeMap<>();
	private final Set<Address> unknownReturns = new TreeSet<>();
	private final Map<AccessKey, Value> pointers = new HashMap<>();
	private final Map<AccessKey, Value> functionPointers = new HashMap<>();
	private final Map<Address, Value> ioPorts = new HashMap<>();
	private final Map<Address, Value> ioValues = new HashMap<>();
	private final Map<MemoryKey, byte[]> concreteMemory = new HashMap<>();
	private final Set<MemoryKey> nonWritableMemory = new HashSet<>();
	private final ArrayDeque<StateKey> work = new ArrayDeque<>();
	private final Set<StateKey> queued = new HashSet<>();
	private boolean truncated;
	private Set<Address> reachable = Set.of();
	private java.util.function.BiFunction<Address, Address, List<Address>> flowResolver =
		(source, target) -> List.of(target);

	void setFlowResolver(java.util.function.BiFunction<Address, Address, List<Address>> resolver) {
		flowResolver = Objects.requireNonNull(resolver);
	}

	static boolean isCpuReturn(Instruction instruction) {
		if (!instruction.getPrototype().getFlowType(instruction.getInstructionContext()).isTerminal()) return false;
		return Arrays.stream(instruction.getPcode()).anyMatch(op -> op.getOpcode() == PcodeOp.RETURN);
	}

	static boolean isCpuCall(Instruction instruction) {
		// Ghidra may classify a tail JP or stack-built RET as a call/thunk. Only
		// the original CPU p-code determines whether a new call frame is created.
		if (!instruction.getPrototype().getFlowType(instruction.getInstructionContext()).isCall()) return false;
		return Arrays.stream(instruction.getPcode()).anyMatch(op ->
			op.getOpcode() == PcodeOp.CALL || op.getOpcode() == PcodeOp.CALLIND);
	}

	TiPcodeAbstractInterpreter(Program program, MemoryResolver memoryResolver, TaskMonitor monitor) {
		this.program = program;
		this.listing = program.getListing();
		this.language = (SleighLanguage) program.getLanguage();
		this.defaultSpace = program.getAddressFactory().getDefaultAddressSpace();
		this.memoryResolver = memoryResolver;
		this.monitor = monitor;
	}

	void analyze(Set<Address> reachableAddresses, Collection<Address> roots,
			boolean tiOsIyConvention, int tiOsIyBase) throws ghidra.util.exception.CancelledException {
		// Set.copyOf uses a linear-probing table without HashMap's hash spreading.
		// Dense overlay addresses cluster badly there (space bits occupy the high
		// half of Address.hashCode), making large ROM snapshots effectively quadratic.
		reachable = Collections.unmodifiableSet(new HashSet<>(reachableAddresses));
		int rootIndex = 0;
		for (Address root : roots) {
			if (!reachable.contains(root) || listing.getInstructionAt(root) == null) {
				continue;
			}
			AbstractState seed = entryState(root, rootIndex++, tiOsIyConvention, tiOsIyBase);
			merge(root, seed, new Context(root.toString(), "root"));
		}

		while (!work.isEmpty() && executionSteps < MAX_STEPS) {
			monitor.checkCancelled();
			executionSteps++;
			StateKey key = work.removeFirst();
			queued.remove(key);
			Address address = key.address();
			currentContext = key.context();
			Instruction instruction = listing.getInstructionAt(address);
			if (instruction == null) {
				continue;
			}
			AbstractState before = states.get(key);
			AbstractState after = execute(instruction, before);
			propagateSuccessors(instruction, before, after);
		}
		truncated = !work.isEmpty();
	}

	boolean wasTruncated() {
		return truncated;
	}

	Set<Address> computedJumpSites() {
		Set<Address> sites = new HashSet<>();
		computedJumps.keySet().forEach(key -> sites.add(key.address()));
		return sites;
	}

	Map<Address, Set<String>> flowFrontiers() {
		Map<Address, Set<String>> result = new TreeMap<>();
		unknownReturns.forEach(address ->
			result.computeIfAbsent(address, k -> new TreeSet<>()).add("UNKNOWN_RETURN_ADDRESS"));
		computedJumps.forEach((key, jump) -> {
			if (!jump.frontiers().isEmpty()) {
				result.computeIfAbsent(key.address(), k -> new TreeSet<>()).addAll(jump.frontiers());
			}
		});
		return result;
	}

	Map<String, Long> diagnostics() {
		Map<String, Long> result = new TreeMap<>(Map.of("contextStates", (long) states.size(), "contextMerges", contextMerges,
			"returnSummaryContexts", (long) returnSummaries.size(),
			"computedSites", (long) computedJumpSites().size(), "truncated", truncated ? 1L : 0L,
			"executionSteps", (long) executionSteps, "stateJoins", stateJoins));
		result.putAll(losses);
		return result;
	}

	private AbstractState entryState(Address root, int rootIndex, boolean tiOsIyConvention,
			int tiOsIyBase) {
		AbstractState state = new AbstractState();
		if (mappingSeeds != null) state.mapping = mappingSeeds.apply(root);
		String prefix = "$entry%02d@%s".formatted(rootIndex, root);
		for (String name : List.of("BC", "DE", "HL", "IX", "IY", "SP")) {
			Register register = program.getRegister(name);
			if (register != null) {
				state.setVar(register, Value.affine(prefix + "." + name, 0,
					register.getMinimumByteSize()));
			}
		}
		long offset = root.getUnsignedOffset();
		boolean interrupt = root.getAddressSpace().equals(defaultSpace) && offset >= 8 &&
			offset <= 0x38 && (offset & 7) == 0;
		if (interrupt && tiOsIyConvention) {
			Register iy = program.getRegister("IY");
			if (iy != null) {
				state.setVar(iy, Value.constant(tiOsIyBase, iy.getMinimumByteSize()));
			}
		}
		state.clearUnique();
		return state;
	}

	private AbstractState functionEntryState(Function function, boolean tiOsIyConvention,
			int tiOsIyBase, int resetProgramCounter) {
		AbstractState state = new AbstractState();
		String prefix = "$func@" + function.getEntryPoint();
		for (String name : List.of("BC", "DE", "HL", "IX", "IY", "SP")) {
			Register register = program.getRegister(name);
			if (register != null) {
				state.setVar(register, Value.affine(prefix + "." + name, 0,
					register.getMinimumByteSize()));
			}
		}
		Address reset = defaultSpace.getAddress(resetProgramCounter);
		if (tiOsIyConvention && !function.getEntryPoint().equals(reset)) {
			Register iy = program.getRegister("IY");
			if (iy != null) {
				state.setVar(iy, Value.constant(tiOsIyBase, iy.getMinimumByteSize()));
			}
		}
		state.clearUnique();
		return state;
	}

	void analyzeFunctionContexts(boolean tiOsIyConvention, int tiOsIyBase,
			int resetProgramCounter)
			throws ghidra.util.exception.CancelledException {
		FunctionIterator functions = program.getFunctionManager().getFunctions(true);
		int steps = 0;
		while (functions.hasNext() && steps < MAX_STEPS) {
			monitor.checkCancelled();
			Function function = functions.next();
			Address entry = function.getEntryPoint();
			if (!reachable.contains(entry) || listing.getInstructionAt(entry) == null) {
				continue;
			}
			AddressSetView body = function.getBody();
			Map<Address, AbstractState> localStates = new HashMap<>();
			ArrayDeque<Address> localWork = new ArrayDeque<>();
			Set<Address> localQueued = new HashSet<>();
			localStates.put(entry, functionEntryState(function, tiOsIyConvention, tiOsIyBase,
				resetProgramCounter));
			localWork.add(entry);
			localQueued.add(entry);
			while (!localWork.isEmpty() && steps++ < MAX_STEPS) {
				monitor.checkCancelled();
				Address address = localWork.removeFirst();
				localQueued.remove(address);
				Instruction instruction = listing.getInstructionAt(address);
				if (instruction == null || !body.contains(address)) {
					continue;
				}
				AbstractState before = localStates.get(address);
				AbstractState after = execute(instruction, before, functionPointers, null, null);
				propagateFunctionSuccessors(instruction, before, after, body, localStates,
					localWork, localQueued, tiOsIyConvention);
			}
		}
		if (steps >= MAX_STEPS) {
			truncated = true;
		}
	}

	private void propagateFunctionSuccessors(Instruction instruction, AbstractState before,
			AbstractState after, AddressSetView body, Map<Address, AbstractState> localStates,
			ArrayDeque<Address> localWork, Set<Address> localQueued, boolean preserveIy) {
		FlowType flowType = instruction.getFlowType();
		Address fallThrough = instruction.getFallThrough();
		String mnemonic = instruction.getMnemonicString().toUpperCase(Locale.ROOT);
		if (isCpuCall(instruction)) {
			if (fallThrough != null) {
				AbstractState returned = localCallReturnState(before, preserveIy);
				mergeFunctionState(fallThrough, returned, body, localStates, localWork, localQueued);
				if (flowType.isConditional()) {
					mergeFunctionState(fallThrough, before, body, localStates, localWork,
						localQueued);
				}
			}
			return;
		}
		if (mnemonic.startsWith("RET")) {
			if (flowType.isConditional() && fallThrough != null) {
				mergeFunctionState(fallThrough, before, body, localStates, localWork,
					localQueued);
			}
			return;
		}
		if (fallThrough != null) {
			mergeFunctionState(fallThrough, after, body, localStates, localWork, localQueued);
		}
		for (Address target : flowTargets(instruction)) {
			mergeFunctionState(target, after, body, localStates, localWork, localQueued);
		}
	}

	private AbstractState localCallReturnState(AbstractState before, boolean preserveIy) {
		AbstractState returned = before.copy();
		for (String name : List.of("BC", "DE", "HL", "IX")) {
			Register register = program.getRegister(name);
			if (register != null) {
				returned.setVar(register, Value.unknown(register.getMinimumByteSize()));
			}
		}
		if (!preserveIy) {
			Register iy = program.getRegister("IY");
			if (iy != null) {
				returned.setVar(iy, Value.unknown(iy.getMinimumByteSize()));
			}
		}
		returned.discardNonAffineMemory();
		returned.clearUnique();
		return returned;
	}

	private void mergeFunctionState(Address address, AbstractState incoming, AddressSetView body,
			Map<Address, AbstractState> localStates, ArrayDeque<Address> localWork,
			Set<Address> localQueued) {
		if (address == null) {
			return;
		}
		incoming = incoming.copy();
		incoming.clearUnique();
		incoming.discardScopedMemory();
		for (Address mapped : flowResolver.apply(incoming.instruction, address)) {
			if (!body.contains(mapped) || !reachable.contains(mapped) ||
				listing.getInstructionAt(mapped) == null) {
				continue;
			}
			AbstractState previous = localStates.get(mapped);
			AbstractState merged = previous == null ? incoming.copy() : previous.merge(incoming);
			if (!merged.equals(previous)) {
				localStates.put(mapped, merged);
				if (localQueued.add(mapped)) {
					localWork.addLast(mapped);
				}
			}
		}
	}

	private AbstractState execute(Instruction instruction, AbstractState before) {
		return execute(instruction, before, pointers, ioPorts, ioValues);
	}

	private AbstractState execute(Instruction instruction, AbstractState before,
			Map<AccessKey, Value> pointerSink, Map<Address, Value> ioPortSink,
			Map<Address, Value> ioValueSink) {
		AbstractState state = before.copy();
		state.beginInstruction(instruction.getMinAddress());
		Executor executor = new Executor(state);
		PcodeFrame frame = executor.begin(List.of(), Map.of());
		PcodeOp[] ops = instruction.getPcode();
		// Track exact within-instruction copies even when their value is opaque.
		// Sleigh expands XOR A as temp=COPY A; temp=INT_XOR(temp,A).
		Map<Varnode, Object> identities = new HashMap<>();
		for (int index = 0; index < ops.length; index++) {
			PcodeOp op = ops[index];
			Object firstIdentity = op.getNumInputs() > 0 ?
				identities.computeIfAbsent(op.getInput(0), k -> new Object()) : null;
			boolean selfXor = op.getOpcode() == PcodeOp.INT_XOR &&
				firstIdentity == identities.computeIfAbsent(op.getInput(1), k -> new Object());
			if (instruction.getFlowType().isConditional() && op.getOpcode() == PcodeOp.CBRANCH &&
				!op.getInput(0).isConstant()) {
				Value condition = state.getVar(op.getInput(1), Reason.INSPECT);
				Set<Integer> values = condition.constants16();
				if (!condition.hasUnknown() && values.size() == 1) {
					boolean branch = values.iterator().next() != 0;
					long next = (instruction.getMinAddress().getUnsignedOffset() + instruction.getLength()) & 0xffff;
					state.takesConditionalFlow = op.getInput(0).getOffset() == next ? !branch : branch;
				}
			}
			AddressSpace accessSpace = null;
			if ((op.getOpcode() == PcodeOp.LOAD || op.getOpcode() == PcodeOp.STORE) &&
				op.getNumInputs() >= 2 && op.getInput(0).isConstant()) {
				accessSpace = program.getAddressFactory()
						.getAddressSpace((int) op.getInput(0).getOffset());
			}
			if ((op.getOpcode() == PcodeOp.LOAD || op.getOpcode() == PcodeOp.STORE) &&
				defaultSpace.equals(accessSpace)) {
				Value pointer = state.getVar(op.getInput(1), Reason.EXECUTE_READ);
				AccessKey key = new AccessKey(instruction.getMinAddress(), index);
				pointerSink.merge(key, pointer, Value::merge);
			}
			if (ioPortSink != null && ioValueSink != null && op.getOpcode() == PcodeOp.STORE &&
				op.getNumInputs() == 3 &&
				accessSpace != null && "io".equals(accessSpace.getName())) {
				Value port = state.getVar(op.getInput(1), Reason.EXECUTE_READ);
				Value value = state.getVar(op.getInput(2), Reason.EXECUTE_READ);
				ioPortSink.merge(instruction.getMinAddress(), port, Value::merge);
				ioValueSink.merge(instruction.getMinAddress(), value, Value::merge);
			}
			try {
				if (selfXor) state.setVar(op.getOutput(), Value.constant(0, op.getOutput().getSize()));
				else executor.stepOp(op, frame, PcodeUseropLibrary.nil());
			}
			catch (RuntimeException e) {
				losses.merge("pcodeFallback/" + op.getMnemonic() + "/" + e.getClass().getSimpleName(), 1L, Long::sum);
				Varnode output = op.getOutput();
				if (output != null) {
					state.setVar(output, Value.unknown(output.getSize()));
				}
			}
			Varnode output = op.getOutput();
			if (output != null) {
				identities.keySet().removeIf(variable -> variable.getAddress().getAddressSpace()
					.equals(output.getAddress().getAddressSpace()) &&
					variable.getOffset() < output.getOffset() + output.getSize() &&
					output.getOffset() < variable.getOffset() + variable.getSize());
				identities.put(output, op.getOpcode() == PcodeOp.COPY &&
					output.getSize() == op.getInput(0).getSize() ? firstIdentity : new Object());
			}
		}
		return state;
	}

	private void propagateSuccessors(Instruction instruction, AbstractState before,
			AbstractState after) {
		CopiedBootTransfer copied = copiedBootTransfers.get(instruction.getMinAddress());
		if (copied != null) {
			// LDIR's complete memory effect is not represented by one p-code iteration.
			// Drop forwarded cells rather than leave stale facts after the summary.
			after.clearMemory();
			if (after.mapping != null) after.mapping = after.mapping.write(
				Set.of(copied.port()), Set.of(copied.value()), false, false);
			for (String name : List.of("F", "BC", "HL", "DE", "A")) {
				Register register = program.getRegister(name);
				int value = switch (name) {
					case "BC" -> 0;
					case "HL" -> (copied.source() + 7) & 0xffff;
					case "DE" -> (copied.destination() + 7) & 0xffff;
					default -> copied.value();
				};
				after.setVar(register, name.equals("F") ? Value.unknown(register.getMinimumByteSize()) :
					Value.constant(value, register.getMinimumByteSize()));
			}
			propagate(defaultSpace.getAddress(copied.target()), after);
			return;
		}
		String mnemonic = instruction.getMnemonicString().toUpperCase(Locale.ROOT);
		FlowType flowType = instruction.getFlowType();
		if (flowType.isCall() || flowType.isJump() || flowType.isTerminal()) {
			// Scoped bank identities are valid only within straight-line execution.
			after.discardScopedMemory();
			before = before.copy();
			before.discardScopedMemory();
		}
		Address fallThrough = instruction.getFallThrough();
		if (flowType.isConditional() && Boolean.FALSE.equals(after.takesConditionalFlow) &&
			(isCpuCall(instruction) || isCpuReturn(instruction))) {
			if (fallThrough != null) propagate(fallThrough, before);
			return;
		}
		if (isCpuCall(instruction)) {
			for (Address target : flowTargets(instruction)) {
				for (Address mapped : flowTargets(after, target)) {
					String entry = currentContext.root() + ":" + mapped;
					Set<String> callers = entryContexts.computeIfAbsent(entry, k -> new HashSet<>());
					String call = instruction.getMinAddress().toString();
					if (!callers.contains(call) && callers.size() >= 8) {
						call = "merged@" + mapped;
						contextMerges++;
					}
					else {
						callers.add(call);
					}
					Context callee = new Context(currentContext.root(), call);
					if (fallThrough != null) {
						Continuation continuation = new Continuation(currentContext, fallThrough);
						if (continuations.computeIfAbsent(callee, k -> new HashSet<>()).add(continuation)) {
							for (AbstractState returned : returnSummaries.getOrDefault(callee, Map.of()).values()) {
								applyReturn(continuation, returned);
							}
						}
					}
					if (reachable.contains(mapped) && listing.getInstructionAt(mapped) != null) {
						merge(mapped, after, callee);
					}
				}
			}
			if (flowType.isConditional() && fallThrough != null && !Boolean.TRUE.equals(after.takesConditionalFlow)) {
				propagate(fallThrough, before);
			}
			return;
		}
		if (isCpuReturn(instruction)) {
			Register pc = program.getRegister("PC");
			if (pc != null) {
				Value returned = after.getVar(pc, Reason.INSPECT);
				if (returned.hasUnknown() || returned.constants16().isEmpty()) {
					unknownReturns.add(instruction.getMinAddress());
				}
				Map<Address, AbstractState> summaries = returnSummaries.computeIfAbsent(
					currentContext, k -> new HashMap<>());
				summaries.merge(instruction.getMinAddress(), after.copy(), (left, right) -> {
					AbstractState merged = left.merge(right);
					merged.instruction = right.instruction;
					return merged;
				});
				for (Continuation continuation : continuations.getOrDefault(currentContext, Set.of())) {
					applyReturn(continuation, after);
				}
				boolean exactReturn = !returned.hasUnknown() && returned.constants16().size() == 1;
				if (!exactReturn) unknownReturns.add(instruction.getMinAddress());
				for (int target : returned.constants16()) {
					boolean matched = continuations.getOrDefault(currentContext, Set.of()).stream()
						.anyMatch(c -> c.address().getUnsignedOffset() == target);
					if (!matched && exactReturn) {
						// Synthetic return targets are jumps within the current calling context.
						// Export them before the reachable-set gate, just like indirect jumps.
						// Partial/unknown stacks must not manufacture discovery edges.
						if (!returned.hasUnknown()) {
							if (after.mapping != null) {
								List<Address> mapped = after.mapping.targets(defaultSpace.getAddress(target));
								// A joined PC set and a joined bank set are not paired alternatives.
								// Export only a uniquely qualified destination from this context.
								if (mapped.size() == 1) syntheticFlows.add(new SyntheticFlow(
									instruction.getMinAddress(), mapped.get(0), after.mapping, true));
								else losses.merge("ambiguousSyntheticReturnMapping", 1L, Long::sum);
							}
						}
						propagate(defaultSpace.getAddress(target), after);
					}
				}
			}
			if (flowType.isConditional() && fallThrough != null && !Boolean.TRUE.equals(after.takesConditionalFlow)) {
				propagate(fallThrough, before);
			}
			return;
		}
		if (fallThrough != null && !Boolean.TRUE.equals(after.takesConditionalFlow)) {
			propagate(fallThrough, after);
		}
		if (Boolean.FALSE.equals(after.takesConditionalFlow)) return;
		if (flowType.isComputed() && flowType.isJump()) {
			propagateComputedJump(instruction, after);
		}
		for (Address target : flowTargets(instruction)) {
			propagate(target, after, flowType.isComputed());
		}
	}

	private void propagateComputedJump(Instruction instruction, AbstractState state) {
		Register pc = program.getRegister("PC");
		if (pc == null) {
			return;
		}
		Value value = state.getVar(pc, Reason.INSPECT);
		Set<Integer> targets = value.constants16();
		Set<SyntheticFlow> flows = new HashSet<>();
		Set<String> frontiers = new TreeSet<>();
		if (value.hasUnknown() || targets.isEmpty() || targets.size() != value.atoms().size()) {
			frontiers.add("UNKNOWN_COMPUTED_TARGET");
		}
		for (int target : targets) {
			Address logical = defaultSpace.getAddress(target);
			if (state.mapping == null) {
				propagate(logical, state);
				continue;
			}
			List<Address> mapped = state.mapping.targets(logical);
			if (mapped.isEmpty()) {
				frontiers.add("UNKNOWN_TARGET_MAPPING:" + logical);
				continue;
			}
			// A joined set of logical PCs and a joined set of banks carry no pairing.
			if (!value.isOnlyConstant() && mapped.size() > 1) {
				frontiers.add("AMBIGUOUS_COMPUTED_TARGET_MAPPING:" + logical);
				continue;
			}
			for (Address physical : mapped) {
				if (mapped.size() > 1 && !state.mapping.canDecode(physical)) {
					frontiers.add("AMBIGUOUS_COMPUTED_TARGET_MAPPING:" + logical);
					continue;
				}
				flows.add(new SyntheticFlow(instruction.getMinAddress(), physical,
					state.mapping.atFetch(physical), true));
				propagateMapped(physical, state);
			}
		}
		computedJumps.put(new StateKey(instruction.getMinAddress(), currentContext),
			new ComputedJump(flows, frontiers));
	}

	private void applyReturn(Continuation continuation, AbstractState returned) {
		Value pc = returned.getVar(program.getRegister("PC"), Reason.INSPECT);
		if (pc.hasUnknown()) {
			losses.merge("unmatchedReturn", 1L, Long::sum);
			return; // An unknown control-stack value is not a matched return summary.
		}
		if (!pc.constants16().contains((int) continuation.address().getUnsignedOffset())) {
			return;
		}
		for (Address mapped : flowTargets(returned, continuation.address())) {
			if (reachable.contains(mapped) && listing.getInstructionAt(mapped) != null) {
				merge(mapped, returned, continuation.caller());
			}
		}
	}

	private List<Address> flowTargets(Instruction instruction) {
		LinkedHashSet<Address> result = new LinkedHashSet<>();
		for (Reference reference : instruction.getReferencesFrom()) {
			if (reference.getReferenceType().isFlow()) {
				result.add(reference.getToAddress());
			}
		}
		if (result.isEmpty()) {
			result.addAll(Arrays.asList(TiBankSwitchAnalyzer.instructionFlows(instruction)));
		}
		return new ArrayList<>(result);
	}

	private void propagate(Address address, AbstractState state) {
		propagate(address, state, false);
	}

	private void propagate(Address address, AbstractState state, boolean qualifiedOverlay) {
		if (address == null) {
			return;
		}
		for (Address mapped : flowTargets(state, address, qualifiedOverlay)) {
			propagateMapped(mapped, state);
		}
	}

	private void propagateMapped(Address mapped, AbstractState state) {
		if (reachable.contains(mapped) && listing.getInstructionAt(mapped) != null) {
			merge(mapped, state, currentContext);
		}
	}

	private List<Address> flowTargets(AbstractState state, Address target) {
		return flowTargets(state, target, false);
	}

	private List<Address> flowTargets(AbstractState state, Address target, boolean qualifiedOverlay) {
		if (state.mapping == null) return flowResolver.apply(state.instruction, target);
		List<Address> mapped = state.mapping.targets(target);
		if (qualifiedOverlay && target.getAddressSpace().isOverlaySpace()) {
			mapped = mapped.contains(target) ? List.of(target) : List.of();
		}
		if (mapped.size() == 1 && !reachable.contains(mapped.get(0))) {
			// Calls, branches and matched returns need the same qualified discovery
			// edge as stack-built jumps. Do not require speculative mapper decoding
			// before the context-sensitive executor can reach its own next instruction.
			syntheticFlows.add(new SyntheticFlow(state.instruction, mapped.get(0), state.mapping, false));
		}
		return mapped;
	}

	private void merge(Address address, AbstractState incoming, Context context) {
		// P-code unique temporaries are instruction-local, not inter-instruction
		// state. Persisting them multiplies heap use and spurious merge changes.
		incoming = incoming.copy();
		incoming.clearUnique();
		if (incoming.mapping != null) incoming.mapping = incoming.mapping.atFetch(address);
		StateKey key = new StateKey(address, context);
		AbstractState previous = states.get(key);
		if (previous != null) {
			stateJoins++;
		}
		AbstractState merged = previous == null ? incoming : previous.merge(incoming);
		// Conditional instructions also propagate the pre-instruction state. Its
		// source must survive joins, just like the post-instruction execution state.
		merged.instruction = address;
		if (!merged.equals(previous)) {
			states.put(key, merged);
			if (queued.add(key)) {
				work.addLast(key);
			}
		}
	}

	Pointer pointerAt(Address instruction, int pcodeIndex) {
		if (truncated) {
			return new Pointer(Set.of(), List.of(), true);
		}
		Value value = pointers.get(new AccessKey(instruction, pcodeIndex));
		Value local = functionPointers.get(new AccessKey(instruction, pcodeIndex));
		if (local != null && !local.hasUnknown() &&
			(value == null || value.hasUnknown() ||
				(local.isOnlyConstant() && value.isOnlyAffine()))) {
			value = local;
		}
		return value == null ? null :
			new Pointer(value.constants16(), value.expressions(), value.hasUnknown());
	}

	IoWrite ioWriteAt(Address instruction) {
		Value ports = ioPorts.get(instruction);
		Value values = ioValues.get(instruction);
		if (ports == null || values == null) {
			return null;
		}
		return new IoWrite(ports.constants16(), values.constants16(), ports.hasUnknown(),
			values.hasUnknown() || truncated);
	}

	private static long mask(int size) {
		return size >= Long.BYTES ? -1L : (1L << (size * 8)) - 1;
	}

	private static long signedWrap(long value, int size) {
		long mask = mask(size);
		long wrapped = value & mask;
		long sign = 1L << (size * 8 - 1);
		return (wrapped & sign) == 0 ? wrapped : wrapped | ~mask;
	}
}
