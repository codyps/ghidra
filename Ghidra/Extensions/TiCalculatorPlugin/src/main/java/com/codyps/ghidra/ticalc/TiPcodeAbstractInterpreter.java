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

	/** A mapper-qualified abstract memory cell and, when immutable, its concrete contents. */
	record MemoryCell(String key, byte[] concrete) {
		MemoryCell {
			Objects.requireNonNull(key);
			concrete = concrete == null ? null : concrete.clone();
		}
	}

	@FunctionalInterface
	interface MemoryResolver {
		List<MemoryCell> resolve(Address instruction, int logicalAddress, int size);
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
			for (Atom atom : atoms) {
				if (atom instanceof ConstantAtom constant) {
					result.add(new ConstantAtom(constant.value() & mask(newSize)));
				}
				else if (newSize >= size) {
					result.add(atom);
				}
			}
			return new Value(result, unknown || result.size() != atoms.size(), newSize);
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
			for (Atom atom : atoms) {
				if (atom instanceof ConstantAtom constant) {
					result.add(new ConstantAtom((constant.value() >>> shift) & mask(newSize)));
				}
			}
			return new Value(result, unknown || result.size() != atoms.size(), newSize);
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

	private record MemoryKey(String name, int size) {}

	private record AccessKey(Address instruction, int pcodeIndex) {}

	private final class AbstractState implements PcodeExecutorState<Value> {
		private final Map<StorageKey, Value> storage;
		private final Map<MemoryKey, Value> memory;
		private Address instruction;

		AbstractState() {
			storage = new HashMap<>();
			memory = new HashMap<>();
		}

		private AbstractState(Map<StorageKey, Value> storage, Map<MemoryKey, Value> memory) {
			this.storage = storage;
			this.memory = memory;
		}

		AbstractState copy() {
			AbstractState copy = new AbstractState(new HashMap<>(storage), new HashMap<>(memory));
			copy.instruction = instruction;
			return copy;
		}

		void beginInstruction(Address address) {
			instruction = address;
			clearUnique();
		}

		void clearUnique() {
			storage.keySet().removeIf(key -> {
				AddressSpace space = language.getAddressFactory().getAddressSpace(key.spaceId());
				return space != null && space.isUniqueSpace();
			});
		}

		void discardNonAffineMemory() {
			memory.keySet().removeIf(key -> !key.name().startsWith("affine:"));
		}

		AbstractState merge(AbstractState other) {
			Map<StorageKey, Value> mergedStorage = mergeMaps(storage, other.storage);
			Map<MemoryKey, Value> mergedMemory = mergeMemory(memory, other.memory);
			return new AbstractState(mergedStorage, mergedMemory);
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
			Map<MemoryKey, Value> result = mergeMaps(left, right);
			for (Entry<MemoryKey, Value> entry : left.entrySet()) {
				if (entry.getKey().name().startsWith("affine:")) {
					result.putIfAbsent(entry.getKey(), entry.getValue());
				}
			}
			for (Entry<MemoryKey, Value> entry : right.entrySet()) {
				if (entry.getKey().name().startsWith("affine:")) {
					result.putIfAbsent(entry.getKey(), entry.getValue());
				}
			}
			return result;
		}

		@Override
		public Language getLanguage() {
			return language;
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
				storage.put(key, value.resize(size));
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
			return Value.unknown(size);
		}

		private void storeMemory(AddressSpace space, Value offset, int size, Value value) {
			List<MemoryKey> keys = memoryKeys(space, offset, size);
			if (!offset.hasUnknown() && (keys.size() == 1 || offset.isOnlyAffine())) {
				for (MemoryKey key : keys) {
					memory.put(key, value);
				}
				return;
			}
			for (MemoryKey key : keys) {
				Value previous = memory.get(key);
				if (previous != null) {
					memory.put(key, previous.merge(value));
				}
			}
		}

		private Value loadMemory(AddressSpace space, Value offset, int size) {
			List<MemoryKey> keys = memoryKeys(space, offset, size);
			Value result = null;
			boolean unknown = offset.hasUnknown() || keys.isEmpty();
			for (MemoryKey key : keys) {
				Value value = memory.get(key);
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

		private Value concreteMemoryValue(MemoryKey key, int size) {
			byte[] bytes = concreteMemory.get(key);
			return bytes == null ? null : Value.constant(
				Utils.bytesToLong(bytes, size, language.isBigEndian()), size);
		}

		private List<MemoryKey> memoryKeys(AddressSpace space, Value offset, int size) {
			LinkedHashSet<MemoryKey> result = new LinkedHashSet<>();
			for (Atom atom : offset.atoms()) {
				if (atom instanceof AffineAtom affine) {
					result.add(new MemoryKey("affine:%s:%s".formatted(space.getName(), affine.describe()),
						size));
					continue;
				}
				long numeric = ((ConstantAtom) atom).value();
				if (!space.equals(defaultSpace)) {
					result.add(new MemoryKey("%s:%X".formatted(space.getName(), numeric), size));
					continue;
				}
				for (MemoryCell cell : memoryResolver.resolve(instruction, (int) numeric & 0xffff,
					size)) {
					MemoryKey key = new MemoryKey(cell.key(), size);
					result.add(key);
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
			memory.clear();
		}

		@Override
		public AbstractState fork(PcodeStateCallbacks callbacks) {
			return copy();
		}

		@Override
		public boolean equals(Object obj) {
			return obj instanceof TiPcodeAbstractInterpreter.AbstractState other &&
				storage.equals(other.storage) && memory.equals(other.memory);
		}

		@Override
		public int hashCode() {
			return Objects.hash(storage, memory);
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
	private final Map<Address, AbstractState> states = new HashMap<>();
	private final Map<AccessKey, Value> pointers = new HashMap<>();
	private final Map<AccessKey, Value> functionPointers = new HashMap<>();
	private final Map<Address, Value> ioPorts = new HashMap<>();
	private final Map<Address, Value> ioValues = new HashMap<>();
	private final Map<MemoryKey, byte[]> concreteMemory = new HashMap<>();
	private final ArrayDeque<Address> work = new ArrayDeque<>();
	private final Set<Address> queued = new HashSet<>();
	private boolean truncated;
	private Set<Address> reachable = Set.of();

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
		reachable = Set.copyOf(reachableAddresses);
		int rootIndex = 0;
		for (Address root : roots) {
			if (!reachable.contains(root) || listing.getInstructionAt(root) == null) {
				continue;
			}
			AbstractState seed = entryState(root, rootIndex++, tiOsIyConvention, tiOsIyBase);
			merge(root, seed);
		}

		int steps = 0;
		while (!work.isEmpty() && steps++ < MAX_STEPS) {
			monitor.checkCancelled();
			Address address = work.removeFirst();
			queued.remove(address);
			Instruction instruction = listing.getInstructionAt(address);
			if (instruction == null) {
				continue;
			}
			AbstractState before = states.get(address);
			AbstractState after = execute(instruction, before);
			propagateSuccessors(instruction, before, after);
		}
		truncated = !work.isEmpty();
	}

	boolean wasTruncated() {
		return truncated;
	}

	private AbstractState entryState(Address root, int rootIndex, boolean tiOsIyConvention,
			int tiOsIyBase) {
		AbstractState state = new AbstractState();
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
		if (flowType.isCall()) {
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
		if (address == null || !body.contains(address) || !reachable.contains(address) ||
			listing.getInstructionAt(address) == null) {
			return;
		}
		AbstractState previous = localStates.get(address);
		AbstractState merged = previous == null ? incoming.copy() : previous.merge(incoming);
		if (!merged.equals(previous)) {
			localStates.put(address, merged);
			if (localQueued.add(address)) {
				localWork.addLast(address);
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
		for (int index = 0; index < ops.length; index++) {
			PcodeOp op = ops[index];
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
				executor.stepOp(op, frame, PcodeUseropLibrary.nil());
			}
			catch (RuntimeException e) {
				Varnode output = op.getOutput();
				if (output != null) {
					state.setVar(output, Value.unknown(output.getSize()));
				}
			}
		}
		return state;
	}

	private void propagateSuccessors(Instruction instruction, AbstractState before,
			AbstractState after) {
		String mnemonic = instruction.getMnemonicString().toUpperCase(Locale.ROOT);
		FlowType flowType = instruction.getFlowType();
		Address fallThrough = instruction.getFallThrough();
		if (flowType.isCall()) {
			for (Address target : flowTargets(instruction)) {
				propagate(target, after);
			}
			if (flowType.isConditional() && fallThrough != null) {
				propagate(fallThrough, before);
			}
			return;
		}
		if (mnemonic.startsWith("RET")) {
			Register pc = program.getRegister("PC");
			if (pc != null) {
				Value returned = after.getVar(pc, Reason.INSPECT);
				for (int target : returned.constants16()) {
					propagate(defaultSpace.getAddress(target), after);
				}
			}
			if (flowType.isConditional() && fallThrough != null) {
				propagate(fallThrough, before);
			}
			return;
		}
		if (fallThrough != null) {
			propagate(fallThrough, after);
		}
		for (Address target : flowTargets(instruction)) {
			propagate(target, after);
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
			result.addAll(Arrays.asList(instruction.getFlows()));
		}
		return new ArrayList<>(result);
	}

	private void propagate(Address address, AbstractState state) {
		if (address != null && reachable.contains(address) && listing.getInstructionAt(address) != null) {
			merge(address, state);
		}
	}

	private void merge(Address address, AbstractState incoming) {
		AbstractState previous = states.get(address);
		AbstractState merged = previous == null ? incoming.copy() : previous.merge(incoming);
		if (!merged.equals(previous)) {
			states.put(address, merged);
			if (queued.add(address)) {
				work.addLast(address);
			}
		}
	}

	Pointer pointerAt(Address instruction, int pcodeIndex) {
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
			values.hasUnknown());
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
