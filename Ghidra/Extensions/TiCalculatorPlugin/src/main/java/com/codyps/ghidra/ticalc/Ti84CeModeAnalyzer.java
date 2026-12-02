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

import java.math.BigInteger;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.services.*;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.*;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.*;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.symbol.RefType;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** Seeds executable destinations whose eZ80 mode and address are established by the listing. */
public class Ti84CeModeAnalyzer extends AbstractAnalyzer {
	static final String RETURN_MODE = "TI CE Recovered Return Mode";
	public Ti84CeModeAnalyzer() {
		super("TI-84 Plus CE Indirect Modes", "Recovers eZ80 destination mode for proven transfers.",
			AnalyzerType.INSTRUCTION_ANALYZER);
		setPriority(AnalysisPriority.REFERENCE_ANALYSIS.before());
		setDefaultEnablement(true);
	}

	@Override
	public boolean canAnalyze(Program program) {
		return Ti84CeFirmware.isCeProgram(program);
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
			throws CancelledException {
		var adl = program.getRegister("ADL");
		var instructions = program.getListing().getInstructions(set, true);
		try {
			while (instructions.hasNext()) {
				monitor.checkCancelled();
				var instruction = instructions.next();
				var flow = instruction.getFlowType();
				if (flow.isComputed() && (flow.isJump() || flow.isCall())) {
					var target = resolveMbTransfer(program, instruction, adl, monitor);
					if (target != null && flow.isCall()) {
						resolveLeafReturn(program, instruction, target, adl, monitor);
					}
					else if (target == null && flow.isJump()) {
						resolveJump(program, instruction, adl, monitor);
					}
				}
				else if (flow == RefType.UNCONDITIONAL_CALL) {
					var targets = instruction.getDefaultFlows();
					if (targets.length == 1) {
						resolveLeafReturn(program, instruction, targets[0], adl, monitor);
					}
				}
			}
			return true;
		}
		catch (Exception e) {
			if (e instanceof CancelledException cancelled) {
				throw cancelled;
			}
			log.appendException(e);
			return false;
		}
	}

	private static Address resolveMbTransfer(Program program, Instruction transfer, Register adl,
			TaskMonitor monitor) throws Exception {
		byte[] bytes = transfer.getBytes();
		boolean call = transfer.getFlowType().isCall();
		if (bytes.length != 4 || (bytes[0] != 0x40 && bytes[0] != 0x49) ||
			bytes[1] != (byte) (call ? 0xcd : 0xc3) ||
			!BigInteger.ONE.equals(program.getProgramContext().getValue(adl, transfer.getAddress(), false))) {
			return null;
		}
		Long bank = constant(program, transfer, program.getRegister("MB"), 0);
		if (bank == null) {
			return null;
		}
		long destination = (bank << 16) | (Byte.toUnsignedInt(bytes[3]) << 8) |
			Byte.toUnsignedInt(bytes[2]);
		var target = transfer.getAddress().getAddressSpace().getAddress(destination);
		if (!seed(program, target, 0, adl, monitor)) {
			return null;
		}
		TiFlowEvidence.addReference(program, transfer, target,
			call ? RefType.COMPUTED_CALL : RefType.COMPUTED_JUMP);
		return target;
	}

	private static void resolveJump(Program program, Instruction jump, Register adl,
			TaskMonitor monitor) throws Exception {
		byte[] bytes = jump.getBytes();
		if (bytes.length > 3 || bytes[bytes.length - 1] != (byte) 0xe9 ||
			!jump.getMnemonicString().startsWith("JP")) {
			return;
		}
		int mode = switch (Byte.toUnsignedInt(bytes[0])) {
			case 0x40, 0x52 -> 0;
			case 0x49, 0x5b -> 1;
			default -> program.getProgramContext().getValue(adl, jump.getAddress(), false).intValue();
		};
		String register = bytes.length < 2 ? "HL" : switch (Byte.toUnsignedInt(bytes[bytes.length - 2])) {
			case 0xdd -> "IX";
			case 0xfd -> "IY";
			default -> "HL";
		};
		Long value = constant(program, jump, program.getRegister(register + (mode == 0 ? "16" : "24")), 0);
		if (value == null) {
			return;
		}
		if (mode == 0) {
			Long bank = constant(program, jump, program.getRegister("MB"), 0);
			if (bank == null) {
				return;
			}
			value |= bank << 16;
		}
		var target = jump.getAddress().getAddressSpace().getAddress(value);
		if (seed(program, target, mode, adl, monitor)) {
			TiFlowEvidence.addReference(program, jump, target, RefType.COMPUTED_JUMP);
		}
	}

	private static Long constant(Program program, Instruction before, Register register, int depth) {
		if (depth > 2) {
			return null;
		}
		var instruction = TiFlowEvidence.registerDefinition(program, before, register);
		if (instruction == null) {
			return null;
		}
		for (var op : instruction.getPcode()) {
			var output = op.getOutput();
			if (op.getOpcode() != PcodeOp.COPY || output == null ||
				!output.getAddress().equals(register.getAddress()) ||
				output.getSize() < register.getMinimumByteSize()) {
				continue;
			}
			var input = op.getInput(0);
			if (input.isConstant()) {
				return input.getOffset() & ((1L << (8 * register.getMinimumByteSize())) - 1);
			}
			if (input.isRegister() && input.getSize() == register.getMinimumByteSize()) {
				var source = program.getLanguage().getRegister(input.getAddress(), input.getSize());
				return source == null ? null : constant(program, instruction, source, depth + 1);
			}
		}
		return null;
	}

	private static void resolveLeafReturn(Program program, Instruction call, Address destination,
			Register adl, TaskMonitor monitor) throws Exception {
		// A suffixed call saves the caller's mode. Prove the callee gets to a
		// suffixed return without modifying either stack or writing memory.
		byte[] bytes = call.getBytes();
		var continuation = call.getFallThrough();
		if (bytes.length < 4 || bytes[1] != (byte) 0xcd || continuation == null) {
			return;
		}
		var leaf = program.getListing().getInstructionAt(destination);
		for (int steps = 0; leaf != null && steps < 8; steps++) {
			if (leaf.getLength() == 2 && leaf.getByte(1) == (byte) 0xc9 &&
				leaf.getMnemonicString().startsWith("RET.")) {
				int mode = program.getProgramContext().getValue(adl, call.getAddress(), false).intValue();
				if (seed(program, continuation, mode, adl, monitor)) {
					TiBankedMemoryAnalysis.stringMap(program, RETURN_MODE)
						.add(call.getAddress(), mode + " " + continuation);
				}
				return;
			}
			if (leaf.getFlowType() != RefType.FALL_THROUGH ||
				!preservesCallFrame(program, leaf)) {
				return;
			}
			var next = leaf.getFallThrough();
			leaf = next == null ? null : program.getListing().getInstructionAt(next);
		}
	}

	private static boolean preservesCallFrame(Program program, Instruction instruction) {
		var longStack = new Varnode(program.getRegister("SPL").getAddress(), 3);
		var shortStack = new Varnode(program.getRegister("SPS").getAddress(), 2);
		for (var op : instruction.getPcode()) {
			var output = op.getOutput();
			if (op.getOpcode() == PcodeOp.STORE ||
				(output != null && (output.intersects(shortStack) || output.intersects(longStack)))) {
				return false;
			}
		}
		return true;
	}

	private static boolean seed(Program program, Address target, int mode, Register adl,
			TaskMonitor monitor) throws Exception {
		var block = program.getMemory().getBlock(target);
		if (block == null || !block.isInitialized() || !block.isExecute()) {
			return false;
		}
		var context = program.getProgramContext();
		var value = BigInteger.valueOf(mode);
		var previous = context.getNonDefaultValue(adl, target);
		if (previous != null && previous.hasValue() && !previous.getUnsignedValue().equals(value)) {
			return false;
		}
		var listing = program.getListing();
		if (listing.getInstructionAt(target) != null) {
			return value.equals(context.getValue(adl, target, false));
		}
		if (listing.getUndefinedDataAt(target) == null) {
			return false;
		}
		context.setValue(adl, target, target, value);
		return new DisassembleCommand(target, null, true).applyTo(program, monitor);
	}
}
