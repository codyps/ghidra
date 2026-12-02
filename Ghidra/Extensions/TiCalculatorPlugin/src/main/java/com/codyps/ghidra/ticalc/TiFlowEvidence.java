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

import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.SourceType;

/** The preceding instruction when the listing shows a single, contiguous fall-through path. */
final class TiFlowEvidence {
	static Instruction predecessor(Program program, Instruction instruction) {
		var at = instruction.getAddress();
		var from = instruction.getFallFrom();
		if (from == null || program.getSymbolTable().isExternalEntryPoint(at)) {
			return null;
		}
		for (Reference reference : program.getReferenceManager().getReferencesTo(at)) {
			if (reference.getReferenceType().isFlow() &&
				reference.getReferenceType() != RefType.FALL_THROUGH) {
				return null;
			}
		}
		var previous = program.getListing().getInstructionAt(from);
		if (previous == null || previous.getFlowType() != RefType.FALL_THROUGH ||
			!at.equals(previous.getMaxAddress().next()) ||
			program.getMemory().getBlock(at) != program.getMemory().getBlock(from)) {
			return null;
		}
		return previous;
	}

	static Instruction registerDefinition(Program program, Instruction instruction, Register register) {
		var expected = new Varnode(register.getAddress(), register.getMinimumByteSize());
		for (int step = 0; step < 8; step++) {
			instruction = predecessor(program, instruction);
			if (instruction == null) {
				break;
			}
			for (var op : instruction.getPcode()) {
				var output = op.getOutput();
				if (output != null && output.intersects(expected)) {
					return instruction;
				}
			}
		}
		return null;
	}

	static boolean addReference(Program program, Instruction instruction,
			Address target, RefType type) {
		var manager = program.getReferenceManager();
		var from = instruction.getAddress();
		for (var reference : instruction.getReferencesFrom()) {
			if (reference.getToAddress().equals(target) && reference.getReferenceType() == type) {
				return false;
			}
			if (reference.getOperandIndex() == Reference.MNEMONIC &&
				(!reference.isMemoryReference() ||
					reference.getSource() == SourceType.USER_DEFINED)) {
				return false;
			}
		}
		manager.addMemoryReference(from, target, type,
			SourceType.ANALYSIS, Reference.MNEMONIC);
		return true;
	}
}
