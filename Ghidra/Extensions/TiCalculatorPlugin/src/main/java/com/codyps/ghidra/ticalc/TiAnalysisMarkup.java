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

import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;
import ghidra.program.model.util.StringPropertyMap;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** Persists the exact markup this analyzer can replace on a later run. */
final class TiAnalysisMarkup {
	private final Program program;
	private final ReferenceManager references;
	private final StringPropertyMap ownedReferences;
	private final StringPropertyMap ownedEndOfLine;
	private final StringPropertyMap ownedFunctionComments;

	TiAnalysisMarkup(Program program) {
		this.program = program;
		references = program.getReferenceManager();
		ownedReferences = TiBankedMemoryAnalysis.stringMap(program, "TI Owned Bank References");
		ownedEndOfLine = TiBankedMemoryAnalysis.stringMap(program, "TI Owned End-of-Line Comments");
		ownedFunctionComments =
			TiBankedMemoryAnalysis.stringMap(program, "TI Owned Function Comments");
	}

	void clear(TaskMonitor monitor) throws CancelledException {
		clearLegacyComputedFlows(monitor);
		for (AddressIterator it = ownedReferences.getPropertyIterator(); it.hasNext();) {
			monitor.checkCancelled();
			deleteReferences(it.next());
		}
		ownedReferences.clear();
		for (AddressIterator it = ownedEndOfLine.getPropertyIterator(); it.hasNext();) {
			monitor.checkCancelled();
			Address address = it.next();
			Instruction instruction = program.getListing().getInstructionAt(address);
			if (instruction != null &&
				ownedEndOfLine.getString(address).equals(instruction.getComment(CommentType.EOL))) {
				instruction.setComment(CommentType.EOL, null);
			}
		}
		ownedEndOfLine.clear();
		for (AddressIterator it = ownedFunctionComments.getPropertyIterator(); it.hasNext();) {
			monitor.checkCancelled();
			Address address = it.next();
			Function function = program.getFunctionManager().getFunctionAt(address);
			if (function != null &&
				ownedFunctionComments.getString(address).equals(function.getRepeatableComment())) {
				function.setRepeatableComment(null);
			}
		}
		ownedFunctionComments.clear();
	}

	private void clearLegacyComputedFlows(TaskMonitor monitor) throws CancelledException {
		var legacy = program.getUsrPropertyManager()
			.getStringPropertyMap(TiBankedMemoryAnalysis.COMPUTED_FLOWS);
		if (legacy == null) {
			return;
		}
		for (AddressIterator it = legacy.getPropertyIterator(); it.hasNext();) {
			monitor.checkCancelled();
			Address source = it.next();
			Set<String> targets = new HashSet<>(Arrays.asList(legacy.getString(source).split(";")));
			for (Reference reference : references.getReferencesFrom(source)) {
				if (reference.getSource() == SourceType.ANALYSIS &&
					reference.getOperandIndex() == Reference.MNEMONIC &&
					reference.getReferenceType() == RefType.COMPUTED_JUMP &&
					targets.contains(reference.getToAddress().toString())) {
					references.delete(reference);
				}
			}
		}
		legacy.clear();
	}

	void clearReferences(Address source) {
		deleteReferences(source);
		ownedReferences.remove(source);
	}

	private void deleteReferences(Address source) {
		Set<String> owned = referenceKeys(source);
		for (Reference reference : references.getReferencesFrom(source)) {
			if (reference.getSource() == SourceType.ANALYSIS && owned.contains(key(reference))) {
				references.delete(reference);
			}
		}
	}

	Reference addReference(Address source, Address target, RefType type, int operand) {
		Reference existing = references.getReference(source, target, operand);
		if (existing != null && existing.getReferenceType() == type) {
			return existing;
		}
		Set<String> owned = referenceKeys(source);
		if (existing != null &&
			(existing.getSource() != SourceType.ANALYSIS || !owned.remove(key(existing)))) {
			return null;
		}
		// Ghidra replaces non-memory references when adding a memory reference to the operand.
		for (Reference reference : references.getReferencesFrom(source)) {
			if (reference.getOperandIndex() == operand && !reference.isMemoryReference()) {
				return null;
			}
		}
		Reference created = references.addMemoryReference(source, target, type, SourceType.ANALYSIS,
			operand);
		if (created != null) {
			owned.add(key(created));
			ownedReferences.add(source, String.join(";", owned));
		}
		return created;
	}

	void makePrimary(Reference reference) {
		if (reference.isPrimary()) {
			return;
		}
		Address source = reference.getFromAddress();
		Set<String> owned = referenceKeys(source);
		if (reference.getSource() != SourceType.ANALYSIS || !owned.contains(key(reference))) {
			return;
		}
		Reference primary = references.getPrimaryReferenceFrom(source, reference.getOperandIndex());
		if (primary == null || primary.getSource() == SourceType.DEFAULT ||
			(primary.getSource() == SourceType.ANALYSIS && owned.contains(key(primary)))) {
			references.setPrimary(reference, true);
		}
	}

	private Set<String> referenceKeys(Address source) {
		String text = ownedReferences.getString(source);
		return text == null ? new TreeSet<>() : new TreeSet<>(Arrays.asList(text.split(";")));
	}

	private static String key(Reference reference) {
		return reference.getOperandIndex() + ":" + reference.getReferenceType().getValue() + ":" +
			reference.getToAddress();
	}

	void setComment(Instruction instruction, String text) {
		Address address = instruction.getMinAddress();
		String previous = instruction.getComment(CommentType.EOL);
		if (previous == null || previous.equals(ownedEndOfLine.getString(address))) {
			instruction.setComment(CommentType.EOL, text);
			ownedEndOfLine.add(address, text);
		}
	}

	void setComment(Function function, String text) {
		if (function != null) {
			Address address = function.getEntryPoint();
			String previous = function.getRepeatableComment();
			if (previous == null || previous.equals(ownedFunctionComments.getString(address))) {
				function.setRepeatableComment(text);
				ownedFunctionComments.add(address, text);
			}
		}
	}
}
