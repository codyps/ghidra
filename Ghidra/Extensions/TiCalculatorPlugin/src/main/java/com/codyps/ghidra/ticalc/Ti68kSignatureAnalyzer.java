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

import static ghidra.program.model.listing.Function.FunctionUpdateType.CUSTOM_STORAGE;

import java.util.List;
import java.util.Set;

import ghidra.app.services.*;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.data.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.CancelledException;
import ghidra.util.exception.DuplicateNameException;
import ghidra.util.exception.InvalidInputException;
import ghidra.util.task.TaskMonitor;

/** Applies the documented types to selected, verified AMS exports. */
public class Ti68kSignatureAnalyzer extends AbstractAnalyzer {
	private static final Set<Integer> SLOTS = Set.of(0x5e, 0x90, 0x96, 0x97, 0x9a, 0x9d, 0x9f, 0x1a9);

	public Ti68kSignatureAnalyzer() {
		super("TI 68k AMS Signatures", "Applies documented prototypes to selected AMS routines.",
			AnalyzerType.FUNCTION_ANALYZER);
		setPriority(AnalysisPriority.FUNCTION_ANALYSIS.after());
		setDefaultEnablement(true);
	}

	@Override
	public boolean canAnalyze(Program program) {
		var model = Ti68kFirmware.model(program);
		return model != null && model != Ti68kLoader.Model.TI92;
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
			throws CancelledException {
		try {
			var os = Ti68kFirmware.osImage(program, Ti68kFirmware.model(program),
				Ti68kFirmware.firmwareBlock(program));
			var table = os == null ? null : Ti68kFirmware.romCallTable(program, os);
			if (table == null) {
				return true;
			}
			for (int index : SLOTS) {
				monitor.checkCancelled();
				if (index >= table.count()) {
					continue;
				}
				var target = Ti68kRomCallAnalyzer.target(program, table, index);
				var function = program.getFunctionManager().getFunctionAt(target);
				String name = Ti68kRomCallAnalyzer.routineName(index);
				if (function != null && set.contains(target) && !function.isThunk() &&
					program.getSymbolTable().getSymbol(name, target, program.getGlobalNamespace()) != null) {
					apply(function, index);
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

	static void apply(Function function, int index) throws InvalidInputException, DuplicateNameException {
		if (!SLOTS.contains(index) ||
			function.getSignatureSource().isHigherPriorityThan(SourceType.ANALYSIS)) {
			return;
		}
		var p = function.getProgram();
		var handle = UnsignedShortDataType.dataType;
		var size = UnsignedLongDataType.dataType;
		var word = ShortDataType.dataType;
		var string = new PointerDataType(CharDataType.dataType);
		var handleParameter = new ParameterImpl("handle", handle, 4, p);
		var voidResult = new ReturnParameterImpl(VoidDataType.dataType, p);
		var wordResult = new ReturnParameterImpl(handle, p.getRegister("D0w"), p);
		switch (index) {
			case 0x5e -> update(function, new ReturnParameterImpl(word, p.getRegister("D0w"), p),
				new ParameterImpl("symbolName", string, 4, p));
			case 0x90 -> update(function, wordResult, new ParameterImpl("size", size, 4, p));
			case 0x96 -> update(function,
				new ReturnParameterImpl(PointerDataType.dataType, p.getRegister("A0"), p), handleParameter);
			case 0x97 -> update(function, voidResult, handleParameter);
			case 0x9a, 0x9f -> update(function, wordResult, handleParameter);
			case 0x9d -> update(function, wordResult, handleParameter,
				new ParameterImpl("newSize", size, 6, p));
			case 0x1a9 -> update(function, voidResult, new ParameterImpl("x", word, 4, p),
				new ParameterImpl("y", word, 6, p), new ParameterImpl("text", string, 8, p),
				new ParameterImpl("attributes", word, 12, p));
		}
	}

	private static void update(Function function, Variable result, Variable... parameters)
			throws InvalidInputException, DuplicateNameException {
		function.updateFunction(null, result, List.of(parameters), CUSTOM_STORAGE, false,
			SourceType.ANALYSIS);
	}
}
