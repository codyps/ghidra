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

import static com.codyps.ghidra.ticalc.Ti68kFirmware.*;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.*;

import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.task.TaskMonitor;

/** Exports deterministic observations with firmware slot or ABI addresses as comparison keys. */
public final class TiFirmwareReport {
	public static void write(Program program, Path destination, TaskMonitor monitor) throws Exception {
		var model = model(program);
		var flash = program.getMemory().getBlock("FLASH");
		boolean ce = Ti84CeFirmware.isCeProgram(program) && flash != null;
		if (model == null && !ce) {
			throw new IllegalArgumentException("Expected an imported TI 68k or CE firmware image");
		}
		String sha256 = program.getExecutableSHA256();
		if (sha256 == null || !sha256.matches("[a-fA-F0-9]{64}")) {
			throw new IllegalArgumentException("Firmware report requires the original input SHA-256");
		}
		var rows = new TreeSet<String>();
		row(rows, "meta", "schema", "1", "");
		row(rows, "meta", "sha256", sha256.toLowerCase(Locale.ROOT), "");
		row(rows, "meta", "family", ce ? "ce" : "68k", "");
		row(rows, "meta", "model", ce ? Ti84CeFirmware.MODEL : model.title, "");
		if (ce) {
			appendCe(program, flash, rows, monitor);
		}
		else {
			append68k(program, model, rows, monitor);
		}
		monitor.checkCancelled();
		try (var writer = Files.newBufferedWriter(destination)) {
			writer.write("section\tkey\ttarget\tdetail\n");
			for (String line : rows) {
				writer.write(line);
				writer.write('\n');
			}
		}
	}

	private static void append68k(Program program, Ti68kLoader.Model model, Set<String> rows,
			TaskMonitor monitor) throws Exception {
		var firmware = firmwareBlock(program);
		if (firmware == null) {
			return;
		}
		var os = osImage(program, model, firmware);
		if (firmware.getName().equals("ROM")) {
			appendVectors(program, "boot", firmware.getStart(), rows);
		}
		if (os != null) {
			appendVectors(program, "os", os.vectors(), rows);
			var calls = romCallTable(program, os);
			if (calls != null) {
				for (int slot = 0; slot < calls.count(); slot++) {
					monitor.checkCancelled();
					var address = Ti68kRomCallAnalyzer.target(program, calls, slot);
					row(rows, "ams_export", "%03X".formatted(slot), address,
						description(program, address));
				}
			}
		}
		var instructions = program.getListing().getInstructions(
			new AddressSet(firmware.getStart(), firmware.getEnd()), true);
		while (instructions.hasNext()) {
			monitor.checkCancelled();
			var instruction = instructions.next();
			if (!instruction.getMnemonicString().equals("trap")) {
				continue;
			}
			for (var reference : instruction.getReferencesFrom()) {
				var target = reference.getToAddress();
				if (reference.getReferenceType() == RefType.READ && target.getOffset() >= 0x80 &&
					target.getOffset() <= 0xbc) {
					row(rows, "trap", site(program, instruction.getAddress()), target, "");
				}
			}
		}
		var indices = program.getUsrPropertyManager()
			.getIntPropertyMap(Ti68kCallSiteAnalyzer.ROM_CALL_INDEX);
		if (indices == null) {
			return;
		}
		for (var sites = indices.getPropertyIterator(); sites.hasNext();) {
			monitor.checkCancelled();
			var at = sites.next();
			String detail = "slot=%03X".formatted(indices.getInt(at));
			boolean found = false;
			for (var reference : program.getReferenceManager().getReferencesFrom(at)) {
				if (reference.getReferenceType() == RefType.COMPUTED_CALL) {
					row(rows, "ams_call", site(program, at), reference.getToAddress(), detail);
					found = true;
				}
			}
			if (!found) {
				row(rows, "ams_call", site(program, at), "", detail);
			}
		}
	}

	private static void appendVectors(Program program, String phase, Address first, Set<String> rows)
			throws Exception {
		var memory = program.getMemory();
		for (int slot = 0; slot < 48; slot++) {
			String name = Ti68kVectorAnalyzer.vectorName(slot);
			if (name == null) {
				continue;
			}
			var value = first.getAddressSpace().getAddress(readLongword(memory, first.add(4L * slot)));
			row(rows, "vector", "%s/%02X".formatted(phase, slot), value,
				name + " " + description(program, value));
		}
	}

	private static void appendCe(Program program, MemoryBlock flash, Set<String> rows,
			TaskMonitor monitor) throws Exception {
		var abi = Ti84CeFirmware.readAbiNames();
		var space = flash.getStart().getAddressSpace();
		var entries = new HashSet<Address>();
		long end = Ti84CeFirmware.osEnd(program, flash);
		if (end >= 0) {
			var jumps = Ti84CeFirmware.readOsJumps(program.getMemory(), space, end, monitor);
			if (jumps.size() >= 2) {
				for (var jump : jumps) {
					entries.add(jump.entry());
					row(rows, "ce_export", jump.entry().toString(), jump.target(),
						abi.getOrDefault((int) jump.entry().getOffset(), ""));
				}
			}
		}
		var instructions = program.getListing().getInstructions(
			new AddressSet(flash.getStart(), flash.getEnd()), true);
		while (instructions.hasNext()) {
			monitor.checkCancelled();
			var instruction = instructions.next();
			for (var reference : instruction.getReferencesFrom()) {
				var target = reference.getToAddress();
				if ((reference.getReferenceType().isCall() && entries.contains(target)) ||
					reference.getReferenceType() == RefType.COMPUTED_JUMP ||
					reference.getReferenceType() == RefType.COMPUTED_CALL) {
					row(rows, "ce_flow", site(program, instruction.getAddress()), target,
						reference.getReferenceType().toString());
				}
			}
		}
		var returns = program.getUsrPropertyManager()
			.getStringPropertyMap(Ti84CeModeAnalyzer.RETURN_MODE);
		if (returns != null) {
			for (var sites = returns.getPropertyIterator(); sites.hasNext();) {
				monitor.checkCancelled();
				var at = sites.next();
				String[] observation = returns.getString(at).split(" ", 2);
				if (observation.length == 2) {
					row(rows, "ce_return", site(program, at), observation[1], "ADL=" + observation[0]);
				}
			}
		}
	}

	private static String description(Program program, Address target) {
		var function = program.getFunctionManager().getFunctionAt(target);
		if (function != null) {
			return "function " + function.getName();
		}
		var symbol = program.getSymbolTable().getPrimarySymbol(target);
		return symbol == null || symbol.isDynamic() ? "" : symbol.getName();
	}

	private static String site(Program program, Address address) {
		var function = program.getFunctionManager().getFunctionContaining(address);
		if (function != null && function.getSymbol().getSource() != SourceType.DEFAULT) {
			return function.getName(true) + "+" + Long.toHexString(address.subtract(function.getEntryPoint()));
		}
		return address.toString();
	}

	private static void row(Set<String> rows, String section, String key, Object target, String detail) {
		rows.add(String.join("\t", section, field(key), field(target.toString()), field(detail)));
	}

	private static String field(String value) {
		return value.replace("\t", " ").replace("\r", " ").replace("\n", " ");
	}
}
