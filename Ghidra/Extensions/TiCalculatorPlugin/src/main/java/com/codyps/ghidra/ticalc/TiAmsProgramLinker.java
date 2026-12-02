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

import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.*;
import ghidra.util.task.TaskMonitor;

/** Associates a native application's recovered ROM calls with a project firmware program. */
public final class TiAmsProgramLinker {
	public static int link(Program application, Program firmware, String projectPath, TaskMonitor monitor)
			throws Exception {
		if (!TiNativeProgramLoader.isAmsApplication(application)) {
			throw new IllegalArgumentException("Expected a native AMS application");
		}
		var model = model(firmware);
		String target = application.getOptions(Program.PROGRAM_INFO)
			.getString(TiCalculatorLoader.MODEL_PROPERTY, "");
		boolean ti89 = model == Ti68kLoader.Model.TI89 || model == Ti68kLoader.Model.TI89T;
		if (model == null || model == Ti68kLoader.Model.TI92 || ti89 != target.startsWith("TI-89")) {
			throw new IllegalArgumentException("The application and AMS firmware target different models");
		}
		var rom = firmwareBlock(firmware);
		var os = osImage(firmware, model, rom);
		var table = os == null ? null : romCallTable(firmware, os);
		if (table == null) {
			throw new IllegalArgumentException("Selected firmware has no validated AMS ROM-call table");
		}
		var code = application.getMemory().getBlock(TiNativeProgramLoader.PROGRAM_BLOCK);
		if (code != null && Ti68kLineFAnalyzer.supportsLineF(firmware, os, table, monitor)) {
			Ti68kLineFAnalyzer.mark(application, code, firmware, rom, table,
				new AddressSet(code.getStart(), code.getEnd()), monitor);
		}

		var sites = application.getUsrPropertyManager()
			.getIntPropertyMap(Ti68kCallSiteAnalyzer.ROM_CALL_INDEX);
		if (sites == null) {
			return 0;
		}
		var external = application.getExternalManager();
		var references = application.getReferenceManager();
		String library = "TI_AMS_" + firmware.getExecutableSHA256().substring(0, 12);
		external.setExternalPath(library, projectPath, true);
		int count = 0;
		for (var addresses = sites.getPropertyIterator(); addresses.hasNext();) {
			monitor.checkCancelled();
			var site = addresses.next();
			int slot = sites.getInt(site);
			boolean preserve = false;
			for (var reference : references.getReferencesFrom(site)) {
				if (reference.getOperandIndex() != Reference.MNEMONIC) {
					continue;
				}
				if (reference instanceof ExternalReference ext &&
					reference.getSource() == SourceType.ANALYSIS &&
					ext.getLibraryName().startsWith("TI_AMS_")) {
					references.delete(reference);
				}
				else {
					preserve = true;
				}
			}
			if (preserve || slot < 0 || slot >= table.count() || Ti68kRomCallAnalyzer.isDataSlot(slot)) {
				continue;
			}
			var address = Ti68kRomCallAnalyzer.target(firmware, table, slot);
			if (!canSeedCode(firmware, rom, address) ||
				firmware.getMemory().getShort(address) == (short) 0xffff) {
				continue;
			}
			String name = Ti68kRomCallAnalyzer.routineName(slot);
			if (name == null) {
				var primary = firmware.getSymbolTable().getPrimarySymbol(address);
				name = primary == null ? "ROM_CALL_%03X".formatted(slot) : primary.getName();
			}
			var location = external.getUniqueExternalLocation(library, name);
			if (location == null) {
				location = external.addExtFunction(library, name,
					application.getAddressFactory().getDefaultAddressSpace().getAddress(address.getOffset()),
					SourceType.ANALYSIS);
			}
			Ti68kSignatureAnalyzer.apply(location.getFunction(), slot);
			references.addExternalReference(site, Reference.MNEMONIC, location, SourceType.ANALYSIS,
				RefType.COMPUTED_CALL);
			count++;
		}
		return count;
	}
}
