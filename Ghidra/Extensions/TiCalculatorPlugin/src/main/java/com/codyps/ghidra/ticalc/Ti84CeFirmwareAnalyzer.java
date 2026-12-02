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

import ghidra.app.services.*;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Program;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** Applies the current CE flash markup to previously imported programs. */
public class Ti84CeFirmwareAnalyzer extends AbstractAnalyzer {
	public Ti84CeFirmwareAnalyzer() {
		super("TI-84 Plus CE Firmware", "Marks verified OS entries, USB descriptors, and CE hardware.",
			AnalyzerType.BYTE_ANALYZER);
		setPriority(AnalysisPriority.BLOCK_ANALYSIS.before());
		setDefaultEnablement(true);
	}

	@Override
	public boolean canAnalyze(Program program) {
		return Ti84CeFirmware.isCeProgram(program) && program.getMemory().getBlock("FLASH") != null;
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
			throws CancelledException {
		var flash = program.getMemory().getBlock("FLASH");
		if (flash == null || !set.intersects(flash.getStart(), flash.getEnd())) {
			return true;
		}
		try {
			Ti84CeFirmware.markHardware(program, monitor);
			Ti84CeFirmware.markFlash(program, flash, false, monitor);
			return true;
		}
		catch (CancelledException e) {
			throw e;
		}
		catch (Exception e) {
			log.appendException(e);
			return false;
		}
	}
}
