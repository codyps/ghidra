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

import java.util.ArrayList;
import java.util.List;

import ghidra.program.model.address.Address;
import ghidra.program.model.mem.MemoryBlock;

/** Opt-in discovery of both stock TI-85 link service implementations. */
public class Ti85LinkServiceAnalyzer extends TiBankedLinkServiceAnalyzer {
	public static final String NAME = "TI-85 Link Services";
	private static final String VARIABLE_DISPATCH =
		"3a 16 83 fe 6d 20 05 cd ?? ?? 18 15 fe a2 20 13";

	private static final List<Routine> COMMON = List.of(
		new Routine("LinkSendPacket", "22 ce 80 ed 53 17 83 67 fd cb 12 d6 2e 85"),
		new Routine("LinkSendHeader", "21 fa 00 2b 7c b5 20 fb 3e c0 d3 07 db 07"),
		new Routine("LinkSendByte", "4f 06 08 11 ff ff cb 19 30 05 3e e8"),
		new Routine("LinkReceiveBody", "ed 4b 17 83 11 00 00 ed 53 19 83 79 b0"),
		new Routine("LinkSendAck", "cd ?? ?? 21 85 56 22 15 83"),
		new Routine("LinkReceiveHeader", "cd ?? ?? 32 15 83 fe 85 28 ?? fe 05"),
		new Routine("LinkReceiveByte", "06 08 11 ff ff 18 16 db 07 e6 03 28 ??"),
		new Routine("LinkSignalCancel", "fd cb 12 d6 3e fc d3 07 21 ff ff 3e 04"),
		new Routine("LinkReceiveManual", "21 ?? ?? cd ?? ?? fd cb 12 d6 3e 10 32 13 83"),
		new Routine("LinkSendBackup", "21 ?? ?? cd ?? ?? fd cb 12 d6 3e 1d 32 20 83 21 b1 08"),
		new Routine("LinkSendManual", "21 01 ff 22 d1 81 3a 13 83 fe 05 ca ?? ?? 3e 08"),
		new Routine("LinkSendScreenManual", "21 ?? ?? cd ?? ?? 21 00 04 22 1e 83 3e 14 32 20 83",
			"LinkScreenGateway"),
		new Routine("LinkPollSilent", "21 1e 83 77 01 ?? ?? db 07 e6 03 be", "LinkPollGateway"));

	private static final List<Routine> VARIABLE_SERVICES = List.of(
		new Routine("LinkSendVariableReply", "f5 d7 30 07 f1 3e 01 cd ?? ?? c9 e6 1f fe 14"),
		new Routine("LinkSendVariableToPeer", "21 ?? ?? cd ?? ?? 3e 0b 32 13 83 3e c9",
			"LinkSendVariableGateway"),
		new Routine("LinkRequestElementFromPeer",
			"21 ?? ?? cd ?? ?? 11 20 83 cd ?? ?? 3a 13 83 fe 15 3e a2",
			"LinkRequestElementGateway"),
		new Routine("LinkRequestVariableFromPeer", "3e 15 32 13 83 21 ?? ?? cd ?? ?? 11 20 83",
			"LinkRequestVariableGateway"));

	public Ti85LinkServiceAnalyzer() {
		super(NAME, TiCalculatorModel.TI85, 5);
	}

	@Override
	protected List<Routine> routines(byte[] linkPage) {
		if (uniqueMatch(linkPage, VARIABLE_DISPATCH) < 0) {
			return COMMON;
		}
		List<Routine> routines = new ArrayList<>(COMMON);
		routines.addAll(VARIABLE_SERVICES);
		return routines;
	}

	@Override
	protected Address linkCodeEnd(MemoryBlock page, Address lastEntry) {
		// The final link entry returns immediately before the next non-link service.
		return page.getStart().add(0x33ea);
	}
}
