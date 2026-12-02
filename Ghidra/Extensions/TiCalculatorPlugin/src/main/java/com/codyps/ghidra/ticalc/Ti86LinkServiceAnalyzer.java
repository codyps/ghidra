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

import java.util.List;

/** Opt-in discovery of the TI-86 link service bank and its fixed-ROM gateways. */
public class Ti86LinkServiceAnalyzer extends TiBankedLinkServiceAnalyzer {
	public static final String NAME = "TI-86 Link Services";

	private static final List<Routine> ROUTINES = List.of(
		new Routine("LinkSendPacket", "f5 78 cd ?? ?? f1 ed 53 3f c3 67 fd cb 12 d6"),
		new Routine("LinkSendByte", "4f 06 08 11 ff ff cb 19 30 05 3e e8"),
		new Routine("LinkReceiveBody", "ed 4b 3f c3 11 00 00 ed 53 41 c3 79 b0"),
		new Routine("LinkReceiveHeader", "cd 55 42 32 3d c3 cd 55 42 32 3e c3 fe 68"),
		new Routine("LinkReceiveByte", "06 08 11 ff ff 18 16 db 07 e6 03 28 65"),
		new Routine("LinkReceiveManual", "21 ?? ?? cd ?? ?? fd cb 12 d6 fd cb 15 b6 fd cb 19 46"),
		new Routine("LinkSendBackup", "21 ?? ?? cd ?? ?? fd cb 12 d6 3e 1d 32 48 c3"),
		new Routine("LinkSendManual", "fd cb 15 b6 fd cb 19 46 28 ?? fd cb 15 f6 21 01 ff 22 ef c1"),
		new Routine("LinkSendScreenManual", "21 ?? ?? cd ?? ?? 21 00 04 22 46 c3 3e 15 32 48 c3",
			"LinkScreenGateway"),
		new Routine("LinkPollSilent", "fd cb 15 b6 21 46 c3 77 01 0f 00 db 07 e6 03 be",
			"LinkPollGateway"),
		new Routine("LinkSendDirectory",
			"cd ?? ?? 21 ?? ?? cd ?? ?? fd cb 12 d6 cd ?? ?? 32 46 c3 22 47 c3 3e 15 21 03 00"),
		new Routine("LinkIndexedApi", "e5 21 ?? ?? c3 ?? ?? 02 40 16 40 21 40 2b 40",
			"LinkIndexedApiGateway"));

	public Ti86LinkServiceAnalyzer() {
		super(NAME, TiCalculatorModel.TI86, 9);
	}

	@Override
	protected List<Routine> routines(byte[] linkPage) {
		return ROUTINES;
	}
}
