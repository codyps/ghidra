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
// Link the current native application to a 68k AMS program in the same project.
// @category TI Calculator

import com.codyps.ghidra.ticalc.TiAmsProgramLinker;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Program;

public class LinkTiAmsProgram extends GhidraScript {
	@Override
	protected void run() throws Exception {
		var args = getScriptArgs();
		if (args.length > 1) {
			throw new IllegalArgumentException("Supply one AMS firmware project path");
		}
		var file = args.length == 1 ? state.getProject().getProjectData().getFile(args[0]) :
			askDomainFile("Select the AMS firmware program");
		if (file == null) {
			throw new IllegalArgumentException("Select an imported AMS firmware program");
		}
		var object = file.getDomainObject(this, false, false, monitor);
		try {
			if (!(object instanceof Program firmware)) {
				throw new IllegalArgumentException("Selected project file is not a program");
			}
			int count = TiAmsProgramLinker.link(currentProgram, firmware, file.getPathname(), monitor);
			println("Linked %d AMS call site(s)".formatted(count));
		}
		finally {
			object.release(this);
		}
	}
}
