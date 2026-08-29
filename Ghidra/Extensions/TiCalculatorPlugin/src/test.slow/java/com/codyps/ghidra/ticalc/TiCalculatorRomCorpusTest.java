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

import static org.junit.Assert.*;

import java.nio.file.*;
import java.util.*;

import org.junit.*;

import ghidra.app.util.bin.FileByteProvider;

public class TiCalculatorRomCorpusTest {
	@Test
	public void detectsExternalRomCorpusWhenConfigured() throws Exception {
		String configured = System.getenv("TI_Z80_ROMS");
		Assume.assumeNotNull(configured);
		Path root = Path.of(configured);
		Map<String, TiCalculatorModel> directories = Map.of(
			"ti81", TiCalculatorModel.TI81,
			"ti82", TiCalculatorModel.TI82,
			"ti83", TiCalculatorModel.TI83,
			"ti85", TiCalculatorModel.TI85,
			"ti86", TiCalculatorModel.TI86,
			"ti83p", TiCalculatorModel.TI83P);

		int tested = 0;
		try (var paths = Files.walk(root)) {
			for (Path path : paths.filter(p -> p.getFileName().toString().endsWith(".bin")).toList()) {
				String parent = path.getParent().getFileName().toString();
				TiCalculatorModel expected = directories.get(parent);
				String name = path.getFileName().toString().toLowerCase(Locale.ROOT);
				if (expected == null && name.startsWith("ti83pse")) {
					expected = TiCalculatorModel.TI83PSE;
				}
				else if (expected == null && name.startsWith("ti84se")) {
					expected = TiCalculatorModel.TI84PSE;
				}
				else if (expected == null && name.startsWith("ti84p")) {
					expected = TiCalculatorModel.TI84P;
				}
				if (expected == null) {
					continue;
				}
				try (FileByteProvider provider =
					new FileByteProvider(path.toFile(), null, AccessMode.READ)) {
					assertEquals(path.toString(), expected, TiCalculatorModel.detect(provider));
				}
				tested++;
			}
		}
		assertTrue("No recognized ROM corpus images", tested > 0);
	}
}
