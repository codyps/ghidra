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

import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.app.util.importer.ProgramLoader;
import ghidra.app.util.opinion.LoadResults;
import ghidra.program.model.listing.*;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.symbol.Reference;
import ghidra.test.AbstractGhidraHeadedIntegrationTest;
import ghidra.util.task.TaskMonitor;

/** Opt-in end-to-end validation against locally supplied, non-distributable ROM images. */
public class TiCalculatorFullRomAnalysisTest extends AbstractGhidraHeadedIntegrationTest {
	@Test
	public void completelyAnalyzesConfiguredRomCorpus() throws Exception {
		String configured = System.getenv("TI_Z80_FULL_ANALYSIS");
		Assume.assumeNotNull(configured);
		Path root = Path.of(configured);
		List<Path> roms;
		try (var paths = Files.walk(root)) {
			roms = paths.filter(path -> path.getFileName().toString().endsWith(".bin"))
				.sorted()
				.toList();
		}
		assertFalse("No ROM images found in " + root, roms.isEmpty());

		long instructions = 0;
		long functions = 0;
		long errors = 0;
		long bankWrites = 0;
		long bankedAccesses = 0;
		long overlayInstructions = 0;
		long overlayFlowReferences = 0;
		long dynamicBankWrites = 0;
		long restoredBankWrites = 0;
		List<String> dynamicExamples = new ArrayList<>();
		for (Path rom : roms) {
			try (LoadResults<Program> results = ProgramLoader.builder()
					.source(rom.toFile())
					.loaders(TiCalculatorLoader.class)
					.load()) {
				Program program = results.getPrimaryDomainObject(this);
				try {
					int transaction = program.startTransaction("full TI ROM analysis");
					try {
						AutoAnalysisManager manager = AutoAnalysisManager.getAnalysisManager(program);
						assertNotNull(manager.getAnalyzer("TI Calculator Bank Switches"));
						manager.reAnalyzeAll(null);
						manager.startAnalysis(TaskMonitor.DUMMY, false);
					}
					finally {
						program.endTransaction(transaction, true);
					}

					long imageInstructions = program.getListing().getNumInstructions();
					long imageFunctions = program.getFunctionManager().getFunctionCount();
					assertTrue(rom + " produced no instructions", imageInstructions > 0);
					assertTrue(rom + " produced no functions", imageFunctions > 0);
					instructions += imageInstructions;
					functions += imageFunctions;
					errors += program.getBookmarkManager().getBookmarkCount(BookmarkType.ERROR);

					InstructionIterator iterator = program.getListing().getInstructions(true);
					while (iterator.hasNext()) {
						Instruction instruction = iterator.next();
						assertFalse(rom + " has UNIMPLEMENTED p-code at " +
							instruction.getMinAddress(), Arrays.stream(instruction.getPcode())
								.anyMatch(op -> op.getOpcode() == PcodeOp.UNIMPLEMENTED));
						String comment = instruction.getComment(CommentType.EOL);
						if (comment != null && comment.startsWith("TI bank port ")) {
							bankWrites++;
							if (comment.contains(" = dynamic") || comment.contains(" = runtime byte")) {
								dynamicBankWrites++;
								if (dynamicExamples.size() < 100) {
									dynamicExamples.add("%s:%s %s %s".formatted(
										rom.getFileName(), instruction.getMinAddress(),
										instruction, comment));
								}
							}
							if (comment.contains("restores ")) {
								restoredBankWrites++;
							}
						}
						if (comment != null && comment.startsWith("TI banked ")) {
							bankedAccesses++;
						}
						if (instruction.getMinAddress().getAddressSpace().isOverlaySpace()) {
							overlayInstructions++;
						}
						for (Reference reference : instruction.getReferencesFrom()) {
							if (reference.getReferenceType().isFlow() &&
								reference.getToAddress().getAddressSpace().isOverlaySpace()) {
								overlayFlowReferences++;
							}
						}
					}
				}
				finally {
					program.release(this);
				}
			}
		}

		assertTrue("No bank writes were recognized", bankWrites > 0);
		assertTrue("No bank-qualified accesses were created", bankedAccesses > 0);
		assertTrue("No overlay code was reached", overlayInstructions > 0);
		assertTrue("No overlay control-flow references were created", overlayFlowReferences > 0);
		System.out.printf(Locale.ROOT,
			"TI full ROM analysis: images=%d instructions=%d functions=%d errors=%d " +
				"bankWrites=%d dynamicBankWrites=%d restoredBankWrites=%d bankedAccesses=%d " +
				"overlayInstructions=%d overlayFlowReferences=%d%n",
			roms.size(), instructions, functions, errors, bankWrites, dynamicBankWrites,
			restoredBankWrites, bankedAccesses, overlayInstructions, overlayFlowReferences);
		for (String example : dynamicExamples) {
			System.out.println("TI dynamic bank write: " + example);
		}
	}
}
