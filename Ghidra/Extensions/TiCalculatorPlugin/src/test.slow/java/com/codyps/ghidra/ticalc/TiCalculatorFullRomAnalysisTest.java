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
	private static Map<String, String> accessReasons(com.google.gson.JsonObject accesses) {
		Map<String, String> result = new HashMap<>();
		accesses.entrySet().forEach(entry -> {
			Map<String, Integer> occurrences = new HashMap<>();
			for (var item : entry.getValue().getAsJsonArray()) {
				var access = item.getAsJsonObject();
				String identity = entry.getKey();
				for (String field : List.of("pcodeOpIndex", "kind", "role", "size")) {
					identity += "/" + access.get(field).getAsString();
				}
				int ordinal = occurrences.merge(identity, 1, Integer::sum);
				result.put(identity + "/" + ordinal, access.get("reason").getAsString());
			}
		});
		return result;
	}

	private static void assertRootedCoverageRetained(com.google.gson.JsonObject before,
			com.google.gson.JsonObject after) {
		Map<String, String> current = accessReasons(after);
		accessReasons(before).forEach((identity, reason) -> {
			if (!reason.equals("UNREACHED")) {
				assertTrue("Lost rooted access: " + identity, current.containsKey(identity));
				assertNotEquals("Lost rooted access: " + identity, "UNREACHED", current.get(identity));
			}
		});
	}

	@Test
	public void baselineCoverageUsesStableAccessIdentity() {
		String access = "{\"pcodeOpIndex\":0,\"kind\":\"READ\",\"role\":\"MEMORY\",\"size\":1,\"reason\":\"NONE\",\"operandIndex\":-1}";
		var before = com.google.gson.JsonParser.parseString("{\"ram:0000\":[" + access + "],\"ram:0001\":[" +
			access.replace("NONE", "UNREACHED") + "]}").getAsJsonObject();
		var after = com.google.gson.JsonParser.parseString("{\"ram:0000\":[" +
			access.replace("-1", "0") + "]}").getAsJsonObject();
		assertRootedCoverageRetained(before, after);
		assertThrows(AssertionError.class, () -> assertRootedCoverageRetained(before, new com.google.gson.JsonObject()));
		after.getAsJsonArray("ram:0000").get(0).getAsJsonObject().addProperty("reason", "UNREACHED");
		assertThrows(AssertionError.class, () -> assertRootedCoverageRetained(before, after));
	}

	private static int eligibleAccessCount(Program program, Instruction instruction) {
		var space = program.getAddressFactory().getDefaultAddressSpace();
		int count = 0;
		for (PcodeOp op : instruction.getPcode()) {
			int code = op.getOpcode();
			if (code == PcodeOp.LOAD || code == PcodeOp.STORE) {
				if (op.getInput(0).isConstant() && op.getInput(0).getOffset() == space.getSpaceID()) {
					count++;
				}
				continue;
			}
			if (code == PcodeOp.BRANCH || code == PcodeOp.CBRANCH || code == PcodeOp.BRANCHIND ||
				code == PcodeOp.CALL || code == PcodeOp.CALLIND || code == PcodeOp.RETURN) {
				continue;
			}
			for (var input : op.getInputs()) {
				if (input.isAddress() && input.getAddress().getAddressSpace().equals(space)) {
					count++;
				}
			}
			var output = op.getOutput();
			if (output != null && output.isAddress() && output.getAddress().getAddressSpace().equals(space)) {
				count++;
			}
		}
		return count;
	}

	@Test
	public void completelyAnalyzesConfiguredRomCorpus() throws Exception {
		String configured = System.getenv("TI_Z80_FULL_ANALYSIS");
		Assume.assumeNotNull(configured);
		Path root = Path.of(configured);
		boolean auditInstructions = !"0".equals(System.getenv("TI_Z80_AUDIT_INSTRUCTIONS"));
		com.google.gson.JsonObject knownErrors;
		try (var stream = getClass().getResourceAsStream("/ti-rom-known-errors.json")) {
			assertNotNull("Missing reviewed disassembly-error baseline", stream);
			knownErrors = com.google.gson.JsonParser.parseReader(new java.io.InputStreamReader(
				stream, java.nio.charset.StandardCharsets.UTF_8)).getAsJsonObject();
		}
		List<Path> roms;
		try (var paths = Files.walk(root)) {
			roms = paths.filter(Files::isRegularFile)
				.filter(path -> path.getFileName().toString().toLowerCase(Locale.ROOT).endsWith(".bin"))
				.sorted()
				.toList();
		}
		assertFalse("No ROM images found in " + root, roms.isEmpty());
		int shardIndex = 0;
		int shardCount = 1;
		String shard = System.getenv("TI_Z80_FULL_ANALYSIS_SHARD");
		if (shard != null && !shard.isBlank()) {
			String[] parts = shard.split("/", -1);
			assertEquals("TI_Z80_FULL_ANALYSIS_SHARD must be INDEX/COUNT", 2, parts.length);
			shardIndex = Integer.parseInt(parts[0]);
			shardCount = Integer.parseInt(parts[1]);
			assertTrue("Shard count must be positive", shardCount > 0);
			assertTrue("Shard index must be in [0, count)",
				shardIndex >= 0 && shardIndex < shardCount);
			List<Path> allRoms = roms;
			int selectedIndex = shardIndex;
			int selectedCount = shardCount;
			roms = java.util.stream.IntStream.range(0, allRoms.size())
				.filter(index -> index % selectedCount == selectedIndex)
				.mapToObj(allRoms::get)
				.toList();
			assertFalse("Shard " + shard + " selected no ROM images", roms.isEmpty());
			System.out.printf("TI full ROM analysis shard: %d/%d (%d images)%n",
				shardIndex, shardCount, roms.size());
		}

		long instructions = 0;
		long functions = 0;
		long errors = 0;
		long bankWrites = 0;
		long bankedAccesses = 0;
		long overlayInstructions = 0;
		long overlayFlowReferences = 0;
		long dynamicBankWrites = 0;
		long restoredBankWrites = 0;
		long structuredAccessInstructions = 0;
		long structuredAccesses = 0;
		long uniqueAccesses = 0;
		long ambiguousAccesses = 0;
		long relationalAccesses = 0;
		long unknownAccesses = 0;
		long unknownAddressAccesses = 0;
		long unknownImplicitAddressAccesses = 0;
		long unknownOperandAddressAccesses = 0;
		long unknownMappingAccesses = 0;
		long unknownMemoryAccesses = 0;
		long unknownStackAccesses = 0;
		long indirectAccesses = 0;
		long resolvedIndirectAccesses = 0;
		long crossBoundaryAccesses = 0;
		boolean expectsBanking = false;
		BankUncertaintyStats bankUncertainty = new BankUncertaintyStats();
		List<String> dynamicExamples = new ArrayList<>();
		List<String> unknownAddressExamples = new ArrayList<>();
		List<String> errorExamples = new ArrayList<>();
		Map<String, Long> unknownOperandKinds = new TreeMap<>();
		Map<String, Long> unknownImplicitKinds = new TreeMap<>();
		Map<TiBankedMemoryAccessInfo.Reason, Long> unresolvedReasons =
			new EnumMap<>(TiBankedMemoryAccessInfo.Reason.class);
		Map<String, Map<TiBankedMemoryAccessInfo.Reason, Long>> unresolvedByModel =
			new TreeMap<>();
		Map<TiBankedMemoryAccessInfo.Role, Map<TiBankedMemoryAccessInfo.Reason, Long>>
			unresolvedByRole = new EnumMap<>(TiBankedMemoryAccessInfo.Role.class);
		for (Path rom : roms) {
			System.out.println("TI full ROM analysis image: " + rom);
			try (LoadResults<Program> results = ProgramLoader.builder()
					.source(rom.toFile())
					.language("z80:LE:16:default")
					.loaders(TiCalculatorLoader.class)
					.load()) {
				Program program = results.getPrimaryDomainObject(this);
				try {
					String modelName = program.getOptions(Program.PROGRAM_INFO)
							.getString(TiCalculatorLoader.MODEL_PROPERTY, "");
					TiCalculatorModel calculatorModel = TiCalculatorModel.parse(modelName);
					long imageStarted = System.nanoTime();
					Map<String, Object> accessReport = new TreeMap<>();
					Map<String, Object> instructionReport = new TreeMap<>();
					Map<String, Object> auditReport = new TreeMap<>();
					Map<String, Long> auditCounts = new TreeMap<>();
					List<String> imageErrors = new ArrayList<>();
					long eligibleAccesses = 0;
					long uncoveredAccesses = 0;
					expectsBanking |= calculatorModel.switchableWindows().length > 0;
					Set<Integer> switchableWindows = Arrays.stream(calculatorModel.switchableWindows())
						.boxed().collect(java.util.stream.Collectors.toSet());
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
					Iterator<Bookmark> errorIterator = program.getBookmarkManager()
							.getBookmarksIterator(BookmarkType.ERROR);
					while (errorIterator.hasNext()) {
						Bookmark bookmark = errorIterator.next();
						imageErrors.add("%s [%s] %s".formatted(bookmark.getAddress(),
							bookmark.getCategory(), bookmark.getComment()));
						if (errorExamples.size() < 100) {
							errorExamples.add("%s:%s [%s] %s".formatted(rom.getFileName(),
								bookmark.getAddress(), bookmark.getCategory(), bookmark.getComment()));
						}
					}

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
						Optional<TiBankedMemoryAccessInfo> accessInfo =
							TiBankedMemoryAnalysis.getAccessInfo(program,
								instruction.getMinAddress());
						int eligible = eligibleAccessCount(program, instruction);
						eligibleAccesses += eligible;
						List<TiBankedMemoryAccessInfo.Access> recorded = accessInfo
							.map(TiBankedMemoryAccessInfo::accesses).orElse(List.of());
						if (auditInstructions) {
							Map<String, Object> detail = new TreeMap<>();
							detail.put("text", instruction.toString());
							detail.put("bytes", java.util.HexFormat.of().formatHex(instruction.getBytes()));
							detail.put("flowType", instruction.getFlowType().toString());
							detail.put("flows", Arrays.stream(instruction.getFlows()).map(Object::toString).toList());
							detail.put("fallThrough", Objects.toString(instruction.getFallThrough(), ""));
							Function function = program.getFunctionManager().getFunctionContaining(instruction.getMinAddress());
							detail.put("function", function == null ? "" : function.getEntryPoint().toString());
							detail.put("comment", Objects.toString(instruction.getComment(CommentType.EOL), ""));
							accessInfo.ifPresent(info -> detail.put("mapper", info.mapperState()));
							instructionReport.put(instruction.getMinAddress().toString(), detail);
						}
						assertEquals("Missing access metadata at " + instruction.getMinAddress(),
							eligible, recorded.size());
						uncoveredAccesses += recorded.stream().filter(access ->
							access.reason() == TiBankedMemoryAccessInfo.Reason.UNREACHED).count();
						if (eligible > 0) {
							accessReport.put(instruction.getMinAddress().toString(), recorded);
							var audits = recorded.stream().map(TiBankedMemoryAccessInfo.Access::audit).toList();
							auditReport.put(instruction.getMinAddress().toString(), audits);
							for (var audit : audits) {
								auditCounts.merge(audit.coverage() + "/pointer/" + audit.pointer(), 1L, Long::sum);
								auditCounts.merge(audit.coverage() + "/mapper/" + audit.mapper(), 1L, Long::sum);
							}
						}
						if (accessInfo.isPresent()) {
							structuredAccessInstructions++;
							for (TiBankedMemoryAccessInfo.Access access :
									accessInfo.orElseThrow().accesses()) {
								bankUncertainty.record(rom.getFileName() + ":" +
									instruction.getMinAddress(), modelName, switchableWindows,
									accessInfo.orElseThrow().mapperState(), access);
								structuredAccesses++;
								assertTrue("invalid access size at " + instruction.getMinAddress(),
									access.size() > 0);
								assertTrue("invalid p-code index at " + instruction.getMinAddress(),
									access.pcodeOpIndex() >= 0 &&
										access.pcodeOpIndex() < instruction.getPcode().length);
								switch (access.resolution()) {
									case UNIQUE -> uniqueAccesses++;
									case AMBIGUOUS -> ambiguousAccesses++;
									case RELATIONAL -> {
										relationalAccesses++;
										assertFalse("relational access lacks an expression at " +
											instruction.getMinAddress(), access.expressions().isEmpty());
									}
					case UNKNOWN -> {
						unknownAccesses++;
						unresolvedReasons.merge(access.reason(), 1L, Long::sum);
						unresolvedByModel.computeIfAbsent(modelName,
							ignored -> new EnumMap<>(TiBankedMemoryAccessInfo.Reason.class))
							.merge(access.reason(), 1L, Long::sum);
						unresolvedByRole.computeIfAbsent(access.role(),
							ignored -> new EnumMap<>(TiBankedMemoryAccessInfo.Reason.class))
							.merge(access.reason(), 1L, Long::sum);
										if (access.role() == TiBankedMemoryAccessInfo.Role.MEMORY) {
											unknownMemoryAccesses++;
										}
										else {
											unknownStackAccesses++;
										}
										if (access.logicalAddresses().isEmpty()) {
											unknownAddressAccesses++;
							if (access.operandIndex() == Reference.MNEMONIC) {
								unknownImplicitAddressAccesses++;
								unknownImplicitKinds.merge(instruction.getMnemonicString(), 1L,
									Long::sum);
							}
							else {
								unknownOperandAddressAccesses++;
								unknownOperandKinds.merge(pointerKind(instruction), 1L, Long::sum);
											}
											if (access.operandIndex() != Reference.MNEMONIC &&
												unknownAddressExamples.size() < 100) {
												unknownAddressExamples.add("%s:%s %s access=%s".formatted(
													rom.getFileName(), instruction.getMinAddress(),
													instruction, access));
											}
										}
										else {
											unknownMappingAccesses++;
										}
									}
								}
								if (access.indirect()) {
									indirectAccesses++;
									if (access.resolution() == TiBankedMemoryAccessInfo.Resolution.UNIQUE ||
										access.resolution() == TiBankedMemoryAccessInfo.Resolution.AMBIGUOUS) {
										resolvedIndirectAccesses++;
									}
								}
								Set<Integer> windows = new HashSet<>();
								for (TiBankedMemoryAccessInfo.ByteDestination destination :
										access.destinations()) {
									assertNotNull("unparseable destination at " +
										instruction.getMinAddress(), destination.address(program));
									assertTrue(destination.byteOffset() >= 0 &&
										destination.byteOffset() < access.size());
									windows.add(destination.logicalAddress() /
										TiCalculatorModel.PAGE_SIZE);
								}
								if (windows.size() > 1) {
									crossBoundaryAccesses++;
								}
							}
						}
						for (Reference reference : instruction.getReferencesFrom()) {
							if (reference.getReferenceType().isFlow() &&
								reference.getToAddress().getAddressSpace().isOverlaySpace()) {
								overlayFlowReferences++;
							}
						}
					}
					Map<String, Object> report = new TreeMap<>();
					String hash = program.getOptions(Program.PROGRAM_INFO).getString("TI ROM input SHA-256", "");
					report.put("sha256", hash);
					report.put("model", modelName);
					report.put("instructions", imageInstructions);
					report.put("functions", imageFunctions);
					report.put("eligibleAccesses", eligibleAccesses);
					report.put("uncoveredAccesses", uncoveredAccesses);
					report.put("errors", program.getBookmarkManager().getBookmarkCount(BookmarkType.ERROR));
					report.put("errorDetails", imageErrors);
					report.put("elapsedMillis", (System.nanoTime() - imageStarted) / 1_000_000);
					report.put("accesses", accessReport);
					report.put("auditSchemaVersion", 1);
					report.put("audit", auditReport);
					report.put("auditCounts", auditCounts);
					Map<String, String> flowFrontiers = new TreeMap<>();
					var frontierMap = program.getUsrPropertyManager().getStringPropertyMap(
						TiBankedMemoryAnalysis.FLOW_FRONTIERS);
					if (frontierMap != null) {
						var frontierAddresses = frontierMap.getPropertyIterator();
						while (frontierAddresses.hasNext()) {
							var address = frontierAddresses.next();
							flowFrontiers.put(address.toString(), frontierMap.getString(address));
						}
					}
					report.put("flowFrontiers", flowFrontiers);
					report.put("refinementRounds", program.getOptions(Program.PROGRAM_INFO)
						.getInt("TI Analysis Refinement Rounds", 0));
					report.put("refinementProfile", com.google.gson.JsonParser.parseString(
						program.getOptions(Program.PROGRAM_INFO)
							.getString(TiBankSwitchAnalyzer.REFINEMENT_PROFILE, "[]")));
					report.put("executionDiagnostics", program.getOptions(Program.PROGRAM_INFO)
						.getString("TI Abstract Execution Diagnostics", ""));
					report.put("backwardRecoveryBudgetExhaustions", program.getOptions(Program.PROGRAM_INFO)
						.getLong("TI Backward Recovery Budget Exhaustions", 0));
					report.put("mapperSummaryBudgetExhaustions", program.getOptions(Program.PROGRAM_INFO)
						.getLong("TI Mapper Summary Budget Exhaustions", 0));
					assertFalse("Unexpected p-code execution fallback in " + rom + ": " +
						report.get("executionDiagnostics"), report.get("executionDiagnostics")
						.toString().contains("pcodeFallback/"));
					if (auditInstructions) {
						report.put("instructionsDetail", instructionReport);
					}
					Path reports = Path.of(System.getenv().getOrDefault("TI_Z80_ANALYSIS_REPORT_DIR",
						"build/ti-rom-analysis"));
					Files.createDirectories(reports);
					Files.writeString(reports.resolve(hash + ".json"),
						new com.google.gson.GsonBuilder().setPrettyPrinting().create().toJson(report));
					if (hash.equals("13c609db30c4029f68cd3eb0315a491a493e2ca25a37e930291c3af449531f3c")) {
						assertTrue("TI-83 Plus boot RAM transfer was not recovered",
							flowFrontiers.getOrDefault("WIN2_ROM_1F::80fa", "").contains("SUMMARIZED_COPIED_BOOT"));
						var bootAccess = TiBankedMemoryAnalysis.getAccessInfo(program,
							program.getAddressFactory().getAddress("WIN1_ROM_1F::410e")).orElseThrow();
						assertNotEquals(TiBankedMemoryAccessInfo.Reason.UNREACHED,
							bootAccess.accesses().get(0).reason());
					}
					if (Set.of("11ae76b83e3bd96e297993224eee5cdaf17fed2dfc9bb6a06fd96e1a67f541f7",
						"863639f7e35e7d85d9d05e4fb3fd7814524cfc28071fc6458f740a6c4e93ad99",
						"bcc9b2e07c2263c868029e9a244bd5595d0f6406eaaba268edb49404d7aee9d9").contains(hash)) {
						assertFalse("Masked high-page port stopped boot traversal", flowFrontiers.entrySet().stream()
							.anyMatch(e -> e.getKey().endsWith("::800a") &&
								e.getValue().contains("UNKNOWN_FALLTHROUGH_MAPPING")));
					}
					Set<String> allowedErrors = new HashSet<>();
					if (knownErrors.has(hash)) {
						knownErrors.getAsJsonArray(hash).forEach(item -> allowedErrors.add(item.getAsString()));
					}
					for (String error : imageErrors) {
						assertTrue("New disassembly error in " + rom + ": " + error, allowedErrors.contains(error));
					}
					String baseline = System.getenv("TI_Z80_ANALYSIS_BASELINE_DIR");
					if (baseline != null) {
						var previous = com.google.gson.JsonParser.parseString(
							Files.readString(Path.of(baseline, hash + ".json"))).getAsJsonObject();
						assertEquals("Wrong baseline model", modelName, previous.get("model").getAsString());
						assertTrue("New analysis errors", program.getBookmarkManager()
							.getBookmarkCount(BookmarkType.ERROR) <= previous.get("errors").getAsLong());
						assertRootedCoverageRetained(previous.getAsJsonObject("accesses"),
							new com.google.gson.Gson().toJsonTree(accessReport).getAsJsonObject());
					}
				}
				finally {
					program.release(this);
				}
			}
		}

		System.out.printf(Locale.ROOT,
			"TI full ROM analysis: images=%d instructions=%d functions=%d errors=%d " +
				"bankWrites=%d dynamicBankWrites=%d restoredBankWrites=%d bankedAccesses=%d " +
				"overlayInstructions=%d overlayFlowReferences=%d structuredInstructions=%d " +
			"structuredAccesses=%d unique=%d ambiguous=%d relational=%d unknown=%d " +
				"unknownAddress=%d unknownImplicit=%d unknownOperand=%d unknownMapping=%d " +
				"unknownMemory=%d unknownStack=%d " +
				"indirect=%d " +
				"resolvedIndirect=%d crossBoundary=%d%n",
			roms.size(), instructions, functions, errors, bankWrites, dynamicBankWrites,
			restoredBankWrites, bankedAccesses, overlayInstructions, overlayFlowReferences,
			structuredAccessInstructions, structuredAccesses, uniqueAccesses, ambiguousAccesses,
			relationalAccesses, unknownAccesses, unknownAddressAccesses, unknownImplicitAddressAccesses,
			unknownOperandAddressAccesses, unknownMappingAccesses, unknownMemoryAccesses,
			unknownStackAccesses, indirectAccesses,
			resolvedIndirectAccesses, crossBoundaryAccesses);
		for (String example : dynamicExamples) {
			System.out.println("TI dynamic bank write: " + example);
		}
		for (String example : unknownAddressExamples) {
			System.out.println("TI unknown memory address: " + example);
		}
		System.out.println("TI unknown operand kinds: " + unknownOperandKinds);
		System.out.println("TI unknown implicit kinds: " + unknownImplicitKinds);
		System.out.println("TI unresolved reasons: " + unresolvedReasons);
		System.out.println("TI unresolved by model: " + unresolvedByModel);
		System.out.println("TI unresolved by role: " + unresolvedByRole);
		bankUncertainty.print();
		for (String example : errorExamples) {
			System.out.println("TI analysis error: " + example);
		}
		// A single historical image can legitimately expose mapper writes without reaching a
		// switched overlay from its reset/vector roots. The aggregate corpus is expected to cover
		// the complete banked-code path.
		if (expectsBanking && roms.size() > 1 && shardCount == 1) {
			assertTrue("No bank writes were recognized", bankWrites > 0);
			assertTrue("No bank-qualified accesses were created", bankedAccesses > 0);
			assertTrue("No overlay code was reached", overlayInstructions > 0);
			assertTrue("No overlay control-flow references were created", overlayFlowReferences > 0);
		}
		assertTrue("No structured p-code memory accesses were recorded", structuredAccesses > 0);
		assertTrue("No indirect p-code memory accesses were recorded", indirectAccesses > 0);
		assertTrue("No indirect p-code memory accesses were resolved", resolvedIndirectAccesses > 0);
	}

	private static String pointerKind(Instruction instruction) {
		String text = instruction.toString().toUpperCase(Locale.ROOT);
		for (String register : List.of("IY", "IX", "HL", "DE", "BC", "SP")) {
			if (text.contains("(" + register)) {
				return register;
			}
		}
		return "OTHER";
	}

	private static final class BankUncertaintyStats {
		private long uncertainAccesses;
		private long uncertainInstructions;
		private long symbolicAccesses;
		private long symbolFreeMultiAccesses;
		private long hiddenByAccessReason;
		private final Set<String> instructions = new HashSet<>();
		private final Map<String, Long> classes = new TreeMap<>();
		private final Map<String, Long> models = new TreeMap<>();
		private final Map<String, Long> windows = new TreeMap<>();
		private final Map<String, Long> provenances = new TreeMap<>();
		private final Map<String, Long> signatures = new TreeMap<>();

		void record(String instructionKey, String model, Set<Integer> switchable,
				Map<Integer, Set<String>> mapperState, TiBankedMemoryAccessInfo.Access access) {
			Set<Integer> touched = new TreeSet<>();
			for (int start : access.logicalAddresses()) {
				for (int offset = 0; offset < access.size(); offset++) {
					int window = ((start + offset) & 0xffff) / TiCalculatorModel.PAGE_SIZE;
					if (switchable.contains(window)) {
						touched.add(window);
					}
				}
			}
			if (touched.isEmpty()) {
				return;
			}
			Set<String> accessClasses = new TreeSet<>();
			List<String> stateParts = new ArrayList<>();
			boolean hasSymbol = false;
			boolean hasMultiConcrete = false;
			for (int window : touched) {
				Set<String> values = new TreeSet<>(mapperState.getOrDefault(window, Set.of()));
				List<String> symbols = values.stream().filter(value -> value.startsWith("$"))
					.toList();
				long concrete = values.stream().filter(value -> !value.startsWith("$")).count();
				for (String symbol : symbols) {
					hasSymbol = true;
					String classification = symbol.startsWith("$dynamic{") ? "$dynamic" : symbol;
					accessClasses.add(classification);
					merge(windows, "win" + window + " " + classification);
					if (symbol.startsWith("$dynamic{")) {
						merge(provenances, symbol);
					}
				}
				if (concrete > 1) {
					hasMultiConcrete = true;
					accessClasses.add("$multi-concrete");
					merge(windows, "win" + window + " $multi-concrete");
				}
				if (!symbols.isEmpty() && concrete > 0) {
					accessClasses.add("$mixed-symbol-concrete");
					merge(windows, "win" + window + " $mixed-symbol-concrete");
				}
				stateParts.add("w" + window + "=" + values);
			}
			if (accessClasses.isEmpty()) {
				return;
			}
			uncertainAccesses++;
			if (instructions.add(instructionKey)) {
				uncertainInstructions++;
			}
			if (hasSymbol) {
				symbolicAccesses++;
			}
			else if (hasMultiConcrete) {
				symbolFreeMultiAccesses++;
			}
			if (access.reason() != TiBankedMemoryAccessInfo.Reason.SYMBOLIC_MAPPER &&
				access.reason() != TiBankedMemoryAccessInfo.Reason.MULTIPLE_MAPPINGS) {
				hiddenByAccessReason++;
			}
			for (String classification : accessClasses) {
				merge(classes, classification);
				merge(models, model + " " + classification);
			}
			merge(signatures, String.join(";", stateParts));
		}

		void print() {
			System.out.printf(Locale.ROOT,
				"TI bank uncertainty: accesses=%d instructions=%d symbolic=%d " +
					"symbolFreeMulti=%d hiddenByAccessReason=%d%n",
				uncertainAccesses, uncertainInstructions, symbolicAccesses,
				symbolFreeMultiAccesses, hiddenByAccessReason);
			printMap("classes", classes);
			printMap("models", models);
			printMap("windows", windows);
			printMap("provenances", provenances);
			printMap("signatures", signatures);
		}

		private static void merge(Map<String, Long> values, String key) {
			values.merge(key, 1L, Long::sum);
		}

		private static void printMap(String name, Map<String, Long> values) {
			String text = values.entrySet().stream()
				.sorted(Map.Entry.<String, Long>comparingByValue().reversed()
					.thenComparing(Map.Entry.comparingByKey()))
				.map(entry -> entry.getKey() + "=" + entry.getValue())
				.collect(java.util.stream.Collectors.joining(", ", "{", "}"));
			System.out.println("TI bank uncertainty " + name + ": " + text);
		}
	}
}
