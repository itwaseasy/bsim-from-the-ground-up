// Dumps every function's BSim features as BSim ingest (GenSignatures) computes them, optionally
// after changing analysis facts. Diff a baseline dump against a flipped one to see which
// features a fact affects.
//
//   analyzeHeadless <project_dir> <project_name> -process <program> -noanalysis -readOnly \
//       -scriptPath <dir> -postScript DumpBSimFeatures.java out.tsv [flip ...]
//
// Keep -noanalysis: without it, -process re-runs auto-analysis on every call.
// Keep -readOnly: without it, flips are saved into the project and leak into later runs.
//
// Flips (one that changes nothing is an error):
//   rw=<block>, ro=<block>            Set / clear write permission. The decompiler folds loads
//                                     from read-only memory into constants, unless the address
//                                     has a write reference.
//   returns=<func>, noreturn=<func>   Clear / set "never returns". The decompiler drops code after
//                                     a call to a non-returning function.
//   noproto=<func>                    Forget parameters and return type, so the decompiler infers
//                                     them. Keeps the calling convention.
//   noflow=<func>                     Clear flow overrides inside <func>, e.g. a JMP marked as a
//                                     tail call.
//   cc=<func>:<convention>            Set the calling convention, e.g. cc=main:MSABI.
//
// Output, one TSV row per function: entry address, name, feature count, features as 8-digit
// hex, sorted unsigned (a hash can repeat). Functions with zero features are kept.
//@category BSim
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;
import java.util.stream.Collectors;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.script.GhidraScript;
import ghidra.features.bsim.query.FunctionDatabase;
import ghidra.program.model.data.DataType;
import ghidra.program.model.listing.FlowOverride;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Function.FunctionUpdateType;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.SourceType;

public class DumpBSimFeatures extends GhidraScript {

	/** From {@code Ghidra/Features/BSim/data}. Its settings value selects which features are hashed. */
	private static final String TEMPLATE = "medium_nosize";

	@Override
	protected void run() throws Exception {
		String[] args = getScriptArgs();
		if (args.length == 0) {
			throw new IllegalArgumentException("usage: DumpBSimFeatures.java <out.tsv> [flip ...]");
		}

		for (int i = 1; i < args.length; i++) {
			apply(args[i]);
		}

		// Decompiler setup and function filter below match GenSignatures.
		var options = new DecompileOptions();
		options.grabFromProgram(currentProgram);

		var decomp = new DecompInterface();
		try (var out = Files.newBufferedWriter(Path.of(args[0]))) {
			decomp.setOptions(options);
			decomp.toggleSyntaxTree(false);
			decomp.setSignatureSettings(FunctionDatabase.loadConfigurationTemplate(TEMPLATE).info.settings);

			if (!decomp.openProgram(currentProgram)) {
				throw new IllegalStateException("decompiler failed to start: " + decomp.getLastMessage());
			}

			for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
				monitor.checkCancelled();
				if (f.isThunk() || !hasBody(f)) {
					continue;
				}

				var r = decomp.generateSignatures(f, false, options.getDefaultTimeout(), monitor);
				if (r == null) {  // error or timeout
					printerr("failed: " + f.getName() + " " + decomp.getLastMessage());
					continue;
				}

				out.write("%s\t%s\t%d\t%s%n".formatted(
						f.getEntryPoint(), f.getName(), r.features.length, hex(r.features)));
			}
		}
		finally {
			decomp.dispose();
		}
	}

	private void apply(String flip) throws Exception {
		String[] kv = flip.split("=", 2);
		if (kv.length != 2) {
			throw new IllegalArgumentException("expected <kind>=<target>, got " + flip);
		}

		String target = kv[1];
		boolean changed = switch (kv[0]) {
			case "rw" -> setWrite(block(target), true);
			case "ro" -> setWrite(block(target), false);
			case "returns" -> setNoReturn(function(target), false);
			case "noreturn" -> setNoReturn(function(target), true);
			case "noproto" -> forgetPrototype(function(target));
			case "noflow" -> clearFlowOverrides(function(target));
			case "cc" -> setConvention(target);
			default -> throw new IllegalArgumentException("unknown flip " + flip);
		};
		if (!changed) {
			throw new IllegalArgumentException("flip changes nothing: " + flip);
		}
		println("flipped: " + flip);
	}

	private MemoryBlock block(String name) {
		return Objects.requireNonNull(currentProgram.getMemory().getBlock(name), "no memory block " + name);
	}

	/** Finds a global function, else an imported one such as libc's exit. */
	private Function function(String name) {
		List<Function> matches = getGlobalFunctions(name);
		if (matches.isEmpty()) {
			matches = new ArrayList<>();
			for (Function f : currentProgram.getFunctionManager().getExternalFunctions()) {
				if (f.getName().equals(name)) {
					matches.add(f);
				}
			}
		}

		return switch (matches.size()) {
			case 1 -> matches.getFirst();
			case 0 -> throw new IllegalArgumentException("no function " + name);
			default -> throw new IllegalArgumentException("ambiguous function " + name);
		};
	}

	private static boolean setWrite(MemoryBlock b, boolean write) {
		boolean changed = b.isWrite() != write;
		b.setWrite(write);
		return changed;
	}

	private static boolean setNoReturn(Function f, boolean noReturn) {
		boolean changed = f.hasNoReturn() != noReturn;
		f.setNoReturn(noReturn);
		return changed;
	}

	private boolean setConvention(String target) throws Exception {
		int colon = target.lastIndexOf(':');  // C++ names have colons too
		if (colon < 0) {
			throw new IllegalArgumentException("expected cc=<func>:<convention>, got cc=" + target);
		}

		Function f = function(target.substring(0, colon));
		String old = f.getCallingConventionName();
		f.setCallingConvention(target.substring(colon + 1));  // throws if there's no such convention
		return !old.equals(f.getCallingConventionName());
	}

	/** The DEFAULT signature source is what makes the decompiler infer the prototype. */
	private static boolean forgetPrototype(Function f) throws Exception {
		var oldSource = f.getSignatureSource();
		String oldPrototype = f.getPrototypeString(false, false);

		f.replaceParameters(List.of(), FunctionUpdateType.DYNAMIC_STORAGE_ALL_PARAMS, true, SourceType.DEFAULT);
		f.setReturnType(DataType.DEFAULT, SourceType.DEFAULT);
		f.setVarArgs(false);
		f.setSignatureSource(SourceType.DEFAULT);

		return oldSource != SourceType.DEFAULT || !oldPrototype.equals(f.getPrototypeString(false, false));
	}

	private boolean clearFlowOverrides(Function f) {
		boolean changed = false;
		for (Instruction i : currentProgram.getListing().getInstructions(f.getBody(), true)) {
			if (i.getFlowOverride() != FlowOverride.NONE) {
				i.setFlowOverride(FlowOverride.NONE);
				changed = true;
			}
		}
		return changed;
	}

	/** Copy of GenSignatures.hasBody: false for data and for stubs like {@code jmp [rax]}. */
	private boolean hasBody(Function f) {
		return currentProgram.getListing().getCodeUnitAt(f.getEntryPoint()) instanceof Instruction i
				&& i.getFlowType() != RefType.COMPUTED_JUMP;
	}

	/** Sorted unsigned: makes dumps diffable, and CompareBSim relies on it. */
	private static String hex(int[] features) {
		return Arrays.stream(features)
				.mapToLong(Integer::toUnsignedLong)
				.sorted()
				.mapToObj("%08x"::formatted)
				.collect(Collectors.joining(","));
	}
}
