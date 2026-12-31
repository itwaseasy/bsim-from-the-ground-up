// Prints program facts that affect decompilation: memory block permissions, and each function's
// noreturn flag, prototype, thunk target and flow overrides.
//
//   -postScript ShowProgramFacts.java [function ...]
//
// With no arguments, covers all functions. With names, only those, plus their disassembly.
//@category BSim
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.stream.Collectors;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.FlowOverride;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;

public class ShowProgramFacts extends GhidraScript {

    private static final HexFormat HEX = HexFormat.ofDelimiter(" ");

    @Override
    protected void run() throws Exception {
        for (MemoryBlock block : currentProgram.getMemory().getBlocks()) {
            showBlock(block);
        }

        var manager = currentProgram.getFunctionManager();
        List<Function> functions = new ArrayList<>();
        manager.getFunctions(true).forEach(functions::add);
        manager.getExternalFunctions().forEach(functions::add);

        String[] wanted = getScriptArgs();
        if (wanted.length == 0) {
            for (Function f : functions) {
                monitor.checkCancelled();
                showFunction(f, false);
            }
            return;
        }

        // Not SymbolTable.getSymbols(name): it skips thunks with default names.
        var byName = functions.stream().collect(Collectors.groupingBy(Function::getName));
        for (String name : wanted) {
            var matches = byName.getOrDefault(name, List.of());
            if (matches.isEmpty()) {
                printerr("no such function: " + name);
            }
            for (Function f : matches) {
                showFunction(f, true);
            }
        }
    }

    private void showBlock(MemoryBlock b) {
        printf("block %-20s %s-%s %s%s%s%s%s%n", b.getName(), b.getStart(), b.getEnd(),
                b.isRead() ? "r" : "-", b.isWrite() ? "w" : "-", b.isExecute() ? "x" : "-",
                b.isVolatile() ? " volatile" : "", b.isArtificial() ? " artificial" : "");
    }

    private void showFunction(Function f, boolean withListing) throws MemoryAccessException {
        printf("func  %-12s %s noreturn=%b sig=%s proto=%s%s%n", f.getName(), f.getEntryPoint(),
                f.hasNoReturn(), f.getSignatureSource(), f.getPrototypeString(false, true),
                f.isThunk() ? " thunk->" + f.getThunkedFunction(false).getName() : "");
        if (f.isExternal()) {
            return;
        }

        for (Instruction i : currentProgram.getListing().getInstructions(f.getBody(), true)) {
            if (withListing) {
                // getBytes() would truncate instructions with a length override.
                printf("      %s  %-24s %s%n", i.getAddress(), HEX.formatHex(i.getParsedBytes()), i);
            }
            if (i.getFlowOverride() != FlowOverride.NONE) {
                printf("      flow override at %s: %s %s%n", i.getAddress(), i, i.getFlowOverride());
            }
        }
    }
}
