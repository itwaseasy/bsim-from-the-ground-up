// Prints the decompiler's C for the named functions.
//
//   -postScript PrintC.java <function> ...
//
// For reading only: BSim computes features after the "normalize" action, which skips type
// recovery, so this C (from the "decompile" action) isn't exactly what it hashes.
//@category BSim
import java.util.ArrayList;
import java.util.List;
import java.util.stream.Collectors;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;

public class PrintC extends GhidraScript {

    private static final int TIMEOUT_SECONDS = 60;

    @Override
    protected void run() throws Exception {
        String[] wanted = getScriptArgs();
        if (wanted.length == 0) {
            throw new IllegalArgumentException("usage: PrintC.java <function> ...");
        }

        // Not getGlobalFunctions(name): it skips namespaced functions and thunks with default names.
        List<Function> functions = new ArrayList<>();
        currentProgram.getFunctionManager().getFunctions(true).forEach(functions::add);
        var byName = functions.stream().collect(Collectors.groupingBy(Function::getName));

        var options = new DecompileOptions();
        options.grabFromProgram(currentProgram);

        var decompiler = new DecompInterface();
        try {
            decompiler.setOptions(options);
            if (!decompiler.openProgram(currentProgram)) {
                throw new IllegalStateException("decompiler failed to start: " + decompiler.getLastMessage());
            }

            for (String name : wanted) {
                var matches = byName.getOrDefault(name, List.of());
                if (matches.isEmpty()) {
                    printerr("no such function: " + name);
                }
                for (Function f : matches) {
                    monitor.checkCancelled();
                    printC(decompiler, f);
                }
            }
        }
        finally {
            decompiler.dispose();
        }
    }

    private void printC(DecompInterface decompiler, Function f) {
        var results = decompiler.decompileFunction(f, TIMEOUT_SECONDS, monitor);
        var decompiled = results.getDecompiledFunction();
        if (decompiled == null) {  // error or timeout
            printerr("failed: " + f.getName() + " " + results.getErrorMessage());
            return;
        }
        println(decompiled.getC());
    }
}
