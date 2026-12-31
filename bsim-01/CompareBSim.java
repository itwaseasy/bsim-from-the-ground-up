// Scores functions across two DumpBSimFeatures dumps, e.g. a baseline and a flipped one, with
// BSim's own vector code and weights.
//
//   analyzeHeadless <project_dir> <project_name> -readOnly \
//       -scriptPath <dir> -postScript CompareBSim.java a.tsv b.tsv <function> ...
//
// Needs no program, so no -import or -process. With -readOnly, a project that doesn't exist yet
// is created as a temporary one and deleted afterwards.
//
// Output, one line per function:
//   features feature count in a.tsv / b.tsv. BSim counts at most 64 repeats of a hash.
//   shared   features in common; a repeated hash counts min(repeats in a, repeats in b) times.
//   sim      cosine similarity, 0..1.
//   sig      significance: dot product, minus penalties for features that differ, plus a constant.
//            Unlike sim it grows with function size, so it separates a 300-feature match from
//            a 3-feature one. BSim queries have a threshold for each.
//   selfsig  each function's sig against itself, i.e. the sig of an exact match.
//@category BSim
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

import generic.lsh.vector.LSHVectorFactory;
import generic.lsh.vector.VectorCompare;
import ghidra.app.script.GhidraScript;
import ghidra.features.bsim.query.FunctionDatabase;

public class CompareBSim extends GhidraScript {

    /** Must match DumpBSimFeatures.TEMPLATE: weights are tuned for one feature set. */
    private static final String TEMPLATE = "medium_nosize";

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 3) {
            throw new IllegalArgumentException("usage: CompareBSim.java <a.tsv> <b.tsv> <function> ...");
        }

        // Same setup as BSim's ingest (BulkSignatures).
        var config = FunctionDatabase.loadConfigurationTemplate(TEMPLATE);
        var factory = FunctionDatabase.generateLSHVectorFactory();
        factory.set(config.weightfactory, config.idflookup, config.info.settings);

        var a = load(args[0]);
        var b = load(args[1]);
        for (String name : Arrays.copyOfRange(args, 2, args.length)) {
            var inA = a.getOrDefault(name, List.of());
            var inB = b.getOrDefault(name, List.of());
            if (inA.size() != 1 || inB.size() != 1) {  // missing, or ambiguous, e.g. static functions
                printerr("%s: need exactly one row in each dump, found %d/%d"
                        .formatted(name, inA.size(), inB.size()));
                continue;
            }
            compare(factory, name, inA.getFirst(), inB.getFirst());
        }
    }

    private void compare(LSHVectorFactory factory, String name, int[] featuresA, int[] featuresB) {
        if (featuresA.length == 0 && featuresB.length == 0) {
            printf("%-24s no features on either side%n", name);  // sig would be NaN
            return;
        }

        var a = factory.buildVector(featuresA);
        var b = factory.buildVector(featuresB);
        var cmp = new VectorCompare();
        double sim = a.compare(b, cmp);  // also fills cmp

        printf("%-24s features=%3d/%3d shared=%3d  sim=%.3f sig=%6.2f  selfsig=%6.2f/%6.2f%n",
                name, cmp.acount, cmp.bcount, cmp.intersectcount, sim,
                factory.calculateSignificance(cmp), factory.getSelfSignificance(a),
                factory.getSelfSignificance(b));
    }

    /** Features by function name, one array per row with that name. */
    private static Map<String, List<int[]>> load(String file) throws IOException {
        try (var lines = Files.lines(Path.of(file))) {
            return lines
                    .map(line -> line.split("\t", -1))  // -1 keeps an empty features column
                    .collect(Collectors.groupingBy(cols -> cols[1],
                            Collectors.mapping(cols -> parse(cols[3]), Collectors.toList())));
        }
    }

    /** Keeps file order: buildVector needs the unsigned sort DumpBSimFeatures writes. */
    private static int[] parse(String hex) {
        return hex.isEmpty() ? new int[0]
                : Arrays.stream(hex.split(",")).mapToInt(h -> Integer.parseUnsignedInt(h, 16)).toArray();
    }
}
