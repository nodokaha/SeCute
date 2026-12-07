// ExportBundle.java — Ghidra headless post-script for the
// secute-rev engine image.
//
// Exports the analysis bundle the harness verifies AI output
// against (docs/plan-binary-analysis.md): for every function its
// address, name, size, decompiled C, call targets, referenced
// strings and imports, plus the binary's global strings and
// imports. The bundle is a contract, not a report: everything in
// it is deterministic engine output, and the harness treats it as
// the ground truth for citation checks.
//
// Script args: <output path> [target sha256]
// The sha256 is computed by the entrypoint (the script does not
// hash the input file itself).

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressIterator;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceManager;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;
import ghidra.program.util.DefinedDataIterator;

import java.io.FileWriter;
import java.io.PrintWriter;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

public class ExportBundle extends GhidraScript {

    private static String esc(String s) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"': sb.append("\\\""); break;
                case '\\': sb.append("\\\\"); break;
                case '\n': sb.append("\\n"); break;
                case '\r': sb.append("\\r"); break;
                case '\t': sb.append("\\t"); break;
                default:
                    if (c < 0x20) {
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
            }
        }
        return sb.toString();
    }

    private static String hex(Address a) {
        return "0x" + Long.toHexString(a.getOffset());
    }

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 1) {
            println("ExportBundle: missing output path argument");
            return;
        }
        String outPath = args[0];
        String sha = args.length > 1 ? args[1] : "";

        // ---- global strings: address -> value --------------------
        Map<Long, String> stringsByAddr = new TreeMap<>();
        for (Data d : DefinedDataIterator.definedStrings(currentProgram)) {
            Object v = d.getValue();
            if (v != null) {
                stringsByAddr.put(d.getAddress().getOffset(), v.toString());
            }
        }

        // ---- imports: external symbols ---------------------------
        List<String[]> imports = new ArrayList<>(); // {name, address}
        Set<String> importNames = new TreeSet<>();
        SymbolIterator ext = currentProgram.getSymbolTable().getExternalSymbols();
        while (ext.hasNext()) {
            Symbol s = ext.next();
            imports.add(new String[] { s.getName(), hex(s.getAddress()) });
            importNames.add(s.getName());
        }
        imports.sort(Comparator.comparing(a -> a[0]));

        // ---- entry point ------------------------------------------
        String entry = null;
        AddressIterator entries =
            currentProgram.getSymbolTable().getExternalEntryPointIterator();
        if (entries.hasNext()) {
            entry = hex(entries.next());
        }

        // ---- functions ----------------------------------------------
        ReferenceManager refs = currentProgram.getReferenceManager();
        DecompInterface decomp = new DecompInterface();
        decomp.setOptions(new DecompileOptions());
        boolean decompOk = decomp.openProgram(currentProgram);
        if (!decompOk) {
            println("ExportBundle: decompiler failed to open the program");
        }

        List<Function> functions = new ArrayList<>();
        FunctionIterator fit = currentProgram.getFunctionManager().getFunctions(true);
        while (fit.hasNext()) {
            Function f = fit.next();
            // External-space "functions" are the imports themselves;
            // they are already listed above.
            if (f.getEntryPoint().getAddressSpace().isExternalSpace()) {
                continue;
            }
            functions.add(f);
        }
        functions.sort(Comparator.comparingLong(f -> f.getEntryPoint().getOffset()));

        StringBuilder fnJson = new StringBuilder();
        for (int i = 0; i < functions.size(); i++) {
            Function f = functions.get(i);
            if (i > 0) {
                fnJson.append(",\n");
            }

            // Calls: resolved callees (name + entry address).
            Map<String, String> calls = new LinkedHashMap<>(); // name -> address
            if (decompOk) {
                try {
                    Set<Function> called = f.getCalledFunctions(monitor);
                    List<Function> sorted = new ArrayList<>(called);
                    sorted.sort(Comparator.comparingLong(g -> g.getEntryPoint().getOffset()));
                    for (Function g : sorted) {
                        calls.put(g.getName(), hex(g.getEntryPoint()));
                    }
                } catch (Exception e) {
                    println("ExportBundle: getCalledFunctions failed for " + f.getName());
                }
            }

            // Referenced strings: walk the body's instruction
            // references and keep the ones landing on string data.
            Map<Long, String> fnStrings = new TreeMap<>();
            InstructionIterator iit =
                currentProgram.getListing().getInstructions(f.getBody(), true);
            while (iit.hasNext()) {
                Instruction ins = iit.next();
                for (Reference r : ins.getReferencesFrom()) {
                    String v = stringsByAddr.get(r.getToAddress().getOffset());
                    if (v != null) {
                        fnStrings.put(r.getToAddress().getOffset(), v);
                    }
                }
            }

            // Imports used by this function: call targets that are
            // external symbols.
            Set<String> fnImports = new TreeSet<>();
            for (String name : calls.keySet()) {
                if (importNames.contains(name)) {
                    fnImports.add(name);
                }
            }

            String decompiled = "";
            if (decompOk) {
                try {
                    DecompileResults res = decomp.decompileFunction(f, 30, monitor);
                    if (res != null && res.getDecompiledFunction() != null) {
                        decompiled = res.getDecompiledFunction().getC();
                    }
                } catch (Exception e) {
                    println("ExportBundle: decompile failed for " + f.getName());
                }
            }

            fnJson.append("    {\n");
            fnJson.append("      \"address\": \"").append(hex(f.getEntryPoint())).append("\",\n");
            fnJson.append("      \"name\": \"").append(esc(f.getName())).append("\",\n");
            fnJson.append("      \"size\": ").append(f.getBody().getNumAddresses()).append(",\n");
            fnJson.append("      \"decompile\": \"").append(esc(decompiled)).append("\",\n");
            fnJson.append("      \"calls\": [");
            int ci = 0;
            for (Map.Entry<String, String> c : calls.entrySet()) {
                if (ci++ > 0) fnJson.append(", ");
                fnJson.append("{\"name\": \"").append(esc(c.getKey()))
                      .append("\", \"address\": \"").append(c.getValue()).append("\"}");
            }
            fnJson.append("],\n");
            fnJson.append("      \"strings\": [");
            int si = 0;
            for (Map.Entry<Long, String> s : fnStrings.entrySet()) {
                if (si++ > 0) fnJson.append(", ");
                fnJson.append("{\"address\": \"0x").append(Long.toHexString(s.getKey()))
                      .append("\", \"value\": \"").append(esc(s.getValue())).append("\"}");
            }
            fnJson.append("],\n");
            fnJson.append("      \"imports\": [");
            int ii = 0;
            for (String name : fnImports) {
                if (ii++ > 0) fnJson.append(", ");
                fnJson.append("\"").append(esc(name)).append("\"");
            }
            fnJson.append("]\n");
            fnJson.append("    }");
        }
        if (decompOk) {
            decomp.dispose();
        }

        // ---- assemble ------------------------------------------------
        StringBuilder out = new StringBuilder();
        out.append("{\n");
        out.append("  \"kind\": \"secute-analysis-bundle\",\n");
        out.append("  \"schema_version\": 1,\n");
        out.append("  \"engine\": {\"name\": \"ghidra\", \"version\": \"")
           .append(esc(getGhidraVersion())).append("\"},\n");
        out.append("  \"binary\": {\"name\": \"")
           .append(esc(currentProgram.getName())).append("\"");
        if (!sha.isEmpty()) {
            out.append(", \"sha256\": \"").append(esc(sha)).append("\"");
        }
        out.append(", \"format\": \"").append(esc(currentProgram.getExecutableFormat()))
           .append("\", \"arch\": \"")
           .append(esc(currentProgram.getLanguageID().toString())).append("\"},\n");
        if (entry != null) {
            out.append("  \"entry\": \"").append(entry).append("\",\n");
        }
        out.append("  \"functions\": [\n").append(fnJson).append("\n  ],\n");
        out.append("  \"strings\": [");
        int gi = 0;
        for (Map.Entry<Long, String> s : stringsByAddr.entrySet()) {
            if (gi++ > 0) out.append(", ");
            out.append("{\"address\": \"0x").append(Long.toHexString(s.getKey()))
               .append("\", \"value\": \"").append(esc(s.getValue())).append("\"}");
        }
        out.append("],\n");
        out.append("  \"imports\": [");
        for (int i = 0; i < imports.size(); i++) {
            if (i > 0) out.append(", ");
            out.append("{\"name\": \"").append(esc(imports.get(i)[0]))
               .append("\", \"address\": \"").append(imports.get(i)[1]).append("\"}");
        }
        out.append("]\n");
        out.append("}\n");

        try (PrintWriter w = new PrintWriter(new FileWriter(outPath))) {
            w.print(out);
        }
        println("ExportBundle: wrote " + outPath + " (" + functions.size() + " functions)");
    }

    private String getGhidraVersion() {
        try {
            return ghidra.framework.Application.getApplicationVersion();
        } catch (Exception e) {
            return "";
        }
    }
}
