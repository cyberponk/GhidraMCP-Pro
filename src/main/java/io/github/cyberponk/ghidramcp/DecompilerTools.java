package io.github.cyberponk.ghidramcp;

import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;
import java.util.regex.Pattern;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;

import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.PcodeOpAST;

/** Decompilation and function disassembly with paging, timeouts and caching. */
final class DecompilerTools {

    private final McpEnvironment env;
    private final DecompilerService decompiler;

    DecompilerTools(McpEnvironment env, DecompilerService decompiler) {
        this.env = env;
        this.decompiler = decompiler;
    }

    private static final String DECOMPILE_NOTES =
        " Results are cached per function until the program changes. Use start_line/end_line or "
            + "max_lines for long functions (lines are numbered then). "
            + "include_pcode=true appends the high P-code operations. compact=true drops blank lines, "
            + "the local variable declarations and routine decompiler warnings (fewer tokens; types: "
            + "list_function_variables). match returns only the lines matching a regex, numbered, with "
            + "context lines; line numbers refer to the (compact) text.";

    void register(McpServer mcp) {
        McpServer.ToolBuilder decompile = mcp.tool("decompile_function",
                "Decompile a function by name (qualified names like A::B::f accepted) or by an address "
                    + "at or inside it, and return the C code." + DECOMPILE_NOTES)
            .optString("name", "", "Function name")
            .optString("address", "", "Entry point or any address inside the function");
        decompileOptions(decompile).handler(a -> {
            Program p = McpSupport.program(env, a.str("program"));
            return decompile(McpSupport.function(p, a.str("name"), a.str("address")), a);
        });

        mcp.tool("disassemble_function",
                "Get assembly code (address: instruction; comment) for the function at or containing an "
                    + "address. Supports paging with offset/limit (limit 0 = all) and raw bytes.")
            .string("address", "Function entry or any address inside it")
            .optInteger("offset", 0, "Number of instructions to skip")
            .optInteger("limit", 0, "Maximum number of instructions (0 = all)")
            .optBoolean("show_bytes", false, "Include instruction bytes")
            .program()
            .handler(a -> {
                Program p = McpSupport.program(env, a.str("program"));
                Function f = McpSupport.function(p, null, a.str("address"));
                return disassemble(f, a.integer("offset"), a.integer("limit"), a.bool("show_bytes"));
            });

        JsonObject stringItem = new JsonObject();
        stringItem.addProperty("type", "string");
        mcp.tool("decompile_batch",
                "Decompile several functions in one call. Each target is a name or an address (0x...; "
                    + "an address inside a function is accepted). compact (default true), match/context and "
                    + "max_lines apply to each function as in decompile_function. With match, functions "
                    + "without a matching line take one line, so this also finds which functions do "
                    + "something. Stops before max_chars or time_budget_seconds and lists the rest.")
            .array("targets", stringItem, "Function names or addresses")
            .optBoolean("compact", true, "Drop blank lines, local declarations and routine warnings")
            .optString("match", "", "Only lines matching this regular expression")
            .optInteger("context", 1, "Lines of context around each match")
            .optInteger("max_lines", null, "Maximum lines per function")
            .optInteger("max_chars", 30000, "Stop adding functions beyond this many characters (0 = no limit)")
            .optInteger("timeout", 60, "Decompiler timeout per function in seconds")
            .optInteger("time_budget_seconds", 240, "Stop starting new decompiles after this many seconds")
            .program()
            .handler(this::decompileBatch);
    }

    private static McpServer.ToolBuilder decompileOptions(McpServer.ToolBuilder b) {
        return b.optInteger("timeout", 60, "Decompiler timeout in seconds")
            .optInteger("start_line", null, "First line to return (1-based)")
            .optInteger("end_line", null, "Last line to return (inclusive)")
            .optInteger("max_lines", null, "Maximum number of lines to return")
            .optBoolean("include_pcode", false, "Append high P-code operations")
            .optBoolean("compact", false, "Drop blank lines, local declarations and routine warnings")
            .optString("match", "", "Only lines matching this regular expression (numbered)")
            .optInteger("context", 1, "Lines of context around each match")
            .program();
    }

    private String decompile(Function f, McpServer.Args a) {
        DecompileResults r = decompiler.decompile(f, a.integer("timeout"));
        String c = r.getDecompiledFunction() == null ? "" : r.getDecompiledFunction().getC();
        String out = view(a.bool("compact") ? compact(c) : c, a.optInteger("start_line"),
            a.optInteger("end_line"), a.optInteger("max_lines"), McpSupport.regex(a.str("match")),
            a.integer("context"));
        if (a.bool("include_pcode")) {
            out = out + "\n--- P-code (" + f.getName() + ") ---\n" + pcode(r.getHighFunction());
        }
        return out;
    }

    private String decompileBatch(McpServer.Args a) {
        Program p = McpSupport.program(env, a.str("program"));
        List<String> targets = new ArrayList<>();
        for (JsonElement e : a.array("targets")) targets.add(e.isJsonPrimitive() ? e.getAsString() : e.toString());
        if (targets.isEmpty()) throw McpSupport.fail("targets is empty");
        if (targets.size() > 200) throw McpSupport.fail("At most 200 targets per call");
        boolean compact = a.bool("compact");
        Pattern match = McpSupport.regex(a.str("match"));
        int context = a.integer("context");
        Integer maxLines = a.optInteger("max_lines");
        int maxChars = a.integer("max_chars");
        int timeout = a.integer("timeout");
        long deadline = System.nanoTime() + Math.max(1, a.integer("time_budget_seconds")) * 1_000_000_000L;
        StringBuilder sb = new StringBuilder();
        List<String> skipped = new ArrayList<>();
        String reason = null;
        for (int i = 0; i < targets.size(); i++) {
            String t = targets.get(i);
            if (reason != null) {
                skipped.add(t);
                continue;
            }
            if (System.nanoTime() > deadline) {
                reason = "time budget";
                skipped.add(t);
                continue;
            }
            String block;
            try {
                Function f = McpSupport.functionTarget(p, t);
                String head = "// == " + McpSupport.fqn(f) + " @ " + f.getEntryPoint();
                DecompileResults r = decompiler.decompile(f, timeout);
                String c = r.getDecompiledFunction() == null ? "" : r.getDecompiledFunction().getC();
                String body = view(compact ? compact(c) : c, null, null, maxLines, match, context);
                block = match != null && body.startsWith(NO_MATCH) ? head + ": no match =="
                    : head + " ==\n" + body;
            }
            catch (McpServer.InvalidArgumentException e) {
                block = "// == " + t + ": " + e.getMessage() + " ==";
            }
            if (maxChars > 0 && sb.length() + block.length() > maxChars) {
                if (sb.length() == 0) {
                    block = block.substring(0, Math.max(0, maxChars)) + "\n// ... truncated at max_chars; "
                        + "use decompile_function with start_line or match";
                }
                else {
                    reason = "max_chars";
                    skipped.add(t);
                    continue;
                }
            }
            if (sb.length() > 0) sb.append('\n');
            sb.append(block);
        }
        if (!skipped.isEmpty()) {
            sb.append("\n// -- not decompiled (").append(reason).append("): ")
                .append(String.join(", ", skipped)).append(" --");
        }
        return sb.toString();
    }

    // ------------------------------------------------------------------
    // Output shaping
    // ------------------------------------------------------------------

    /** Decompiler warnings that matter for reading the code; other WARNING lines are dropped. */
    private static final Pattern KEEP_WARNING = Pattern.compile(
        "jumptable|[Bb]ad instruction|[Cc]ontrol flow|unimplemented|[Tt]runcating|[Ff]ailed");
    private static final String NO_MATCH = "-- no line matches ";
    private static final Pattern CALL = Pattern.compile("\\w\\(");
    private static final Pattern STATEMENT = Pattern.compile(
        "^(return|goto|break|continue|if|else|while|do|for|switch|case|default)\\b|\\+\\+|--");

    /**
     * Ghidra C without blank lines, without the local declarations block (the lines between the
     * opening brace and the first blank line, when they all look like declarations), without
     * routine WARNING comments, and with the function's opening brace on the signature line.
     */
    static String compact(String c) {
        String[] lines = c.split("\n");
        List<String> out = new ArrayList<>();
        for (int i = 0; i < lines.length; i++) {
            String line = lines[i];
            String t = line.trim();
            if (t.isEmpty()) continue;
            if (t.startsWith("/* WARNING:") && !KEEP_WARNING.matcher(t).find()) continue;
            if (line.equals("{")) {
                if (!out.isEmpty()) out.set(out.size() - 1, out.get(out.size() - 1) + " {");
                else out.add(line);
                int j = i + 1;
                while (j < lines.length && !lines[j].trim().isEmpty() && isDeclaration(lines[j])) j++;
                if (j > i + 1 && j < lines.length && lines[j].trim().isEmpty()) i = j;
                continue;
            }
            out.add(line);
        }
        return String.join("\n", out);
    }

    private static boolean isDeclaration(String line) {
        String t = line.trim();
        return t.endsWith(";") && !t.contains("=") && !CALL.matcher(t).find()
            && !STATEMENT.matcher(t).find();
    }

    /**
     * Selects lines: start/end/max (numbered, with a footer) and/or match (numbered matching lines
     * with context, gaps shown as "..."). Returns {@code text} unchanged when nothing is selected.
     */
    static String view(String text, Integer start, Integer end, Integer max, Pattern match, int context) {
        if (start == null && end == null && max == null && match == null) return text;
        String[] lines = text.split("\n", -1);
        int total = lines.length;
        if (total > 0 && lines[total - 1].isEmpty()) total--;
        int from = Math.max(1, start == null ? 1 : start);
        int to = Math.min(total, end == null ? total : end);
        if (from > total) {
            throw McpSupport.fail("start_line " + from + " is past the end (" + total + " lines)");
        }
        int width = String.valueOf(total).length();
        StringBuilder sb = new StringBuilder();
        if (match == null) {
            if (max != null && max > 0) to = Math.min(to, from + max - 1);
            for (int i = from; i <= to; i++) {
                sb.append(String.format("%" + width + "d: %s%n", i, lines[i - 1]));
            }
            sb.append("-- lines ").append(from).append('-').append(to).append(" of ").append(total);
            if (to < total) sb.append("; next start_line ").append(to + 1);
            sb.append(" --");
            return sb.toString();
        }
        boolean[] keep = new boolean[total + 2];
        int hits = 0;
        int ctx = Math.max(0, context);
        for (int i = from; i <= to; i++) {
            if (!match.matcher(lines[i - 1]).find()) continue;
            hits++;
            for (int k = Math.max(from, i - ctx); k <= Math.min(to, i + ctx); k++) keep[k] = true;
        }
        if (hits == 0) return NO_MATCH + "/" + match.pattern() + "/ (" + total + " lines) --";
        int emitted = 0;
        int last = 0;
        boolean truncated = false;
        for (int i = from; i <= to; i++) {
            if (!keep[i]) continue;
            if (max != null && max > 0 && emitted >= max) {
                truncated = true;
                break;
            }
            if (last != 0 && i > last + 1) sb.append("...\n");
            sb.append(String.format("%" + width + "d: %s%n", i, lines[i - 1]));
            emitted++;
            last = i;
        }
        sb.append("-- ").append(hits).append(hits == 1 ? " match" : " matches").append(", ")
            .append(total).append(" lines").append(truncated ? "; cut at max_lines" : "").append(" --");
        return sb.toString();
    }

    private static String pcode(HighFunction hf) {
        if (hf == null) return "(no high function)";
        StringBuilder sb = new StringBuilder();
        Iterator<PcodeOpAST> it = hf.getPcodeOps();
        while (it.hasNext()) {
            PcodeOpAST op = it.next();
            sb.append(op.getSeqnum().getTarget()).append(": ").append(op).append('\n');
        }
        return sb.toString().trim();
    }

    private String disassemble(Function f, int offset, int limit, boolean showBytes) {
        return McpSupport.onSwing(() -> {
            Program program = f.getProgram();
            Listing listing = program.getListing();
            AddressSetView body = f.getBody();
            List<String> lines = new ArrayList<>();
            InstructionIterator it = listing.getInstructions(body, true);
            while (it.hasNext()) {
                Instruction instr = it.next();
                String comment = listing.getComment(CommentType.EOL, instr.getAddress());
                StringBuilder line = new StringBuilder();
                line.append(instr.getAddress()).append(": ");
                if (showBytes) {
                    StringBuilder hex = new StringBuilder();
                    for (byte b : instr.getBytes()) hex.append(String.format("%02x", b & 0xff));
                    line.append(String.format("%-16s ", hex));
                }
                line.append(instr);
                if (comment != null) line.append(" ; ").append(comment);
                lines.add(line.toString());
            }
            if (offset == 0 && limit <= 0) return String.join("\n", lines);
            return McpSupport.page(lines, offset, limit);
        });
    }
}
