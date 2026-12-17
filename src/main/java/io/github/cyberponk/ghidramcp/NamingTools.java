package io.github.cyberponk.ghidramcp;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressIterator;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.SourceType;

/** Name proposals for unnamed functions from the strings they use. */
final class NamingTools {

    /** "name: text", "name(): text", "name - text" at the start of a log line. */
    private static final Pattern PREFIX =
        Pattern.compile("^\\s*([A-Za-z_][A-Za-z0-9_]{3,63})\\s*(?:\\(\\))?\\s*(?::|-|->)\\s");
    /** "[tag] text", "<tag> text": a module, not a function name. */
    private static final Pattern TAG = Pattern.compile("^\\s*[\\[<]([A-Za-z_][A-Za-z0-9_]{1,31})[\\]>]\\s*\\S.{2,}");
    private static final Pattern IDENTIFIER = Pattern.compile("[A-Za-z_][A-Za-z0-9_]{3,63}");
    private static final Pattern SOURCE_FILE = Pattern.compile("([A-Za-z0-9_\\-]+\\.(?:c|cc|cpp|cxx|h))\\b");
    private static final Set<String> NOT_NAMES = Set.of("error", "warning", "warn", "info", "debug",
        "fatal", "usage", "note", "failed", "fail", "success", "ok", "assert", "assertion", "panic",
        "notice", "trace", "verbose", "true", "false", "null", "none", "unknown", "default");

    private final McpEnvironment env;

    NamingTools(McpEnvironment env) {
        this.env = env;
    }

    void register(McpServer mcp) {
        mcp.tool("suggest_names_from_strings",
                "Name proposals for unnamed (FUN_*) functions from the strings they use: \"name: msg\" "
                    + "log prefixes and identifier strings passed as __func__ give a name (=>); "
                    + "\"[tag]\" prefixes give a module hint (~>); source file names are shown. "
                    + "Functions without a proposal list their first strings for you to judge. "
                    + "Nothing is renamed: apply the ones you accept with batch_rename_functions.")
            .optBoolean("only_suggestions", false, "Leave out functions without a proposal")
            .optBoolean("include_named", false, "Also look at functions that already have a name")
            .optInteger("strings_per_function", 3, "Strings shown per function")
            .optInteger("offset", 0, "Pagination offset")
            .optInteger("limit", 100, "Maximum number of functions")
            .program()
            .handler(a -> {
                Program p = McpSupport.program(env, a.str("program"));
                return McpSupport.onSwing(() -> suggest(p, a.bool("only_suggestions"),
                    a.bool("include_named"), Math.max(1, a.integer("strings_per_function")),
                    a.integer("offset"), a.integer("limit")));
            });
    }

    // ------------------------------------------------------------------

    private static final class Row {
        Function f;
        List<String> strings = new ArrayList<>();
        String name;
        String evidence;
        boolean module;
        String file;
    }

    private static String suggest(Program p, boolean onlySuggestions, boolean includeNamed, int perFunction,
            int offset, int limit) {
        List<Row> rows = new ArrayList<>();
        Map<String, Integer> users = new HashMap<>(); // string -> functions using it
        int unnamed = 0;
        for (Function f : p.getFunctionManager().getFunctions(true)) {
            if (f.isThunk() || f.isExternal()) continue;
            boolean isDefault = f.getSymbol().getSource() == SourceType.DEFAULT;
            if (isDefault) unnamed++;
            if (!isDefault && !includeNamed) continue;
            Row r = new Row();
            r.f = f;
            r.strings.addAll(strings(p, f));
            if (r.strings.isEmpty()) continue;
            for (String s : r.strings) users.merge(s, 1, Integer::sum);
            rows.add(r);
        }
        Set<String> taken = new LinkedHashSet<>();
        for (Function f : p.getFunctionManager().getFunctions(true)) {
            if (f.getSymbol().getSource() != SourceType.DEFAULT) taken.add(f.getName());
        }
        Map<String, Integer> proposed = new HashMap<>();
        for (Row r : rows) {
            propose(r, users);
            if (r.name != null && !r.module) proposed.merge(r.name, 1, Integer::sum);
        }
        List<String> lines = new ArrayList<>();
        int strong = 0, modules = 0;
        for (int pass = 0; pass < 3; pass++) {
            for (Row r : rows) {
                boolean isStrong = r.name != null && !r.module;
                boolean isModule = r.name != null && r.module;
                if ((pass == 0) != isStrong || (pass == 1) != isModule) continue;
                if (pass == 2 && onlySuggestions) continue;
                StringBuilder sb = new StringBuilder(r.f.getName());
                if (r.f.getSymbol().getSource() != SourceType.DEFAULT) sb.append(" @ ").append(r.f.getEntryPoint());
                if (isStrong) {
                    strong++;
                    sb.append(" => ").append(r.name);
                    if (taken.contains(r.name) && !r.f.getName().equals(r.name)) sb.append(" (name in use)");
                    else if (proposed.getOrDefault(r.name, 0) > 1) {
                        sb.append(" (also proposed for ").append(proposed.get(r.name) - 1).append(" more)");
                    }
                    sb.append("  ").append(quote(r.evidence));
                }
                else if (isModule) {
                    modules++;
                    sb.append(" ~> ").append(r.name).append("_*  ").append(quote(r.evidence));
                }
                else {
                    for (int i = 0; i < Math.min(perFunction, r.strings.size()); i++) {
                        sb.append("  ").append(quote(r.strings.get(i)));
                    }
                    if (r.strings.size() > perFunction) sb.append(" +").append(r.strings.size() - perFunction);
                }
                if (r.file != null) sb.append("  [").append(r.file).append(']');
                lines.add(sb.toString());
            }
        }
        String head = rows.size() + " functions use strings (" + unnamed + " unnamed in the program): "
            + strong + " name proposals (=>), " + modules + " module hints (~>). Apply with "
            + "batch_rename_functions.";
        return head + "\n" + McpSupport.page(lines, offset, limit);
    }

    /** Strings the function's code and literal pools refer to, directly or through one pointer. */
    static List<String> strings(Program p, Function f) {
        Set<String> out = new LinkedHashSet<>();
        AddressIterator it = p.getReferenceManager().getReferenceSourceIterator(f.getBody(), true);
        while (it.hasNext() && out.size() < 40) {
            Address from = it.next();
            for (Reference ref : p.getReferenceManager().getReferencesFrom(from)) {
                if (ref.getReferenceType().isFlow()) continue;
                String s = stringAt(p, ref.getToAddress(), 1);
                if (s != null) out.add(s);
            }
        }
        return new ArrayList<>(out);
    }

    private static String stringAt(Program p, Address a, int follow) {
        Data d = p.getListing().getDataAt(a);
        if (d == null || !d.isDefined()) return rawString(p, a);
        if (d.hasStringValue()) {
            Object v = d.getValue();
            String s = v == null ? null : v.toString();
            return s == null || s.isBlank() ? null : s;
        }
        if (follow > 0 && d.isPointer() && d.getValue() instanceof Address) {
            return stringAt(p, (Address) d.getValue(), follow - 1);
        }
        return null;
    }

    /**
     * A short C string Ghidra did not define (its string analyzer wants 5+ characters, so "id",
     * "op", "name" stay undefined bytes): 2..128 printable ASCII characters, NUL-terminated, in
     * initialized non-executable memory with nothing else defined there.
     */
    private static String rawString(Program p, Address a) {
        ghidra.program.model.mem.MemoryBlock block = p.getMemory().getBlock(a);
        if (block == null || !block.isInitialized() || block.isExecute()) return null;
        if (p.getListing().getInstructionContaining(a) != null) return null;
        StringBuilder sb = new StringBuilder();
        try {
            Address cur = a;
            for (int i = 0; i < 129; i++) {
                byte b = p.getMemory().getByte(cur);
                if (b == 0) break;
                if (b < 0x20 || b > 0x7e) return null;
                if (i > 0 && p.getListing().getDefinedDataAt(cur) != null) return null;
                sb.append((char) b);
                cur = cur.next();
                if (cur == null) return null;
            }
        }
        catch (ghidra.program.model.mem.MemoryAccessException e) {
            return null;
        }
        return sb.length() >= 2 && sb.length() <= 128 && !sb.toString().isBlank() ? sb.toString() : null;
    }

    private static void propose(Row r, Map<String, Integer> users) {
        Map<String, String> names = new LinkedHashMap<>(); // name -> evidence
        String module = null, moduleEvidence = null;
        for (String s : r.strings) {
            Matcher m = SOURCE_FILE.matcher(s);
            if (r.file == null && m.find()) r.file = m.group(1);
            // an identifier on its own, used by few functions: __func__ passed to a logger
            if (IDENTIFIER.matcher(s).matches() && looksLikeFunctionName(s) && users.getOrDefault(s, 0) <= 2) {
                names.putIfAbsent(s, s);
                continue;
            }
            m = PREFIX.matcher(s);
            if (m.find() && looksLikeFunctionName(m.group(1))) {
                names.putIfAbsent(m.group(1), s);
                continue;
            }
            m = TAG.matcher(s);
            if (module == null && m.find() && !NOT_NAMES.contains(m.group(1).toLowerCase())) {
                module = m.group(1);
                moduleEvidence = s;
            }
        }
        if (!names.isEmpty() && names.size() <= 2) {
            Map.Entry<String, String> first = names.entrySet().iterator().next();
            r.name = first.getKey();
            r.evidence = first.getValue();
        }
        else if (module != null) {
            r.name = module;
            r.evidence = moduleEvidence;
            r.module = true;
        }
    }

    /** snake_case or camelCase, not a common log word. */
    private static boolean looksLikeFunctionName(String s) {
        if (NOT_NAMES.contains(s.toLowerCase())) return false;
        boolean snake = s.indexOf('_') > 0 && s.indexOf('_') < s.length() - 1;
        boolean camel = s.matches(".*[a-z][A-Z].*");
        return snake || camel;
    }

    private static String quote(String s) {
        String t = s.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", "\\n").replace("\r", "\\r")
            .replace("\t", "\\t");
        return "\"" + (t.length() > 60 ? t.substring(0, 57) + "..." : t) + "\"";
    }
}
