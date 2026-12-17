package io.github.cyberponk.ghidramcp;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.Deque;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.LinkedList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.Program;

/**
 * find_sink_paths: which functions can reach notable library functions (memcpy, sprintf, system,
 * ...), as a triage aid when auditing a binary. Pure static call-graph reachability over the
 * callers/callees already in the program; nothing is decompiled or changed, and no attacker model
 * is implied: a path means the sink is callable along it, not that external input flows there.
 */
final class SinkTools {

    /** Default sinks: classic memory-safety and command-execution functions worth a look. */
    private static final String[] DEFAULT_SINKS = {
        "memcpy", "memmove", "memset", "bcopy",
        "strcpy", "strncpy", "strcat", "strncat", "stpcpy",
        "sprintf", "vsprintf", "snprintf", "vsnprintf",
        "gets", "scanf", "sscanf", "fscanf", "vscanf",
        "strcpy_s", "strcat_s", "sprintf_s",
        "system", "popen", "execl", "execlp", "execle", "execv", "execvp", "execvpe",
    };

    private static final int MAX_SITES = 6; // call sites listed per caller before "+N"

    private static final Comparator<Function> BY_NAME = Comparator.comparing((Function f) -> f.getName());

    private final McpEnvironment env;

    SinkTools(McpEnvironment env) {
        this.env = env;
    }

    void register(McpServer mcp) {
        mcp.tool("find_sink_paths",
                "Call paths that reach notable library functions (memcpy, sprintf, strcpy, system, ... "
                    + "by default), to decide which functions to audit first. With no 'from', lists the "
                    + "sinks present in the program and, under each, the functions that call it with "
                    + "their call sites. With 'from', instead reports the shortest call path from each "
                    + "named source function to any reachable sink (source -> ... -> sink @ entry), so "
                    + "you can see whether an input handler reaches a risky call and by what route. "
                    + "Static call-graph reachability only, not data flow: a path means the sink is "
                    + "callable, not that attacker-controlled data reaches it. A sink and its thunks "
                    + "(PLT stubs, the EXTERNAL entry) are listed once; _FORTIFY_SOURCE variants "
                    + "(__strcpy_chk, __sprintf_chk, ...) match their base name. Nothing is changed.")
            .optString("sinks", "", "Comma-separated sink names (exact base name, case-insensitive, a "
                + "leading underscore and a _chk suffix are ignored; a trailing * is a prefix match). "
                + "Empty = the built-in default set.")
            .optString("from", "", "Comma-separated source functions (name or 0x address) for path "
                + "mode; empty lists the callers of each sink")
            .optInteger("max_depth", 8, "Longest call path to search in path mode")
            .optInteger("max_nodes", 20000, "Call-graph functions to visit before giving up")
            .optInteger("offset", 0, "Pagination offset")
            .optInteger("limit", 100, "Maximum number of lines")
            .program()
            .handler(a -> {
                Program p = McpSupport.program(env, a.str("program"));
                return McpSupport.onSwing(() -> run(p, a.str("sinks"), a.str("from"),
                    Math.max(1, a.integer("max_depth")), Math.max(1, a.integer("max_nodes")),
                    a.integer("offset"), a.integer("limit")));
            });
    }

    // ------------------------------------------------------------------

    private static String run(Program p, String sinkSpec, String fromSpec, int maxDepth, int maxNodes,
            int offset, int limit) {
        List<String> patterns = parsePatterns(sinkSpec);
        Map<Function, Function> sinks = resolveSinks(p, patterns);
        if (sinks.isEmpty()) {
            return "No sink functions present. Looked for: " + String.join(", ", sampleNames(patterns))
                + ". Pass sinks=name1,name2 (trailing * allowed) to change the set.";
        }
        Set<String> nameSet = new java.util.TreeSet<>();
        for (Function s : sinks.values()) nameSet.add(s.getName());
        List<String> names = new ArrayList<>(nameSet);
        String present = names.size() + " sinks present (" + String.join(", ", names) + ")";

        if (fromSpec != null && !fromSpec.isBlank()) {
            return paths(p, sinks, present, fromSpec, maxDepth, maxNodes, offset, limit);
        }
        return census(p, sinks, present, offset, limit);
    }

    /**
     * No 'from': every sink with the functions that call it and where. A sink and its thunks are one
     * entry (keyed by the thunked function); calls between the thunks themselves are not callers.
     */
    private static String census(Program p, Map<Function, Function> sinks, String present, int offset,
            int limit) {
        Map<Function, List<Function>> groups = new java.util.LinkedHashMap<>();
        for (Map.Entry<Function, Function> e : sinks.entrySet()) {
            groups.computeIfAbsent(e.getValue(), k -> new ArrayList<>()).add(e.getKey());
        }
        List<Function> ordered = new ArrayList<>(groups.keySet());
        Map<Function, Map<Function, List<Address>>> callers = new HashMap<>();
        Set<Function> callerSet = new LinkedHashSet<>();
        int sites = 0;
        for (Function s : ordered) {
            Map<Function, List<Address>> m = new HashMap<>();
            for (Function member : groups.get(s)) {
                for (Map.Entry<Function, List<Address>> e : CodeAnalysisTools.callerSites(member).entrySet()) {
                    if (sinks.get(e.getKey()) == s) continue; // a thunk of this same sink
                    List<Address> at = m.computeIfAbsent(e.getKey(), k -> new ArrayList<>());
                    for (Address x : e.getValue()) if (!at.contains(x)) at.add(x);
                }
            }
            callers.put(s, m);
            callerSet.addAll(m.keySet());
            for (List<Address> l : m.values()) sites += l.size();
        }
        final Map<Function, Map<Function, List<Address>>> cref = callers;
        ordered.sort(Comparator
            .comparingInt((Function s) -> -cref.get(s).size())
            .thenComparing(BY_NAME));

        List<String> lines = new ArrayList<>();
        for (Function s : ordered) {
            Map<Function, List<Address>> m = callers.get(s);
            lines.add(McpSupport.fqn(s) + " @ " + s.getEntryPoint() + tag(s) + thunks(s, groups.get(s))
                + (m.isEmpty() ? "  -- no callers in the program" : ""));
            List<Function> cs = new ArrayList<>(m.keySet());
            cs.sort(BY_NAME.thenComparing((Function f) -> f.getEntryPoint()));
            for (Function c : cs) {
                lines.add("  " + McpSupport.fqn(c) + " @ " + c.getEntryPoint()
                    + "  (calls at " + joinSites(m.get(c)) + ")");
            }
        }
        String head = "find_sink_paths: " + present + ". " + sites + " call site(s) from "
            + callerSet.size() + " function(s). Audit the callers; pass from=<entry> for full paths.";
        return head + "\n" + McpSupport.page(lines, offset, limit);
    }

    /** 'from' given: shortest call path from each source to each reachable sink. */
    private static String paths(Program p, Map<Function, Function> sinks, String present, String fromSpec,
            int maxDepth, int maxNodes, int offset, int limit) {
        List<Function> sources = new ArrayList<>();
        for (String tok : fromSpec.split(",")) {
            String t = tok.trim();
            if (t.isEmpty()) continue;
            Function f = (t.startsWith("0x") || t.startsWith("0X"))
                ? McpSupport.function(p, "", t) : McpSupport.function(p, t, "");
            if (!sources.contains(f)) sources.add(f);
        }
        if (sources.isEmpty()) throw McpSupport.fail("from is empty; name at least one source function");

        Map<Function, List<Function>> calleeCache = new HashMap<>();
        List<String> lines = new ArrayList<>();
        for (Function src : sources) {
            lines.addAll(pathsFrom(src, sinks, maxDepth, maxNodes, calleeCache));
        }
        String head = "find_sink_paths: " + present + "; shortest paths from " + sources.size()
            + " source(s), depth <= " + maxDepth + ". A path is call reachability, not data flow.";
        return head + "\n" + McpSupport.page(lines, offset, limit);
    }

    private static List<String> pathsFrom(Function src, Map<Function, Function> sinks, int maxDepth,
            int maxNodes,
            Map<Function, List<Function>> calleeCache) {
        List<String> out = new ArrayList<>();
        String srcLabel = McpSupport.fqn(src) + " @ " + src.getEntryPoint();
        if (sinks.containsKey(src)) {
            out.add(srcLabel + " is itself a sink");
            return out;
        }
        Map<Function, Function> parent = new HashMap<>();
        Map<Function, Integer> depth = new HashMap<>();
        Deque<Function> q = new ArrayDeque<>();
        depth.put(src, 0);
        q.add(src);
        int visited = 0;
        boolean truncated = false;
        while (!q.isEmpty()) {
            if (visited >= maxNodes) {
                truncated = true;
                break;
            }
            Function cur = q.poll();
            visited++;
            int d = depth.get(cur);
            if (d >= maxDepth || sinks.containsKey(cur)) continue; // do not expand past a sink
            for (Function callee : callees(cur, calleeCache)) {
                if (depth.containsKey(callee)) continue;
                depth.put(callee, d + 1);
                parent.put(callee, cur);
                q.add(callee);
            }
        }
        // One hit per sink: the thunk or the sink itself, whichever the search reached first.
        Map<Function, Function> nearest = new HashMap<>();
        for (Map.Entry<Function, Function> e : sinks.entrySet()) {
            Function s = e.getKey();
            if (!depth.containsKey(s)) continue;
            Function prev = nearest.get(e.getValue());
            if (prev == null || depth.get(s) < depth.get(prev)) nearest.put(e.getValue(), s);
        }
        List<Function> hits = new ArrayList<>(nearest.values());
        hits.sort(Comparator.comparingInt((Function s) -> depth.get(s)).thenComparing(BY_NAME));
        if (hits.isEmpty()) {
            out.add(srcLabel + " -> no sink reachable within depth " + maxDepth
                + (truncated ? " (stopped at " + maxNodes + " functions)" : ""));
            return out;
        }
        out.add(srcLabel + " -> " + hits.size() + " sink(s)"
            + (truncated ? " (search stopped at " + maxNodes + " functions)" : "") + ":");
        for (Function s : hits) {
            LinkedList<Function> path = new LinkedList<>();
            for (Function c = s; c != null; c = parent.get(c)) {
                path.addFirst(c);
                if (c.equals(src)) break;
            }
            List<String> steps = new ArrayList<>();
            for (Function f : path) steps.add(f.getName());
            Function real = sinks.get(s);
            if (real != s && !real.getName().equals(s.getName())) steps.add(real.getName());
            out.add("  " + String.join(" -> ", steps) + " @ " + s.getEntryPoint());
        }
        return out;
    }

    private static List<Function> callees(Function f, Map<Function, List<Function>> cache) {
        List<Function> c = cache.get(f);
        if (c == null) {
            c = new ArrayList<>(CodeAnalysisTools.calleeSites(f).keySet());
            cache.put(f, c);
        }
        return c;
    }

    // ------------------------------------------------------------------

    private static List<String> parsePatterns(String spec) {
        List<String> patterns = new ArrayList<>();
        if (spec != null && !spec.isBlank()) {
            for (String t : spec.split(",")) {
                String s = t.trim().toLowerCase(Locale.ROOT);
                if (!s.isEmpty()) patterns.add(s);
            }
        }
        if (patterns.isEmpty()) {
            for (String s : DEFAULT_SINKS) patterns.add(s);
        }
        return patterns;
    }

    /**
     * Functions whose name (own, or the thunked one's) matches a pattern, externals included, each
     * mapped to the function it finally stands for (a thunk to its thunked function).
     */
    private static Map<Function, Function> resolveSinks(Program p, List<String> patterns) {
        Map<Function, Function> sinks = new java.util.LinkedHashMap<>();
        for (Function f : p.getFunctionManager().getFunctions(true)) {
            Function real = f.isThunk() ? f.getThunkedFunction(true) : null;
            if (real == null) real = f;
            if (matches(f.getName(), patterns) || matches(real.getName(), patterns)) sinks.put(f, real);
        }
        FunctionIterator ext = p.getFunctionManager().getExternalFunctions();
        while (ext.hasNext()) {
            Function f = ext.next();
            if (matches(f.getName(), patterns)) sinks.put(f, f);
        }
        return sinks;
    }

    private static boolean matches(String name, List<String> patterns) {
        if (name == null) return false;
        String lower = name.toLowerCase(Locale.ROOT);
        String stripped = lower;
        while (stripped.startsWith("_")) stripped = stripped.substring(1);
        // _FORTIFY_SOURCE: __strcpy_chk, __sprintf_chk, ... are the checked forms of the base name.
        if (stripped.endsWith("_chk") && stripped.length() > 4) {
            stripped = stripped.substring(0, stripped.length() - 4);
        }
        for (String pat : patterns) {
            if (pat.endsWith("*")) {
                String pre = pat.substring(0, pat.length() - 1);
                if (lower.startsWith(pre) || stripped.startsWith(pre)) return true;
            }
            else if (lower.equals(pat) || stripped.equals(pat)) {
                return true;
            }
        }
        return false;
    }

    private static List<String> sampleNames(List<String> patterns) {
        List<String> s = new ArrayList<>(patterns.subList(0, Math.min(8, patterns.size())));
        if (patterns.size() > 8) s.add("+" + (patterns.size() - 8) + " more");
        return s;
    }

    private static String tag(Function f) {
        return f.isExternal() ? " [external]" : f.isThunk() ? " [thunk]" : "";
    }

    /** " (thunks at a, b)" for the other members of a sink's group, or "". */
    private static String thunks(Function real, List<Function> members) {
        List<String> at = new ArrayList<>();
        for (Function m : members) {
            if (m != real && !m.isExternal()) at.add(m.getEntryPoint().toString());
        }
        return at.isEmpty() ? "" : " (thunks at " + String.join(", ", at) + ")";
    }

    private static String joinSites(List<Address> list) {
        List<String> s = new ArrayList<>();
        for (int i = 0; i < Math.min(MAX_SITES, list.size()); i++) s.add(list.get(i).toString());
        String joined = String.join(", ", s);
        return list.size() > MAX_SITES ? joined + ", +" + (list.size() - MAX_SITES) : joined;
    }
}
