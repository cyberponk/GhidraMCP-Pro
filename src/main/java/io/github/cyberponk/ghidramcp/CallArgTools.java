package io.github.cyberponk.ghidramcp;

import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.HighVariable;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.PcodeOpAST;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;

/** The values passed to a function at each of its call sites, resolved through the decompiler. */
final class CallArgTools {

    private final McpEnvironment env;
    private final DecompilerService decompiler;

    CallArgTools(McpEnvironment env, DecompilerService decompiler) {
        this.env = env;
        this.decompiler = decompiler;
    }

    /** One call of the target: where, from which function, and the argument texts. */
    static final class Call {
        final Address at;
        final Function caller;
        final List<String> args;

        Call(Address at, Function caller, List<String> args) {
            this.at = at;
            this.caller = caller;
            this.args = args;
        }
    }

    void register(McpServer mcp) {
        mcp.tool("resolve_call_args",
                "For every call to a function, the value passed as one argument (arg=1 is the first, "
                    + "0 = all), resolved by the decompiler to a string, constant or symbol; '?' with "
                    + "the variable name when it is computed at run time. group=true lists each "
                    + "distinct value once with its count and callers. Replaces decompiling every "
                    + "caller: all nvram_get keys, printf formats, websGetVar names, UART messages. "
                    + "Calls through thunks/PLT and through pointers loaded from constants count too.")
            .string("function", "Called function: name or address")
            .optInteger("arg", 1, "Argument number: 1 = first, 0 = all arguments")
            .optBoolean("group", true, "One line per distinct value (false: one line per call)")
            .optInteger("offset", 0, "Pagination offset")
            .optInteger("limit", 200, "Maximum number of lines")
            .optInteger("timeout", 30, "Decompile timeout per caller (s)")
            .optInteger("time_budget_seconds", 180, "Stop decompiling callers after this many seconds")
            .program()
            .handler(a -> {
                Program p = McpSupport.program(env, a.str("program"));
                Function target = McpSupport.onSwing(() -> McpSupport.functionTarget(p, a.str("function")));
                int arg = a.integer("arg");
                Set<Address> targets = McpSupport.onSwing(() -> targetAddresses(target));
                List<Function> callers = McpSupport.onSwing(() -> callers(p, targets));
                long deadline = System.nanoTime() + Math.max(1, a.integer("time_budget_seconds")) * 1_000_000_000L;
                List<Call> calls = new ArrayList<>();
                List<String> failed = new ArrayList<>();
                int done = 0;
                for (Function caller : callers) {
                    if (System.nanoTime() > deadline) break;
                    done++;
                    try {
                        DecompileResults r = decompiler.decompile(caller, a.integer("timeout"));
                        calls.addAll(McpSupport.onSwing(() -> callsIn(p, caller, r.getHighFunction(), targets, arg)));
                    }
                    catch (McpServer.InvalidArgumentException e) {
                        failed.add(McpSupport.fqn(caller));
                    }
                }
                return report(target, arg, a.bool("group"), calls, callers.size(), done, failed,
                    a.integer("offset"), a.integer("limit"));
            });
    }

    // ------------------------------------------------------------------

    /** The function, its thunks, and what it thunks to. */
    private static Set<Address> targetAddresses(Function f) {
        Set<Address> out = new LinkedHashSet<>();
        Function real = f.isThunk() ? f.getThunkedFunction(true) : f;
        for (Function g : new Function[] { f, real }) {
            if (g == null) continue;
            out.add(g.getEntryPoint());
            Address[] thunks = g.getFunctionThunkAddresses(true);
            if (thunks != null) {
                for (Address t : thunks) out.add(t);
            }
        }
        return out;
    }

    /** Functions with any reference to a target, also through a pointer kept outside a function. */
    private static List<Function> callers(Program p, Set<Address> targets) {
        Map<Address, Function> found = new TreeMap<>();
        for (Address t : targets) {
            for (Reference ref : p.getReferenceManager().getReferencesTo(t)) {
                Address from = ref.getFromAddress();
                Function f = p.getFunctionManager().getFunctionContaining(from);
                if (f != null) {
                    if (!targets.contains(f.getEntryPoint())) found.put(f.getEntryPoint(), f);
                    continue;
                }
                // a pointer to the function stored as data (literal pool, table): its users
                for (Reference r2 : p.getReferenceManager().getReferencesTo(from)) {
                    Function g = p.getFunctionManager().getFunctionContaining(r2.getFromAddress());
                    if (g != null && !targets.contains(g.getEntryPoint())) found.put(g.getEntryPoint(), g);
                }
            }
        }
        return new ArrayList<>(found.values());
    }

    private static List<Call> callsIn(Program p, Function caller, HighFunction hf, Set<Address> targets,
            int arg) {
        List<Call> out = new ArrayList<>();
        if (hf == null) return out;
        Iterator<PcodeOpAST> ops = hf.getPcodeOps();
        while (ops.hasNext()) {
            PcodeOpAST op = ops.next();
            int code = op.getOpcode();
            if (code != PcodeOp.CALL && code != PcodeOp.CALLIND) continue;
            Address dest;
            if (code == PcodeOp.CALL) {
                dest = op.getInput(0).getAddress();
            }
            else {
                Long v = constant(op.getInput(0), 0);
                dest = v == null ? null : p.getAddressFactory().getDefaultAddressSpace().getAddress(v & ~1L);
            }
            if (dest == null || !targets.contains(dest)) continue;
            List<String> args = new ArrayList<>();
            if (arg <= 0) {
                for (int i = 1; i < op.getNumInputs(); i++) args.add(describe(p, op.getInput(i)));
            }
            else {
                args.add(arg < op.getNumInputs() ? describe(p, op.getInput(arg))
                    : "(not passed: the decompiler sees " + (op.getNumInputs() - 1) + " arguments; "
                        + "set the callee's prototype)");
            }
            out.add(new Call(op.getSeqnum().getTarget(), caller, args));
        }
        return out;
    }

    /** The constant a varnode holds, following copies, casts, pointer arithmetic and MULTIEQUALs of one value. */
    static Long constant(Varnode v, int depth) {
        if (v == null || depth > 12) return null;
        if (v.isConstant()) return v.getOffset();
        PcodeOp def = v.getDef();
        if (def == null) return null;
        switch (def.getOpcode()) {
            case PcodeOp.COPY:
            case PcodeOp.CAST:
            case PcodeOp.INT_ZEXT:
            case PcodeOp.INT_SEXT:
                return constant(def.getInput(0), depth + 1);
            case PcodeOp.PTRSUB:
            case PcodeOp.INT_ADD: {
                if (def.getInput(0).getAddress().isStackAddress()) return null;
                Long x = constant(def.getInput(0), depth + 1);
                Long y = constant(def.getInput(1), depth + 1);
                return x == null || y == null ? null : x + y;
            }
            case PcodeOp.PTRADD: {
                Long x = constant(def.getInput(0), depth + 1);
                Long y = constant(def.getInput(1), depth + 1);
                Long z = constant(def.getInput(2), depth + 1);
                return x == null || y == null || z == null ? null : x + y * z;
            }
            case PcodeOp.MULTIEQUAL: {
                Long first = null;
                for (int i = 0; i < def.getNumInputs(); i++) {
                    Long c = constant(def.getInput(i), depth + 1);
                    if (c == null || (first != null && !first.equals(c))) return null;
                    first = c;
                }
                return first;
            }
            default:
                return null;
        }
    }

    /** A string, symbol, number, or "? (variable)" for one argument. */
    private static String describe(Program p, Varnode v) {
        Long c = constant(v, 0);
        if (c == null) {
            List<String> options = choices(p, v);
            if (options != null) return String.join(" | ", options);
            HighVariable h = v.getHigh();
            String name = h == null ? null : h.getName();
            if (name == null && v.getDef() != null && v.getDef().getOpcode() == PcodeOp.PTRSUB) {
                name = "a local buffer";
            }
            return "?" + (name == null || name.equals("UNNAMED") ? "" : " (" + name + ")");
        }
        return value(p, c, v.getSize());
    }

    /**
     * Values merged by the control flow (x = cond ? "a" : "b"; "?" for a computed one), or null
     * when none of them is constant. Follows copies/casts down to the MULTIEQUAL.
     */
    private static List<String> choices(Program p, Varnode v) {
        PcodeOp def = v.getDef();
        for (int depth = 0; def != null && depth < 6 && (def.getOpcode() == PcodeOp.COPY
                || def.getOpcode() == PcodeOp.CAST); depth++) {
            def = def.getInput(0).getDef();
        }
        if (def == null || def.getOpcode() != PcodeOp.MULTIEQUAL || def.getNumInputs() > 6) return null;
        Set<String> out = new LinkedHashSet<>();
        boolean any = false;
        for (int i = 0; i < def.getNumInputs(); i++) {
            Long c = constant(def.getInput(i), 1);
            any |= c != null;
            out.add(c == null ? "?" : value(p, c, v.getSize()));
        }
        return any ? new ArrayList<>(out) : null;
    }

    static String value(Program p, long c, int size) {
        Address addr = null;
        try {
            addr = p.getAddressFactory().getDefaultAddressSpace().getAddress(c);
        }
        catch (Exception e) {
            // not an address
        }
        Memory mem = p.getMemory();
        if (addr != null && c >= 0x100 && mem.contains(addr)) {
            Data d = p.getListing().getDataAt(addr);
            if (d != null && d.hasStringValue()) return quote(String.valueOf(d.getValue()));
            String s = cString(mem, addr);
            if (s != null) return quote(s);
            Function f = p.getFunctionManager().getFunctionAt(addr);
            if (f != null) return "&" + f.getName();
            Symbol sym = p.getSymbolTable().getPrimarySymbol(addr);
            if (sym != null && sym.getSource() != SourceType.DEFAULT) return "&" + sym.getName();
            return "0x" + Long.toHexString(c);
        }
        long signed = size >= 8 ? c : size == 4 ? (int) c : size == 2 ? (short) c : size == 1 ? (byte) c : c;
        if (signed < 0 && signed > -0x10000) return String.valueOf(signed);
        return c < 1024 ? String.valueOf(c) : "0x" + Long.toHexString(c);
    }

    /** A NUL-terminated printable string of 2+ chars at addr in initialized memory, or null. */
    private static String cString(Memory mem, Address addr) {
        MemoryBlock b = mem.getBlock(addr);
        if (b == null || !b.isInitialized()) return null;
        StringBuilder sb = new StringBuilder();
        try {
            for (int i = 0; i < 200; i++) {
                byte x = mem.getByte(addr.add(i));
                if (x == 0) return sb.length() >= 2 ? sb.toString() : null;
                if ((x < 0x20 && x != '\n' && x != '\r' && x != '\t') || x == 0x7f) return null;
                sb.append((char) (x & 0xff));
            }
        }
        catch (Exception e) {
            return null;
        }
        return null;
    }

    private static String quote(String s) {
        String t = s.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", "\\n").replace("\r", "\\r")
            .replace("\t", "\\t");
        return "\"" + (t.length() > 100 ? t.substring(0, 97) + "..." : t) + "\"";
    }

    private static String report(Function target, int arg, boolean group, List<Call> calls, int callers,
            int done, List<String> failed, int offset, int limit) {
        Set<Function> withCalls = new LinkedHashSet<>();
        int unresolved = 0;
        for (Call c : calls) {
            withCalls.add(c.caller);
            for (String s : c.args) {
                if (s.startsWith("?") || s.startsWith("(not passed")) {
                    unresolved++;
                    break;
                }
            }
        }
        StringBuilder head = new StringBuilder();
        head.append(McpSupport.fqn(target)).append(arg <= 0 ? " all args" : " arg " + arg).append(": ")
            .append(calls.size()).append(calls.size() == 1 ? " call" : " calls").append(" in ")
            .append(withCalls.size()).append(" functions");
        if (unresolved > 0) head.append(", ").append(unresolved).append(" not constant");
        if (done < callers) {
            head.append("; stopped after ").append(done).append(" of ").append(callers)
                .append(" callers (time budget)");
        }
        if (!failed.isEmpty()) head.append("; decompile failed in ").append(String.join(", ", failed));
        List<String> lines = new ArrayList<>();
        if (group) {
            Map<String, List<Call>> byValue = new LinkedHashMap<>();
            for (Call c : calls) byValue.computeIfAbsent(String.join(", ", c.args), k -> new ArrayList<>()).add(c);
            List<Map.Entry<String, List<Call>>> rows = new ArrayList<>(byValue.entrySet());
            rows.sort((x, y) -> y.getValue().size() != x.getValue().size()
                ? y.getValue().size() - x.getValue().size() : x.getKey().compareTo(y.getKey()));
            for (Map.Entry<String, List<Call>> e : rows) {
                Set<String> names = new LinkedHashSet<>();
                for (Call c : e.getValue()) names.add(c.caller.getName());
                List<String> shown = new ArrayList<>(names);
                String who = String.join(", ", shown.subList(0, Math.min(3, shown.size())))
                    + (shown.size() > 3 ? " +" + (shown.size() - 3) : "");
                lines.add((arg <= 0 ? "(" + e.getKey() + ")" : e.getKey())
                    + (e.getValue().size() > 1 ? "  x" + e.getValue().size() : "") + "  in " + who);
            }
            head.append(", ").append(rows.size()).append(" distinct");
        }
        else {
            for (Call c : calls) {
                lines.add(c.at + " " + c.caller.getName() + ": "
                    + (arg <= 0 ? "(" + String.join(", ", c.args) + ")" : c.args.get(0)));
            }
        }
        return head + "\n" + McpSupport.page(lines, offset, limit);
    }
}
