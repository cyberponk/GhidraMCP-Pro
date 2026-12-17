package io.github.cyberponk.ghidramcp;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;

import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Parameter;
import ghidra.program.model.listing.Program;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.program.model.symbol.Symbol;

/** Compact digests of many functions in one call, without decompiling. */
final class TriageTools {

    /** Scalars below this are loop counts, offsets and flags: too common to tell functions apart. */
    private static final long MIN_CONSTANT = 0x100;
    /** How far past the body a literal pool may lie (Thumb LDR reaches 4 KB). */
    private static final long POOL_RANGE = 0x1000;
    private static final int MAX_STRING = 60;

    private final McpEnvironment env;

    TriageTools(McpEnvironment env) {
        this.env = env;
    }

    void register(McpServer mcp) {
        JsonObject stringItem = new JsonObject();
        stringItem.addProperty("type", "string");
        mcp.tool("function_summary",
                "Compact digest of functions without decompiling: signature, address, size, callers, "
                    + "calls, strings, constants (>= 0x100; literal pools and movw/movt pairs resolved) "
                    + "and data referenced. Use it to triage many functions per call before decompiling "
                    + "any. Pick functions by targets (names or addresses, 0x...), or leave targets empty "
                    + "and page through start_address/end_address/name_regex (e.g. ^FUN_).")
            .optArray("targets", stringItem, "Function names or addresses")
            .optString("start_address", "", "Without targets: lowest entry point")
            .optString("end_address", "", "Without targets: highest entry point")
            .optString("name_regex", "", "Without targets: only names matching this regex")
            .optInteger("offset", 0, "Without targets: pagination offset")
            .optInteger("limit", 40, "Without targets: maximum number of functions")
            .optInteger("max_items", 8, "Maximum entries per list (callers, calls, strings, ...)")
            .program()
            .handler(this::summary);
    }

    private String summary(McpServer.Args a) {
        Program p = McpSupport.program(env, a.str("program"));
        int maxItems = Math.max(1, a.integer("max_items"));
        List<String> targets = new ArrayList<>();
        for (JsonElement e : a.array("targets")) targets.add(e.isJsonPrimitive() ? e.getAsString() : e.toString());
        if (targets.size() > 200) throw McpSupport.fail("At most 200 targets per call");
        if (!targets.isEmpty()) {
            return McpSupport.onSwing(() -> {
                StringBuilder sb = new StringBuilder();
                for (String t : targets) {
                    if (sb.length() > 0) sb.append('\n');
                    try {
                        sb.append(digest(McpSupport.functionTarget(p, t), maxItems));
                    }
                    catch (McpServer.InvalidArgumentException e) {
                        sb.append(t).append(": ").append(e.getMessage());
                    }
                }
                return sb.toString();
            });
        }
        Pattern regex = McpSupport.regex(a.str("name_regex"));
        Address start = a.str("start_address").isEmpty() ? null : McpSupport.address(p, a.str("start_address"));
        Address end = a.str("end_address").isEmpty() ? null : McpSupport.address(p, a.str("end_address"));
        int offset = Math.max(0, a.integer("offset"));
        int limit = Math.max(1, a.integer("limit"));
        return McpSupport.onSwing(() -> {
            List<Function> picked = new ArrayList<>();
            FunctionIterator it = start == null ? p.getFunctionManager().getFunctions(true)
                : p.getFunctionManager().getFunctions(start, true);
            int matched = 0;
            for (Function f : it) {
                if (end != null && f.getEntryPoint().compareTo(end) > 0) break;
                if (regex != null && !regex.matcher(McpSupport.fqn(f)).find()) continue;
                if (matched >= offset && picked.size() < limit) picked.add(f);
                matched++;
            }
            if (picked.isEmpty()) {
                return matched == 0 ? "(no functions)" : "(no functions at offset " + offset + "; total " + matched + ")";
            }
            StringBuilder sb = new StringBuilder();
            for (Function f : picked) sb.append(digest(f, maxItems)).append('\n');
            int last = offset + picked.size();
            sb.append("-- ").append(offset + 1).append('-').append(last).append(" of ").append(matched);
            if (last < matched) sb.append("; next offset ").append(last);
            sb.append(" --");
            return sb.toString();
        });
    }

    // ------------------------------------------------------------------

    /** One function: a header line plus one indented line per non-empty list. Call on Swing. */
    static String digest(Function f, int maxItems) {
        Program p = f.getProgram();
        StringBuilder sb = new StringBuilder();
        sb.append(f.getReturnType().getDisplayName()).append(' ').append(McpSupport.fqn(f)).append('(');
        Parameter[] params = f.getParameters();
        for (int i = 0; i < params.length; i++) {
            if (i > 0) sb.append(", ");
            sb.append(params[i].getDataType().getDisplayName()).append(' ').append(params[i].getName());
        }
        if (f.hasVarArgs()) sb.append(params.length > 0 ? ", ..." : "...");
        sb.append(") @ ").append(f.getEntryPoint()).append(", ").append(f.getBody().getNumAddresses()).append(" B");
        if (f.isThunk()) {
            Function target = f.getThunkedFunction(true);
            return sb.append(", thunk -> ").append(McpSupport.fqn(target)).toString();
        }
        if (f.isExternal()) return sb.append(", external").toString();
        if (f.hasNoReturn()) sb.append(", noreturn");
        int dataRefs = 0;
        ReferenceIterator refs = p.getReferenceManager().getReferencesTo(f.getEntryPoint());
        while (refs.hasNext()) {
            Reference ref = refs.next();
            if (addressTaken(p, ref)) dataRefs++;
        }
        if (dataRefs > 0) sb.append(", address taken ").append(dataRefs).append('x');

        Set<String> callers = new LinkedHashSet<>();
        for (Function c : CodeAnalysisTools.callerSites(f).keySet()) callers.add(McpSupport.fqn(c));
        Set<String> calls = new LinkedHashSet<>();
        for (Function c : CodeAnalysisTools.calleeSites(f).keySet()) calls.add(McpSupport.fqn(c));
        Refs r = collect(f);

        line(sb, "callers", callers, maxItems);
        line(sb, "calls", calls, maxItems);
        line(sb, "strings", r.strings, maxItems);
        r.constants.removeAll(r.dataAddresses);
        line(sb, "consts", r.constants, maxItems);
        List<String> data = new ArrayList<>();
        for (Map.Entry<String, String> e : r.data.entrySet()) {
            data.add(e.getValue().isEmpty() ? e.getKey() : e.getKey() + "(" + e.getValue() + ")");
        }
        line(sb, "data", data, maxItems);
        String comment = f.getComment();
        if (comment != null && !comment.isBlank()) {
            String first = comment.strip().split("\n", 2)[0];
            sb.append("\n  comment: ").append(first.length() > 100 ? first.substring(0, 100) + "..." : first);
        }
        return sb.toString();
    }

    /**
     * A reference that uses the function's address as a value (vector table, callback argument,
     * function pointer table); not a call or jump, nor ELF entry markers and unwind tables.
     */
    private static boolean addressTaken(Program p, Reference ref) {
        RefType t = ref.getReferenceType();
        if (t.isCall() || t.isJump() || t == RefType.INDIRECTION || ref.isEntryPointReference()) return false;
        Address from = ref.getFromAddress();
        if (!from.isMemoryAddress()) return false;
        ghidra.program.model.mem.MemoryBlock b = p.getMemory().getBlock(from);
        return b != null && !b.isOverlay() && !b.getName().startsWith(".eh_frame")
            && !b.getName().startsWith(".debug");
    }

    private static void line(StringBuilder sb, String label, java.util.Collection<String> items, int max) {
        if (items.isEmpty()) return;
        sb.append("\n  ").append(label).append('(').append(items.size()).append("): ");
        int n = 0;
        for (String s : items) {
            if (n == max) break;
            if (n++ > 0) sb.append(", ");
            sb.append(s);
        }
        if (items.size() > max) sb.append(" +").append(items.size() - max);
    }

    private static final class Refs {
        final Set<String> strings = new LinkedHashSet<>();
        final Set<String> constants = new LinkedHashSet<>();
        /** Name -> access marks ("r", "w", "rw"). */
        final Map<String, String> data = new LinkedHashMap<>();
        /** Addresses listed under data: not repeated as constants. */
        final Set<String> dataAddresses = new LinkedHashSet<>();

        void access(String name, RefType t) {
            String marks = data.getOrDefault(name, "");
            if (t.isRead() && marks.indexOf('r') < 0) marks += "r";
            if (t.isWrite() && marks.indexOf('w') < 0) marks += "w";
            data.put(name, marks.equals("wr") ? "rw" : marks);
        }
    }

    /** Strings, constants and data reached from the instructions of {@code f}. */
    private static Refs collect(Function f) {
        Program p = f.getProgram();
        Listing listing = p.getListing();
        Refs out = new Refs();
        Address poolEnd = f.getBody().getMaxAddress().addWrap(POOL_RANGE);
        Map<Register, Long> movw = new HashMap<>();
        Map<Register, String> movwText = new HashMap<>();
        InstructionIterator it = listing.getInstructions(f.getBody(), true);
        while (it.hasNext()) {
            Instruction ins = it.next();
            Set<Long> referenced = new LinkedHashSet<>();
            for (Reference r : ins.getReferencesFrom()) {
                RefType t = r.getReferenceType();
                Address to = r.getToAddress();
                if (t.isFlow() || !to.isMemoryAddress()) continue;
                referenced.add(to.getOffset());
                target(p, f, to, t, poolEnd, out);
            }
            String mnemonic = ins.getMnemonicString().toLowerCase();
            for (int op = 0; op < ins.getNumOperands(); op++) {
                Object[] objs = ins.getOpObjects(op);
                Scalar s = null;
                boolean withRegister = false;
                for (Object o : objs) {
                    if (o instanceof Scalar) s = (Scalar) o;
                    else if (o instanceof Register) withRegister = true;
                }
                if (s == null || withRegister) continue;
                long v = s.getUnsignedValue();
                if (referenced.contains(v)) continue;
                Register dest = ins.getNumOperands() > 1 ? ins.getRegister(0) : null;
                if (dest != null && mnemonic.startsWith("movw")) {
                    movw.put(dest, v);
                    String text = McpSupport.hex(v);
                    movwText.put(dest, text);
                    if (v >= MIN_CONSTANT) out.constants.add(text);
                    continue;
                }
                if (dest != null && mnemonic.startsWith("movt") && movw.containsKey(dest)) {
                    out.constants.remove(movwText.remove(dest));
                    long full = (v << 16) | movw.remove(dest);
                    if (!referenced.contains(full)) value(p, full, out);
                    continue;
                }
                long sv = s.getSignedValue();
                if (Math.abs(sv) < MIN_CONSTANT) continue;
                out.constants.add(McpSupport.hex(sv < 0 && sv > -0x10000 ? sv : v));
            }
        }
        return out;
    }

    private static void target(Program p, Function f, Address to, RefType t, Address poolEnd, Refs out) {
        Listing listing = p.getListing();
        Function fn = codeFunction(p, to);
        if (fn != null) {
            out.data.putIfAbsent("&" + McpSupport.fqn(fn), "");
            return;
        }
        Data d = listing.getDataAt(to);
        if (d != null && d.hasStringValue()) {
            out.strings.add(quote(d.getDefaultValueRepresentation()));
            return;
        }
        Symbol s = p.getSymbolTable().getPrimarySymbol(to);
        boolean unnamed = s == null || s.isDynamic();
        Object value = d == null ? null : d.getValue();
        if (unnamed && value instanceof Address) {
            // literal pool slot or unnamed pointer: report what it points to
            value(p, ((Address) value).getOffset(), out);
            return;
        }
        if (unnamed && t.isRead() && value instanceof Scalar
                && to.compareTo(f.getEntryPoint()) >= 0 && to.compareTo(poolEnd) <= 0) {
            long v = ((Scalar) value).getUnsignedValue();
            String dbl = d.getLength() == 8 ? plausibleDouble(v) : null;
            if (dbl != null) out.constants.add(dbl);
            else value(p, v, out);
            return;
        }
        out.dataAddresses.add(McpSupport.hex(to.getOffset()));
        out.access(dataName(p, to, s), t);
    }

    /**
     * A full-width value (pointer, literal pool word, movw/movt pair): a function (Thumb bit
     * ignored), a string, a named symbol, else a constant.
     */
    private static void value(Program p, long v, Refs out) {
        Address a = null;
        try {
            a = p.getAddressFactory().getDefaultAddressSpace().getAddress(v);
        }
        catch (ghidra.program.model.address.AddressOutOfBoundsException e) {
            // not an address
        }
        if (a == null || !p.getMemory().contains(a)) {
            out.constants.add(McpSupport.hex(v));
            return;
        }
        Function fn = codeFunction(p, a);
        Data d = p.getListing().getDataAt(a);
        Symbol s = p.getSymbolTable().getPrimarySymbol(a);
        if (fn != null) out.data.putIfAbsent("&" + McpSupport.fqn(fn), "");
        else if (d != null && d.hasStringValue()) out.strings.add(quote(d.getDefaultValueRepresentation()));
        else if (s != null && !s.isDynamic()) {
            out.data.putIfAbsent(McpSupport.fqn(s), "");
            out.dataAddresses.add(McpSupport.hex(v));
        }
        else out.constants.add(McpSupport.hex(v));
    }

    /** "f64:4.06" when the 8 bytes read as an ordinary double (literal pools hold them so), else null. */
    private static String plausibleDouble(long bits) {
        double x = Double.longBitsToDouble(bits);
        double m = Math.abs(x);
        if (Double.isNaN(x) || Double.isInfinite(x) || (m != 0 && (m < 1e-9 || m > 1e15))) return null;
        return "f64:" + new java.math.BigDecimal(x).round(new java.math.MathContext(8)).stripTrailingZeros()
            .toPlainString();
    }

    /** The function starting at {@code a}, or at {@code a - 1} for an odd (Thumb) address. */
    private static Function codeFunction(Program p, Address a) {
        Function fn = p.getFunctionManager().getFunctionAt(a);
        if (fn == null && (a.getOffset() & 1) == 1) {
            fn = p.getFunctionManager().getFunctionAt(a.subtractWrap(1));
        }
        return fn;
    }

    /** Symbol name, or "outer+0xN" inside a defined data item with a name, or the address. */
    private static String dataName(Program p, Address to, Symbol s) {
        if (s != null) return McpSupport.fqn(s);
        Data outer = p.getListing().getDataContaining(to);
        if (outer != null && !outer.getMinAddress().equals(to)) {
            Symbol os = p.getSymbolTable().getPrimarySymbol(outer.getMinAddress());
            if (os != null) return McpSupport.fqn(os) + "+" + McpSupport.hex(to.subtract(outer.getMinAddress()));
        }
        return to.toString();
    }

    private static String quote(String repr) {
        String s = repr == null ? "" : repr.replace("\n", "\\n").replace("\r", "\\r");
        return s.length() > MAX_STRING + 2 ? s.substring(0, MAX_STRING) + "...\"" : s;
    }
}
