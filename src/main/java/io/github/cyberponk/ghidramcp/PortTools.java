package io.github.cyberponk.ghidramcp;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import ghidra.app.cmd.function.ApplyFunctionSignatureCmd;
import ghidra.app.cmd.function.FunctionRenameOption;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.Undefined;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Bookmark;
import ghidra.program.model.listing.BookmarkType;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolType;

/** Carries names, comments, signatures and globals from one version of a program to another. */
final class PortTools {

    private static final CommentType[] COMMENT_TYPES = { CommentType.EOL, CommentType.PRE, CommentType.POST,
        CommentType.PLATE, CommentType.REPEATABLE };

    private final McpEnvironment env;

    PortTools(McpEnvironment env) {
        this.env = env;
    }

    void register(McpServer mcp) {
        mcp.tool("port_annotations",
                "Carry your work from one version of a program to another (both open): functions are "
                    + "matched by code (address operands masked), by instruction sequence, by strings "
                    + "only they use, then through the call graph. Copies names, function comments and "
                    + "signatures; in functions with the same instructions also comments, findings and "
                    + "the names/types of globals they reference. Existing target names are kept unless "
                    + "overwrite. dry_run (default) only reports what would change.")
            .string("from_program", "The annotated program (name or project path)")
            .string("to_program", "The program to annotate")
            .optBoolean("dry_run", true, "Only report (false: apply)")
            .optBoolean("overwrite", false, "Also replace names/signatures the target already has")
            .optInteger("limit", 20, "Matches and unmatched names listed")
            .handler(a -> {
                Program src = McpSupport.program(env, a.str("from_program"));
                Program dst = McpSupport.program(env, a.str("to_program"));
                if (src == dst) throw McpSupport.fail("from_program and to_program are the same program");
                Matcher m = McpSupport.onSwing(() -> new Matcher(src, dst).run());
                boolean dry = a.bool("dry_run");
                Port port = new Port(m, a.bool("overwrite"));
                String result = dry ? McpSupport.onSwing(() -> port.apply(false))
                    : McpSupport.write(dst, "Port annotations", () -> port.apply(true));
                return m.summary() + "\n" + result + (dry ? "\n(dry run: pass dry_run=false to apply)" : "")
                    + "\n" + m.listing(a.integer("limit"));
            });
    }

    // ------------------------------------------------------------------

    /** What is known about one function for matching. */
    static final class Info {
        Function f;
        String exact;
        String loose;
        int size;
        List<Address> callees = new ArrayList<>();
        List<Address> callers = new ArrayList<>();
        Set<String> strings = new LinkedHashSet<>();
    }

    static final class Matcher {
        final Program src;
        final Program dst;
        final Map<Address, Info> a;
        final Map<Address, Info> b;
        final Map<Address, Address> pairs = new LinkedHashMap<>();
        final Map<Address, Address> reverse = new HashMap<>();
        final Map<Address, String> how = new HashMap<>();
        final Map<String, Integer> counts = new LinkedHashMap<>();

        Matcher(Program src, Program dst) {
            this.src = src;
            this.dst = dst;
            this.a = index(src);
            this.b = index(dst);
        }

        Matcher run() {
            unique(true);
            unique(false);
            byStrings();
            for (int round = 0; round < 10 && byCalls(); round++) {
                // propagate until nothing new
            }
            return this;
        }

        void match(Info x, Info y, String kind) {
            Address ax = x.f.getEntryPoint(), by = y.f.getEntryPoint();
            if (pairs.containsKey(ax) || reverse.containsKey(by)) return;
            pairs.put(ax, by);
            reverse.put(by, ax);
            how.put(ax, kind);
            counts.merge(kind, 1, Integer::sum);
        }

        /** Hashes that occur once in each program. */
        void unique(boolean exact) {
            Map<String, List<Info>> ha = byHash(a, exact), hb = byHash(b, exact);
            for (Map.Entry<String, List<Info>> e : ha.entrySet()) {
                List<Info> other = hb.get(e.getKey());
                if (e.getValue().size() == 1 && other != null && other.size() == 1) {
                    match(e.getValue().get(0), other.get(0), exact ? "code" : "instructions");
                }
            }
        }

        private static Map<String, List<Info>> byHash(Map<Address, Info> m, boolean exact) {
            Map<String, List<Info>> out = new HashMap<>();
            for (Info i : m.values()) {
                String h = exact ? i.exact : i.loose;
                if (h != null) out.computeIfAbsent(h, k -> new ArrayList<>()).add(i);
            }
            return out;
        }

        /** A string used by one function in each program pairs those functions. */
        void byStrings() {
            Map<String, Info> ua = uniqueStrings(a), ub = uniqueStrings(b);
            for (Info x : a.values()) {
                if (pairs.containsKey(x.f.getEntryPoint())) continue;
                Set<Info> found = new HashSet<>();
                int shared = 0;
                for (String s : x.strings) {
                    if (ua.get(s) == x && ub.containsKey(s)) {
                        found.add(ub.get(s));
                        shared++;
                    }
                }
                if (found.size() != 1) continue;
                Info y = found.iterator().next();
                // a string can move to another function (inlining, refactoring): sizes must agree too
                if (similar(x.size, y.size, 0.5) || (shared >= 2 && similar(x.size, y.size, 0.25))) {
                    match(x, y, "strings");
                }
            }
        }

        private static Map<String, Info> uniqueStrings(Map<Address, Info> m) {
            Map<String, Info> one = new HashMap<>();
            Set<String> many = new HashSet<>();
            for (Info i : m.values()) {
                for (String s : i.strings) {
                    if (s.length() < 4 || many.contains(s)) continue;
                    if (one.containsKey(s)) {
                        one.remove(s);
                        many.add(s);
                    }
                    else {
                        one.put(s, i);
                    }
                }
            }
            return one;
        }

        /** Matched functions whose callee (or caller) lists line up pair those lists. */
        boolean byCalls() {
            boolean changed = false;
            for (Map.Entry<Address, Address> p : new ArrayList<>(pairs.entrySet())) {
                Info x = a.get(p.getKey()), y = b.get(p.getValue());
                if (x == null || y == null) continue;
                changed |= alongside(x.callees, y.callees);
                changed |= alongside(x.callers, y.callers);
            }
            return changed;
        }

        private boolean alongside(List<Address> xs, List<Address> ys) {
            if (xs.size() != ys.size()) return false;
            // the lists line up only if every entry matched so far sits at the same position
            for (int i = 0; i < xs.size(); i++) {
                Address mx = pairs.get(xs.get(i));
                boolean ym = reverse.containsKey(ys.get(i));
                if ((mx != null || ym) && !ys.get(i).equals(mx)) return false;
            }
            boolean changed = false;
            for (int i = 0; i < xs.size(); i++) {
                Info x = a.get(xs.get(i)), y = b.get(ys.get(i));
                if (x == null || y == null || pairs.containsKey(x.f.getEntryPoint())
                        || reverse.containsKey(y.f.getEntryPoint())) continue;
                if (!similar(x.size, y.size, 0.6) || !similar(x.callees.size(), y.callees.size(), 0.7)) continue;
                match(x, y, "calls");
                changed = true;
            }
            return changed;
        }

        /** Small counts always agree; larger ones within the ratio. */
        static boolean similar(int x, int y, double ratio) {
            int lo = Math.min(x, y), hi = Math.max(x, y);
            return hi <= 6 || lo >= hi * ratio;
        }

        String summary() {
            List<String> kinds = new ArrayList<>();
            for (Map.Entry<String, Integer> e : counts.entrySet()) kinds.add(e.getKey() + " " + e.getValue());
            return src.getDomainFile().getPathname() + " -> " + dst.getDomainFile().getPathname() + ": "
                + pairs.size() + " functions matched (" + String.join(", ", kinds) + ") of " + a.size()
                + " / " + b.size();
        }

        /** Sample matches whose names would move, and named source functions left unmatched. */
        String listing(int limit) {
            List<String> lines = new ArrayList<>();
            int shown = 0;
            for (Map.Entry<Address, Address> p : pairs.entrySet()) {
                Function x = a.get(p.getKey()).f, y = b.get(p.getValue()).f;
                if (!named(x.getSymbol()) || x.getName().equals(y.getName())) continue;
                if (shown++ >= limit) break;
                lines.add("  " + y.getName() + " @ " + y.getEntryPoint() + " <= " + x.getName() + " ("
                    + how.get(p.getKey()) + ")");
            }
            List<String> unmatched = new ArrayList<>();
            for (Info i : a.values()) {
                if (!pairs.containsKey(i.f.getEntryPoint()) && named(i.f.getSymbol())) {
                    unmatched.add(i.f.getName());
                }
            }
            StringBuilder sb = new StringBuilder("sample:\n").append(lines.isEmpty() ? "  (none)" : String.join("\n", lines));
            if (!unmatched.isEmpty()) {
                sb.append("\nnamed but not matched (").append(unmatched.size()).append("): ")
                    .append(String.join(", ", unmatched.subList(0, Math.min(limit, unmatched.size()))))
                    .append(unmatched.size() > limit ? ", ..." : "");
            }
            return sb.toString();
        }
    }

    // ------------------------------------------------------------------

    static Map<Address, Info> index(Program p) {
        Map<Address, Info> out = new LinkedHashMap<>();
        Listing listing = p.getListing();
        for (Function f : p.getFunctionManager().getFunctions(true)) {
            if (f.isThunk() || f.isExternal()) continue;
            Info info = new Info();
            info.f = f;
            StringBuilder exact = new StringBuilder(), loose = new StringBuilder();
            InstructionIterator it = listing.getInstructions(f.getBody(), true);
            while (it.hasNext()) {
                Instruction ins = it.next();
                info.size++;
                loose.append(ins.getMnemonicString()).append(';');
                exact.append(ins.getMnemonicString());
                for (int i = 0; i < ins.getNumOperands(); i++) {
                    boolean ref = ins.getOperandReferences(i).length > 0;
                    for (Object o : ins.getOpObjects(i)) {
                        if (o instanceof Register) exact.append(' ').append(((Register) o).getName());
                        else if (o instanceof Scalar) {
                            long v = ((Scalar) o).getSignedValue();
                            exact.append(ref || Math.abs(v) >= 0x10000 ? " A" : " " + v);
                        }
                        else if (o instanceof Address) exact.append(" A");
                        else exact.append(' ').append(o);
                    }
                }
                exact.append(';');
                for (Reference r : ins.getReferencesFrom()) {
                    if (!r.getReferenceType().isCall()) continue;
                    Function g = p.getFunctionManager().getFunctionAt(r.getToAddress());
                    if (g != null && g.isThunk() && g.getThunkedFunction(true) != null
                            && !g.getThunkedFunction(true).isExternal()) {
                        g = g.getThunkedFunction(true);
                    }
                    if (g != null && !info.callees.contains(g.getEntryPoint())) info.callees.add(g.getEntryPoint());
                }
            }
            if (info.size >= 3) {
                info.exact = sha(exact.toString());
                info.loose = sha(loose.toString());
            }
            info.strings.addAll(NamingTools.strings(p, f));
            out.put(f.getEntryPoint(), info);
        }
        for (Info i : out.values()) {
            for (Address c : i.callees) {
                Info callee = out.get(c);
                if (callee != null) callee.callers.add(i.f.getEntryPoint());
            }
        }
        return out;
    }

    private static String sha(String s) {
        try {
            byte[] d = MessageDigest.getInstance("SHA-1").digest(s.getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < 10; i++) sb.append(String.format("%02x", d[i]));
            return sb.toString();
        }
        catch (Exception e) {
            return Integer.toHexString(s.hashCode());
        }
    }

    // ------------------------------------------------------------------

    /** Copies (or counts, when not applying) what the matches carry over. */
    static final class Port {
        final Matcher m;
        final boolean overwrite;

        Port(Matcher m, boolean overwrite) {
            this.m = m;
            this.overwrite = overwrite;
        }

        String apply(boolean write) throws Exception {
            Program src = m.src, dst = m.dst;
            int names = 0, conflicts = 0, disagree = 0, fnComments = 0, sigs = 0, comments = 0, findings = 0;
            Map<Address, Address> globals = new HashMap<>();
            Set<Address> inconsistent = new HashSet<>();
            for (Map.Entry<Address, Address> p : m.pairs.entrySet()) {
                Function x = m.a.get(p.getKey()).f, y = m.b.get(p.getValue()).f;
                if (!overwrite && named(x.getSymbol())
                        && named(y.getSymbol()) && !x.getName().equals(y.getName())) {
                    disagree++;
                }
                if (named(x.getSymbol()) && !x.getName().equals(y.getName())
                        && (!named(y.getSymbol()) || overwrite)) {
                    if (dst.getSymbolTable().getGlobalSymbols(x.getName()).isEmpty()) {
                        names++;
                        if (write) {
                            // a function made at a switch case label sits in switchD_*; give it
                            // the source function's place instead
                            if (y.getParentNamespace() != null
                                    && y.getParentNamespace().getName().startsWith("switchD_")) {
                                y.setParentNamespace(dst.getGlobalNamespace());
                            }
                            y.setName(x.getName(), SourceType.USER_DEFINED);
                        }
                    }
                    else {
                        conflicts++;
                    }
                }
                if (x.getComment() != null && !x.getComment().isBlank()
                        && (y.getComment() == null || y.getComment().isBlank())) {
                    fnComments++;
                    if (write) y.setComment(x.getComment());
                }
                if (x.getSignatureSource() != SourceType.DEFAULT
                        && (y.getSignatureSource() == SourceType.DEFAULT || overwrite)) {
                    sigs++;
                    if (write) {
                        new ApplyFunctionSignatureCmd(y.getEntryPoint(), x.getSignature(), SourceType.USER_DEFINED,
                            false, FunctionRenameOption.NO_CHANGE).applyTo(dst);
                    }
                }
                String kind = m.how.get(p.getKey());
                if (!kind.equals("code") && !kind.equals("instructions")) continue;
                // same instruction sequence: instruction i corresponds to instruction i
                List<Instruction> xi = instructions(src, x), yi = instructions(dst, y);
                if (xi.size() != yi.size()) continue;
                for (int i = 0; i < xi.size(); i++) {
                    Address xa = xi.get(i).getAddress(), ya = yi.get(i).getAddress();
                    for (CommentType t : COMMENT_TYPES) {
                        String c = src.getListing().getComment(t, xa);
                        if (c == null || dst.getListing().getComment(t, ya) != null) continue;
                        comments++;
                        if (write) dst.getListing().setComment(ya, t, c);
                    }
                    for (Bookmark bm : src.getBookmarkManager().getBookmarks(xa, BookmarkType.NOTE)) {
                        if (dst.getBookmarkManager().getBookmark(ya, BookmarkType.NOTE, bm.getCategory()) != null) {
                            continue;
                        }
                        findings++;
                        if (write) dst.getBookmarkManager().setBookmark(ya, BookmarkType.NOTE, bm.getCategory(), bm.getComment());
                    }
                    Reference[] xr = xi.get(i).getReferencesFrom(), yr = yi.get(i).getReferencesFrom();
                    if (xr.length != yr.length) continue;
                    for (int j = 0; j < xr.length; j++) {
                        if (xr[j].getReferenceType().isFlow() || !xr[j].getToAddress().isMemoryAddress()) continue;
                        Address from = xr[j].getToAddress(), to = yr[j].getToAddress();
                        Address before = globals.putIfAbsent(from, to);
                        if (before != null && !before.equals(to)) inconsistent.add(from);
                    }
                }
            }
            int labels = 0, types = 0;
            for (Map.Entry<Address, Address> g : globals.entrySet()) {
                if (inconsistent.contains(g.getKey())) continue;
                Symbol s = src.getSymbolTable().getPrimarySymbol(g.getKey());
                if (s != null && named(s) && s.getSymbolType() == SymbolType.LABEL) {
                    Symbol t = dst.getSymbolTable().getPrimarySymbol(g.getValue());
                    if ((t == null || !named(t))
                            && dst.getSymbolTable().getGlobalSymbols(s.getName()).isEmpty()) {
                        labels++;
                        if (write) dst.getSymbolTable().createLabel(g.getValue(), s.getName(), SourceType.USER_DEFINED);
                    }
                }
                Data d = src.getListing().getDefinedDataAt(g.getKey());
                if (d == null || Undefined.isUndefined(d.getDataType()) || d.hasStringValue()) continue;
                Data there = dst.getListing().getDefinedDataContaining(g.getValue());
                if (there != null && !Undefined.isUndefined(there.getDataType())) continue;
                if (!dst.getMemory().contains(g.getValue())) continue;
                types++;
                if (write) {
                    try {
                        DataType dt = dst.getDataTypeManager().resolve(d.getDataType(), null);
                        Address end = g.getValue().add(Math.max(1, dt.getLength()) - 1);
                        if (dst.getListing().getInstructions(new ghidra.program.model.address.AddressSet(
                                g.getValue(), end), true).hasNext()) {
                            types--;
                            continue;
                        }
                        dst.getListing().clearCodeUnits(g.getValue(), end, false);
                        dst.getListing().createData(g.getValue(), dt);
                    }
                    catch (Exception e) {
                        types--;
                    }
                }
            }
            return (write ? "applied: " : "would copy: ") + names + " function names"
                + (conflicts > 0 ? " (" + conflicts + " skipped: name used elsewhere)" : "") + ", "
                + sigs + " signatures, " + fnComments + " function comments, " + comments + " comments, "
                + findings + " findings, " + labels + " global names, " + types + " global types"
                + (disagree > 0 ? "; " + disagree + " matched functions already have another name in the target "
                    + "(kept; check them in the sample)" : "");
        }

        private static List<Instruction> instructions(Program p, Function f) {
            List<Instruction> out = new ArrayList<>();
            InstructionIterator it = p.getListing().getInstructions(f.getBody(), true);
            while (it.hasNext()) out.add(it.next());
            return out;
        }
    }

    /** Ghidra's own names from switch/flow analysis, treated like default names when porting. */
    private static final java.util.regex.Pattern AUTO_NAME = java.util.regex.Pattern.compile(
        "^(FUN|SUB|LAB|caseD|switchD|code_r0x|DAT|thunk_FUN)_[0-9A-Fa-f_x]*\\w*$");

    /**
     * A name someone chose (or the binary carried): not DEFAULT, and not an auto name such as
     * caseD_2 or LAB_00401234 that analysis left on what is now a function entry.
     */
    static boolean named(Symbol s) {
        if (s == null || s.getSource() == SourceType.DEFAULT) return false;
        return !(s.getSource() != SourceType.USER_DEFINED && AUTO_NAME.matcher(s.getName()).matches());
    }
}
