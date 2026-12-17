package io.github.cyberponk.ghidramcp;

import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressRange;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.data.Composite;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.Enum;
import ghidra.program.model.data.FunctionDefinition;
import ghidra.program.model.data.TypeDef;
import ghidra.program.model.listing.Bookmark;
import ghidra.program.model.listing.BookmarkManager;
import ghidra.program.model.listing.BookmarkType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;
import ghidra.program.model.symbol.SymbolType;
import ghidra.util.task.TaskMonitor;

/** How far the reverse engineering of a project has come, and findings kept as Note bookmarks. */
final class ProgressTools {

    /** Type categories filled by loaders and analyzers, not by the user. */
    private static final String[] LOADER_CATEGORIES = { "/ELF", "/PE", "/DWARF", "/Demangler", "/MachO" };

    private final McpEnvironment env;

    ProgressTools(McpEnvironment env) {
        this.env = env;
    }

    void register(McpServer mcp) {
        mcp.tool("project_progress",
                "Reverse-engineering progress per program: functions named vs FUN_*, signatures set, "
                    + "commented, code outside any function, undefined bytes in executable memory, user "
                    + "labels, structs/enums/typedefs defined in the program, findings. Empty program = "
                    + "every open program.")
            .program()
            .handler(a -> {
                List<Program> programs = new ArrayList<>();
                if (a.str("program").isEmpty()) {
                    for (McpEnvironment.OpenProgram op : env.openPrograms()) programs.add(op.program);
                }
                if (programs.isEmpty()) programs.add(McpSupport.program(env, a.str("program")));
                return McpSupport.onSwing(() -> {
                    StringBuilder sb = new StringBuilder();
                    for (Program p : programs) {
                        if (sb.length() > 0) sb.append('\n');
                        sb.append(progress(p));
                    }
                    return sb.toString();
                });
            });

        mcp.tool("log_finding",
                "Record a finding at an address as a Note bookmark (category + text), so later sessions "
                    + "read it with list_findings instead of rediscovering it. Same address and category "
                    + "replaces the text; empty text deletes it.")
            .string("address", "Address the finding is about")
            .optString("category", "finding", "Short category, e.g. hook, crypto, bug, todo")
            .string("text", "The finding (\"\" deletes)")
            .program()
            .handler(a -> {
                Program p = McpSupport.program(env, a.str("program"));
                Address addr = McpSupport.address(p, a.str("address"));
                String category = a.str("category").isBlank() ? "finding" : a.str("category").trim();
                String text = a.str("text");
                return McpSupport.write(p, "Log finding", () -> {
                    BookmarkManager bm = p.getBookmarkManager();
                    Bookmark old = bm.getBookmark(addr, BookmarkType.NOTE, category);
                    if (text.isBlank()) {
                        if (old == null) return "No " + category + " finding at " + addr;
                        bm.removeBookmark(old);
                        return "Deleted " + category + " finding at " + addr;
                    }
                    bm.setBookmark(addr, BookmarkType.NOTE, category, text.strip());
                    return (old == null ? "Logged " : "Updated ") + category + " finding at " + addr;
                });
            });

        mcp.tool("list_findings",
                "Findings (Note bookmarks) as \"address [category] text (in function)\", in address order. "
                    + "category filters (case-insensitive); contains filters the text.")
            .optString("category", "", "Only this category")
            .optString("contains", "", "Only findings whose text contains this (case-insensitive)")
            .optInteger("offset", 0, "Pagination offset")
            .optInteger("limit", 100, "Maximum number of findings")
            .program()
            .handler(a -> {
                Program p = McpSupport.program(env, a.str("program"));
                String category = a.str("category").trim();
                String contains = a.str("contains").toLowerCase();
                return McpSupport.onSwing(() -> {
                    List<String> lines = new ArrayList<>();
                    Iterator<Bookmark> it = p.getBookmarkManager().getBookmarksIterator(BookmarkType.NOTE);
                    while (it.hasNext()) {
                        Bookmark b = it.next();
                        if (!category.isEmpty() && !b.getCategory().equalsIgnoreCase(category)) continue;
                        if (!contains.isEmpty() && !b.getComment().toLowerCase().contains(contains)) continue;
                        Function f = p.getFunctionManager().getFunctionContaining(b.getAddress());
                        lines.add(b.getAddress() + " [" + b.getCategory() + "] " + b.getComment()
                            + (f == null ? "" : " (in " + McpSupport.fqn(f) + ")"));
                    }
                    return McpSupport.page(lines, a.integer("offset"), a.integer("limit"));
                });
            });
    }

    // ------------------------------------------------------------------

    /** The report for one program. Call on the Swing thread. */
    static String progress(Program p) {
        int total = 0, named = 0, signed = 0, commented = 0;
        AddressSet bodies = new AddressSet();
        for (Function f : p.getFunctionManager().getFunctions(true)) {
            bodies.add(f.getBody());
            if (f.isThunk() || f.isExternal()) continue;
            total++;
            if (PortTools.named(f.getSymbol())) named++;
            if (f.getSignatureSource() != SourceType.DEFAULT) signed++;
            if (f.getComment() != null && !f.getComment().isBlank()) commented++;
        }
        AddressSet exec = new AddressSet();
        for (MemoryBlock b : p.getMemory().getBlocks()) {
            // PLT stubs are not functions to find (their thunks live in .plt.sec / .plt.got)
            if (b.isExecute() && b.isInitialized() && !b.getName().toLowerCase(java.util.Locale.ROOT).startsWith(".plt")) {
                exec.add(b.getStart(), b.getEnd());
            }
        }
        Listing listing = p.getListing();

        // instructions that belong to no function, grouped into runs
        int orphans = 0, runs = 0;
        Address first = null, last = null;
        InstructionIterator it = listing.getInstructions(exec.subtract(bodies), true);
        while (it.hasNext()) {
            ghidra.program.model.listing.Instruction ins = it.next();
            orphans++;
            if (first == null) first = ins.getAddress();
            if (last == null || !ins.getAddress().equals(last)) runs++;
            last = ins.getMaxAddress().next();
        }
        AddressSetView undefined;
        try {
            undefined = listing.getUndefinedRanges(exec, true, TaskMonitor.DUMMY);
        }
        catch (ghidra.util.exception.CancelledException e) {
            undefined = new AddressSet();
        }
        long largest = 0;
        Address largestAt = null;
        for (AddressRange r : undefined) {
            if (r.getLength() > largest) {
                largest = r.getLength();
                largestAt = r.getMinAddress();
            }
        }

        int labels = 0;
        SymbolIterator syms = p.getSymbolTable().getSymbolIterator();
        while (syms.hasNext()) {
            Symbol s = syms.next();
            if (s.getSymbolType() == SymbolType.LABEL && s.getSource() == SourceType.USER_DEFINED) labels++;
        }
        int types = 0;
        Iterator<DataType> dts = p.getDataTypeManager().getAllDataTypes();
        while (dts.hasNext()) {
            DataType dt = dts.next();
            if (!(dt instanceof Composite || dt instanceof Enum || dt instanceof TypeDef
                    || dt instanceof FunctionDefinition)) continue;
            if (dt.getSourceArchive() != null && dt.getSourceArchive().getSourceArchiveID() != null
                    && !dt.getSourceArchive().getSourceArchiveID().equals(
                        p.getDataTypeManager().getLocalSourceArchive().getSourceArchiveID())) continue;
            String cat = dt.getCategoryPath().getPath();
            boolean loader = false;
            for (String c : LOADER_CATEGORIES) loader |= cat.startsWith(c);
            if (!loader) types++;
        }
        Map<String, Integer> findings = new LinkedHashMap<>();
        Iterator<Bookmark> bms = p.getBookmarkManager().getBookmarksIterator(BookmarkType.NOTE);
        int findingCount = 0;
        while (bms.hasNext()) {
            findings.merge(bms.next().getCategory(), 1, Integer::sum);
            findingCount++;
        }

        StringBuilder sb = new StringBuilder();
        sb.append(p.getDomainFile().getPathname()).append(" (").append(p.getLanguageID()).append(")\n");
        sb.append("  functions: ").append(total).append(", named ").append(named).append(pct(named, total))
            .append(", FUN_* ").append(total - named).append('\n');
        sb.append("  signatures set ").append(signed).append(pct(signed, total))
            .append(", commented ").append(commented).append(pct(commented, total)).append('\n');
        sb.append("  code outside functions: ");
        if (orphans == 0) sb.append("none");
        else sb.append(orphans).append(" instructions in ").append(runs).append(runs == 1 ? " run" : " runs")
            .append(", first at ").append(first);
        if (runs >= 5) sb.append(" (recover_functions creates the missing functions)");
        sb.append('\n');
        sb.append("  undefined bytes in executable memory: ").append(undefined.getNumAddresses());
        if (largestAt != null) {
            sb.append(" in ").append(undefined.getNumAddressRanges()).append(" ranges, largest ")
                .append(largest).append(" B at ").append(largestAt);
        }
        sb.append('\n');
        sb.append("  user labels ").append(labels).append(", types in program ").append(types)
            .append(", findings ").append(findingCount);
        if (!findings.isEmpty()) {
            List<String> parts = new ArrayList<>();
            for (Map.Entry<String, Integer> e : findings.entrySet()) parts.add(e.getKey() + " " + e.getValue());
            sb.append(" (").append(String.join(", ", parts)).append(')');
        }
        return sb.toString();
    }

    private static String pct(int part, int whole) {
        return whole == 0 ? "" : " (" + Math.round(100.0 * part / whole) + "%)";
    }
}
