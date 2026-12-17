package io.github.cyberponk.ghidramcp;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Reference;
import ghidra.util.task.TaskMonitor;

/**
 * recover_functions: creates the functions auto-analysis leaves out of stripped binaries. Ghidra
 * finds functions by following calls from known entries, so code reached only through pointers
 * (main passed to __libc_start_main, dispatch tables, callbacks) and unused code stays as loose
 * instructions or undefined bytes. Compilers mark function starts in ways that do not depend on
 * calls: CET's ENDBR64/ENDBR32 on x86 and BTI/PACIASP on AArch64; and a run of instructions
 * outside every function that nothing falls into is usually a function too.
 */
final class RecoverTools {

    private final McpEnvironment env;

    RecoverTools(McpEnvironment env) {
        this.env = env;
    }

    /** A start-of-function marker: the bytes, the processor it applies to, and its alignment. */
    private static final class Marker {
        final String strategy, processor, name;
        final byte[] bytes;
        final int align;

        Marker(String strategy, String processor, byte[] bytes, int align, String name) {
            this.strategy = strategy;
            this.processor = processor;
            this.bytes = bytes;
            this.align = align;
            this.name = name;
        }
    }

    private static final List<Marker> MARKERS = java.util.Arrays.asList(
        new Marker("endbr", "x86", bytes(0xf3, 0x0f, 0x1e, 0xfa), 1, "ENDBR64"),
        new Marker("endbr", "x86", bytes(0xf3, 0x0f, 0x1e, 0xfb), 1, "ENDBR32"),
        new Marker("bti", "AARCH64", bytes(0x5f, 0x24, 0x03, 0xd5), 4, "BTI c"),
        new Marker("bti", "AARCH64", bytes(0xdf, 0x24, 0x03, 0xd5), 4, "BTI jc"),
        new Marker("bti", "AARCH64", bytes(0x3f, 0x23, 0x03, 0xd5), 4, "PACIASP"));

    /** Calls after which GCC places an ENDBR that is not a function start (returns_twice). */
    private static final Set<String> RETURNS_TWICE = new java.util.HashSet<>(java.util.Arrays.asList("setjmp", "_setjmp", "__setjmp", "sigsetjmp",
        "__sigsetjmp", "savectx", "vfork", "getcontext", "__builtin_setjmp"));

    private static byte[] bytes(int... v) {
        byte[] b = new byte[v.length];
        for (int i = 0; i < v.length; i++) b[i] = (byte) v[i];
        return b;
    }

    void register(McpServer mcp) {
        mcp.tool("recover_functions",
                "Create the functions auto-analysis missed, typically in stripped binaries (main, "
                    + "functions reached only through pointers or tables, unused code). project_progress "
                    + "shows the need: many 'instructions outside functions'. Strategies: 'endbr' "
                    + "(x86 CET ENDBR64/ENDBR32 at a function start), 'bti' (AArch64 BTI/PACIASP), "
                    + "'code_runs' (each run of instructions outside every function that no instruction "
                    + "falls or jumps into). A marker inside another function's body splits it when the "
                    + "instruction before cannot fall through (the earlier function had absorbed a tail "
                    + "call target). dry_run lists without changing. Afterwards run analyze_program so "
                    + "the new functions get references, parameters and names.")
            .optString("strategies", "endbr,bti", "Comma-separated: endbr, bti, code_runs")
            .optBoolean("dry_run", false, "Only list what would be created")
            .optInteger("limit", 50, "Created/candidate functions to list")
            .program()
            .handler(a -> {
                Program p = McpSupport.program(env, a.str("program"));
                Set<String> strategies = new TreeSet<>();
                for (String s : a.str("strategies").split(",")) {
                    String t = s.trim().toLowerCase(Locale.ROOT);
                    if (t.isEmpty()) continue;
                    if (!java.util.Arrays.asList("endbr", "bti", "code_runs").contains(t)) {
                        throw McpSupport.fail("Unknown strategy '" + s.trim() + "'; use endbr, bti, code_runs");
                    }
                    strategies.add(t);
                }
                if (strategies.isEmpty()) throw McpSupport.fail("Name at least one strategy");
                boolean dry = a.bool("dry_run");
                int limit = Math.max(0, a.integer("limit"));
                if (dry) return McpSupport.onSwing(() -> run(p, strategies, true, limit));
                return McpSupport.write(p, "Recover functions", () -> run(p, strategies, false, limit));
            });
    }

    // ------------------------------------------------------------------

    private static final class Candidate {
        final Address at;
        final String why;
        Function container; // function whose body holds the start, to split

        Candidate(Address at, String why) {
            this.at = at;
            this.why = why;
        }
    }

    private static String run(Program p, Set<String> strategies, boolean dry, int limit) throws Exception {
        TaskMonitor monitor = TaskMonitor.DUMMY;
        AddressSet exec = new AddressSet();
        for (MemoryBlock b : p.getMemory().getBlocks()) {
            // PLT sections: lazy-binding stubs start with ENDBR too, and their thunks already exist
            if (b.isExecute() && b.isInitialized() && !b.getName().toLowerCase(Locale.ROOT).startsWith(".plt")) {
                exec.add(b.getStart(), b.getEnd());
            }
        }
        if (exec.isEmpty()) throw McpSupport.fail("No initialized executable memory");

        Map<Address, Candidate> found = new LinkedHashMap<>();
        List<String> notes = new ArrayList<>();
        int skipped = 0;
        String processor = p.getLanguage().getProcessor().toString();
        for (String strategy : java.util.Arrays.asList("endbr", "bti")) {
            if (!strategies.contains(strategy)) continue;
            boolean applies = false;
            for (Marker m : MARKERS) {
                if (!m.strategy.equals(strategy) || !m.processor.equalsIgnoreCase(processor)) continue;
                applies = true;
                for (Address hit : search(p, exec, m.bytes, m.align, monitor)) {
                    Candidate c = markerCandidate(p, hit, m.name);
                    if (c == null) skipped++;
                    else found.putIfAbsent(hit, c);
                }
            }
            if (!applies) notes.add(strategy + ": not for " + processor + " (skipped)");
        }
        if (strategies.contains("code_runs")) {
            for (Candidate c : codeRuns(p, exec)) found.putIfAbsent(c.at, c);
        }

        List<String> lines = new ArrayList<>();
        int created = 0, split = 0, failed = 0;
        for (Candidate c : found.values()) {
            String line = c.at + "  " + c.why + (c.container == null ? ""
                : "  (inside " + c.container.getName() + " @ " + c.container.getEntryPoint() + ")");
            if (dry) {
                lines.add(line);
                continue;
            }
            String err = create(p, c, monitor);
            if (err != null) {
                failed++;
                lines.add(line + "  FAILED: " + err);
                continue;
            }
            created++;
            if (c.container != null) split++;
            Function f = p.getFunctionManager().getFunctionAt(c.at);
            lines.add(c.at + "  " + (f == null ? "?" : f.getName()) + "  " + c.why
                + (c.container == null ? "" : "  (split from " + c.container.getName() + ")"));
        }

        StringBuilder sb = new StringBuilder();
        if (dry) {
            sb.append("Would create ").append(found.size()).append(" function(s)");
        }
        else {
            sb.append("Created ").append(created).append(" function(s)");
            if (split > 0) sb.append(", ").append(split).append(" split from a function that had absorbed them");
            if (failed > 0) sb.append(", ").append(failed).append(" failed");
        }
        sb.append(" [").append(String.join(", ", strategies)).append("]");
        if (skipped > 0) sb.append("; ").append(skipped).append(" marker(s) skipped (existing entry, mid-instruction, data, or after a returns-twice call)");
        sb.append(".\n");
        for (String n : notes) sb.append(n).append('\n');
        List<String> shown = lines.subList(0, Math.min(limit, lines.size()));
        for (String l : shown) sb.append("  ").append(l).append('\n');
        if (lines.size() > shown.size()) sb.append("  ... ").append(lines.size() - shown.size()).append(" more\n");
        if (!dry && created > 0) sb.append("Next: analyze_program, so the new functions get references and signatures.");
        return sb.toString().trim();
    }

    /** All aligned occurrences of {@code pattern} in {@code set}. */
    private static List<Address> search(Program p, AddressSetView set, byte[] pattern, int align,
            TaskMonitor monitor) {
        List<Address> hits = new ArrayList<>();
        for (ghidra.program.model.address.AddressRange range : set) {
            Address cur = range.getMinAddress();
            Address end = range.getMaxAddress();
            while (cur != null && cur.compareTo(end) <= 0) {
                Address hit = p.getMemory().findBytes(cur, end, pattern, null, true, monitor);
                if (hit == null) break;
                if (hit.getOffset() % align == 0) hits.add(hit);
                try {
                    cur = hit.add(1);
                }
                catch (ghidra.program.model.address.AddressOutOfBoundsException e) {
                    break;
                }
            }
        }
        return hits;
    }

    /** Whether a marker at {@code hit} starts a function to create; null to skip it. */
    private static Candidate markerCandidate(Program p, Address hit, String marker) {
        FunctionManager fm = p.getFunctionManager();
        Listing listing = p.getListing();
        if (fm.getFunctionAt(hit) != null) return null;
        if (listing.getDefinedDataContaining(hit) != null) return null;
        Instruction at = listing.getInstructionAt(hit);
        if (at == null && listing.getInstructionContaining(hit) != null) return null; // mid-instruction
        Instruction prev = listing.getInstructionBefore(hit);
        if (prev != null && prev.getMaxAddress().next() != null && prev.getMaxAddress().next().equals(hit)
                && prev.getFlowType().isCall() && callsReturnsTwice(p, prev)) {
            return null;
        }
        Candidate c = new Candidate(hit, marker);
        Function container = fm.getFunctionContaining(hit);
        if (container != null) {
            // Split only when nothing falls through into the marker: then the container absorbed it.
            if (prev != null && prev.getMaxAddress().next() != null && prev.getMaxAddress().next().equals(hit)
                    && prev.hasFallthrough()) {
                return null;
            }
            c.container = container;
        }
        return c;
    }

    private static boolean callsReturnsTwice(Program p, Instruction call) {
        for (Address to : call.getFlows()) {
            Function f = p.getFunctionManager().getFunctionAt(to);
            if (f == null) continue;
            Function real = f.isThunk() ? f.getThunkedFunction(true) : f;
            if (real != null && RETURNS_TWICE.contains(real.getName())) return true;
        }
        return false;
    }

    /** Starts of instruction runs outside functions that nothing falls or jumps into. */
    private static List<Candidate> codeRuns(Program p, AddressSet exec) {
        AddressSet bodies = new AddressSet();
        for (Function f : p.getFunctionManager().getFunctions(true)) bodies.add(f.getBody());
        Listing listing = p.getListing();
        List<Candidate> out = new ArrayList<>();
        Address next = null;
        InstructionIterator it = listing.getInstructions(exec.subtract(bodies), true);
        while (it.hasNext()) {
            Instruction ins = it.next();
            boolean runStart = next == null || !ins.getAddress().equals(next);
            next = ins.getMaxAddress().next();
            if (!runStart) continue;
            Instruction prev = listing.getInstructionBefore(ins.getAddress());
            if (prev != null && prev.getMaxAddress().next() != null
                    && prev.getMaxAddress().next().equals(ins.getAddress()) && prev.hasFallthrough()) {
                continue; // falls in from a function body: a missed piece of it, not a new function
            }
            boolean jumpedTo = false;
            for (Reference r : p.getReferenceManager().getReferencesTo(ins.getAddress())) {
                if (r.getReferenceType().isJump() && bodies.contains(r.getFromAddress())) {
                    jumpedTo = true;
                    break;
                }
            }
            if (!jumpedTo) out.add(new Candidate(ins.getAddress(), "code run"));
        }
        return out;
    }

    /** Creates the function for {@code c}; null on success, else why not. */
    private static String create(Program p, Candidate c, TaskMonitor monitor) throws Exception {
        Listing listing = p.getListing();
        if (listing.getInstructionAt(c.at) == null) {
            DisassembleCommand dis = new DisassembleCommand(c.at, null, true);
            if (!dis.applyTo(p, monitor) || listing.getInstructionAt(c.at) == null) {
                return "could not disassemble";
            }
        }
        if (c.container != null) {
            // Give the new function its own flow, taken out of the function that had absorbed it.
            AddressSetView own = CreateFunctionCmd.getFunctionBody(p, c.at, monitor);
            AddressSet rest = new AddressSet(c.container.getBody()).subtract(own);
            if (rest.isEmpty() || !rest.contains(c.container.getEntryPoint())) {
                return "its flow overlaps the entry of " + c.container.getName();
            }
            c.container.setBody(rest);
        }
        CreateFunctionCmd cmd = new CreateFunctionCmd(c.at);
        if (!cmd.applyTo(p, monitor)) {
            String m = cmd.getStatusMsg();
            return m == null || m.isEmpty() ? "Ghidra refused" : m;
        }
        if (c.container != null) CreateFunctionCmd.fixupFunctionBody(p, c.container, monitor);
        return null;
    }
}
