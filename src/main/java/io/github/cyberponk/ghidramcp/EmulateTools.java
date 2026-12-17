package io.github.cyberponk.ghidramcp;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;

import ghidra.app.emulator.DefaultEmulator;
import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.emulator.MemoryAccessFilter;
import ghidra.pcode.emulate.BreakCallBack;
import ghidra.pcode.emulate.Emulate;
import ghidra.pcode.emulate.EmulateInstructionStateModifier;
import ghidra.pcode.emulate.callother.OpBehaviorOther;
import ghidra.pcode.emulate.EmulateExecutionState;
import ghidra.pcode.memstate.MemoryFaultHandler;
import ghidra.pcode.pcoderaw.PcodeOpRaw;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressRange;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.Undefined;
import ghidra.program.model.lang.PrototypeModel;
import ghidra.program.model.lang.Register;
import ghidra.program.model.lang.RegisterValue;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Parameter;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.VariableStorage;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.symbol.Symbol;
import ghidra.util.task.TaskMonitor;

/** Runs a function in Ghidra's p-code emulator; the program itself is not changed. */
final class EmulateTools {

    /** Size of the scratch range that holds the stack, argument buffers and malloc'd memory. */
    private static final long SCRATCH = 0x100000;
    private static final Set<String> MODELLED = Set.of("malloc", "calloc", "realloc", "free", "memset",
        "memcpy", "memmove", "strlen", "strcmp");

    private final McpEnvironment env;

    EmulateTools(McpEnvironment env) {
        this.env = env;
    }

    void register(McpServer mcp) {
        JsonObject str = McpServer.schema("string", null);
        mcp.tool("emulate",
                "Run a function in Ghidra's p-code emulator: what it returns, calls, writes and reads "
                    + "uninitialized. args: numbers (\"0x10\", \"-1\"), a symbol (its address), \"str:text\", "
                    + "\"bytes:01 02 ff\" (copied to scratch memory, pointer passed) or \"buf:64\" (zeroed buffer). "
                    + "Imports return 0 at once, except malloc/calloc/realloc/free/memset/memcpy/memmove/strlen/"
                    + "strcmp (modelled); stubs sets other return values. Never-written memory (e.g. peripheral "
                    + "registers) reads as 0; preset it with memory. Nothing in the program changes.")
            .string("function", "Function name or address to start at (an address inside a function starts there)")
            .optArray("args", str, "Arguments in order: number, symbol, \"str:text\", \"bytes:hex\", \"buf:N\"")
            .optArray("registers", str, "Register values before the run, \"NAME=value\" (e.g. \"r9=0x20000000\")")
            .optArray("memory", str, "Memory before the run: \"ADDR=0x1234\" (a word), \"ADDR=01 02 ff\" (bytes) or "
                + "\"ADDR=str:text\"")
            .optArray("read_as", str, "Addresses that always read as this value, whatever was written (status "
                + "registers a loop polls): \"ADDR=0xffffffff\" or \"ADDR=bytes\"")
            .optArray("stubs", str, "Functions that return at once: \"name\" (returns 0) or \"name=value\"")
            .optArray("stop_at", str, "Addresses to stop at (before executing them)")
            .optArray("read", str, "Shown after the run: \"ADDR:len\" (hex) or \"ADDR:str\"; ADDR may be argN or ret")
            .optArray("show_registers", str, "Registers to show after the run")
            .optInteger("max_steps", 200000, "Maximum number of instructions")
            .optInteger("time_budget_seconds", 20, "Stop after this many seconds")
            .program()
            .handler(a -> {
                Program p = McpSupport.program(env, a.str("program"));
                Run r = McpSupport.onSwing(() -> new Run(p, a));
                try {
                    return r.go(Math.max(1, a.integer("max_steps")),
                        Math.max(1, a.integer("time_budget_seconds")) * 1_000_000_000L);
                }
                finally {
                    r.emu.dispose();
                }
            });
    }

    private static List<String> strings(McpServer.Args a, String name) {
        List<String> out = new ArrayList<>();
        for (JsonElement e : a.array(name)) out.add(e.isJsonPrimitive() ? e.getAsString().trim() : e.toString());
        return out;
    }

    // ------------------------------------------------------------------

    private static final class Run {
        final Program p;
        final Memory mem;
        final EmulatorHelper emu;
        final AddressSpace space;
        final int ptr;
        final boolean big;
        final Register thumb;
        final Function f;
        final Address start;
        final long base;
        final long sentinel;
        long heap;
        final Map<Long, Long> allocations = new HashMap<>();
        final Map<Address, Long> userStubs = new HashMap<>();
        final Set<Address> stopAt = new HashSet<>();
        final Set<Address> entries = new HashSet<>();
        final List<Long> argValues = new ArrayList<>();
        final List<String> argText = new ArrayList<>();
        final List<String> reads;
        final List<String> showRegisters;
        final Map<String, Integer> calls = new LinkedHashMap<>();
        final Map<String, Integer> stubbed = new LinkedHashMap<>();
        final Map<Address, Integer> uninitialized = new LinkedHashMap<>();
        final Map<String, Integer> callOthers = new LinkedHashMap<>();
        long steps;
        Long pendingIsa;
        String note;
        long lastReadStep = -1;
        long lastRead;
        final Map<Long, byte[]> readAs = new HashMap<>();
        AddressSet code;

        Run(Program p, McpServer.Args a) {
            this.p = p;
            mem = p.getMemory();
            space = p.getAddressFactory().getDefaultAddressSpace();
            ptr = p.getDefaultPointerSize();
            big = p.getLanguage().isBigEndian();
            thumb = p.getRegister("TMode");
            String target = a.str("function").trim();
            f = McpSupport.functionTarget(p, target);
            Address at = f.getEntryPoint();
            if (target.toLowerCase().startsWith("0x") || p.getAddressFactory().getAddress(target) != null) {
                Address given = p.getAddressFactory().getAddress(target.replaceFirst("^0[xX]", ""));
                if (given != null && f.getBody().contains(given)) at = given;
            }
            start = at;
            base = freeRange();
            sentinel = base + SCRATCH - 0x10;
            heap = base + SCRATCH / 2 + 0x100;
            reads = strings(a, "read");
            showRegisters = strings(a, "show_registers");

            for (Function g : p.getFunctionManager().getFunctions(true)) entries.add(g.getEntryPoint());
            for (String s : strings(a, "stubs")) {
                int eq = s.indexOf('=');
                Function g = McpSupport.functionTarget(p, eq < 0 ? s : s.substring(0, eq).trim());
                userStubs.put(g.getEntryPoint(), eq < 0 ? 0L : number(s.substring(eq + 1)));
                for (Function t : thunksOf(g)) userStubs.put(t.getEntryPoint(), userStubs.get(g.getEntryPoint()));
            }
            for (String s : strings(a, "stop_at")) stopAt.add(address(s));

            emu = new EmulatorHelper(p);
            emu.setMemoryFaultHandler(new Faults());
            emu.enableMemoryWriteTracking(true);
            emu.registerDefaultCallOtherCallback(new CallOthers());
            deferIsaModeSwitch();
            RegisterValue ctx = p.getProgramContext().getDisassemblyContext(start);
            if (ctx != null) emu.setContextRegister(ctx);
            boolean isThumb = thumb != null && ctx != null && ctx.getRegisterValue(thumb) != null
                && ctx.getRegisterValue(thumb).getUnsignedValueIgnoreMask().signum() != 0;

            PrototypeModel model = model(f);
            Varnode[] ret = returnAddress(model);
            long stackTop = base + SCRATCH / 2;
            int retOnStack = 0;
            for (Varnode v : ret) if (v.getAddress().isStackAddress()) retOnStack = v.getSize();
            emu.writeRegister(emu.getStackPointerRegister(), stackTop - retOnStack);
            emu.writeRegister(emu.getPCRegister(), start.getOffset());
            write(ret, sentinel | (isThumb ? 1 : 0));

            for (String s : strings(a, "memory")) {
                int eq = s.indexOf('=');
                if (eq < 0) throw McpSupport.fail("memory entries look like \"ADDR=0x1234\", \"ADDR=01 02\" or \"ADDR=str:text\": " + s);
                emu.writeMemory(address(s.substring(0, eq).trim()), bytes(s.substring(eq + 1).trim()));
            }
            for (String s : strings(a, "read_as")) {
                int eq = s.indexOf('=');
                if (eq < 0) throw McpSupport.fail("read_as entries look like \"ADDR=0xffffffff\" or \"ADDR=01 02\": " + s);
                byte[] b = bytes(s.substring(eq + 1).trim());
                long where = address(s.substring(0, eq).trim()).getOffset();
                for (int i = 0; i < b.length; i++) readAs.put(where + i, new byte[] { b[i] });
            }
            code = new AddressSet();
            for (MemoryBlock b : mem.getBlocks()) if (b.isExecute()) code.add(b.getStart(), b.getEnd());
            emu.getEmulator().addMemoryAccessFilter(new Reads());
            List<String> args = strings(a, "args");
            VariableStorage[] storage = argumentStorage(f, model, args.size());
            for (int i = 0; i < args.size(); i++) {
                long v = argument(args.get(i));
                argValues.add(v);
                write(storage[i].getVarnodes(), v);
            }
            for (String s : strings(a, "registers")) {
                int eq = s.indexOf('=');
                Register reg = eq < 0 ? null : p.getRegister(s.substring(0, eq).trim());
                if (reg == null) throw McpSupport.fail("registers entries look like \"NAME=value\" with a register of "
                    + p.getLanguage().getLanguageID() + ": " + s);
                emu.writeRegister(reg, BigInteger.valueOf(number(s.substring(eq + 1))));
            }
        }

        /** Special instructions (CALLOTHER p-code ops) without emulator support: counted, output 0. */
        private final class CallOthers extends BreakCallBack {
            @Override
            public boolean pcodeCallback(PcodeOpRaw op) {
                String name = p.getLanguage().getUserDefinedOpName((int) op.getInput(0).getOffset());
                callOthers.merge(name == null ? "?" : name, 1, Integer::sum);
                if (op.getOutput() != null) emulate.getMemoryState().setValue(op.getOutput(), 0);
                return true;
            }
        }

        /**
         * Ghidra 12's ARM emulator support switches ARM/Thumb (setISAMode, run by every bx/blx/pop pc)
         * by changing the context in the middle of the instruction, which Emulate refuses ("emulator is
         * not STOPPED"). Record the mode instead and apply it once the instruction has finished.
         */
        @SuppressWarnings("unchecked")
        private void deferIsaModeSwitch() {
            if (thumb == null) return;
            try {
                Object e = field(emu.getEmulator(), DefaultEmulator.class, "emulator");
                Object m = field(e, Emulate.class, "instructionStateModifier");
                if (m == null) return;
                Map<Integer, OpBehaviorOther> ops =
                    (Map<Integer, OpBehaviorOther>) field(m, EmulateInstructionStateModifier.class, "pcodeOpMap");
                for (int i = 0; ops != null && i < p.getLanguage().getNumberOfUserDefinedOpNames(); i++) {
                    if ("setISAMode".equals(p.getLanguage().getUserDefinedOpName(i)) && ops.containsKey(i)) {
                        ops.put(i, (em, out, in) -> pendingIsa = em.getMemoryState().getValue(in[in.length - 1]));
                    }
                }
            }
            catch (ReflectiveOperationException | RuntimeException ex) {
                note = "ARM/Thumb switches (bx) may fail in this Ghidra version's emulator: " + ex;
            }
        }

        private static Object field(Object o, Class<?> c, String name) throws ReflectiveOperationException {
            java.lang.reflect.Field f = c.getDeclaredField(name);
            f.setAccessible(true);
            return f.get(o);
        }

        private void setThumb(boolean on) {
            RegisterValue cur = emu.getContextRegister();
            RegisterValue t = new RegisterValue(thumb, on ? BigInteger.ONE : BigInteger.ZERO);
            emu.setContextRegister(cur == null ? t : cur.combineValues(t));
        }

        /** A range of SCRATCH bytes outside every memory block. */
        private long freeRange() {
            long[] candidates = ptr >= 8
                ? new long[] { 0x7fff00000000L, 0x10000000000L, 0x500000000L }
                : new long[] { 0xffe00000L, 0x7ff00000L, 0x3ff00000L, 0xbff00000L, 0x0ff00000L };
            long max = space.getMaxAddress().getOffset();
            for (long c : candidates) {
                if (Long.compareUnsigned(c + SCRATCH - 1, max) > 0) continue;
                if (!mem.intersects(space.getAddress(c), space.getAddress(c + SCRATCH - 1))) return c;
            }
            // small address spaces: below the top, then after the last block
            long top = max - SCRATCH * 2 + 1;
            if (top > 0 && !mem.intersects(space.getAddress(top), space.getAddress(top + SCRATCH - 1))) return top;
            throw McpSupport.fail("No free address range for the emulator stack in " + space.getName());
        }

        /** Where a call leaves its return address: the convention's location, a link register, else the stack top. */
        private Varnode[] returnAddress(PrototypeModel m) {
            Varnode[] v = m.getReturnAddress();
            if (v != null && v.length > 0) return v;
            for (String name : new String[] { "lr", "LR", "x30", "ra", "RA" }) {
                Register r = p.getRegister(name);
                if (r != null && r.getMinimumByteSize() >= Math.min(ptr, 4)) {
                    return new Varnode[] { new Varnode(r.getAddress(), Math.min(r.getMinimumByteSize(), ptr)) };
                }
            }
            return new Varnode[] { new Varnode(p.getCompilerSpec().getStackSpace().getAddress(0), ptr) };
        }

        private PrototypeModel model(Function g) {
            PrototypeModel m = g == null ? null : g.getCallingConvention();
            return m != null ? m : p.getCompilerSpec().getDefaultCallingConvention();
        }

        /** Storage of the first n arguments: the function's own parameters when it has them, else its convention's. */
        private VariableStorage[] argumentStorage(Function g, PrototypeModel model, int n) {
            VariableStorage[] out = new VariableStorage[n];
            Parameter[] params = g.getParameters();
            boolean own = params.length >= n;
            for (int i = 0; own && i < n; i++) {
                VariableStorage s = params[i].getVariableStorage();
                if (s == null || !s.isValid() || s.getVarnodes().length == 0) own = false;
                else out[i] = s;
            }
            if (own) return out;
            DataType[] types = new DataType[n + 1];
            Arrays.fill(types, Undefined.getUndefinedDataType(ptr));
            VariableStorage[] all = model.getStorageLocations(p, types, false);
            for (int i = 0; i < n; i++) {
                if (i + 1 >= all.length || !all[i + 1].isValid()) {
                    throw McpSupport.fail(model.getName() + " has no location for argument " + (i + 1));
                }
                out[i] = all[i + 1];
            }
            return out;
        }

        private VariableStorage returnStorage(Function g) {
            if (g != null && g.getReturn() != null) {
                VariableStorage s = g.getReturn().getVariableStorage();
                if (s != null && s.isValid() && s.getVarnodes().length > 0) return s;
            }
            return model(g).getReturnLocation(Undefined.getUndefinedDataType(ptr), p);
        }

        // ---- values ----

        private long number(String text) {
            String t = text.trim();
            try {
                if (t.startsWith("-")) return Long.decode(t);
                if (t.toLowerCase().startsWith("0x")) return Long.parseUnsignedLong(t.substring(2), 16);
                return Long.parseUnsignedLong(t);
            }
            catch (NumberFormatException e) {
                return address(t).getOffset();
            }
        }

        /** An address, also outside the program's memory (scratch, stack); a symbol name gives its address. */
        private Address address(String text) {
            String t = text.trim();
            if (t.matches("(?i)arg\\d+")) {
                int i = Integer.parseInt(t.substring(3)) - 1;
                if (i < 0 || i >= argValues.size()) throw McpSupport.fail(t + ": only " + argValues.size() + " args");
                return space.getAddress(argValues.get(i));
            }
            if (!t.matches("(?i)0x.*")) {
                for (Symbol s : p.getSymbolTable().getSymbols(t)) return s.getAddress();
            }
            if (t.matches("(?i)(0x)?[0-9a-f]+")) {
                return space.getAddress(Long.parseUnsignedLong(t.replaceFirst("^0[xX]", ""), 16));
            }
            return McpSupport.address(p, t);
        }

        private byte[] bytes(String spec) {
            if (spec.matches("(?i)-?0x[0-9a-f]+|-?\\d+")) {
                long v = number(spec);
                int n = (v >>> 32) != 0 && v > 0 ? 8 : 4;
                byte[] out = new byte[n];
                for (int i = 0; i < n; i++) out[big ? n - 1 - i : i] = (byte) (v >>> (8 * i));
                return out;
            }
            if (spec.startsWith("str:")) {
                byte[] s = spec.substring(4).getBytes(StandardCharsets.UTF_8);
                return Arrays.copyOf(s, s.length + 1);
            }
            String hex = (spec.startsWith("bytes:") ? spec.substring(6) : spec).replaceAll("[\\s,:]|0x", "");
            if (hex.length() % 2 != 0 || !hex.matches("[0-9a-fA-F]*")) throw McpSupport.fail("Bad hex bytes: " + spec);
            byte[] out = new byte[hex.length() / 2];
            for (int i = 0; i < out.length; i++) out[i] = (byte) Integer.parseInt(hex.substring(2 * i, 2 * i + 2), 16);
            return out;
        }

        private long argument(String spec) {
            if (spec.startsWith("str:") || spec.startsWith("bytes:")) {
                byte[] b = bytes(spec);
                long at = alloc(b.length);
                emu.writeMemory(space.getAddress(at), b);
                argText.add(spec.startsWith("str:") ? "\"" + clip(spec.substring(4), 24) + "\"" : "bytes[" + b.length + "]");
                return at;
            }
            if (spec.startsWith("buf:")) {
                String size = spec.substring(4).trim();
                if (!size.matches("(?i)0x[0-9a-f]+|\\d+")) {
                    throw McpSupport.fail("\"" + spec + "\": buf: takes a size (\"buf:64\", a zeroed buffer); "
                        + "pass data with \"bytes:01 02 ff\" or \"str:text\"");
                }
                int n = (int) number(size);
                if (n <= 0 || n > (1 << 24)) throw McpSupport.fail("\"" + spec + "\": size must be 1..16777216");
                long at = alloc(n);
                argText.add("buf[" + n + "]");
                return at;
            }
            long v = number(spec);
            argText.add(spec.matches("-?\\d+|(?i)0x[0-9a-f]+") ? spec : spec + "=" + McpSupport.hex(v));
            return v;
        }

        private long alloc(long n) {
            long at = (heap + 15) & ~15L;
            if (n < 0 || at + n > sentinel) throw McpSupport.fail("Emulator scratch memory is full");
            heap = at + Math.max(n, 1);
            allocations.put(at, n);
            return at;
        }

        // ---- storage ----

        private void write(Varnode[] vns, long value) {
            long v = value;
            for (int i = vns.length - 1; i >= 0; i--) {
                Varnode vn = vns[i];
                int size = vn.getSize();
                long part = size >= 8 ? v : v & ((1L << (8 * size)) - 1);
                if (vn.getAddress().isStackAddress()) {
                    try {
                        emu.writeStackValue((int) vn.getOffset(), size, part);
                    }
                    catch (Exception e) {
                        throw McpSupport.fail("Cannot write stack +" + vn.getOffset() + ": " + e.getMessage());
                    }
                }
                else if (vn.isRegister()) {
                    Register r = p.getRegister(vn.getAddress(), size);
                    if (r == null) r = p.getRegister(vn);
                    emu.writeRegister(r, BigInteger.valueOf(part).and(mask(size)));
                }
                else {
                    emu.writeMemoryValue(vn.getAddress(), size, part);
                }
                v = size >= 8 ? 0 : v >>> (8 * size);
            }
        }

        private long read(Varnode[] vns) {
            long v = 0;
            for (Varnode vn : vns) {
                int size = vn.getSize();
                long part;
                if (vn.getAddress().isStackAddress()) {
                    try {
                        part = emu.readStackValue((int) vn.getOffset(), size, false).longValue();
                    }
                    catch (Exception e) {
                        throw McpSupport.fail("Cannot read stack +" + vn.getOffset() + ": " + e.getMessage());
                    }
                }
                else if (vn.isRegister()) {
                    Register r = p.getRegister(vn.getAddress(), size);
                    if (r == null) r = p.getRegister(vn);
                    part = emu.readRegister(r).longValue();
                }
                else {
                    part = toLong(emu.readMemory(vn.getAddress(), size));
                }
                v = size >= 8 ? part : (v << (8 * size)) | (part & ((1L << (8 * size)) - 1));
            }
            return v;
        }

        private static BigInteger mask(int size) {
            return BigInteger.ONE.shiftLeft(8 * size).subtract(BigInteger.ONE);
        }

        private long toLong(byte[] b) {
            long v = 0;
            for (int i = 0; i < b.length; i++) {
                int at = big ? i : b.length - 1 - i;
                v = (v << 8) | (b[at] & 0xff);
            }
            return v;
        }

        private boolean scratch(Address a) {
            long o = a.getOffset();
            return a.getAddressSpace() == space && Long.compareUnsigned(o, base) >= 0
                && Long.compareUnsigned(o, base + SCRATCH) < 0;
        }

        private final class Faults implements MemoryFaultHandler {
            @Override
            public boolean uninitializedRead(Address address, int size, byte[] buf, int off) {
                if (emu.getEmulateExecutionState() == EmulateExecutionState.INSTRUCTION_DECODE) return false;
                Arrays.fill(buf, off, off + size, (byte) 0);
                if (address.isMemoryAddress() && !scratch(address) && p.getRegister(address, size) == null
                        && !readAs.containsKey(address.getOffset())) {
                    if (uninitialized.size() < 500 || uninitialized.containsKey(address)) {
                        uninitialized.merge(address, 1, Integer::sum);
                    }
                }
                return true;
            }

            @Override
            public boolean unknownAddress(Address address, boolean write) {
                return true;
            }
        }

        /** Fixed values for read_as addresses; remembers the last data read for the polling hint. */
        private final class Reads extends MemoryAccessFilter {
            @Override
            protected void processRead(AddressSpace sp, long off, int size, byte[] values) {
                if (sp != space) return;
                if (!readAs.isEmpty()) {
                    for (int i = 0; i < size && i < values.length; i++) {
                        byte[] v = readAs.get(off + i);
                        if (v != null) values[i] = v[0];
                    }
                }
                if (Long.compareUnsigned(off, base) >= 0 && Long.compareUnsigned(off, base + SCRATCH) < 0) return;
                if (code.contains(space.getAddress(off))) return;
                lastRead = off;
                lastReadStep = steps;
            }

            @Override
            protected void processWrite(AddressSpace sp, long off, int size, byte[] values) {
                // nothing
            }
        }

        // ---- run ----

        String go(int maxSteps, long budgetNanos) {
            long t0 = System.nanoTime();
            String stop = null;
            AddressSetView initialized = mem.getLoadedAndInitializedAddressSet();
            Address prev = null;
            while (stop == null) {
                Address pc = emu.getExecutionAddress();
                long off = pc.getOffset() & (thumb != null ? ~1L : ~0L);
                if (off == sentinel) {
                    stop = "returned";
                    break;
                }
                if (stopAt.contains(pc)) {
                    stop = "reached stop_at " + pc + where(pc);
                    break;
                }
                String stubName = stubName(pc, initialized);
                if (stubName == null && !pc.equals(prev) && entries.contains(pc) && !pc.equals(start)) {
                    calls.merge(name(pc), 1, Integer::sum);
                }
                prev = pc;
                if (stubName != null) {
                    String err = returnFromStub(pc, stubName);
                    if (err != null) stop = err;
                    continue;
                }
                if (!initialized.contains(pc)) {
                    stop = "jumped to " + pc + ", which is not initialized program memory (last instruction at "
                        + emu.getEmulator().getLastExecuteAddress() + where(emu.getEmulator().getLastExecuteAddress()) + ")";
                    break;
                }
                if (steps >= maxSteps) {
                    stop = "still running after " + steps + " instructions at " + pc + where(pc) + loopHint();
                    break;
                }
                if ((steps & 1023) == 0 && System.nanoTime() - t0 > budgetNanos) {
                    stop = "time budget used up after " + steps + " instructions at " + pc + where(pc) + loopHint();
                    break;
                }
                boolean ok;
                try {
                    ok = emu.step(TaskMonitor.DUMMY);
                }
                catch (Exception e) {
                    ok = false;
                }
                steps++;
                if (ok && pendingIsa != null) {
                    setThumb(pendingIsa != 0);
                    pendingIsa = null;
                }
                if (!ok) {
                    String err = emu.getLastError();
                    stop = "error at " + pc + where(pc) + ": " + (err == null ? "emulation failed" : err.trim());
                }
            }
            return report(stop, (System.nanoTime() - t0) / 1e9);
        }

        private String loopHint() {
            if (lastReadStep < 0 || steps - lastReadStep > 2000) return "";
            Address at = space.getAddress(lastRead);
            return ". It keeps reading " + at + where(at) + " = " + hexBytes(emu.readMemory(at, 4))
                + ": probably waiting for a status bit; make it read as the value the loop waits for with "
                + "read_as (e.g. \"" + at + "=0xffffffff\")";
        }

        /** The name to report when the code at pc should not run, else null. */
        private String stubName(Address pc, AddressSetView initialized) {
            if (userStubs.containsKey(pc)) return name(pc);
            Function g = p.getFunctionManager().getFunctionAt(pc);
            if (g != null && g.isThunk()) {
                Function t = g.getThunkedFunction(true);
                if (t != null && t.isExternal()) return t.getName();
            }
            if (g != null && g.isExternal()) return g.getName();
            if (!initialized.contains(pc)) {
                MemoryBlock b = mem.getBlock(pc);
                if (b != null && b.getName().equals("EXTERNAL")) return name(pc);
            }
            return null;
        }

        /** Return from the function at pc as if it ran: modelled libc functions do their work. */
        private String returnFromStub(Address pc, String name) {
            Function g = p.getFunctionManager().getFunctionAt(pc);
            PrototypeModel m = model(g);
            Varnode[] retAddr = returnAddress(m);
            long ret = read(retAddr);
            Long value = userStubs.get(pc);
            String key = name;
            if (value == null) {
                String plain = name.replaceFirst("^(__imp_|_+)", "");
                if (MODELLED.contains(plain)) {
                    value = modelled(plain, m);
                    key = name + " (modelled)";
                }
                else {
                    value = 0L;
                }
            }
            stubbed.merge(key, 1, Integer::sum);
            write(returnStorage(g).getVarnodes(), value);
            int extrapop = m.getExtrapop();
            if (extrapop == PrototypeModel.UNKNOWN_EXTRAPOP) {
                extrapop = retAddr[0].getAddress().isStackAddress() ? retAddr[0].getSize() : 0;
            }
            if (extrapop != 0) {
                Register sp = emu.getStackPointerRegister();
                emu.writeRegister(sp, emu.readRegister(sp).add(BigInteger.valueOf(extrapop)));
            }
            emu.writeRegister(emu.getPCRegister(), thumb != null ? ret & ~1L : ret);
            if (thumb != null) setThumb((ret & 1) != 0);
            return null;
        }

        private long modelled(String name, PrototypeModel m) {
            DataType[] types = new DataType[4];
            Arrays.fill(types, Undefined.getUndefinedDataType(ptr));
            VariableStorage[] st = m.getStorageLocations(p, types, false);
            long a1 = read(st[1].getVarnodes()), a2 = read(st[2].getVarnodes()), a3 = read(st[3].getVarnodes());
            switch (name) {
                case "malloc":
                    return alloc(a1);
                case "calloc":
                    return alloc(a1 * a2);
                case "realloc": {
                    long to = alloc(a2);
                    Long old = allocations.get(a1);
                    if (old != null && old > 0) copy(a1, to, Math.min(old, a2));
                    return to;
                }
                case "free":
                    return 0;
                case "memset": {
                    byte[] b = new byte[(int) Math.min(a3, 1 << 20)];
                    Arrays.fill(b, (byte) a2);
                    emu.writeMemory(space.getAddress(a1), b);
                    return a1;
                }
                case "memcpy":
                case "memmove":
                    copy(a2, a1, a3);
                    return a1;
                case "strlen":
                    return cString(a1).length;
                case "strcmp":
                    return Integer.signum(Arrays.compareUnsigned(cString(a1), cString(a2)));
                default:
                    return 0;
            }
        }

        private void copy(long from, long to, long n) {
            if (n <= 0) return;
            emu.writeMemory(space.getAddress(to), emu.readMemory(space.getAddress(from), (int) Math.min(n, 1 << 20)));
        }

        private byte[] cString(long at) {
            java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
            for (long i = 0; i < 1 << 16; i++) {
                byte b = emu.readMemoryByte(space.getAddress(at + i));
                if (b == 0) break;
                out.write(b);
            }
            return out.toByteArray();
        }

        // ---- report ----

        private String report(String stop, double seconds) {
            StringBuilder sb = new StringBuilder();
            sb.append("emulate ").append(f.getName()).append('(').append(String.join(", ", argText)).append(')');
            if (!start.equals(f.getEntryPoint())) sb.append(" from ").append(start);
            long retValue = read(returnStorage(f).getVarnodes());
            if (stop.equals("returned")) {
                sb.append(": returned ").append(McpSupport.hex(retValue));
                if (retValue != 0 && Math.abs(retValue) < 1_000_000) sb.append(" (").append(retValue).append(')');
                String s = printable(retValue);
                if (s != null) sb.append(" -> \"").append(s).append('"');
            }
            else {
                sb.append(": ").append(stop);
            }
            sb.append(String.format(" [%d instructions, %.2f s]", steps, seconds));
            if (note != null) sb.append("\nnote: ").append(note);
            if (!calls.isEmpty()) sb.append("\ncalls: ").append(counts(calls, 20));
            if (!stubbed.isEmpty()) sb.append("\nreturned at once: ").append(counts(stubbed, 20));
            if (!callOthers.isEmpty()) sb.append("\nignored special instructions (p-code CALLOTHER): ").append(counts(callOthers, 10));
            if (!uninitialized.isEmpty()) {
                List<String> items = new ArrayList<>();
                for (Map.Entry<Address, Integer> e : uninitialized.entrySet()) {
                    if (items.size() >= 10) {
                        items.add("+" + (uninitialized.size() - 10));
                        break;
                    }
                    items.add(e.getKey() + where(e.getKey()) + (e.getValue() > 1 ? " x" + e.getValue() : ""));
                }
                sb.append("\nread before any write (as 0): ").append(String.join(", ", items));
            }
            AddressSet written = new AddressSet();
            for (AddressRange r : emu.getTrackedMemoryWriteSet()) {
                if (r.getAddressSpace() == space && !scratch(r.getMinAddress())) written.add(r);
            }
            if (!written.isEmpty()) {
                sb.append("\nwritten outside the stack (").append(written.getNumAddressRanges()).append(" ranges):");
                int n = 0;
                for (AddressRange r : written) {
                    if (n++ >= 12) {
                        sb.append("\n  ...");
                        break;
                    }
                    int len = (int) Math.min(r.getLength(), 16);
                    sb.append("\n  ").append(r.getMinAddress()).append(where(r.getMinAddress())).append(' ')
                        .append(r.getLength()).append(" bytes: ").append(hexBytes(emu.readMemory(r.getMinAddress(), len)))
                        .append(r.getLength() > 16 ? " ..." : "");
                }
            }
            for (String spec : reads) sb.append('\n').append(readOut(spec, retValue));
            for (String reg : showRegisters) {
                Register r = p.getRegister(reg);
                sb.append('\n').append(reg).append(" = ")
                    .append(r == null ? "(no such register)" : "0x" + emu.readRegister(r).toString(16));
            }
            return sb.toString();
        }

        private String readOut(String spec, long retValue) {
            int colon = spec.lastIndexOf(':');
            if (colon < 0) return spec + ": use \"ADDR:len\" or \"ADDR:str\"";
            String what = spec.substring(0, colon).trim();
            String how = spec.substring(colon + 1).trim();
            try {
                Address a = what.equalsIgnoreCase("ret") ? space.getAddress(retValue) : address(what);
                if (how.equalsIgnoreCase("str")) {
                    return spec + " (" + a + ") = \"" + clip(new String(cString(a.getOffset()), StandardCharsets.UTF_8)
                        .replace("\n", "\\n").replace("\r", "\\r"), 256) + "\"";
                }
                int n = (int) Math.min(Math.max(1, number(how)), 256);
                return spec + " (" + a + ") = " + hexBytes(emu.readMemory(a, n));
            }
            catch (RuntimeException e) {
                return spec + ": " + e.getMessage();
            }
        }

        /** The value as a short C string, when it points at one. */
        private String printable(long v) {
            if (v == 0) return null;
            Address a;
            try {
                a = space.getAddress(v);
            }
            catch (Exception e) {
                return null;
            }
            if (!scratch(a) && !mem.getLoadedAndInitializedAddressSet().contains(a)) return null;
            byte[] s = cString(v);
            if (s.length < 2 || s.length > 200) return null;
            for (byte b : s) if ((b < 0x20 && b != '\n' && b != '\t') || b == 0x7f) return null;
            return clip(new String(s, StandardCharsets.UTF_8).replace("\n", "\\n"), 80);
        }

        private String where(Address a) {
            if (a == null || a.getAddressSpace() != space) return "";
            if (scratch(a)) return "";
            Function g = p.getFunctionManager().getFunctionContaining(a);
            if (g != null) {
                long d = a.subtract(g.getEntryPoint());
                return " (" + g.getName() + (d == 0 ? "" : "+" + McpSupport.hex(d)) + ")";
            }
            Symbol s = p.getSymbolTable().getPrimarySymbol(a);
            if (s != null && !s.isDynamic()) return " (" + s.getName() + ")";
            ghidra.program.model.listing.Data d = p.getListing().getDataContaining(a);
            if (d != null) {
                String path = d.getComponentContaining((int) a.subtract(d.getAddress())) != null
                    ? d.getComponentContaining((int) a.subtract(d.getAddress())).getFieldName() : null;
                Symbol ds = p.getSymbolTable().getPrimarySymbol(d.getAddress());
                if (ds != null && !ds.isDynamic()) return " (" + ds.getName() + (path != null ? "." + path : "") + ")";
            }
            return "";
        }

        private String name(Address a) {
            Function g = p.getFunctionManager().getFunctionAt(a);
            if (g != null) return g.getName();
            Symbol s = p.getSymbolTable().getPrimarySymbol(a);
            return s != null ? s.getName() : a.toString();
        }

        private List<Function> thunksOf(Function g) {
            List<Function> out = new ArrayList<>();
            Address[] thunks = g.getFunctionThunkAddresses(true);
            if (thunks != null) {
                for (Address t : thunks) {
                    Function tf = p.getFunctionManager().getFunctionAt(t);
                    if (tf != null) out.add(tf);
                }
            }
            return out;
        }
    }

    private static String counts(Map<String, Integer> m, int max) {
        List<String> items = new ArrayList<>();
        for (Map.Entry<String, Integer> e : m.entrySet()) {
            if (items.size() >= max) {
                items.add("+" + (m.size() - max) + " more");
                break;
            }
            items.add(e.getKey() + (e.getValue() > 1 ? " x" + e.getValue() : ""));
        }
        return String.join(", ", items);
    }

    private static String hexBytes(byte[] b) {
        StringBuilder sb = new StringBuilder();
        for (byte x : b) {
            if (sb.length() > 0) sb.append(' ');
            sb.append(String.format("%02x", x & 0xff));
        }
        return sb.toString();
    }

    private static String clip(String s, int n) {
        return s.length() > n ? s.substring(0, n - 3) + "..." : s;
    }
}
