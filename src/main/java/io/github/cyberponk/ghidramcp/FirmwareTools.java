package io.github.cyberponk.ghidramcp;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import ghidra.app.cmd.disassemble.ArmDisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.data.CategoryPath;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeConflictHandler;
import ghidra.program.model.data.StructureDataType;
import ghidra.program.model.data.UnsignedIntegerDataType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.DuplicateNameException;
import ghidra.util.task.TaskMonitor;

/** Firmware set-up: Cortex-M memory map and vector table. */
final class FirmwareTools {

    static final CategoryPath CATEGORY = new CategoryPath("/CortexM");

    /** Names of the first 16 vector table entries (ARMv7-M / ARMv8-M). */
    private static final String[] SYSTEM_VECTORS = { "initial_sp", "Reset", "NMI", "HardFault",
        "MemManage", "BusFault", "UsageFault", "SecureFault", "reserved8", "reserved9", "reserved10",
        "SVCall", "DebugMon", "reserved13", "PendSV", "SysTick" };

    private static final int MAX_VECTORS = 16 + 240;

    /**
     * Cortex-M core registers (CMSIS names; SVD files usually leave them out): address, name, and
     * the fields in order as 32-bit registers; "X:n" = n words, "X:bn" = n bytes, "@0x.." = offset.
     */
    private static final String[][] CORE_REGISTERS = {
        { "0xe0000000", "ITM", "STIM:256,@0xe00,TER,@0xe40,TPR,@0xe80,TCR,@0xfb0,LAR,LSR" },
        { "0xe0001000", "DWT", "CTRL,CYCCNT,CPICNT,EXCCNT,SLEEPCNT,LSUCNT,FOLDCNT,PCSR,COMP0,MASK0,FUNCTION0" },
        { "0xe000e000", "SCnSCB", "@0x4,ICTR,ACTLR" },
        { "0xe000e010", "SysTick", "CTRL,LOAD,VAL,CALIB" },
        { "0xe000e100", "NVIC", "ISER:8,@0x80,ICER:8,@0x100,ISPR:8,@0x180,ICPR:8,@0x200,IABR:8,@0x300,IP:b240" },
        { "0xe000ed00", "SCB", "CPUID,ICSR,VTOR,AIRCR,SCR,CCR,SHP:b12,SHCSR,CFSR,HFSR,DFSR,MMFAR,BFAR,AFSR,"
            + "PFR:2,DFR,ADR,MMFR:4,ISAR:5,@0x88,CPACR" },
        { "0xe000ed90", "MPU", "TYPE,CTRL,RNR,RBAR,RASR,RBAR_A1,RASR_A1,RBAR_A2,RASR_A2,RBAR_A3,RASR_A3" },
        { "0xe000edf0", "CoreDebug", "DHCSR,DCRSR,DCRDR,DEMCR" },
        { "0xe000ef00", "NVIC_STIR", "STIR" },
        { "0xe000ef30", "FPU", "@0x4,FPCCR,FPCAR,FPDSCR,MVFR0,MVFR1,MVFR2" },
    };

    /** One register (or register array) of a peripheral struct. */
    static final class Field {
        final long offset;
        final String name;
        final int size;
        final int count;
        final String comment;

        Field(long offset, String name, int size, int count, String comment) {
            this.offset = offset;
            this.name = name;
            this.size = size;
            this.count = count;
            this.comment = comment;
        }
    }

    private final McpEnvironment env;

    FirmwareTools(McpEnvironment env) {
        this.env = env;
    }

    void register(McpServer mcp) {
        mcp.tool("setup_cortex_m",
                "Set up a raw Cortex-M image in one call: move the image to base (when it was loaded "
                    + "elsewhere), add SRAM (size from the initial stack pointer unless given), the "
                    + "peripheral (0x40000000-0x5fffffff) and system (0xe0000000) regions as volatile "
                    + "blocks, type the vector table as a struct, and disassemble every handler in Thumb "
                    + "mode as a named function (Reset_Handler, SysTick_Handler, IRQ5_Handler, "
                    + "Default_Handler for a shared one). Flash becomes read-only so literal pools "
                    + "decompile as constants. Existing names and blocks are kept. Run "
                    + "analyze_program afterwards, then apply_svd for register names.")
            .optString("base", "", "Flash address the image belongs at (empty: where it is loaded)")
            .optString("vector_table", "", "Vector table address (default: the image start)")
            .optInteger("vectors", 0, "Number of vector table entries incl. the 16 system ones (0 = detect)")
            .optString("sram", "0x20000000", "SRAM start (empty: no SRAM block)")
            .optInteger("sram_size", 0, "SRAM size in bytes (0 = up to the initial stack pointer)")
            .optBoolean("peripherals", true, "Add the peripheral and system regions")
            .program()
            .handler(a -> {
                Program p = McpSupport.program(env, a.str("program"));
                if (p.getProgramContext().getRegister("TMode") == null) {
                    throw McpSupport.fail(p.getLanguageID() + " is not an ARM language; import the "
                        + "image as ARM:LE:32:Cortex");
                }
                return McpSupport.write(p, "Set up Cortex-M", () -> setup(p, a));
            });

        mcp.tool("apply_svd",
                "Apply a CMSIS-SVD file: each peripheral becomes a struct of its registers (arrays, "
                    + "clusters flattened, description and bit fields as field comments) placed at its "
                    + "base address under its name, so the decompiler shows USART1.DR instead of "
                    + "*(uint *)0x40013804. Derived peripherals share the struct. Interrupts name the "
                    + "VectorTable fields and their own handlers (USART1_IRQHandler; needs setup_cortex_m "
                    + "first). Unmapped peripherals get volatile blocks; other data already at a "
                    + "peripheral address is kept.")
            .string("file", "SVD file (absolute, or relative to the project directory)")
            .optString("only", "", "Comma-separated peripheral or group names (empty = all)")
            .program()
            .handler(a -> {
                Program p = McpSupport.program(env, a.str("program"));
                java.io.File f = new java.io.File(a.str("file"));
                if (!f.isAbsolute() && env.project() != null) {
                    f = new java.io.File(env.project().getProjectLocator().getLocation(), a.str("file"));
                }
                if (!f.isFile()) throw McpSupport.fail("SVD file not found: " + f);
                Svd svd = Svd.parse(f);
                java.util.Set<String> only = new java.util.HashSet<>();
                for (String o : a.str("only").split(",")) {
                    if (!o.isBlank()) only.add(o.trim().toUpperCase());
                }
                return McpSupport.write(p, "Apply SVD", () -> applySvd(p, svd, only));
            });

        mcp.tool("assemble",
                "Assemble instructions at an address WITHOUT writing them: the bytes, a disassembly "
                    + "of those bytes, and the instructions they would overwrite (warns when the patch "
                    + "ends inside one). Several instructions: separate with ';' or newlines. Branch "
                    + "targets are absolute addresses, e.g. \"bl 0x0802c760\". mode: auto = the "
                    + "processor mode at the address (Thumb on Cortex-M), or arm/thumb.")
            .string("address", "Where the code would go")
            .string("code", "Instruction(s), e.g. \"movs r0, #1; bx lr\"")
            .optString("mode", "auto", "auto, arm or thumb (ARM only)")
            .program()
            .handler(a -> {
                Program p = McpSupport.program(env, a.str("program"));
                Address at = McpSupport.address(p, a.str("address"));
                return assemble(p, at, a.str("code"), a.str("mode").trim().toLowerCase());
            });

        mcp.tool("find_code_caves",
                "Free space for patches and hooks: runs of one filler byte (0x00 or 0xff, or any "
                    + "repeated byte with fill=any) of at least min_size bytes in executable memory that "
                    + "are outside functions, not defined data and not referenced. Largest first, with "
                    + "the function before each.")
            .optInteger("min_size", 32, "Smallest cave in bytes")
            .optString("fill", "00,ff", "Filler bytes as hex list, or \"any\"")
            .optString("block", "", "Only this memory block (default: all executable ones)")
            .optInteger("limit", 30, "Maximum number of caves")
            .program()
            .handler(a -> {
                Program p = McpSupport.program(env, a.str("program"));
                return McpSupport.onSwing(() -> caves(p, Math.max(2, a.integer("min_size")), a.str("fill"),
                    a.str("block"), a.integer("limit")));
            });
    }

    // ------------------------------------------------------------------

    private String setup(Program p, McpServer.Args a) throws Exception {
        List<String> out = new ArrayList<>();
        Memory mem = p.getMemory();
        AddressSpace space = p.getAddressFactory().getDefaultAddressSpace();

        MemoryBlock image = imageBlock(p, a.str("base"));
        if (!a.str("base").isBlank()) {
            Address base = McpSupport.address(p, a.str("base"));
            if (!image.getStart().equals(base)) {
                Address old = image.getStart();
                mem.moveBlock(image, base, TaskMonitor.DUMMY);
                image = mem.getBlock(base);
                out.add("image moved from " + old + " to " + base);
            }
        }
        if (!image.isExecute()) image.setExecute(true);
        if (image.getName().equals("ram")) image.setName("FLASH"); // the Binary Loader's default name
        // read-only: the decompiler then takes literal pool words as constants
        boolean wasWritable = image.isWrite();
        image.setWrite(false);
        out.add("flash " + image.getName() + " " + image.getStart() + "-" + image.getEnd()
            + (wasWritable ? " (now read-only, so literal pools decompile as constants)" : ""));

        Address table = a.str("vector_table").isBlank() ? image.getStart()
            : McpSupport.address(p, a.str("vector_table"));
        long sp = word(mem, table);

        // SRAM and the fixed regions
        if (!a.str("sram").isBlank()) {
            Address sram = McpSupport.address(p, a.str("sram"));
            long size = a.integer("sram_size");
            String why = "";
            if (size <= 0) {
                long top = sp & ~3L;
                if (top > sram.getOffset() && top - sram.getOffset() <= 0x1000000) {
                    size = top - sram.getOffset();
                    why = " (up to the initial SP " + McpSupport.hex(sp) + ")";
                }
                else {
                    size = 0x10000;
                    why = " (initial SP " + McpSupport.hex(sp) + " is not above it: 64 KB assumed)";
                }
            }
            out.add(region(p, "SRAM", sram, size, false) + why);
        }
        if (a.bool("peripherals")) {
            out.add(region(p, "PERIPHERALS", space.getAddress(0x40000000L), 0x20000000L, true));
            out.add(region(p, "SYSTEM", space.getAddress(0xE0000000L), 0x100000L, true));
            out.add(coreRegisters(p));
        }

        // vector table
        int count = a.integer("vectors") > 0 ? Math.min(a.integer("vectors"), MAX_VECTORS)
            : detectVectors(p, table);
        long[] values = new long[count];
        for (int i = 0; i < count; i++) values[i] = word(mem, table.add(4L * i));
        StructureDataType st = new StructureDataType(CATEGORY, "VectorTable", 0, p.getDataTypeManager());
        for (int i = 0; i < count; i++) {
            st.add(UnsignedIntegerDataType.dataType, 4, vectorName(i), null);
        }
        DataType dt = p.getDataTypeManager().addDataType(st, DataTypeConflictHandler.REPLACE_HANDLER);
        Listing listing = p.getListing();
        Address tableEnd = table.add(4L * count - 1);
        listing.clearCodeUnits(table, tableEnd, false);
        listing.createData(table, dt);
        p.getSymbolTable().createLabel(table, "VectorTable", SourceType.ANALYSIS);
        out.add("vector table " + table + ": " + Math.min(count, 16) + " system + "
            + Math.max(0, count - 16) + " IRQ entries (struct /CortexM/VectorTable)");

        // handlers
        Map<Long, List<Integer>> targets = new LinkedHashMap<>();
        int invalid = 0;
        for (int i = 1; i < count; i++) {
            long v = values[i];
            if (v == 0) continue;
            Address t = code(p, v);
            if (t == null) {
                invalid++;
                continue;
            }
            targets.computeIfAbsent(t.getOffset(), k -> new ArrayList<>()).add(i);
            p.getReferenceManager().addMemoryReference(table.add(4L * i), t, RefType.DATA,
                SourceType.ANALYSIS, 0);
        }
        long shared = -1;
        for (Map.Entry<Long, List<Integer>> e : targets.entrySet()) {
            if (e.getValue().size() > 1 && (shared < 0 || e.getValue().size() > targets.get(shared).size())) {
                shared = e.getKey();
            }
        }
        int created = 0, named = 0;
        List<String> examples = new ArrayList<>();
        for (Map.Entry<Long, List<Integer>> e : targets.entrySet()) {
            Address t = space.getAddress(e.getKey());
            if (listing.getInstructionAt(t) == null) {
                ArmDisassembleCommand dis = new ArmDisassembleCommand(t, null, true);
                dis.enableCodeAnalysis(false);
                dis.applyTo(p, TaskMonitor.DUMMY);
            }
            Function f = p.getFunctionManager().getFunctionAt(t);
            if (f == null && listing.getInstructionAt(t) != null) {
                CreateFunctionCmd cmd = new CreateFunctionCmd(t);
                if (cmd.applyTo(p, TaskMonitor.DUMMY)) {
                    f = cmd.getFunction();
                    created++;
                }
            }
            if (f == null) continue;
            List<Integer> users = e.getValue();
            String name = e.getKey() == shared && users.size() > 2 ? "Default_Handler"
                : vectorName(users.get(0)) + "_Handler";
            if (f.getSymbol().getSource() == SourceType.DEFAULT) {
                try {
                    f.setName(name, SourceType.ANALYSIS);
                    named++;
                    if (examples.size() < 4) examples.add(name + " " + t);
                }
                catch (DuplicateNameException ex) {
                    // keep the default name
                }
            }
            if (users.contains(1)) p.getSymbolTable().addExternalEntryPoint(t);
        }
        out.add("handlers: " + targets.size() + " distinct, " + created + " functions created, " + named
            + " named" + (examples.isEmpty() ? "" : " (" + String.join(", ", examples) + ")")
            + (shared >= 0 && targets.get(shared).size() > 2
                ? "; Default_Handler serves " + targets.get(shared).size() + " vectors" : "")
            + (invalid > 0 ? "; " + invalid + " entries not Thumb code addresses (left as numbers)" : ""));
        out.add("next: analyze_program, then apply_svd for peripheral registers");
        return String.join("\n", out);
    }

    /** Types the core register blocks (SCB, NVIC, SysTick, ...) where nothing is defined yet. */
    private static String coreRegisters(Program p) throws Exception {
        List<String> done = new ArrayList<>();
        List<String> kept = new ArrayList<>();
        for (String[] r : CORE_REGISTERS) {
            Address at = McpSupport.address(p, r[0]);
            List<Field> fields = new ArrayList<>();
            long off = 0;
            for (String item : r[2].split(",")) {
                if (item.startsWith("@")) {
                    off = Long.decode(item.substring(1));
                    continue;
                }
                String[] nc = item.split(":");
                boolean bytes = nc.length > 1 && nc[1].startsWith("b");
                int count = nc.length > 1 ? Integer.parseInt(bytes ? nc[1].substring(1) : nc[1]) : 1;
                int size = bytes ? 1 : 4;
                fields.add(new Field(off, nc[0], size, count, null));
                off += (long) size * count;
            }
            if (place(p, at, r[1], struct(p, r[1], off, fields))) done.add(r[1]);
            else kept.add(r[1]);
        }
        return "core registers typed: " + String.join(", ", done)
            + (kept.isEmpty() ? "" : "; kept existing data at " + String.join(", ", kept));
    }

    /** A struct of the given size in /CortexM with the fields at their offsets (replaces an older one). */
    static DataType struct(Program p, String name, long size, List<Field> fields) {
        StructureDataType st = new StructureDataType(CATEGORY, name, (int) size, p.getDataTypeManager());
        for (Field f : fields) {
            DataType base = f.size == 1 ? ghidra.program.model.data.ByteDataType.dataType
                : f.size == 2 ? ghidra.program.model.data.WordDataType.dataType
                : f.size == 8 ? ghidra.program.model.data.QWordDataType.dataType
                : UnsignedIntegerDataType.dataType;
            DataType dt = f.count > 1
                ? new ghidra.program.model.data.ArrayDataType(base, f.count, f.size) : base;
            if (f.offset + (long) f.size * f.count > size) continue;
            st.replaceAtOffset((int) f.offset, dt, f.size * f.count, f.name, f.comment);
        }
        return p.getDataTypeManager().addDataType(st, DataTypeConflictHandler.REPLACE_HANDLER);
    }

    /** Applies dt at the address with a label, unless defined data (other than undefined) is there. */
    static boolean place(Program p, Address at, String label, DataType dt) throws Exception {
        Listing listing = p.getListing();
        Address end = at.add(dt.getLength() - 1);
        if (!p.getMemory().contains(at) || !p.getMemory().contains(end)) return false;
        ghidra.program.model.listing.DataIterator existing = listing.getDefinedData(new ghidra.program.model.address.AddressSet(at, end), true);
        while (existing.hasNext()) {
            ghidra.program.model.listing.Data d = existing.next();
            if (!(d.getDataType().isEquivalent(dt))) return false;
        }
        listing.clearCodeUnits(at, end, false);
        listing.createData(at, dt);
        p.getSymbolTable().createLabel(at, label, SourceType.ANALYSIS);
        return true;
    }

    // ------------------------------------------------------------------
    // SVD
    // ------------------------------------------------------------------

    private static String applySvd(Program p, Svd svd, java.util.Set<String> only) throws Exception {
        Map<String, DataType> types = new LinkedHashMap<>();
        List<String> typed = new ArrayList<>();
        List<String> kept = new ArrayList<>();
        List<String> blocks = new ArrayList<>();
        for (Svd.Peripheral per : svd.peripherals) {
            if (!only.isEmpty() && !only.contains(per.name.toUpperCase())
                    && !only.contains(per.group.toUpperCase())) continue;
            if (per.fields.isEmpty()) continue;
            DataType dt = types.get(per.typeName);
            if (dt == null) {
                long size = 0;
                for (Field f : per.fields) size = Math.max(size, f.offset + (long) f.size * f.count);
                dt = struct(p, per.typeName, (size + 3) & ~3L, per.fields);
                types.put(per.typeName, dt);
            }
            Address at = p.getAddressFactory().getDefaultAddressSpace().getAddress(per.base);
            Address end = at.add(dt.getLength() - 1);
            Memory mem = p.getMemory();
            if (!mem.contains(at) || !mem.contains(end)) {
                if (mem.intersects(at, end)) {
                    kept.add(per.name + " (partly mapped)");
                    continue;
                }
                MemoryBlock b = mem.createUninitializedBlock(per.name, at, dt.getLength(), false);
                b.setRead(true);
                b.setWrite(true);
                b.setVolatile(true);
                blocks.add(per.name);
            }
            if (place(p, at, per.name, dt)) typed.add(per.name);
            else kept.add(per.name);
        }
        List<String> out = new ArrayList<>();
        out.add("SVD " + svd.device + ": " + typed.size() + " peripherals typed with " + types.size()
            + " struct types in /CortexM" + (blocks.isEmpty() ? "" : "; " + blocks.size()
                + " volatile blocks added for unmapped ones")
            + (kept.isEmpty() ? "" : "; kept other data at " + String.join(", ", kept)));
        out.add(interrupts(p, svd, only));
        return String.join("\n", out);
    }

    /** Names the VectorTable fields and the handlers only one interrupt uses. */
    private static String interrupts(Program p, Svd svd, java.util.Set<String> only) throws Exception {
        Map<Integer, String> irqs = new java.util.TreeMap<>();
        for (Svd.Peripheral per : svd.peripherals) {
            if (!only.isEmpty() && !only.contains(per.name.toUpperCase())
                    && !only.contains(per.group.toUpperCase())) continue;
            irqs.putAll(per.interrupts);
        }
        if (irqs.isEmpty()) return "interrupts: none in the SVD";
        ghidra.program.model.symbol.Symbol table = null;
        for (ghidra.program.model.symbol.Symbol s : p.getSymbolTable().getSymbols("VectorTable")) {
            table = s;
        }
        ghidra.program.model.listing.Data data = table == null ? null
            : p.getListing().getDataAt(table.getAddress());
        if (data == null || !(data.getDataType() instanceof ghidra.program.model.data.Structure)) {
            return "interrupts: " + irqs.size() + " in the SVD; no VectorTable (run setup_cortex_m) to name "
                + "handlers";
        }
        ghidra.program.model.data.Structure st = (ghidra.program.model.data.Structure) data.getDataType();
        Memory mem = p.getMemory();
        Map<Long, Integer> users = new java.util.HashMap<>();
        long[] values = new long[st.getNumComponents()];
        for (int i = 1; i < values.length; i++) {
            values[i] = word(mem, data.getAddress().add(4L * i));
            Address t = code(p, values[i]);
            if (t != null) users.merge(t.getOffset(), 1, Integer::sum);
        }
        int fields = 0, named = 0;
        List<String> examples = new ArrayList<>();
        for (Map.Entry<Integer, String> e : irqs.entrySet()) {
            int index = 16 + e.getKey();
            if (index >= values.length) continue;
            try {
                st.getComponent(index).setFieldName(e.getValue());
                fields++;
            }
            catch (IllegalArgumentException ex) {
                // two interrupts with one name: keep the first
            }
            Address t = code(p, values[index]);
            if (t == null || users.getOrDefault(t.getOffset(), 0) != 1) continue;
            Function f = p.getFunctionManager().getFunctionAt(t);
            if (f == null) continue;
            SourceType src = f.getSymbol().getSource();
            boolean ours = src == SourceType.ANALYSIS && f.getName().matches("IRQ\\d+_Handler");
            if (src != SourceType.DEFAULT && !ours) continue;
            try {
                f.setName(e.getValue() + "_IRQHandler", SourceType.ANALYSIS);
                named++;
                if (examples.size() < 3) examples.add(f.getName() + " " + t);
            }
            catch (DuplicateNameException ex) {
                // keep it
            }
        }
        return "interrupts: " + irqs.size() + " in the SVD, " + fields + " VectorTable fields named, "
            + named + " handlers named" + (examples.isEmpty() ? "" : " (" + String.join(", ", examples) + ")");
    }

    // ------------------------------------------------------------------
    // Patching help
    // ------------------------------------------------------------------

    private static String assemble(Program p, Address at, String code, String mode) throws Exception {
        if (!mode.equals("auto") && !mode.equals("arm") && !mode.equals("thumb")) {
            throw McpSupport.fail("mode must be auto, arm or thumb");
        }
        ghidra.program.model.lang.Register tmode = p.getProgramContext().getRegister("TMode");
        if (!mode.equals("auto") && tmode == null) {
            throw McpSupport.fail("mode=" + mode + " needs an ARM program (no TMode register in "
                + p.getLanguageID() + ")");
        }
        String note = "";
        if (tmode != null && (at.getOffset() & 1) == 1) {
            java.math.BigInteger t = p.getProgramContext().getValue(tmode, at.getNewAddress(at.getOffset() & ~1L), false);
            if (mode.equals("thumb") || (mode.equals("auto") && t != null && t.signum() != 0)) {
                note = "\n(Thumb address " + at + " taken as " + at.getNewAddress(at.getOffset() & ~1L) + ")";
                at = at.getNewAddress(at.getOffset() & ~1L);
            }
        }
        ghidra.app.plugin.assembler.Assembler asm = ghidra.app.plugin.assembler.Assemblers.getAssembler(p);
        java.io.ByteArrayOutputStream all = new java.io.ByteArrayOutputStream();
        List<String> lines = new ArrayList<>();
        Address cur = at;
        for (String raw : code.split("[;\\n]")) {
            String line = raw.trim();
            if (line.isEmpty()) continue;
            byte[] bytes;
            try {
                if (mode.equals("auto")) {
                    bytes = assembleAnyCase(asm, cur, line);
                }
                else {
                    // the assembler wants every context bit set: zeros, then the program's, then TMode
                    ghidra.program.model.lang.Register base = p.getProgramContext().getBaseContextRegister();
                    ghidra.program.model.lang.RegisterValue ctx =
                        new ghidra.program.model.lang.RegisterValue(base, java.math.BigInteger.ZERO);
                    ghidra.program.model.lang.RegisterValue here = p.getProgramContext().getDisassemblyContext(cur);
                    if (here != null) ctx = ctx.combineValues(here);
                    ctx = ctx.combineValues(new ghidra.program.model.lang.RegisterValue(tmode,
                        java.math.BigInteger.valueOf(mode.equals("thumb") ? 1 : 0)));
                    bytes = asm.assembleLine(cur, line,
                        ghidra.app.plugin.assembler.sleigh.sem.AssemblyPatternBlock.fromRegisterValue(ctx));
                }
            }
            catch (ghidra.app.plugin.assembler.AssemblySyntaxException
                    | ghidra.app.plugin.assembler.AssemblySemanticException e) {
                String msg = String.valueOf(e.getMessage()).replaceAll("\\s+", " ");
                throw McpSupport.fail("Cannot assemble '" + line + "' at " + cur + ": "
                    + (msg.length() > 300 ? msg.substring(0, 300) + "..." : msg));
            }
            lines.add(cur + ": " + hexBytes(bytes) + "  " + preview(p, cur, bytes, mode, tmode));
            all.write(bytes);
            cur = cur.add(bytes.length);
        }
        if (all.size() == 0) throw McpSupport.fail("No instructions in code");
        byte[] bytes = all.toByteArray();
        Address end = at.add(bytes.length - 1);
        List<String> old = new ArrayList<>();
        ghidra.program.model.listing.InstructionIterator it =
            p.getListing().getInstructions(new ghidra.program.model.address.AddressSet(at, end), true);
        Address lastEnd = null;
        while (it.hasNext()) {
            ghidra.program.model.listing.Instruction ins = it.next();
            old.add(ins.getAddress() + " " + ins);
            lastEnd = ins.getMaxAddress();
        }
        ghidra.program.model.listing.Instruction straddle = p.getListing().getInstructionContaining(end);
        StringBuilder sb = new StringBuilder(String.join("\n", lines));
        sb.append("\nbytes (").append(bytes.length).append("): ").append(hexBytes(bytes));
        if (!old.isEmpty()) sb.append("\nreplaces: ").append(String.join("; ", old));
        if (straddle != null && straddle.getMaxAddress().compareTo(end) > 0) {
            sb.append("\nwarning: the patch ends inside ").append(straddle.getAddress()).append(' ')
                .append(straddle).append(": pad ").append(straddle.getMaxAddress().subtract(end))
                .append(" more byte(s), e.g. with nop");
        }
        if (straddle == null && lastEnd == null && p.getListing().getDefinedDataContaining(at) != null) {
            sb.append("\nnote: ").append(at).append(" holds data, not code");
        }
        sb.append(note).append("\nNothing written.");
        return sb.toString();
    }

    /** SLEIGH mnemonics are case-sensitive (x86: NOP, ARM: nop): tries the line, then the other case. */
    private static byte[] assembleAnyCase(ghidra.app.plugin.assembler.Assembler asm, Address at, String line)
            throws ghidra.app.plugin.assembler.AssemblySyntaxException,
            ghidra.app.plugin.assembler.AssemblySemanticException {
        try {
            return asm.assembleLine(at, line);
        }
        catch (ghidra.app.plugin.assembler.AssemblySyntaxException first) {
            for (String other : new String[] { line.toUpperCase().replace("0X", "0x"), line.toLowerCase() }) {
                if (other.equals(line)) continue;
                try {
                    return asm.assembleLine(at, other);
                }
                catch (ghidra.app.plugin.assembler.AssemblySyntaxException e) {
                    // try the next spelling
                }
            }
            throw first;
        }
    }

    private static String preview(Program p, Address at, byte[] bytes, String mode,
            ghidra.program.model.lang.Register tmode) {
        try {
            ghidra.app.util.PseudoDisassembler dis = new ghidra.app.util.PseudoDisassembler(p);
            ghidra.app.util.PseudoDisassemblerContext ctx =
                new ghidra.app.util.PseudoDisassemblerContext(p.getProgramContext());
            ctx.flowStart(at);
            if (!mode.equals("auto")) ctx.setValue(tmode, at, java.math.BigInteger.valueOf(mode.equals("thumb") ? 1 : 0));
            return String.valueOf(dis.disassemble(at, bytes, ctx));
        }
        catch (Exception e) {
            return "(no preview: " + e.getMessage() + ")";
        }
    }

    private static String hexBytes(byte[] bytes) {
        StringBuilder sb = new StringBuilder();
        for (byte b : bytes) {
            if (sb.length() > 0) sb.append(' ');
            sb.append(String.format("%02x", b & 0xff));
        }
        return sb.toString();
    }

    private static String caves(Program p, int minSize, String fill, String blockName, int limit) throws Exception {
        boolean any = fill.trim().equalsIgnoreCase("any");
        java.util.Set<Integer> fillers = new java.util.HashSet<>();
        if (!any) {
            for (String f : fill.split(",")) {
                if (!f.isBlank()) fillers.add(Integer.parseInt(f.trim().replaceFirst("^0[xX]", ""), 16) & 0xff);
            }
        }
        Memory mem = p.getMemory();
        List<long[]> found = new ArrayList<>(); // start offset, size, filler
        List<Address> starts = new ArrayList<>();
        int skipped = 0;
        for (MemoryBlock b : mem.getBlocks()) {
            if (!b.isInitialized()) continue;
            if (blockName.isBlank() ? !b.isExecute() : !b.getName().equals(blockName)) continue;
            long size = b.getSize();
            byte[] buf = new byte[(int) Math.min(size, 1 << 20)];
            long pos = 0;
            int runByte = -1;
            long runStart = 0;
            while (pos < size) {
                int n = b.getBytes(b.getStart().add(pos), buf, 0, (int) Math.min(buf.length, size - pos));
                for (int i = 0; i <= n; i++) {
                    int v = i < n ? buf[i] & 0xff : -2;
                    long off = pos + i;
                    if (v == runByte) continue;
                    if (runByte >= 0 && (i < n || off >= size) && off - runStart >= minSize) {
                        Address s = b.getStart().add(runStart);
                        Address e = b.getStart().add(off - 1);
                        if (unused(p, s, e)) {
                            found.add(new long[] { found.size(), off - runStart, runByte });
                            starts.add(s);
                        }
                        else {
                            skipped++;
                        }
                    }
                    if (i == n) break;
                    runByte = (any || fillers.contains(v)) ? v : -1;
                    runStart = off;
                }
                pos += n;
            }
        }
        found.sort((x, y) -> Long.compare(y[1], x[1]));
        List<String> lines = new ArrayList<>();
        long total = 0;
        for (long[] c : found) total += c[1];
        for (int i = 0; i < Math.min(limit, found.size()); i++) {
            long[] c = found.get(i);
            Address s = starts.get((int) c[0]);
            ghidra.program.model.listing.FunctionIterator back = p.getFunctionManager().getFunctions(s, false);
            Function before = back.hasNext() ? back.next() : null;
            if (before != null && s.subtract(before.getBody().getMaxAddress()) > 256) before = null;
            Address aligned = s.getNewAddress((s.getOffset() + 3) & ~3L);
            lines.add(s + "  " + c[1] + " B of 0x" + String.format("%02x", c[2])
                + (aligned.equals(s) ? "" : "  (4-aligned at " + aligned + ")")
                + (before == null ? "" : "  right after " + before.getName()));
        }
        return found.size() + " caves of " + minSize + "+ bytes, " + total + " bytes in all"
            + (skipped > 0 ? "; " + skipped + " filler runs skipped (in functions, data or referenced)" : "")
            + (lines.isEmpty() ? "" : ". Undefined bytes look free: check that a cave is not part of a "
                + "table or image before using it (0xff runs at the end of flash are the safest)")
            + "\n" + (lines.isEmpty() ? "(none)" : String.join("\n", lines))
            + (found.size() > limit ? "\n-- " + (found.size() - limit) + " smaller ones not shown --" : "");
    }

    /** Outside functions, no defined data, nothing refers into it. */
    private static boolean unused(Program p, Address s, Address e) {
        ghidra.program.model.address.AddressSet set = new ghidra.program.model.address.AddressSet(s, e);
        if (p.getFunctionManager().getFunctionsOverlapping(set).hasNext()) return false;
        ghidra.program.model.listing.DataIterator d = p.getListing().getDefinedData(set, true);
        while (d.hasNext()) {
            ghidra.program.model.listing.Data x = d.next();
            if (!ghidra.program.model.data.Undefined.isUndefined(x.getDataType())) return false;
        }
        if (p.getListing().getInstructions(set, true).hasNext()) return false;
        return !p.getReferenceManager().getReferenceDestinationIterator(set, true).hasNext();
    }

    /** The block holding the image: the one at base, else the only initialized one. */
    private static MemoryBlock imageBlock(Program p, String base) {
        Memory mem = p.getMemory();
        if (!base.isBlank()) {
            MemoryBlock at = mem.getBlock(McpSupport.address(p, base));
            if (at != null && at.isInitialized()) return at;
        }
        MemoryBlock found = null;
        int initialized = 0;
        for (MemoryBlock b : mem.getBlocks()) {
            if (!b.isInitialized() || b.isOverlay()) continue;
            initialized++;
            if (found == null) found = b;
        }
        if (found == null) throw McpSupport.fail("The program has no initialized memory block");
        if (initialized > 1 && !base.isBlank()) {
            throw McpSupport.fail("No initialized block at " + base + " and several blocks are loaded; "
                + "move the image yourself or omit base");
        }
        return found;
    }

    /** A block for a fixed region unless something is already mapped there. */
    private static String region(Program p, String name, Address start, long size, boolean isVolatile)
            throws Exception {
        Memory mem = p.getMemory();
        Address end = start.add(size - 1);
        for (MemoryBlock b : mem.getBlocks()) {
            if (b.getStart().compareTo(end) <= 0 && b.getEnd().compareTo(start) >= 0) {
                return name + ": kept, " + b.getName() + " " + b.getStart() + "-" + b.getEnd()
                    + " already mapped";
            }
        }
        MemoryBlock b = mem.createUninitializedBlock(name, start, size, false);
        b.setRead(true);
        b.setWrite(true);
        b.setExecute(false);
        b.setVolatile(isVolatile);
        return name + " " + start + "-" + end + " added" + (isVolatile ? " (volatile)" : "");
    }

    /** Entries up to the first value that is neither 0 nor a Thumb address of executable code. */
    private static int detectVectors(Program p, Address table) throws MemoryAccessException {
        Memory mem = p.getMemory();
        long firstHandler = Long.MAX_VALUE;
        int last = 1;
        for (int i = 1; i < MAX_VECTORS; i++) {
            Address at = table.add(4L * i);
            if (!mem.contains(at.add(3)) || at.getOffset() >= firstHandler) break;
            long v = word(mem, at);
            if (v == 0) continue;
            Address t = code(p, v);
            if (t == null) {
                if (i < 16) continue; // reserved/checksum words (e.g. NXP's entry 7)
                break;
            }
            firstHandler = Math.min(firstHandler, t.getOffset());
            last = i;
        }
        return Math.max(16, last + 1);
    }

    /** The code address a vector value points to (Thumb bit set, executable memory), or null. */
    private static Address code(Program p, long value) {
        if ((value & 1) == 0) return null;
        Address t;
        try {
            t = p.getAddressFactory().getDefaultAddressSpace().getAddress(value & ~1L);
        }
        catch (Exception e) {
            return null;
        }
        MemoryBlock b = p.getMemory().getBlock(t);
        return b != null && b.isInitialized() && b.isExecute() ? t : null;
    }

    private static long word(Memory mem, Address a) throws MemoryAccessException {
        return mem.getInt(a) & 0xffffffffL;
    }

    static String vectorName(int index) {
        return index < SYSTEM_VECTORS.length ? SYSTEM_VECTORS[index] : "IRQ" + (index - 16);
    }
}
