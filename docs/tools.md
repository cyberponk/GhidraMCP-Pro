# Tool reference

Every tool GhidraMCP-Pro offers, by topic. Program-scoped tools take an optional `program`
(a name or project path from `list_open_programs`); without it they use the current program.
Tools that pick a function also accept `function` (a name, or an address starting with 0x).
Addresses are hex strings such as `0x401000`. Long lists are paginated (`offset`, `limit`).
Ask the server for the full parameter list of a tool: it is in each tool's input schema.

Marks: **GUI** = only when Ghidra runs with its GUI; **unsafe** = hidden unless the server
is started with `GHIDRA_MCP_UNSAFE_TOOLS=1` (they can destroy work or run arbitrary code).

## Project and programs

Open, import, save and organise the programs of the Ghidra project.

- `get_project`: Describe the active Ghidra project: name, location, number of files and folders, and the programs currently open (and where).
- `list_project_files`: List folders and files of the active project.
- `get_program_info`: Program metadata: project path, language, compiler spec, processor, endianness, address size, image base, address range, memory size, executable format/path/hashes, function and symbol counts, analysis state, unsaved changes.
- `open_program`: Open a program from the project.
- `close_program`: Close an open program.
- `save_program`: Save a program's changes to the project (Ghidra 'Save').
- `import_file`: Import a file from disk into the project (like File > Import File).
- `create_project_folder`: Create a folder (and missing parents) in the project.
- `rename_project_file`: Rename a project file or folder.
- `move_project_file`: Move a project file or folder into another folder.
- `delete_project_file` (unsafe): Permanently delete a project file or an empty folder.
- `list_recent_projects` (GUI): List recently opened Ghidra projects (GUI only).
- `open_project` (GUI): Open another Ghidra project in the project window, closing the current one (GUI only; requires the GhidraMCPServerPlugin in the project window).
- `close_project` (GUI): Close the active project and all its tool windows (GUI only; requires the GhidraMCPServerPlugin).
- `create_project` (GUI): Create a new non-shared Ghidra project and open it (GUI only; requires the GhidraMCPServerPlugin).

## Program overview

What is loaded and where: programs, imports, exports, namespaces, memory.

- `list_open_programs`: List all programs open in Ghidra — in any CodeBrowser window or opened by the server in the background.
- `get_current_program`: Get the name and path of the currently focused program in Ghidra.
- `get_current_address` (GUI): Get the address currently selected by the user.
- `get_current_function` (GUI): Get the function currently selected by the user.
- `list_imports`: List imported symbols in the program with pagination.
- `list_exports`: List exported functions/symbols with pagination.
- `list_namespaces`: List all non-global namespaces in the program with pagination.
- `read_bytes`: Read raw bytes from memory.
- `write_bytes` (unsafe): Patch initialized program memory.
- `add_to_program`: Load a file into an existing program as additional memory (File > Add To Program).
- `search_memory`: Search initialized memory.
- `get_listing`: The code listing for an address range without modifying anything: instructions, defined data and undefined bytes, with labels and EOL comments.
- `list_segments`: List memory blocks: name, range, size, permissions (rwx, volatile), type, initialized/overlay flags and source.

## Analysis

Run and tune Ghidra's auto-analysis.

- `analyze_program`: Run Ghidra auto-analysis on a program (all enabled analyzers over the whole program).
- `get_analysis_status`: Auto-analysis state of a program: whether it was analyzed, whether analysis is running now, and the result and per-analyzer timings of the last run started via MCP.
- `cancel_analysis`: Cancel the running or queued auto-analysis of a program.
- `list_analyzers`: List the program's analyzers with enabled state and description.
- `set_analyzer_options`: Set analysis options of a program.

## Triage and progress

Get the big picture quickly and keep track of what is done.

- `function_summary`: Compact digest of functions without decompiling: signature, address, size, callers, calls, strings, constants (>= 0x100; literal pools and movw/movt pairs resolved) and data referenced.
- `project_progress`: Reverse-engineering progress per program: functions named vs FUN_*, signatures set, commented, code outside any function, undefined bytes in executable memory, user labels, structs/enums/typedefs defined in the program, findings.
- `log_finding`: Record a finding at an address as a Note bookmark (category + text), so later sessions read it with list_findings instead of rediscovering it.
- `list_findings`: Findings (Note bookmarks) as "address [category] text (in function)", in address order.
- `suggest_names_from_strings`: Name proposals for unnamed (FUN_*) functions from the strings they use: "name: msg" log prefixes and identifier strings passed as __func__ give a name (=>); "[tag]" prefixes give a module hint (~>); source file names are shown.
- `recover_functions`: Create the functions auto-analysis missed, typically in stripped binaries (main, functions reached only through pointers or tables, unused code).
- `resolve_call_args`: For every call to a function, the value passed as one argument (arg=1 is the first, 0 = all), resolved by the decompiler to a string, constant or symbol; '?' with the variable name when it is computed at run time.

## Functions

List, inspect, create and edit functions, their signatures and variables.

- `list_functions`: List functions as "name at address" (names are fully qualified, e.g.
- `get_function`: Details of a function by name or address (an address inside the body is accepted): qualified name, signature, calling convention, parameters with storage, return type, body ranges and size, stack frame, flags (thunk, varargs, noreturn, inline, external), comment and caller/callee counts.
- `get_adjacent_function`: The next or previous function (by entry point) relative to an address.
- `delete_function`: Delete the function definition at an address or with a name.
- `list_function_variables`: Parameters and local variables of a function with type, storage and source.
- `update_variable`: Rename and/or retype a parameter or local variable in one transaction.
- `set_function_comment`: Set the function's comment (the plate comment shown above the function in the listing and at the top of the decompiler output).
- `rename_function`: Rename a function found by current name or address.
- `disassemble_code`: Disassemble code starting at an undefined address.
- `create_function`: Create a function at an existing instruction.
- `set_function_prototype`: Set a function's prototype.
- `batch_rename_functions`: Rename multiple functions in one transaction.

## Decompiler and code

Decompile, disassemble, follow references and data flow, search code.

- `decompile_function`: Decompile a function by name (qualified names like A::B::f accepted) or by an address at or inside it, and return the C code.
- `disassemble_function`: Get assembly code (address: instruction; comment) for the function at or containing an address.
- `decompile_batch`: Decompile several functions in one call.
- `get_xrefs_to`: References to an address: "From <addr> in <function> [TYPE]".
- `get_xrefs_from`: References from an address: "To <addr> (<target>) [TYPE]".
- `get_callers`: Functions that call a function, with the call sites: "caller @ entry (calls at ...)".
- `get_callees`: Functions called by a function (whole body scanned), with call sites: "callee @ entry (from ...)".
- `get_call_graph`: Call graph rooted at a function.
- `get_data_flow`: Decompiler-based data-flow slice.
- `search_scalars`: Find instructions with a constant operand (like Search > For Scalars).
- `create_instruction_pattern`: Create a bit-accurate pattern from contiguous instructions at address.
- `search_instruction_pattern`: Search loaded, initialized memory for an instruction pattern.

## Symbols, labels and comments

Names, labels, strings and comments.

- `list_symbols`: List symbols as "qualified_name @ address [type, source, primary]".
- `rename_symbol`: Rename a symbol (label, function or data label) at an address.
- `delete_symbol`: Delete a label at an address (pass name when several labels share it).
- `set_primary_symbol`: Make one of several symbols at an address the primary (displayed) one.
- `list_data_items`: List defined data as "address: label = value [type]".
- `update_data`: Change a data item atomically: any of data_type (re-defines the item, clearing conflicting data but never instructions), label (qualified names allowed) and comment (EOL comment; empty string clears).
- `list_strings`: List defined strings as "address: \"value\" (length, type[, label])".
- `get_comments`: All comments (plate, pre, post, eol, repeatable) at an address, or in a range when end_address is given.
- `set_comment`: Set a comment of any type at an address: comment_type is one of pre, post, eol, plate, repeatable (pre = shown in the decompiler, eol = end of line in the listing).
- `batch_set_comments`: Set multiple comments in one transaction.
- `create_label`: Create a label/symbol at any address (code, data, or undefined bytes).

## Data

Define and inspect data in the listing.

- `clear_data`: Clear (undefine) data at an address, reverting bytes to undefined state.
- `define_data_batch`: Create multiple data definitions in a single transaction.
- `get_data_at`: Get detailed info about the data item at a specific address: type, size, label, value, and containing item info.
- `apply_data_type`: Apply any fixed-length data type at an address without deleting instructions.

## Data types

Structures, unions, enums, typedefs and C declarations.

- `list_data_types`: List program data types, optionally filtered by name/path and category.
- `get_data_type`: Describe a data type, including struct/union fields or enum values.
- `create_enum`: Create an enum data type.
- `create_struct`: Create a structure data type.
- `create_union`: Create or replace a union data type using the same field format as create_struct.
- `create_typedef`: Create or replace a typedef.
- `parse_c_types`: Parse C declarations with Ghidra's native CParser and add the resulting structs, unions, enums, typedefs, and function definitions to the program.
- `add_struct_field`: Add a field to a structure or union.
- `update_struct_field`: Rename, retype and/or re-comment a structure or union field, chosen by field_name or field_offset.
- `delete_struct_field`: Delete a structure or union field by name or offset.
- `update_enum`: Modify an enum: add values [{"name","value","comment"}], remove names, rename [{"old","new"}], change size (1, 2, 4 or 8 bytes).
- `delete_data_type`: Delete a data type from the program.

## Firmware and patching

Raw images, Cortex-M setup, SVD peripherals, assembling and emulation.

- `setup_cortex_m`: Set up a raw Cortex-M image in one call: move the image to base (when it was loaded elsewhere), add SRAM (size from the initial stack pointer unless given), the peripheral (0x40000000-0x5fffffff) and system (0xe0000000) regions as volatile blocks, type the vector table as a struct, and disassemble every handler in Thumb mode as a named function (Reset_Handler, SysTick_Handler, IRQ5_Handler, Default_Handler for a shared one).
- `apply_svd`: Apply a CMSIS-SVD file: each peripheral becomes a struct of its registers (arrays, clusters flattened, description and bit fields as field comments) placed at its base address under its name, so the decompiler shows USART1.DR instead of *(uint *)0x40013804.
- `assemble`: Assemble instructions at an address WITHOUT writing them: the bytes, a disassembly of those bytes, and the instructions they would overwrite (warns when the patch ends inside one).
- `find_code_caves`: Free space for patches and hooks: runs of one filler byte (0x00 or 0xff, or any repeated byte with fill=any) of at least min_size bytes in executable memory that are outside functions, not defined data and not referenced.
- `emulate`: Run a function in Ghidra's p-code emulator: what it returns, calls, writes and reads uninitialized.

## Security review

Audit triage.

- `find_sink_paths`: Call paths that reach notable library functions (memcpy, sprintf, strcpy, system, ...

## Across versions

Carry work over to another build of the same binary.

- `port_annotations`: Carry your work from one version of a program to another (both open): functions are matched by code (address operands masked), by instruction sequence, by strings only they use, then through the call graph.

## Scripts and server

Ghidra scripts and the server itself.

- `list_scripts`: List runnable Ghidra scripts from the enabled script directories: name, category and path.
- `run_script` (unsafe): Run a Ghidra script with the selected program as currentProgram and return its output (println) and errors.
- `get_server_info`: Describe the GhidraMCP server: plugin and Ghidra versions, mode (GUI/headless), active project, running tool windows and open programs.
- `shutdown_ghidra`: Save every open program with unsaved changes, then exit Ghidra (headless: stop the server and end the script).

## Router (multi-project)

Added by `ghidra-mcp`, the MCP server that sits in front of the per-project Ghidra instances.

- `list_ghidra_instances`: List the running Ghidra instances (one per project), and which one this session uses.
- `select_ghidra_project`: Bind this session to another running project; the other tools then reach that project.

