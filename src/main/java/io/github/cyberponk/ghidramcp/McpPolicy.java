package io.github.cyberponk.ghidramcp;

import java.util.ArrayList;
import java.util.List;
import java.util.Set;

import com.google.gson.JsonObject;

/**
 * Which tools are offered, and how they are annotated.
 *
 * <p>Tools that run arbitrary code, patch program bytes or delete project files are
 * "unsafe": they are hidden unless the "Enable unsafe tools" option is set or the environment
 * variable {@code GHIDRA_MCP_UNSAFE_TOOLS=1} is present. Text coming from the analyzed binary
 * (strings, decompiled code) can try to steer an agent, so these stay off by default.
 *
 * <p>When Ghidra was started by ghidra-ctl ({@code GHIDRA_MCP_AUTOLAUNCH=1}) each Ghidra process
 * serves exactly one project, so the tools that open, close or create projects are hidden too.
 * Without a GUI the cursor tools are hidden as well.
 */
final class McpPolicy {

    static final String UNSAFE_ENV = "GHIDRA_MCP_UNSAFE_TOOLS";

    static final Set<String> UNSAFE_TOOLS =
        Set.of("run_script", "write_bytes", "delete_project_file");

    static final Set<String> PROJECT_SWITCH_TOOLS =
        Set.of("open_project", "close_project", "create_project");

    /** Tools that read the user's cursor in a CodeBrowser: nothing to read without a GUI. */
    static final Set<String> GUI_ONLY_TOOLS = Set.of("get_current_address", "get_current_function");

    private static final Set<String> DESTRUCTIVE_TOOLS = Set.of("write_bytes", "run_script",
        "shutdown_ghidra", "close_project", "close_program", "clear_data");

    private static final Set<String> READ_ONLY_TOOLS = Set.of("decompile_function", "decompile_batch",
        "function_summary", "resolve_call_args", "emulate", "suggest_names_from_strings", "assemble", "find_code_caves",
        "find_sink_paths", "project_progress",
        "disassemble_function", "create_instruction_pattern", "search_instruction_pattern");

    private static volatile boolean unsafeOption;

    private McpPolicy() {
    }

    /** Records the tool option; the environment variable can only add permission, never remove it. */
    static void setUnsafeOption(boolean enabled) {
        unsafeOption = enabled;
    }

    static boolean unsafeEnabled() {
        return unsafeOption || "1".equals(System.getenv(UNSAFE_ENV));
    }

    static boolean managed() {
        return McpInstance.managed();
    }

    /** Names of the tools this policy hides right now. */
    static List<String> hiddenTools(boolean headless) {
        List<String> hidden = new ArrayList<>();
        if (!unsafeEnabled()) hidden.addAll(UNSAFE_TOOLS);
        if (managed()) hidden.addAll(PROJECT_SWITCH_TOOLS);
        if (headless) hidden.addAll(GUI_ONLY_TOOLS);
        hidden.sort(null);
        return hidden;
    }

    static void apply(McpServer mcp, boolean headless) {
        for (String name : hiddenTools(headless)) {
            mcp.removeTool(name);
        }
    }

    /** MCP tool annotations (hints for clients deciding whether to ask the user first). */
    static JsonObject annotations(String name) {
        boolean readOnly = READ_ONLY_TOOLS.contains(name) || name.startsWith("get_")
            || name.startsWith("list_") || name.startsWith("search_");
        JsonObject a = new JsonObject();
        a.addProperty("readOnlyHint", readOnly);
        if (!readOnly) {
            a.addProperty("destructiveHint",
                DESTRUCTIVE_TOOLS.contains(name) || name.startsWith("delete_"));
        }
        a.addProperty("openWorldHint", false);
        return a;
    }
}
