package io.github.cyberponk.ghidramcp;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import ghidra.framework.Application;
import ghidra.framework.model.Project;
import ghidra.framework.plugintool.PluginTool;

/** Server metadata and shutdown. */
final class ServerTools {

    private final McpEnvironment env;
    private final McpRuntime runtime;

    ServerTools(McpEnvironment env, McpRuntime runtime) {
        this.env = env;
        this.runtime = runtime;
    }

    void register(McpServer mcp) {
        mcp.tool("get_server_info",
                "Describe the GhidraMCP server: plugin and Ghidra versions, mode (GUI/headless), "
                    + "active project, running tool windows and open programs.")
            .handler(a -> serverInfo());

        mcp.tool("shutdown_ghidra",
                "Save every open program with unsaved changes, then exit Ghidra (headless: stop "
                    + "the server and end the script). Refuses, and keeps running, when a program "
                    + "could not be saved, unless force=true, which then discards only the changes "
                    + "that could not be saved. Saving always comes first.")
            .optBoolean("force", false,
                "Exit even if some programs could not be saved (their changes are lost)")
            .handler(a -> shutdown(a.bool("force")));
    }

    private String serverInfo() {
        StringBuilder sb = new StringBuilder();
        sb.append("GhidraMCP-Pro ").append(McpRuntime.VERSION)
            .append(" on Ghidra ").append(Application.getApplicationVersion())
            .append(" ").append(Application.getApplicationReleaseName()).append('\n');
        sb.append("Mode: ").append(env.isHeadless() ? "headless" : "GUI").append('\n');
        sb.append("Server: http://").append(runtime.host()).append(':').append(runtime.port())
            .append("/mcp (started ").append(Instant.ofEpochMilli(runtime.startedAt())).append(")\n");
        sb.append("Server owners: ").append(McpRuntime.ownerSummary()).append('\n');
        Project project = env.project();
        sb.append("Project: ").append(project == null ? "(none)"
            : project.getName() + " at " + project.getProjectLocator().getProjectDir()).append('\n');
        List<PluginTool> tools = env.runningTools();
        sb.append("Tool windows: ");
        if (tools.isEmpty()) {
            sb.append("(none)");
        }
        else {
            List<String> names = new ArrayList<>();
            for (PluginTool t : tools) names.add(t.getName());
            sb.append(String.join(", ", names));
        }
        sb.append('\n');
        List<McpEnvironment.OpenProgram> programs = env.openPrograms();
        sb.append("Open programs: ").append(programs.size()).append('\n');
        for (McpEnvironment.OpenProgram op : programs) {
            sb.append("  ").append(op.program.getDomainFile().getPathname())
                .append(" [").append(op.location()).append(']')
                .append(op.current ? " (current)" : "")
                .append(op.program.isChanged() ? " (unsaved changes)" : "").append('\n');
        }
        return sb.toString().trim();
    }

    private String shutdown(boolean force) throws Exception {
        Map<String, Object> r = McpInstance.shutdown(force);
        Object data = r.get("data");
        Map<?, ?> d = data instanceof Map ? (Map<?, ?>) data : Map.of();
        StringBuilder sb = new StringBuilder();
        if (!Boolean.TRUE.equals(r.get("success"))) {
            sb.append("Not exiting: some programs could not be saved");
            appendShutdownDetail(sb, d);
            sb.append("\nNothing was discarded. Pass force=true to exit anyway and lose those changes.");
            throw McpSupport.fail(sb.toString());
        }
        sb.append(env.isHeadless() ? "Headless server stopping" : "Ghidra is exiting");
        appendShutdownDetail(sb, d);
        return sb.toString();
    }

    private static void appendShutdownDetail(StringBuilder sb, Map<?, ?> d) {
        for (String key : List.of("saved", "unchanged")) {
            Object v = d.get(key);
            if (v instanceof List && !((List<?>) v).isEmpty()) {
                sb.append("\n").append(key).append(": ").append(String.join(", ",
                    ((List<?>) v).stream().map(String::valueOf).toList()));
            }
        }
        Object failed = d.get("failed");
        Object script = d.get("left_to_analyze_headless");
        List<?> scriptOwned = script instanceof List ? (List<?>) script : List.of();
        if (failed instanceof List) {
            for (Object f : (List<?>) failed) {
                if (f instanceof Map && !scriptOwned.contains(((Map<?, ?>) f).get("program"))) {
                    Map<?, ?> m = (Map<?, ?>) f;
                    sb.append("\nnot saved: ").append(m.get("program")).append(" (").append(m.get("error"))
                        .append(')');
                }
            }
        }
        if (!scriptOwned.isEmpty()) {
            sb.append("\nleft to analyzeHeadless (it saves the script's program, or discards it with "
                + "-readOnly): ").append(String.join(", ",
                ((List<?>) script).stream().map(String::valueOf).toList()));
        }
    }
}
