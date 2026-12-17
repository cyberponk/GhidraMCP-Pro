package io.github.cyberponk.ghidramcp;

import ghidra.framework.options.Options;
import ghidra.framework.plugintool.PluginTool;
import ghidra.util.Msg;

/** Option registration and runtime acquisition shared by both plugins. */
final class McpPluginSupport {

    static final String OPTION_CATEGORY_NAME = "GhidraMCP HTTP Server";
    static final String HOST_OPTION_NAME = "Server Host";
    static final String PORT_OPTION_NAME = "Server Port";
    static final String DEFAULT_HOST = "127.0.0.1";
    static final int DEFAULT_PORT = 8080;
    static final String UNSAFE_OPTION_NAME = "Enable unsafe tools";

    private McpPluginSupport() {
    }

    static void registerOptions(PluginTool tool) {
        Options options = tool.getOptions(OPTION_CATEGORY_NAME);
        options.registerOption(HOST_OPTION_NAME, DEFAULT_HOST, null,
            "The network interface address for the embedded HTTP server. "
                + "Use 127.0.0.1 for local-only access. Requires plugin reload to take effect.");
        options.registerOption(PORT_OPTION_NAME, DEFAULT_PORT, null,
            "The network port number the embedded HTTP server will listen on. "
                + "Requires Ghidra restart or plugin reload to take effect after changing.");
        options.registerOption(UNSAFE_OPTION_NAME, false, null,
            "Offer tools that run scripts, patch bytes, delete project files or exit Ghidra "
                + "(run_script, write_bytes, delete_project_file). Off by default "
                + "because text inside an analyzed binary could steer an agent into using them. "
                + "The environment variable GHIDRA_MCP_UNSAFE_TOOLS=1 also enables them. "
                + "Requires Ghidra restart.");
    }

    /** Acquires the shared runtime with this tool's host/port options. */
    static McpRuntime acquire(Object owner, PluginTool tool) {
        Options options = tool.getOptions(OPTION_CATEGORY_NAME);
        String configuredHost = options.getString(HOST_OPTION_NAME, DEFAULT_HOST).trim();
        String host = configuredHost.isEmpty() ? DEFAULT_HOST : configuredHost;
        // GHIDRA_MCP_PORT (set by ghidra-ctl, one port per Ghidra process) wins over the option,
        // so parallel Ghidra instances sharing one tool configuration do not collide.
        Integer envPort = McpInstance.portOverride();
        int port = envPort != null ? envPort : options.getInt(PORT_OPTION_NAME, DEFAULT_PORT);
        if (options.getBoolean(UNSAFE_OPTION_NAME, false)) {
            McpPolicy.setUnsafeOption(true);
        }
        try {
            return McpRuntime.acquire(owner, host, port, McpEnvironment::gui);
        }
        catch (Exception e) {
            Msg.error(owner, "Failed to start GhidraMCP server on " + host + ":" + port
                + ". Address or port might be unavailable.", e);
            return null;
        }
    }
}
