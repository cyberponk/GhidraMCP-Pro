package io.github.cyberponk.ghidramcp;

import javax.swing.Timer;

import ghidra.framework.main.AppInfo;
import ghidra.framework.main.ApplicationLevelOnlyPlugin;
import ghidra.framework.main.FrontEndTool;
import ghidra.framework.main.UtilityPluginPackage;
import ghidra.framework.model.Project;
import ghidra.framework.model.ProjectListener;
import ghidra.framework.model.ToolServices;
import ghidra.framework.model.ToolTemplate;
import ghidra.framework.plugintool.Plugin;
import ghidra.framework.plugintool.PluginInfo;
import ghidra.framework.plugintool.PluginTool;
import ghidra.framework.plugintool.util.PluginStatus;
import ghidra.util.Msg;

/**
 * Project-window plugin for Ghidra started by ghidra-ctl ({@code GHIDRA_MCP_AUTOLAUNCH=1}): it runs
 * the GhidraMCP server for the whole process (on {@code GHIDRA_MCP_PORT}) and, once the project
 * has opened without any tool running, launches the default tool (CodeBrowser) so the user sees
 * the project without double-clicking anything. Ghidra started by hand is not affected.
 *
 * <p>It is in the Utility package, which the project window always loads, so no manual
 * "Configure" step is needed (unlike {@link GhidraMCPServerPlugin}, which stays opt-in).
 */
@PluginInfo(
    status = PluginStatus.RELEASED,
    packageName = UtilityPluginPackage.NAME,
    category = "Utility",
    shortDescription = "GhidraMCP launcher",
    description = "When Ghidra is started by ghidra-ctl, runs the GhidraMCP server and opens the "
        + "CodeBrowser for the project automatically."
)
public class GhidraMCPLauncherPlugin extends Plugin
        implements ApplicationLevelOnlyPlugin, ProjectListener {

    private static final int SETTLE_DELAY_MS = 3000;

    private final boolean enabled = McpInstance.managed();
    private Project handled;
    private boolean acquired;

    public GhidraMCPLauncherPlugin(PluginTool tool) {
        super(tool);
        if (enabled) {
            McpPluginSupport.registerOptions(tool);
        }
    }

    @Override
    protected void init() {
        super.init();
        if (!enabled) {
            return;
        }
        if (McpInstance.startMinimized()) {
            WindowMinimizer.install();
        }
        acquired = McpPluginSupport.acquire(this, tool) != null;
        if (tool instanceof FrontEndTool) {
            ((FrontEndTool) tool).addProjectListener(this);
        }
        Project active = AppInfo.getActiveProject();
        if (active != null) {
            schedule(active);
        }
    }

    @Override
    protected void dispose() {
        if (tool instanceof FrontEndTool) {
            ((FrontEndTool) tool).removeProjectListener(this);
        }
        if (acquired) {
            McpRuntime.release(this);
            acquired = false;
        }
        super.dispose();
    }

    @Override
    public void projectOpened(Project project) {
        schedule(project);
    }

    @Override
    public void projectClosed(Project project) {
        if (handled == project) {
            handled = null;
        }
    }

    /** Gives Ghidra time to restore the tools that were running when the project was closed. */
    private void schedule(Project project) {
        Timer timer = new Timer(SETTLE_DELAY_MS, e -> ensureTool(project));
        timer.setRepeats(false);
        timer.start();
    }

    private void ensureTool(Project project) {
        if (project != AppInfo.getActiveProject() || handled == project) {
            return;
        }
        handled = project;
        if (project.getToolManager().getRunningTools().length > 0) {
            return;
        }
        ToolServices services = project.getToolServices();
        ToolTemplate template = services.getDefaultToolTemplate("Program");
        String toolName = template != null ? template.getName() : "CodeBrowser";
        Msg.info(this, "GhidraMCP: launching " + toolName + " for project " + project.getName());
        if (services.launchTool(toolName, java.util.List.of()) == null) {
            Msg.warn(this, "GhidraMCP: could not launch " + toolName);
        }
    }
}
