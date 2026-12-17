package io.github.cyberponk.ghidramcp;

import java.io.File;

import ghidra.GhidraApplicationLayout;
import ghidra.GhidraLaunchable;
import ghidra.base.project.GhidraProject;
import ghidra.framework.Application;
import ghidra.framework.HeadlessGhidraApplicationConfiguration;
import ghidra.util.Msg;

/**
 * Runs the GhidraMCP server for one project without a GUI (what ghidra-ctl starts by default):
 * {@code support/launch.sh fg jdk Ghidra-MCP <maxmem> "<vmargs>" io.github.cyberponk.ghidramcp.GhidraMcpServerLauncher
 * <project.gpr> [port] [host]}. The project is opened for writing (locked like in the GUI);
 * programs are opened later over MCP. Exits when shutdown_ghidra / ghidra-ctl close stops the
 * server, after saving.
 */
public class GhidraMcpServerLauncher implements GhidraLaunchable {

    @Override
    public void launch(GhidraApplicationLayout layout, String[] args) throws Exception {
        if (args.length < 1 || !args[0].endsWith(".gpr")) {
            System.err.println("usage: GhidraMcpServerLauncher <project.gpr> [port] [host]");
            System.exit(1);
        }
        File gpr = new File(args[0]).getAbsoluteFile();
        Integer port = args.length > 1 ? Integer.valueOf(args[1]) : McpInstance.portOverride();
        String host = args.length > 2 ? args[2] : "127.0.0.1";
        if (port == null) {
            System.err.println("no port: pass one or set " + McpInstance.PORT_ENV);
            System.exit(1);
        }
        if (!Application.isInitialized()) {
            Application.initializeApplication(layout, new HeadlessGhidraApplicationConfiguration());
        }
        String name = gpr.getName().substring(0, gpr.getName().length() - 4);
        GhidraProject project = GhidraProject.openProject(gpr.getParent(), name, false);
        int rc = 0;
        try {
            GhidraMcpHeadless.serve(project.getProject(), null, host, port, null);
        }
        catch (Exception e) {
            Msg.error(GhidraMcpServerLauncher.class, "GhidraMCP headless server failed", e);
            rc = 1;
        }
        finally {
            project.close();
        }
        System.exit(rc);
    }
}
