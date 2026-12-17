package io.github.cyberponk.ghidramcp;

import java.io.File;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import javax.swing.Timer;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.sun.net.httpserver.Filter;
import com.sun.net.httpserver.HttpContext;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import ghidra.framework.Application;
import ghidra.framework.main.AppInfo;
import ghidra.framework.model.Project;
import ghidra.framework.model.ProjectLocator;
import ghidra.framework.plugintool.PluginTool;
import ghidra.program.model.listing.Program;
import ghidra.util.Msg;
import ghidra.util.Swing;

/**
 * Support for running several Ghidra instances side by side, one project each, driven by
 * ghidra-ctl and the ghidra-mcp router:
 *
 * <ul>
 * <li>port from {@code GHIDRA_MCP_PORT} (one port per Ghidra process);</li>
 * <li>an instance registry file ({@code <state>/instances/port-N.json}: pid, port, project, .gpr)
 * kept up to date while the project changes;</li>
 * <li>readiness: when ghidra-ctl launches the CodeBrowser automatically, requests are answered
 * with 503 until that window has finished starting (an MCP request that opens a program while
 * the tool is still being built can deadlock the Swing thread);</li>
 * <li>a project guard: a request carrying {@code X-Ghidra-Project: <path.gpr>} is refused with 409
 * when this Ghidra has another project open, so a session can never edit the wrong project;</li>
 * <li>a Host header check (DNS rebinding) on top of the Origin filter;</li>
 * <li>{@code /control/health}, {@code /control/programs}, {@code /control/save},
 * {@code /control/shutdown} for ghidra-ctl,
 * independent of which MCP tools are enabled.</li>
 * </ul>
 */
final class McpInstance {

    static final String PROJECT_HEADER = "X-Ghidra-Project";
    static final String PORT_ENV = "GHIDRA_MCP_PORT";
    static final String AUTOLAUNCH_ENV = "GHIDRA_MCP_AUTOLAUNCH";
    static final String STATE_DIR_ENV = "GHIDRA_MCP_STATE_DIR";
    static final String MINIMIZED_ENV = "GHIDRA_MCP_MINIMIZED";

    private static final Gson GSON = new GsonBuilder().disableHtmlEscaping().serializeNulls().create();

    static volatile boolean ready; // package-private for tests
    private static McpRuntime runtime;
    private static Timer watcher;
    private static Path registryFile;
    private static String registeredGpr;
    private static int stableTicks;

    private McpInstance() {
    }

    // ------------------------------------------------------------------
    // Configuration
    // ------------------------------------------------------------------

    /** True when Ghidra was started by ghidra-ctl (one project per process, auto CodeBrowser). */
    static boolean managed() {
        return "1".equals(System.getenv(AUTOLAUNCH_ENV));
    }

    /** True when ghidra-ctl asked for minimized windows ({@code GHIDRA_MCP_MINIMIZED=1}). */
    static boolean startMinimized() {
        return managed() && "1".equals(System.getenv(MINIMIZED_ENV));
    }

    /** Port from {@code GHIDRA_MCP_PORT}, or null when unset/invalid. */
    static Integer portOverride() {
        String env = System.getenv(PORT_ENV);
        if (env == null || env.isBlank()) return null;
        try {
            return Integer.parseInt(env.strip());
        }
        catch (NumberFormatException e) {
            Msg.warn(McpInstance.class, "Ignoring invalid " + PORT_ENV + ": " + env);
            return null;
        }
    }

    static Path registryDirectory() {
        String override = System.getenv(STATE_DIR_ENV);
        if (override != null && !override.isBlank()) {
            return Paths.get(override, "instances");
        }
        String xdg = System.getenv("XDG_STATE_HOME");
        Path base = (xdg != null && !xdg.isBlank()) ? Paths.get(xdg)
            : Paths.get(System.getProperty("user.home"), ".local", "state");
        return base.resolve("ghidra-mcp").resolve("instances");
    }

    static boolean isReady() {
        return ready;
    }

    // ------------------------------------------------------------------
    // Lifecycle (called by McpRuntime)
    // ------------------------------------------------------------------

    static synchronized void start(McpRuntime rt) {
        runtime = rt;
        stableTicks = 0;
        if (rt.environment().isHeadless()) {
            ready = true;
            // announce it like a GUI instance, so ghidra-ctl can find (and close) it
            register(currentGpr());
            return;
        }
        ready = false;
        Swing.runLater(() -> {
            synchronized (McpInstance.class) {
                if (runtime != rt) return;
                watcher = new Timer(500, e -> tick());
                watcher.start();
            }
        });
    }

    static synchronized void stop() {
        if (watcher != null) {
            watcher.stop();
            watcher = null;
        }
        unregister();
        runtime = null;
        ready = false;
    }

    /** Runs on the Swing thread every 500 ms while the server is up. */
    private static synchronized void tick() {
        if (runtime == null) return;
        if (!ready) {
            stableTicks = startupComplete() ? stableTicks + 1 : 0;
            if (stableTicks < 2) return;
            ready = true;
            Msg.info(McpInstance.class, "GhidraMCP ready on port " + runtime.port());
        }
        String gpr = currentGpr();
        if (gpr == null ? registeredGpr != null || registryFile == null : !gpr.equals(registeredGpr)) {
            register(gpr);
        }
    }

    /** A project is open and, when the CodeBrowser is launched for us, its window is up. */
    private static boolean startupComplete() {
        Project project = AppInfo.getActiveProject();
        if (project == null) return !managed();
        if (!managed()) return true;
        for (PluginTool t : runtime.environment().runningTools()) {
            if (t.getToolFrame() != null && t.getToolFrame().isShowing()) return true;
        }
        return false;
    }

    // ------------------------------------------------------------------
    // Registry
    // ------------------------------------------------------------------

    static String canonical(File f) {
        try {
            return f.getCanonicalPath();
        }
        catch (IOException e) {
            return f.getAbsolutePath();
        }
    }

    static Project project() {
        return runtime == null ? AppInfo.getActiveProject() : runtime.environment().project();
    }

    static String currentGpr() {
        Project p = project();
        return p == null ? null : canonical(p.getProjectLocator().getMarkerFile());
    }

    static Map<String, Object> identity() {
        Map<String, Object> m = new LinkedHashMap<>();
        Project p = project();
        if (p == null) {
            m.put("project", null);
            m.put("project_dir", null);
            m.put("gpr", null);
            return m;
        }
        ProjectLocator loc = p.getProjectLocator();
        m.put("project", p.getName());
        m.put("project_dir", canonical(new File(loc.getLocation())));
        m.put("gpr", canonical(loc.getMarkerFile()));
        return m;
    }

    private static void register(String gpr) {
        Map<String, Object> entry = new LinkedHashMap<>();
        entry.put("pid", ProcessHandle.current().pid());
        entry.put("port", runtime.port());
        entry.put("protocol", "mcp");
        entry.put("mcp_path", "/mcp");
        entry.put("plugin_version", McpRuntime.VERSION);
        entry.put("ghidra_version", Application.getApplicationVersion());
        entry.put("install_dir", Application.getInstallationDirectory().getAbsolutePath());
        entry.put("started_ms", runtime.startedAt());
        entry.put("managed", managed());
        entry.put("headless", runtime.environment().isHeadless());
        entry.putAll(identity());
        try {
            Path dir = registryDirectory();
            Files.createDirectories(dir);
            Path file = dir.resolve("port-" + runtime.port() + ".json");
            Path tmp = Files.createTempFile(dir, ".port-" + runtime.port(), ".tmp");
            Files.writeString(tmp, GSON.toJson(entry), StandardCharsets.UTF_8);
            try {
                Files.move(tmp, file, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
            }
            catch (AtomicMoveNotSupportedException e) {
                Files.move(tmp, file, StandardCopyOption.REPLACE_EXISTING);
            }
            registryFile = file;
            registeredGpr = gpr;
        }
        catch (IOException e) {
            Msg.warn(McpInstance.class, "Could not write the GhidraMCP instance registry", e);
            registryFile = null;
            registeredGpr = null;
        }
    }

    /** Deletes the registry entry, but only if it still belongs to this process. */
    private static void unregister() {
        Path file = registryFile;
        registryFile = null;
        registeredGpr = null;
        if (file == null) return;
        try {
            Map<?, ?> m = GSON.fromJson(Files.readString(file, StandardCharsets.UTF_8), Map.class);
            Object pid = m == null ? null : m.get("pid");
            if (pid instanceof Number && ((Number) pid).longValue() == ProcessHandle.current().pid()) {
                Files.deleteIfExists(file);
            }
        }
        catch (Exception e) {
            // already gone or unreadable: nothing to clean up
        }
    }

    // ------------------------------------------------------------------
    // HTTP: guards and control endpoints
    // ------------------------------------------------------------------

    /** Adds the Host check, readiness gate and project guard to the /mcp context. */
    static void guardMcp(HttpContext ctx) {
        ctx.getFilters().add(filter(true, true));
    }

    static void registerControl(HttpServer server) {
        HttpContext ctx = server.createContext("/control/", McpInstance::handleControl);
        ctx.getFilters().add(McpServer.originFilter());
        ctx.getFilters().add(filter(false, false));
    }

    private static Filter filter(boolean jsonRpc, boolean gateReadiness) {
        return new Filter() {
            @Override
            public void doFilter(HttpExchange ex, Chain chain) throws IOException {
                if (!hostAllowed(ex)) {
                    reject(ex, 403, jsonRpc, "FORBIDDEN", "Host header not allowed");
                    return;
                }
                if (gateReadiness && !ready) {
                    reject(ex, 503, jsonRpc, "NOT_READY",
                        "Ghidra is still starting (CodeBrowser not up yet); retry in a few seconds");
                    return;
                }
                String wrong = wrongProject(ex);
                if (wrong != null) {
                    reject(ex, 409, jsonRpc, "WRONG_PROJECT", wrong);
                    return;
                }
                chain.doFilter(ex);
            }

            @Override
            public String description() {
                return "GhidraMCP host check, readiness gate and project guard";
            }
        };
    }

    /** Loopback servers accept only loopback Host names (defeats DNS rebinding). */
    static boolean hostAllowed(HttpExchange ex) {
        return hostAllowed(runtime == null ? "127.0.0.1" : runtime.host(),
            ex.getRequestHeaders().getFirst("Host"));
    }

    static boolean hostAllowed(String serverHost, String host) {
        if (!isLoopback(serverHost)) return true; // bound to a real interface on purpose
        if (host == null) return true; // HTTP/1.0 clients; browsers always send Host
        host = host.trim().toLowerCase();
        String name = host.startsWith("[") ? host.substring(0, host.indexOf(']') + 1)
            : host.contains(":") ? host.substring(0, host.lastIndexOf(':')) : host;
        return name.equals("127.0.0.1") || name.equals("localhost") || name.equals("[::1]");
    }

    private static boolean isLoopback(String host) {
        return host.equals("127.0.0.1") || host.equals("localhost") || host.equals("::1");
    }

    /** Error text when the request names another project than the open one, else null. */
    /** Path equality as the file system sees it: case-insensitive on Windows. */
    static boolean samePath(String a, String b) {
        if (a == null || b == null) return false;
        return File.separatorChar == '\\' ? a.equalsIgnoreCase(b) : a.equals(b);
    }

    static String wrongProject(HttpExchange ex) {
        String expected = ex.getRequestHeaders().getFirst(PROJECT_HEADER);
        if (expected == null || expected.isBlank()) return null;
        String want = canonical(new File(expected.strip()));
        String have = currentGpr();
        if (samePath(want, have)) return null;
        return "This Ghidra (port " + (runtime == null ? "?" : runtime.port()) + ") has "
            + (have == null ? "no project open" : "project " + have + " open")
            + ", but the request is for " + want + ".";
    }

    private static void reject(HttpExchange ex, int status, boolean jsonRpc, String code,
            String message) throws IOException {
        Map<String, Object> body = new LinkedHashMap<>();
        if (jsonRpc) {
            Map<String, Object> err = new LinkedHashMap<>();
            err.put("code", -32000);
            err.put("message", code + ": " + message);
            err.put("data", Map.of("code", code));
            body.put("jsonrpc", "2.0");
            body.put("id", null);
            body.put("error", err);
        }
        else {
            body = fail(code, message);
        }
        send(ex, status, body);
    }

    private static Map<String, Object> ok(Object data) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("success", true);
        m.put("data", data);
        return m;
    }

    private static Map<String, Object> fail(String code, String message) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("success", false);
        m.put("error", Map.of("code", code, "message", message));
        return m;
    }

    private static void send(HttpExchange ex, int status, Object body) throws IOException {
        byte[] bytes = GSON.toJson(body).getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().set("Content-Type", "application/json; charset=utf-8");
        ex.sendResponseHeaders(status, bytes.length);
        try (OutputStream os = ex.getResponseBody()) {
            os.write(bytes);
        }
        ex.close();
    }

    private static void handleControl(HttpExchange ex) throws IOException {
        try {
            String path = ex.getRequestURI().getPath();
            String method = ex.getRequestMethod().toUpperCase();
            String query = ex.getRequestURI().getRawQuery();
            if (method.equals("POST")) {
                String body = new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
                query = query == null || query.isEmpty() ? body : query + "&" + body;
            }
            boolean force = query != null && query.matches("(^|.*&)force=(1|true)(&.*|$)");
            if (path.equals("/control/health")) {
                send(ex, 200, ok(health()));
            }
            else if (path.equals("/control/programs")) {
                send(ex, 200, ok(projectPrograms()));
            }
            else if (path.equals("/control/save")) {
                if (!method.equals("POST")) { send(ex, 405, fail("METHOD", "POST only")); return; }
                if (!ready) { send(ex, 503, fail("NOT_READY", "Ghidra is still starting")); return; }
                Map<String, Object> r = saveAll();
                boolean failed = !((List<?>) r.get("failed")).isEmpty();
                send(ex, 200, failed ? withData(fail("SAVE_FAILED", "Some programs could not be saved"), r) : ok(r));
            }
            else if (path.equals("/control/show")) {
                if (!method.equals("POST")) { send(ex, 405, fail("METHOD", "POST only")); return; }
                boolean headless = runtime != null && runtime.environment().isHeadless();
                Map<String, Object> r = new LinkedHashMap<>();
                r.put("headless", headless);
                r.put("shown", headless ? 0 : Swing.runNow(WindowMinimizer::showAll));
                send(ex, 200, ok(r));
            }
            else if (path.equals("/control/shutdown")) {
                if (!method.equals("POST")) { send(ex, 405, fail("METHOD", "POST only")); return; }
                send(ex, 200, shutdown(force));
            }
            else {
                send(ex, 404, fail("NOT_FOUND", "Unknown control endpoint " + path));
            }
        }
        catch (Exception e) {
            Msg.error(McpInstance.class, "GhidraMCP control request failed", e);
            send(ex, 500, fail("INTERNAL", String.valueOf(e)));
        }
    }

    private static Map<String, Object> withData(Map<String, Object> m, Object data) {
        m.put("data", data);
        return m;
    }

    private static String ghidraVersion() {
        return Application.isInitialized() ? Application.getApplicationVersion() : null;
    }

    static Map<String, Object> health() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("ready", ready);
        m.put("pid", ProcessHandle.current().pid());
        m.put("port", runtime == null ? null : runtime.port());
        m.put("protocol", "mcp");
        m.put("plugin_version", McpRuntime.VERSION);
        m.put("ghidra_version", ghidraVersion());
        m.put("headless", runtime != null && runtime.environment().isHeadless());
        m.put("managed", managed());
        m.put("unsafe_tools", McpPolicy.unsafeEnabled());
        m.put("hidden_tools", McpPolicy.hiddenTools(runtime != null && runtime.environment().isHeadless()));
        m.putAll(identity());
        List<Map<String, Object>> programs = new ArrayList<>();
        if (runtime != null) {
            for (McpEnvironment.OpenProgram op : runtime.environment().openPrograms()) {
                Map<String, Object> p = new LinkedHashMap<>();
                p.put("path", op.program.getDomainFile().getPathname());
                p.put("location", op.location());
                p.put("current", op.current);
                p.put("unsaved", op.program.isChanged());
                programs.add(p);
            }
        }
        m.put("programs", programs);
        return m;
    }

    /** Project paths of every program file in the open project (recursive). */
    static List<String> projectPrograms() {
        List<String> out = new ArrayList<>();
        Project p = project();
        if (p != null) collectPrograms(p.getProjectData().getRootFolder(), out);
        return out;
    }

    private static void collectPrograms(ghidra.framework.model.DomainFolder folder, List<String> out) {
        for (ghidra.framework.model.DomainFile f : folder.getFiles()) {
            if ("Program".equals(f.getContentType())) out.add(f.getPathname());
        }
        for (ghidra.framework.model.DomainFolder sub : folder.getFolders()) {
            collectPrograms(sub, out);
        }
    }

    /** Saves every open program (windows and background); reports saved/unchanged/failed. */
    static Map<String, Object> saveAll() {
        List<String> saved = new ArrayList<>();
        List<String> unchanged = new ArrayList<>();
        List<Map<String, String>> failed = new ArrayList<>();
        if (runtime != null) {
            for (McpEnvironment.OpenProgram op : runtime.environment().openPrograms()) {
                Program p = op.program;
                String path = p.getDomainFile().getPathname();
                if (!p.isChanged()) {
                    unchanged.add(path);
                    continue;
                }
                try {
                    if (p.getDomainFile().isReadOnly() || !p.getDomainFile().canSave()) {
                        throw new IOException("not saveable (read-only or not checked out)");
                    }
                    p.getDomainFile().save(ghidra.util.task.TaskMonitor.DUMMY);
                    saved.add(path);
                }
                catch (Exception e) {
                    failed.add(Map.of("program", path, "error", String.valueOf(e.getMessage())));
                }
            }
        }
        Map<String, Object> r = new LinkedHashMap<>();
        r.put("status", !failed.isEmpty() ? "failed" : saved.isEmpty() ? "unchanged" : "saved");
        r.put("saved", saved);
        r.put("unchanged", unchanged);
        r.put("failed", failed);
        r.putAll(identity());
        return r;
    }

    /** Changed programs that analyzeHeadless opened for its script (it saves or discards them). */
    private static List<String> scriptPrograms() {
        List<String> out = new ArrayList<>();
        if (runtime == null) return out;
        for (McpEnvironment.OpenProgram op : runtime.environment().openPrograms()) {
            if (op.program.isChanged() && GhidraMcpHeadless.isScriptProgram(op.program)) {
                out.add(op.program.getDomainFile().getPathname());
            }
        }
        return out;
    }

    /**
     * Saves everything, then exits Ghidra (all of its windows). Without {@code force} nothing
     * happens when a program could not be saved; with it, those unsaved changes are discarded.
     * Used by ghidra-ctl close (control/shutdown) and the shutdown_ghidra tool. The program that
     * analyzeHeadless opened for its script never blocks: analyzeHeadless itself saves it (or
     * discards it, with -readOnly) when the script ends.
     */
    static Map<String, Object> shutdown(boolean force) {
        Map<String, Object> saved = saveAll();
        List<String> scriptOwned = scriptPrograms();
        boolean failed = ((List<?>) saved.get("failed")).stream()
            .anyMatch(f -> !scriptOwned.contains(((Map<?, ?>) f).get("program")));
        if (failed && !force) {
            return withData(fail("CONFLICT", "Not exiting: some programs could not be saved "
                + "(use force to discard their changes)"), saved);
        }
        boolean headless = runtime != null && runtime.environment().isHeadless();
        Thread t = new Thread(() -> {
            try {
                Thread.sleep(500);
            }
            catch (InterruptedException e) {
                return;
            }
            if (headless) {
                GhidraMcpHeadless.requestStop();
            }
            else if (failed) {
                Msg.info(McpInstance.class, "GhidraMCP: forced exit, discarding unsaved changes");
                System.exit(0);
            }
            else {
                Swing.runLater(AppInfo::exitGhidra);
            }
        }, "GhidraMCP-control-shutdown");
        t.setDaemon(true);
        t.start();
        Map<String, Object> data = new LinkedHashMap<>(saved);
        if (!scriptOwned.isEmpty()) data.put("left_to_analyze_headless", scriptOwned);
        data.put("exiting", true);
        data.put("pid", ProcessHandle.current().pid());
        return ok(data);
    }
}
