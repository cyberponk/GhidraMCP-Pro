package io.github.cyberponk.ghidramcp;

import java.net.InetSocketAddress;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.sun.net.httpserver.HttpContext;
import com.sun.net.httpserver.HttpServer;

import junit.framework.TestCase;

/** Host check, readiness gate, project guard and tool policy (no Ghidra project needed). */
public class McpInstanceTest extends TestCase {

    private HttpServer http;
    private int port;

    @Override
    protected void setUp() throws Exception {
        McpServer mcp = new McpServer("test", "0.1", null);
        mcp.tool("list_things", "List things").handler(a -> "a\nb");
        mcp.tool("run_script", "Runs code").handler(a -> "ran");
        mcp.tool("delete_symbol", "Deletes").handler(a -> "deleted");
        McpPolicy.apply(mcp, false);
        http = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        HttpContext ctx = http.createContext("/mcp", mcp);
        ctx.getFilters().add(McpServer.originFilter());
        McpInstance.guardMcp(ctx);
        McpInstance.registerControl(http);
        http.start();
        port = http.getAddress().getPort();
        McpInstance.ready = true;
    }

    @Override
    protected void tearDown() {
        http.stop(0);
        McpInstance.ready = false;
    }

    private int[] status = new int[1];

    private final java.net.http.HttpClient client = java.net.http.HttpClient.newHttpClient();

    private JsonObject post(String path, String body, String... headers) throws Exception {
        // java.net.http allows setting Origin (HttpURLConnection silently drops it)
        java.net.http.HttpRequest.Builder b = java.net.http.HttpRequest
            .newBuilder(java.net.URI.create("http://127.0.0.1:" + port + path))
            .header("Content-Type", "application/json")
            .POST(java.net.http.HttpRequest.BodyPublishers.ofString(body));
        for (int i = 0; i + 1 < headers.length; i += 2) b.header(headers[i], headers[i + 1]);
        java.net.http.HttpResponse<String> r =
            client.send(b.build(), java.net.http.HttpResponse.BodyHandlers.ofString());
        status[0] = r.statusCode();
        String text = r.body();
        return text.startsWith("{") ? JsonParser.parseString(text).getAsJsonObject() : null;
    }

    private static final String LIST = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}";

    public void testHostCheck() {
        assertTrue(McpInstance.hostAllowed("127.0.0.1", "127.0.0.1:8090"));
        assertTrue(McpInstance.hostAllowed("127.0.0.1", "localhost:8090"));
        assertTrue(McpInstance.hostAllowed("127.0.0.1", "[::1]:8090"));
        assertTrue(McpInstance.hostAllowed("127.0.0.1", null));
        assertFalse(McpInstance.hostAllowed("127.0.0.1", "evil.example:8090"));
        assertFalse(McpInstance.hostAllowed("127.0.0.1", "127.0.0.1.evil.example"));
        assertTrue(McpInstance.hostAllowed("0.0.0.0", "anything:1"));
    }

    public void testUnsafeToolsHiddenAndAnnotated() throws Exception {
        JsonObject r = post("/mcp", LIST);
        assertEquals(200, status[0]);
        String tools = r.getAsJsonObject("result").getAsJsonArray("tools").toString();
        assertTrue(tools.contains("list_things"));
        assertTrue(tools.contains("delete_symbol"));
        assertFalse("run_script must be hidden by default", tools.contains("run_script"));
        JsonObject first = r.getAsJsonObject("result").getAsJsonArray("tools").get(0).getAsJsonObject();
        assertTrue(first.getAsJsonObject("annotations").get("readOnlyHint").getAsBoolean());
        assertTrue(McpPolicy.annotations("delete_symbol").get("destructiveHint").getAsBoolean());
        assertFalse(McpPolicy.annotations("rename_function").get("destructiveHint").getAsBoolean());
    }

    public void testNotReadyIs503() throws Exception {
        McpInstance.ready = false;
        JsonObject r = post("/mcp", LIST);
        assertEquals(503, status[0]);
        assertTrue(r.getAsJsonObject("error").get("message").getAsString().startsWith("NOT_READY"));
        post("/control/health", "");
        assertEquals("health answers while starting", 200, status[0]);
    }

    public void testWrongProjectIs409() throws Exception {
        JsonObject r = post("/mcp", LIST, McpInstance.PROJECT_HEADER, "/nowhere/Other.gpr");
        assertEquals(409, status[0]);
        assertTrue(r.getAsJsonObject("error").get("message").getAsString().startsWith("WRONG_PROJECT"));
        post("/mcp", LIST);
        assertEquals("no header, no check", 200, status[0]);
    }

    public void testForeignOriginAndHostRejected() throws Exception {
        post("/mcp", LIST, "Origin", "http://evil.example");
        assertEquals(403, status[0]);
        post("/control/save", "", "Origin", "http://evil.example");
        assertEquals(403, status[0]);
    }
}
