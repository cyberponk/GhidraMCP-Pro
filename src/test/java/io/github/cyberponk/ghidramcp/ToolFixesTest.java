package io.github.cyberponk.ghidramcp;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import junit.framework.TestCase;

/** Fixes from the 2026-12-08 test against a cJSON build (see issues/). */
public class ToolFixesTest extends TestCase {

    private static String norm(String proto) {
        return FunctionEditTools.normalizePrototype(proto, new StringBuilder());
    }

    public void testPrototypeStarNextToNameMovesToType() {
        assertEquals("char* cJSON_Print(cJSON* item)", norm("char *cJSON_Print(const cJSON *item);"));
        assertEquals("char** f(int a)", norm("char **f(int a)"));
        assertEquals("int foo(char *buf, int len)", norm("int foo(char *buf, int len)")); // parser accepts it
        assertEquals("void f(void)", norm("void f(void)"));
    }

    public void testPrototypeQualifiersAreDroppedAndNoted() {
        StringBuilder notes = new StringBuilder();
        String p = FunctionEditTools.normalizePrototype(
            "const unsigned char *g(volatile int *restrict p, const char * const s)", notes);
        assertEquals("unsigned char* g(int* p, char* s)", p);
        assertTrue(notes.toString(), notes.toString().contains("const, restrict, volatile"));
    }

    public void testCheckedTurnsFailureRepliesIntoToolErrors() {
        assertEquals("Function created: f at 1000", McpSupport.checked("Function created: f at 1000"));
        assertEquals("Function already exists: f at 1000", McpSupport.checked("Function already exists: f at 1000"));
        for (String bad : new String[] {"Failed to set function prototype: x", "Error: no data defined at 0x1",
                "Address is not in program memory: 00000010", "Address is required", "JSON body is required",
                "Rename batch must not be empty", "Create function interrupted",
                "Only 1 contiguous instruction(s) are defined from 1000"}) {
            try {
                McpSupport.checked(bad);
                fail("not flagged: " + bad);
            }
            catch (McpServer.InvalidArgumentException e) {
                assertEquals(bad, e.getMessage());
            }
        }
    }

    public void testCheckedHandlerSetsIsError() {
        McpServer server = new McpServer("t", "1", "");
        server.tool("legacy", "old style").checkedHandler(a -> "Cannot create function at 10: nope");
        JsonObject r = JsonParser.parseString(server.handlePayload(
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"legacy\"}}"))
            .getAsJsonObject().getAsJsonObject("result");
        assertTrue(r.get("isError").getAsBoolean());
    }

    public void testFunctionAliasMapsToEachToolsParameters() {
        McpServer server = new McpServer("t", "1", "");
        server.tool("by_pair", "x").optString("name", "", "Function name").optString("address", "", "Address")
            .handler(a -> a.str("name") + "|" + a.str("address"));
        server.tool("by_fn", "x").optString("function_name", "", "n").optString("function_address", "", "a")
            .handler(a -> a.str("function_name") + "|" + a.str("function_address"));
        server.tool("addr_only", "x").string("function_address", "Function address or name")
            .handler(a -> a.str("function_address"));
        server.tool("new_name", "x").optString("name", "", "New label name").optString("address", "", "Address")
            .handler(a -> a.str("name") + "|" + a.str("address"));
        assertEquals("main|", text(server, "by_pair", "main"));
        assertEquals("|0x401000", text(server, "by_pair", "0x401000"));
        assertEquals("main|", text(server, "by_fn", "main"));
        assertEquals("|0x10", text(server, "by_fn", "0x10"));
        assertEquals("main", text(server, "addr_only", "main"));
        assertEquals("|", text(server, "new_name", "main")); // 'name' there is not a function selector
    }

    private static String text(McpServer server, String tool, String function) {
        JsonObject r = JsonParser.parseString(server.handlePayload(
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"" + tool
                + "\",\"arguments\":{\"function\":\"" + function + "\"}}}"))
            .getAsJsonObject().getAsJsonObject("result");
        return r.getAsJsonArray("content").get(0).getAsJsonObject().get("text").getAsString();
    }
}
