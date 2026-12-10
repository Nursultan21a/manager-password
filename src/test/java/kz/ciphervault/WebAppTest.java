package kz.ciphervault;

import static org.junit.jupiter.api.Assertions.*;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** Веб-интерфейстің сервермен байланысын тексереді (интеграциялық тесттер). */
class WebAppTest {
    @TempDir Path directory;
    private WebApp app;
    private final HttpClient client = HttpClient.newHttpClient();
    private String cookie = "";

    @BeforeEach void start() throws Exception { app = new WebApp(directory.resolve("test.cvault"), 0); }
    @AfterEach void stop() throws Exception { app.close(); }

    private HttpResponse<String> request(String method, String path, String body, boolean header) throws Exception {
        HttpRequest.Builder builder = HttpRequest.newBuilder(URI.create("http://localhost:" + app.port() + path))
                .header("Cookie", cookie);
        if (header) builder.header("X-CipherVault", "1");
        return client.send(builder.method(method, HttpRequest.BodyPublishers.ofString(body)).build(),
                HttpResponse.BodyHandlers.ofString());
    }

    private void unlock() throws Exception {
        HttpResponse<String> response = request("POST", "/api/unlock", "password=DemoMaster%21Pass2026", true);
        assertEquals(200, response.statusCode());
        cookie = response.headers().firstValue("Set-Cookie").orElseThrow().split(";")[0];
    }

    @Test void servesAllWebResources() throws Exception {
        assertTrue(request("GET", "/", "", false).body().contains("CipherVault"));
        assertTrue(request("GET", "/app.js", "", false).body().contains("loadEntries"));
        assertTrue(request("GET", "/style.css", "", false).body().contains(".card"));
        assertEquals(404, request("GET", "/unknown", "", false).statusCode());
    }

    @Test void refusesProtectedRequestsBeforeLogin() throws Exception {
        assertEquals(401, request("GET", "/api/entries", "", false).statusCode());
        assertEquals(401, request("GET", "/api/generate", "", false).statusCode());
    }

    @Test void rejectsShortMasterAndWritesWithoutHeader() throws Exception {
        assertEquals(403, request("POST", "/api/unlock", "password=LongMasterPass", false).statusCode());
        assertEquals(400, request("POST", "/api/unlock", "password=short", true).statusCode());
        assertFalse(Files.exists(directory.resolve("test.cvault")));
    }

    @Test void savesListsAndDeletesAnEntry() throws Exception {
        unlock();
        assertEquals(200, request("POST", "/api/entries",
                "site=example.com&login=student&password=FakePass%212026&note=%D2%9A%D0%B0%D0%B7%D0%B0%D2%9B%0A%09%22", true).statusCode());
        String list = request("GET", "/api/entries", "", false).body();
        assertTrue(list.contains("example.com"));
        assertTrue(list.contains("\\u000a\\u0009\\\""));
        assertFalse(new String(Files.readAllBytes(directory.resolve("test.cvault")), StandardCharsets.ISO_8859_1)
                .contains("FakePass!2026"));
        assertEquals(200, request("DELETE", "/api/entries?id=0", "", true).statusCode());
        assertEquals("[]", request("GET", "/api/entries", "", false).body());
    }

    @Test void rejectsInvalidEntryAndIndexWithoutChangingVault() throws Exception {
        unlock();
        assertEquals(400, request("POST", "/api/entries", "site=example&password=pass", true).statusCode());
        assertEquals(400, request("DELETE", "/api/entries?id=-1", "", true).statusCode());
        assertEquals("[]", request("GET", "/api/entries", "", false).body());
    }

    @Test void generatesAndAnalyzesUsingTheJavaClass() throws Exception {
        unlock();
        String generated = request("GET", "/api/generate", "", false).body();
        assertEquals(20, generated.length());
        assertEquals(4, new PasswordAnalyzer().checkStrength(generated));
        assertEquals("{\"score\":0,\"duplicate\":false}",
                request("POST", "/api/analyze", "password=password123", true).body());
    }

    @Test void logoutInvalidatesEvenTheOldCookie() throws Exception {
        unlock();
        assertEquals(200, request("POST", "/api/logout", "", true).statusCode());
        assertEquals(401, request("GET", "/api/entries", "", false).statusCode());
        assertEquals(401, request("POST", "/api/unlock", "password=wrong", true).statusCode());
    }

    @Test void rejectsForeignOrigin() throws Exception {
        HttpRequest request = HttpRequest.newBuilder(URI.create("http://localhost:" + app.port() + "/api/unlock"))
                .header("Origin", "https://other.example").header("X-CipherVault", "1")
                .POST(HttpRequest.BodyPublishers.ofString("password=DemoMasterPass2026")).build();
        assertEquals(403, client.send(request, HttpResponse.BodyHandlers.ofString()).statusCode());
    }
}
