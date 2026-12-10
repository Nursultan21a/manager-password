package kz.ciphervault;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.Executors;
import java.util.concurrent.ExecutorService;

/** HTTP сұранысын қабылдап, жұмысты жеке класстарға береді. */
public final class WebApp implements AutoCloseable {
    private static final long SESSION_MS = 15 * 60 * 1000;
    private final PasswordAnalyzer analyzer = new PasswordAnalyzer();
    private final Map<String, Session> sessions = new HashMap<>();
    private final VaultStorage storage;
    private final HttpServer server;
    private final ExecutorService workers = Executors.newFixedThreadPool(4);

    private static final class Session {
        final Vault vault;
        long lastUsed = System.currentTimeMillis();
        Session(Vault vault) { this.vault = vault; }
    }

    WebApp(Path file, int port) throws IOException {
        storage = new VaultStorage(file);
        try {
            server = HttpServer.create(new InetSocketAddress("127.0.0.1", port), 0);
            server.createContext("/", this::handle);
            server.setExecutor(workers);
            server.start();
        } catch (IOException | RuntimeException e) {
            storage.close();
            workers.shutdownNow();
            throw e;
        }
    }

    public static void main(String[] args) throws Exception {
        Path file = Path.of(args.length == 0 ? "vault.cvault" : args[0]);
        WebApp app = new WebApp(file, 8080);
        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            try { app.close(); } catch (IOException ignored) { }
        }));
        System.out.println("CipherVault: http://localhost:" + app.port());
    }

    int port() { return server.getAddress().getPort(); }

    // Сұраныстарды кезекпен өңдейді: қатар сақтауда жазбалар жоғалмайды.
    private synchronized void handle(HttpExchange exchange) throws IOException {
        try {
            if (!allowedHost(exchange)) {
                reply(exchange, 403, "Рұқсат жоқ");
                return;
            }
            String path = exchange.getRequestURI().getPath();
            String method = exchange.getRequestMethod();
            if (!path.startsWith("/api/")) {
                if (!method.equals("GET")) { reply(exchange, 405, "GET қажет"); return; }
                resource(exchange, path);
                return;
            }
            if (!method.equals("GET") && !validWrite(exchange)) {
                reply(exchange, 403, "Сұраныс қабылданбады");
                return;
            }
            long now = System.currentTimeMillis();
            sessions.values().removeIf(s -> now - s.lastUsed > SESSION_MS);
            if (path.equals("/api/unlock") && method.equals("POST")) {
                unlock(exchange);
                return;
            }
            String token = cookie(exchange);
            Session session = sessions.get(token);
            if (session == null) { reply(exchange, 401, "Қоймаға қайта кіріңіз"); return; }
            session.lastUsed = now;
            Vault vault = session.vault;
            switch (method + " " + path) {
                case "POST /api/logout" -> {
                    sessions.remove(token);
                    exchange.getResponseHeaders().add("Set-Cookie", "sid=; Max-Age=0; HttpOnly; SameSite=Strict; Path=/");
                    reply(exchange, 200, "OK");
                }
                case "GET /api/entries" -> reply(exchange, 200, entriesJson(vault));
                case "POST /api/entries" -> {
                    Map<String, String> form = form(exchange);
                    vault.add(new VaultEntry(form.getOrDefault("site", ""), form.getOrDefault("login", ""),
                            form.getOrDefault("password", ""), form.getOrDefault("note", "")));
                    reply(exchange, 200, "OK");
                }
                case "DELETE /api/entries" -> {
                    int index = Integer.parseInt(parse(exchange.getRequestURI().getRawQuery()).getOrDefault("id", "-1"));
                    vault.remove(index);
                    reply(exchange, 200, "OK");
                }
                case "GET /api/generate" -> reply(exchange, 200, analyzer.generatePassword());
                case "POST /api/analyze" -> {
                    String password = form(exchange).getOrDefault("password", "");
                    reply(exchange, 200, "{\"score\":" + analyzer.checkStrength(password)
                            + ",\"duplicate\":" + analyzer.checkDuplicate(password, vault.entries()) + "}");
                }
                default -> reply(exchange, 404, "Бөлім табылмады");
            }
        } catch (IllegalArgumentException | IndexOutOfBoundsException e) {
            reply(exchange, 400, "Өрістерді дұрыс толтырыңыз. Сайт, логин және пароль міндетті.");
        } catch (GeneralSecurityException | IOException e) {
            reply(exchange, 500, "Қойманы оқу немесе сақтау орындалмады. Файлды тексеріңіз.");
        } finally {
            exchange.close();
        }
    }

    private void unlock(HttpExchange exchange) throws IOException {
        char[] password = form(exchange).getOrDefault("password", "").toCharArray();
        try {
            boolean exists = storage.exists();
            if (!exists && password.length < 12) {
                reply(exchange, 400, "Жаңа негізгі пароль кемінде 12 таңба болсын");
                return;
            }
            Vault vault = exists ? Vault.open(storage, password) : Vault.create(storage, password);
            // Бір қоймаға бір белсенді сессия. Негізгі пароль сақталмайды.
            sessions.clear();
            byte[] bytes = new byte[32];
            new SecureRandom().nextBytes(bytes);
            String token = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
            sessions.put(token, new Session(vault));
            exchange.getResponseHeaders().add("Set-Cookie", "sid=" + token + "; HttpOnly; SameSite=Strict; Path=/");
            reply(exchange, 200, "OK");
        } catch (GeneralSecurityException | IOException e) {
            reply(exchange, 401, "Негізгі пароль қате немесе қойма файлы зақымдалған");
        } finally {
            Arrays.fill(password, '\0');
        }
    }

    private boolean allowedHost(HttpExchange exchange) {
        String host = exchange.getRequestHeaders().getFirst("Host");
        return ("localhost:" + port()).equals(host) || ("127.0.0.1:" + port()).equals(host);
    }

    private boolean validWrite(HttpExchange exchange) {
        String origin = exchange.getRequestHeaders().getFirst("Origin");
        boolean local = origin == null || origin.equals("http://localhost:" + port())
                || origin.equals("http://127.0.0.1:" + port());
        return local && "1".equals(exchange.getRequestHeaders().getFirst("X-CipherVault"));
    }

    private static String cookie(HttpExchange exchange) {
        String cookies = exchange.getRequestHeaders().getFirst("Cookie");
        if (cookies != null) for (String part : cookies.split(";")) {
            if (part.trim().startsWith("sid=")) return part.trim().substring(4);
        }
        return "";
    }

    private static Map<String, String> form(HttpExchange exchange) throws IOException {
        byte[] bytes = exchange.getRequestBody().readNBytes(32_769);
        if (bytes.length > 32_768) throw new IllegalArgumentException("Сұраныс тым үлкен");
        return parse(new String(bytes, StandardCharsets.UTF_8));
    }

    private static Map<String, String> parse(String value) {
        Map<String, String> fields = new HashMap<>();
        if (value != null && !value.isEmpty()) for (String pair : value.split("&")) {
            String[] parts = pair.split("=", 2);
            fields.put(URLDecoder.decode(parts[0], StandardCharsets.UTF_8),
                    parts.length == 2 ? URLDecoder.decode(parts[1], StandardCharsets.UTF_8) : "");
        }
        return fields;
    }

    private static String entriesJson(Vault vault) {
        StringBuilder json = new StringBuilder("[");
        for (VaultEntry entry : vault.entries()) {
            if (json.length() > 1) json.append(',');
            json.append("{\"site\":").append(quote(entry.siteName()))
                    .append(",\"login\":").append(quote(entry.login()))
                    .append(",\"password\":").append(quote(entry.password()))
                    .append(",\"note\":").append(quote(entry.note())).append('}');
        }
        return json.append(']').toString();
    }

    private static String quote(String value) {
        StringBuilder json = new StringBuilder("\"");
        for (char c : value.toCharArray()) {
            if (c == '"' || c == '\\') json.append('\\').append(c);
            else if (c < 32) json.append(String.format("\\u%04x", (int) c));
            else json.append(c);
        }
        return json.append('"').toString();
    }

    private static void resource(HttpExchange exchange, String path) throws IOException {
        String name = switch (path) {
            case "/" -> "index.html";
            case "/app.js" -> "app.js";
            case "/style.css" -> "style.css";
            default -> null;
        };
        if (name == null) { reply(exchange, 404, "Not found"); return; }
        try (var input = WebApp.class.getResourceAsStream("/web/" + name)) {
            if (input == null) { reply(exchange, 500, "Веб-файлдар жүктелмеді"); return; }
            String type = name.endsWith(".css") ? "text/css" : name.endsWith(".js") ? "text/javascript" : "text/html";
            send(exchange, 200, type, input.readAllBytes());
        }
    }

    private static void reply(HttpExchange exchange, int status, String text) throws IOException {
        send(exchange, status, "text/plain", text.getBytes(StandardCharsets.UTF_8));
    }

    private static void send(HttpExchange exchange, int status, String type, byte[] bytes) throws IOException {
        exchange.getResponseHeaders().set("Content-Type", type + "; charset=utf-8");
        exchange.getResponseHeaders().set("Cache-Control", "no-store");
        exchange.getResponseHeaders().set("X-Content-Type-Options", "nosniff");
        exchange.getResponseHeaders().set("Content-Security-Policy", "default-src 'self'; style-src 'self'; script-src 'self'; frame-ancestors 'none'; form-action 'self'");
        exchange.sendResponseHeaders(status, bytes.length);
        exchange.getResponseBody().write(bytes);
    }

    @Override public synchronized void close() throws IOException {
        server.stop(0);
        workers.shutdownNow();
        sessions.clear();
        storage.close();
    }
}
