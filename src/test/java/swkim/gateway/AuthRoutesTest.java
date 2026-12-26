package swkim.gateway;

import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class AuthRoutesTest {
    private static HttpServer auth;
    private static final AtomicInteger calls = new AtomicInteger();
    private final HttpClient client = HttpClient.newHttpClient();
    @Value("${local.server.port}") int port;

    @DynamicPropertySource
    static void startAuth(DynamicPropertyRegistry registry) throws IOException {
        auth = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        auth.createContext("/", exchange -> {
            calls.incrementAndGet();
            var headers = exchange.getRequestHeaders();
            var response = exchange.getResponseHeaders();
            response.set("X-Received", exchange.getRequestMethod() + " " + exchange.getRequestURI());
            if ("/api/auth/me?disconnect=true".equals(exchange.getRequestURI().toString())) {
                exchange.close();
                return;
            } else if (headers.containsKey("X-User-Id") || headers.containsKey("Authorization")) {
                exchange.sendResponseHeaders(400, -1);
            } else if (exchange.getRequestURI().getPath().startsWith("/oauth2/")) {
                response.set("Location", "/login?next=test");
                response.add("Set-Cookie", "JSESSIONID=mock; Path=/; HttpOnly");
                exchange.sendResponseHeaders(302, -1);
            } else if (exchange.getRequestURI().getPath().equals("/login/oauth2/code/google")) {
                response.set("Location", "/");
                exchange.sendResponseHeaders(302, -1);
            } else if ("POST".equals(exchange.getRequestMethod())) {
                boolean valid = "JSESSIONID=mock".equals(headers.getFirst("Cookie"))
                        && "mock".equals(headers.getFirst("X-CSRF-TOKEN"));
                exchange.sendResponseHeaders(valid ? 204 : 403, -1);
            } else {
                exchange.sendResponseHeaders(exchange.getRequestURI().getPath().endsWith("/me") ? 401 : 200, -1);
            }
            exchange.close();
        });
        auth.start();
        registry.add("auth.base-url", () -> "http://127.0.0.1:" + auth.getAddress().getPort());
    }

    @AfterAll static void stopAuth() { auth.stop(0); }

    private HttpResponse<String> send(String method, String path) throws Exception {
        var request = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + path))
                .header("X-User-Id", "ignored").header("Authorization", "ignored")
                .header("Cookie", "JSESSIONID=mock").header("X-CSRF-TOKEN", "mock")
                .method(method, HttpRequest.BodyPublishers.noBody()).build();
        return client.send(request, HttpResponse.BodyHandlers.ofString());
    }

    @Test void forwardsAuthOnly() throws Exception {
        var login = send("GET", "/oauth2/authorization/google");
        assertThat(login.statusCode()).isEqualTo(302);
        assertThat(login.headers().firstValue("Location")).contains("/login?next=test");
        assertThat(login.headers().firstValue("Set-Cookie")).contains("JSESSIONID=mock; Path=/; HttpOnly");
        String callback = "/login/oauth2/code/google?code=a%2Bb&state=xyz";
        var success = send("GET", callback);
        assertThat(success.statusCode()).isEqualTo(302);
        assertThat(success.headers().firstValue("Location")).contains("/");
        assertThat(success.headers().firstValue("X-Received")).contains("GET " + callback);
        assertThat(send("GET", "/api/auth/me").statusCode()).isEqualTo(401);
        assertThat(send("GET", "/api/auth/csrf").statusCode()).isEqualTo(200);
        assertThat(send("POST", "/api/auth/logout").statusCode()).isEqualTo(204);
    }

    @Test void reportsAuthDisconnect() throws Exception {
        var response = send("GET", "/api/auth/me?disconnect=true");
        assertThat(response.statusCode()).isEqualTo(503);
        assertThat(response.body()).contains("AUTH_UNAVAILABLE", response.headers().firstValue("X-Trace-Id").orElseThrow());
    }

    @Test void rejectsUnknownPathsAndMethodsLocally() throws Exception {
        int before = calls.get();
        assertThat(send("GET", "/internal/accounts").statusCode()).isEqualTo(404);
        assertThat(send("GET", "/api/auth/logout").statusCode()).isEqualTo(404);
        assertThat(send("POST", "/api/auth/me").statusCode()).isEqualTo(404);
        assertThat(send("GET", "/api/auth/other").statusCode()).isEqualTo(404);
        assertThat(calls.get()).isEqualTo(before);
    }
}
