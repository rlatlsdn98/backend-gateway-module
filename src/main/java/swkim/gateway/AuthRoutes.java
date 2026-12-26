package swkim.gateway;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.web.client.ResourceAccessException;
import org.springframework.web.servlet.function.RouterFunction;
import org.springframework.web.servlet.function.ServerResponse;

import java.net.URI;
import java.util.Map;
import java.util.UUID;

import static org.springframework.cloud.gateway.server.mvc.filter.BeforeFilterFunctions.removeRequestHeader;
import static org.springframework.cloud.gateway.server.mvc.filter.BeforeFilterFunctions.uri;
import static org.springframework.cloud.gateway.server.mvc.handler.GatewayRouterFunctions.route;
import static org.springframework.cloud.gateway.server.mvc.handler.HandlerFunctions.http;

@Configuration
class AuthRoutes {
    private static final Map<String, HttpMethod> ROUTES = Map.of(
            "/oauth2/authorization/google", HttpMethod.GET,
            "/login/oauth2/code/google", HttpMethod.GET,
            "/api/auth/me", HttpMethod.GET,
            "/api/auth/csrf", HttpMethod.GET,
            "/api/auth/logout", HttpMethod.POST
    );

    @Bean
    RouterFunction<ServerResponse> authRouter(@Value("${auth.base-url}") URI auth) {
        var builder = route("auth")
                .route(request -> request.method().equals(ROUTES.get(request.servletRequest().getRequestURI())), http())
                .before(uri(auth));
        for (String header : new String[]{"Authorization", "X-User-Id", "X-User-Role", "Forwarded",
                "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Port", "X-Forwarded-Proto", "X-Forwarded-Prefix"}) {
            builder.before(removeRequestHeader(header));
        }
        return builder.onError(ResourceAccessException.class, (error, request) -> {
            String id = UUID.randomUUID().toString();
            return ServerResponse.status(503).header("X-Trace-Id", id)
                    .body(Map.of("code", "AUTH_UNAVAILABLE", "message", "인증 서버에 연결할 수 없습니다.", "traceId", id));
        }).build();
    }
}
