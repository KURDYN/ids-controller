package com.ids.ids_controller.api;

import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.security.web.server.csrf.CsrfToken;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;
import java.util.Map;

@RestController
public class AuthController {
    @GetMapping("/auth/csrf")
    public Mono<ResponseEntity<Map<String, String>>> csrf(ServerWebExchange exchange) {
        Mono<CsrfToken> token = exchange.getRequiredAttribute(CsrfToken.class.getName());
        return token.map(t -> ResponseEntity.ok().cacheControl(CacheControl.noStore())
                .body(Map.of("headerName", t.getHeaderName(), "token", t.getToken())));
    }
}
