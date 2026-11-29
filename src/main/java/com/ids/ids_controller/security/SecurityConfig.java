package com.ids.ids_controller.security;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.reactive.EnableWebFluxSecurity;
import org.springframework.security.config.web.server.ServerHttpSecurity;
import org.springframework.security.core.userdetails.MapReactiveUserDetailsService;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.server.SecurityWebFilterChain;
import org.springframework.security.web.server.authentication.RedirectServerAuthenticationSuccessHandler;
import org.springframework.security.web.server.authentication.logout.WebSessionServerLogoutHandler;
import org.springframework.security.web.server.authentication.logout.DelegatingServerLogoutHandler;
import org.springframework.security.web.server.authentication.logout.SecurityContextServerLogoutHandler;

@Configuration
@EnableWebFluxSecurity
public class SecurityConfig {
    @Bean PasswordEncoder passwordEncoder() { return new BCryptPasswordEncoder(); }

    @Bean MapReactiveUserDetailsService administrator(
            @Value("${ids.security.admin-username:admin}") String username,
            @Value("${ids.security.admin-password}") String password,
            PasswordEncoder encoder) {
        if (username.isBlank() || password.isBlank() || password.length() < 12
                || password.getBytes(java.nio.charset.StandardCharsets.UTF_8).length > 72)
            throw new IllegalStateException("Ustaw login i hasło administratora (min. 12 znaków, maks. 72 bajty UTF-8)");
        return new MapReactiveUserDetailsService(User.withUsername(username)
                .password(encoder.encode(password)).roles("ADMIN").build());
    }

    @Bean SecurityWebFilterChain securityWebFilterChain(ServerHttpSecurity http) {
        return http
                .authorizeExchange(auth -> auth.pathMatchers("/login").permitAll()
                        .anyExchange().hasRole("ADMIN"))
                .formLogin(form -> form.authenticationSuccessHandler(
                        new RedirectServerAuthenticationSuccessHandler("/dashboard")))
                .httpBasic(ServerHttpSecurity.HttpBasicSpec::disable)
                .csrf(Customizer.withDefaults())
                .logout(logout -> logout.logoutHandler(new DelegatingServerLogoutHandler(
                        new SecurityContextServerLogoutHandler(),
                        new WebSessionServerLogoutHandler())))
                .build();
    }
}
