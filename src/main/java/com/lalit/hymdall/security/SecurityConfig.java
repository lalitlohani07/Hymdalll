package com.lalit.hymdall.security;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.oauth2.server.resource.web.BearerTokenResolver;
import org.springframework.security.oauth2.server.resource.web.DefaultBearerTokenResolver;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import org.springframework.security.web.util.matcher.OrRequestMatcher;
import org.springframework.security.web.util.matcher.RequestMatcher;

@Configuration
public class SecurityConfig {

    private final GoogleOAuth2SuccessHandler googleOAuth2SuccessHandler;

    public SecurityConfig(
            GoogleOAuth2SuccessHandler googleOAuth2SuccessHandler) {
        this.googleOAuth2SuccessHandler = googleOAuth2SuccessHandler;
    }

    @Bean
    public SecurityFilterChain securityFilterChain(HttpSecurity http)
            throws Exception {

        return http
                .csrf(csrf -> csrf.spa())
                .authorizeHttpRequests(auth -> auth
                        .requestMatchers(
                                "/api/v1/auth/register",
                                "/api/v1/auth/login",
                                "/api/v1/auth/refresh",
                                "/api/v1/auth/logout",
                                "/api/v1/auth/csrf",
                                "/api/v1/auth/authorize-login",
                                "/oauth2/**",
                                "/login/oauth2/**",
                                "/.well-known/jwks.json"
                        ).permitAll()
                        .anyRequest().authenticated()
                )
                .oauth2Login(oauth2 -> oauth2
                        .successHandler(googleOAuth2SuccessHandler)
                )
                .oauth2ResourceServer(oauth2 -> oauth2
                        .bearerTokenResolver(bearerTokenResolver())
                        .jwt(Customizer.withDefaults())
                )
                .build();
    }

    /**
     * Skip Bearer token extraction on public auth endpoints so an expired or stale
     * Authorization header does not trigger 401 before reaching /refresh, /login, etc.
     */
    @Bean
    public BearerTokenResolver bearerTokenResolver() {
        DefaultBearerTokenResolver delegate = new DefaultBearerTokenResolver();
        var matcherBuilder = PathPatternRequestMatcher.withDefaults();
        RequestMatcher publicAuthEndpoints = new OrRequestMatcher(
                matcherBuilder.matcher("/api/v1/auth/register"),
                matcherBuilder.matcher("/api/v1/auth/login"),
                matcherBuilder.matcher("/api/v1/auth/refresh"),
                matcherBuilder.matcher("/api/v1/auth/logout"),
                matcherBuilder.matcher("/api/v1/auth/csrf")
        );

        return request -> {
            if (publicAuthEndpoints.matches(request)) {
                return null;
            }
            return delegate.resolve(request);
        };
    }
}
