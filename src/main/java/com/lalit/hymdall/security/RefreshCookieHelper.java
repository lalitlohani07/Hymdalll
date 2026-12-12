package com.lalit.hymdall.security;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.ResponseCookie;
import org.springframework.stereotype.Component;

import java.time.Duration;

/**
 * Builds HttpOnly refresh-token cookies with environment-appropriate security attributes.
 */
@Component
public class RefreshCookieHelper {

    public static final String REFRESH_COOKIE_NAME = "hymdall_refresh";
    private static final String COOKIE_PATH = "/api/v1/auth";
    private static final Duration REFRESH_COOKIE_MAX_AGE = Duration.ofDays(7);

    private final boolean secure;
    private final String sameSite;

    public RefreshCookieHelper(
            @Value("${hymdall.cookie.secure:false}") boolean secure,
            @Value("${hymdall.cookie.same-site:Lax}") String sameSite
    ) {
        this.secure = secure;
        this.sameSite = sameSite;
    }

    public ResponseCookie createRefreshCookie(String rawRefreshToken) {
        return ResponseCookie.from(REFRESH_COOKIE_NAME, rawRefreshToken)
                .httpOnly(true)
                .secure(secure)
                .path(COOKIE_PATH)
                .sameSite(sameSite)
                .maxAge(REFRESH_COOKIE_MAX_AGE)
                .build();
    }

    public ResponseCookie clearRefreshCookie() {
        return ResponseCookie.from(REFRESH_COOKIE_NAME, "")
                .httpOnly(true)
                .secure(secure)
                .path(COOKIE_PATH)
                .sameSite(sameSite)
                .maxAge(0)
                .build();
    }
}
