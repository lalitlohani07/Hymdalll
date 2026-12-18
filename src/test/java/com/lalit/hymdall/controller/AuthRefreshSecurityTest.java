package com.lalit.hymdall.controller;

import com.lalit.hymdall.dto.LoginResponse;
import com.lalit.hymdall.dto.LoginResult;
import com.lalit.hymdall.exception.InvalidCredentialsException;
import com.lalit.hymdall.security.GoogleOAuth2SuccessHandler;
import com.lalit.hymdall.security.RefreshCookieHelper;
import com.lalit.hymdall.security.SecurityConfig;
import com.lalit.hymdall.service.AuthenticationService;
import com.lalit.hymdall.service.UserRegistrationService;
import jakarta.servlet.http.Cookie;
import org.springframework.mock.web.MockHttpSession;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.WebMvcTest;
import org.springframework.context.annotation.Import;
import org.springframework.http.HttpHeaders;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.jwt.BadJwtException;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;

import java.time.Instant;
import java.util.UUID;

import static org.hamcrest.Matchers.containsString;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.cookie;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@WebMvcTest(AuthController.class)
@Import({SecurityConfig.class, RefreshCookieHelper.class})
class AuthRefreshSecurityTest {

    @Autowired
    private MockMvc mockMvc;

    @MockitoBean
    private AuthenticationService authenticationService;

    @MockitoBean
    private UserRegistrationService userRegistrationService;

    @MockitoBean
    private GoogleOAuth2SuccessHandler googleOAuth2SuccessHandler;

    @MockitoBean
    private JwtDecoder jwtDecoder;

    @MockitoBean
    private ClientRegistrationRepository clientRegistrationRepository;

    private Cookie fetchCsrfCookie() throws Exception {
        var result = mockMvc.perform(get("/api/v1/auth/csrf"))
                .andExpect(status().isNoContent())
                .andExpect(cookie().exists("XSRF-TOKEN"))
                .andReturn();
        return result.getResponse().getCookie("XSRF-TOKEN");
    }

    @Test
    void refresh_withoutCsrf_returns403() throws Exception {
        mockMvc.perform(post("/api/v1/auth/refresh")
                        .cookie(new Cookie("hymdall_refresh", "valid-refresh")))
                .andExpect(status().isForbidden());
    }

    @Test
    void refresh_withCsrfAndValidCookie_returns200AndSetsCookie() throws Exception {
        Cookie xsrf = fetchCsrfCookie();
        when(authenticationService.refresh("valid-refresh"))
                .thenReturn(new LoginResult(
                        new LoginResponse("new-jwt", "Bearer", Instant.now().plusSeconds(900)),
                        "new-refresh"
                ));

        mockMvc.perform(post("/api/v1/auth/refresh")
                        .header("X-XSRF-TOKEN", xsrf.getValue())
                        .cookie(xsrf, new Cookie("hymdall_refresh", "valid-refresh")))
                .andExpect(status().isOk())
                .andExpect(header().string(HttpHeaders.SET_COOKIE, containsString("hymdall_refresh=new-refresh")))
                .andExpect(header().string(HttpHeaders.SET_COOKIE, containsString("HttpOnly")))
                .andExpect(header().string(HttpHeaders.SET_COOKIE, containsString("SameSite=Lax")))
                .andExpect(header().string(HttpHeaders.SET_COOKIE, containsString("Path=/api/v1/auth")))
                .andExpect(jsonPath("$.accessToken").value("new-jwt"))
                .andExpect(jsonPath("$.tokenType").value("Bearer"));
    }

    @Test
    void refresh_withExpiredBearerHeaderAndValidCookie_returns200() throws Exception {
        Cookie xsrf = fetchCsrfCookie();
        when(jwtDecoder.decode("expired-jwt")).thenThrow(new BadJwtException("Jwt expired"));
        when(authenticationService.refresh("valid-refresh"))
                .thenReturn(new LoginResult(
                        new LoginResponse("new-jwt", "Bearer", Instant.now().plusSeconds(900)),
                        "new-refresh"
                ));

        mockMvc.perform(post("/api/v1/auth/refresh")
                        .header("X-XSRF-TOKEN", xsrf.getValue())
                        .header(HttpHeaders.AUTHORIZATION, "Bearer expired-jwt")
                        .cookie(xsrf, new Cookie("hymdall_refresh", "valid-refresh")))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.accessToken").value("new-jwt"));
    }

    @Test
    void refresh_withInvalidToken_returns401JsonError() throws Exception {
        Cookie xsrf = fetchCsrfCookie();
        when(authenticationService.refresh("bad-refresh"))
                .thenThrow(new InvalidCredentialsException("Invalid refresh token"));

        mockMvc.perform(post("/api/v1/auth/refresh")
                        .header("X-XSRF-TOKEN", xsrf.getValue())
                        .cookie(xsrf, new Cookie("hymdall_refresh", "bad-refresh")))
                .andExpect(status().isUnauthorized())
                .andExpect(header().doesNotExist(HttpHeaders.WWW_AUTHENTICATE))
                .andExpect(jsonPath("$.status").value(401))
                .andExpect(jsonPath("$.message").value("Invalid refresh token"));
    }

    @Test
    void logout_withCsrf_revokesFamilyAndClearsCookie() throws Exception {
        Cookie xsrf = fetchCsrfCookie();
        mockMvc.perform(post("/api/v1/auth/logout")
                        .header("X-XSRF-TOKEN", xsrf.getValue())
                        .cookie(xsrf, new Cookie("hymdall_refresh", "valid-refresh")))
                .andExpect(status().isNoContent())
                .andExpect(header().string(HttpHeaders.SET_COOKIE, containsString("hymdall_refresh=")))
                .andExpect(header().string(HttpHeaders.SET_COOKIE, containsString("Max-Age=0")));

        verify(authenticationService).logout("valid-refresh");
    }

    @Test
    void logout_withoutCsrf_returns403() throws Exception {
        mockMvc.perform(post("/api/v1/auth/logout")
                        .cookie(new Cookie("hymdall_refresh", "valid-refresh")))
                .andExpect(status().isForbidden());
    }

    @Test
    void logout_withSessionInvalidatesSessionAndRepeatedLogoutIsSafe() throws Exception {
        MockHttpSession session = new MockHttpSession();
        var csrfResult = mockMvc.perform(get("/api/v1/auth/csrf").session(session))
                .andExpect(status().isNoContent()).andReturn();
        Cookie xsrf = csrfResult.getResponse().getCookie("XSRF-TOKEN");

        mockMvc.perform(post("/api/v1/auth/logout").session(session)
                        .cookie(xsrf).header("X-XSRF-TOKEN", xsrf.getValue()))
                .andExpect(status().isNoContent())
                .andExpect(header().string(HttpHeaders.SET_COOKIE, containsString("Max-Age=0")));
        assertThat(session.isInvalid()).isTrue();
        verify(authenticationService).logout(null);

        Cookie nextCsrf = fetchCsrfCookie();
        mockMvc.perform(post("/api/v1/auth/logout").cookie(nextCsrf)
                        .header("X-XSRF-TOKEN", nextCsrf.getValue()))
                .andExpect(status().isNoContent())
                .andExpect(header().string(HttpHeaders.SET_COOKIE, containsString("Max-Age=0")));
        verify(authenticationService, org.mockito.Mockito.times(2)).logout(null);
    }

    @Test
    void logoutDoesNotInvalidateAlreadyIssuedStatelessAccessToken() throws Exception {
        Cookie xsrf = fetchCsrfCookie();
        Jwt jwt = Jwt.withTokenValue("valid-jwt")
                .header("alg", "RS256")
                .subject(UUID.randomUUID().toString())
                .issuer("hymdall")
                .issuedAt(Instant.now())
                .expiresAt(Instant.now().plusSeconds(900))
                .build();
        when(jwtDecoder.decode("valid-jwt")).thenReturn(jwt);

        mockMvc.perform(post("/api/v1/auth/logout")
                        .header("X-XSRF-TOKEN", xsrf.getValue())
                        .cookie(xsrf, new Cookie("hymdall_refresh", "refresh"))
                        .header(HttpHeaders.AUTHORIZATION, "Bearer valid-jwt"))
                .andExpect(status().isNoContent());
        mockMvc.perform(get("/api/v1/auth/test")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer valid-jwt"))
                .andExpect(status().isOk());
    }

    @Test
    void csrfEndpoint_setsXsrfTokenCookieAndAllowsRefresh() throws Exception {
        var csrfResult = mockMvc.perform(get("/api/v1/auth/csrf"))
                .andExpect(status().isNoContent())
                .andExpect(cookie().exists("XSRF-TOKEN"))
                .andReturn();

        Cookie xsrfCookie = csrfResult.getResponse().getCookie("XSRF-TOKEN");

        when(authenticationService.refresh("valid-refresh"))
                .thenReturn(new LoginResult(
                        new LoginResponse("new-jwt", "Bearer", Instant.now().plusSeconds(900)),
                        "new-refresh"
                ));

        mockMvc.perform(post("/api/v1/auth/refresh")
                        .cookie(xsrfCookie, new Cookie("hymdall_refresh", "valid-refresh"))
                        .header("X-XSRF-TOKEN", xsrfCookie.getValue()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.accessToken").value("new-jwt"));
    }

    @Test
    void protectedEndpoint_withInvalidBearer_returns401WithWwwAuthenticate() throws Exception {
        when(jwtDecoder.decode("invalid-jwt")).thenThrow(new BadJwtException("Invalid token"));

        mockMvc.perform(get("/api/v1/auth/test")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer invalid-jwt"))
                .andExpect(status().isUnauthorized())
                .andExpect(header().string(HttpHeaders.WWW_AUTHENTICATE, containsString("Bearer")));
    }

    @Test
    void protectedEndpoint_withValidBearer_returns200() throws Exception {
        Jwt jwt = Jwt.withTokenValue("valid-jwt")
                .header("alg", "RS256")
                .subject(UUID.randomUUID().toString())
                .issuer("hymdall")
                .issuedAt(Instant.now())
                .expiresAt(Instant.now().plusSeconds(900))
                .build();
        when(jwtDecoder.decode("valid-jwt")).thenReturn(jwt);

        mockMvc.perform(get("/api/v1/auth/test")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer valid-jwt"))
                .andExpect(status().isOk())
                .andExpect(content().string("JWT authentication successful"));
    }
}
