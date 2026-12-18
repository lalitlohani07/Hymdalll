package com.lalit.hymdall.security;

import org.junit.jupiter.api.Test;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationException;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationToken;

import java.util.Map;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class AuthorizationServerPkceTest {

    private OAuth2AuthorizationCodeRequestAuthenticationToken request(Map<String, Object> parameters) {
        var user = UsernamePasswordAuthenticationToken.authenticated("user@example.test", null, Set.of());
        return new OAuth2AuthorizationCodeRequestAuthenticationToken(
                "/oauth2/authorize", "devpilot", user, "https://devpilot.example/callback", "state",
                Set.of(AuthorizationServerConfig.PROFILE_SCOPE), parameters);
    }

    @Test
    void acceptsS256Challenge() {
        assertThatCode(() -> AuthorizationServerConfig.validateS256Pkce(request(Map.of(
                "code_challenge", "a_valid_base64url_challenge",
                "code_challenge_method", "S256"))))
                .doesNotThrowAnyException();
    }

    @Test
    void rejectsMissingChallenge() {
        assertInvalidPkce(Map.of("code_challenge_method", "S256"));
    }

    @Test
    void rejectsMissingMethod() {
        assertInvalidPkce(Map.of("code_challenge", "challenge"));
    }

    @Test
    void rejectsPlainMethod() {
        assertInvalidPkce(Map.of("code_challenge", "challenge", "code_challenge_method", "plain"));
    }

    private void assertInvalidPkce(Map<String, Object> parameters) {
        assertThatThrownBy(() -> AuthorizationServerConfig.validateS256Pkce(request(parameters)))
                .isInstanceOf(OAuth2AuthorizationCodeRequestAuthenticationException.class)
                .satisfies(error -> assertThat(((OAuth2AuthorizationCodeRequestAuthenticationException) error)
                        .getError().getErrorCode()).isEqualTo(OAuth2ErrorCodes.INVALID_REQUEST));
    }
}
