package com.lalit.hymdall.security;

import com.lalit.hymdall.security.TestJwtSupport.TokenAlgorithm;
import com.nimbusds.jose.jwk.RSAKey;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.springframework.security.oauth2.jwt.BadJwtException;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtValidationException;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Direct unit/integration tests for {@link JwtConfig#rsaKey()} and
 * {@link JwtConfig#jwtDecoder(RSAKey)} using ephemeral test keys from {@link TestJwtSupport}.
 */
class JwtDecoderValidationTest {

    private static TestJwtSupport jwtSupport;
    private static JwtDecoder jwtDecoder;

    @BeforeAll
    static void setUp() throws Exception {
        jwtSupport = new TestJwtSupport();

        JwtConfig jwtConfig = new JwtConfig();
        ReflectionTestUtils.setField(
                jwtConfig,
                "privateKeyPath",
                jwtSupport.getPrivateKeyPath().toAbsolutePath().toString()
        );
        ReflectionTestUtils.setField(
                jwtConfig,
                "publicKeyPath",
                jwtSupport.getPublicKeyPath().toAbsolutePath().toString()
        );

        RSAKey rsaKey = jwtConfig.rsaKey();
        jwtDecoder = jwtConfig.jwtDecoder(rsaKey);
    }

    @AfterAll
    static void tearDown() {
        if (jwtSupport != null) {
            jwtSupport.cleanup();
        }
    }

    @Test
    void validToken_decodesAndVerifiesClaims() {
        UUID userId = UUID.randomUUID();
        String token = jwtSupport.generateValidToken(userId);

        Jwt jwt = jwtDecoder.decode(token);

        assertThat(jwt.getSubject()).isEqualTo(userId.toString());
        assertThat(jwt.getClaimAsString("iss")).isEqualTo(TestJwtSupport.DEFAULT_ISSUER);
        assertThat(jwt.getIssuedAt()).isNotNull();
        assertThat(jwt.getExpiresAt()).isNotNull();
        assertThat(jwt.getExpiresAt()).isAfter(jwt.getIssuedAt());
    }

    @Test
    void expiredToken_throwsJwtValidationException() {
        String token = jwtSupport.generateExpiredToken(UUID.randomUUID());

        assertThatThrownBy(() -> jwtDecoder.decode(token))
                .isInstanceOf(JwtValidationException.class);
    }

    @Test
    void wrongIssuer_throwsJwtValidationException() {
        String token = jwtSupport.tokenBuilder()
                .issuer("untrusted-issuer")
                .build();

        assertThatThrownBy(() -> jwtDecoder.decode(token))
                .isInstanceOf(JwtValidationException.class);
    }

    @Test
    void invalidUuidSubject_throwsJwtValidationException() {
        String token = jwtSupport.tokenBuilder()
                .subject("not-a-valid-uuid")
                .build();

        assertThatThrownBy(() -> jwtDecoder.decode(token))
                .isInstanceOf(JwtValidationException.class)
                .hasMessageContaining("Invalid user UUID");
    }

    @Test
    void missingSubject_throwsJwtValidationException() {
        String token = jwtSupport.tokenBuilder()
                .subject((String) null)
                .build();

        assertThatThrownBy(() -> jwtDecoder.decode(token))
                .isInstanceOf(JwtValidationException.class)
                .hasMessageContaining("Missing subject");
    }

    @Test
    void missingExpiration_throwsJwtValidationException() {
        String token = jwtSupport.tokenBuilder()
                .expiresAt(null)
                .build();

        assertThatThrownBy(() -> jwtDecoder.decode(token))
                .isInstanceOf(JwtValidationException.class)
                .hasMessageContaining("Missing required timestamps");
    }

    @Test
    void missingIssuedAt_throwsJwtValidationException() {
        String token = jwtSupport.tokenBuilder()
                .issuedAt(null)
                .build();

        assertThatThrownBy(() -> jwtDecoder.decode(token))
                .isInstanceOf(JwtValidationException.class)
                .hasMessageContaining("Missing required timestamps");
    }

    @Test
    void wrongRsaSigningKey_throwsBadJwtException() {
        String token = jwtSupport.generateTokenWithSecondaryKey(UUID.randomUUID());

        assertThatThrownBy(() -> jwtDecoder.decode(token))
                .isInstanceOf(BadJwtException.class);
    }

    @Test
    void rs512Algorithm_throwsBadJwtException() {
        String token = jwtSupport.generateTokenWithAlgorithm(UUID.randomUUID(), TokenAlgorithm.RS512);

        assertThatThrownBy(() -> jwtDecoder.decode(token))
                .isInstanceOf(BadJwtException.class);
    }

    @Test
    void hs256Algorithm_throwsBadJwtException() {
        String token = jwtSupport.generateTokenWithAlgorithm(UUID.randomUUID(), TokenAlgorithm.HS256);

        assertThatThrownBy(() -> jwtDecoder.decode(token))
                .isInstanceOf(BadJwtException.class);
    }

    @Test
    void malformedToken_throwsBadJwtException() {
        String token = jwtSupport.generateMalformedToken();

        assertThatThrownBy(() -> jwtDecoder.decode(token))
                .isInstanceOf(BadJwtException.class);
    }
}
