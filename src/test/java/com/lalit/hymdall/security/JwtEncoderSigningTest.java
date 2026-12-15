package com.lalit.hymdall.security;

import com.lalit.hymdall.service.JwksService;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jwt.SignedJWT;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertTrue;

class JwtEncoderSigningTest {

    private static final String KEY_ID = "hymdall-key-1";
    private static TestJwtSupport jwtSupport;
    private static JwtConfig jwtConfig;
    private static RSAKey signingJwk;

    @BeforeAll
    static void setUp() throws Exception {
        jwtSupport = new TestJwtSupport();
        jwtConfig = new JwtConfig();
        ReflectionTestUtils.setField(jwtConfig, "privateKeyPath",
                jwtSupport.getPrivateKeyPath().toAbsolutePath().toString());
        ReflectionTestUtils.setField(jwtConfig, "publicKeyPath",
                jwtSupport.getPublicKeyPath().toAbsolutePath().toString());
        ReflectionTestUtils.setField(jwtConfig, "keyId", KEY_ID);
        signingJwk = jwtConfig.rsaKey();
    }

    @AfterAll
    static void tearDown() {
        if (jwtSupport != null) {
            jwtSupport.cleanup();
        }
    }

    @Test
    void signsRs256TokenAndVerifiesItUsingPublicJwks() throws Exception {
        assertThat(signingJwk.isPrivate()).isTrue();
        assertThat(signingJwk.getPrivateExponent()).isNotNull();
        assertThat(signingJwk.getModulus()).isEqualTo(
                jwtSupport.getPrimaryRsaJwk().getModulus());
        assertThat(signingJwk.getPublicExponent()).isEqualTo(
                jwtSupport.getPrimaryRsaJwk().getPublicExponent());
        assertThat(signingJwk.getKeyID()).isEqualTo(KEY_ID);
        assertThat(signingJwk.getKeyUse()).isEqualTo(KeyUse.SIGNATURE);
        assertThat(signingJwk.getAlgorithm()).isEqualTo(JWSAlgorithm.RS256);

        JwtEncoder encoder = jwtConfig.jwtEncoder(signingJwk);
        JwtService jwtService = new JwtService(encoder, KEY_ID);
        String token = jwtService.generateAccessToken(UUID.randomUUID()).token();
        SignedJWT signedJwt = SignedJWT.parse(token);

        assertThat(signedJwt.getHeader().getAlgorithm()).isEqualTo(JWSAlgorithm.RS256);
        assertThat(signedJwt.getHeader().getKeyID()).isEqualTo(KEY_ID);

        Map<String, Object> jwksJson = new JwksService(signingJwk, KEY_ID).getJwks();
        RSAKey publishedKey = (RSAKey) JWKSet.parse(jwksJson).getKeyByKeyId(KEY_ID);
        assertThat(publishedKey).isNotNull();
        assertThat(publishedKey.isPrivate()).isFalse();
        assertThat(publishedKey.getModulus()).isEqualTo(signingJwk.getModulus());
        assertThat(publishedKey.getPublicExponent()).isEqualTo(signingJwk.getPublicExponent());
        assertThat(publishedKey.getKeyUse()).isEqualTo(KeyUse.SIGNATURE);
        assertThat(publishedKey.getAlgorithm()).isEqualTo(JWSAlgorithm.RS256);
        assertTrue(signedJwt.verify(new RSASSAVerifier(publishedKey.toRSAPublicKey())));
        assertThat(jwksJson.toString()).doesNotContain("\"d\"", "\"p\"", "\"q\"",
                "\"dp\"", "\"dq\"", "\"qi\"", "\"oth\"");

        JwtDecoder decoder = jwtConfig.jwtDecoder(signingJwk);
        assertThat(decoder.decode(token).getSubject()).isNotBlank();
    }
}
