
package com.lalit.hymdall;

import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jwt.SignedJWT;

import org.junit.jupiter.api.Test;

import java.net.URL;

import static org.junit.jupiter.api.Assertions.*;

class JwksVerificationTest {

    @Test
    void shouldVerifyJwtUsingPublishedJwks() throws Exception {

        String token = System.getenv("HYMDALL_ACCESS_TOKEN");

        assertNotNull(token, "Access token is missing");

        SignedJWT signedJWT = SignedJWT.parse(token);

        String kid = signedJWT.getHeader().getKeyID();

        assertEquals("hymdall-key-1", kid);

        // Retrieve public keys from Hymdall
        JWKSet jwkSet = JWKSet.load(
                new URL("http://localhost:8080/.well-known/jwks.json")
        );

        // Find the matching public key
        RSAKey publicKey = (RSAKey) jwkSet.getKeyByKeyId(kid);

        assertNotNull(publicKey, "Public key not found");

        // Verify JWT signature
        RSASSAVerifier verifier = new RSASSAVerifier(
                publicKey.toRSAPublicKey()
        );

        assertTrue(
                signedJWT.verify(verifier),
                "JWT signature verification failed"
        );
    }
}

