
package com.lalit.hymdall.service;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.util.Map;

@Service
public class JwksService {

    private final RSAKey rsaKey;
    private final String keyId;

    public JwksService(
            RSAKey rsaKey,
            @Value("${hymdall.jwt.key-id:hymdall-key-1}")
            String keyId
    ) {
        this.rsaKey = rsaKey;
        this.keyId = keyId;
    }


    public Map<String, Object> getJwks() {

        try {
            RSAKey publicJwk = new RSAKey.Builder(
                    rsaKey.toRSAPublicKey()
            )
                    .keyUse(KeyUse.SIGNATURE)
                    .algorithm(JWSAlgorithm.RS256)
                    .keyID(keyId)
                    .build();

            return new JWKSet(publicJwk).toJSONObject();

        } catch (JOSEException exception) {
            throw new IllegalStateException(
                    "Failed to generate JWKS from RSA public key",
                    exception
            );
        }
    }
}

