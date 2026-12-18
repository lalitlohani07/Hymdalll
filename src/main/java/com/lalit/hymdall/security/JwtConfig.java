package com.lalit.hymdall.security;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.nimbusds.jose.proc.SecurityContext;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.jwt.NimbusJwtEncoder;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.*;

import org.springframework.core.convert.converter.Converter;
import org.springframework.security.oauth2.jwt.JwtClaimNames;
import org.springframework.security.oauth2.jwt.MappedJwtClaimSetConverter;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtValidators;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtValidators;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
@Configuration
public class JwtConfig {

    @Value("${hymdall.jwt.private-key}")
    private String privateKeyPath;

    @Value("${hymdall.jwt.public-key}")
    private String publicKeyPath;

    @Value("${hymdall.jwt.key-id}")
    private String keyId;

    @Bean
    public RSAKey rsaKey() throws Exception {

        String privatePem = Files.readString(Path.of(privateKeyPath));
        String publicPem = Files.readString(Path.of(publicKeyPath));

        byte[] privateBytes = Base64.getDecoder().decode(
                privatePem.replaceAll("-----[^-]+-----", "")
                        .replaceAll("\\s", "")
        );

        byte[] publicBytes = Base64.getDecoder().decode(
                publicPem.replaceAll("-----[^-]+-----", "")
                        .replaceAll("\\s", "")
        );

        KeyFactory keyFactory = KeyFactory.getInstance("RSA");

        RSAPrivateKey privateKey = (RSAPrivateKey) keyFactory.generatePrivate(
                new PKCS8EncodedKeySpec(privateBytes)
        );

        RSAPublicKey publicKey = (RSAPublicKey) keyFactory.generatePublic(
                new X509EncodedKeySpec(publicBytes)
        );

        return new RSAKey.Builder(publicKey)
                .privateKey(privateKey)
                .keyID(keyId)
                .keyUse(KeyUse.SIGNATURE)
                .algorithm(JWSAlgorithm.RS256)
                .build();
    }

    @Bean
    public JwtEncoder jwtEncoder(RSAKey rsaKey) {

        var jwkSource = new ImmutableJWKSet<SecurityContext>(
                new JWKSet(rsaKey)
        );

        return new NimbusJwtEncoder(jwkSource);
    }


    @Bean
    public JwtDecoder jwtDecoder(
            RSAKey rsaKey,
            @Value("${hymdall.oauth.issuer:http://localhost:8080}") String authorizationServerIssuer) throws JOSEException {

        NimbusJwtDecoder decoder = NimbusJwtDecoder
                 //When a token arrives, Nimbus uses this public key to verify its signature.
                .withPublicKey(rsaKey.toRSAPublicKey())
                //This restricts the accepted signing algorithm to RS256.
                .signatureAlgorithm(SignatureAlgorithm.RS256)
                .build();

        Converter<Map<String, Object>, Map<String, Object>> defaultConverter =
                MappedJwtClaimSetConverter.withDefaults(Collections.emptyMap());

        decoder.setClaimSetConverter(claims -> {
            Map<String, Object> converted =
                    new HashMap<>(defaultConverter.convert(claims));

            if (claims.get(JwtClaimNames.IAT) == null) {
                converted.remove(JwtClaimNames.IAT);
            }

            return converted;
        });
        //it checks if the jwt is generated through hymdall not other software
        // through cliams iss:hymdall
        OAuth2TokenValidator<Jwt> defaultValidator = JwtValidators.createDefault();
        OAuth2TokenValidator<Jwt> issuerValidator = jwt -> {
            String issuer = jwt.getClaimAsString(JwtClaimNames.ISS);
            if ("hymdall".equals(issuer)
                    || (authorizationServerIssuer.equals(issuer) && jwt.getAudience().contains("hymdall"))) {
                return OAuth2TokenValidatorResult.success();
            }
            return OAuth2TokenValidatorResult.failure(
                    new OAuth2Error("invalid_token", "Invalid issuer", null));
        };

        OAuth2TokenValidator<Jwt> customValidator = jwt -> {

            String subject = jwt.getSubject();

            //check wheather subject (UUID) exists or return invalid token
            if (subject == null || subject.isBlank()) {
                return OAuth2TokenValidatorResult.failure(
                        new OAuth2Error("invalid_token", "Missing subject", null)
                );
            }

            try {
                UUID.fromString(subject);
            } catch (IllegalArgumentException exception) {
                return OAuth2TokenValidatorResult.failure(
                        new OAuth2Error("invalid_token", "Invalid user UUID", null)
                );
            }

            if (jwt.getExpiresAt() == null || jwt.getIssuedAt() == null) {
                return OAuth2TokenValidatorResult.failure(
                        new OAuth2Error("invalid_token", "Missing required timestamps", null)
                );
            }

            return OAuth2TokenValidatorResult.success();
        };

        decoder.setJwtValidator(
                new DelegatingOAuth2TokenValidator<>(
                        defaultValidator,
                        issuerValidator,
                        customValidator
                )
        );

        return decoder;
    }

    /** Keeps direct configuration tests and existing callers on the legacy issuer. */
    public JwtDecoder jwtDecoder(RSAKey rsaKey) throws JOSEException {
        return jwtDecoder(rsaKey, "hymdall");
    }

}
