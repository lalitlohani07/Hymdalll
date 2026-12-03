package com.lalit.hymdall.security;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.jwk.JWKSet;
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
import java.util.Base64;
import java.util.UUID;

import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtValidators;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.jwt.JwtDecoder;
@Configuration
public class JwtConfig {

    @Value("${hymdall.jwt.private-key}")
    private String privateKeyPath;

    @Value("${hymdall.jwt.public-key}")
    private String publicKeyPath;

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
    public JwtDecoder jwtDecoder(RSAKey rsaKey) throws JOSEException {

        NimbusJwtDecoder decoder = NimbusJwtDecoder
                .withPublicKey(rsaKey.toRSAPublicKey())
                .signatureAlgorithm(SignatureAlgorithm.RS256)
                .build();

        // Validate issuer and standard timestamp claims
        OAuth2TokenValidator<Jwt> issuerValidator =
                JwtValidators.createDefaultWithIssuer("hymdall");

        // Validate the user's UUID


        OAuth2TokenValidator<Jwt> subjectValidator = jwt -> {

            String subject = jwt.getSubject();

            if (subject == null || subject.isBlank()) {
                return OAuth2TokenValidatorResult.failure(
                        new OAuth2Error(
                                "invalid_token",
                                "Missing subject",
                                null
                        )
                );
            }

            try {
                UUID.fromString(subject);
            } catch (IllegalArgumentException exception) {
                return OAuth2TokenValidatorResult.failure(
                        new OAuth2Error(
                                "invalid_token",
                                "Invalid user UUID",
                                null
                        )
                );
            }

            return OAuth2TokenValidatorResult.success();
        };
        // Combine both validators
        OAuth2TokenValidator<Jwt> validator =
                new DelegatingOAuth2TokenValidator<>(
                        issuerValidator,
                        subjectValidator
                );

        decoder.setJwtValidator(validator);

        return decoder;
    }

}
