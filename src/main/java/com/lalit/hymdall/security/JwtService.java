package com.lalit.hymdall.security;

import com.lalit.hymdall.dto.GeneratedToken;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.security.oauth2.jwt.JwsHeader;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.UUID;

@Service
public class JwtService {

    private final JwtEncoder jwtEncoder;
    private static final long ACCESS_TOKEN_DURATION_MINUTES = 15;
    private final String keyId;
    public JwtService(
            JwtEncoder jwtEncoder,
            @Value("${hymdall.jwt.key-id}") String keyId
    ) {
        this.jwtEncoder = jwtEncoder;
        this.keyId = keyId;
    }
    public GeneratedToken generateAccessToken(UUID userId) {

        Instant now = Instant.now();
        Instant expiresAt = now.plus(
                ACCESS_TOKEN_DURATION_MINUTES,
                ChronoUnit.MINUTES
        );

        JwtClaimsSet claims = JwtClaimsSet.builder()
                .issuer("hymdall")
                .issuedAt(now)
                .expiresAt(expiresAt)
                .subject(userId.toString())
                .build();

        JwsHeader header = JwsHeader
                .with(SignatureAlgorithm.RS256)
                .keyId(keyId)
                .build();

        String token = jwtEncoder.encode(
                JwtEncoderParameters.from(header, claims)
        ).getTokenValue();

        return new GeneratedToken(token, expiresAt);
    }
}