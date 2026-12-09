
package com.lalit.hymdall.service;

import com.lalit.hymdall.entity.RefreshToken;
import com.lalit.hymdall.entity.RefreshTokenRevocationReason;
import com.lalit.hymdall.entity.User;
import com.lalit.hymdall.repository.RefreshTokenRepository;

import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.LocalDateTime;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.UUID;
import com.lalit.hymdall.dto.RefreshTokenRotationResult;
import com.lalit.hymdall.exception.InvalidCredentialsException;
@Service
public class RefreshTokenService {

    private final RefreshTokenRepository refreshTokenRepository;
    private final SecureRandom secureRandom = new SecureRandom();

    public RefreshTokenService(
            RefreshTokenRepository refreshTokenRepository
    ) {
        this.refreshTokenRepository = refreshTokenRepository;
    }

    private String generateRawToken() {

        byte[] randomBytes = new byte[32];
        secureRandom.nextBytes(randomBytes);

        return Base64.getUrlEncoder()
                .withoutPadding()
                .encodeToString(randomBytes);
    }

    private String hashToken(String rawToken) {

        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");

            byte[] hashedBytes = digest.digest(
                    rawToken.getBytes(StandardCharsets.UTF_8)
            );

            return HexFormat.of().formatHex(hashedBytes);

        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(
                    "SHA-256 algorithm unavailable", e
            );
        }
    }

    @Transactional
    public String createRefreshToken(User user, UUID familyId) {

        String rawToken = generateRawToken();
        String tokenHash = hashToken(rawToken);

        LocalDateTime now = LocalDateTime.now();

        RefreshToken refreshToken = new RefreshToken(
                user,
                tokenHash,
                familyId,
                now.plusDays(7),
                now
        );

        refreshTokenRepository.save(refreshToken);

        return rawToken;
    }
    @Transactional
    public RefreshTokenRotationResult rotateRefreshToken(String rawToken) {
         final RevokeTokenFamilyService revokeTokenFamilyService = null;
        String tokenHash = hashToken(rawToken);

        RefreshToken oldToken = refreshTokenRepository
                .findByTokenHashForUpdate(tokenHash)
                .orElseThrow(() ->
                        new InvalidCredentialsException("Invalid refresh token")
                );

        // Check whether the token was already revoked.
        if (oldToken.isRevoked()) {

            // Reuse detected: the token was previously rotated.
            if (oldToken.getRevocationReason()
                    == RefreshTokenRevocationReason.ROTATED) {

                revokeTokenFamilyService.revokeTokenFamily(
                        oldToken.getFamilyId()
                );

                throw new InvalidCredentialsException(
                        "Invalid refresh token"
                );
            }

            throw new InvalidCredentialsException(
                    "Invalid refresh token"
            );
        }

        // Check expiration.
        if (oldToken.isExpired()) {
            throw new InvalidCredentialsException(
                    "Invalid refresh token"
            );
        }

        // Generate replacement refresh token.
        String newRawToken = generateRawToken();
        String newTokenHash = hashToken(newRawToken);

        LocalDateTime now = LocalDateTime.now();

        RefreshToken newToken = new RefreshToken(
                oldToken.getUser(),
                newTokenHash,
                oldToken.getFamilyId(),
                now.plusDays(7),
                now
        );

        newToken = refreshTokenRepository.save(newToken);

        // Revoke old token and link it to replacement.
        oldToken.markReplacedBy(newToken.getId());

        return new RefreshTokenRotationResult(
                oldToken.getUser(),
                newRawToken
        );
    }
    @Transactional
    public void revokeTokenFamily(UUID familyId) {

        List<RefreshToken> tokens =
                refreshTokenRepository
                        .findAllByFamilyIdAndRevokedAtIsNull(familyId);

        for (RefreshToken token : tokens) {
            token.revoke(RefreshTokenRevocationReason.REUSE_DETECTED);
        }

    }
}

