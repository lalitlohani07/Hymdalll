
package com.lalit.hymdall.service;

import com.lalit.hymdall.dto.RefreshTokenRotationResult;
import com.lalit.hymdall.entity.AccountStatus;
import com.lalit.hymdall.entity.RefreshToken;
import com.lalit.hymdall.entity.RefreshTokenRevocationReason;
import com.lalit.hymdall.entity.User;
import com.lalit.hymdall.exception.InvalidCredentialsException;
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
import java.util.UUID;

@Service
public class RefreshTokenService {

    private final RefreshTokenRepository refreshTokenRepository;
    private final RevokeTokenFamilyService revokeTokenFamilyService;
    private final SecureRandom secureRandom = new SecureRandom();

    public RefreshTokenService(
            RefreshTokenRepository refreshTokenRepository,
            RevokeTokenFamilyService revokeTokenFamilyService
    ) {
        this.refreshTokenRepository = refreshTokenRepository;
        this.revokeTokenFamilyService = revokeTokenFamilyService;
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
                        oldToken.getFamilyId(),
                        RefreshTokenRevocationReason.REUSE_DETECTED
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

        User user = oldToken.getUser();
        if (user.getStatus() != AccountStatus.ACTIVE) {
            revokeTokenFamilyService.revokeTokenFamily(
                    oldToken.getFamilyId(),
                    RefreshTokenRevocationReason.ACCOUNT_DEACTIVATED
            );
            throw new InvalidCredentialsException(
                    "Invalid refresh token"
            );
        }

        // Generate replacement refresh token.
        String newRawToken = generateRawToken();
        String newTokenHash = hashToken(newRawToken);

        LocalDateTime now = LocalDateTime.now();

        RefreshToken newToken = new RefreshToken(
                user,
                newTokenHash,
                oldToken.getFamilyId(),
                now.plusDays(7),
                now
        );

        newToken = refreshTokenRepository.save(newToken);

        // Revoke old token and link it to replacement.
        oldToken.markReplacedBy(newToken.getId());

        return new RefreshTokenRotationResult(
                user,
                newRawToken
        );
    }

    @Transactional
    public void revokeFamilyByRawToken(String rawToken) {
        if (rawToken == null || rawToken.isBlank()) {
            return;
        }

        String tokenHash = hashToken(rawToken);
        refreshTokenRepository.findByTokenHash(tokenHash)
                .ifPresent(token -> revokeTokenFamilyService.revokeTokenFamily(
                        token.getFamilyId(),
                        RefreshTokenRevocationReason.LOGOUT
                ));
    }
}

