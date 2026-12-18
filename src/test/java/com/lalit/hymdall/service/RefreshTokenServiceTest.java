package com.lalit.hymdall.service;

import com.lalit.hymdall.dto.RefreshTokenRotationResult;
import com.lalit.hymdall.entity.RefreshToken;
import com.lalit.hymdall.entity.RefreshTokenRevocationReason;
import com.lalit.hymdall.entity.User;
import com.lalit.hymdall.exception.InvalidCredentialsException;
import com.lalit.hymdall.repository.RefreshTokenRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.test.util.ReflectionTestUtils;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.LocalDateTime;
import java.util.HexFormat;
import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class RefreshTokenServiceTest {

    @Mock
    private RefreshTokenRepository refreshTokenRepository;

    @Mock
    private RevokeTokenFamilyService revokeTokenFamilyService;

    private RefreshTokenService refreshTokenService;

    @BeforeEach
    void setUp() {
        refreshTokenService = new RefreshTokenService(refreshTokenRepository, revokeTokenFamilyService);
    }

    private static String sha256(String raw) throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256")
                .digest(raw.getBytes(StandardCharsets.UTF_8));
        return HexFormat.of().formatHex(digest);
    }

    @Test
    void createRefreshToken_storesSha256HashNotRawToken() throws Exception {
        User user = new User("Alice", "alice@example.com", "hash");
        UUID familyId = UUID.randomUUID();
        when(refreshTokenRepository.save(any(RefreshToken.class)))
                .thenAnswer(inv -> inv.getArgument(0));

        String rawToken = refreshTokenService.createRefreshToken(user, familyId);

        assertThat(rawToken).isNotBlank();
        ArgumentCaptor<RefreshToken> captor = ArgumentCaptor.forClass(RefreshToken.class);
        verify(refreshTokenRepository).save(captor.capture());

        RefreshToken saved = captor.getValue();
        String storedHash = (String) ReflectionTestUtils.getField(saved, "tokenHash");
        assertThat(storedHash).isEqualTo(sha256(rawToken));
        assertThat(storedHash).isNotEqualTo(rawToken);
        assertThat(saved.getFamilyId()).isEqualTo(familyId);
    }

    @Test
    void rotateRefreshToken_validToken_rotatesAndPreservesFamily() throws Exception {
        User user = new User("Alice", "alice@example.com", "hash");
        UUID familyId = UUID.randomUUID();
        String rawOld = "raw-old-token";
        RefreshToken oldToken = new RefreshToken(
                user,
                sha256(rawOld),
                familyId,
                LocalDateTime.now().plusDays(7),
                LocalDateTime.now()
        );
        ReflectionTestUtils.setField(oldToken, "id", UUID.randomUUID());

        when(refreshTokenRepository.findByTokenHashForUpdate(sha256(rawOld)))
                .thenReturn(Optional.of(oldToken));
        when(refreshTokenRepository.save(any(RefreshToken.class)))
                .thenAnswer(inv -> {
                    RefreshToken t = inv.getArgument(0);
                    ReflectionTestUtils.setField(t, "id", UUID.randomUUID());
                    return t;
                });

        RefreshTokenRotationResult result = refreshTokenService.rotateRefreshToken(rawOld);

        assertThat(result.user()).isSameAs(user);
        assertThat(result.refreshToken()).isNotBlank().isNotEqualTo(rawOld);
        assertThat(oldToken.isRevoked()).isTrue();
        assertThat(oldToken.getRevocationReason()).isEqualTo(RefreshTokenRevocationReason.ROTATED);
        assertThat(ReflectionTestUtils.getField(oldToken, "replacedByTokenId")).isNotNull();
        verifyNoInteractions(revokeTokenFamilyService);
    }

    @Test
    void rotateRefreshToken_reusedRotatedToken_revokesFamilyAndThrows() throws Exception {
        User user = new User("Alice", "alice@example.com", "hash");
        UUID familyId = UUID.randomUUID();
        String rawOld = "reused-token";
        RefreshToken oldToken = new RefreshToken(
                user,
                sha256(rawOld),
                familyId,
                LocalDateTime.now().plusDays(7),
                LocalDateTime.now()
        );
        oldToken.markReplacedBy(UUID.randomUUID());

        when(refreshTokenRepository.findByTokenHashForUpdate(sha256(rawOld)))
                .thenReturn(Optional.of(oldToken));

        assertThatThrownBy(() -> refreshTokenService.rotateRefreshToken(rawOld))
                .isInstanceOf(InvalidCredentialsException.class);

        verify(revokeTokenFamilyService).revokeTokenFamily(familyId, RefreshTokenRevocationReason.REUSE_DETECTED);
    }

    @Test
    void rotateRefreshToken_expiredToken_throwsInvalidCredentials() throws Exception {
        User user = new User("Alice", "alice@example.com", "hash");
        UUID familyId = UUID.randomUUID();
        String rawOld = "expired-token";
        RefreshToken oldToken = new RefreshToken(
                user,
                sha256(rawOld),
                familyId,
                LocalDateTime.now().minusMinutes(1),
                LocalDateTime.now().minusDays(7)
        );

        when(refreshTokenRepository.findByTokenHashForUpdate(sha256(rawOld)))
                .thenReturn(Optional.of(oldToken));

        assertThatThrownBy(() -> refreshTokenService.rotateRefreshToken(rawOld))
                .isInstanceOf(InvalidCredentialsException.class);
        verifyNoInteractions(revokeTokenFamilyService);
    }

    @Test
    void rotateRefreshToken_deactivatedUser_revokesFamilyAndThrows() throws Exception {
        User user = new User("Alice", "alice@example.com", "hash");
        user.deactivate();
        UUID familyId = UUID.randomUUID();
        String rawOld = "active-token-inactive-user";
        RefreshToken oldToken = new RefreshToken(
                user,
                sha256(rawOld),
                familyId,
                LocalDateTime.now().plusDays(7),
                LocalDateTime.now()
        );

        when(refreshTokenRepository.findByTokenHashForUpdate(sha256(rawOld)))
                .thenReturn(Optional.of(oldToken));

        assertThatThrownBy(() -> refreshTokenService.rotateRefreshToken(rawOld))
                .isInstanceOf(InvalidCredentialsException.class);

        verify(revokeTokenFamilyService).revokeTokenFamily(familyId, RefreshTokenRevocationReason.ACCOUNT_DEACTIVATED);
    }

    @Test
    void revokeFamilyByRawToken_revokesFamilyWithLogoutReason() throws Exception {
        User user = new User("Alice", "alice@example.com", "hash");
        UUID familyId = UUID.randomUUID();
        String rawToken = "logout-token";
        RefreshToken token = new RefreshToken(
                user,
                sha256(rawToken),
                familyId,
                LocalDateTime.now().plusDays(7),
                LocalDateTime.now()
        );

        when(refreshTokenRepository.findByTokenHash(sha256(rawToken)))
                .thenReturn(Optional.of(token));

        refreshTokenService.revokeFamilyByRawToken(rawToken);

        verify(revokeTokenFamilyService).revokeTokenFamily(familyId, RefreshTokenRevocationReason.LOGOUT);
    }

    @Test
    void logoutRevokesOnlyMatchingFamilyAndMakesItsRefreshTokensUnusable() throws Exception {
        User user = new User("Alice", "alice@example.com", "hash");
        UUID familyId = UUID.randomUUID();
        UUID independentFamilyId = UUID.randomUUID();
        String rawCurrent = "logout-current-token";
        RefreshToken current = new RefreshToken(user, sha256(rawCurrent), familyId,
                LocalDateTime.now().plusDays(7), LocalDateTime.now());
        RefreshToken rotated = new RefreshToken(user, sha256("logout-rotated-token"), familyId,
                LocalDateTime.now().plusDays(7), LocalDateTime.now());
        RefreshToken otherSession = new RefreshToken(user, sha256("other-session-token"), independentFamilyId,
                LocalDateTime.now().plusDays(7), LocalDateTime.now());
        when(refreshTokenRepository.findByTokenHash(sha256(rawCurrent))).thenReturn(Optional.of(current));
        when(refreshTokenRepository.findAllByFamilyIdAndRevokedAtIsNull(familyId))
                .thenReturn(java.util.List.of(current, rotated));
        when(refreshTokenRepository.findByTokenHashForUpdate(sha256(rawCurrent)))
                .thenReturn(Optional.of(current));
        refreshTokenService = new RefreshTokenService(refreshTokenRepository,
                new RevokeTokenFamilyService(refreshTokenRepository));

        refreshTokenService.revokeFamilyByRawToken(rawCurrent);

        assertThat(current.isRevoked()).isTrue();
        assertThat(rotated.isRevoked()).isTrue();
        assertThat(otherSession.isRevoked()).isFalse();
        assertThat(current.getRevocationReason()).isEqualTo(RefreshTokenRevocationReason.LOGOUT);
        assertThatThrownBy(() -> refreshTokenService.rotateRefreshToken(rawCurrent))
                .isInstanceOf(InvalidCredentialsException.class);
    }
}
