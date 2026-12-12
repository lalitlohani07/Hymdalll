package com.lalit.hymdall.service;
import com.lalit.hymdall.entity.RefreshToken;
import com.lalit.hymdall.entity.RefreshTokenRevocationReason;
import com.lalit.hymdall.repository.RefreshTokenRepository;

// Import RefreshTokenRevocationReason from its actual package.

import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;
import java.util.UUID;

@Service
public class RevokeTokenFamilyService {

    private final RefreshTokenRepository refreshTokenRepository;

    public RevokeTokenFamilyService(
            RefreshTokenRepository refreshTokenRepository) {
        this.refreshTokenRepository = refreshTokenRepository;
    }

    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void revokeTokenFamily(UUID familyId) {
        revokeTokenFamily(familyId, RefreshTokenRevocationReason.REUSE_DETECTED);
    }

    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void revokeTokenFamily(UUID familyId, RefreshTokenRevocationReason reason) {

        List<RefreshToken> tokens =
                refreshTokenRepository
                        .findAllByFamilyIdAndRevokedAtIsNull(familyId);

        for (RefreshToken token : tokens) {
            token.revoke(reason);
        }
    }
}
