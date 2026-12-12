package com.lalit.hymdall.service;
import com.lalit.hymdall.dto.*;
import com.lalit.hymdall.entity.AccountStatus;
import com.lalit.hymdall.entity.User;
import com.lalit.hymdall.exception.InvalidCredentialsException;
import com.lalit.hymdall.repository.UserRepository;
import com.lalit.hymdall.security.JwtService;
import jakarta.transaction.Transactional;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

import java.util.UUID;

@Service
public class AuthenticationServiceImpl implements AuthenticationService {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final JwtService jwtService;
    private final RefreshTokenService refreshTokenService;

    public AuthenticationServiceImpl(
            UserRepository userRepository,
            PasswordEncoder passwordEncoder,
            JwtService jwtService,
            RefreshTokenService refreshTokenService
    ) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.jwtService = jwtService;
        this.refreshTokenService = refreshTokenService;
    }
    @Override
    public LoginResult authenticate(LoginRequest request) {

        String normalizedEmail =
                request.email().trim().toLowerCase();

        User user = userRepository.findByEmail(normalizedEmail)
                .orElseThrow(() ->
                        new InvalidCredentialsException(
                                "Invalid email or password"
                        )
                );

        if (user.getPasswordHash() == null ||
                !passwordEncoder.matches(
                        request.password(),
                        user.getPasswordHash())) {

            throw new InvalidCredentialsException(
                    "Invalid email or password"
            );
        }

        if (user.getStatus() != AccountStatus.ACTIVE) {
            throw new InvalidCredentialsException(
                    "Invalid email or password"
            );
        }

        return issueTokensForUser(user);
    }
    @Override
    public LoginResult refresh(String rawRefreshToken) {

        if (rawRefreshToken == null || rawRefreshToken.isBlank()) {
            throw new InvalidCredentialsException("Invalid refresh token");
        }

        RefreshTokenRotationResult rotationResult =
                refreshTokenService.rotateRefreshToken(rawRefreshToken);

        User user = rotationResult.user();

        GeneratedToken generatedToken =
                jwtService.generateAccessToken(user.getId());

        LoginResponse response = new LoginResponse(
                generatedToken.token(),
                "Bearer",
                generatedToken.expiresAt()
        );

        return new LoginResult(
                response,
                rotationResult.refreshToken()
        );
    }
    @Override
    @Transactional
    public LoginResult issueTokensForUser(User user) {

        // Generate access JWT
        GeneratedToken generatedToken =
                jwtService.generateAccessToken(user.getId());

        // Create a new session family
        UUID familyId = UUID.randomUUID();

        // Generate and store refresh token
        String refreshToken =
                refreshTokenService.createRefreshToken(user, familyId);

        // Build login response
        LoginResponse response = new LoginResponse(
                generatedToken.token(),
                "Bearer",
                generatedToken.expiresAt()
        );

        return new LoginResult(response, refreshToken);
    }

    @Override
    public void logout(String rawRefreshToken) {
        refreshTokenService.revokeFamilyByRawToken(rawRefreshToken);
    }
}
