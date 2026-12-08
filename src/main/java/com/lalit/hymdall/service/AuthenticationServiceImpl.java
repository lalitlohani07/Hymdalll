package com.lalit.hymdall.service;
import com.lalit.hymdall.dto.GeneratedToken;
import com.lalit.hymdall.dto.LoginRequest;
import com.lalit.hymdall.dto.LoginResponse;
import com.lalit.hymdall.dto.LoginResult;
import com.lalit.hymdall.entity.AccountStatus;
import com.lalit.hymdall.entity.User;
import com.lalit.hymdall.exception.InvalidCredentialsException;
import com.lalit.hymdall.repository.UserRepository;
import com.lalit.hymdall.security.JwtService;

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

        String normalizedEmail = request.email().trim().toLowerCase();

        User user = userRepository.findByEmail(normalizedEmail)
                .orElseThrow(() ->
                        new InvalidCredentialsException("Invalid email or password")
                );

        if (!passwordEncoder.matches(request.password(), user.getPasswordHash())) {
            throw new InvalidCredentialsException("Invalid email or password");
        }

        if (user.getStatus() != AccountStatus.ACTIVE) {
            throw new InvalidCredentialsException("Invalid email or password");
        }

        // Generate access token
        GeneratedToken generatedToken =
                jwtService.generateAccessToken(user.getId());

        // Create a new login session
        UUID familyId = UUID.randomUUID();

        // Generate and save refresh token
        String refreshToken =
                refreshTokenService.createRefreshToken(user, familyId);

        LoginResponse response = new LoginResponse(
                generatedToken.token(),
                "Bearer",
                generatedToken.expiresAt()
        );

        return new LoginResult(response, refreshToken);
    }
}
