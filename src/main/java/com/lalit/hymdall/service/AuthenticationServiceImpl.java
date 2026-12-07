package com.lalit.hymdall.service;

import com.lalit.hymdall.dto.GeneratedToken;
import com.lalit.hymdall.dto.LoginRequest;
import com.lalit.hymdall.entity.AccountStatus;
import com.lalit.hymdall.entity.User;
import com.lalit.hymdall.exception.InvalidCredentialsException;
import com.lalit.hymdall.repository.UserRepository;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import com.lalit.hymdall.dto.LoginResponse;
import com.lalit.hymdall.security.JwtService;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import com.lalit.hymdall.security.JwtService;
@Service
public class AuthenticationServiceImpl implements AuthenticationService {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final JwtService jwtService;
    public AuthenticationServiceImpl(
            UserRepository userRepository,
            PasswordEncoder passwordEncoder,
            JwtService jwtService
    ) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.jwtService = jwtService;
    }
    @Override
     public LoginResponse authenticate(LoginRequest request) {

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

        GeneratedToken generatedToken =
                jwtService.generateAccessToken(user.getId());

        return new LoginResponse(
                generatedToken.token(),
                "Bearer",
                generatedToken.expiresAt()
        );
    }

}
