package com.lalit.hymdall.controller;

import com.lalit.hymdall.dto.*;
import com.lalit.hymdall.entity.User;
import com.lalit.hymdall.security.RefreshCookieHelper;
import com.lalit.hymdall.service.AuthenticationService;
import com.lalit.hymdall.service.UserRegistrationService;
import jakarta.validation.Valid;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseCookie;
import org.springframework.http.ResponseEntity;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.security.web.authentication.logout.SecurityContextLogoutHandler;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/v1/auth")
public class AuthController {
    private final AuthenticationService authenticationService;
    private final UserRegistrationService userRegistrationService;
    private final RefreshCookieHelper refreshCookieHelper;

    public AuthController(
            UserRegistrationService userRegistrationService,
            AuthenticationService authenticationService,
            RefreshCookieHelper refreshCookieHelper) {

        this.userRegistrationService = userRegistrationService;
        this.authenticationService = authenticationService;
        this.refreshCookieHelper = refreshCookieHelper;
    }


    @PostMapping("/register")
    @ResponseStatus(HttpStatus.CREATED)
    public UserRegistrationResponse register(
            @Valid @RequestBody UserRegistrationRequest request
    ) {

        User user = userRegistrationService.registerUser(request);

        return new UserRegistrationResponse(
                user.getId(),
                user.getName(),
                user.getEmail(),
                user.getCreatedAt()
        );
    }


    @PostMapping("/login")
    public ResponseEntity<LoginResponse> login(
            @Valid @RequestBody LoginRequest request
    ) {
        LoginResult result = authenticationService.authenticate(request);

        ResponseCookie refreshCookie =
                refreshCookieHelper.createRefreshCookie(result.refreshToken());

        return ResponseEntity.ok()
                .header(HttpHeaders.SET_COOKIE, refreshCookie.toString())
                .body(result.response());
    }

    @PostMapping("/refresh")
    public ResponseEntity<LoginResponse> refresh(
            @CookieValue(
                    name = RefreshCookieHelper.REFRESH_COOKIE_NAME,
                    required = false
            ) String refreshToken
    ) {
        LoginResult result =
                authenticationService.refresh(refreshToken);

        ResponseCookie cookie =
                refreshCookieHelper.createRefreshCookie(result.refreshToken());

        return ResponseEntity.ok()
                .header(HttpHeaders.SET_COOKIE, cookie.toString())
                .body(result.response());
    }

    @PostMapping("/logout")
    public ResponseEntity<Void> logout(
            @CookieValue(
                    name = RefreshCookieHelper.REFRESH_COOKIE_NAME,
                    required = false
            ) String refreshToken,
            HttpServletRequest request,
            HttpServletResponse response
    ) {
        authenticationService.logout(refreshToken);
        new SecurityContextLogoutHandler().logout(
                request, response, SecurityContextHolder.getContext().getAuthentication());

        ResponseCookie clearedCookie =
                refreshCookieHelper.clearRefreshCookie();

        return ResponseEntity.noContent()
                .header(HttpHeaders.SET_COOKIE, clearedCookie.toString())
                .build();
    }

    @GetMapping("/csrf")
    public ResponseEntity<Void> getCsrfToken(CsrfToken csrfToken) {

        csrfToken.getToken();

        return ResponseEntity.noContent().build();
    }
    @GetMapping("/test")
    public ResponseEntity<String> test() {
        return ResponseEntity.ok("JWT authentication successful");
    }
}
