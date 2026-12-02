package com.lalit.hymdall.controller;

import com.lalit.hymdall.dto.LoginRequest;
import com.lalit.hymdall.dto.LoginResponse;
import com.lalit.hymdall.dto.UserRegistrationRequest;
import com.lalit.hymdall.dto.UserRegistrationResponse;
import com.lalit.hymdall.entity.User;
import com.lalit.hymdall.service.AuthenticationService;
import com.lalit.hymdall.service.UserRegistrationService;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.AnonymousAuthenticationProvider;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/v1/auth")
public class AuthController {
    private final AuthenticationService authenticationService;
    private final UserRegistrationService userRegistrationService;

    public AuthController(
            UserRegistrationService userRegistrationService,
            AuthenticationService authenticationService) {

        this.userRegistrationService = userRegistrationService;
        this.authenticationService = authenticationService;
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
        LoginResponse response = authenticationService.authenticate(request);

        return ResponseEntity.ok(response);
    }
    @GetMapping("/test")
    public ResponseEntity<String> test() {
        return ResponseEntity.ok("JWT authentication successful");
    }
}