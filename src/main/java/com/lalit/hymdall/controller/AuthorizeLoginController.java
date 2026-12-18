package com.lalit.hymdall.controller;

import com.lalit.hymdall.entity.AccountStatus;
import com.lalit.hymdall.repository.UserRepository;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.authority.FactorGrantedAuthority;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.security.web.savedrequest.HttpSessionRequestCache;
import org.springframework.security.web.savedrequest.SavedRequest;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.util.HtmlUtils;
import org.springframework.security.web.csrf.CsrfToken;

import java.io.IOException;
import java.util.List;

@Controller
public class AuthorizeLoginController {
    private final UserRepository users;
    private final PasswordEncoder passwordEncoder;
    private final HttpSessionRequestCache requestCache = new HttpSessionRequestCache();
    private final HttpSessionSecurityContextRepository securityContextRepository = new HttpSessionSecurityContextRepository();

    public AuthorizeLoginController(UserRepository users, PasswordEncoder passwordEncoder) {
        this.users = users;
        this.passwordEncoder = passwordEncoder;
    }

    @GetMapping("/api/v1/auth/authorize-login")
    public void loginPage(CsrfToken csrf, HttpServletResponse response) throws IOException {
        response.setContentType("text/html;charset=UTF-8");
        response.getWriter().write("""
                <!doctype html><html><head><meta charset="utf-8"><title>Sign in to Hymdall</title></head>
                <body><h1>Sign in to Hymdall</h1><form method="post" action="/api/v1/auth/authorize-login">
                <input type="hidden" name="%s" value="%s">
                <label>Email <input type="email" name="email" autocomplete="username" required></label>
                <label>Password <input type="password" name="password" autocomplete="current-password" required></label>
                <button type="submit">Sign in</button></form></body></html>
                """.formatted(HtmlUtils.htmlEscape(csrf.getParameterName()), HtmlUtils.htmlEscape(csrf.getToken())));
    }

    @PostMapping("/api/v1/auth/authorize-login")
    public void login(@RequestParam String email, @RequestParam String password,
                      HttpServletRequest request, HttpServletResponse response) throws IOException {
        var user = users.findByEmail(email.trim().toLowerCase()).orElse(null);
        if (user == null || user.getPasswordHash() == null
                || user.getStatus() != AccountStatus.ACTIVE
                || !passwordEncoder.matches(password, user.getPasswordHash())) {
            response.sendError(HttpServletResponse.SC_UNAUTHORIZED, "Invalid email or password");
            return;
        }
        var authentication = UsernamePasswordAuthenticationToken.authenticated(
                user.getEmail(), null, List.of(new SimpleGrantedAuthority("ROLE_USER"),
                        FactorGrantedAuthority.fromFactor("password")));
        var context = org.springframework.security.core.context.SecurityContextHolder.createEmptyContext();
        context.setAuthentication(authentication);
        org.springframework.security.core.context.SecurityContextHolder.setContext(context);
        securityContextRepository.saveContext(context, request, response);
        SavedRequest saved = requestCache.getRequest(request, response);
        response.sendRedirect(saved == null ? "/" : saved.getRedirectUrl());
    }
}
