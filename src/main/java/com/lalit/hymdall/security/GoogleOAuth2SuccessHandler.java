
package com.lalit.hymdall.security;

import com.lalit.hymdall.entity.User;
import com.lalit.hymdall.service.AuthenticationService;
import com.lalit.hymdall.service.GoogleUserProvisioningService;
import com.lalit.hymdall.dto.LoginResult;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseCookie;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.security.web.authentication.AuthenticationSuccessHandler;
import org.springframework.stereotype.Component;

import java.io.IOException;

@Component
public class GoogleOAuth2SuccessHandler
        implements AuthenticationSuccessHandler {

    private final GoogleUserProvisioningService
            googleUserProvisioningService;

    private final AuthenticationService authenticationService;
    private final RefreshCookieHelper refreshCookieHelper;

    public GoogleOAuth2SuccessHandler(
            GoogleUserProvisioningService googleUserProvisioningService,
            AuthenticationService authenticationService,
            RefreshCookieHelper refreshCookieHelper) {

        this.googleUserProvisioningService =
                googleUserProvisioningService;

        this.authenticationService = authenticationService;
        this.refreshCookieHelper = refreshCookieHelper;
    }

    @Override
    public void onAuthenticationSuccess(
            HttpServletRequest request,
            HttpServletResponse response,
            Authentication authentication)
            throws IOException, ServletException {

        OidcUser googleUser = (OidcUser) authentication.getPrincipal();

        // Find or create the Hymdall user.
        User user =
                googleUserProvisioningService.provisionGoogleUser(
                        googleUser
                );

        // Generate Hymdall access JWT and refresh token.
        LoginResult loginResult =
                authenticationService.issueTokensForUser(user);

        // Set refresh token cookie.
        ResponseCookie refreshCookie =
                refreshCookieHelper.createRefreshCookie(loginResult.refreshToken());

        response.addHeader(HttpHeaders.SET_COOKIE, refreshCookie.toString());

        // Return access token.
        response.setContentType("application/json");
        response.setCharacterEncoding("UTF-8");
        response.getWriter().write(
                """
                {
                    "accessToken": "%s",
                    "tokenType": "%s",
                    "expiresAt": "%s"
                }
                """.formatted(
                        loginResult.response().accessToken(),
                        loginResult.response().tokenType(),
                        loginResult.response().expiresAt()
                )
        );
    }
}

