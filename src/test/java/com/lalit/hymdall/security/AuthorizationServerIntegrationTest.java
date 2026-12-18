package com.lalit.hymdall.security;

import com.lalit.hymdall.dto.UserRegistrationRequest;
import com.lalit.hymdall.entity.User;
import com.lalit.hymdall.repository.UserRepository;
import com.lalit.hymdall.service.UserRegistrationService;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.RSAKey;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.DefaultApplicationArguments;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.util.MultiValueMap;
import org.springframework.web.util.UriComponentsBuilder;

import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.http.MediaType.APPLICATION_FORM_URLENCODED;
import static org.springframework.http.MediaType.TEXT_HTML;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

@SpringBootTest(properties = {
        "hymdall.oauth.issuer=http://localhost:8080",
        "hymdall.oauth.clients.devpilot.redirect-uri=http://127.0.0.1:9001/callback",
        "hymdall.oauth.clients.taskflow.redirect-uri=http://127.0.0.1:9002/callback",
        "spring.jpa.show-sql=false"
})
@AutoConfigureMockMvc
class AuthorizationServerIntegrationTest {
    private static final String CLIENT_ID = "devpilot";
    private static final String CALLBACK = "http://127.0.0.1:9001/callback";
    private static final String SCOPE = AuthorizationServerConfig.PROFILE_SCOPE;
    private static final Pattern INPUT = Pattern.compile("<input\\b[^>]*>", Pattern.CASE_INSENSITIVE);
    private static final Pattern ATTRIBUTE = Pattern.compile("([\\w-]+)=\"([^\"]*)\"");

    @Autowired MockMvc mockMvc;
    @Autowired JdbcTemplate jdbc;
    @Autowired RegisteredClientRepository clients;
    @Autowired UserRegistrationService registrationService;
    @Autowired UserRepository users;
    @Autowired org.springframework.context.ApplicationContext applicationContext;
    @Autowired RSAKey signingKey;

    private User testUser;

    @AfterEach
    void removeTemporaryData() {
        if (testUser == null) return;
        String email = testUser.getEmail();
        jdbc.update("DELETE FROM oauth2_authorization WHERE principal_name = ?", email);
        jdbc.update("DELETE FROM oauth2_authorization_consent WHERE principal_name = ?", email);
        jdbc.update("DELETE FROM refresh_tokens WHERE user_id = UNHEX(REPLACE(?, '-', ''))", testUser.getId().toString());
        jdbc.update("DELETE FROM user_identities WHERE user_id = UNHEX(REPLACE(?, '-', ''))", testUser.getId().toString());
        users.deleteById(testUser.getId());
    }

    @Test
    void migrationAndClientBootstrapArePersistentAndIdempotent() throws Exception {
        assertThat(jdbc.queryForObject(
                "SELECT COUNT(*) FROM flyway_schema_history WHERE version = '5' AND success = 1", Integer.class))
                .isEqualTo(1);
        assertThat(jdbc.queryForObject(
                "SELECT COUNT(*) FROM flyway_schema_history WHERE version = '6' AND success = 1", Integer.class))
                .isEqualTo(1);
        for (String table : List.of("oauth2_registered_client", "oauth2_authorization",
                "oauth2_authorization_consent")) {
            assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM information_schema.tables "
                    + "WHERE table_schema = DATABASE() AND table_name = ?", Integer.class, table)).isEqualTo(1);
        }

        RegisteredClient devpilotBefore = clients.findByClientId("devpilot");
        RegisteredClient taskflowBefore = clients.findByClientId("taskflow");
        assertThat(devpilotBefore).isNotNull();
        assertThat(taskflowBefore).isNotNull();
        assertThat(devpilotBefore.getRedirectUris()).containsExactly(CALLBACK);
        assertThat(taskflowBefore.getRedirectUris()).containsExactly("http://127.0.0.1:9002/callback");
        assertThat(devpilotBefore.getClientAuthenticationMethods()).contains(ClientAuthenticationMethod.NONE);
        assertThat(devpilotBefore.getAuthorizationGrantTypes()).contains(AuthorizationGrantType.AUTHORIZATION_CODE);
        assertThat(devpilotBefore.getClientSettings().isRequireProofKey()).isTrue();
        assertThat(devpilotBefore.getScopes()).contains("openid", "profile", "email");
        assertThat(devpilotBefore.getClientSettings().isRequireAuthorizationConsent()).isTrue();
        assertThat(devpilotBefore.getTokenSettings().getAuthorizationCodeTimeToLive()).isEqualTo(Duration.ofMinutes(2));
        assertThat(devpilotBefore.getTokenSettings().getAccessTokenTimeToLive()).isEqualTo(Duration.ofMinutes(10));

        int countBefore = jdbc.queryForObject("SELECT COUNT(*) FROM oauth2_registered_client", Integer.class);
        ApplicationArguments arguments = new DefaultApplicationArguments(new String[0]);
        applicationContext.getBean("configuredOAuthClients", org.springframework.boot.ApplicationRunner.class).run(arguments);
        assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM oauth2_registered_client", Integer.class))
                .isEqualTo(countBefore);
        assertThat(clients.findByClientId("devpilot").getId()).isEqualTo(devpilotBefore.getId());
        assertThat(clients.findByClientId("taskflow").getId()).isEqualTo(taskflowBefore.getId());
        assertThat(clients.findByClientId("devpilot").getRedirectUris()).containsExactly(CALLBACK);
    }

    @Test
    void oidcDiscoveryAdvertisesConfiguredEndpointsAndSupportedFlow() throws Exception {
        MvcResult result = mockMvc.perform(get("/.well-known/openid-configuration")).andReturn();
        assertThat(result.getResponse().getStatus()).isEqualTo(200);
        String metadata = result.getResponse().getContentAsString();
        assertThat(metadata).contains("http://localhost:8080", "authorization_endpoint", "token_endpoint",
                "userinfo_endpoint", "http://localhost:8080/.well-known/jwks.json", "RS256", "S256",
                "authorization_code", "openid", "profile", "email", "end_session_endpoint",
                "http://localhost:8080/connect/logout");
    }

    @Test
    void oidcCodeFlowIssuesIdTokenAndScopedUserInfoWithSameSubject() throws Exception {
        String email = "oidc-junit-" + UUID.randomUUID() + "@example.test";
        String password = UUID.randomUUID() + "-A9!";
        testUser = registrationService.registerUser(new UserRegistrationRequest("OIDC Integration", email, password));
        String verifier = newVerifier();
        String nonce = newVerifier();
        MultiValueMap<String, String> params = authorizationParameters(newVerifier(), challenge(verifier));
        params.set("scope", "openid profile email");
        params.set("nonce", nonce);

        MvcResult unauthenticated = mockMvc.perform(authorizationGet(params).accept(TEXT_HTML)).andReturn();
        MockHttpSession session = (MockHttpSession) unauthenticated.getRequest().getSession(false);
        assertThat(session).isNotNull();
        mockMvc.perform(get("/api/v1/auth/csrf").session(session));
        MvcResult loginPage = mockMvc.perform(get("/api/v1/auth/authorize-login").session(session).accept(TEXT_HTML)).andReturn();
        String csrf = inputValue(loginPage.getResponse().getContentAsString(), "_csrf");
        Cookie cookie = loginPage.getResponse().getCookie("XSRF-TOKEN");
        MockHttpServletRequestBuilder login = post("/api/v1/auth/authorize-login").session(session)
                .param("email", email).param("password", password).param("_csrf", csrf)
                .header("X-XSRF-TOKEN", cookie == null ? csrf : cookie.getValue());
        if (cookie != null) login.cookie(cookie);
        mockMvc.perform(login);

        MvcResult consentPage = mockMvc.perform(authorizationGet(params).session(session).accept(TEXT_HTML)).andReturn();
        String consentHtml = consentPage.getResponse().getContentAsString();
        MvcResult consent = mockMvc.perform(post(formAction(consentHtml)).session(session)
                        .contentType(APPLICATION_FORM_URLENCODED).param("client_id", CLIENT_ID)
                        .param("state", inputValue(consentHtml, "state"))
                        .param("scope", "openid", "profile", "email"))
                .andReturn();
        URI callback = URI.create(consent.getResponse().getRedirectedUrl());
        String code = queryParameters(callback).get("code");
        assertThat(code).isNotBlank();

        MvcResult token = mockMvc.perform(tokenPost(code, verifier)).andReturn();
        assertThat(token.getResponse().getStatus()).isEqualTo(200);
        String idToken = jsonField(token.getResponse().getContentAsString(), "id_token");
        var idClaims = SignedJWT.parse(idToken).getJWTClaimsSet();
        assertThat(idClaims.getIssuer()).isEqualTo("http://localhost:8080");
        assertThat(idClaims.getAudience()).containsExactly(CLIENT_ID);
        assertThat(idClaims.getSubject()).isEqualTo(testUser.getId().toString());
        assertThat(idClaims.getStringClaim("nonce")).isEqualTo(nonce);
        assertThat(idClaims.getStringClaim("name")).isEqualTo("OIDC Integration");
        assertThat(idClaims.getStringClaim("preferred_username")).isEqualTo(email);
        assertThat(idClaims.getStringClaim("email")).isEqualTo(email);
        assertThat(idClaims.getBooleanClaim("email_verified")).isFalse();

        String accessToken = jsonField(token.getResponse().getContentAsString(), "access_token");
        MvcResult userInfo = mockMvc.perform(get("/userinfo").header("Authorization", "Bearer " + accessToken)).andReturn();
        assertThat(userInfo.getResponse().getStatus()).isEqualTo(200);
        String userInfoBody = userInfo.getResponse().getContentAsString();
        assertThat(jsonField(userInfoBody, "sub")).isEqualTo(idClaims.getSubject());
        assertThat(jsonField(userInfoBody, "name")).isEqualTo("OIDC Integration");
        assertThat(jsonField(userInfoBody, "preferred_username")).isEqualTo(email);
        assertThat(jsonField(userInfoBody, "email")).isEqualTo(email);

        assertThat(mockMvc.perform(get("/userinfo")).andReturn().getResponse().getStatus()).isBetween(400, 401);
        assertThat(mockMvc.perform(get("/userinfo").header("Authorization", "Bearer malformed"))
                .andReturn().getResponse().getStatus()).isEqualTo(401);
        String invalidSignature = accessToken.substring(0, accessToken.length() - 1)
                + (accessToken.endsWith("A") ? "B" : "A");
        assertThat(mockMvc.perform(get("/userinfo").header("Authorization", "Bearer " + invalidSignature))
                .andReturn().getResponse().getStatus()).isEqualTo(401);
        var original = SignedJWT.parse(accessToken).getJWTClaimsSet();
        assertRejectedUserInfo(resign(original, "https://wrong-issuer.example", original.getExpirationTime()));
        assertRejectedUserInfo(resign(original, original.getIssuer(), java.util.Date.from(Instant.now().minusSeconds(30))));
        assertRejectedUserInfo(resignWithAudience(original, "unregistered-client"));
    }

    @Test
    void fullAuthorizationCodePkceFlowAndNegativeCases() throws Exception {
        String email = "oauth-junit-" + UUID.randomUUID() + "@example.test";
        String password = UUID.randomUUID() + "-A9!";
        testUser = registrationService.registerUser(new UserRegistrationRequest("OAuth Integration", email, password));

        String verifier = newVerifier();
        String challenge = challenge(verifier);
        String state = newVerifier();
        MultiValueMap<String, String> validRequest = authorizationParameters(state, challenge);

        MvcResult unauthenticated = mockMvc.perform(authorizationGet(validRequest).accept(TEXT_HTML))
                .andReturn();
        assertThat(unauthenticated.getResponse().getStatus()).isBetween(300, 399);
        assertThat(unauthenticated.getResponse().getRedirectedUrl()).contains("/api/v1/auth/authorize-login");
        MockHttpSession session = (MockHttpSession) unauthenticated.getRequest().getSession(false);
        assertThat(session).isNotNull();

        mockMvc.perform(get("/api/v1/auth/csrf").session(session)).andReturn();
        MvcResult loginPage = mockMvc.perform(get("/api/v1/auth/authorize-login").session(session).accept(TEXT_HTML))
                .andReturn();
        String csrf = inputValue(loginPage.getResponse().getContentAsString(), "_csrf");
        Cookie csrfCookie = loginPage.getResponse().getCookie("XSRF-TOKEN");
        MockHttpServletRequestBuilder login = post("/api/v1/auth/authorize-login")
                .session(session)
                .param("email", email)
                .param("password", password)
                .param("_csrf", csrf)
                .header("X-XSRF-TOKEN", csrfCookie == null ? csrf : csrfCookie.getValue());
        if (csrfCookie != null) login.cookie(csrfCookie);
        MvcResult loginResult = mockMvc.perform(login).andReturn();
        assertThat(loginResult.getResponse().getStatus()).isBetween(300, 399);
        assertThat(loginResult.getResponse().getRedirectedUrl()).contains("/oauth2/authorize");

        MvcResult consentPage = mockMvc.perform(authorizationGet(validRequest)
                        .session(session).accept(TEXT_HTML))
                .andReturn();
        assertThat(consentPage.getResponse().getStatus()).isEqualTo(200);
        String consentHtml = consentPage.getResponse().getContentAsString();
        assertThat(consentHtml).contains(SCOPE);
        String consentState = inputValue(consentHtml, "state");

        String consentAction = formAction(consentHtml);
        MvcResult consentResponse = mockMvc.perform(post(consentAction)
                        .session(session)
                        .contentType(APPLICATION_FORM_URLENCODED)
                        .param("client_id", CLIENT_ID)
                        .param("state", consentState)
                        .param("scope", SCOPE))
                .andReturn();
        assertThat(consentResponse.getResponse().getStatus()).isBetween(300, 399);
        URI callback = URI.create(consentResponse.getResponse().getRedirectedUrl());
        assertThat(callback.getScheme() + "://" + callback.getAuthority() + callback.getPath()).isEqualTo(CALLBACK);
        Map<String, String> callbackParameters = queryParameters(callback);
        String code = callbackParameters.get("code");
        assertThat(code).isNotBlank();
        assertThat(callbackParameters.get("state")).isEqualTo(state);

        MvcResult unknownClient = mockMvc.perform(authorizationGet(with(authorizationParameters(newVerifier(), challenge),
                        "client_id", "unknown-client"))
                        .session(session).accept(TEXT_HTML))
                .andReturn();
        assertThat(unknownClient.getResponse().getStatus()).isBetween(400, 499);
        assertThat(unknownClient.getResponse().getRedirectedUrl()).isNull();
        MultiValueMap<String, String> badRedirect = authorizationParameters(newVerifier(), challenge);
        badRedirect.set("redirect_uri", "http://attacker.example/callback");
        MvcResult redirectError = mockMvc.perform(authorizationGet(badRedirect)
                .session(session).accept(TEXT_HTML)).andReturn();
        assertThat(redirectError.getResponse().getStatus()).isBetween(400, 499);
        String untrustedLocation = redirectError.getResponse().getRedirectedUrl();
        assertThat(untrustedLocation == null || !untrustedLocation.startsWith("http://attacker.example")).isTrue();

        MvcResult unsupportedResponseType = mockMvc.perform(authorizationGet(with(
                        authorizationParameters(newVerifier(), challenge), "response_type", "token"))
                        .session(session).accept(TEXT_HTML))
                .andReturn();
        assertThat(unsupportedResponseType.getResponse().getStatus()).isBetween(400, 499);
        assertThat(unsupportedResponseType.getResponse().getRedirectedUrl()).isNull();
        MultiValueMap<String, String> missingChallenge = authorizationParameters(newVerifier(), challenge);
        missingChallenge.remove("code_challenge");
        assertAuthorizationError(session, missingChallenge, "invalid_request");
        assertAuthorizationError(session, with(authorizationParameters(newVerifier(), challenge),
                "code_challenge_method", "plain"), "invalid_request");
        assertAuthorizationError(session, with(authorizationParameters(newVerifier(), challenge),
                "scope", "admin.write"), "invalid_scope");

        MockHttpServletRequestBuilder redirectMismatch = tokenPost(code, verifier, "http://127.0.0.1:9002/callback");
        MvcResult redirectMismatchResult = mockMvc.perform(redirectMismatch).andReturn();
        assertOAuthTokenError(redirectMismatchResult, "invalid_grant");
        assertOAuthTokenError(mockMvc.perform(tokenPost(code, "wrong-" + newVerifier())).andReturn(), "invalid_grant");

        MvcResult tokenResponse = mockMvc.perform(tokenPost(code, verifier)).andReturn();
        assertThat(tokenResponse.getResponse().getStatus()).isEqualTo(200);
        String accessToken = jsonField(tokenResponse.getResponse().getContentAsString(), "access_token");
        assertThat(jsonField(tokenResponse.getResponse().getContentAsString(), "token_type")).isEqualToIgnoringCase("Bearer");
        assertThat(Integer.parseInt(jsonField(tokenResponse.getResponse().getContentAsString(), "expires_in")))
                .isBetween(599, 600);
        assertThat(jsonField(tokenResponse.getResponse().getContentAsString(), "scope")).isEqualTo(SCOPE);

        SignedJWT jwt = SignedJWT.parse(accessToken);
        var claims = jwt.getJWTClaimsSet();
        assertThat(claims.getIssuer()).isEqualTo("http://localhost:8080");
        assertThat(claims.getSubject()).isEqualTo(testUser.getId().toString());
        assertThat(claims.getAudience()).containsExactly(CLIENT_ID);
        assertThat(claims.getStringClaim("client_id")).isEqualTo(CLIENT_ID);
        assertThat(claims.getStringListClaim("scope")).containsExactly(SCOPE);
        assertThat(Duration.between(claims.getIssueTime().toInstant(), claims.getExpirationTime().toInstant()))
                .isEqualTo(Duration.ofMinutes(10));
        MvcResult wrongResource = mockMvc.perform(get("/api/v1/auth/test")
                .header("Authorization", "Bearer " + accessToken)).andReturn();
        assertThat(wrongResource.getResponse().getStatus()).isEqualTo(401);
        assertThat(mockMvc.perform(get("/userinfo").header("Authorization", "Bearer " + accessToken))
                .andReturn().getResponse().getStatus()).isEqualTo(403);

        assertOAuthTokenError(mockMvc.perform(tokenPost(code, verifier)).andReturn(), "invalid_grant");
        assertOAuthTokenError(mockMvc.perform(tokenPost("invalid-" + newVerifier(), verifier)).andReturn(), "invalid_grant");

        MvcResult unauthorizedConsent = mockMvc.perform(post("/oauth2/authorize")
                        .session(session).contentType(APPLICATION_FORM_URLENCODED)
                        .param("client_id", CLIENT_ID).param("state", newVerifier()).param("scope", SCOPE))
                .andReturn();
        assertThat(unauthorizedConsent.getResponse().getStatus()).isNotEqualTo(200);
        assertThat(unauthorizedConsent.getResponse().getRedirectedUrl() == null
                || !queryParameters(URI.create(unauthorizedConsent.getResponse().getRedirectedUrl())).containsKey("code"))
                .isTrue();

        String concurrentVerifier = newVerifier();
        String concurrentCode = issueCode(session, concurrentVerifier, newVerifier());
        concurrentRedemptionIsSingleUse(concurrentCode, concurrentVerifier);

        String expiredVerifier = newVerifier();
        String expiredCode = issueCode(session, expiredVerifier, newVerifier());
        int expiredRow = jdbc.update("UPDATE oauth2_authorization SET authorization_code_issued_at = ?, "
                        + "authorization_code_expires_at = ? "
                        + "WHERE authorization_code_value = ?",
                java.sql.Timestamp.from(Instant.now().minus(Duration.ofMinutes(3))),
                java.sql.Timestamp.from(Instant.now().minus(Duration.ofMinutes(1))), expiredCode);
        assertThat(expiredRow).isEqualTo(1);
        assertOAuthTokenError(mockMvc.perform(tokenPost(expiredCode, expiredVerifier)).andReturn(), "invalid_grant");
    }

    private void concurrentRedemptionIsSingleUse(String code, String verifier) throws Exception {
        CountDownLatch ready = new CountDownLatch(2);
        CountDownLatch start = new CountDownLatch(1);
        ExecutorService executor = Executors.newFixedThreadPool(2);
        try {
            Future<MvcResult> first = executor.submit(() -> redeemAtBarrier(code, verifier, ready, start));
            Future<MvcResult> second = executor.submit(() -> redeemAtBarrier(code, verifier, ready, start));
            ready.await();
            start.countDown();
            List<MvcResult> results = List.of(first.get(), second.get());
            assertThat(results.stream().filter(r -> r.getResponse().getStatus() == 200)).hasSize(1);
            assertThat(results.stream().filter(r -> r.getResponse().getStatus() != 200)).hasSize(1);
            assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM oauth2_authorization "
                    + "WHERE authorization_code_value = ? AND access_token_value IS NOT NULL", Integer.class, code))
                    .isEqualTo(1);
            assertOAuthTokenError(mockMvc.perform(tokenPost(code, verifier)).andReturn(), "invalid_grant");
        } finally {
            executor.shutdownNow();
        }
    }

    private MvcResult redeemAtBarrier(String code, String verifier, CountDownLatch ready, CountDownLatch start)
            throws Exception {
        ready.countDown();
        start.await();
        return mockMvc.perform(tokenPost(code, verifier)).andReturn();
    }

    private String issueCode(MockHttpSession session, String verifier, String state) throws Exception {
        MultiValueMap<String, String> parameters = authorizationParameters(state, challenge(verifier));
        MvcResult response = mockMvc.perform(authorizationGet(parameters)
                .session(session).accept(TEXT_HTML)).andReturn();
        if (response.getResponse().getStatus() == 200) {
            String html = response.getResponse().getContentAsString();
            response = mockMvc.perform(post(formAction(html)).session(session)
                            .contentType(APPLICATION_FORM_URLENCODED)
                            .param("client_id", CLIENT_ID)
                            .param("state", inputValue(html, "state"))
                            .param("scope", SCOPE))
                    .andReturn();
        }
        assertThat(response.getResponse().getStatus()).isBetween(300, 399);
        Map<String, String> query = queryParameters(URI.create(response.getResponse().getRedirectedUrl()));
        assertThat(query.get("state")).isEqualTo(state);
        return query.get("code");
    }

    private MockHttpServletRequestBuilder tokenPost(String code, String verifier) {
        return tokenPost(code, verifier, CALLBACK);
    }

    private MockHttpServletRequestBuilder tokenPost(String code, String verifier, String redirectUri) {
        return post("/oauth2/token").contentType(APPLICATION_FORM_URLENCODED)
                .param("grant_type", "authorization_code")
                .param("client_id", CLIENT_ID)
                .param("code", code)
                .param("redirect_uri", redirectUri)
                .param("code_verifier", verifier);
    }

    private void assertOAuthTokenError(MvcResult result, String expected) throws Exception {
        assertThat(result.getResponse().getStatus()).isEqualTo(400);
        assertThat(jsonField(result.getResponse().getContentAsString(), "error")).isEqualTo(expected);
    }

    private void assertAuthorizationError(MockHttpSession session, MultiValueMap<String, String> params,
                                          String expected) throws Exception {
        MvcResult result = mockMvc.perform(authorizationGet(params)
                .session(session).accept(TEXT_HTML)).andReturn();
        assertThat(error(result)).isEqualTo(expected);
    }

    private String error(MvcResult result) throws Exception {
        String location = result.getResponse().getRedirectedUrl();
        if (location != null) {
            String fromRedirect = queryParameters(URI.create(location)).get("error");
            if (fromRedirect != null) return fromRedirect;
        }
        Matcher matcher = Pattern.compile("\"error\"\\s*:\\s*\"([^\"]*)\"")
                .matcher(result.getResponse().getContentAsString());
        return matcher.find() ? matcher.group(1) : "";
    }

    private MultiValueMap<String, String> authorizationParameters(String state, String challenge) {
        MultiValueMap<String, String> params = new LinkedMultiValueMap<>();
        params.add("response_type", "code");
        params.add("client_id", CLIENT_ID);
        params.add("redirect_uri", CALLBACK);
        params.add("scope", SCOPE);
        params.add("state", state);
        params.add("code_challenge", challenge);
        params.add("code_challenge_method", "S256");
        return params;
    }

    private MockHttpServletRequestBuilder authorizationGet(MultiValueMap<String, String> parameters) {
        String uri = UriComponentsBuilder.fromPath("/oauth2/authorize")
                .queryParams(parameters).build().encode().toUriString();
        return get(URI.create(uri));
    }

    private MultiValueMap<String, String> with(MultiValueMap<String, String> source, String key, String value) {
        MultiValueMap<String, String> changed = new LinkedMultiValueMap<>();
        source.forEach((name, values) -> changed.put(name, new java.util.ArrayList<>(values)));
        changed.set(key, value);
        return changed;
    }

    private String newVerifier() {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(
                UUID.randomUUID().toString().getBytes(StandardCharsets.UTF_8)) + "-Hymdall-12345678901234567890";
    }

    private String challenge(String verifier) throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(verifier.getBytes(StandardCharsets.US_ASCII));
        return Base64.getUrlEncoder().withoutPadding().encodeToString(digest);
    }

    private String inputValue(String html, String name) {
        Matcher inputs = INPUT.matcher(html);
        while (inputs.find()) {
            Matcher attributes = ATTRIBUTE.matcher(inputs.group());
            Map<String, String> values = new java.util.HashMap<>();
            while (attributes.find()) values.put(attributes.group(1), attributes.group(2));
            if (name.equals(values.get("name"))) return values.get("value");
        }
        throw new AssertionError("Expected HTML form field was not present");
    }

    private String formAction(String html) {
        Matcher action = Pattern.compile("<form\\b[^>]*action=\"([^\"]*)\"", Pattern.CASE_INSENSITIVE).matcher(html);
        return action.find() ? action.group(1) : "/oauth2/authorize";
    }

    private Map<String, String> queryParameters(URI uri) {
        Map<String, String> values = new java.util.HashMap<>();
        if (uri.getRawQuery() == null) return values;
        for (String item : uri.getRawQuery().split("&")) {
            String[] pair = item.split("=", 2);
            values.put(URLDecoder.decode(pair[0], StandardCharsets.UTF_8),
                    URLDecoder.decode(pair.length > 1 ? pair[1] : "", StandardCharsets.UTF_8));
        }
        return values;
    }

    private String jsonField(String json, String field) {
        Matcher matcher = Pattern.compile("\"" + Pattern.quote(field) + "\"\\s*:\\s*(?:\"([^\"]*)\"|([0-9]+))")
                .matcher(json);
        if (!matcher.find()) throw new AssertionError("Expected JSON field was not present");
        return matcher.group(1) != null ? matcher.group(1) : matcher.group(2);
    }

    private String resign(JWTClaimsSet original, String issuer, java.util.Date expiration) throws Exception {
        JWTClaimsSet claims = new JWTClaimsSet.Builder(original)
                .issuer(issuer).expirationTime(expiration).build();
        SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256)
                .keyID(signingKey.getKeyID()).build(), claims);
        jwt.sign(new RSASSASigner(signingKey.toPrivateKey()));
        return jwt.serialize();
    }

    private String resignWithAudience(JWTClaimsSet original, String audience) throws Exception {
        JWTClaimsSet claims = new JWTClaimsSet.Builder(original).audience(audience).build();
        SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256)
                .keyID(signingKey.getKeyID()).build(), claims);
        jwt.sign(new RSASSASigner(signingKey.toPrivateKey()));
        return jwt.serialize();
    }

    private void assertRejectedUserInfo(String token) throws Exception {
        assertThat(mockMvc.perform(get("/userinfo").header("Authorization", "Bearer " + token))
                .andReturn().getResponse().getStatus()).isEqualTo(401);
    }
}
