package com.hymdall.verification;

import com.microsoft.playwright.Browser;
import com.microsoft.playwright.BrowserContext;
import com.microsoft.playwright.BrowserType;
import com.microsoft.playwright.Page;
import com.microsoft.playwright.Playwright;
import com.microsoft.playwright.Response;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.MethodOrderer;
import org.junit.jupiter.api.Order;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestMethodOrder;

import java.net.URI;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

@TestMethodOrder(MethodOrderer.OrderAnnotation.class)
class RealBrowserOAuthFlowTest {
    private static final String ISSUER = env("HYMDALL_ISSUER", "http://localhost:8080");
    private static final int CLIENT_PORT = Integer.parseInt(env("CLIENT_PORT", "9001"));
    private static final String REDIRECT_URI = "http://127.0.0.1:" + CLIENT_PORT + "/callback";
    private static final String CLIENT_ID = "devpilot";
    private static final String RESOURCE_URL = ISSUER + "/api/v1/auth/test";
    private static final String TEST_EMAIL = requireEnv("HYMDALL_TEST_EMAIL");
    private static final String TEST_PASSWORD = requireEnv("HYMDALL_TEST_PASSWORD");

    private static HttpServer clientServer;
    private static Playwright playwright;
    private static Browser browser;

    @BeforeAll
    static void startClientAndBrowser() throws Exception {
        clientServer = OAuthBrowserClient.startServer(
                CLIENT_PORT, ISSUER, CLIENT_ID, REDIRECT_URI, RESOURCE_URL);
        playwright = Playwright.create();
        browser = playwright.chromium().launch(new BrowserType.LaunchOptions().setHeadless(true));
    }

    @AfterAll
    static void stopClientAndBrowser() {
        if (browser != null) browser.close();
        if (playwright != null) playwright.close();
        if (clientServer != null) clientServer.stop(0);
    }

    @Test
    @Order(1)
    void fullBrowserOAuth2PkceLoginConsentAndTokenVerification() {
        try (BrowserContext context = browser.newContext()) {
            Page page = context.newPage();

            // 1-2. Open test client landing page and click Login with Hymdall
            page.navigate("http://127.0.0.1:" + CLIENT_PORT + "/");
            assertTrue(page.content().contains("Independent DevPilot test client"));
            page.locator("a:has-text('Login with Hymdall')").click();

            // 3-4. Verify Hymdall login page is displayed
            page.waitForURL(url -> url.startsWith(ISSUER + "/api/v1/auth/authorize-login"));
            assertTrue(page.content().contains("Sign in to Hymdall"));

            // 5. Authenticate using dedicated test account credentials from env
            page.locator("input[name='email']").fill(TEST_EMAIL);
            page.locator("input[name='password']").fill(TEST_PASSWORD);
            page.locator("button[type='submit']").click();

            // 6-7. Verify consent page is shown and grant consent
            page.waitForURL(url -> url.startsWith(ISSUER + "/oauth2/authorize"));
            for (String scope : new String[] {"openid", "profile", "email"}) {
                var scopeCheckbox = page.locator("input[name='scope'][value='" + scope + "']");
                if (scopeCheckbox.count() > 0 && !scopeCheckbox.isChecked()) scopeCheckbox.check();
            }
            page.locator("button[type='submit']").first().click();

            // 8-13. Verify redirect back to registered callback and token exchange result
            page.waitForURL(url -> url.startsWith(REDIRECT_URI));
            String resultText = page.locator("pre").innerText();
            System.out.println("=== Browser OAuth2 Verification Result ===");
            System.out.println(resultText);

            assertTrue(resultText.contains("Token exchange: PASS"), "Expected token exchange PASS");
            assertTrue(resultText.contains("ID Token validation: PASS"), "Expected ID Token validation PASS");
            assertTrue(resultText.contains("UserInfo: PASS"), "Expected UserInfo PASS");
            assertTrue(resultText.contains("Issuer: " + ISSUER), "Expected matching issuer");
            assertTrue(resultText.contains("Audience: devpilot"), "Expected devpilot audience");
            assertTrue(resultText.contains("Client ID: devpilot"), "Expected devpilot client_id");
            assertTrue(resultText.contains("openid") && resultText.contains("profile") && resultText.contains("email"),
                    "Expected standard OIDC scopes");
            assertTrue(resultText.contains("(not expired)"), "Expected non-expired token");
            assertTrue(resultText.contains("Resource endpoint with DevPilot token: HTTP 401 (expected rejection)"),
                    "Expected Hymdall resource endpoint to reject DevPilot-audience token with 401");
        }
    }

    @Test
    @Order(2)
    void negativeTestIncorrectStateRejectedByClient() {
        try (BrowserContext context = browser.newContext()) {
            Page page = context.newPage();
            page.navigate("http://127.0.0.1:" + CLIENT_PORT + "/");
            Response response = page.navigate(REDIRECT_URI + "?code=invalid-code&state=wrong-state");
            assertEquals(400, response.status());
            assertTrue(page.content().contains("State validation failed"));
        }
    }

    @Test
    @Order(3)
    void negativeTestInvalidRedirectUriRejectedByHymdall() {
        try (BrowserContext context = browser.newContext()) {
            Page page = context.newPage();
            // Authenticate first so /error does not trigger unauthenticated oauth2Login redirect
            page.navigate("http://127.0.0.1:" + CLIENT_PORT + "/");
            page.locator("a:has-text('Login with Hymdall')").click();
            page.waitForURL(url -> url.startsWith(ISSUER + "/api/v1/auth/authorize-login"));
            page.locator("input[name='email']").fill(TEST_EMAIL);
            page.locator("input[name='password']").fill(TEST_PASSWORD);
            page.locator("button[type='submit']").click();
            page.waitForURL(url -> url.startsWith(REDIRECT_URI));

            String badAuthorizeUrl = ISSUER + "/oauth2/authorize?response_type=code&client_id=" + CLIENT_ID
                    + "&redirect_uri=" + URLEncoder.encode("http://127.0.0.1:9999/evil", StandardCharsets.UTF_8)
                    + "&scope=openid%20profile%20email&state=teststate&code_challenge=abc123&code_challenge_method=S256&nonce=testnonce";
            Response response = page.navigate(badAuthorizeUrl);
            assertEquals(400, response.status(), "Invalid redirect_uri must be rejected with HTTP 400");
            assertFalse(page.url().startsWith("http://127.0.0.1:9999/evil"));
        }
    }

    @Test
    @Order(4)
    void negativeTestInvalidPkceVerifierAndCodeReuseRejected() throws Exception {
        String verifier = randomUrlSafe(32);
        String wrongVerifier = randomUrlSafe(32);
        String state = randomUrlSafe(24);
        String challenge = Base64.getUrlEncoder().withoutPadding().encodeToString(
                MessageDigest.getInstance("SHA-256").digest(verifier.getBytes(StandardCharsets.US_ASCII)));

        Map<String, String> params;
        try (BrowserContext context = browser.newContext()) {
            Page page = context.newPage();
            String authorizeUrl = ISSUER + "/oauth2/authorize?response_type=code&client_id=" + CLIENT_ID
                    + "&redirect_uri=" + enc(REDIRECT_URI)
                    + "&scope=" + enc("hymdall.profile")
                    + "&state=" + enc(state)
                    + "&code_challenge=" + enc(challenge)
                    + "&code_challenge_method=S256";
            page.navigate(authorizeUrl);
            page.waitForURL(url -> url.startsWith(ISSUER + "/api/v1/auth/authorize-login"));
            page.locator("input[name='email']").fill(TEST_EMAIL);
            page.locator("input[name='password']").fill(TEST_PASSWORD);
            page.locator("button[type='submit']").click();
            page.waitForURL(url -> url.startsWith(REDIRECT_URI));
            params = parseQuery(URI.create(page.url()).getRawQuery());
        }

        assertEquals(state, params.get("state"));
        String code = params.get("code");
        assertNotNull(code);

        HttpClient http = HttpClient.newHttpClient();

        // 1. Invalid PKCE verifier must be rejected
        HttpResponse<String> wrongVerifierResp = exchangeCode(http, code, wrongVerifier);
        assertEquals(400, wrongVerifierResp.statusCode(), "Wrong PKCE verifier must be rejected");
        assertTrue(wrongVerifierResp.body().contains("invalid_grant"));

        // 2. Valid PKCE verifier succeeds once
        HttpResponse<String> validResp = exchangeCode(http, code, verifier);
        assertEquals(200, validResp.statusCode(), "Valid PKCE verifier must succeed");

        // 3. Reusing the same authorization code must be rejected
        HttpResponse<String> reuseResp = exchangeCode(http, code, verifier);
        assertEquals(400, reuseResp.statusCode(), "Authorization code reuse must be rejected");
        assertTrue(reuseResp.body().contains("invalid_grant"));
    }

    private static HttpResponse<String> exchangeCode(HttpClient http, String code, String verifier) throws Exception {
        String form = "grant_type=authorization_code&client_id=" + enc(CLIENT_ID)
                + "&redirect_uri=" + enc(REDIRECT_URI)
                + "&code=" + enc(code)
                + "&code_verifier=" + enc(verifier);
        HttpRequest req = HttpRequest.newBuilder(URI.create(ISSUER + "/oauth2/token"))
                .header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString(form))
                .build();
        return http.send(req, HttpResponse.BodyHandlers.ofString());
    }

    private static Map<String, String> parseQuery(String raw) {
        Map<String, String> map = new HashMap<>();
        if (raw == null) return map;
        for (String pair : raw.split("&")) {
            String[] kv = pair.split("=", 2);
            map.put(URLDecoder.decode(kv[0], StandardCharsets.UTF_8),
                    kv.length == 2 ? URLDecoder.decode(kv[1], StandardCharsets.UTF_8) : "");
        }
        return map;
    }

    private static String randomUrlSafe(int bytes) {
        byte[] buf = new byte[bytes];
        new SecureRandom().nextBytes(buf);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(buf);
    }

    private static String enc(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8);
    }

    private static String env(String key, String fallback) {
        String v = System.getenv(key);
        return v == null || v.isBlank() ? fallback : v;
    }

    private static String requireEnv(String key) {
        String v = System.getenv(key);
        if (v == null || v.isBlank()) {
            throw new IllegalStateException("Missing required environment variable: " + key);
        }
        return v;
    }
}
