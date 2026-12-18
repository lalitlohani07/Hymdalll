package com.hymdall.verification;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Map;
import java.math.BigInteger;
import java.security.KeyFactory;
import java.security.Signature;
import java.security.spec.RSAPublicKeySpec;
import java.util.concurrent.atomic.AtomicReference;

/** Independent, single-flow OAuth2 Authorization Code + PKCE test client. */
public final class OAuthBrowserClient {
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final HttpClient HTTP = HttpClient.newHttpClient();
    private static final SecureRandom RANDOM = new SecureRandom();

    private OAuthBrowserClient() {}

    public static void main(String[] args) throws Exception {
        String issuer = setting("HYMDALL_ISSUER", "http://localhost:8080");
        String redirectUri = setting("DEVPILOT_REDIRECT_URI", "http://127.0.0.1:9001/callback");
        String clientId = setting("OAUTH_CLIENT_ID", "devpilot");
        int port = Integer.parseInt(setting("CLIENT_PORT", "9001"));
        String resourceUrl = setting("RESOURCE_URL", issuer + "/api/v1/auth/test");
        startServer(port, issuer, clientId, redirectUri, resourceUrl);
        System.out.println("OAuth test client listening at http://127.0.0.1:" + port + "/");
        System.out.println("Registered callback expected: " + redirectUri);
    }

    public static HttpServer startServer(int port, String issuer, String clientId,
                                         String redirectUri, String resourceUrl) throws IOException {
        AtomicReference<PendingFlow> pending = new AtomicReference<>();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", port), 0);
        server.createContext("/", exchange -> landing(exchange, pending, issuer, clientId, redirectUri));
        server.createContext("/callback", exchange -> callback(exchange, pending, issuer, clientId, redirectUri, resourceUrl));
        server.start();
        return server;
    }

    private static void landing(HttpExchange exchange, AtomicReference<PendingFlow> pending,
                                String issuer, String clientId, String redirectUri) throws IOException {
        if (!"GET".equals(exchange.getRequestMethod())) {
            respond(exchange, 405, "Method not allowed");
            return;
        }
        byte[] verifierBytes = new byte[32];
        byte[] stateBytes = new byte[32];
        byte[] nonceBytes = new byte[32];
        RANDOM.nextBytes(verifierBytes);
        RANDOM.nextBytes(stateBytes);
        RANDOM.nextBytes(nonceBytes);
        String verifier = Base64.getUrlEncoder().withoutPadding().encodeToString(verifierBytes);
        String state = Base64.getUrlEncoder().withoutPadding().encodeToString(stateBytes);
        String nonce = Base64.getUrlEncoder().withoutPadding().encodeToString(nonceBytes);
        String challenge;
        try {
            challenge = Base64.getUrlEncoder().withoutPadding().encodeToString(
                    MessageDigest.getInstance("SHA-256").digest(verifier.getBytes(StandardCharsets.US_ASCII)));
        } catch (Exception e) {
            respond(exchange, 500, "Unable to create PKCE challenge");
            return;
        }
        pending.set(new PendingFlow(state, verifier, nonce));
        String authorize = issuer + "/oauth2/authorize?response_type=code&client_id=" + enc(clientId)
                + "&redirect_uri=" + enc(redirectUri) + "&scope=" + enc("openid profile email")
                + "&state=" + enc(state) + "&code_challenge=" + enc(challenge)
                + "&code_challenge_method=S256&nonce=" + enc(nonce);
        exchange.getResponseHeaders().set("Content-Type", "text/html; charset=utf-8");
        respond(exchange, 200, "<!doctype html><html><head><meta charset='utf-8'><title>DevPilot test client</title></head>"
                + "<body><h1>Independent DevPilot test client</h1><a href=\"" + escape(authorize)
                + "\">Login with Hymdall</a></body></html>");
    }

    private static void callback(HttpExchange exchange, AtomicReference<PendingFlow> pending,
                                 String issuer, String clientId, String redirectUri, String resourceUrl) throws IOException {
        Map<String, String> params = query(exchange.getRequestURI().getRawQuery());
        PendingFlow flow = pending.getAndSet(null);
        if (flow == null || !constantTimeEquals(flow.state(), params.get("state"))) {
            respond(exchange, 400, "State validation failed; authorization response rejected.");
            return;
        }
        if (params.containsKey("error") || params.get("code") == null) {
            respond(exchange, 400, "Authorization failed or no code was returned.");
            return;
        }
        try {
            String form = "grant_type=authorization_code&client_id=" + enc(clientId)
                    + "&redirect_uri=" + enc(redirectUri) + "&code=" + enc(params.get("code"))
                    + "&code_verifier=" + enc(flow.verifier());
            HttpRequest tokenRequest = HttpRequest.newBuilder(URI.create(issuer + "/oauth2/token"))
                    .header("Content-Type", "application/x-www-form-urlencoded")
                    .POST(HttpRequest.BodyPublishers.ofString(form)).build();
            HttpResponse<String> tokenResponse = HTTP.send(tokenRequest, HttpResponse.BodyHandlers.ofString());
            if (tokenResponse.statusCode() != 200) {
                respond(exchange, 502, "Token exchange failed with HTTP " + tokenResponse.statusCode() + ".");
                return;
            }
            JsonNode tokenBody = JSON.readTree(tokenResponse.body());
            String accessToken = tokenBody.path("access_token").asText(null);
            String idToken = tokenBody.path("id_token").asText(null);
            if (accessToken == null) {
                respond(exchange, 502, "Token response did not contain an access token.");
                return;
            }
            if (idToken == null) throw new IOException("OIDC token response omitted id_token");
            JsonNode idClaims = verifyIdToken(idToken, issuer, clientId, flow.nonce());
            JsonNode claims = decodeClaims(accessToken);
            HttpRequest resourceRequest = HttpRequest.newBuilder(URI.create(resourceUrl))
                    .header("Authorization", "Bearer " + accessToken).GET().build();
            HttpResponse<String> resourceResponse = HTTP.send(resourceRequest, HttpResponse.BodyHandlers.ofString());
            JsonNode discovery = JSON.readTree(HTTP.send(HttpRequest.newBuilder(URI.create(
                    issuer + "/.well-known/openid-configuration")).GET().build(), HttpResponse.BodyHandlers.ofString()).body());
            HttpResponse<String> userInfoResponse = HTTP.send(HttpRequest.newBuilder(URI.create(
                    discovery.path("userinfo_endpoint").asText())).header("Authorization", "Bearer " + accessToken)
                    .GET().build(), HttpResponse.BodyHandlers.ofString());
            JsonNode userInfo = JSON.readTree(userInfoResponse.body());
            if (userInfoResponse.statusCode() != 200 || !idClaims.path("sub").asText().equals(userInfo.path("sub").asText()))
                throw new IOException("UserInfo subject validation failed");
            String aud = claims.path("aud").isArray()
                    ? claims.path("aud").path(0).asText()
                    : claims.path("aud").asText();
            String scope = claims.path("scope").isArray()
                    ? claims.path("scope").toString()
                    : claims.path("scope").asText();
            String report = "Token exchange: PASS\n"
                    + "ID Token validation: PASS (RS256 signature, issuer, audience, exp, iat, nonce)\n"
                    + "UserInfo: PASS (HTTP 200, subject matches ID Token)\n"
                    + "Subject: " + safe(claims.path("sub").asText()) + "\n"
                    + "Issuer: " + safe(claims.path("iss").asText()) + "\n"
                    + "Audience: " + safe(aud) + "\n"
                    + "Client ID: " + safe(claims.path("client_id").asText()) + "\n"
                    + "Scope: " + safe(scope) + "\n"
                    + "Expires: " + safe(claims.path("exp").asText()) + " ("
                    + expirationStatus(claims.path("exp").asLong()) + ")\n"
                    + "Resource endpoint with DevPilot token: HTTP " + resourceResponse.statusCode()
                    + (resourceResponse.statusCode() == 401 ? " (expected rejection)" : " (inspect expectation)") + "\n"
                    + "Token, code, state, and verifier are intentionally omitted.";
            System.out.println("OAuth flow completed; sensitive values redacted.");
            respond(exchange, 200, "<!doctype html><html><head><meta charset='utf-8'><title>OAuth result</title></head><body><h1>OAuth flow result</h1><pre>"
                    + escape(report) + "</pre></body></html>");
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            respond(exchange, 500, "Token exchange interrupted.");
        } catch (Exception e) {
            respond(exchange, 502, "OAuth verification failed: " + e.getClass().getSimpleName());
        }
    }

    private static JsonNode verifyIdToken(String compact, String issuer, String clientId, String expectedNonce) throws Exception {
        String[] parts = compact.split("\\.");
        if (parts.length != 3) throw new IOException("Malformed ID Token");
        JsonNode header = JSON.readTree(Base64.getUrlDecoder().decode(parts[0]));
        if (!"RS256".equals(header.path("alg").asText())) throw new IOException("Unexpected ID Token algorithm");
        JsonNode discovery = JSON.readTree(HTTP.send(HttpRequest.newBuilder(URI.create(
                issuer + "/.well-known/openid-configuration")).GET().build(), HttpResponse.BodyHandlers.ofString()).body());
        JsonNode keys = JSON.readTree(HTTP.send(HttpRequest.newBuilder(URI.create(discovery.path("jwks_uri").asText()))
                .GET().build(), HttpResponse.BodyHandlers.ofString()).body()).path("keys");
        JsonNode key = null;
        for (JsonNode candidate : keys) if (header.path("kid").asText().equals(candidate.path("kid").asText())) key = candidate;
        if (key == null || !"RSA".equals(key.path("kty").asText()) || !"RS256".equals(key.path("alg").asText()))
            throw new IOException("Matching RS256 public key not found");
        var modulus = new BigInteger(1, Base64.getUrlDecoder().decode(key.path("n").asText()));
        var exponent = new BigInteger(1, Base64.getUrlDecoder().decode(key.path("e").asText()));
        var publicKey = KeyFactory.getInstance("RSA").generatePublic(new RSAPublicKeySpec(modulus, exponent));
        Signature signature = Signature.getInstance("SHA256withRSA");
        signature.initVerify(publicKey);
        signature.update((parts[0] + "." + parts[1]).getBytes(StandardCharsets.US_ASCII));
        if (!signature.verify(Base64.getUrlDecoder().decode(parts[2])))
            throw new IOException("ID Token signature validation failed");
        JsonNode claims = JSON.readTree(Base64.getUrlDecoder().decode(parts[1]));
        long now = Instant.now().getEpochSecond();
        boolean audience = claims.path("aud").isArray()
                ? java.util.stream.StreamSupport.stream(claims.path("aud").spliterator(), false).anyMatch(a -> clientId.equals(a.asText()))
                : clientId.equals(claims.path("aud").asText());
        if (!issuer.equals(claims.path("iss").asText()) || !audience
                || claims.path("exp").asLong(0) <= now || claims.path("iat").asLong(Long.MAX_VALUE) > now + 60
                || !expectedNonce.equals(claims.path("nonce").asText()) || claims.path("sub").asText().isBlank())
            throw new IOException("ID Token claims validation failed");
        return claims;
    }

    private static JsonNode decodeClaims(String jwt) throws IOException {
        String[] parts = jwt.split("\\.");
        if (parts.length != 3) throw new IOException("Access token is not a JWT");
        return JSON.readTree(Base64.getUrlDecoder().decode(parts[1]));
    }

    private static String expirationStatus(long exp) {
        return exp > Instant.now().getEpochSecond() ? "not expired" : "EXPIRED";
    }

    private static Map<String, String> query(String raw) {
        var result = new java.util.HashMap<String, String>();
        if (raw == null) return result;
        for (String pair : raw.split("&")) {
            String[] item = pair.split("=", 2);
            result.put(java.net.URLDecoder.decode(item[0], StandardCharsets.UTF_8),
                    item.length == 2 ? java.net.URLDecoder.decode(item[1], StandardCharsets.UTF_8) : "");
        }
        return result;
    }

    private static boolean constantTimeEquals(String a, String b) {
        if (a == null || b == null) return false;
        return MessageDigest.isEqual(a.getBytes(StandardCharsets.UTF_8), b.getBytes(StandardCharsets.UTF_8));
    }

    private static String enc(String value) { return URLEncoder.encode(value, StandardCharsets.UTF_8); }
    private static String setting(String name, String fallback) {
        String value = System.getenv(name);
        return value == null || value.isBlank() ? fallback : value;
    }
    private static String safe(String value) { return value == null || value.isBlank() ? "<missing>" : value; }
    private static String escape(String value) {
        return value.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\"", "&quot;");
    }
    private static void respond(HttpExchange exchange, int status, String body) throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "text/html; charset=utf-8");
        exchange.sendResponseHeaders(status, bytes.length);
        try (var output = exchange.getResponseBody()) { output.write(bytes); }
    }
    private record PendingFlow(String state, String verifier, String nonce) {}
}
