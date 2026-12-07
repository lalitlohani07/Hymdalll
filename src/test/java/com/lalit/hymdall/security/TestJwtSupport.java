package com.lalit.hymdall.security;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSSigner;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import org.springframework.test.context.DynamicPropertyRegistry;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;

/**
 * Test-only utility for generating ephemeral RSA key pairs, temporary PEM files,
 * and valid or deliberately invalid JWTs without touching production keys.
 */
public final class TestJwtSupport implements AutoCloseable {

    public static final String DEFAULT_ISSUER = "hymdall";
    public static final long DEFAULT_EXPIRATION_MINUTES = 15L;
    private static final int RSA_KEY_SIZE_BITS = 2048;
    private static final int HMAC_SECRET_BYTES = 32;

    /**
     * Supported JWS signing algorithms for test token generation.
     */
    public enum TokenAlgorithm {
        RS256(JWSAlgorithm.RS256),
        RS512(JWSAlgorithm.RS512),
        HS256(JWSAlgorithm.HS256);

        private final JWSAlgorithm jwsAlgorithm;

        TokenAlgorithm(JWSAlgorithm jwsAlgorithm) {
            this.jwsAlgorithm = jwsAlgorithm;
        }

        public JWSAlgorithm toJwsAlgorithm() {
            return jwsAlgorithm;
        }
    }

    private final KeyPair primaryKeyPair;
    private final KeyPair secondaryKeyPair;
    private final byte[] hmacSecret;
    private final Path tempDirectory;
    private final Path privateKeyPemPath;
    private final Path publicKeyPemPath;

    /**
     * Creates a new isolated test JWT environment with two 2048-bit RSA key pairs,
     * a random 256-bit HMAC secret, and temporary PKCS#8 / X.509 PEM files.
     */
    public TestJwtSupport() {
        this.primaryKeyPair = generateRsaKeyPair();
        this.secondaryKeyPair = generateRsaKeyPair();
        this.hmacSecret = generateHmacSecret();

        try {
            this.tempDirectory = Files.createTempDirectory("hymdall-test-jwt-");
            this.privateKeyPemPath = tempDirectory.resolve("private.pem");
            this.publicKeyPemPath = tempDirectory.resolve("public.pem");

            writePemFile(
                    privateKeyPemPath,
                    "PRIVATE KEY",
                    primaryKeyPair.getPrivate().getEncoded()
            );
            writePemFile(
                    publicKeyPemPath,
                    "PUBLIC KEY",
                    primaryKeyPair.getPublic().getEncoded()
            );

            privateKeyPemPath.toFile().deleteOnExit();
            publicKeyPemPath.toFile().deleteOnExit();
            tempDirectory.toFile().deleteOnExit();
        } catch (IOException ex) {
            throw new UncheckedIOException("Failed to initialize temporary test PEM files", ex);
        }
    }

    public RSAPublicKey getPrimaryPublicKey() {
        return (RSAPublicKey) primaryKeyPair.getPublic();
    }

    public RSAPrivateKey getPrimaryPrivateKey() {
        return (RSAPrivateKey) primaryKeyPair.getPrivate();
    }

    public RSAPublicKey getSecondaryPublicKey() {
        return (RSAPublicKey) secondaryKeyPair.getPublic();
    }

    public RSAPrivateKey getSecondaryPrivateKey() {
        return (RSAPrivateKey) secondaryKeyPair.getPrivate();
    }

    public RSAKey getPrimaryRsaJwk() {
        return new RSAKey.Builder(getPrimaryPublicKey())
                .privateKey(getPrimaryPrivateKey())
                .build();
    }

    public RSAKey getSecondaryRsaJwk() {
        return new RSAKey.Builder(getSecondaryPublicKey())
                .privateKey(getSecondaryPrivateKey())
                .build();
    }

    public Path getPrivateKeyPath() {
        return privateKeyPemPath;
    }

    public Path getPublicKeyPath() {
        return publicKeyPemPath;
    }

    /**
     * Registers temporary PEM file paths into Spring's {@link DynamicPropertyRegistry}
     * so {@link JwtConfig#rsaKey()} loads the ephemeral test keys instead of production keys.
     */
    public void registerProperties(DynamicPropertyRegistry registry) {
        registry.add("hymdall.jwt.private-key", () -> privateKeyPemPath.toAbsolutePath().toString());
        registry.add("hymdall.jwt.public-key", () -> publicKeyPemPath.toAbsolutePath().toString());
    }

    /**
     * Generates a valid RS256 access token signed by the primary RSA key.
     */
    public String generateValidToken(UUID userId) {
        return tokenBuilder()
                .subject(userId)
                .build();
    }

    /**
     * Generates an expired RS256 token signed by the primary RSA key.
     */
    public String generateExpiredToken(UUID userId) {
        Instant now = Instant.now();
        return tokenBuilder()
                .subject(userId)
                .issuedAt(now.minus(30, ChronoUnit.MINUTES))
                .expiresAt(now.minus(5, ChronoUnit.MINUTES))
                .build();
    }

    /**
     * Generates an RS256 token with valid claims but signed by the secondary RSA key pair.
     */
    public String generateTokenWithSecondaryKey(UUID userId) {
        return tokenBuilder()
                .subject(userId)
                .signWithSecondaryKey()
                .build();
    }

    /**
     * Generates a token with valid claims using the specified signing algorithm
     * (RS256, RS512, or HS256).
     */
    public String generateTokenWithAlgorithm(UUID userId, TokenAlgorithm algorithm) {
        return tokenBuilder()
                .subject(userId)
                .algorithm(algorithm)
                .build();
    }

    /**
     * Returns a structurally malformed JWT string for parser/decoder failure tests.
     */
    public String generateMalformedToken() {
        return "malformed.jwt.token";
    }

    /**
     * Returns a new {@link TokenBuilder} initialized with valid default claims
     * and RS256 signing using the primary RSA key.
     */
    public TokenBuilder tokenBuilder() {
        return new TokenBuilder();
    }

    /**
     * Deletes the temporary PEM files and their containing directory.
     */
    public void cleanup() {
        deleteQuietly(privateKeyPemPath);
        deleteQuietly(publicKeyPemPath);
        deleteQuietly(tempDirectory);
    }

    @Override
    public void close() {
        cleanup();
    }

    private static KeyPair generateRsaKeyPair() {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
            generator.initialize(RSA_KEY_SIZE_BITS);
            return generator.generateKeyPair();
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("RSA KeyPairGenerator is unavailable", ex);
        }
    }

    private static byte[] generateHmacSecret() {
        byte[] secret = new byte[HMAC_SECRET_BYTES];
        new SecureRandom().nextBytes(secret);
        return secret;
    }

    private static void writePemFile(Path path, String label, byte[] encodedKey) throws IOException {
        String base64Body = Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII))
                .encodeToString(encodedKey);
        String pem = "-----BEGIN " + label + "-----\n"
                + base64Body + "\n"
                + "-----END " + label + "-----\n";
        Files.writeString(path, pem, StandardCharsets.US_ASCII);
    }

    private static void deleteQuietly(Path path) {
        if (path == null) {
            return;
        }
        try {
            Files.deleteIfExists(path);
        } catch (IOException ignored) {
            // Best-effort cleanup of temporary test files
        }
    }

    /**
     * Fluent builder for creating customized valid or deliberately invalid test JWTs.
     * Passing {@code null} for any standard claim omits that claim from the token.
     */
    public final class TokenBuilder {

        private String issuer = DEFAULT_ISSUER;
        private String subject = UUID.randomUUID().toString();
        private Instant issuedAt;
        private Instant expiresAt;
        private Instant notBefore;
        private TokenAlgorithm algorithm = TokenAlgorithm.RS256;
        private RSAPrivateKey customRsaPrivateKey;
        private boolean useSecondaryKey;
        private final Map<String, Object> extraClaims = new LinkedHashMap<>();

        private TokenBuilder() {
            Instant now = Instant.now();
            this.issuedAt = now;
            this.expiresAt = now.plus(DEFAULT_EXPIRATION_MINUTES, ChronoUnit.MINUTES);
        }

        public TokenBuilder issuer(String issuer) {
            this.issuer = issuer;
            return this;
        }

        public TokenBuilder subject(String subject) {
            this.subject = subject;
            return this;
        }

        public TokenBuilder subject(UUID userId) {
            this.subject = userId != null ? userId.toString() : null;
            return this;
        }

        public TokenBuilder issuedAt(Instant issuedAt) {
            this.issuedAt = issuedAt;
            return this;
        }

        public TokenBuilder expiresAt(Instant expiresAt) {
            this.expiresAt = expiresAt;
            return this;
        }

        public TokenBuilder notBefore(Instant notBefore) {
            this.notBefore = notBefore;
            return this;
        }

        public TokenBuilder claim(String name, Object value) {
            if (value == null) {
                this.extraClaims.remove(name);
            } else {
                this.extraClaims.put(name, value);
            }
            return this;
        }

        public TokenBuilder algorithm(TokenAlgorithm algorithm) {
            if (algorithm == null) {
                throw new IllegalArgumentException("algorithm must not be null");
            }
            this.algorithm = algorithm;
            return this;
        }

        public TokenBuilder signWithPrimaryKey() {
            this.useSecondaryKey = false;
            this.customRsaPrivateKey = null;
            return this;
        }

        public TokenBuilder signWithSecondaryKey() {
            this.useSecondaryKey = true;
            this.customRsaPrivateKey = null;
            return this;
        }

        public TokenBuilder signWithKey(RSAPrivateKey privateKey) {
            this.customRsaPrivateKey = privateKey;
            this.useSecondaryKey = false;
            return this;
        }

        public String build() {
            JWTClaimsSet.Builder claimsBuilder = new JWTClaimsSet.Builder();
            if (issuer != null) {
                claimsBuilder.issuer(issuer);
            }
            if (subject != null) {
                claimsBuilder.subject(subject);
            }
            if (issuedAt != null) {
                claimsBuilder.issueTime(Date.from(issuedAt));
            }
            if (expiresAt != null) {
                claimsBuilder.expirationTime(Date.from(expiresAt));
            }
            if (notBefore != null) {
                claimsBuilder.notBeforeTime(Date.from(notBefore));
            }
            extraClaims.forEach(claimsBuilder::claim);

            JWSHeader header = new JWSHeader.Builder(algorithm.toJwsAlgorithm()).build();
            SignedJWT signedJwt = new SignedJWT(header, claimsBuilder.build());

            try {
                signedJwt.sign(resolveSigner());
            } catch (JOSEException ex) {
                throw new IllegalStateException("Failed to sign test JWT with " + algorithm, ex);
            }

            return signedJwt.serialize();
        }

        private JWSSigner resolveSigner() throws JOSEException {
            if (algorithm == TokenAlgorithm.HS256) {
                return new MACSigner(hmacSecret);
            }
            RSAPrivateKey signingKey = customRsaPrivateKey != null
                    ? customRsaPrivateKey
                    : (useSecondaryKey ? getSecondaryPrivateKey() : getPrimaryPrivateKey());
            return new RSASSASigner(signingKey);
        }
    }
}
