package com.lalit.hymdall.security;

import com.lalit.hymdall.entity.User;
import com.lalit.hymdall.repository.UserRepository;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.proc.SecurityContext;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.ApplicationRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.jdbc.core.JdbcOperations;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.server.authorization.JdbcOAuth2AuthorizationConsentService;
import org.springframework.security.oauth2.server.authorization.JdbcOAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationConsentService;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationException;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationProvider;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationValidator;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeAuthenticationProvider;
import org.springframework.security.oauth2.server.authorization.client.JdbcRegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.config.annotation.web.configurers.oauth2.server.authorization.OAuth2AuthorizationServerConfigurer;
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;
import org.springframework.security.oauth2.server.authorization.settings.TokenSettings;
import org.springframework.security.oauth2.server.authorization.token.JwtEncodingContext;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenCustomizer;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.core.oidc.OidcScopes;
import org.springframework.security.oauth2.server.authorization.oidc.authentication.OidcUserInfoAuthenticationContext;
import org.springframework.security.oauth2.core.oidc.OidcUserInfo;
import org.springframework.security.config.Customizer;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.LoginUrlAuthenticationEntryPoint;
import org.springframework.security.web.util.matcher.MediaTypeRequestMatcher;
import org.springframework.security.web.util.matcher.OrRequestMatcher;
import org.springframework.security.web.util.matcher.RequestMatcher;
import org.springframework.security.authentication.ProviderManager;
import org.springframework.security.oauth2.server.authorization.oidc.authentication.OidcUserInfoAuthenticationProvider;
import org.springframework.security.oauth2.server.authorization.oidc.web.OidcUserInfoEndpointFilter;
import org.springframework.security.oauth2.server.resource.web.authentication.BearerTokenAuthenticationFilter;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtTimestampValidator;
import org.springframework.security.oauth2.jwt.JwtIssuerValidator;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.http.MediaType;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.nimbusds.jose.jwk.source.JWKSource;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.ListIterator;
import java.util.Map;
import java.util.UUID;
import java.util.function.Consumer;

@Configuration
public class AuthorizationServerConfig {
    public static final String PROFILE_SCOPE = "hymdall.profile";

    @Bean
    @Order(0)
    SecurityFilterChain oidcUserInfoSecurityFilterChain(HttpSecurity http,
            OAuth2AuthorizationService authorizations, UserRepository users, RSAKey rsaKey,
            RegisteredClientRepository clients,
            @Value("${hymdall.oauth.issuer:http://localhost:8080}") String issuer) throws Exception {
        JwtDecoder userInfoDecoder = createOidcUserInfoJwtDecoder(rsaKey, clients, issuer);
        OidcUserInfoAuthenticationProvider provider = new OidcUserInfoAuthenticationProvider(authorizations);
        provider.setUserInfoMapper(context -> mapUserInfo(context, users));
        OidcUserInfoEndpointFilter userInfoFilter = new OidcUserInfoEndpointFilter(new ProviderManager(provider));
        http.securityMatcher("/userinfo")
                .csrf(csrf -> csrf.ignoringRequestMatchers("/userinfo"))
                .authorizeHttpRequests(authorize -> authorize.anyRequest().permitAll())
                .oauth2ResourceServer(resourceServer -> resourceServer.jwt(jwt -> jwt.decoder(userInfoDecoder)))
                .addFilterAfter(userInfoFilter, BearerTokenAuthenticationFilter.class);
        return http.build();
    }

    private static JwtDecoder createOidcUserInfoJwtDecoder(RSAKey rsaKey, RegisteredClientRepository clients,
            String issuer) throws Exception {
        NimbusJwtDecoder decoder = NimbusJwtDecoder.withPublicKey(rsaKey.toRSAPublicKey()).build();
        OAuth2TokenValidator<Jwt> clientAudience = jwt -> jwt.getAudience().stream()
                .anyMatch(audience -> clients.findByClientId(audience) != null)
                ? org.springframework.security.oauth2.core.OAuth2TokenValidatorResult.success()
                : org.springframework.security.oauth2.core.OAuth2TokenValidatorResult.failure(
                        new OAuth2Error(OAuth2ErrorCodes.INVALID_TOKEN, "Invalid client audience", null));
        decoder.setJwtValidator(new DelegatingOAuth2TokenValidator<>(
                new JwtTimestampValidator(), new JwtIssuerValidator(issuer), clientAudience));
        return decoder;
    }

    @Bean
    @Order(1)
    SecurityFilterChain authorizationServerSecurityFilterChain(
            HttpSecurity http, PlatformTransactionManager transactionManager, UserRepository users,
            @Value("${hymdall.oauth.issuer:http://localhost:8080}") String issuer) throws Exception {
        OAuth2AuthorizationServerConfigurer authorizationServer = new OAuth2AuthorizationServerConfigurer();
        authorizationServer.oidc(oidc -> oidc
                .providerConfigurationEndpoint(metadata -> metadata.providerConfigurationCustomizer(
                        configuration -> configuration.jwkSetUrl(issuer + "/.well-known/jwks.json")
                                .idTokenSigningAlgorithm("RS256")
                                .codeChallengeMethod("S256")
                                .scope("openid").scope("profile").scope("email")
                                .grantType(AuthorizationGrantType.AUTHORIZATION_CODE.getValue())
                                .responseType("code")
                                .claim("claims_supported", List.of("iss", "sub", "aud", "exp", "iat",
                                        "auth_time", "nonce", "name", "given_name", "family_name",
                                        "preferred_username", "picture", "email", "email_verified"))))
                .logoutEndpoint(Customizer.withDefaults())
                .userInfoEndpoint(userInfo -> userInfo.userInfoMapper(context -> mapUserInfo(context, users))));
        RequestMatcher endpoints = authorizationServer.getEndpointsMatcher();
        http.with(authorizationServer, server -> server.authorizationEndpoint(endpoint ->
                                endpoint.authenticationProviders(requireS256Pkce()))
                        .tokenEndpoint(endpoint -> endpoint.authenticationProviders(
                                serializableCodeRedemption(transactionManager))))
                // The configurer installs its OAuth endpoint matcher during init. Reapply the
                // combined matcher after it is registered so OIDC-only endpoints are included.
                .securityMatcher(endpoints)
                .csrf(csrf -> csrf.ignoringRequestMatchers(endpoints))
                .authorizeHttpRequests(authorize -> authorize.anyRequest().authenticated())
                .exceptionHandling(exceptions -> exceptions.defaultAuthenticationEntryPointFor(
                        new LoginUrlAuthenticationEntryPoint("/api/v1/auth/authorize-login"),
                        new MediaTypeRequestMatcher(MediaType.TEXT_HTML)));
        return http.build();
    }

    private static Consumer<List<AuthenticationProvider>> serializableCodeRedemption(
            PlatformTransactionManager transactionManager) {
        return providers -> {
            // A serializable transaction makes the JDBC authorization lookup and subsequent
            // code invalidation/save one database-serialized operation across server instances.
            TransactionTemplate transaction = new TransactionTemplate(transactionManager);
            transaction.setIsolationLevel(TransactionDefinition.ISOLATION_SERIALIZABLE);
            ListIterator<AuthenticationProvider> iterator = providers.listIterator();
            while (iterator.hasNext()) {
                AuthenticationProvider provider = iterator.next();
                if (provider instanceof OAuth2AuthorizationCodeAuthenticationProvider) {
                    iterator.set(new SerializableRedemptionProvider(provider, transaction));
                }
            }
        };
    }

    private record SerializableRedemptionProvider(
            AuthenticationProvider delegate, TransactionTemplate transaction) implements AuthenticationProvider {
        @Override
        public org.springframework.security.core.Authentication authenticate(
                org.springframework.security.core.Authentication authentication) {
            try {
                return transaction.execute(status -> delegate.authenticate(authentication));
            } catch (org.springframework.dao.DataAccessException concurrentRedemption) {
                throw new org.springframework.security.oauth2.core.OAuth2AuthenticationException(
                        new OAuth2Error(OAuth2ErrorCodes.INVALID_GRANT));
            }
        }

        @Override
        public boolean supports(Class<?> authentication) {
            return delegate.supports(authentication);
        }
    }

    private static Consumer<List<AuthenticationProvider>> requireS256Pkce() {
        return providers -> providers.forEach(provider -> {
            if (provider instanceof OAuth2AuthorizationCodeRequestAuthenticationProvider authorizationProvider) {
                authorizationProvider.setAuthenticationValidator(context -> {
                    OAuth2AuthorizationCodeRequestAuthenticationValidator.DEFAULT_REDIRECT_URI_VALIDATOR.accept(context);
                    OAuth2AuthorizationCodeRequestAuthenticationValidator.DEFAULT_SCOPE_VALIDATOR.accept(context);
                    validateS256Pkce(context.getAuthentication());
                });
            }
        });
    }

    static void validateS256Pkce(OAuth2AuthorizationCodeRequestAuthenticationToken request) {
        Map<String, Object> parameters = request.getAdditionalParameters();
        Object challenge = parameters.get("code_challenge");
        Object method = parameters.get("code_challenge_method");
        if (!(challenge instanceof String value) || value.isBlank() || !"S256".equals(method)) {
            throw new OAuth2AuthorizationCodeRequestAuthenticationException(
                    new OAuth2Error(OAuth2ErrorCodes.INVALID_REQUEST,
                            "A PKCE code_challenge using S256 is required", null), request);
        }
    }

    @Bean
    RegisteredClientRepository registeredClientRepository(JdbcOperations jdbcOperations) {
        return new JdbcRegisteredClientRepository(jdbcOperations);
    }

    @Bean
    OAuth2AuthorizationService authorizationService(JdbcOperations jdbc, RegisteredClientRepository clients) {
        return new JdbcOAuth2AuthorizationService(jdbc, clients);
    }

    @Bean
    OAuth2AuthorizationConsentService authorizationConsentService(JdbcOperations jdbc, RegisteredClientRepository clients) {
        return new JdbcOAuth2AuthorizationConsentService(jdbc, clients);
    }

    @Bean
    JWKSource<SecurityContext> jwkSource(RSAKey rsaKey) {
        return new ImmutableJWKSet<>(new JWKSet(rsaKey));
    }

    @Bean
    ApplicationRunner configuredOAuthClients(
            RegisteredClientRepository repository,
            @Value("${hymdall.oauth.clients.devpilot.redirect-uri:}") String devpilotRedirect,
            @Value("${hymdall.oauth.clients.taskflow.redirect-uri:}") String taskflowRedirect) {
        return args -> {
            registerPublicClient(repository, "devpilot", "DevPilot", devpilotRedirect);
            registerPublicClient(repository, "taskflow", "TaskFlow", taskflowRedirect);
        };
    }

    private static void registerPublicClient(RegisteredClientRepository repository, String id, String name, String redirectUri) {
        RegisteredClient existing = repository.findByClientId(id);
        if (existing != null) {
            var scopes = new java.util.LinkedHashSet<>(existing.getScopes());
            boolean changed = scopes.addAll(List.of(OidcScopes.OPENID, OidcScopes.PROFILE, OidcScopes.EMAIL));
            if (changed) repository.save(RegisteredClient.from(existing).scopes(clientScopes -> {
                clientScopes.clear();
                clientScopes.addAll(scopes);
            }).build());
            return;
        }
        if (redirectUri == null || redirectUri.isBlank()) return;
        RegisteredClient client = RegisteredClient.withId(UUID.randomUUID().toString())
                .clientId(id)
                .clientName(name)
                .clientAuthenticationMethod(ClientAuthenticationMethod.NONE)
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .redirectUri(redirectUri)
                .scope(OidcScopes.OPENID)
                .scope(OidcScopes.PROFILE)
                .scope(OidcScopes.EMAIL)
                .scope(PROFILE_SCOPE)
                .clientSettings(ClientSettings.builder().requireProofKey(true).requireAuthorizationConsent(true).build())
                .tokenSettings(TokenSettings.builder()
                        .authorizationCodeTimeToLive(Duration.ofMinutes(2))
                        .accessTokenTimeToLive(Duration.ofMinutes(10))
                        .build())
                .build();
        repository.save(client);
    }

    @Bean
    AuthorizationServerSettings authorizationServerSettings(
            @Value("${hymdall.oauth.issuer:http://localhost:8080}") String issuer) {
        return AuthorizationServerSettings.builder().issuer(issuer).build();
    }

    @Bean
    OAuth2TokenCustomizer<JwtEncodingContext> accessTokenCustomizer(UserRepository users) {
        return context -> {
            if ("id_token".equals(context.getTokenType().getValue())) {
                User user = resolveUser(context.getPrincipal(), users);
                context.getClaims().subject(user.getId().toString());
                if (context.getAuthorizedScopes().contains(OidcScopes.PROFILE)) {
                    context.getClaims().claim("name", user.getName())
                            .claim("preferred_username", user.getEmail());
                }
                if (context.getAuthorizedScopes().contains(OidcScopes.EMAIL)) {
                    context.getClaims().claim("email", user.getEmail())
                            .claim("email_verified", user.isEmailVerified());
                }
                return;
            }
            if (!OAuth2TokenType.ACCESS_TOKEN.equals(context.getTokenType())) return;
            Authentication principal = context.getPrincipal();
            String username = principal.getName();
            UUID userId;
            if (principal.getPrincipal() instanceof User user) {
                userId = user.getId();
            } else {
                userId = users.findByEmail(username).map(User::getId).orElseGet(() -> UUID.fromString(username));
            }
            context.getClaims().subject(userId.toString())
                    .issuer(context.getAuthorizationServerContext().getIssuer())
                    .claim("aud", new ArrayList<>(List.of(context.getRegisteredClient().getClientId())))
                    .claim("client_id", context.getRegisteredClient().getClientId())
                    .claim("scope", context.getAuthorizedScopes());
        };
    }

    private static User resolveUser(Authentication principal, UserRepository users) {
        if (principal.getPrincipal() instanceof User user) return user;
        String name = principal.getName();
        return users.findByEmail(name).orElseGet(() -> users.findById(UUID.fromString(name))
                .orElseThrow(() -> new IllegalStateException("Authenticated OIDC subject not found")));
    }

    private static OidcUserInfo mapUserInfo(OidcUserInfoAuthenticationContext context, UserRepository users) {
        if (!context.getAccessToken().getScopes().contains(OidcScopes.OPENID)) {
            throw new OAuth2AuthenticationException(new OAuth2Error(OAuth2ErrorCodes.INVALID_TOKEN,
                    "The access token is not authorized for OpenID Connect UserInfo", null));
        }
        User user = users.findByEmail(context.getAuthorization().getPrincipalName())
                .orElseGet(() -> users.findById(UUID.fromString(context.getAuthorization().getPrincipalName()))
                        .orElseThrow(() -> new IllegalStateException("Authenticated OIDC subject not found")));
        var claims = new java.util.HashMap<String, Object>();
        claims.put("sub", user.getId().toString());
        var scopes = context.getAccessToken().getScopes();
        if (scopes.contains(OidcScopes.PROFILE)) {
            claims.put("name", user.getName());
            claims.put("preferred_username", user.getEmail());
        }
        if (scopes.contains(OidcScopes.EMAIL)) {
            claims.put("email", user.getEmail());
            claims.put("email_verified", user.isEmailVerified());
        }
        return new OidcUserInfo(claims);
    }
}
