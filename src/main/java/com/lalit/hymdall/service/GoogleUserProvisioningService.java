
package com.lalit.hymdall.service;

import com.lalit.hymdall.entity.IdentityProvider;
import com.lalit.hymdall.entity.User;
import com.lalit.hymdall.entity.UserIdentity;
import com.lalit.hymdall.repository.UserIdentityRepository;
import com.lalit.hymdall.repository.UserRepository;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class GoogleUserProvisioningService {

    private final UserRepository userRepository;
    private final UserIdentityRepository userIdentityRepository;

    public GoogleUserProvisioningService(
            UserRepository userRepository,
            UserIdentityRepository userIdentityRepository) {
        this.userRepository = userRepository;
        this.userIdentityRepository = userIdentityRepository;
    }

    @Transactional
    public User provisionGoogleUser(OidcUser googleUser) {

        String googleId = googleUser.getSubject();
        String email = googleUser.getEmail();
        String name = googleUser.getFullName();
        Boolean emailVerified =
                googleUser.getClaimAsBoolean("email_verified");

        if (googleId == null || email == null ||
                !Boolean.TRUE.equals(emailVerified)) {
            throw new IllegalArgumentException(
                    "Google account does not provide a verified identity");
        }

        // 1. Check whether this Google identity already exists.
        var existingIdentity =
                userIdentityRepository.findByProviderAndProviderUserId(
                        IdentityProvider.GOOGLE,
                        googleId
                );

        if (existingIdentity.isPresent()) {
            return existingIdentity.get().getUser();
        }

        // 2. Prevent automatic linking to an existing email account.
        if (userRepository.existsByEmail(email)) {
            throw new IllegalStateException(
                    "An account with this email already exists. " +
                            "Use the existing login method or link Google separately.");
        }

        // 3. Create a new Hymdall user.
        User user = new User(name, email);
        user = userRepository.save(user);

        // 4. Link the Google identity to that user.
        UserIdentity identity = new UserIdentity(
                user,
                IdentityProvider.GOOGLE,
                googleId,
                email
        );

        userIdentityRepository.save(identity);

        return user;
    }
}
