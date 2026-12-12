
package com.lalit.hymdall.repository;

import com.lalit.hymdall.entity.IdentityProvider;
import com.lalit.hymdall.entity.UserIdentity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Optional;
import java.util.UUID;

public interface UserIdentityRepository
        extends JpaRepository<UserIdentity, UUID> {

    Optional<UserIdentity> findByProviderAndProviderUserId(
            IdentityProvider provider,
            String providerUserId
    );
}

