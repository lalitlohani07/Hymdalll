
CREATE TABLE user_identities (
                                 id BINARY(16) NOT NULL,

                                 user_id BINARY(16) NOT NULL,

                                 provider VARCHAR(30) NOT NULL,

                                 provider_user_id VARCHAR(255) NOT NULL,

                                 provider_email VARCHAR(255),

                                 created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),

                                 CONSTRAINT pk_user_identities
                                     PRIMARY KEY (id),

                                 CONSTRAINT fk_user_identities_user
                                     FOREIGN KEY (user_id)
                                         REFERENCES users(id)
                                         ON DELETE CASCADE,

                                 CONSTRAINT uk_user_identities_provider_user
                                     UNIQUE (provider, provider_user_id),

                                 CONSTRAINT uk_user_identities_user_provider
                                     UNIQUE (user_id, provider)
);

CREATE INDEX idx_user_identities_user_id
    ON user_identities(user_id);
