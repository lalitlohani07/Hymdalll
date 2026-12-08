
CREATE TABLE refresh_tokens (

             id BINARY(16) NOT NULL PRIMARY KEY,

             user_id BINARY(16) NOT NULL,

             token_hash VARCHAR(64) NOT NULL,

            family_id BINARY(16) NOT NULL,

              expires_at DATETIME(6) NOT NULL,
                    created_at DATETIME(6) NOT NULL,

                                revoked_at DATETIME(6) NULL,

                                replaced_by_token_id BINARY(16) NULL,

                                revocation_reason VARCHAR(30) NULL,

                                CONSTRAINT uk_refresh_tokens_hash
                                    UNIQUE (token_hash),

                                CONSTRAINT fk_refresh_tokens_user
                                    FOREIGN KEY (user_id)
                                        REFERENCES users(id),

                                CONSTRAINT fk_refresh_tokens_replaced_by
                                    FOREIGN KEY (replaced_by_token_id)
                                        REFERENCES refresh_tokens(id),

                                INDEX idx_refresh_tokens_user (user_id),

                                INDEX idx_refresh_tokens_family (family_id)

);
