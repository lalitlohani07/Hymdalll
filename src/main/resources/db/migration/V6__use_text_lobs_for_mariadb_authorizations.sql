-- Spring Authorization Server stores these values as UTF-8 JSON or opaque token text.
-- MariaDB reports BLOB columns as LONGVARBINARY, which causes the JDBC authorization
-- service to bind its String values using an incompatible SQL type.
ALTER TABLE oauth2_authorization
    MODIFY attributes LONGTEXT NULL,
    MODIFY authorization_code_value LONGTEXT NULL,
    MODIFY authorization_code_metadata LONGTEXT NULL,
    MODIFY access_token_value LONGTEXT NULL,
    MODIFY access_token_metadata LONGTEXT NULL,
    MODIFY oidc_id_token_value LONGTEXT NULL,
    MODIFY oidc_id_token_metadata LONGTEXT NULL,
    MODIFY refresh_token_value LONGTEXT NULL,
    MODIFY refresh_token_metadata LONGTEXT NULL,
    MODIFY user_code_value LONGTEXT NULL,
    MODIFY user_code_metadata LONGTEXT NULL,
    MODIFY device_code_value LONGTEXT NULL,
    MODIFY device_code_metadata LONGTEXT NULL;
