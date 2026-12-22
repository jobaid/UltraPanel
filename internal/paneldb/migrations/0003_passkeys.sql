-- Passkey sign-in.
--
-- webauthn_user_id is the WebAuthn user handle: random bytes made on first passkey
-- registration. It is what the authenticator stores and returns, so it must not be the
-- username, email or principal id (those would leak through the authenticator).
ALTER TABLE principals
    ADD COLUMN webauthn_user_id bytea UNIQUE
        CHECK (webauthn_user_id IS NULL OR length(webauthn_user_id) BETWEEN 16 AND 64);

ALTER TABLE webauthn_credentials
    ADD COLUMN attestation_format text NOT NULL DEFAULT 'none',
    ADD CONSTRAINT webauthn_credentials_nickname_len CHECK (char_length(nickname) <= 60),
    ADD CONSTRAINT webauthn_credentials_id_len CHECK (length(credential_id) BETWEEN 16 AND 1023),
    ADD CONSTRAINT webauthn_credentials_sign_count_range CHECK (sign_count BETWEEN 0 AND 4294967295);
