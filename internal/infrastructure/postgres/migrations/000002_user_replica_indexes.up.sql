-- Copyright The Linux Foundation and each contributor to LFX.
-- SPDX-License-Identifier: MIT

-- Every identities[].user_id is stored as a JSON string, whatever type the
-- provider reports, so containment queries match one way. The constraint holds
-- the invariant for writes that do not go through the service.
ALTER TABLE user_replica
    ADD CONSTRAINT user_replica_identity_ids_are_strings CHECK (
        user_data IS NULL
        OR (
            coalesce(jsonb_typeof(user_data -> 'identities'), 'array') = 'array'
            AND NOT jsonb_path_exists(
                user_data,
                '$.identities[*] ? (@.user_id.type() != "string")'
            )
        )
    );

-- The lower-cased verified addresses of a user: the primary address when it is
-- verified, and each verified address of an email-connection identity. It is
-- the expression the email index is built on, so Postgres maintains it with
-- the row.
CREATE FUNCTION user_replica_verified_emails(user_data jsonb) RETURNS text[]
    LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE
    AS $$
    SELECT COALESCE(array_agg(DISTINCT lower(address)), ARRAY[]::text[])
    FROM (
        SELECT user_data ->> 'email' AS address
        WHERE user_data -> 'email_verified' = 'true'::jsonb
        UNION ALL
        SELECT identity -> 'profileData' ->> 'email'
        FROM jsonb_array_elements(
            CASE WHEN jsonb_typeof(user_data -> 'identities') = 'array'
                 THEN user_data -> 'identities' ELSE '[]'::jsonb END
        ) AS identity
        WHERE identity ->> 'connection' = 'email'
          AND identity -> 'profileData' -> 'email_verified' = 'true'::jsonb
    ) AS addresses
    WHERE address IS NOT NULL AND address <> ''
$$;

-- Lookup by linked identity: user_data -> 'identities' @> '[{"connection": ..., "user_id": ...}]'.
CREATE INDEX user_replica_identities_idx
    ON user_replica USING gin ((user_data -> 'identities') jsonb_path_ops);

-- Lookup by verified email: user_replica_verified_emails(user_data) @> ARRAY[lower(address)].
CREATE INDEX user_replica_verified_emails_idx
    ON user_replica USING gin (user_replica_verified_emails(user_data));

-- Lookup by username.
CREATE INDEX user_replica_username_idx
    ON user_replica ((user_data ->> 'username'))
    WHERE user_data IS NOT NULL;
