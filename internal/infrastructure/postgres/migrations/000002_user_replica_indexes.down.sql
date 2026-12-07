-- Copyright The Linux Foundation and each contributor to LFX.
-- SPDX-License-Identifier: MIT

DROP INDEX IF EXISTS user_replica_username_idx;
DROP INDEX IF EXISTS user_replica_verified_emails_idx;
DROP INDEX IF EXISTS user_replica_identities_idx;
DROP FUNCTION IF EXISTS user_replica_verified_emails(jsonb);
ALTER TABLE user_replica DROP CONSTRAINT IF EXISTS user_replica_identity_ids_are_strings;
