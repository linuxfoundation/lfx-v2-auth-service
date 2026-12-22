-- Copyright The Linux Foundation and each contributor to LFX.
-- SPDX-License-Identifier: MIT

-- name: GetUserForUpdate :one
SELECT * FROM user_replica WHERE sub = $1 FOR UPDATE;

-- name: InsertUser :exec
INSERT INTO user_replica (sub, updated_at, user_data)
VALUES ($1, $2, $3);

-- name: UpdateUser :exec
UPDATE user_replica
SET updated_at = $2, user_data = $3
WHERE sub = $1 AND deleted_at IS NULL;

-- name: TombstoneUser :exec
UPDATE user_replica
SET user_data = NULL,
    deleted_at = $2,
    updated_at = $2,
    merge_in_progress = false,
    merged_into_sub = NULL
WHERE sub = $1;

-- name: TombstoneMergedUser :exec
UPDATE user_replica
SET user_data = NULL,
    deleted_at = $2,
    updated_at = $2,
    merge_in_progress = false,
    merged_into_sub = $3,
    merged_username = $4
WHERE sub = $1;

-- name: MarkMergeInProgress :execrows
UPDATE user_replica
SET merge_in_progress = true, merged_into_sub = $2
WHERE sub = $1 AND deleted_at IS NULL;

-- name: ResolveMergedUsername :one
SELECT merged_into_sub FROM user_replica
WHERE merged_username = $1 AND deleted_at IS NOT NULL AND merged_into_sub IS NOT NULL
ORDER BY deleted_at DESC
LIMIT 1;

-- name: PurgeTombstones :execrows
-- A plain deletion tombstone is purged once it is older than the cutoff. A
-- merge tombstone is kept while its surviving account is live or is itself a
-- merge tombstone, and is purged once the survivor is gone or was deleted
-- before the cutoff.
DELETE FROM user_replica AS t
WHERE t.deleted_at IS NOT NULL
  AND CASE
        WHEN t.merged_into_sub IS NULL THEN t.deleted_at < sqlc.arg(cutoff)::timestamptz
        ELSE NOT EXISTS (
            SELECT 1 FROM user_replica AS s
            WHERE s.sub = t.merged_into_sub
              AND (s.deleted_at IS NULL
                   OR s.merged_into_sub IS NOT NULL
                   OR s.deleted_at >= sqlc.arg(cutoff)::timestamptz)
        )
      END;

-- name: InsertOutboxEvent :exec
INSERT INTO identity_event_outbox (id, subject, payload)
VALUES ($1, $2, $3);

-- name: ListPendingOutboxEvents :many
SELECT * FROM identity_event_outbox
WHERE published_at IS NULL
ORDER BY seq
LIMIT $1
FOR UPDATE SKIP LOCKED;

-- name: MarkOutboxEventPublished :exec
UPDATE identity_event_outbox SET published_at = now() WHERE seq = $1;

-- name: DeletePublishedOutboxEvents :execrows
DELETE FROM identity_event_outbox
WHERE published_at IS NOT NULL AND published_at < $1;

-- name: LockUser :exec
SELECT pg_advisory_xact_lock(hashtextextended(sqlc.arg(sub)::text, 0));

-- name: GetUser :one
SELECT * FROM user_replica WHERE sub = $1;

-- name: InsertTombstone :exec
INSERT INTO user_replica (sub, updated_at, deleted_at)
VALUES ($1, $2, $2)
ON CONFLICT (sub) DO NOTHING;

-- name: TryLockOutboxRelay :one
SELECT pg_try_advisory_xact_lock(7019201) AS locked;

-- name: FindUsersByIdentity :many
SELECT * FROM user_replica
WHERE user_data -> 'identities' @> jsonb_build_array(
    jsonb_build_object('connection', sqlc.arg(connection)::text, 'user_id', sqlc.arg(identity_id)::text)
);

-- name: FindUsersByVerifiedEmail :many
SELECT * FROM user_replica
WHERE user_replica_verified_emails(user_data) @> ARRAY[lower(sqlc.arg(email)::text)];

-- The LFID is the root username of a base account: the Auth0 user whose root
-- identity, identities[0], is the database connection. That identity's own
-- user_id need not equal the username and is not compared. Social and other
-- accounts can carry the same username and must not match. An empty sub_prefix
-- and connection disable those checks, for providers whose accounts are not
-- shaped that way.
-- name: FindUserByUsername :one
SELECT * FROM user_replica
WHERE user_data ->> 'username' = sqlc.arg(username)::text
  AND user_data IS NOT NULL
  AND starts_with(user_data ->> 'user_id', sqlc.arg(sub_prefix)::text)
  AND (
    sqlc.arg(connection)::text = ''
    OR user_data #>> '{identities,0,connection}' = sqlc.arg(connection)::text
  );
