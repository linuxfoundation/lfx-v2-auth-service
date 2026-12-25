-- Copyright The Linux Foundation and each contributor to LFX.
-- SPDX-License-Identifier: MIT

-- One row per Auth0 user, keyed by sub. A live row holds the full Auth0 user
-- record in user_data. A tombstone (deleted_at set) holds no personal data:
-- user_data is NULL and only sub, deleted_at and the merge fields remain.
CREATE TABLE user_replica (
    sub               text        PRIMARY KEY,
    -- Auth0's updated_at for the stored record, used to ignore stale events.
    updated_at        timestamptz NOT NULL,
    user_data         jsonb,
    deleted_at        timestamptz,
    -- The surviving account of a merge. Set on a live row by the
    -- merge-notification RPC while merge_in_progress is true, and kept on the
    -- tombstone once Auth0's user.deleted arrives.
    merged_into_sub   text,
    -- The username of the merged-away account, kept on its tombstone.
    merged_username   text,
    merge_in_progress boolean     NOT NULL DEFAULT false,
    created_at        timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT user_replica_tombstone_shape CHECK (
        (deleted_at IS NULL AND user_data IS NOT NULL)
        OR (deleted_at IS NOT NULL AND user_data IS NULL)
    )
);

-- Resolves an old username to its replacement through a merge tombstone.
CREATE INDEX user_replica_merged_username_idx
    ON user_replica (merged_username)
    WHERE merged_username IS NOT NULL;

-- Finds the tombstones to purge.
CREATE INDEX user_replica_deleted_at_idx
    ON user_replica (deleted_at)
    WHERE deleted_at IS NOT NULL;

-- Identity events waiting to be published to the identity_events stream. id is
-- assigned when the row is written and is sent as Nats-Msg-Id; seq preserves
-- the order the changes were applied.
CREATE TABLE identity_event_outbox (
    seq          bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    id           uuid        NOT NULL UNIQUE,
    subject      text        NOT NULL,
    payload      jsonb       NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    published_at timestamptz
);

CREATE INDEX identity_event_outbox_pending_idx
    ON identity_event_outbox (seq)
    WHERE published_at IS NULL;
