# Auth Service Architecture

This document describes how the auth service fits into the LFX v2 platform:
the systems it talks to, the data it holds, and what it does and does not
own. For the internal code layout, see the [README](../README.md). For
per-operation contracts, see [`docs/subjects/`](subjects/) and
[`docs/events/`](events/).

## Overview

The auth service is the platform's single point of access to user identity.
Other services ask it about users over NATS request/reply instead of calling
the identity provider directly. In deployed environments the identity
provider is Auth0; in local development it is Authelia.

Auth0 is the source of truth for user accounts. Current user data in the
auth service is derived from Auth0 and can be rebuilt from it. Tombstones
(including merge links) and unpublished outbox rows cannot, so the database is
backed up like any other.

## System context

Solid lines are implemented in this service. The replica, relay and merge paths
run only where a database is configured. Dashed lines are planned or belong to
other services.

```mermaid
flowchart LR
    subgraph callers["Platform services"]
        selfserve["LFX Self Serve"]
        others["Other v2 services"]
    end

    subgraph auth0["Auth0 (deployed)"]
        mgmt["Management API"]
        stream["Event Stream<br/>user.created / updated / deleted"]
    end

    subgraph authsvc["lfx-v2-auth-service"]
        rpc["NATS request/reply handlers"]
        consumer["Event stream consumer<br/>(Kubernetes lease leader)"]
        relay["Outbox relay"]
    end

    pg[("Postgres<br/>users replica + outbox")]
    kv[("NATS KV<br/>provisioning cursor")]
    cdp["CDP (crowd.dev)"]
    idstream[["JetStream<br/>identity_events<br/>lfx-events.identity.>"]]
    synchelper["lfx-v1-sync-helper"]
    v1["v1 user-service"]
    fivetran["Fivetran → Snowflake"]

    selfserve -- "lfx.auth-service.*" --> rpc
    others -- "lfx.auth-service.*" --> rpc
    rpc -- "M2M or caller token" --> mgmt
    stream -- "HTTPS event stream" --> consumer
    consumer -- "cursor" --> kv
    consumer -- "provision member" --> cdp
    consumer -- "write member UUID" --> mgmt
    rpc -- "lfx.user_profile.updated" --> callers
    consumer -- "user_email_verified" --> callers

    consumer -- "apply user changes" --> pg
    rpc -- "merge notification" --> pg
    pg -- "outbox rows" --> relay
    relay -- "publish" --> idstream
    idstream -. "consume" .-> synchelper
    synchelper -. "M2M writes" .-> v1
    pg -. "CDC (prod only)" .-> fivetran
```

## Integrations

| System | Direction | Purpose |
| --- | --- | --- |
| NATS request/reply (`lfx.auth-service.*`) | Inbound | User lookups, profile and email changes, identity linking, impersonation. See [`docs/subjects/`](subjects/). |
| Auth0 Management API | Outbound | Reads and writes user profiles, emails, linked identities and metadata. Reads and service-initiated writes use the service's M2M client ([Flow A](auth-flows/A-auth-service-m2m-profile-lookup.md)); self-service profile updates and identity linking use the caller's Management API token ([Flow C](auth-flows/C-profile-update.md)). |
| Auth0 Event Stream | Inbound | User lifecycle events. One pod holds a Kubernetes lease and consumes the stream; its cursor is kept in NATS KV. It feeds the user replica when a database is configured, and CDP provisioning when that is enabled. |
| CDP (crowd.dev) | Outbound | Gives newly verified users a CDP member and writes the member UUID back to Auth0. A scheduled job (`cmd/cdp-merge-repair`) repairs stale UUIDs after CDP merges. |
| Core NATS events | Outbound | Fire-and-forget notifications: `lfx.user_profile.updated` and [`lfx.auth-service.user_email_verified`](subjects/user_email_verified.md). |
| JetStream `identity_events` | Outbound | Durable user-change events. Contract: [`docs/events/identity.md`](events/identity.md). Consumed first by lfx-v1-sync-helper to keep the v1 user-service in step. |
| Postgres | Owned | Replica of Auth0 users plus the transactional outbox. See [User replica](#user-replica). |
| Fivetran | Outbound (planned, prod only) | Syncs the replica to Snowflake. |
| Authelia, SMTP | Local development only | Stand-in identity provider. Its user storage uses NATS KV. See [`internal/infrastructure/authelia`](../internal/infrastructure/authelia). |

## User replica

> Status: implemented. It runs only where a database is configured, which must
> wait for that environment's `user_metadata` backfill (see the
> [README](../README.md#database-configuration)). Still missing are a container
> image and a chart Job for the replica backfill, which is run by hand with
> `cmd/user-replica-backfill`, and the Fivetran sync.

The auth service keeps a copy of every Auth0 user in its own Postgres
database. Auth0 only reports that a user changed, not what changed, so the
replica is what lets the service turn Auth0 events into specific identity
events (an email added, an identity unlinked) by comparing the stored row
with the new one.

```mermaid
sequenceDiagram
    participant A0 as Auth0 Event Stream
    participant C as Consumer
    participant DB as Postgres (users, outbox)
    participant R as Outbox relay
    participant JS as JetStream identity_events

    A0->>C: user.updated (user snapshot)
    C->>DB: BEGIN
    C->>DB: Read stored row, skip if the event is older
    C->>DB: Upsert user row
    C->>DB: Insert one outbox row per detected change
    C->>DB: COMMIT
    R->>DB: Read pending outbox rows in write order
    R->>JS: Publish with Nats-Msg-Id
    R->>DB: Mark rows sent
```

- **Source.** The Auth0 Event Stream, plus a one-time backfill from the
  Management API. The backfill goes through the same ordering and comparison
  as stream events, except that a user with no row yet is inserted without
  publishing events.
- **Events.** Each Auth0 event is compared with the stored row, and every
  difference becomes an identity event. A user with no row yet is compared
  with an empty user, so a new account's verified emails produce
  `email_added`. Only the backfill's first insert of a user is silent.
- **Ordering.** Auth0 does not guarantee event order. Events older than the
  stored row are ignored. When an event has the same `updated_at` as the stored
  row but would change what is announced, either can be the newer one, so the
  consumer reads the full user from the Management API and compares that
  instead. The backfill keeps the stored row in that case. An event without an
  `updated_at` cannot be ordered at all, so it causes the same read.
- **Partial events.** Auth0 does not put every field on every event, and does
  not say how a cleared field looks. When an event omits a field that identity
  events are derived from and the stored row holds, the consumer reads the full
  user from the Management API and compares that instead, so a field that was
  only left out is not reported as removed. For a user or an email identity
  seen for the first time there is nothing to compare with, so any such field
  that is absent causes the read. While Auth0 cannot serve the read, or refuses
  the service's credential for it, the event waits and is not dropped. The
  events behind it wait too, including those for CDP provisioning.
- **Deletes and merges.** A deleted user becomes a tombstone: the `sub` and
  deletion time are kept, all personal data is cleared, later events for that
  `sub` are ignored, and the tombstone is purged after 60 days. Auth0 does not
  publish how far back the event stream can resume, but it is not expected to
  exceed its [log retention](https://auth0.com/docs/deploy-monitor/logs/log-data-retention)
  of at most 30 days, so a late event cannot outlive its tombstone. An account
  merged into another is tombstoned the same way, and is reported as
  `user_merged` rather than `user_deleted`. A merged-away account's tombstone
  differs in two ways: it also keeps its username and the surviving `sub`, so
  an old username can still be resolved to its replacement, and it is purged 60
  days after the surviving account is deleted, not 60 days after the merge.
- **Data held.** Largely the same user data the existing Auth0 Fivetran
  connector syncs: profile, emails, linked identities and metadata. Identity
  provider access tokens are not stored.
- **Outbox.** Change events are written in the same transaction as the user
  row and published afterwards, so an event is never published for a change
  that was not stored, or lost for one that was. Rows for one Auth0 event are
  written in the order the identity contract requires (for example
  `primary_email_changed` before the old address's `email_removed`), and the
  relay publishes each user's rows in the order they were written. Each relay
  pass has 30 seconds, so a stalled database connection cannot hold the relay
  lock and stop the other pods from publishing.
- **Local development.** Authelia has no event stream, so the replica is
  populated from the auth service's own requests.

The database is provisioned in `lfx-v2-opentofu` on the shared RDS instance.
Its credentials are rotated by Secrets Manager and reach the service through
the existing `auth-secrets` Kubernetes Secret.

## What the service owns

- The NATS request/reply contracts under `lfx.auth-service.*`.
- The `identity_events` stream and its event contract.
- The user replica and outbox database.
- The provisioning cursor in NATS KV.

## What the service does not own

- **User accounts.** Auth0 is the source of truth. The replica is a derived
  copy and is never written back to Auth0.
- **Login.** Applications sign users in with Auth0 directly. See
  [Auth Flows](auth-flows/README.md).
- **v1 user data.** lfx-v1-sync-helper applies identity events to the v1
  user-service.
- **CDP members.** CDP owns member records; the auth service only creates
  members and stores their UUID on the Auth0 user.
