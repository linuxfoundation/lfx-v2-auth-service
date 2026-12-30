# Identity Events

This document is the contract for the durable user-change events that the
auth service publishes under `lfx-events.identity.>`. Subject naming follows
the platform
[NATS subject conventions](https://github.com/linuxfoundation/lfx-v2-helm/blob/main/docs/nats-subject-conventions.md).

**Update this document in the same PR as any change to identity event
construction.**

---

## Delivery

- Only the auth service publishes under `lfx-events.identity.>`. Once NATS
  ACLs are in place, no other client is permitted to publish these subjects,
  which is what lets consumers trust the events without re-checking them.
- Events are published to the `identity_events` JetStream stream, which binds
  `lfx-events.identity.>` and is defined in this service's Helm chart
  (`nats.stream_identity_events`).
- The stream keeps every event for 7 days, whether or not it has been
  consumed, so a consumer that is created or resumed late still receives
  the events published in between. It is stored at 3 replicas.
- Each event is published with a `Nats-Msg-Id` header holding a UUID that is
  assigned once per event, so JetStream drops a duplicate publish within the
  stream's duplicate window. The header is the event's idempotency key.
- Events for a user are published in the order the changes happened in the
  identity provider. The identity provider reports the user's full state
  with each change, and events are derived by comparing that state with the
  last state seen. If reports arrive out of order, the older report is
  skipped; events reflect the net change between the states seen, so a
  change that was reverted before its report was processed may not be
  published. Consumers always end up with the user's current state. No event
  is published for an account after it is deleted (`user_deleted`) or merged
  into another (`merged_user` in `user_merged`).
- A change is published once, whether it was made through an auth service
  RPC or directly in the identity provider.
- Consumers are NACK `Consumer` resources defined in the consuming service's
  chart, each filtered to the events that service handles.

## Envelope

Every event has the same envelope. Event-specific fields are in `data`.

```json
{
  "occurred_at": "2026-12-02T23:10:49Z",
  "user": {
    "sub": "auth0|123456789",
    "username": "john.doe"
  },
  "data": {}
}
```

- `occurred_at` (string, required): when the change happened, in RFC 3339
  UTC.
- `user.sub` (string, required): the user's subject identifier (Auth0 `sub`,
  or the Authelia UUID in local development). **Warning:** the `sub` is an
  opaque Auth0 identifier for Auth0 REST operations only. It is not the
  LFID and must never be parsed, stripped of its `auth0|` prefix, or shown
  as a username or display text. Do not expose it outside such operations
  without carrying this warning to the consumer.
- `user.username` (string, required): the user's LFID username. It is the
  `username` of the base account (an account whose `sub` starts with
  `auth0|`), never derived from the `sub` or from an identity's `user_id`.
  An event is published only for an account that has one.
- `data` (object, required): the event-specific fields below. It is an empty
  object for events that have none.

## Events

| Subject | `data` fields |
|---|---|
| `lfx-events.identity.email_added` | `email` |
| `lfx-events.identity.email_removed` | `email` |
| `lfx-events.identity.primary_email_changed` | `old_email`, `new_email` |
| `lfx-events.identity.meeting_email_changed` | `old_email`, `new_email` |
| `lfx-events.identity.identity_linked` | `provider`, `connection`, `identity_id` |
| `lfx-events.identity.identity_unlinked` | `provider`, `connection`, `identity_id` |
| `lfx-events.identity.profile_updated` | `changed_fields` |
| `lfx-events.identity.user_merged` | `merged_user` |
| `lfx-events.identity.user_deleted` | — |

- `email`, `old_email`, `new_email` (string): email addresses, as stored in
  the identity provider. Consumers may compare them case-insensitively.
  - Email events are published only for verified addresses. An address is
    announced with `email_added` when it is verified, and an unverified
    address never appears in any event.
  - In `primary_email_changed`, `old_email` is an empty string when the
    account had no verified primary address before, such as a new account.
    `new_email` is never empty.
  - In `meeting_email_changed`, `old_email` is an empty string when no
    meeting-invitation address was set, and `new_email` is an empty string
    when it is reset to the default. Empty values are not addresses.
- `provider` (string): the identity's provider, such as `github`,
  `google-oauth2`, `oauth2` or `samlp`.
- `connection` (string): the connection the identity signs in through, such
  as `github`, `gitlab` or an enterprise SAML connection. Generic OAuth2 and
  enterprise identities share a `provider` and differ only by `connection`.
- `identity_id` (string): the user's ID at that provider.
- `provider` and `connection` have the same meaning as in the identity linking
  API ([Identity Linking](../subjects/identity_linking.md)), and
  `identity_id` is that API's identity `user_id`.
- `changed_fields` (array of string): the profile fields that changed, such
  as `name` or `picture`. Values are not included; consumers read the
  current profile through the auth service.
- In `meeting_email_changed`, the address comes from the `meeting_email` key
  of the user's `user_metadata`, which the user can write. It is reported
  only while it matches one of the account's verified addresses, and reads
  as empty otherwise.
- `merged_user` (object): `sub` and `username` of the account merged into
  `user`. `user` (in the envelope, not `data`) is the surviving account.
  When an account is deleted because it was merged into another, the auth
  service publishes `user_merged` instead of `user_deleted`, except in these
  cases:
  - If the surviving account was itself merged away by then, `user` is the
    account it was merged into.
  - If no surviving account is left, because it was deleted first,
    `user_deleted` is published for the merged-away account.
  - If the surviving account has no LFID by then, no event is published for
    the merge: neither `user_merged` nor `user_deleted`.

## Consumer rules

1. **Ordering:** consumers process events per user in stream order and must
   not apply two events for the same user concurrently. A `user_merged`
   event counts as an event for both `user` and `merged_user`: do not start
   it while an earlier event for either is still being applied.
2. **Idempotency:** consumers dedupe on the `Nats-Msg-Id` header, and
   applying an event twice must leave the same state.
3. **Trusted emails:** consumers must treat every address in an email event
   as verified.
4. **Single primary:** a consumer of `primary_email_changed` promotes the new
   row and demotes the old row in one write. It inserts the new address as
   primary if it does not exist, and leaves exactly one primary if it finds
   zero or several.
5. **Removing an address:** the primary address and the meeting-invitation
   address cannot be removed. Removing one of them first moves the role away
   from it (for the meeting-invitation address, possibly a reset to the
   default), so `primary_email_changed` or `meeting_email_changed` comes
   before the address's `email_removed`. There is one exception, which only a
   change made directly in the identity provider can cause: when the primary
   address becomes unverified, or is replaced by an unverified one, no verified
   primary is left to announce. `email_removed` is then published for the old
   primary without a `primary_email_changed` before it, unless a linked email
   identity still verifies that address. A consumer keeps its current primary
   until a `primary_email_changed`, with an empty `old_email`, names the next
   verified one.

## Replaced subjects

| Subject | Replacement |
|---|---|
| `lfx.user-email.changed` | `email_added`, `email_removed`, `primary_email_changed` |
| `lfx.user_profile.updated` | `profile_updated` |
| `lfx.v1-sync-helper.user.deleted` | `user_deleted` |
