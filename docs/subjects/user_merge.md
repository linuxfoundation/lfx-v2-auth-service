# User Merge Notification

This document describes the NATS subject a merge processor uses to tell the
auth service that one account is being merged into another.

---

## Merge Notification

**Subject:** `lfx.auth-service.user_merge.notify`
**Pattern:** Request/Reply

The calling service is trusted: no token is verified.

### Request Payload

```json
{
  "op": "fyi",
  "from_user_id": "auth0|123456789",
  "to_user_id": "auth0|987654321"
}
```

- `op` (string, required): the mode. Only `fyi` is supported. In this mode
  the caller performs the merge itself and the service only records it.
- `from_user_id` (string, required): the `sub` of the account that is merged
  away.
- `to_user_id` (string, required): the `sub` of the surviving account. It
  must differ from `from_user_id`.

**Warning:** both values are opaque Auth0 `sub` identifiers for Auth0 REST
operations only. They are not LFIDs and must never be parsed, stripped of
their `auth0|` prefix, or shown as usernames.

### Reply

```json
{ "success": true }
```

or, on failure:

```json
{ "success": false, "error": "user not found" }
```

Errors are an invalid request (including a `from_user_id` or `to_user_id` that
is not a base account with an LFID), a `from_user_id` that the user replica
does not hold, and `user merge notification is unavailable` when the service
has no user replica or the notification could not be recorded within 5 seconds.
The surviving account must also exist in the replica.

A caller's request timeout must be longer than 5 seconds to receive that reply.
Notifications on a pod are handled one at a time, so one can also wait behind
those sent before it.

### Effect

The service marks the merged-away account in the user replica. When the
identity provider later reports that account's deletion, the service publishes
`user_merged` (see [Identity Events](../events/identity.md)) instead of
`user_deleted`.

If the surviving account has itself been merged away by then, the event names
the account it was merged into. If no surviving account is left, because it was
deleted first, the service publishes `user_deleted` for the merged-away account.

If the surviving account has no LFID by then, the service publishes no event for
the merge: neither `user_merged` nor `user_deleted`.
