# Impersonation

Allows a caller to exchange their own access token for one representing a different (target) user, using Auth0's Custom Token Exchange (CTE) grant.

---

## Token Exchange

Exchanges the caller's LFX V2 access token for an access token representing a target user.

**Subject:** `lfx.auth-service.impersonation.token_exchange`
**Pattern:** Request/Reply

### Request Payload

```json
{
  "subject_token": "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9...",
  "target_user": "user@example.com"
}
```

| Field | Type | Description |
|-------|------|-------------|
| `subject_token` | string | The caller's valid LFX V2 access token |
| `target_user` | string | Email or username of the user to impersonate |

### Reply

**Success Reply:**
```json
{
  "success": true,
  "data": {
    "access_token": "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9..."
  }
}
```

**Error Reply:**
```json
{
  "success": false,
  "error": "error message"
}
```

When Auth0 refuses the exchange, `error` is `<code>: token exchange denied`, where `<code>` is the OAuth error code Auth0 returned, for example:

```json
{
  "success": false,
  "error": "target_user_not_found: token exchange denied"
}
```

Callers can match on the `<code>` prefix. The codes the tenant's Custom Token Exchange Action uses include `target_user_not_found` (no user matches `target_user`), `target_user_lookup_failed` (the user lookup itself failed), `unauthorized_user` (the requester may not impersonate), `unauthorized_client`, `invalid_target`, and `invalid_request`. A code is passed on only if it is lowercase letters, digits and underscores (up to 64 characters). If Auth0's reply has no such code, the error is the generic `token exchange request failed: ...` message instead.

### Example using NATS CLI

```bash
nats request lfx.auth-service.impersonation.token_exchange \
  '{"subject_token":"<your-access-token>","target_user":"user@example.com"}'
```

### Important Notes

- Both `subject_token` and `target_user` are required. The request will fail with a validation error if either is missing or blank.
- The `subject_token` must be a valid, unexpired LFX V2 access token that carries the claim `"http://lfx.dev/claims/can_impersonate": true` (boolean). The auth service enforces this itself before using its client credentials: it verifies the token's RS256 signature against the tenant JWKS, its issuer, that its audience is the LFX V2 API audience (`AUTH0_LFX_V2_API_AUDIENCE`; Management API tokens are not accepted), and its `exp`/`nbf`, then checks the `can_impersonate` claim. Requests that fail any of these checks receive an error reply and no token exchange is attempted.
- This check is defence in depth: the tenant's Auth0 Custom Token Exchange Action must also independently verify the subject token and the `can_impersonate` claim, so that neither layer alone is load-bearing. Upstream callers should still only relay requests for users entitled to impersonate.
- Auth0's `error_description` is never returned or logged: it echoes the submitted target, which is a name or email. Only the validated error code is surfaced.
- `target_user` is passed directly to Auth0's token exchange endpoint. The service does not resolve it to an Auth0 user — that resolution is handled by Auth0 as part of the Custom Token Exchange.
- This feature is only available when the Auth0 provider is active. The Authelia and mock providers do not support impersonation.
- Internally, the service uses Auth0's `urn:ietf:params:oauth:grant-type:token-exchange` grant with a signed client-assertion JWT (RS256).
