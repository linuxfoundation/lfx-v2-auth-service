# User Account Lookup

Two subjects let a trusted internal service look up Linux Foundation accounts: one reads an account by its user ID or
LFID username, the other finds accounts by name or by email address.

**Access:** these subjects verify no token. Every client of the NATS bus can call them, and the bus carries no caller
identity, so the service answers whoever asks. They are for **trusted internal services only**: the calling service
authorizes the person on whose behalf it asks, and is the one that can record who looked up whom.

**Not for self-service features:** these subjects MUST NOT be used to build a user type-ahead or a user search for
self-service workflows (the project and company lenses), such as committee or group management, project or company
access control, or any user-facing "add" or "invite a user" flow.

Both subjects reply with fixed error strings. No text from the identity provider and no value from the request is ever
part of a reply, so a caller can compare the `error` field with the strings listed here. Go callers on this module's
Go version or newer can import the subject names from `pkg/constants` and the request types, reply types and error
strings from `pkg/api`.

---

## Account Read

Returns one account's LFID username, display name, organization, job title, country, emails, linked logins and
administrator block, and whether sign-in to it is blocked after failed sign-in attempts.

**Subject:** `lfx.auth-service.user_account.read`
**Pattern:** Request/Reply

### Read Request

Exactly one of the two fields:

```json
{ "user_id": "auth0|jdoe" }
```

```json
{ "username": "jdoe" }
```

| Field | Type | Description |
| --- | --- | --- |
| `user_id` | string | The account's ID at the identity provider. After trimming: 1 to 255 bytes, no white space, no control character, not `.` or `..`, and not starting with `by-` |
| `username` | string | The LFID username, matched exactly and case-sensitively. After trimming: 1 to 128 characters, no control character. Usernames issued long ago hold almost any other character, spaces included, and all of them can be read |

Any other field is ignored. A field whose key is present counts as set, even with an empty or null value. The fields
are typed: a value is never read as a token, so a username or a user ID with two dots in it (`first.middle.last`) is
read as what it is.

### Read Reply

**Success Reply:**

```json
{
  "success": true,
  "data": {
    "username": "jdoe",
    "name": "Jo Doe",
    "organization": "Example Corp",
    "job_title": "Engineer",
    "country": "Spain",
    "blocked": false,
    "sign_in_blocked": false,
    "emails": [
      { "email": "jdoe@example.test", "primary": true, "verified": true },
      { "email": "j.doe@example.test", "primary": false, "verified": false }
    ],
    "logins": [
      { "provider": "github", "handle": "jdoe-gh" },
      { "provider": "google-oauth2" }
    ]
  }
}
```

| Field | Description |
| --- | --- |
| `username` | The LFID username: the ID of the identity on the `Username-Password-Authentication` connection. When the record has no such identity, the record's own username, unless the record's primary login is one of its other identities (the record's username is then that login's, not an LFID). Omitted when empty |
| `name` | The display name from the account's profile: the value [`user_metadata.read`](user_metadata.md) returns as `name`. A login's own display name is never returned. Omitted when empty |
| `organization` | The organization from the account's profile: the value [`user_metadata.read`](user_metadata.md) returns as `organization`, without surrounding white space. Omitted when empty |
| `job_title` | The job title from the account's profile: the value [`user_metadata.read`](user_metadata.md) returns as `job_title`, without surrounding white space. Omitted when empty |
| `country` | The country from the account's profile: the value [`user_metadata.read`](user_metadata.md) returns as `country`, without surrounding white space. It is in the form the profile holds: the service maps it to no code and no standard name. Omitted when empty |
| `blocked` | `true` when an administrator has blocked the account at the identity provider. It says nothing about a block after failed sign-ins, which is `sign_in_blocked`. Omitted with Authelia and the mock, which have no such state |
| `sign_in_blocked` | `true` when the identity provider holds at least one brute-force protection block for the account: sign-in is blocked after failed sign-in attempts. `false` when it holds none. Such a block is for a login identifier of the account and usually for one IP address, so the person may still be able to sign in from another address. The field does not tell that case from a block of sign-in from every address, which a provider set to lock accounts makes: read `true` as "sign-in is blocked from at least one address". It is not an administrator's block, which is `blocked`. **Omitted when not known:** with Authelia and the mock, which have no such state, and when the identity provider could not be asked (see [Read Notes](#read-notes)). A missing field never means `false` |
| `emails` | The addresses [`user_emails.read`](user_emails.md) returns: first the primary email, with `primary: true`, then each identity on the `email` connection. Never `null` |
| `emails[].verified` | Whether the account holds the address as verified. An address that is both the primary email and a linked email is listed once, as the primary, and is verified when either says so. Authelia and the mock keep no verified flag for the primary email |
| `logins` | One entry for each linked login that is neither a linked email nor the LFID login, in the identity provider's order. Never `null` |
| `logins[].provider` | The login provider, such as `github` or `google-oauth2`. For a login on a generic OAuth2 connection, the connection's name, such as `gitlab` |
| `logins[].handle` | The login name at the provider, returned for `github` only: the value recorded when the login was linked or last used. A handle for another provider would be an additive change |

A social login's own profile email is not an email of the account and is not listed. The reply holds no user ID, no
identity ID and no connection name, and nothing of a block of sign-in but that there is one: no IP address, no login
identifier and no count.

`organization`, `job_title` and `country` are what the person entered in their profile. Nothing verifies them, and
each can be empty or out of date. A value that is only white space counts as empty. Beside these three and `name`,
this subject returns no profile field: no address, city, state or province, postal code, phone number, organization
domain, given or family name, picture, time zone, T-shirt size, biography or skills, whatever the record holds.

**Error Replies** (the complete list):

| Reply | When |
| --- | --- |
| `{"success":false,"error":"invalid request"}` | The body is not JSON or not valid UTF-8, neither or both fields are set, or a value breaks its rule. The identity provider is not called |
| `{"success":false,"error":"user not found"}` | No account has that username, or the identity provider has no record with that ID |
| `{"success":false,"error":"user account read is unavailable"}` | Everything else: no token within 2 seconds (see [Bounds](#bounds)), or the identity provider failed, throttled or timed out |

`user not found` is decided before any other failure, so a failure of the identity provider is never reported as a
missing account. A failure to read the blocks of sign-in is no error: the reply is the account, without
`sign_in_blocked`.

### Read Example

```bash
nats request lfx.auth-service.user_account.read '{"username":"jdoe"}'
nats request lfx.auth-service.user_account.read '{"user_id":"auth0|jdoe"}'
```

### Read Notes

- The reply is the account's current record. A username is first resolved by search, which only finds the account;
  the record is then read by ID, so a block set a moment ago shows. If that record no longer holds the username,
  the reply is `user not found`.
- The identity provider's search is eventually consistent: an account created or linked moments ago can be
  `user not found` by `username`. By `user_id` it cannot.
- `sign_in_blocked` comes from one more request to the identity provider, made once the record is read: with Auth0,
  the blocks of the user ID that brute-force protection enforces at that moment (`GET /api/v2/user-blocks/{id}` with
  `consider_brute_force_enablement=true`, under the `read:users` scope the record is read with). Only whether there
  is a block is read from the answer. If that request fails, is throttled, or has no answer when the request's
  deadline passes, the reply is still the account, without `sign_in_blocked`: it never fails the read.
- The service logs one record per request: which field was used, the outcome, and the number of identities on the
  record. A blocks request that failed adds one warning with the kind of failure (a status code, a time-out) and
  nothing of the account or of a block. The reply, emails, handles and profile values are not logged, nor is anything
  of a block, and the requests to the identity provider record no span, since their URL holds the identifier. With
  Auth0, a username or a user ID appears only redacted, at debug level and in the HTTP client's record of a request
  that got no answer. The mock backend, which is for local use with synthetic accounts, holds the identifier it is
  asked for in its own log lines.
- A read makes at most three requests to the identity provider, with the service's own credentials: a search for the
  username, sent as a quoted exact value so that no character of it is read as query syntax, a read of the record by
  ID, and a read of its blocks of sign-in. A read by `user_id` makes the last two. Each is sent once: this subject
  does not retry a failed or throttled request, and does not follow a redirect, which it takes for a failure. The
  organization, the job title and the country come from the record and add no request.

---

## Account Search

Finds accounts by name, part of a name, the start of an LFID username, or an email address, and returns their
usernames and names. It is a search for back-office use, not a proof that an address belongs to an account:
[`email_to_sub`](email_lookups.md) is the lookup that requires a verified address.

This is not [`lfx.auth-service.user.search`](user_search.md), which serves impersonators, verifies their token and
returns emails. That subject is unchanged.

**Subject:** `lfx.auth-service.user_account.search`
**Pattern:** Request/Reply

### Search Request

```json
{
  "query": "jo doe",
  "limit": 10
}
```

| Field | Type | Description |
| --- | --- | --- |
| `query` | string | Free text: a name, part of a name, the start of a username, or an email address. After trimming: 1 to 200 characters |
| `limit` | integer | Optional. Maximum results; defaults to 10, capped at 20 |

### Search Reply

**Success Reply:**

```json
{
  "success": true,
  "users": [
    { "username": "jdoe", "name": "Jo Doe" }
  ]
}
```

`users` is an empty array when nothing matches, never `null`. `name` is omitted when the account has none, and when
it holds `@`: an account with no name can carry its email address there. The reply holds no user ID and no email
address, no total count of matches, and no page or cursor.

**Error Replies** (the complete list):

| Reply | When |
| --- | --- |
| `{"success":false,"error":"invalid request"}` | The body is not JSON or not valid UTF-8, or `query` is empty, too long, or has no term the search accepts (see [Matching](#matching)). The identity provider is not called |
| `{"success":false,"error":"user account search is unavailable"}` | Everything else: no token within 2 seconds (see [Bounds](#bounds)), the identity provider failed, throttled or timed out, or the active provider is not Auth0 |

### Search Example

```bash
nats request lfx.auth-service.user_account.search '{"query":"jo doe"}'
```

### Matching

- The query is lowercased and split into words. A word that holds `@` is an **email term** and is kept whole. Any
  other word is split into **name terms** on any character outside letters, digits and `. - '`, which is what a name
  or an LFID holds. Terms shorter than 3 characters are ignored and at least one longer term is required; at most 4
  such terms and 10 words are accepted. These are the term rules of [`user.search`](user_search.md) with a narrower
  set of characters for names: `+` and `_` separate name terms here.
- Each name term is a **prefix** match on the record's `name`, `given_name`, `family_name` or `username`, and all
  terms must match (AND). How a term matches inside `name`, for example whether it matches the second word of a full
  name, is the identity provider's behavior and has not been verified.
- An email term is matched against the account's primary email by prefix and, when it is a complete address, against
  the profile email of any linked identity exactly: a linked passwordless email or a social login such as GitHub or
  Google. A partial address never matches a linked identity. A name term is never matched against an email address.
- Email matches are not limited to verified addresses or to passwordless identities: an unverified address and a
  social login's profile email are valid matches for this search.
- The match on the email of a linked identity is case-sensitive, so a complete address is searched in the casings a
  provider commonly stores (lowercase, uppercase, capitalized) together; one stored in another casing is not found.
  The match on the primary email is case-insensitive.
- A hit on a complete address confirms that an LFID account holds that address. That is acceptable for the trusted
  callers this subject is for.
- A prefix on the primary email lets a caller list accounts by part of an address, up to `limit`.
- The service asks the identity provider for no email field and returns none.
- For a query of a single name term the service also looks up the exact username, against both the record's `username`
  and the ID of its database identity, and merges it in. An LFID that is held only in a linked database identity is
  found by typing it in full. If either request fails, the reply is `user account search is unavailable`, never a
  shorter list.
- Only accounts with an LFID (a `Username-Password-Authentication` identity) are returned, and `username` is that
  identity's ID.
- Results are ordered exact username, username prefix, then the rest, each by username. The identity provider returns
  an unranked page, so when more accounts match than `limit` the reply holds some of them, not the best ones.
- `name` here is the name on the account's sign-in record (the record's `name`, else its given and family name), as
  `user.search` returns it. The `name` of the account read is the profile's. Nothing verifies that the two agree.

### Search Notes

- The search runs with the service's own credentials and needs no impersonation flow: it is available whenever the
  Auth0 provider is active. With Authelia and the mock it replies `user account search is unavailable`.
- The service never logs the query, which can hold names and email addresses. Its log record holds the number of terms
  and the number of results, and no caller, because it knows none. The requests to the identity provider are kept out
  of traces, since a span would record the request URL, which holds the terms.
- The identity provider's search is eventually consistent, and times out after about 2 seconds.

---

## Bounds

Nothing but this service limits how often these two subjects reach the identity provider, and searches share its
Management API budget with sign-in and profile flows. Callers are not asked to limit volume.

- **One request at a time.** Like every subject of this service, each of the two is handled one message at a time per
  process.
- **Rate.** The two subjects share one token bucket per process: 1 request a second sustained, with a burst of 5. A
  request takes one token, however many calls it then makes, before any call to the identity provider. With none
  there it waits for one, up to 2 seconds; if none can arrive within 2 seconds it replies the subject's `unavailable`
  string at once. An `invalid request` takes no token.
- **Deadline.** A handler replies within 10 seconds of starting a request, the wait for a token included, and the wait
  for the service's own access token when it has to be renewed. The requests that wait for that token share one fetch
  of it. A fetch that outlives them is not cancelled: it ends by the token manager's own bound, and its token serves
  the next request. Every call of a request runs inside that one deadline: the read of the blocks of sign-in has what
  the read of the record left, and when that runs out the account is returned without `sign_in_blocked`. The time a
  message waits behind another in the service's subscription is outside that bound: a caller can time out first, and a
  request whose caller gave up can still run. A caller's request timeout must be longer than 10 seconds (the LFX MCP
  server uses 12).

A request costs at most three Management API calls, since neither subject retries one:

| Request | Calls | Which |
| --- | --- | --- |
| A read by `username` | 3 | A search, a read of the record, a read of its blocks of sign-in |
| A read by `user_id` | 2 | A read of the record, a read of its blocks of sign-in |
| A search of one name term | 2 | A prefix query, an exact lookup |
| Any other search | 1 | A query |

The bucket is per process because the replicas share no state: with the chart's default of three replicas the two
subjects add at most 3 requests a second (3 replicas × 1 a second) and 15 in a burst (3 replicas × 5). At three calls
a request that is at most 9 Management API calls a second (3 × 3), and at most 45 for a burst (15 × 3). The total
moves with the replica count.

These are caps, reached only while the two subjects are called without pause. They are to be read against the
sustained and burst limits Auth0 publishes for the Management API, which differ by plan and by kind of tenant: the caps
do not rest on a limit measured on the tenant in use. Where Auth0 throttles a call all the same, its request replies
the subject's `unavailable` string, or returns the account without `sign_in_blocked` when the call was the read of the
blocks of sign-in.

The numbers are constants in `internal/service/user_account.go`. They are deliberately not a chart value or an
environment variable: changing them changes what these subjects promise, so it goes through review.

The bound covers these two subjects only: the other subjects of this service, [`email_to_sub`](email_lookups.md) among
them, are not rate-limited by it.

The LFX MCP server, the first consumer, makes one lookup per tool call and does not retry a failed one.

---

## Related Subjects

- **User Metadata**: [`user_metadata.md`](user_metadata.md)
- **User Emails**: [`user_emails.md`](user_emails.md)
- **Email Lookup**: [`email_lookups.md`](email_lookups.md)
- **Identity Linking**: [`identity_linking.md`](identity_linking.md)
- **User Search**: [`user_search.md`](user_search.md)
