# LFX v2 Auth Service

A NATS-based authentication and user management microservice for the LFX v2 platform. This service provides an abstraction layer between applications and identity providers (Auth0 and Authelia).

## Overview

The LFX v2 Auth Service provides authentication and profile access in the v2 Platform, serving as an abstraction layer between applications and identity providers (Auth0 and Authelia). This service enables user management, profile updates, email/social account linking, and user discovery while maintaining compatibility across different deployment environments.

The service operates as a NATS-based microservice, responding to request/reply patterns on specific subjects.

### Prerequisites
- Go 1.27.3+
- NATS server
- Auth0 configuration (optional, defaults to mock mode)
- Kubernetes cluster (for local Authelia development setup)

### Local Development Support

The auth-service supports **Authelia + NATS KV** integration for local development environments. This setup provides:

- **Authelia** as a local identity provider running in Kubernetes
- **NATS Key-Value store** for persistent user data storage
- **Automatic synchronization** between NATS KV and Authelia's ConfigMap/Secrets
- **DaemonSet restart capability** when user data changes require Authelia pod restarts

For detailed information about the Authelia integration architecture and sync mechanisms, see: [`internal/infrastructure/authelia`](internal/infrastructure/authelia)


### Installation

```bash
├── .github/                        # Github files
│   └── workflows/                  # Github Action workflow files
├── charts/                         # Helm charts for running the service in kubernetes
├── cmd/                            # Services (main packages)
│   └── server/                     # Auth service code
├── internal/                       # Internal service packages
│   ├── domain/                     # Domain logic layer (business logic)
│   │   ├── model/                  # Domain models and entities
│   │   └── port/                   # Repository and service interfaces
│   ├── service/                    # Service logic layer (use cases)
│   └── infrastructure/             # Infrastructure layer
├── pkg/                            # Shared packages
│   ├── constants/                  # Application constants
│   ├── converters/                 # Data conversion utilities
│   ├── errors/                     # Error handling utilities
│   ├── httpclient/                 # HTTP client utilities
│   └── log/                        # Logging utilities
└── README.md                       # This documentation
```

## Usage

### NATS Request/Reply Pattern

The LFX v2 Auth Service operates as a NATS-based microservice that responds to request/reply patterns on specific subjects. The service provides user management capabilities through NATS messaging.

### Available Operations

The service exposes NATS request/reply operations grouped by area. Each link
has the full reference (subjects, payloads, examples):

- **[Email Lookups](docs/subjects/email_lookups.md)** — look up a user by email
- **[Username Lookups](docs/subjects/username_lookups.md)** — look up a subject identifier by username
- **[User Metadata](docs/subjects/user_metadata.md)** — read and update user profile metadata
- **[User Emails](docs/subjects/user_emails.md)** — read emails and set the primary email
- **[Email Verification](docs/subjects/email_verification.md)** — passwordless OTP verification of alternate emails
- **[Identity Linking](docs/subjects/identity_linking.md)** — link, unlink, and list identities
- **[Password Management](docs/subjects/password_management.md)** — change password and send reset links
- **[Impersonation](docs/subjects/impersonation.md)** — exchange a token to act as another user
- **[Aliases](docs/subjects/alias.md)** — claim a system-managed alias email
- **[User Search](docs/subjects/user_search.md)** — search users by LFID, email, or name (impersonators only)
- **[User Account Lookup](docs/subjects/user_account.md)** — read an account, and search accounts by name (trusted internal services only)
- **[User Merge Notification](docs/subjects/user_merge.md)** — tell the service that one account is being merged into another (trusted internal services only)
- **[User Email Verified](docs/subjects/user_email_verified.md)** — event published when a user is first seen with a verified email
- **[Identity Events](docs/events/identity.md)** — durable user-change events published under `lfx-events.identity.>`
- **[Indexer Contract](docs/indexer-contract.md)** — data sent to the indexer service (currently none)

For how the service fits into the platform, see **[Architecture](docs/architecture.md)**. For end-to-end authentication flows, see **[Auth Flows](docs/auth-flows/README.md)**.

---

### Configuration

##### NATS Configuration

The NATS client can be configured using environment variables:

- `NATS_URL`: NATS server URL (default: `nats://localhost:4222`)
- `NATS_TIMEOUT`: Request timeout duration (default: `10s`)
- `NATS_MAX_RECONNECT`: Maximum reconnection attempts (default: `3`)
- `NATS_RECONNECT_WAIT`: Time between reconnection attempts (default: `2s`)

##### Database Configuration

The user replica and identity event outbox live in Postgres. The connection is
read from `DATABASE_URL`, or composed from the standard `PGHOST`, `PGPORT`,
`PGUSER`, `PGPASSWORD`, `PGDATABASE` and `PGSSLMODE` variables. The schema is
managed with embedded [golang-migrate](https://github.com/golang-migrate/migrate)
migrations in `internal/infrastructure/postgres/migrations`, and queries in
`internal/infrastructure/postgres/queries` are compiled with
[sqlc](https://sqlc.dev) (`make sqlc`).

The Helm chart's `database.mode` selects where the connection comes from:
`external` (the default; an existing Secret, as in all deployed environments),
`database` (a CloudNativePG `Database` on the `lfx-platform` local cluster), or
`cluster+database` (also renders the Cluster). Until
`database.external.secretName` is set, the default runs the service without a
database, so set `database.mode=database` to use the replica on a local cluster.
For local development without Kubernetes, `make db-local` starts a throwaway
Postgres.

In `external` mode the chart sets `PGSSLMODE` from `database.external.sslMode`,
which defaults to `require`: the connection is encrypted, but the server is not
verified. To verify it, set `database.external.caBundle.existingConfigMap` to a
ConfigMap with the database's root certificates and `sslMode` to `verify-full`.

> [!IMPORTANT]
> Do not configure the database in an environment until its v1-to-Auth0
> `user_metadata` backfill, including `user_metadata.meeting_email`, has
> completed. The replica records whatever Auth0 holds as its baseline, so a
> metadata migration that runs afterwards is published as a flood of change
> events.

When a database is configured it is required: the service fails to start if it
cannot connect or migrate, and `/readyz` fails until the replica has started and
while the database does not answer. `/readyz` also fails while the service is not
connected to NATS. With the Auth0 user repository, a configured
database also starts the Auth0 events consumer, which keeps the replica current;
CDP provisioning is added only when `PROVISIONING_CONSUMER_ENABLED` is `true`.

##### Auth0 Configuration

The Auth0 integration can be configured using environment variables:

- `USER_REPOSITORY_TYPE`: Set to `"auth0"` to use Auth0 integration, or `"mock"` for local development
  - **If not set, defaults to `"mock"`**
  - The mock backend cannot verify tokens, so it refuses requests that change a user's account (for example updating user metadata, setting the primary email, adding an alias, password changes, and identity linking)
- `AUTH0_TENANT`: Auth0 tenant name (e.g., `"linuxfoundation"`, `"linuxfoundation-staging"`, `"linuxfoundation-dev"`)
  - **Required when using Auth0 repository type**
- `AUTH0_DOMAIN`: Auth0 domain for Management API calls (e.g., `"sso.linuxfoundation.org"`)
  - **If not set, defaults to `${AUTH0_TENANT}.auth0.com`**
- `AUTH0_M2M_CLIENT_ID`: Auth0 Machine-to-Machine application client ID
  - **Required when using Auth0 repository type**
- `AUTH0_M2M_PRIVATE_BASE64_KEY`: Private key for Auth0 M2M authentication (base64-encoded or raw PEM)
  - **Required when using Auth0 repository type**
- `AUTH0_AUDIENCE`: Auth0 API audience/identifier for the Management API
  - **Required when using Auth0 repository type**
- `AUTH0_LFX_PROFILE_CLIENT_ID`: Auth0 LFX Profile client ID (Regular Web Application) for passwordless flows
  - **Required when using passwordless email linking flow**
- `AUTH0_LFX_PROFILE_CLIENT_SECRET`: Auth0 LFX Profile client secret (Regular Web Application) for passwordless flows
  - **Required when using passwordless email linking flow**

## Releases

### Creating a Release

To create a new release of the auth service:

1. **Update the chart version** in `charts/lfx-v2-auth-service/Chart.yaml` prior to any project releases, or if any
   change is made to the chart manifests or configuration:
   ```yaml
   version: 0.2.0  # Increment this version
   appVersion: "latest"  # Keep this as "latest"
   ```

2. **After the pull request is merged**, create a GitHub release and choose the
   option for GitHub to also tag the repository. The tag must follow the format
   `v{version}` (e.g., `v0.2.0`). This tag does _not_ have to match the chart
   version: it is the version for the project release, which will dynamically
   update the `appVersion` in the released chart.

3. **The GitHub Actions workflow will automatically**:
   - Build and publish the container images (auth-service)
   - Sign the container images with Cosign (keyless, by digest)
   - Package and publish the Helm chart to GitHub Pages
   - Publish the chart to GitHub Container Registry (GHCR)
   - Sign the chart with Cosign
   - Generate SLSA provenance
   - Dispatch `create-version-bump-pr.yml` on `lfx-v2-argocd` so staging and
     prod image tags and chart pins are opened as a pull request

### Important Notes

- The `appVersion` in `Chart.yaml` should always remain `"latest"` in the committed code.
- During the release process, the `ko-build-tag.yaml` workflow automatically overrides the `appVersion` with the actual tag version (e.g., `v0.2.0` becomes `0.2.0`).
- Only update the chart `version` field when making releases - this represents the Helm chart version.
- The container image tags are automatically managed by the consolidated CI/CD pipeline using the git tag.
- Both container images (auth-service) and the Helm chart are published together in a single workflow.
- Pull request builds (`ko-build-branch.yaml`) only verify the container build;
  the workflow does not publish images or hold package write permission.

### Backfilling the User Replica

`cmd/user-replica-backfill` copies every Auth0 user into the user replica. It
applies each user through the same code the events consumer uses, so a user the
event stream has already replicated is only brought up to date, and an older
record never overwrites a newer one. Run it once after the replica is deployed.

```bash
# Count the users only; nothing is written (the default).
go run ./cmd/user-replica-backfill

# Write to the database named by DATABASE_URL or the PG* variables.
go run ./cmd/user-replica-backfill --dry-run=false --live
```

It reads the same `AUTH0_*` settings as the service and needs the Management API
`read:users` scope. By default a user the replica has not seen publishes no
identity events (`--silent=false` publishes them). `--limit N` stops after N
users and `--query` narrows the Auth0 user search. The exit code is non-zero if
any user could not be applied; the run can be repeated safely.

### Verifying Release Images

Release images are signed keylessly by the `ko-build-tag.yaml` workflow. Verify a
release by pinning the signer to that workflow on a `v*` tag, not just checking that
a signature exists:

```bash
repo='linuxfoundation/lfx-v2-auth-service'
wf="ko-build-tag\\.yaml@refs/tags/v"
id="^https://github\\.com/${repo}/\\.github/workflows/${wf}"
for image in server cdp-merge-repair; do
  cosign verify "ghcr.io/${repo}/${image}:v0.2.0" \
    --certificate-identity-regexp "${id}" \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com
done
```

## Development

To contribute to this repository:

1. Fork the repository
2. Commit your changes to a feature branch in your fork. Ensure your commits
   are signed with the [Developer Certificate of Origin
   (DCO)](https://developercertificate.org/).
   You can use the `git commit -s` command to sign your commits.
3. Ensure the chart version in `charts/lfx-v2-auth-service/Chart.yaml` has been
   updated following semantic version conventions if you are making changes to the chart.
4. Submit your pull request

## License

Copyright The Linux Foundation and each contributor to LFX.

This project’s source code is licensed under the MIT License. A copy of the
license is available in `LICENSE`.

This project’s documentation is licensed under the Creative Commons Attribution
4.0 International License \(CC-BY-4.0\). A copy of the license is available in
`LICENSE-docs`.