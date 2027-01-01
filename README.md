# TuxNet-Mail Self-Service Portal

Minimal, security-hardened Go web portal for managing mail accounts, passwords, prefixed aliases, two-factor authentication (2FA), domains, TLS policies, and encrypted database backups for PostgreSQL-backed mail servers (following the [Thomas Leister Debian Trixie mailserver architecture](https://thomas-leister.de/mailserver-debian-trixie/) adapted to PostgreSQL).

> **Screenshots:** See the [Screenshots overview](Screenshots/README.md) for previews of the sign-in flow, 2FA setup, self-service dashboard, and admin portal.

| Self-Service Dashboard | Admin Portal — Accounts |
| :---: | :---: |
| <a href="Screenshots/selfservice-screen-with-admin-portal.png"><img src="Screenshots/selfservice-screen-with-admin-portal.png" alt="Self-Service Dashboard" width="280"></a> | <a href="Screenshots/admin-portal-accounts.png"><img src="Screenshots/admin-portal-accounts.png" alt="Admin Portal — Accounts" width="280"></a> |

## Features

- **Email Login & Mandatory Two-Factor Authentication (TOTP 2FA)**:
  - Users sign in with their full email address (e.g. `alex.meier@example.net`) against `vmail.account`. Disabled accounts and (by default) `sendonly` accounts such as `system_client` are rejected.
  - Every account is required to complete RFC 6238 TOTP 2FA (6 digits, 30-second window, SHA-1, compatible with Aegis, Bitwarden, FreeOTP, Google Authenticator, Apple Passwords, etc.).
  - If an account does not have 2FA configured yet (`totp_secret = ''`), the user is automatically redirected to `/2fa/setup` after password login to scan a locally generated QR code (or enter the manual Base32 setup key) and confirm a valid 6-digit code before gaining portal access.
  - Sessions are cryptographically bound to both the account's password hash fingerprint and its stored TOTP secret fingerprint, with per-IP/account rate limiting, database-backed cluster-wide replay protection (`totp_last_step`, safe across multiple Kubernetes replicas), and optional AES-256-GCM encryption at rest (`TOTP_ENCRYPTION_KEY`).
- **Password Change & Mandatory Initial Password Change**: Users must enter their current password, a new password, and confirm the new password.
  - Newly created accounts (via `/admin/accounts` or initial admin bootstrap) are created with `must_change_password = TRUE` and are immediately redirected to `/password/change` after first sign-in (and 2FA setup/verification) before accessing any self-service or admin pages. Admins can also toggle this flag when editing an account.
  - Verifies `{SHA512-CRYPT}`, `{ARGON2ID}`, `{ARGON2I}`, `{BLF-CRYPT}`, and `{SSHA512}` hashes.
  - Writes Dovecot-compatible `{SHA512-CRYPT}` hashes by default (configurable to `ARGON2ID` or `BLF-CRYPT`).
  - Automatically invalidates all other active portal sessions when a password is changed.
- **Create Prefixed Aliases**:
  - Users choose the target domain from `vmail.domain`.
  - The user's personal prefix from `vmail.account.prefix` (e.g. `am-`, `cf-`, `lw-`) is displayed statically before the alias input field and strictly enforced server-side.
  - Inserts new enabled aliases into `vmail.aliases` matching:
    ```sql
    INSERT INTO "vmail"."aliases"
        (source_username, source_domain, destination_username, destination_domain, enabled)
    VALUES ($1, $2, $3, $4, true);
    ```
  - Prevents collisions against existing aliases and mailbox addresses (serialized with a transaction-scoped `pg_advisory_xact_lock` on the full alias address).
  - Enforces a configurable per-user self-service alias limit stored in `vmail.account.max_aliases` (default **20**, adjustable individually per account in the admin area; `MAX_USER_ALIASES` sets the default for new accounts / `NULL` rows), serialized atomically per account in the database transaction and reflected as a `<count> / <limit>` badge on the dashboard.
- **View & Manage Prefixed Aliases**:
  - Displays the signed-in user's aliases from `vmail.aliases` (address and active/inactive status), strictly filtered to aliases starting with the user's configured `vmail.account.prefix`, with real-time live filtering by alias address (with server-side `?q=` fallback).
  - Users can deactivate/reactivate (`enabled = false` / `true`) or delete their own prefixed aliases; unprefixed and other users' aliases cannot be modified or deleted.
- **Admin Section (`/admin`)**:
  - Strictly restricted to accounts with `admin = TRUE` in the accounts table (verified against PostgreSQL on every request; non-admin accounts receive HTTP `403 Forbidden` and do not see the navigation entry).
  - Full create, modify, and delete management for:
    - **Accounts** (`/admin/accounts`): username, domain, Dovecot-hashed password (optional reset on edit), quota, alias prefix, per-user self-service alias limit (`max_aliases`, default `20`), `enabled`, `sendonly`, and `admin` flags, 2FA status visibility, one-click **Reset 2FA** per user (immediately invalidating active sessions and requiring re-enrollment on next sign-in), real-time live filtering by email address or prefix, plus self-lockout and self-delete safeguards.
    - **Domains** (`/admin/domains`): create, rename, and delete domains, preventing modification or deletion of domains still referenced by accounts or aliases.
    - **Aliases** (`/admin/aliases`): create, edit, enable/disable, real-time live filtering (by source or destination address), and delete any alias (including unprefixed, fan-out, external-target, and catch-all aliases).
    - **TLS Policies** (`/admin/tlspolicies`, **optional**): automatically enabled only when the configured `tlspolicies` table exists in PostgreSQL (verified against `information_schema.tables`). When present, allows managing Postfix outbound TLS policies (`none`, `may`, `encrypt`, `dane`, `dane-only`, `fingerprint`, `verify`, `secure`) and optional policy parameters per recipient domain (e.g. `gmx.de` or `.example.org`); when absent, the tab is hidden and direct access returns HTTP `404 Not Found`.
    - **Backup & Restore** (`/admin/backup`): exports all managed tables (`domains`, `accounts` including password hashes and TOTP secrets, `aliases`, and optional `tlspolicies`) inside a consistent `REPEATABLE READ` transaction into a gzip-compressed, Argon2id + AES-256-GCM encrypted `.tmbak` file for download using an admin-supplied passphrase. Restoring requires uploading the `.tmbak` file with the exact same passphrase and atomically restores all tables and contents (including serial sequences) into the existing PostgreSQL database; the database itself is never created automatically and displays an error if missing.
- **Bilingual UI (German & English)**: Auto-detected from `Accept-Language` with a one-click `DE` / `EN` toggle.
- **Strict CSP & Hardened Assets**: Embedded HTML/CSS/JS assets (`//go:embed`), strict `Content-Security-Policy` (`script-src 'self'`, zero inline scripts or `eval`, zero scripts on authentication pages), CSRF tokens, signed `HttpOnly` cookies, and per-IP login rate limiting.
- **Cloud-Native OCI Container**: Multi-stage build producing a static `CGO_ENABLED=0` binary in a `scratch` image running as UID/GID `65532:65532` with `/healthz` and `/readyz` endpoints.
- **Automatic Schema Bootstrap**: On startup, if the configured schema or core tables (`domain`, `account`, `aliases`) do not yet exist in PostgreSQL, they are automatically created in dependency order. When the accounts table is created, an initial administrator account (and its mail domain) is atomically seeded from `INITIAL_ADMIN_EMAIL` (must be a valid email address) and `INITIAL_ADMIN_PASSWORD`. Creation of the optional `tlspolicies` table is controlled via `CREATE_TLSPOLICIES_TABLE` (default: `false`). When all expected tables already exist, no DDL is executed and existing accounts are untouched so least-privilege database roles continue to work without `CREATE` privileges.

---

## Database Schema Analysis (`vmail`)

Derived from `account.csv`, `aliases.cvs`, and `domain.cvs`:

| Table               | Columns                                                                                                                                   | Notes                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| ------------------- | ----------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `vmail.domain`      | `id`, `domain`                                                                                                                            | Managed mail domains (e.g. `example.com`, `example.net`).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| `vmail.account`     | `id`, `username`, `domain`, `password`, `quota`, `enabled`, `sendonly`, `prefix`, `max_aliases`, `admin`, `must_change_password`, `totp_secret`, `totp_last_step` | Credentials stored as Dovecot `{SHA512-CRYPT}$6$...` hashes; `prefix` stores per-user alias prefixes (`am-`, `cf-`, `lw-`, or `""` for `system_client`); `max_aliases` (`INTEGER NOT NULL DEFAULT 20`) stores each user's individual self-service alias limit; `admin` (`BOOLEAN DEFAULT FALSE`) grants access to `/admin`; `must_change_password` (`BOOLEAN NOT NULL DEFAULT FALSE`) forces the user to replace their initial/temporary password immediately after sign-in (`TRUE` automatically for newly created accounts); `totp_secret` (`VARCHAR(255) DEFAULT ''`) stores the user's TOTP secret (empty until 2FA setup is completed); `totp_last_step` (`BIGINT NOT NULL DEFAULT 0`) tracks the last consumed 30-second TOTP time step for cluster-wide replay protection. |
| `vmail.aliases`     | `id`, `source_username`, `source_domain`, `destination_username`, `destination_domain`, `enabled`                                         | Routes `source_username@source_domain` to `destination_username@destination_domain`.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| `vmail.tlspolicies` | `id`, `domain`, `policy`, `params`                                                                                                        | **Optional.** Postfix outbound TLS policies (`none`, `may`, `encrypt`, `dane`, `dane-only`, `fingerprint`, `verify`, `secure`) and optional parameters per recipient domain. If omitted, the admin TLS Policies tab is hidden automatically.                                                                                                                                                                                                                                                                                                                                   |

### Adding the `admin`, `must_change_password`, `totp_secret`, `totp_last_step`, and `max_aliases` Columns and `tlspolicies` Table to an Existing Database

```sql
ALTER TABLE vmail.account
    ADD COLUMN IF NOT EXISTS admin BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS must_change_password BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS totp_secret VARCHAR(255) NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS totp_last_step BIGINT NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS max_aliases INTEGER NOT NULL DEFAULT 20 CHECK (max_aliases >= 0);

CREATE TABLE IF NOT EXISTS vmail.tlspolicies (
    id     SERIAL PRIMARY KEY,
    domain VARCHAR(255) NOT NULL UNIQUE,
    policy VARCHAR(32)  NOT NULL CHECK (policy IN ('none', 'may', 'encrypt', 'dane', 'dane-only', 'fingerprint', 'verify', 'secure')),
    params VARCHAR(255)
);

-- Promote an administrator account:
UPDATE vmail.account
SET admin = TRUE
WHERE username = 'alex.meier' AND domain = 'example.net';
```

### Recommended Least-Privilege PostgreSQL Grants

Create a dedicated PostgreSQL role for this web application rather than reusing a superuser:

```sql
CREATE ROLE tuxnet_portal WITH LOGIN PASSWORD 'replace-with-strong-password';

GRANT USAGE ON SCHEMA vmail TO tuxnet_portal;
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE vmail.account TO tuxnet_portal;
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE vmail.domain TO tuxnet_portal;
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE vmail.aliases TO tuxnet_portal;
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE vmail.tlspolicies TO tuxnet_portal;
GRANT USAGE, SELECT ON SEQUENCE vmail.account_id_seq, vmail.domain_id_seq, vmail.aliases_id_seq, vmail.tlspolicies_id_seq TO tuxnet_portal;
```

---

## Configuration (Environment Variables)

| Variable                   | Default        | Description                                                                                                                                                                                                              |
| -------------------------- | -------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `LISTEN_ADDR`              | `:8080`        | HTTP listen address.                                                                                                                                                                                                     |
| `DATABASE_URL`             | *(empty)*      | Full PostgreSQL URI (overrides `DB_*` fields when set).                                                                                                                                                                  |
| `DB_HOST`                  | `localhost`    | PostgreSQL host (used when `DATABASE_URL` is unset).                                                                                                                                                                     |
| `DB_PORT`                  | `5432`         | PostgreSQL port.                                                                                                                                                                                                         |
| `DB_NAME`                  | `vmail`        | PostgreSQL database name.                                                                                                                                                                                                |
| `DB_USER`                  | `vmail`        | PostgreSQL username.                                                                                                                                                                                                     |
| `DB_PASSWORD`              | *(empty)*      | PostgreSQL password.                                                                                                                                                                                                     |
| `DB_SSLMODE`               | `prefer`       | PostgreSQL SSL mode (`disable`, `prefer`, `require`, `verify-ca`, `verify-full`).                                                                                                                                        |
| `DB_SCHEMA`                | `vmail`        | PostgreSQL schema name.                                                                                                                                                                                                  |
| `DB_TABLE_ACCOUNT`         | `account`      | Account table name in `DB_SCHEMA`.                                                                                                                                                                                       |
| `DB_TABLE_ALIASES`         | `aliases`      | Aliases table name in `DB_SCHEMA`.                                                                                                                                                                                       |
| `DB_TABLE_DOMAIN`          | `domain`       | Domain table name in `DB_SCHEMA`.                                                                                                                                                                                        |
| `DB_TABLE_TLSPOLICIES`     | `tlspolicies`  | Optional TLS policy table name in `DB_SCHEMA` (tab is shown only if the table exists).                                                                                                                                   |
| `CREATE_TLSPOLICIES_TABLE` | `false`        | Automatically create the optional `tlspolicies` table on startup if it does not exist (`true`/`false`). Core tables (`domain`, `account`, `aliases`) are created automatically if missing.                               |
| `INITIAL_ADMIN_EMAIL`      | *(empty)*      | Initial administrator email address (e.g. `admin@example.net`) created along with its domain when bootstrapping the accounts table. Required together with `INITIAL_ADMIN_PASSWORD` when initializing an empty database. |
| `INITIAL_ADMIN_PASSWORD`   | *(empty)*      | Password for the initial administrator account (hashed with `PASSWORD_SCHEME`, must satisfy `PASSWORD_MIN_LENGTH`). Required together with `INITIAL_ADMIN_EMAIL` when initializing an empty database.                    |
| `PASSWORD_SCHEME`          | `SHA512-CRYPT` | Dovecot hash scheme written on password change (`SHA512-CRYPT`, `ARGON2ID`, `BLF-CRYPT`).                                                                                                                                |
| `PASSWORD_ROUNDS`          | `5000`         | Rounds for `SHA512-CRYPT` (`1000`–`999999999`).                                                                                                                                                                          |
| `PASSWORD_MIN_LENGTH`      | `12`           | Minimum character length for new passwords (`8`–`128`).                                                                                                                                                                  |
| `SESSION_SECRET`           | *(ephemeral)*  | **Required in production.** Secret (>= 32 chars or >= 64 hex chars) for signing session/CSRF cookies. Generate with `openssl rand -hex 32`.                                                                              |
| `SESSION_TTL`              | `8h`           | Session lifetime (Go duration).                                                                                                                                                                                          |
| `COOKIE_SECURE`            | `true`         | Set `Secure` attribute on cookies. Set to `false` only for local plain-HTTP development.                                                                                                                                 |
| `TRUST_PROXY_HEADERS`      | `true`         | Trust `X-Forwarded-For` / `X-Real-IP` for login rate limiting and logging.                                                                                                                                               |
| `ALLOW_SENDONLY_LOGIN`     | `false`        | Deny login for accounts with `sendonly = true` unless explicitly enabled.                                                                                                                                                |
| `REQUIRE_ALIAS_PREFIX`     | `true`         | Require non-empty `account.prefix` before allowing alias creation.                                                                                                                                                       |
| `MAX_USER_ALIASES`         | `20`           | Default maximum number of self-service aliases per user (`1`–`10000`, used as default when creating accounts in `/admin/accounts` and as fallback when `max_aliases` is `NULL`).                                         |
| `TOTP_ISSUER`              | `TuxNet-Mail`  | Issuer label displayed in TOTP authenticator apps during 2FA setup.                                                                                                                                                      |
| `TOTP_ENCRYPTION_KEY`      | *(empty)*      | Optional secret (>= 32 chars or >= 64 hex chars) enabling AES-256-GCM encryption at rest (`enc:v1:...`) for `totp_secret` values in PostgreSQL.                                                                          |
| `LOGIN_RATE_LIMIT_MAX`     | `10`           | Max login / 2FA verification attempts per window.                                                                                                                                                                        |
| `LOGIN_RATE_LIMIT_WINDOW`  | `1m`           | Sliding window duration for login rate limiting.                                                                                                                                                                         |
| `LOG_FORMAT`               | `text`         | Log output format (`text` or `json`).                                                                                                                                                                                    |
| `LOG_LEVEL`                | `info`         | Log verbosity (`debug`, `info`, `warn`, `error`).                                                                                                                                                                        |

---

## Building and Running as an OCI Container

### Build the OCI image (Podman or Docker)

```bash
# Podman
podman build -t tuxnet-mail:latest .

# Docker
docker build -f Containerfile -t tuxnet-mail:latest .
```

### Run the unit test suite inside the container build

```bash
podman build --target test .
# or
docker build -f Containerfile --target test .
```

### Run locally against a development PostgreSQL instance

```bash
podman compose -f deploy/compose.yaml up --build
# or
docker compose -f deploy/compose.yaml up --build
```

Then open `http://localhost:8080` and sign in with e.g. `alex.meier@example.net` (admin) or `clara.fischer@example.net` (regular user), password: `DevPassword!2026`.

### Production OCI Run Example

```bash
podman run -d --name tuxnet-mail \
  --read-only \
  --cap-drop=ALL \
  --security-opt=no-new-privileges:true \
  -p 127.0.0.1:8080:8080 \
  -e DATABASE_URL="postgres://tuxnet_portal:SECRET@db.internal:5432/vmail?sslmode=verify-full" \
  -e SESSION_SECRET="$(openssl rand -hex 32)" \
  -e LOG_FORMAT=json \
  tuxnet-mail:latest
```

### Kubernetes Probes & Security Context

- **Liveness probe**: `GET /healthz` (HTTP 200)
- **Readiness probe**: `GET /readyz` (HTTP 200 when PostgreSQL responds to `PING`, HTTP 503 otherwise)
- Compatible with Kubernetes `restricted` Pod Security Standard (`runAsNonRoot: true`, `runAsUser: 65532`, `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]`).

---

## License

This project is licensed under the **GNU General Public License v3.0** (`GPL-3.0-or-later`). See [LICENSE](LICENSE) for the full license text.
