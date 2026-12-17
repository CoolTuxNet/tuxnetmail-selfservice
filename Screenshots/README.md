# Screenshots

Visual overview of the TuxNet-Mail Self-Service Portal and Administration interface (shown in dark mode; light mode is automatically supported via `prefers-color-scheme`).

---

## Sign-In Page

Sign-in screen for email address and password authentication, including the top bar language switcher (`DE`/`EN`), `About` dialog button, and application version in the footer.

![Sign-In Page](Loginscreen.png)

---

## Mandatory Two-Factor Authentication (2FA) Setup

Mandatory TOTP 2FA enrollment screen shown after first sign-in when 2FA is not yet configured, displaying a locally generated QR code, manual Base32 setup key, and 6-digit verification code input.

![Mandatory 2FA Setup](two-factor-after-first-login.png)

---

## Self-Service Dashboard

Main self-service view after signing in, allowing users to create prefixed email aliases (with domain selection and fixed personal prefix), change their mailbox password, and deactivate or delete their own aliases (including the `<count> / <limit>` badge). For administrators, the top navigation bar also exposes the `Admin` switch.

![Self-Service Dashboard](selfservice-screen-with-admin-portal.png)

---

## Admin Portal — Accounts

Administration view for managing mailbox accounts: includes the creation form (username, domain, initial password with mandatory change upon first login, quota, alias prefix, per-user alias limit, and account/role flags) and the alphabetically sorted accounts list with status/2FA badges and `Edit`, `Reset 2FA`, and `Delete` actions.

![Admin Portal — Accounts](admin-portal-accounts.png)

---

## Admin Portal — Edit Account

Account editing mode highlighting the selected account in the list below and allowing administrators to modify username, domain, optional password reset, quota, alias prefix, max aliases, role flags, and the `Require password change on next sign-in` setting.

![Admin Portal — Edit Account](admin-portal-accounts-change.png)

---

## Admin Portal — Delete Confirmation Pop-Up

Modal confirmation pop-up displayed before permanently deleting an entry (shown here for deleting a user account), clearly naming the target address with `Cancel` and `Delete permanently` actions.

![Admin Portal — Delete Confirmation Pop-Up](admin-portal-accounts-delete.png)

---

## Admin Portal — Domains

Domain management tab with a form to add new mail domains and an alphabetically sorted table of configured domains with `Edit` and `Delete` actions.

![Admin Portal — Domains](admin-portal-domains.png)

---

## Admin Portal — Aliases

Alias management tab for creating standard, external-forwarding, or catch-all aliases (blank source username), together with an alphabetically sorted table showing source address, destination, active status, and `Edit` / `Delete` actions.

![Admin Portal — Aliases](admin-portal-aliases.png)

---

## Admin Portal — TLS Policies

Optional outbound TLS policy management tab for configuring Postfix security levels (`none`, `may`, `encrypt`, `dane`, `dane-only`, `fingerprint`, `verify`, `secure`) and optional parameters per recipient domain.

![Admin Portal — TLS Policies](admin-portal-tls-policies.png)

---

## Admin Portal — Backup & Restore

Encrypted database backup and restore view with side-by-side panels to download a passphrase-encrypted AES-256-GCM `.tmbak` backup of all tables and to restore a backup into an existing PostgreSQL database after confirming replacement.

![Admin Portal — Backup & Restore](admin-portal-backup-and-restore.png)
