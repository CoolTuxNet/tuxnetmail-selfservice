# Screenshots

Visual overview of the TuxNet-Mail Self-Service Portal and Administration interface (shown in dark mode; light mode is automatically supported via `prefers-color-scheme`).

---

## Sign-In Page

Sign-in screen for email address and password authentication, including the top bar language switcher (`DE`/`EN`), `About` dialog button, and application version in the footer.

<img src="Loginscreen.png" alt="Sign-In Page" width="60%">

---

## Mandatory Two-Factor Authentication (2FA) Setup

Mandatory TOTP 2FA enrollment screen shown after first sign-in when 2FA is not yet configured, displaying a locally generated QR code, manual Base32 setup key, and 6-digit verification code input.

<img src="two-factor-after-first-login.png" alt="Mandatory 2FA Setup" width="60%">

---

## Self-Service Dashboard

Main self-service view after signing in, allowing users to create prefixed email aliases (with domain selection and fixed personal prefix), change their mailbox password, and deactivate or delete their own aliases (including the `<count> / <limit>` badge). For administrators, the top navigation bar also exposes the `Admin` switch.

<img src="selfservice-screen-with-admin-portal.png" alt="Self-Service Dashboard" width="60%">

---

## Admin Portal — Accounts

Administration view for managing mailbox accounts: includes the creation form (username, domain, initial password with mandatory change upon first login, quota, alias prefix, per-user alias limit, and account/role flags) and the alphabetically sorted accounts list with status/2FA badges and `Edit`, `Reset 2FA`, and `Delete` actions.

<img src="admin-portal-accounts.png" alt="Admin Portal — Accounts" width="60%">

---

## Admin Portal — Edit Account

Account editing mode highlighting the selected account in the list below and allowing administrators to modify username, domain, optional password reset, quota, alias prefix, max aliases, role flags, and the `Require password change on next sign-in` setting.

<img src="admin-portal-accounts-change.png" alt="Admin Portal — Edit Account" width="60%">

---

## Admin Portal — Delete Confirmation Pop-Up

Modal confirmation pop-up displayed before permanently deleting an entry (shown here for deleting a user account), clearly naming the target address with `Cancel` and `Delete permanently` actions.

<img src="admin-portal-accounts-delete.png" alt="Admin Portal — Delete Confirmation Pop-Up" width="60%">

---

## Admin Portal — Domains

Domain management tab with a form to add new mail domains and an alphabetically sorted table of configured domains with `Edit` and `Delete` actions.

<img src="admin-portal-domains.png" alt="Admin Portal — Domains" width="60%">

---

## Admin Portal — Aliases

Alias management tab for creating standard, external-forwarding, or catch-all aliases (blank source username), together with an alphabetically sorted table showing source address, destination, active status, and `Edit` / `Delete` actions.

<img src="admin-portal-aliases.png" alt="Admin Portal — Aliases" width="60%">

---

## Admin Portal — TLS Policies

Optional outbound TLS policy management tab for configuring Postfix security levels (`none`, `may`, `encrypt`, `dane`, `dane-only`, `fingerprint`, `verify`, `secure`) and optional parameters per recipient domain.

<img src="admin-portal-tls-policies.png" alt="Admin Portal — TLS Policies" width="60%">

---

## Admin Portal — Backup & Restore

Encrypted database backup and restore view with side-by-side panels to download a passphrase-encrypted AES-256-GCM `.tmbak` backup of all tables and to restore a backup into an existing PostgreSQL database after confirming replacement.

<img src="admin-portal-backup-and-restore.png" alt="Admin Portal — Backup & Restore" width="60%">
