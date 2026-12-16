package db

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// BackupFormatVersion is the current logical JSON schema version for backups.
const BackupFormatVersion = 1

// BackupSnapshot holds a complete, point-in-time export of all managed tables
// (including password hashes and TOTP secrets).
type BackupSnapshot struct {
	FormatVersion  int         `json:"format_version"`
	CreatedAt      time.Time   `json:"created_at"`
	AppVersion     string      `json:"app_version,omitempty"`
	Schema         string      `json:"schema"`
	Domains        []Domain    `json:"domains"`
	Accounts       []Account   `json:"accounts"`
	Aliases        []Alias     `json:"aliases"`
	HasTLSPolicies bool        `json:"has_tls_policies"`
	TLSPolicies    []TLSPolicy `json:"tls_policies,omitempty"`
}

func isDatabaseNotFoundErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, ErrDatabaseNotFound) {
		return true
	}
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "3D000"
}

// ValidateBackupSnapshot checks structural integrity, field constraints, and
// foreign-key relationships of a BackupSnapshot before encrypting or restoring.
func ValidateBackupSnapshot(snap *BackupSnapshot) error {
	if snap == nil {
		return fmt.Errorf("%w: snapshot is nil", ErrInvalidBackupData)
	}
	if snap.FormatVersion != BackupFormatVersion {
		return fmt.Errorf("%w: unsupported format version %d", ErrInvalidBackupData, snap.FormatVersion)
	}

	domainSet := make(map[string]struct{}, len(snap.Domains))
	domainIDs := make(map[int64]struct{}, len(snap.Domains))
	for i, d := range snap.Domains {
		if d.ID < 0 {
			return fmt.Errorf("%w: domain[%d] has negative id", ErrInvalidBackupData, i)
		}
		if d.ID > 0 {
			if _, dup := domainIDs[d.ID]; dup {
				return fmt.Errorf("%w: duplicate domain id %d", ErrInvalidBackupData, d.ID)
			}
			domainIDs[d.ID] = struct{}{}
		}
		cleanDom, err := ValidateDomain(d.Domain)
		if err != nil {
			return fmt.Errorf("%w: domain[%d] %q: %v", ErrInvalidBackupData, i, d.Domain, err)
		}
		if _, dup := domainSet[cleanDom]; dup {
			return fmt.Errorf("%w: duplicate domain %q", ErrInvalidBackupData, cleanDom)
		}
		domainSet[cleanDom] = struct{}{}
	}

	accountKeys := make(map[string]struct{}, len(snap.Accounts))
	accountIDs := make(map[int64]struct{}, len(snap.Accounts))
	for i, acc := range snap.Accounts {
		if acc.ID < 0 {
			return fmt.Errorf("%w: account[%d] has negative id", ErrInvalidBackupData, i)
		}
		if acc.ID > 0 {
			if _, dup := accountIDs[acc.ID]; dup {
				return fmt.Errorf("%w: duplicate account id %d", ErrInvalidBackupData, acc.ID)
			}
			accountIDs[acc.ID] = struct{}{}
		}
		cleanUser, err := ValidateUsername(acc.Username)
		if err != nil {
			return fmt.Errorf("%w: account[%d] username %q: %v", ErrInvalidBackupData, i, acc.Username, err)
		}
		cleanDom, err := ValidateDomain(acc.Domain)
		if err != nil {
			return fmt.Errorf("%w: account[%d] domain %q: %v", ErrInvalidBackupData, i, acc.Domain, err)
		}
		if _, ok := domainSet[cleanDom]; !ok {
			return fmt.Errorf("%w: account[%d] references missing domain %q", ErrInvalidBackupData, i, cleanDom)
		}
		if strings.TrimSpace(acc.Password) == "" {
			return fmt.Errorf("%w: account[%d] %s@%s has empty password hash", ErrInvalidBackupData, i, cleanUser, cleanDom)
		}
		if err := ValidateQuota(acc.Quota); err != nil {
			return fmt.Errorf("%w: account[%d] quota: %v", ErrInvalidBackupData, i, err)
		}
		if _, err := ValidatePrefix(acc.Prefix); err != nil {
			return fmt.Errorf("%w: account[%d] prefix: %v", ErrInvalidBackupData, i, err)
		}
		if err := ValidateMaxAliases(acc.MaxAliases); err != nil {
			return fmt.Errorf("%w: account[%d] max_aliases: %v", ErrInvalidBackupData, i, err)
		}
		if acc.TOTPLastStep < 0 {
			return fmt.Errorf("%w: account[%d] totp_last_step must be non-negative", ErrInvalidBackupData, i)
		}
		key := cleanUser + "@" + cleanDom
		if _, dup := accountKeys[key]; dup {
			return fmt.Errorf("%w: duplicate account %q", ErrInvalidBackupData, key)
		}
		accountKeys[key] = struct{}{}
	}

	aliasKeys := make(map[string]struct{}, len(snap.Aliases))
	aliasIDs := make(map[int64]struct{}, len(snap.Aliases))
	for i, al := range snap.Aliases {
		if al.ID < 0 {
			return fmt.Errorf("%w: alias[%d] has negative id", ErrInvalidBackupData, i)
		}
		if al.ID > 0 {
			if _, dup := aliasIDs[al.ID]; dup {
				return fmt.Errorf("%w: duplicate alias id %d", ErrInvalidBackupData, al.ID)
			}
			aliasIDs[al.ID] = struct{}{}
		}
		var cleanSrcUser string
		if strings.TrimSpace(al.SourceUsername) != "" {
			var err error
			cleanSrcUser, err = ValidateUsername(al.SourceUsername)
			if err != nil {
				return fmt.Errorf("%w: alias[%d] source_username %q: %v", ErrInvalidBackupData, i, al.SourceUsername, err)
			}
		}
		cleanSrcDom, err := ValidateDomain(al.SourceDomain)
		if err != nil {
			return fmt.Errorf("%w: alias[%d] source_domain %q: %v", ErrInvalidBackupData, i, al.SourceDomain, err)
		}
		if _, ok := domainSet[cleanSrcDom]; !ok {
			return fmt.Errorf("%w: alias[%d] references missing source domain %q", ErrInvalidBackupData, i, cleanSrcDom)
		}
		cleanDestUser, err := ValidateDestinationUsername(al.DestinationUsername)
		if err != nil {
			return fmt.Errorf("%w: alias[%d] destination_username %q: %v", ErrInvalidBackupData, i, al.DestinationUsername, err)
		}
		cleanDestDom, err := ValidateDomain(al.DestinationDomain)
		if err != nil {
			return fmt.Errorf("%w: alias[%d] destination_domain %q: %v", ErrInvalidBackupData, i, al.DestinationDomain, err)
		}
		key := cleanSrcUser + "@" + cleanSrcDom + "->" + cleanDestUser + "@" + cleanDestDom
		if _, dup := aliasKeys[key]; dup {
			return fmt.Errorf("%w: duplicate alias %q", ErrInvalidBackupData, key)
		}
		aliasKeys[key] = struct{}{}
	}

	if !snap.HasTLSPolicies && len(snap.TLSPolicies) > 0 {
		return fmt.Errorf("%w: tls_policies present while has_tls_policies is false", ErrInvalidBackupData)
	}
	if snap.HasTLSPolicies {
		tlsDomains := make(map[string]struct{}, len(snap.TLSPolicies))
		tlsIDs := make(map[int64]struct{}, len(snap.TLSPolicies))
		for i, p := range snap.TLSPolicies {
			if p.ID < 0 {
				return fmt.Errorf("%w: tls_policy[%d] has negative id", ErrInvalidBackupData, i)
			}
			if p.ID > 0 {
				if _, dup := tlsIDs[p.ID]; dup {
					return fmt.Errorf("%w: duplicate tls_policy id %d", ErrInvalidBackupData, p.ID)
				}
				tlsIDs[p.ID] = struct{}{}
			}
			cleanDom, err := ValidateTLSPolicyDomain(p.Domain)
			if err != nil {
				return fmt.Errorf("%w: tls_policy[%d] domain %q: %v", ErrInvalidBackupData, i, p.Domain, err)
			}
			if _, err := ValidateTLSPolicy(p.Policy); err != nil {
				return fmt.Errorf("%w: tls_policy[%d] policy %q: %v", ErrInvalidBackupData, i, p.Policy, err)
			}
			if _, err := ValidateTLSPolicyParams(p.Params); err != nil {
				return fmt.Errorf("%w: tls_policy[%d] params: %v", ErrInvalidBackupData, i, err)
			}
			if _, dup := tlsDomains[cleanDom]; dup {
				return fmt.Errorf("%w: duplicate tls_policy domain %q", ErrInvalidBackupData, cleanDom)
			}
			tlsDomains[cleanDom] = struct{}{}
		}
	}

	return nil
}

// ExportBackup reads all managed tables inside a consistent read-only
// REPEATABLE READ transaction and returns a complete BackupSnapshot.
func (r *Repository) ExportBackup(ctx context.Context) (*BackupSnapshot, error) {
	tx, err := r.pool.BeginTx(ctx, pgx.TxOptions{
		IsoLevel:   pgx.RepeatableRead,
		AccessMode: pgx.ReadOnly,
	})
	if err != nil {
		if isDatabaseNotFoundErr(err) {
			return nil, fmt.Errorf("%w: %v", ErrDatabaseNotFound, err)
		}
		return nil, fmt.Errorf("begin backup export transaction: %w", err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck

	var currentDB string
	if err := tx.QueryRow(ctx, `SELECT current_database()`).Scan(&currentDB); err != nil {
		if isDatabaseNotFoundErr(err) {
			return nil, fmt.Errorf("%w: %v", ErrDatabaseNotFound, err)
		}
		return nil, fmt.Errorf("verify database connection: %w", err)
	}

	snap := &BackupSnapshot{
		FormatVersion: BackupFormatVersion,
		CreatedAt:     time.Now().UTC(),
		Schema:        r.schemaName,
	}

	// 1. Export domains.
	domQuery := fmt.Sprintf(`SELECT id, domain FROM %s ORDER BY id ASC`, r.domainTable)
	domRows, err := tx.Query(ctx, domQuery)
	if err != nil {
		return nil, fmt.Errorf("export domains: %w", err)
	}
	for domRows.Next() {
		var d Domain
		if err := domRows.Scan(&d.ID, &d.Domain); err != nil {
			domRows.Close()
			return nil, fmt.Errorf("scan exported domain: %w", err)
		}
		snap.Domains = append(snap.Domains, d)
	}
	if err := domRows.Err(); err != nil {
		domRows.Close()
		return nil, fmt.Errorf("iterate exported domains: %w", err)
	}
	domRows.Close()

	// 2. Export accounts (including password hashes, TOTP secrets, replay steps, and initial password flag).
	accQuery := fmt.Sprintf(`
		SELECT id, username, domain, password, COALESCE(quota, 0), COALESCE(enabled, false), COALESCE(sendonly, false), COALESCE(prefix, ''), COALESCE(admin, false), COALESCE(must_change_password, false), COALESCE(totp_secret, ''), COALESCE(totp_last_step, 0), max_aliases
		FROM %s
		ORDER BY id ASC
	`, r.accountTable)
	accRows, err := tx.Query(ctx, accQuery)
	if err != nil {
		return nil, fmt.Errorf("export accounts: %w", err)
	}
	for accRows.Next() {
		var acc Account
		var maxAliases *int
		if err := accRows.Scan(
			&acc.ID,
			&acc.Username,
			&acc.Domain,
			&acc.Password,
			&acc.Quota,
			&acc.Enabled,
			&acc.SendOnly,
			&acc.Prefix,
			&acc.Admin,
			&acc.MustChangePassword,
			&acc.TOTPSecret,
			&acc.TOTPLastStep,
			&maxAliases,
		); err != nil {
			accRows.Close()
			return nil, fmt.Errorf("scan exported account: %w", err)
		}
		acc.MaxAliases = r.resolveMaxAliases(maxAliases)
		acc.TOTPSecret = strings.TrimSpace(acc.TOTPSecret)
		acc.TOTPEnabled = acc.TOTPSecret != ""
		snap.Accounts = append(snap.Accounts, acc)
	}
	if err := accRows.Err(); err != nil {
		accRows.Close()
		return nil, fmt.Errorf("iterate exported accounts: %w", err)
	}
	accRows.Close()

	// 3. Export aliases.
	aliasQuery := fmt.Sprintf(`
		SELECT id, COALESCE(source_username, ''), source_domain, destination_username, destination_domain, COALESCE(enabled, false)
		FROM %s
		ORDER BY id ASC
	`, r.aliasesTable)
	aliasRows, err := tx.Query(ctx, aliasQuery)
	if err != nil {
		return nil, fmt.Errorf("export aliases: %w", err)
	}
	for aliasRows.Next() {
		var a Alias
		if err := aliasRows.Scan(
			&a.ID,
			&a.SourceUsername,
			&a.SourceDomain,
			&a.DestinationUsername,
			&a.DestinationDomain,
			&a.Enabled,
		); err != nil {
			aliasRows.Close()
			return nil, fmt.Errorf("scan exported alias: %w", err)
		}
		snap.Aliases = append(snap.Aliases, a)
	}
	if err := aliasRows.Err(); err != nil {
		aliasRows.Close()
		return nil, fmt.Errorf("iterate exported aliases: %w", err)
	}
	aliasRows.Close()

	// 4. Export optional TLS policies if the table exists.
	_, existing, err := r.inspectSchemaState(ctx, tx)
	if err != nil {
		return nil, err
	}
	if existing[r.tlsPoliciesTableName] {
		snap.HasTLSPolicies = true
		tlsQuery := fmt.Sprintf(`
			SELECT id, domain, policy::text, COALESCE(params, '')
			FROM %s
			ORDER BY id ASC
		`, r.tlsPoliciesTable)
		tlsRows, err := tx.Query(ctx, tlsQuery)
		if err != nil {
			return nil, fmt.Errorf("export tls policies: %w", err)
		}
		for tlsRows.Next() {
			var p TLSPolicy
			if err := tlsRows.Scan(&p.ID, &p.Domain, &p.Policy, &p.Params); err != nil {
				tlsRows.Close()
				return nil, fmt.Errorf("scan exported tls policy: %w", err)
			}
			snap.TLSPolicies = append(snap.TLSPolicies, p)
		}
		if err := tlsRows.Err(); err != nil {
			tlsRows.Close()
			return nil, fmt.Errorf("iterate exported tls policies: %w", err)
		}
		tlsRows.Close()
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("commit backup export transaction: %w", err)
	}
	return snap, nil
}

// RestoreBackup atomically restores all tables and their rows from snap into
// the existing PostgreSQL database. It never creates the database itself; if
// the configured database does not exist, ErrDatabaseNotFound is returned.
func (r *Repository) RestoreBackup(ctx context.Context, snap *BackupSnapshot) error {
	if err := ValidateBackupSnapshot(snap); err != nil {
		return err
	}

	tx, err := r.pool.Begin(ctx)
	if err != nil {
		if isDatabaseNotFoundErr(err) {
			return fmt.Errorf("%w: %v", ErrDatabaseNotFound, err)
		}
		return fmt.Errorf("begin backup restore transaction: %w", err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck

	var currentDB string
	if err := tx.QueryRow(ctx, `SELECT current_database()`).Scan(&currentDB); err != nil {
		if isDatabaseNotFoundErr(err) {
			return fmt.Errorf("%w: %v", ErrDatabaseNotFound, err)
		}
		return fmt.Errorf("verify database exists: %w", err)
	}

	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, schemaInitLockKey(r.schemaName)); err != nil {
		return fmt.Errorf("acquire restore advisory lock: %w", err)
	}

	// Ensure schema and all tables present in the backup exist inside the database.
	schemaExists, existing, err := r.inspectSchemaState(ctx, tx)
	if err != nil {
		return err
	}
	if !schemaExists {
		if _, err := tx.Exec(ctx, schemaDDL(r.schemaName)); err != nil {
			return fmt.Errorf("create schema %q during restore: %w", r.schemaName, err)
		}
	}
	for _, spec := range r.plannedTableCreates(existing, snap.HasTLSPolicies) {
		if _, err := tx.Exec(ctx, spec.ddl); err != nil {
			return fmt.Errorf("create table %s.%s during restore: %w", r.schemaName, spec.name, err)
		}
	}

	// Clear existing table contents in foreign-key-safe order (children first).
	for _, stmt := range []string{
		fmt.Sprintf(`DELETE FROM %s`, r.aliasesTable),
		fmt.Sprintf(`DELETE FROM %s`, r.accountTable),
		fmt.Sprintf(`DELETE FROM %s`, r.domainTable),
	} {
		if _, err := tx.Exec(ctx, stmt); err != nil {
			return fmt.Errorf("clear table before restore: %w", err)
		}
	}
	if snap.HasTLSPolicies {
		if _, err := tx.Exec(ctx, fmt.Sprintf(`DELETE FROM %s`, r.tlsPoliciesTable)); err != nil {
			return fmt.Errorf("clear tls policies table before restore: %w", err)
		}
	}

	// 1. Restore domains.
	insDomWithID := fmt.Sprintf(`INSERT INTO %s (id, domain) VALUES ($1, $2)`, r.domainTable)
	insDomAuto := fmt.Sprintf(`INSERT INTO %s (domain) VALUES ($1)`, r.domainTable)
	for _, d := range snap.Domains {
		if d.ID > 0 {
			if _, err := tx.Exec(ctx, insDomWithID, d.ID, d.Domain); err != nil {
				return fmt.Errorf("restore domain %q: %w", d.Domain, err)
			}
		} else {
			if _, err := tx.Exec(ctx, insDomAuto, d.Domain); err != nil {
				return fmt.Errorf("restore domain %q: %w", d.Domain, err)
			}
		}
	}

	// 2. Restore accounts.
	insAccWithID := fmt.Sprintf(`
		INSERT INTO %s (id, username, domain, password, quota, enabled, sendonly, prefix, max_aliases, admin, must_change_password, totp_secret, totp_last_step)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
	`, r.accountTable)
	insAccAuto := fmt.Sprintf(`
		INSERT INTO %s (username, domain, password, quota, enabled, sendonly, prefix, max_aliases, admin, must_change_password, totp_secret, totp_last_step)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
	`, r.accountTable)
	for _, acc := range snap.Accounts {
		if acc.ID > 0 {
			if _, err := tx.Exec(ctx, insAccWithID,
				acc.ID, acc.Username, acc.Domain, acc.Password, acc.Quota,
				acc.Enabled, acc.SendOnly, acc.Prefix, acc.MaxAliases, acc.Admin, acc.MustChangePassword, strings.TrimSpace(acc.TOTPSecret), acc.TOTPLastStep,
			); err != nil {
				return fmt.Errorf("restore account %s@%s: %w", acc.Username, acc.Domain, err)
			}
		} else {
			if _, err := tx.Exec(ctx, insAccAuto,
				acc.Username, acc.Domain, acc.Password, acc.Quota,
				acc.Enabled, acc.SendOnly, acc.Prefix, acc.MaxAliases, acc.Admin, acc.MustChangePassword, strings.TrimSpace(acc.TOTPSecret), acc.TOTPLastStep,
			); err != nil {
				return fmt.Errorf("restore account %s@%s: %w", acc.Username, acc.Domain, err)
			}
		}
	}

	// 3. Restore aliases.
	insAliasWithID := fmt.Sprintf(`
		INSERT INTO %s (id, source_username, source_domain, destination_username, destination_domain, enabled)
		VALUES ($1, NULLIF($2, ''), $3, $4, $5, $6)
	`, r.aliasesTable)
	insAliasAuto := fmt.Sprintf(`
		INSERT INTO %s (source_username, source_domain, destination_username, destination_domain, enabled)
		VALUES (NULLIF($1, ''), $2, $3, $4, $5)
	`, r.aliasesTable)
	for _, a := range snap.Aliases {
		if a.ID > 0 {
			if _, err := tx.Exec(ctx, insAliasWithID,
				a.ID, a.SourceUsername, a.SourceDomain, a.DestinationUsername, a.DestinationDomain, a.Enabled,
			); err != nil {
				return fmt.Errorf("restore alias %s@%s: %w", a.SourceUsername, a.SourceDomain, err)
			}
		} else {
			if _, err := tx.Exec(ctx, insAliasAuto,
				a.SourceUsername, a.SourceDomain, a.DestinationUsername, a.DestinationDomain, a.Enabled,
			); err != nil {
				return fmt.Errorf("restore alias %s@%s: %w", a.SourceUsername, a.SourceDomain, err)
			}
		}
	}

	// 4. Restore optional TLS policies if included in the backup.
	if snap.HasTLSPolicies {
		insTLSWithID := fmt.Sprintf(`
			INSERT INTO %s (id, domain, policy, params)
			VALUES ($1, $2, $3, NULLIF($4, ''))
		`, r.tlsPoliciesTable)
		insTLSAuto := fmt.Sprintf(`
			INSERT INTO %s (domain, policy, params)
			VALUES ($1, $2, NULLIF($3, ''))
		`, r.tlsPoliciesTable)
		for _, p := range snap.TLSPolicies {
			if p.ID > 0 {
				if _, err := tx.Exec(ctx, insTLSWithID, p.ID, p.Domain, p.Policy, p.Params); err != nil {
					return fmt.Errorf("restore tls policy %q: %w", p.Domain, err)
				}
			} else {
				if _, err := tx.Exec(ctx, insTLSAuto, p.Domain, p.Policy, p.Params); err != nil {
					return fmt.Errorf("restore tls policy %q: %w", p.Domain, err)
				}
			}
		}
	}

	// 5. Synchronize SERIAL primary key sequences with restored max IDs.
	seqTables := []string{r.domainTable, r.accountTable, r.aliasesTable}
	if snap.HasTLSPolicies {
		seqTables = append(seqTables, r.tlsPoliciesTable)
	}
	for _, tbl := range seqTables {
		if err := r.resetSequenceTx(ctx, tx, tbl); err != nil {
			return err
		}
	}

	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit backup restore transaction: %w", err)
	}
	return nil
}

func (r *Repository) resetSequenceTx(ctx context.Context, tx pgx.Tx, tableIdent string) error {
	query := fmt.Sprintf(`
		SELECT CASE
			WHEN pg_get_serial_sequence($1, 'id') IS NOT NULL THEN
				setval(
					pg_get_serial_sequence($1, 'id'),
					COALESCE((SELECT MAX(id) FROM %s), 1),
					EXISTS (SELECT 1 FROM %s)
				)
			ELSE 0::bigint
		END
	`, tableIdent, tableIdent)
	var ignored int64
	if err := tx.QueryRow(ctx, query, tableIdent).Scan(&ignored); err != nil {
		return fmt.Errorf("reset serial sequence for %s: %w", tableIdent, err)
	}
	return nil
}
