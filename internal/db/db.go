package db

import (
	"context"
	"errors"
	"fmt"
	"hash/fnv"
	"math"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Domain-level errors returned by the repository.
var (
	ErrAccountNotFound = errors.New("account not found")
	ErrAccountExists   = errors.New("account already exists")
	ErrAccountInUse    = errors.New("account is still referenced")
	ErrDomainNotFound  = errors.New("domain not found")
	ErrDomainExists    = errors.New("domain already exists")
	ErrDomainInUse     = errors.New("domain is still referenced by accounts or aliases")
	ErrAliasExists       = errors.New("alias already exists")
	ErrAliasConflict     = errors.New("alias address conflicts with an existing address")
	ErrAliasNotFound     = errors.New("alias not found")
	ErrAliasLimitReached = errors.New("maximum alias limit reached")
	ErrInvalidEmail    = errors.New("invalid email address")
	ErrInvalidAlias    = errors.New("invalid alias local part")
	ErrInvalidUsername = errors.New("invalid username")
	ErrInvalidDomain   = errors.New("invalid domain name")
	ErrInvalidPrefix     = errors.New("invalid alias prefix")
	ErrInvalidQuota      = errors.New("invalid quota")
	ErrInvalidMaxAliases = errors.New("invalid max aliases")
	ErrTOTPAlreadySet    = errors.New("two-factor authentication is already configured")
	ErrTLSPolicyNotFound = errors.New("TLS policy not found")
	ErrTLSPolicyExists   = errors.New("TLS policy for domain already exists")
	ErrInvalidTLSPolicy     = errors.New("invalid TLS policy level")
	ErrInvalidTLSParams     = errors.New("invalid TLS policy parameters")
	ErrInitialAdminRequired = errors.New("initial admin email and password are required when creating the accounts table")
	ErrDatabaseNotFound     = errors.New("database does not exist")
	ErrInvalidBackupData    = errors.New("invalid backup snapshot data")
)

// DefaultMaxAliases is the default per-user maximum number of self-service aliases.
const (
	DefaultMaxAliases    = 20
	MaxAliasesUpperBound = 10000
)

// ValidTLSPolicies enumerates the Postfix smtp_tls_policy_maps security levels.
var ValidTLSPolicies = []string{
	"none",
	"may",
	"encrypt",
	"dane",
	"dane-only",
	"fingerprint",
	"verify",
	"secure",
}

// TLSPolicy mirrors a row in vmail.tlspolicies.
type TLSPolicy struct {
	ID     int64  `json:"id"`
	Domain string `json:"domain"`
	Policy string `json:"policy"`
	Params string `json:"params"`
}

// Domain mirrors a row in vmail.domain.
type Domain struct {
	ID     int64  `json:"id"`
	Domain string `json:"domain"`
}

// Account mirrors a row in vmail.account.
type Account struct {
	ID                 int64  `json:"id"`
	Username           string `json:"username"`
	Domain             string `json:"domain"`
	Password           string `json:"password"`
	Quota              int    `json:"quota"`
	Enabled            bool   `json:"enabled"`
	SendOnly           bool   `json:"sendonly"`
	Prefix             string `json:"prefix"`
	MaxAliases         int    `json:"max_aliases"`
	Admin              bool   `json:"admin"`
	MustChangePassword bool   `json:"must_change_password,omitempty"`
	TOTPSecret         string `json:"totp_secret"`
	TOTPLastStep       int64  `json:"totp_last_step,omitempty"`
	TOTPEnabled        bool   `json:"-"`
}

// Email returns the canonical email address (username@domain).
func (a Account) Email() string {
	return a.Username + "@" + a.Domain
}

// Alias mirrors a row in vmail.aliases.
type Alias struct {
	ID                  int64  `json:"id"`
	SourceUsername      string `json:"source_username"`
	SourceDomain        string `json:"source_domain"`
	DestinationUsername string `json:"destination_username"`
	DestinationDomain   string `json:"destination_domain"`
	Enabled             bool   `json:"enabled"`
}

// SourceEmail returns the full alias email address (source_username@source_domain).
func (a Alias) SourceEmail() string {
	return a.SourceUsername + "@" + a.SourceDomain
}

// DestinationEmail returns the target email address (destination_username@destination_domain).
func (a Alias) DestinationEmail() string {
	return a.DestinationUsername + "@" + a.DestinationDomain
}

// TableNames configures the PostgreSQL schema and table identifiers.
type TableNames struct {
	Schema      string
	Account     string
	Aliases     string
	Domain      string
	TLSPolicies string
}

// Store defines the persistence operations required by the web layer.
type Store interface {
	Ping(ctx context.Context) error
	GetAccountByEmail(ctx context.Context, username, domain string) (*Account, error)
	GetAccountByID(ctx context.Context, id int64, username, domain string) (*Account, error)
	UpdatePassword(ctx context.Context, id int64, username, domain, newHash string) error
	SetAccountTOTPSecret(ctx context.Context, id int64, username, domain, totpSecret string, lastStep int64) error
	ConsumeAccountTOTPStep(ctx context.Context, id int64, username, domain string, step int64) (bool, error)
	ListDomains(ctx context.Context) ([]string, error)
	ListUserAliasesByPrefix(ctx context.Context, destUsername, destDomain, prefix string) ([]Alias, error)
	CreateAlias(ctx context.Context, sourceUsername, sourceDomain, destUsername, destDomain, prefix string, maxAliases int) error
	SetAliasEnabled(ctx context.Context, id int64, destUsername, destDomain, prefix string, enabled bool) (*Alias, error)
	DeleteAlias(ctx context.Context, id int64, destUsername, destDomain, prefix string) (*Alias, error)

	// Admin operations for accounts, domains, and aliases.
	ListAccounts(ctx context.Context) ([]Account, error)
	GetAccountRecordByID(ctx context.Context, id int64) (*Account, error)
	CreateAccount(ctx context.Context, acc Account) (*Account, error)
	UpdateAccount(ctx context.Context, acc Account, updatePassword bool) (*Account, error)
	DeleteAccount(ctx context.Context, id int64) (*Account, error)
	ResetAccountTOTP(ctx context.Context, id int64) (*Account, error)

	ListDomainRecords(ctx context.Context) ([]Domain, error)
	GetDomainByID(ctx context.Context, id int64) (*Domain, error)
	CreateDomain(ctx context.Context, domain string) (*Domain, error)
	UpdateDomain(ctx context.Context, id int64, domain string) (*Domain, error)
	DeleteDomain(ctx context.Context, id int64) (*Domain, error)

	ListAllAliases(ctx context.Context) ([]Alias, error)
	GetAliasByID(ctx context.Context, id int64) (*Alias, error)
	CreateAdminAlias(ctx context.Context, alias Alias) (*Alias, error)
	UpdateAdminAlias(ctx context.Context, alias Alias) (*Alias, error)
	DeleteAdminAlias(ctx context.Context, id int64) (*Alias, error)

	HasTLSPoliciesTable(ctx context.Context) (bool, error)
	ListTLSPolicies(ctx context.Context) ([]TLSPolicy, error)
	GetTLSPolicyByID(ctx context.Context, id int64) (*TLSPolicy, error)
	CreateTLSPolicy(ctx context.Context, p TLSPolicy) (*TLSPolicy, error)
	UpdateTLSPolicy(ctx context.Context, p TLSPolicy) (*TLSPolicy, error)
	DeleteTLSPolicy(ctx context.Context, id int64) (*TLSPolicy, error)

	ExportBackup(ctx context.Context) (*BackupSnapshot, error)
	RestoreBackup(ctx context.Context, snap *BackupSnapshot) error
}

// Repository implements Store backed by PostgreSQL via pgxpool.
type Repository struct {
	pool                 *pgxpool.Pool
	accountTable         string
	aliasesTable         string
	domainTable          string
	tlsPoliciesTable     string
	schemaName           string
	accountTableName     string
	aliasesTableName     string
	domainTableName      string
	tlsPoliciesTableName string
	defaultMaxAliases    int
}

// NewRepository opens a PostgreSQL connection pool and verifies connectivity.
func NewRepository(ctx context.Context, connString string, tables TableNames) (*Repository, error) {
	poolCfg, err := pgxpool.ParseConfig(connString)
	if err != nil {
		return nil, fmt.Errorf("parse database config: %w", err)
	}
	poolCfg.MaxConns = 10
	poolCfg.MinConns = 1
	poolCfg.MaxConnLifetime = 30 * time.Minute
	poolCfg.MaxConnIdleTime = 5 * time.Minute
	poolCfg.HealthCheckPeriod = time.Minute

	pool, err := pgxpool.NewWithConfig(ctx, poolCfg)
	if err != nil {
		return nil, fmt.Errorf("create database pool: %w", err)
	}

	pingCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := pool.Ping(pingCtx); err != nil {
		pool.Close()
		if isDatabaseNotFoundErr(err) {
			return nil, fmt.Errorf("%w: %v", ErrDatabaseNotFound, err)
		}
		return nil, fmt.Errorf("ping database: %w", err)
	}

	schemaName := tables.Schema
	if schemaName == "" {
		schemaName = "vmail"
	}
	accountTableName := tables.Account
	if accountTableName == "" {
		accountTableName = "account"
	}
	aliasesTableName := tables.Aliases
	if aliasesTableName == "" {
		aliasesTableName = "aliases"
	}
	domainTableName := tables.Domain
	if domainTableName == "" {
		domainTableName = "domain"
	}
	tlsTableName := tables.TLSPolicies
	if tlsTableName == "" {
		tlsTableName = "tlspolicies"
	}

	return &Repository{
		pool:                 pool,
		accountTable:         pgx.Identifier{schemaName, accountTableName}.Sanitize(),
		aliasesTable:         pgx.Identifier{schemaName, aliasesTableName}.Sanitize(),
		domainTable:          pgx.Identifier{schemaName, domainTableName}.Sanitize(),
		tlsPoliciesTable:     pgx.Identifier{schemaName, tlsTableName}.Sanitize(),
		schemaName:           schemaName,
		accountTableName:     accountTableName,
		aliasesTableName:     aliasesTableName,
		domainTableName:      domainTableName,
		tlsPoliciesTableName: tlsTableName,
		defaultMaxAliases:    DefaultMaxAliases,
	}, nil
}

// SetDefaultMaxAliases configures the fallback per-user alias limit used when
// an account row has a NULL max_aliases column.
func (r *Repository) SetDefaultMaxAliases(limit int) {
	if r != nil && limit >= 0 {
		r.defaultMaxAliases = limit
	}
}

func (r *Repository) resolveMaxAliases(v *int) int {
	if v != nil {
		if *v < 0 {
			return 0
		}
		return *v
	}
	if r.defaultMaxAliases > 0 {
		return r.defaultMaxAliases
	}
	return DefaultMaxAliases
}

// Close releases all pooled database connections.
func (r *Repository) Close() {
	if r != nil && r.pool != nil {
		r.pool.Close()
	}
}

// Ping checks PostgreSQL availability.
func (r *Repository) Ping(ctx context.Context) error {
	return r.pool.Ping(ctx)
}

type tableDDLSpec struct {
	name string
	ddl  string
}

// InitialAdmin describes the administrator account created when bootstrapping
// the accounts table on an uninitialized database.
type InitialAdmin struct {
	Username     string
	Domain       string
	PasswordHash string
}

// SchemaInitResult summarizes the schema and seed actions performed by EnsureSchema.
type SchemaInitResult struct {
	CreatedTables     []string
	CreatedAdminEmail string
}

// EnsureSchema checks whether the required database schema and tables exist and
// creates any missing tables in dependency order (domain -> account -> aliases).
// Creation of the optional tlspolicies table is controlled by createTLSPolicies.
//
// When the accounts table is being created, initialAdmin must be provided and
// the corresponding domain and administrator account are seeded atomically
// inside the same transaction. When all expected tables already exist, no DDL
// is executed so least-privilege database roles without CREATE permissions
// continue to work seamlessly.
func (r *Repository) EnsureSchema(ctx context.Context, createTLSPolicies bool, initialAdmin *InitialAdmin) (SchemaInitResult, error) {
	// Fast read-only pre-check: avoid acquiring locks or running DDL when the
	// schema and all requested tables are already present.
	schemaExists, existing, err := r.inspectSchemaState(ctx, r.pool)
	if err != nil {
		return SchemaInitResult{}, err
	}
	if schemaExists && len(r.plannedTableCreates(existing, createTLSPolicies)) == 0 {
		return SchemaInitResult{}, nil
	}

	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return SchemaInitResult{}, fmt.Errorf("begin schema initialization transaction: %w", err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck

	// Serialize concurrent startup schema initialization across replicas.
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, schemaInitLockKey(r.schemaName)); err != nil {
		return SchemaInitResult{}, fmt.Errorf("acquire schema initialization advisory lock: %w", err)
	}

	schemaExists, existing, err = r.inspectSchemaState(ctx, tx)
	if err != nil {
		return SchemaInitResult{}, err
	}

	creatingAccountTable := !existing[r.accountTableName]
	var adminUser, adminDomain, adminHash string
	if creatingAccountTable {
		adminUser, adminDomain, adminHash, err = validateInitialAdmin(initialAdmin)
		if err != nil {
			return SchemaInitResult{}, err
		}
	}

	if !schemaExists {
		if _, err := tx.Exec(ctx, schemaDDL(r.schemaName)); err != nil {
			return SchemaInitResult{}, fmt.Errorf("create schema %q: %w", r.schemaName, err)
		}
	}

	plans := r.plannedTableCreates(existing, createTLSPolicies)
	res := SchemaInitResult{
		CreatedTables: make([]string, 0, len(plans)),
	}
	for _, spec := range plans {
		if _, err := tx.Exec(ctx, spec.ddl); err != nil {
			return SchemaInitResult{}, fmt.Errorf("create table %s.%s: %w", r.schemaName, spec.name, err)
		}
		res.CreatedTables = append(res.CreatedTables, spec.name)
	}

	if creatingAccountTable {
		canonicalDomain, domErr := r.resolveDomainTx(ctx, tx, adminDomain)
		if domErr != nil {
			if !errors.Is(domErr, ErrDomainNotFound) {
				return SchemaInitResult{}, domErr
			}
			if _, err := tx.Exec(ctx, seedDomainSQL(r.domainTable), adminDomain); err != nil {
				return SchemaInitResult{}, fmt.Errorf("seed initial admin domain %q: %w", adminDomain, err)
			}
			canonicalDomain = adminDomain
		}

		defaultMax := r.defaultMaxAliases
		if defaultMax <= 0 {
			defaultMax = DefaultMaxAliases
		}
		if _, err := tx.Exec(ctx, seedInitialAdminSQL(r.accountTable), adminUser, canonicalDomain, adminHash, defaultMax); err != nil {
			return SchemaInitResult{}, fmt.Errorf("seed initial admin account %s@%s: %w", adminUser, canonicalDomain, err)
		}
		res.CreatedAdminEmail = adminUser + "@" + canonicalDomain
	}

	if err := tx.Commit(ctx); err != nil {
		return SchemaInitResult{}, fmt.Errorf("commit schema initialization transaction: %w", err)
	}
	return res, nil
}

func validateInitialAdmin(admin *InitialAdmin) (username, domain, passwordHash string, err error) {
	if admin == nil {
		return "", "", "", ErrInitialAdminRequired
	}
	u, err := ValidateUsername(admin.Username)
	if err != nil {
		return "", "", "", fmt.Errorf("%w: %v", ErrInitialAdminRequired, err)
	}
	d, err := ValidateDomain(admin.Domain)
	if err != nil {
		return "", "", "", fmt.Errorf("%w: %v", ErrInitialAdminRequired, err)
	}
	pw := strings.TrimSpace(admin.PasswordHash)
	if pw == "" {
		return "", "", "", ErrInitialAdminRequired
	}
	return u, d, pw, nil
}

func seedDomainSQL(domainTable string) string {
	return fmt.Sprintf(`INSERT INTO %s (domain) VALUES ($1) ON CONFLICT (domain) DO NOTHING`, domainTable)
}

func seedInitialAdminSQL(accountTable string) string {
	return fmt.Sprintf(`
		INSERT INTO %s (username, domain, password, quota, enabled, sendonly, prefix, max_aliases, admin, must_change_password, totp_secret, totp_last_step)
		VALUES ($1, $2, $3, 0, true, false, '', $4, true, true, '', 0)
		ON CONFLICT (username, domain) DO NOTHING
	`, accountTable)
}

type queryRower interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

func (r *Repository) inspectSchemaState(ctx context.Context, q queryRower) (bool, map[string]bool, error) {
	var schemaExists bool
	const schemaQuery = `
		SELECT EXISTS (
			SELECT 1
			FROM pg_catalog.pg_namespace
			WHERE nspname = $1
		)
	`
	if err := q.QueryRow(ctx, schemaQuery, r.schemaName).Scan(&schemaExists); err != nil {
		return false, nil, fmt.Errorf("check schema existence: %w", err)
	}

	existing := make(map[string]bool)
	if !schemaExists {
		return false, existing, nil
	}

	const tablesQuery = `
		SELECT table_name
		FROM information_schema.tables
		WHERE table_schema = $1
	`
	rows, err := q.Query(ctx, tablesQuery, r.schemaName)
	if err != nil {
		return false, nil, fmt.Errorf("list existing tables in schema %q: %w", r.schemaName, err)
	}
	defer rows.Close()

	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return false, nil, fmt.Errorf("scan existing table name: %w", err)
		}
		existing[name] = true
	}
	if err := rows.Err(); err != nil {
		return false, nil, fmt.Errorf("iterate existing tables: %w", err)
	}
	return true, existing, nil
}

func (r *Repository) plannedTableCreates(existing map[string]bool, createTLSPolicies bool) []tableDDLSpec {
	defaultMax := r.defaultMaxAliases
	if defaultMax <= 0 {
		defaultMax = DefaultMaxAliases
	}

	var plans []tableDDLSpec
	if !existing[r.domainTableName] {
		plans = append(plans, tableDDLSpec{
			name: r.domainTableName,
			ddl:  domainTableDDL(r.domainTable),
		})
	}
	if !existing[r.accountTableName] {
		plans = append(plans, tableDDLSpec{
			name: r.accountTableName,
			ddl:  accountTableDDL(r.accountTable, r.domainTable, defaultMax),
		})
	}
	if !existing[r.aliasesTableName] {
		plans = append(plans, tableDDLSpec{
			name: r.aliasesTableName,
			ddl:  aliasesTableDDL(r.aliasesTable, r.domainTable),
		})
	}
	if createTLSPolicies && !existing[r.tlsPoliciesTableName] {
		plans = append(plans, tableDDLSpec{
			name: r.tlsPoliciesTableName,
			ddl:  tlsPoliciesTableDDL(r.tlsPoliciesTable),
		})
	}
	return plans
}

func schemaDDL(schemaName string) string {
	return fmt.Sprintf(`CREATE SCHEMA IF NOT EXISTS %s`, pgx.Identifier{schemaName}.Sanitize())
}

func domainTableDDL(domainTable string) string {
	return fmt.Sprintf(`
		CREATE TABLE IF NOT EXISTS %s (
			id     SERIAL PRIMARY KEY,
			domain VARCHAR(255) NOT NULL UNIQUE
		)
	`, domainTable)
}

func accountTableDDL(accountTable, domainTable string, defaultMaxAliases int) string {
	return fmt.Sprintf(`
		CREATE TABLE IF NOT EXISTS %s (
			id                   SERIAL PRIMARY KEY,
			username             VARCHAR(64)  NOT NULL,
			domain               VARCHAR(255) NOT NULL REFERENCES %s (domain),
			password             VARCHAR(255) NOT NULL,
			quota                INTEGER      NOT NULL DEFAULT 0,
			enabled              BOOLEAN      NOT NULL DEFAULT FALSE,
			sendonly             BOOLEAN      NOT NULL DEFAULT FALSE,
			prefix               VARCHAR(32)  NOT NULL DEFAULT '',
			max_aliases          INTEGER      NOT NULL DEFAULT %d CHECK (max_aliases >= 0),
			admin                BOOLEAN      NOT NULL DEFAULT FALSE,
			must_change_password BOOLEAN      NOT NULL DEFAULT FALSE,
			totp_secret          VARCHAR(255) NOT NULL DEFAULT '',
			totp_last_step       BIGINT       NOT NULL DEFAULT 0,
			UNIQUE (username, domain)
		)
	`, accountTable, domainTable, defaultMaxAliases)
}

func aliasesTableDDL(aliasesTable, domainTable string) string {
	return fmt.Sprintf(`
		CREATE TABLE IF NOT EXISTS %s (
			id                   SERIAL PRIMARY KEY,
			source_username      VARCHAR(64),
			source_domain        VARCHAR(255) NOT NULL REFERENCES %s (domain),
			destination_username VARCHAR(64)  NOT NULL,
			destination_domain   VARCHAR(255) NOT NULL,
			enabled              BOOLEAN      NOT NULL DEFAULT FALSE,
			UNIQUE (source_username, source_domain, destination_username, destination_domain)
		)
	`, aliasesTable, domainTable)
}

func tlsPoliciesTableDDL(tlsPoliciesTable string) string {
	return fmt.Sprintf(`
		CREATE TABLE IF NOT EXISTS %s (
			id     SERIAL PRIMARY KEY,
			domain VARCHAR(255) NOT NULL UNIQUE,
			policy VARCHAR(32)  NOT NULL CHECK (policy IN ('none', 'may', 'encrypt', 'dane', 'dane-only', 'fingerprint', 'verify', 'secure')),
			params VARCHAR(255)
		)
	`, tlsPoliciesTable)
}

// GetAccountByEmail looks up a mail account case-insensitively by username and domain.
func (r *Repository) GetAccountByEmail(ctx context.Context, username, domain string) (*Account, error) {
	query := fmt.Sprintf(`
		SELECT id, username, domain, password, COALESCE(quota, 0), COALESCE(enabled, false), COALESCE(sendonly, false), COALESCE(prefix, ''), COALESCE(admin, false), COALESCE(must_change_password, false), COALESCE(totp_secret, ''), COALESCE(totp_last_step, 0), max_aliases
		FROM %s
		WHERE LOWER(username) = LOWER($1) AND LOWER(domain) = LOWER($2)
		LIMIT 1
	`, r.accountTable)

	var acc Account
	var maxAliases *int
	err := r.pool.QueryRow(ctx, query, username, domain).Scan(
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
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrAccountNotFound
		}
		if isDatabaseNotFoundErr(err) {
			return nil, fmt.Errorf("%w: %v", ErrDatabaseNotFound, err)
		}
		return nil, fmt.Errorf("query account by email: %w", err)
	}
	acc.MaxAliases = r.resolveMaxAliases(maxAliases)
	acc.TOTPSecret = strings.TrimSpace(acc.TOTPSecret)
	acc.TOTPEnabled = acc.TOTPSecret != ""
	return &acc, nil
}

// GetAccountByID looks up a mail account by its primary key and identity tuple.
func (r *Repository) GetAccountByID(ctx context.Context, id int64, username, domain string) (*Account, error) {
	query := fmt.Sprintf(`
		SELECT id, username, domain, password, COALESCE(quota, 0), COALESCE(enabled, false), COALESCE(sendonly, false), COALESCE(prefix, ''), COALESCE(admin, false), COALESCE(must_change_password, false), COALESCE(totp_secret, ''), COALESCE(totp_last_step, 0), max_aliases
		FROM %s
		WHERE id = $1 AND username = $2 AND domain = $3
		LIMIT 1
	`, r.accountTable)

	var acc Account
	var maxAliases *int
	err := r.pool.QueryRow(ctx, query, id, username, domain).Scan(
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
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrAccountNotFound
		}
		if isDatabaseNotFoundErr(err) {
			return nil, fmt.Errorf("%w: %v", ErrDatabaseNotFound, err)
		}
		return nil, fmt.Errorf("query account by id: %w", err)
	}
	acc.MaxAliases = r.resolveMaxAliases(maxAliases)
	acc.TOTPSecret = strings.TrimSpace(acc.TOTPSecret)
	acc.TOTPEnabled = acc.TOTPSecret != ""
	return &acc, nil
}

// UpdatePassword replaces the stored Dovecot password hash for an active account
// and clears the mandatory initial password change flag.
func (r *Repository) UpdatePassword(ctx context.Context, id int64, username, domain, newHash string) error {
	query := fmt.Sprintf(`
		UPDATE %s
		SET password = $1,
		    must_change_password = false
		WHERE id = $2 AND username = $3 AND domain = $4 AND enabled = true
	`, r.accountTable)

	tag, err := r.pool.Exec(ctx, query, newHash, id, username, domain)
	if err != nil {
		return fmt.Errorf("update account password: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrAccountNotFound
	}
	return nil
}

// SetAccountTOTPSecret stores the verified TOTP secret and initial consumed
// TOTP time step for an active account that does not yet have 2FA configured.
func (r *Repository) SetAccountTOTPSecret(ctx context.Context, id int64, username, domain, totpSecret string, lastStep int64) error {
	cleanSecret := strings.TrimSpace(totpSecret)
	if id <= 0 || cleanSecret == "" {
		return ErrAccountNotFound
	}
	if lastStep < 0 {
		lastStep = 0
	}

	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin set totp secret transaction: %w", err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck

	var existingSecret string
	lockQuery := fmt.Sprintf(`
		SELECT COALESCE(totp_secret, '')
		FROM %s
		WHERE id = $1 AND username = $2 AND domain = $3 AND enabled = true
		FOR UPDATE
	`, r.accountTable)
	if err := tx.QueryRow(ctx, lockQuery, id, username, domain).Scan(&existingSecret); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrAccountNotFound
		}
		return fmt.Errorf("lock account for totp setup: %w", err)
	}
	if strings.TrimSpace(existingSecret) != "" {
		return ErrTOTPAlreadySet
	}

	updateQuery := fmt.Sprintf(`
		UPDATE %s
		SET totp_secret = $1,
		    totp_last_step = $2
		WHERE id = $3 AND username = $4 AND domain = $5 AND enabled = true
	`, r.accountTable)
	if _, err := tx.Exec(ctx, updateQuery, cleanSecret, lastStep, id, username, domain); err != nil {
		return fmt.Errorf("update account totp_secret: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit set totp secret transaction: %w", err)
	}
	return nil
}

// ConsumeAccountTOTPStep atomically records step in totp_last_step when step
// is strictly greater than any previously accepted TOTP time step for this
// account. Because PostgreSQL evaluates the conditional UPDATE under a row lock,
// replay protection is strictly consistent across all application replicas.
func (r *Repository) ConsumeAccountTOTPStep(ctx context.Context, id int64, username, domain string, step int64) (bool, error) {
	if id <= 0 || step <= 0 {
		return false, nil
	}
	query := fmt.Sprintf(`
		UPDATE %s
		SET totp_last_step = $1
		WHERE id = $2
		  AND username = $3
		  AND domain = $4
		  AND enabled = true
		  AND BTRIM(COALESCE(totp_secret, '')) <> ''
		  AND COALESCE(totp_last_step, 0) < $1
	`, r.accountTable)

	tag, err := r.pool.Exec(ctx, query, step, id, username, domain)
	if err != nil {
		if isDatabaseNotFoundErr(err) {
			return false, fmt.Errorf("%w: %v", ErrDatabaseNotFound, err)
		}
		return false, fmt.Errorf("consume account totp step: %w", err)
	}
	return tag.RowsAffected() == 1, nil
}

// ListDomains returns all managed mail domains sorted alphabetically.
func (r *Repository) ListDomains(ctx context.Context) ([]string, error) {
	query := fmt.Sprintf(`
		SELECT domain
		FROM %s
		ORDER BY LOWER(domain) ASC, domain ASC
	`, r.domainTable)

	rows, err := r.pool.Query(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("list domains: %w", err)
	}
	defer rows.Close()

	var domains []string
	for rows.Next() {
		var d string
		if err := rows.Scan(&d); err != nil {
			return nil, fmt.Errorf("scan domain: %w", err)
		}
		domains = append(domains, d)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate domains: %w", err)
	}
	return domains, nil
}

// ListUserAliasesByPrefix returns all aliases routed to the given account whose
// source_username starts with the account's configured prefix.
// If prefix is empty, an empty slice is returned so unprefixed aliases are not exposed.
func (r *Repository) ListUserAliasesByPrefix(ctx context.Context, destUsername, destDomain, prefix string) ([]Alias, error) {
	cleanPrefix := strings.TrimSpace(prefix)
	if cleanPrefix == "" {
		return nil, nil
	}

	query := fmt.Sprintf(`
		SELECT id, source_username, source_domain, destination_username, destination_domain, enabled
		FROM %s
		WHERE LOWER(destination_username) = LOWER($1)
		  AND LOWER(destination_domain) = LOWER($2)
		  AND source_username IS NOT NULL
		  AND LEFT(LOWER(source_username), CHAR_LENGTH($3)) = LOWER($3)
		ORDER BY LOWER(source_username) ASC, LOWER(source_domain) ASC, id ASC
	`, r.aliasesTable)

	rows, err := r.pool.Query(ctx, query, destUsername, destDomain, cleanPrefix)
	if err != nil {
		return nil, fmt.Errorf("list user aliases by prefix: %w", err)
	}
	defer rows.Close()

	var aliases []Alias
	for rows.Next() {
		var a Alias
		if err := rows.Scan(
			&a.ID,
			&a.SourceUsername,
			&a.SourceDomain,
			&a.DestinationUsername,
			&a.DestinationDomain,
			&a.Enabled,
		); err != nil {
			return nil, fmt.Errorf("scan alias: %w", err)
		}
		aliases = append(aliases, a)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate aliases: %w", err)
	}
	return aliases, nil
}

// CreateAlias validates the target domain, enforces the optional per-user alias
// limit, and checks for collisions before inserting the enabled alias row inside
// a transaction.
func (r *Repository) CreateAlias(ctx context.Context, sourceUsername, sourceDomain, destUsername, destDomain, prefix string, maxAliases int) error {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin transaction: %w", err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck

	// 1. Verify that source_domain exists in vmail.domain.
	var domainExists bool
	domainQuery := fmt.Sprintf(`SELECT EXISTS (SELECT 1 FROM %s WHERE domain = $1)`, r.domainTable)
	if err := tx.QueryRow(ctx, domainQuery, sourceDomain).Scan(&domainExists); err != nil {
		return fmt.Errorf("verify domain: %w", err)
	}
	if !domainExists {
		return ErrDomainNotFound
	}

	// 2. Serialize concurrent alias creations per account and enforce the
	// self-service maximum alias limit atomically inside the transaction.
	if maxAliases <= 0 {
		return ErrAliasLimitReached
	}
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, aliasLimitLockKey(destUsername, destDomain)); err != nil {
		return fmt.Errorf("acquire alias limit advisory lock: %w", err)
	}

	var count int
	cleanPrefix := strings.TrimSpace(prefix)
	if cleanPrefix != "" {
		countQuery := fmt.Sprintf(`
			SELECT COUNT(*)
			FROM %s
			WHERE LOWER(destination_username) = LOWER($1)
			  AND LOWER(destination_domain) = LOWER($2)
			  AND source_username IS NOT NULL
			  AND LEFT(LOWER(source_username), CHAR_LENGTH($3)) = LOWER($3)
		`, r.aliasesTable)
		if err := tx.QueryRow(ctx, countQuery, destUsername, destDomain, cleanPrefix).Scan(&count); err != nil {
			return fmt.Errorf("count user aliases: %w", err)
		}
	} else {
		countQuery := fmt.Sprintf(`
			SELECT COUNT(*)
			FROM %s
			WHERE LOWER(destination_username) = LOWER($1)
			  AND LOWER(destination_domain) = LOWER($2)
		`, r.aliasesTable)
		if err := tx.QueryRow(ctx, countQuery, destUsername, destDomain).Scan(&count); err != nil {
			return fmt.Errorf("count user aliases: %w", err)
		}
	}
	if count >= maxAliases {
		return ErrAliasLimitReached
	}

	// 3. Serialize concurrent alias creations for the same full address using a
	// transaction-scoped PostgreSQL advisory lock (auto-released on commit/rollback).
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, aliasLockKey(sourceUsername, sourceDomain)); err != nil {
		return fmt.Errorf("acquire alias advisory lock: %w", err)
	}

	// 4. Check whether this exact source address already exists as an account mailbox.
	var accountConflict bool
	accountQuery := fmt.Sprintf(`
		SELECT EXISTS (
			SELECT 1 FROM %s
			WHERE LOWER(username) = LOWER($1) AND LOWER(domain) = LOWER($2)
		)
	`, r.accountTable)
	if err := tx.QueryRow(ctx, accountQuery, sourceUsername, sourceDomain).Scan(&accountConflict); err != nil {
		return fmt.Errorf("check account collision: %w", err)
	}
	if accountConflict {
		return ErrAliasConflict
	}

	// 4. Check whether an alias with this source address already exists.
	var existingDestUser, existingDestDomain string
	aliasCheckQuery := fmt.Sprintf(`
		SELECT destination_username, destination_domain
		FROM %s
		WHERE LOWER(source_username) = LOWER($1) AND LOWER(source_domain) = LOWER($2)
		LIMIT 1
	`, r.aliasesTable)
	err = tx.QueryRow(ctx, aliasCheckQuery, sourceUsername, sourceDomain).Scan(&existingDestUser, &existingDestDomain)
	if err == nil {
		if strings.EqualFold(existingDestUser, destUsername) && strings.EqualFold(existingDestDomain, destDomain) {
			return ErrAliasExists
		}
		return ErrAliasConflict
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("check alias collision: %w", err)
	}

	// 5. Insert the new alias matching the vmail.aliases schema.
	insertQuery := fmt.Sprintf(`
		INSERT INTO %s (source_username, source_domain, destination_username, destination_domain, enabled)
		VALUES ($1, $2, $3, $4, true)
	`, r.aliasesTable)
	if _, err := tx.Exec(ctx, insertQuery, sourceUsername, sourceDomain, destUsername, destDomain); err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return ErrAliasExists
		}
		return fmt.Errorf("insert alias: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit alias transaction: %w", err)
	}
	return nil
}

// SetAliasEnabled updates the enabled flag of a single alias owned by the given
// account whose source_username starts with the account's configured prefix.
func (r *Repository) SetAliasEnabled(ctx context.Context, id int64, destUsername, destDomain, prefix string, enabled bool) (*Alias, error) {
	cleanPrefix := strings.TrimSpace(prefix)
	if id <= 0 || cleanPrefix == "" {
		return nil, ErrAliasNotFound
	}

	query := fmt.Sprintf(`
		UPDATE %s
		SET enabled = $1
		WHERE id = $2
		  AND LOWER(destination_username) = LOWER($3)
		  AND LOWER(destination_domain) = LOWER($4)
		  AND source_username IS NOT NULL
		  AND LEFT(LOWER(source_username), CHAR_LENGTH($5)) = LOWER($5)
		RETURNING id, source_username, source_domain, destination_username, destination_domain, enabled
	`, r.aliasesTable)

	var a Alias
	err := r.pool.QueryRow(ctx, query, enabled, id, destUsername, destDomain, cleanPrefix).Scan(
		&a.ID,
		&a.SourceUsername,
		&a.SourceDomain,
		&a.DestinationUsername,
		&a.DestinationDomain,
		&a.Enabled,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrAliasNotFound
		}
		return nil, fmt.Errorf("update alias enabled: %w", err)
	}
	return &a, nil
}

// DeleteAlias permanently removes a single alias owned by the given account
// whose source_username starts with the account's configured prefix.
func (r *Repository) DeleteAlias(ctx context.Context, id int64, destUsername, destDomain, prefix string) (*Alias, error) {
	cleanPrefix := strings.TrimSpace(prefix)
	if id <= 0 || cleanPrefix == "" {
		return nil, ErrAliasNotFound
	}

	query := fmt.Sprintf(`
		DELETE FROM %s
		WHERE id = $1
		  AND LOWER(destination_username) = LOWER($2)
		  AND LOWER(destination_domain) = LOWER($3)
		  AND source_username IS NOT NULL
		  AND LEFT(LOWER(source_username), CHAR_LENGTH($4)) = LOWER($4)
		RETURNING id, source_username, source_domain, destination_username, destination_domain, enabled
	`, r.aliasesTable)

	var a Alias
	err := r.pool.QueryRow(ctx, query, id, destUsername, destDomain, cleanPrefix).Scan(
		&a.ID,
		&a.SourceUsername,
		&a.SourceDomain,
		&a.DestinationUsername,
		&a.DestinationDomain,
		&a.Enabled,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrAliasNotFound
		}
		return nil, fmt.Errorf("delete alias: %w", err)
	}
	return &a, nil
}

// ListAccounts returns all mail accounts sorted alphabetically by email address.
// Password hashes and raw TOTP secrets are intentionally omitted.
func (r *Repository) ListAccounts(ctx context.Context) ([]Account, error) {
	query := fmt.Sprintf(`
		SELECT id, username, domain, COALESCE(quota, 0), COALESCE(enabled, false), COALESCE(sendonly, false), COALESCE(prefix, ''), COALESCE(admin, false), COALESCE(must_change_password, false), (BTRIM(COALESCE(totp_secret, '')) <> ''), max_aliases
		FROM %s
		ORDER BY LOWER(username) ASC, LOWER(domain) ASC, id ASC
	`, r.accountTable)

	rows, err := r.pool.Query(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("list accounts: %w", err)
	}
	defer rows.Close()

	var accounts []Account
	for rows.Next() {
		var acc Account
		var maxAliases *int
		if err := rows.Scan(
			&acc.ID,
			&acc.Username,
			&acc.Domain,
			&acc.Quota,
			&acc.Enabled,
			&acc.SendOnly,
			&acc.Prefix,
			&acc.Admin,
			&acc.MustChangePassword,
			&acc.TOTPEnabled,
			&maxAliases,
		); err != nil {
			return nil, fmt.Errorf("scan account: %w", err)
		}
		acc.MaxAliases = r.resolveMaxAliases(maxAliases)
		accounts = append(accounts, acc)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate accounts: %w", err)
	}
	return accounts, nil
}

// GetAccountRecordByID fetches an account row by primary key for admin editing.
// Password hashes and raw TOTP secrets are intentionally omitted.
func (r *Repository) GetAccountRecordByID(ctx context.Context, id int64) (*Account, error) {
	if id <= 0 {
		return nil, ErrAccountNotFound
	}
	query := fmt.Sprintf(`
		SELECT id, username, domain, COALESCE(quota, 0), COALESCE(enabled, false), COALESCE(sendonly, false), COALESCE(prefix, ''), COALESCE(admin, false), COALESCE(must_change_password, false), (BTRIM(COALESCE(totp_secret, '')) <> ''), max_aliases
		FROM %s
		WHERE id = $1
		LIMIT 1
	`, r.accountTable)

	var acc Account
	var maxAliases *int
	err := r.pool.QueryRow(ctx, query, id).Scan(
		&acc.ID,
		&acc.Username,
		&acc.Domain,
		&acc.Quota,
		&acc.Enabled,
		&acc.SendOnly,
		&acc.Prefix,
		&acc.Admin,
		&acc.MustChangePassword,
		&acc.TOTPEnabled,
		&maxAliases,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrAccountNotFound
		}
		return nil, fmt.Errorf("query account record by id: %w", err)
	}
	acc.MaxAliases = r.resolveMaxAliases(maxAliases)
	return &acc, nil
}

// CreateAccount inserts a new mail account after verifying the target domain
// and checking for duplicate (username, domain) tuples.
func (r *Repository) CreateAccount(ctx context.Context, acc Account) (*Account, error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("begin create account transaction: %w", err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck

	canonicalDomain, err := r.resolveDomainTx(ctx, tx, acc.Domain)
	if err != nil {
		return nil, err
	}

	var exists bool
	existsQuery := fmt.Sprintf(`
		SELECT EXISTS (
			SELECT 1 FROM %s
			WHERE LOWER(username) = LOWER($1) AND LOWER(domain) = LOWER($2)
		)
	`, r.accountTable)
	if err := tx.QueryRow(ctx, existsQuery, acc.Username, canonicalDomain).Scan(&exists); err != nil {
		return nil, fmt.Errorf("check account uniqueness: %w", err)
	}
	if exists {
		return nil, ErrAccountExists
	}

	insertQuery := fmt.Sprintf(`
		INSERT INTO %s (username, domain, password, quota, enabled, sendonly, prefix, max_aliases, admin, must_change_password)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
		RETURNING id, username, domain, COALESCE(quota, 0), COALESCE(enabled, false), COALESCE(sendonly, false), COALESCE(prefix, ''), COALESCE(admin, false), COALESCE(must_change_password, false), (BTRIM(COALESCE(totp_secret, '')) <> ''), max_aliases
	`, r.accountTable)

	var created Account
	var maxAliases *int
	err = tx.QueryRow(ctx, insertQuery,
		acc.Username,
		canonicalDomain,
		acc.Password,
		acc.Quota,
		acc.Enabled,
		acc.SendOnly,
		acc.Prefix,
		acc.MaxAliases,
		acc.Admin,
		acc.MustChangePassword,
	).Scan(
		&created.ID,
		&created.Username,
		&created.Domain,
		&created.Quota,
		&created.Enabled,
		&created.SendOnly,
		&created.Prefix,
		&created.Admin,
		&created.MustChangePassword,
		&created.TOTPEnabled,
		&maxAliases,
	)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) {
			switch pgErr.Code {
			case "23505":
				return nil, ErrAccountExists
			case "23503":
				return nil, ErrDomainNotFound
			}
		}
		return nil, fmt.Errorf("insert account: %w", err)
	}
	created.MaxAliases = r.resolveMaxAliases(maxAliases)

	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("commit create account transaction: %w", err)
	}
	return &created, nil
}

// UpdateAccount modifies an existing account row. When updatePassword is false,
// the existing stored password hash is preserved.
func (r *Repository) UpdateAccount(ctx context.Context, acc Account, updatePassword bool) (*Account, error) {
	if acc.ID <= 0 {
		return nil, ErrAccountNotFound
	}

	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("begin update account transaction: %w", err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck

	canonicalDomain, err := r.resolveDomainTx(ctx, tx, acc.Domain)
	if err != nil {
		return nil, err
	}

	var exists bool
	existsQuery := fmt.Sprintf(`
		SELECT EXISTS (
			SELECT 1 FROM %s
			WHERE LOWER(username) = LOWER($1) AND LOWER(domain) = LOWER($2) AND id <> $3
		)
	`, r.accountTable)
	if err := tx.QueryRow(ctx, existsQuery, acc.Username, canonicalDomain, acc.ID).Scan(&exists); err != nil {
		return nil, fmt.Errorf("check account uniqueness: %w", err)
	}
	if exists {
		return nil, ErrAccountExists
	}

	var updated Account
	var maxAliases *int
	if updatePassword {
		query := fmt.Sprintf(`
			UPDATE %s
			SET username = $1, domain = $2, password = $3, quota = $4, enabled = $5, sendonly = $6, prefix = $7, max_aliases = $8, admin = $9, must_change_password = $10
			WHERE id = $11
			RETURNING id, username, domain, COALESCE(quota, 0), COALESCE(enabled, false), COALESCE(sendonly, false), COALESCE(prefix, ''), COALESCE(admin, false), COALESCE(must_change_password, false), (BTRIM(COALESCE(totp_secret, '')) <> ''), max_aliases
		`, r.accountTable)
		err = tx.QueryRow(ctx, query,
			acc.Username,
			canonicalDomain,
			acc.Password,
			acc.Quota,
			acc.Enabled,
			acc.SendOnly,
			acc.Prefix,
			acc.MaxAliases,
			acc.Admin,
			acc.MustChangePassword,
			acc.ID,
		).Scan(
			&updated.ID,
			&updated.Username,
			&updated.Domain,
			&updated.Quota,
			&updated.Enabled,
			&updated.SendOnly,
			&updated.Prefix,
			&updated.Admin,
			&updated.MustChangePassword,
			&updated.TOTPEnabled,
			&maxAliases,
		)
	} else {
		query := fmt.Sprintf(`
			UPDATE %s
			SET username = $1, domain = $2, quota = $3, enabled = $4, sendonly = $5, prefix = $6, max_aliases = $7, admin = $8, must_change_password = $9
			WHERE id = $10
			RETURNING id, username, domain, COALESCE(quota, 0), COALESCE(enabled, false), COALESCE(sendonly, false), COALESCE(prefix, ''), COALESCE(admin, false), COALESCE(must_change_password, false), (BTRIM(COALESCE(totp_secret, '')) <> ''), max_aliases
		`, r.accountTable)
		err = tx.QueryRow(ctx, query,
			acc.Username,
			canonicalDomain,
			acc.Quota,
			acc.Enabled,
			acc.SendOnly,
			acc.Prefix,
			acc.MaxAliases,
			acc.Admin,
			acc.MustChangePassword,
			acc.ID,
		).Scan(
			&updated.ID,
			&updated.Username,
			&updated.Domain,
			&updated.Quota,
			&updated.Enabled,
			&updated.SendOnly,
			&updated.Prefix,
			&updated.Admin,
			&updated.MustChangePassword,
			&updated.TOTPEnabled,
			&maxAliases,
		)
	}
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrAccountNotFound
		}
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) {
			switch pgErr.Code {
			case "23505":
				return nil, ErrAccountExists
			case "23503":
				return nil, ErrDomainNotFound
			}
		}
		return nil, fmt.Errorf("update account: %w", err)
	}
	updated.MaxAliases = r.resolveMaxAliases(maxAliases)

	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("commit update account transaction: %w", err)
	}
	return &updated, nil
}

// DeleteAccount permanently removes an account by primary key.
func (r *Repository) DeleteAccount(ctx context.Context, id int64) (*Account, error) {
	if id <= 0 {
		return nil, ErrAccountNotFound
	}
	query := fmt.Sprintf(`
		DELETE FROM %s
		WHERE id = $1
		RETURNING id, username, domain, COALESCE(quota, 0), COALESCE(enabled, false), COALESCE(sendonly, false), COALESCE(prefix, ''), COALESCE(admin, false), COALESCE(must_change_password, false), max_aliases
	`, r.accountTable)

	var deleted Account
	var maxAliases *int
	err := r.pool.QueryRow(ctx, query, id).Scan(
		&deleted.ID,
		&deleted.Username,
		&deleted.Domain,
		&deleted.Quota,
		&deleted.Enabled,
		&deleted.SendOnly,
		&deleted.Prefix,
		&deleted.Admin,
		&deleted.MustChangePassword,
		&maxAliases,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrAccountNotFound
		}
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23503" {
			return nil, ErrAccountInUse
		}
		return nil, fmt.Errorf("delete account: %w", err)
	}
	deleted.MaxAliases = r.resolveMaxAliases(maxAliases)
	return &deleted, nil
}

// ResetAccountTOTP clears the stored TOTP secret and replay step for an account
// so the user is required to configure a new 2FA authenticator on their next sign-in.
func (r *Repository) ResetAccountTOTP(ctx context.Context, id int64) (*Account, error) {
	if id <= 0 {
		return nil, ErrAccountNotFound
	}
	query := fmt.Sprintf(`
		UPDATE %s
		SET totp_secret = '',
		    totp_last_step = 0
		WHERE id = $1
		RETURNING id, username, domain, COALESCE(quota, 0), COALESCE(enabled, false), COALESCE(sendonly, false), COALESCE(prefix, ''), COALESCE(admin, false), COALESCE(must_change_password, false), (BTRIM(COALESCE(totp_secret, '')) <> ''), max_aliases
	`, r.accountTable)

	var updated Account
	var maxAliases *int
	err := r.pool.QueryRow(ctx, query, id).Scan(
		&updated.ID,
		&updated.Username,
		&updated.Domain,
		&updated.Quota,
		&updated.Enabled,
		&updated.SendOnly,
		&updated.Prefix,
		&updated.Admin,
		&updated.MustChangePassword,
		&updated.TOTPEnabled,
		&maxAliases,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrAccountNotFound
		}
		return nil, fmt.Errorf("reset account totp: %w", err)
	}
	updated.MaxAliases = r.resolveMaxAliases(maxAliases)
	return &updated, nil
}

// ListDomainRecords returns all managed domains with their primary keys sorted alphabetically.
func (r *Repository) ListDomainRecords(ctx context.Context) ([]Domain, error) {
	query := fmt.Sprintf(`
		SELECT id, domain
		FROM %s
		ORDER BY LOWER(domain) ASC, domain ASC, id ASC
	`, r.domainTable)

	rows, err := r.pool.Query(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("list domain records: %w", err)
	}
	defer rows.Close()

	var domains []Domain
	for rows.Next() {
		var d Domain
		if err := rows.Scan(&d.ID, &d.Domain); err != nil {
			return nil, fmt.Errorf("scan domain record: %w", err)
		}
		domains = append(domains, d)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate domain records: %w", err)
	}
	return domains, nil
}

// GetDomainByID fetches a single domain row by primary key.
func (r *Repository) GetDomainByID(ctx context.Context, id int64) (*Domain, error) {
	if id <= 0 {
		return nil, ErrDomainNotFound
	}
	query := fmt.Sprintf(`
		SELECT id, domain
		FROM %s
		WHERE id = $1
		LIMIT 1
	`, r.domainTable)

	var d Domain
	err := r.pool.QueryRow(ctx, query, id).Scan(&d.ID, &d.Domain)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrDomainNotFound
		}
		return nil, fmt.Errorf("query domain by id: %w", err)
	}
	return &d, nil
}

// CreateDomain inserts a new mail domain after verifying case-insensitive uniqueness.
func (r *Repository) CreateDomain(ctx context.Context, domain string) (*Domain, error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("begin create domain transaction: %w", err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck

	var exists bool
	existsQuery := fmt.Sprintf(`SELECT EXISTS (SELECT 1 FROM %s WHERE LOWER(domain) = LOWER($1))`, r.domainTable)
	if err := tx.QueryRow(ctx, existsQuery, domain).Scan(&exists); err != nil {
		return nil, fmt.Errorf("check domain uniqueness: %w", err)
	}
	if exists {
		return nil, ErrDomainExists
	}

	insertQuery := fmt.Sprintf(`
		INSERT INTO %s (domain)
		VALUES ($1)
		RETURNING id, domain
	`, r.domainTable)

	var created Domain
	if err := tx.QueryRow(ctx, insertQuery, domain).Scan(&created.ID, &created.Domain); err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return nil, ErrDomainExists
		}
		return nil, fmt.Errorf("insert domain: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("commit create domain transaction: %w", err)
	}
	return &created, nil
}

// UpdateDomain renames an existing domain if it is not referenced by accounts or aliases.
func (r *Repository) UpdateDomain(ctx context.Context, id int64, domain string) (*Domain, error) {
	if id <= 0 {
		return nil, ErrDomainNotFound
	}
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("begin update domain transaction: %w", err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck

	var existing string
	lockQuery := fmt.Sprintf(`SELECT domain FROM %s WHERE id = $1 FOR UPDATE`, r.domainTable)
	if err := tx.QueryRow(ctx, lockQuery, id).Scan(&existing); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrDomainNotFound
		}
		return nil, fmt.Errorf("lock domain row: %w", err)
	}

	var exists bool
	existsQuery := fmt.Sprintf(`SELECT EXISTS (SELECT 1 FROM %s WHERE LOWER(domain) = LOWER($1) AND id <> $2)`, r.domainTable)
	if err := tx.QueryRow(ctx, existsQuery, domain, id).Scan(&exists); err != nil {
		return nil, fmt.Errorf("check domain uniqueness: %w", err)
	}
	if exists {
		return nil, ErrDomainExists
	}

	if existing != domain {
		inUse, err := r.domainInUseTx(ctx, tx, existing)
		if err != nil {
			return nil, err
		}
		if inUse {
			return nil, ErrDomainInUse
		}
	}

	updateQuery := fmt.Sprintf(`
		UPDATE %s
		SET domain = $1
		WHERE id = $2
		RETURNING id, domain
	`, r.domainTable)

	var updated Domain
	if err := tx.QueryRow(ctx, updateQuery, domain, id).Scan(&updated.ID, &updated.Domain); err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) {
			switch pgErr.Code {
			case "23505":
				return nil, ErrDomainExists
			case "23503":
				return nil, ErrDomainInUse
			}
		}
		return nil, fmt.Errorf("update domain: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("commit update domain transaction: %w", err)
	}
	return &updated, nil
}

// DeleteDomain permanently removes a domain if no accounts or aliases reference it.
func (r *Repository) DeleteDomain(ctx context.Context, id int64) (*Domain, error) {
	if id <= 0 {
		return nil, ErrDomainNotFound
	}
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("begin delete domain transaction: %w", err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck

	var existing string
	lockQuery := fmt.Sprintf(`SELECT domain FROM %s WHERE id = $1 FOR UPDATE`, r.domainTable)
	if err := tx.QueryRow(ctx, lockQuery, id).Scan(&existing); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrDomainNotFound
		}
		return nil, fmt.Errorf("lock domain row: %w", err)
	}

	inUse, err := r.domainInUseTx(ctx, tx, existing)
	if err != nil {
		return nil, err
	}
	if inUse {
		return nil, ErrDomainInUse
	}

	deleteQuery := fmt.Sprintf(`
		DELETE FROM %s
		WHERE id = $1
		RETURNING id, domain
	`, r.domainTable)

	var deleted Domain
	if err := tx.QueryRow(ctx, deleteQuery, id).Scan(&deleted.ID, &deleted.Domain); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrDomainNotFound
		}
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23503" {
			return nil, ErrDomainInUse
		}
		return nil, fmt.Errorf("delete domain: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("commit delete domain transaction: %w", err)
	}
	return &deleted, nil
}

// ListAllAliases returns all rows in vmail.aliases sorted alphabetically by source and destination.
func (r *Repository) ListAllAliases(ctx context.Context) ([]Alias, error) {
	query := fmt.Sprintf(`
		SELECT id, COALESCE(source_username, ''), source_domain, destination_username, destination_domain, COALESCE(enabled, false)
		FROM %s
		ORDER BY LOWER(COALESCE(source_username, '')) ASC, LOWER(source_domain) ASC, LOWER(destination_username) ASC, LOWER(destination_domain) ASC, id ASC
	`, r.aliasesTable)

	rows, err := r.pool.Query(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("list all aliases: %w", err)
	}
	defer rows.Close()

	var aliases []Alias
	for rows.Next() {
		var a Alias
		if err := rows.Scan(
			&a.ID,
			&a.SourceUsername,
			&a.SourceDomain,
			&a.DestinationUsername,
			&a.DestinationDomain,
			&a.Enabled,
		); err != nil {
			return nil, fmt.Errorf("scan alias: %w", err)
		}
		aliases = append(aliases, a)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate aliases: %w", err)
	}
	return aliases, nil
}

// GetAliasByID fetches a single alias row by primary key.
func (r *Repository) GetAliasByID(ctx context.Context, id int64) (*Alias, error) {
	if id <= 0 {
		return nil, ErrAliasNotFound
	}
	query := fmt.Sprintf(`
		SELECT id, COALESCE(source_username, ''), source_domain, destination_username, destination_domain, COALESCE(enabled, false)
		FROM %s
		WHERE id = $1
		LIMIT 1
	`, r.aliasesTable)

	var a Alias
	err := r.pool.QueryRow(ctx, query, id).Scan(
		&a.ID,
		&a.SourceUsername,
		&a.SourceDomain,
		&a.DestinationUsername,
		&a.DestinationDomain,
		&a.Enabled,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrAliasNotFound
		}
		return nil, fmt.Errorf("query alias by id: %w", err)
	}
	return &a, nil
}

// CreateAdminAlias inserts an alias entry without user prefix restrictions.
// An empty SourceUsername is stored as SQL NULL (catch-all alias).
func (r *Repository) CreateAdminAlias(ctx context.Context, alias Alias) (*Alias, error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("begin create admin alias transaction: %w", err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck

	canonicalSourceDomain, err := r.resolveDomainTx(ctx, tx, alias.SourceDomain)
	if err != nil {
		return nil, err
	}

	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, aliasLockKey(alias.SourceUsername, canonicalSourceDomain)); err != nil {
		return nil, fmt.Errorf("acquire alias advisory lock: %w", err)
	}

	var exists bool
	existsQuery := fmt.Sprintf(`
		SELECT EXISTS (
			SELECT 1 FROM %s
			WHERE COALESCE(LOWER(source_username), '') = LOWER($1)
			  AND LOWER(source_domain) = LOWER($2)
			  AND LOWER(destination_username) = LOWER($3)
			  AND LOWER(destination_domain) = LOWER($4)
		)
	`, r.aliasesTable)
	if err := tx.QueryRow(ctx, existsQuery,
		alias.SourceUsername,
		canonicalSourceDomain,
		alias.DestinationUsername,
		alias.DestinationDomain,
	).Scan(&exists); err != nil {
		return nil, fmt.Errorf("check alias uniqueness: %w", err)
	}
	if exists {
		return nil, ErrAliasExists
	}

	insertQuery := fmt.Sprintf(`
		INSERT INTO %s (source_username, source_domain, destination_username, destination_domain, enabled)
		VALUES (NULLIF($1, ''), $2, $3, $4, $5)
		RETURNING id, COALESCE(source_username, ''), source_domain, destination_username, destination_domain, COALESCE(enabled, false)
	`, r.aliasesTable)

	var created Alias
	err = tx.QueryRow(ctx, insertQuery,
		alias.SourceUsername,
		canonicalSourceDomain,
		alias.DestinationUsername,
		alias.DestinationDomain,
		alias.Enabled,
	).Scan(
		&created.ID,
		&created.SourceUsername,
		&created.SourceDomain,
		&created.DestinationUsername,
		&created.DestinationDomain,
		&created.Enabled,
	)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) {
			switch pgErr.Code {
			case "23505":
				return nil, ErrAliasExists
			case "23503":
				return nil, ErrDomainNotFound
			}
		}
		return nil, fmt.Errorf("insert admin alias: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("commit create admin alias transaction: %w", err)
	}
	return &created, nil
}

// UpdateAdminAlias modifies an existing alias row without user prefix restrictions.
func (r *Repository) UpdateAdminAlias(ctx context.Context, alias Alias) (*Alias, error) {
	if alias.ID <= 0 {
		return nil, ErrAliasNotFound
	}
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("begin update admin alias transaction: %w", err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck

	canonicalSourceDomain, err := r.resolveDomainTx(ctx, tx, alias.SourceDomain)
	if err != nil {
		return nil, err
	}

	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, aliasLockKey(alias.SourceUsername, canonicalSourceDomain)); err != nil {
		return nil, fmt.Errorf("acquire alias advisory lock: %w", err)
	}

	var exists bool
	existsQuery := fmt.Sprintf(`
		SELECT EXISTS (
			SELECT 1 FROM %s
			WHERE COALESCE(LOWER(source_username), '') = LOWER($1)
			  AND LOWER(source_domain) = LOWER($2)
			  AND LOWER(destination_username) = LOWER($3)
			  AND LOWER(destination_domain) = LOWER($4)
			  AND id <> $5
		)
	`, r.aliasesTable)
	if err := tx.QueryRow(ctx, existsQuery,
		alias.SourceUsername,
		canonicalSourceDomain,
		alias.DestinationUsername,
		alias.DestinationDomain,
		alias.ID,
	).Scan(&exists); err != nil {
		return nil, fmt.Errorf("check alias uniqueness: %w", err)
	}
	if exists {
		return nil, ErrAliasExists
	}

	updateQuery := fmt.Sprintf(`
		UPDATE %s
		SET source_username = NULLIF($1, ''),
		    source_domain = $2,
		    destination_username = $3,
		    destination_domain = $4,
		    enabled = $5
		WHERE id = $6
		RETURNING id, COALESCE(source_username, ''), source_domain, destination_username, destination_domain, COALESCE(enabled, false)
	`, r.aliasesTable)

	var updated Alias
	err = tx.QueryRow(ctx, updateQuery,
		alias.SourceUsername,
		canonicalSourceDomain,
		alias.DestinationUsername,
		alias.DestinationDomain,
		alias.Enabled,
		alias.ID,
	).Scan(
		&updated.ID,
		&updated.SourceUsername,
		&updated.SourceDomain,
		&updated.DestinationUsername,
		&updated.DestinationDomain,
		&updated.Enabled,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrAliasNotFound
		}
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) {
			switch pgErr.Code {
			case "23505":
				return nil, ErrAliasExists
			case "23503":
				return nil, ErrDomainNotFound
			}
		}
		return nil, fmt.Errorf("update admin alias: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("commit update admin alias transaction: %w", err)
	}
	return &updated, nil
}

// DeleteAdminAlias permanently removes any alias row by primary key.
func (r *Repository) DeleteAdminAlias(ctx context.Context, id int64) (*Alias, error) {
	if id <= 0 {
		return nil, ErrAliasNotFound
	}
	query := fmt.Sprintf(`
		DELETE FROM %s
		WHERE id = $1
		RETURNING id, COALESCE(source_username, ''), source_domain, destination_username, destination_domain, COALESCE(enabled, false)
	`, r.aliasesTable)

	var deleted Alias
	err := r.pool.QueryRow(ctx, query, id).Scan(
		&deleted.ID,
		&deleted.SourceUsername,
		&deleted.SourceDomain,
		&deleted.DestinationUsername,
		&deleted.DestinationDomain,
		&deleted.Enabled,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrAliasNotFound
		}
		return nil, fmt.Errorf("delete admin alias: %w", err)
	}
	return &deleted, nil
}

// HasTLSPoliciesTable verifies whether the configured TLS policies table exists
// in PostgreSQL and is accessible to the current database role.
func (r *Repository) HasTLSPoliciesTable(ctx context.Context) (bool, error) {
	if r.schemaName == "" || r.tlsPoliciesTableName == "" {
		return false, nil
	}
	const query = `
		SELECT EXISTS (
			SELECT 1
			FROM information_schema.tables
			WHERE table_schema = $1
			  AND table_name = $2
		)
	`
	var exists bool
	if err := r.pool.QueryRow(ctx, query, r.schemaName, r.tlsPoliciesTableName).Scan(&exists); err != nil {
		return false, fmt.Errorf("check tls policies table existence: %w", err)
	}
	return exists, nil
}

// ListTLSPolicies returns all Postfix TLS policy entries sorted alphabetically by domain.
func (r *Repository) ListTLSPolicies(ctx context.Context) ([]TLSPolicy, error) {
	query := fmt.Sprintf(`
		SELECT id, domain, policy::text, COALESCE(params, '')
		FROM %s
		ORDER BY LOWER(LTRIM(domain, '.')) ASC, LOWER(domain) ASC, id ASC
	`, r.tlsPoliciesTable)

	rows, err := r.pool.Query(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("list tls policies: %w", err)
	}
	defer rows.Close()

	var policies []TLSPolicy
	for rows.Next() {
		var p TLSPolicy
		if err := rows.Scan(&p.ID, &p.Domain, &p.Policy, &p.Params); err != nil {
			return nil, fmt.Errorf("scan tls policy: %w", err)
		}
		policies = append(policies, p)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate tls policies: %w", err)
	}
	return policies, nil
}

// GetTLSPolicyByID fetches a single TLS policy row by primary key.
func (r *Repository) GetTLSPolicyByID(ctx context.Context, id int64) (*TLSPolicy, error) {
	if id <= 0 {
		return nil, ErrTLSPolicyNotFound
	}
	query := fmt.Sprintf(`
		SELECT id, domain, policy::text, COALESCE(params, '')
		FROM %s
		WHERE id = $1
		LIMIT 1
	`, r.tlsPoliciesTable)

	var p TLSPolicy
	err := r.pool.QueryRow(ctx, query, id).Scan(&p.ID, &p.Domain, &p.Policy, &p.Params)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrTLSPolicyNotFound
		}
		return nil, fmt.Errorf("query tls policy by id: %w", err)
	}
	return &p, nil
}

// CreateTLSPolicy inserts a new recipient domain TLS policy after checking uniqueness.
func (r *Repository) CreateTLSPolicy(ctx context.Context, p TLSPolicy) (*TLSPolicy, error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("begin create tls policy transaction: %w", err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck

	var exists bool
	existsQuery := fmt.Sprintf(`SELECT EXISTS (SELECT 1 FROM %s WHERE LOWER(domain) = LOWER($1))`, r.tlsPoliciesTable)
	if err := tx.QueryRow(ctx, existsQuery, p.Domain).Scan(&exists); err != nil {
		return nil, fmt.Errorf("check tls policy uniqueness: %w", err)
	}
	if exists {
		return nil, ErrTLSPolicyExists
	}

	insertQuery := fmt.Sprintf(`
		INSERT INTO %s (domain, policy, params)
		VALUES ($1, $2, NULLIF($3, ''))
		RETURNING id, domain, policy::text, COALESCE(params, '')
	`, r.tlsPoliciesTable)

	var created TLSPolicy
	if err := tx.QueryRow(ctx, insertQuery, p.Domain, p.Policy, p.Params).Scan(
		&created.ID,
		&created.Domain,
		&created.Policy,
		&created.Params,
	); err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return nil, ErrTLSPolicyExists
		}
		return nil, fmt.Errorf("insert tls policy: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("commit create tls policy transaction: %w", err)
	}
	return &created, nil
}

// UpdateTLSPolicy modifies an existing TLS policy entry.
func (r *Repository) UpdateTLSPolicy(ctx context.Context, p TLSPolicy) (*TLSPolicy, error) {
	if p.ID <= 0 {
		return nil, ErrTLSPolicyNotFound
	}
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("begin update tls policy transaction: %w", err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck

	var exists bool
	existsQuery := fmt.Sprintf(`SELECT EXISTS (SELECT 1 FROM %s WHERE LOWER(domain) = LOWER($1) AND id <> $2)`, r.tlsPoliciesTable)
	if err := tx.QueryRow(ctx, existsQuery, p.Domain, p.ID).Scan(&exists); err != nil {
		return nil, fmt.Errorf("check tls policy uniqueness: %w", err)
	}
	if exists {
		return nil, ErrTLSPolicyExists
	}

	updateQuery := fmt.Sprintf(`
		UPDATE %s
		SET domain = $1,
		    policy = $2,
		    params = NULLIF($3, '')
		WHERE id = $4
		RETURNING id, domain, policy::text, COALESCE(params, '')
	`, r.tlsPoliciesTable)

	var updated TLSPolicy
	if err := tx.QueryRow(ctx, updateQuery, p.Domain, p.Policy, p.Params, p.ID).Scan(
		&updated.ID,
		&updated.Domain,
		&updated.Policy,
		&updated.Params,
	); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrTLSPolicyNotFound
		}
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return nil, ErrTLSPolicyExists
		}
		return nil, fmt.Errorf("update tls policy: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("commit update tls policy transaction: %w", err)
	}
	return &updated, nil
}

// DeleteTLSPolicy permanently removes a TLS policy entry by primary key.
func (r *Repository) DeleteTLSPolicy(ctx context.Context, id int64) (*TLSPolicy, error) {
	if id <= 0 {
		return nil, ErrTLSPolicyNotFound
	}
	query := fmt.Sprintf(`
		DELETE FROM %s
		WHERE id = $1
		RETURNING id, domain, policy::text, COALESCE(params, '')
	`, r.tlsPoliciesTable)

	var deleted TLSPolicy
	if err := r.pool.QueryRow(ctx, query, id).Scan(
		&deleted.ID,
		&deleted.Domain,
		&deleted.Policy,
		&deleted.Params,
	); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrTLSPolicyNotFound
		}
		return nil, fmt.Errorf("delete tls policy: %w", err)
	}
	return &deleted, nil
}

func (r *Repository) resolveDomainTx(ctx context.Context, tx pgx.Tx, domain string) (string, error) {
	query := fmt.Sprintf(`SELECT domain FROM %s WHERE LOWER(domain) = LOWER($1) LIMIT 1`, r.domainTable)
	var canonical string
	if err := tx.QueryRow(ctx, query, domain).Scan(&canonical); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return "", ErrDomainNotFound
		}
		return "", fmt.Errorf("resolve domain: %w", err)
	}
	return canonical, nil
}

func (r *Repository) domainInUseTx(ctx context.Context, tx pgx.Tx, domain string) (bool, error) {
	var usedByAccount bool
	accQuery := fmt.Sprintf(`SELECT EXISTS (SELECT 1 FROM %s WHERE LOWER(domain) = LOWER($1))`, r.accountTable)
	if err := tx.QueryRow(ctx, accQuery, domain).Scan(&usedByAccount); err != nil {
		return false, fmt.Errorf("check account domain references: %w", err)
	}
	if usedByAccount {
		return true, nil
	}

	var usedByAlias bool
	aliasQuery := fmt.Sprintf(`SELECT EXISTS (SELECT 1 FROM %s WHERE LOWER(source_domain) = LOWER($1))`, r.aliasesTable)
	if err := tx.QueryRow(ctx, aliasQuery, domain).Scan(&usedByAlias); err != nil {
		return false, fmt.Errorf("check alias domain references: %w", err)
	}
	return usedByAlias, nil
}

// ParseEmail splits a login identifier like "alex.meier@example.net" into
// normalized (username, domain) parts.
func ParseEmail(raw string) (username, domain string, err error) {
	cleaned := strings.ToLower(strings.TrimSpace(raw))
	if cleaned == "" || strings.ContainsAny(cleaned, " \t\r\n") {
		return "", "", ErrInvalidEmail
	}
	parts := strings.Split(cleaned, "@")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", "", ErrInvalidEmail
	}
	if len(parts[0]) > 64 || len(parts[1]) > 255 {
		return "", "", ErrInvalidEmail
	}
	return parts[0], parts[1], nil
}

var (
	aliasSuffixPattern      = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9._-]*[a-z0-9])?$`)
	destUsernamePattern     = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9._+-]*[a-z0-9])?$`)
	prefixPattern           = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]*$`)
	domainLabelPattern      = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
	allDigitsPattern        = regexp.MustCompile(`^[0-9]+$`)
)

// ValidateUsername normalizes and validates an account username or alias source local-part.
func ValidateUsername(raw string) (string, error) {
	clean := strings.ToLower(strings.TrimSpace(raw))
	if clean == "" || len(clean) > 64 {
		return "", ErrInvalidUsername
	}
	if !aliasSuffixPattern.MatchString(clean) || strings.Contains(clean, "..") {
		return "", ErrInvalidUsername
	}
	return clean, nil
}

// ValidateDestinationUsername normalizes and validates an alias destination local-part
// (also permitting '+' sub-addressing for external forwarding targets).
func ValidateDestinationUsername(raw string) (string, error) {
	clean := strings.ToLower(strings.TrimSpace(raw))
	if clean == "" || len(clean) > 64 {
		return "", ErrInvalidUsername
	}
	if !destUsernamePattern.MatchString(clean) || strings.Contains(clean, "..") {
		return "", ErrInvalidUsername
	}
	return clean, nil
}

// ValidateDomain normalizes and validates a DNS mail domain name (<= 255 chars).
func ValidateDomain(raw string) (string, error) {
	clean := strings.ToLower(strings.TrimSpace(raw))
	if clean == "" || len(clean) > 255 || strings.HasPrefix(clean, ".") || strings.HasSuffix(clean, ".") {
		return "", ErrInvalidDomain
	}
	labels := strings.Split(clean, ".")
	if len(labels) < 2 {
		return "", ErrInvalidDomain
	}
	for _, label := range labels {
		if !domainLabelPattern.MatchString(label) {
			return "", ErrInvalidDomain
		}
	}
	tld := labels[len(labels)-1]
	if len(tld) < 2 || allDigitsPattern.MatchString(tld) {
		return "", ErrInvalidDomain
	}
	return clean, nil
}

// ValidatePrefix normalizes and validates an optional account alias prefix (<= 32 chars).
func ValidatePrefix(raw string) (string, error) {
	clean := strings.ToLower(strings.TrimSpace(raw))
	if clean == "" {
		return "", nil
	}
	if len(clean) > 32 || !prefixPattern.MatchString(clean) || strings.Contains(clean, "..") {
		return "", ErrInvalidPrefix
	}
	return clean, nil
}

// ValidateQuota verifies that a mailbox quota fits PostgreSQL's non-negative 32-bit INTEGER range.
func ValidateQuota(quota int) error {
	if quota < 0 || quota > math.MaxInt32 {
		return ErrInvalidQuota
	}
	return nil
}

// ValidateMaxAliases verifies that a per-user self-service alias limit is in [0, MaxAliasesUpperBound].
func ValidateMaxAliases(maxAliases int) error {
	if maxAliases < 0 || maxAliases > MaxAliasesUpperBound {
		return ErrInvalidMaxAliases
	}
	return nil
}

// ValidateTLSPolicyDomain normalizes and validates a Postfix TLS policy target domain.
// An optional single leading dot (e.g. ".example.org") is permitted for subdomain matching.
func ValidateTLSPolicyDomain(raw string) (string, error) {
	clean := strings.ToLower(strings.TrimSpace(raw))
	if clean == "" || len(clean) > 255 {
		return "", ErrInvalidDomain
	}
	prefix := ""
	rest := clean
	if strings.HasPrefix(clean, ".") {
		prefix = "."
		rest = clean[1:]
	}
	validDom, err := ValidateDomain(rest)
	if err != nil {
		return "", ErrInvalidDomain
	}
	full := prefix + validDom
	if len(full) > 255 {
		return "", ErrInvalidDomain
	}
	return full, nil
}

// ValidateTLSPolicy verifies that policy is one of the allowed Postfix TLS security levels.
func ValidateTLSPolicy(raw string) (string, error) {
	clean := strings.ToLower(strings.TrimSpace(raw))
	for _, allowed := range ValidTLSPolicies {
		if clean == allowed {
			return clean, nil
		}
	}
	return "", ErrInvalidTLSPolicy
}

// ValidateTLSPolicyParams normalizes optional Postfix TLS policy parameters (<= 255 bytes)
// and rejects ASCII control characters to prevent map line injection.
func ValidateTLSPolicyParams(raw string) (string, error) {
	clean := strings.TrimSpace(raw)
	if len(clean) > 255 {
		return "", ErrInvalidTLSParams
	}
	for i := 0; i < len(clean); i++ {
		if clean[i] < 0x20 || clean[i] == 0x7f {
			return "", ErrInvalidTLSParams
		}
	}
	return clean, nil
}

// BuildAndValidateAlias combines the user's mandatory database prefix with the
// requested alias suffix and verifies email local-part rules (<= 64 chars).
func BuildAndValidateAlias(prefix, suffix string) (string, error) {
	cleanPrefix := strings.ToLower(strings.TrimSpace(prefix))
	cleanSuffix := strings.ToLower(strings.TrimSpace(suffix))
	if cleanSuffix == "" {
		return "", ErrInvalidAlias
	}
	if !aliasSuffixPattern.MatchString(cleanSuffix) {
		return "", ErrInvalidAlias
	}
	if strings.Contains(cleanSuffix, "..") {
		return "", ErrInvalidAlias
	}

	full := cleanPrefix + cleanSuffix
	if len(full) == 0 || len(full) > 64 {
		return "", ErrInvalidAlias
	}
	if strings.Contains(full, "..") || strings.HasPrefix(full, ".") || strings.HasSuffix(full, ".") {
		return "", ErrInvalidAlias
	}
	return full, nil
}

// aliasLockKey derives a deterministic, case-insensitive 64-bit advisory lock key
// namespaced to TuxNet-Mail alias creation for the full alias address.
func aliasLockKey(sourceUsername, sourceDomain string) int64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte("tuxnet-mail:alias:"))
	_, _ = h.Write([]byte(strings.ToLower(sourceUsername)))
	_, _ = h.Write([]byte{'@'})
	_, _ = h.Write([]byte(strings.ToLower(sourceDomain)))
	return int64(h.Sum64())
}

// aliasLimitLockKey derives a deterministic, case-insensitive 64-bit advisory
// lock key namespaced to per-user self-service alias quota enforcement.
func aliasLimitLockKey(destUsername, destDomain string) int64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte("tuxnet-mail:alias-limit:"))
	_, _ = h.Write([]byte(strings.ToLower(destUsername)))
	_, _ = h.Write([]byte{'@'})
	_, _ = h.Write([]byte(strings.ToLower(destDomain)))
	return int64(h.Sum64())
}

// schemaInitLockKey derives a deterministic, case-insensitive 64-bit advisory
// lock key namespaced to startup schema/table initialization.
func schemaInitLockKey(schemaName string) int64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte("tuxnet-mail:schema-init:"))
	_, _ = h.Write([]byte(strings.ToLower(schemaName)))
	return int64(h.Sum64())
}
