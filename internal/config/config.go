package config

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

var (
	validSQLIdent       = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]*$`)
	validEmailLocalPart = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9._-]*[a-z0-9])?$`)
	validDomainLabel    = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
	allDigitsRe         = regexp.MustCompile(`^[0-9]+$`)
)

// DefaultMaxUserAliases is the default maximum number of self-service aliases per user.
const DefaultMaxUserAliases = 20

// Config holds all runtime configuration for the TuxNet-Mail web application.
type Config struct {
	ListenAddr string

	// Database connection settings. If DatabaseURL is set it takes precedence;
	// otherwise the individual DB_* fields are assembled into a PostgreSQL URI.
	DatabaseURL string
	DBHost      string
	DBPort      int
	DBName      string
	DBUser      string
	DBPassword  string
	DBSSLMode   string

	// Configurable vmail schema and table names (defaults match CSV structure).
	DBSchema               string
	DBTableAccount         string
	DBTableAliases         string
	DBTableDomain          string
	DBTableTLSPolicies     string
	CreateTLSPoliciesTable bool

	// Initial administrator account created when bootstrapping empty tables.
	InitialAdminEmail    string
	InitialAdminUsername string
	InitialAdminDomain   string
	InitialAdminPassword string

	// Password hashing settings.
	PasswordScheme    string // SHA512-CRYPT (default), ARGON2ID, BLF-CRYPT
	PasswordRounds    int    // Rounds for SHA512-CRYPT (default 5000)
	PasswordMinLength int    // Minimum password length (default 12)

	// Session and security settings.
	SessionSecret          []byte
	SessionSecretEphemeral bool
	SessionTTL             time.Duration
	CookieSecure           bool
	TrustProxyHeaders      bool
	AllowSendOnlyLogin     bool
	RequireAliasPrefix     bool
	MaxUserAliases         int

	// Two-factor authentication (TOTP) settings.
	TOTPIssuer        string
	TOTPEncryptionKey []byte

	// Login rate limiting.
	LoginRateLimitMax    int
	LoginRateLimitWindow time.Duration

	// Logging.
	LogFormat string // text or json
	LogLevel  string // debug, info, warn, error
}

// Load reads configuration from environment variables and validates all values.
func Load() (*Config, error) {
	cfg := &Config{
		ListenAddr:           getEnv("LISTEN_ADDR", ":8080"),
		DatabaseURL:          strings.TrimSpace(os.Getenv("DATABASE_URL")),
		DBHost:               getEnv("DB_HOST", "localhost"),
		DBName:               getEnv("DB_NAME", "vmail"),
		DBUser:               getEnv("DB_USER", "vmail"),
		DBPassword:           os.Getenv("DB_PASSWORD"),
		DBSSLMode:            getEnv("DB_SSLMODE", "prefer"),
		DBSchema:             getEnv("DB_SCHEMA", "vmail"),
		DBTableAccount:       getEnv("DB_TABLE_ACCOUNT", "account"),
		DBTableAliases:       getEnv("DB_TABLE_ALIASES", "aliases"),
		DBTableDomain:          getEnv("DB_TABLE_DOMAIN", "domain"),
		DBTableTLSPolicies:     getEnv("DB_TABLE_TLSPOLICIES", "tlspolicies"),
		CreateTLSPoliciesTable: getEnvBool("CREATE_TLSPOLICIES_TABLE", false),
		PasswordScheme:       strings.ToUpper(getEnv("PASSWORD_SCHEME", "SHA512-CRYPT")),
		LogFormat:            strings.ToLower(getEnv("LOG_FORMAT", "text")),
		LogLevel:             strings.ToLower(getEnv("LOG_LEVEL", "info")),
		CookieSecure:         getEnvBool("COOKIE_SECURE", true),
		TrustProxyHeaders:    getEnvBool("TRUST_PROXY_HEADERS", true),
		AllowSendOnlyLogin:   getEnvBool("ALLOW_SENDONLY_LOGIN", false),
		RequireAliasPrefix:   getEnvBool("REQUIRE_ALIAS_PREFIX", true),
		TOTPIssuer:           getEnv("TOTP_ISSUER", "TuxNet-Mail"),
		SessionTTL:           8 * time.Hour,
		LoginRateLimitWindow: time.Minute,
	}

	var err error
	if cfg.DBPort, err = getEnvInt("DB_PORT", 5432); err != nil {
		return nil, err
	}
	if cfg.PasswordRounds, err = getEnvInt("PASSWORD_ROUNDS", 5000); err != nil {
		return nil, err
	}
	if cfg.PasswordMinLength, err = getEnvInt("PASSWORD_MIN_LENGTH", 12); err != nil {
		return nil, err
	}
	if cfg.LoginRateLimitMax, err = getEnvInt("LOGIN_RATE_LIMIT_MAX", 10); err != nil {
		return nil, err
	}
	if cfg.MaxUserAliases, err = getEnvInt("MAX_USER_ALIASES", DefaultMaxUserAliases); err != nil {
		return nil, err
	}

	if ttlRaw := strings.TrimSpace(os.Getenv("SESSION_TTL")); ttlRaw != "" {
		d, parseErr := time.ParseDuration(ttlRaw)
		if parseErr != nil || d <= 0 {
			return nil, fmt.Errorf("invalid SESSION_TTL %q: must be a positive Go duration (e.g. 8h)", ttlRaw)
		}
		cfg.SessionTTL = d
	}

	if winRaw := strings.TrimSpace(os.Getenv("LOGIN_RATE_LIMIT_WINDOW")); winRaw != "" {
		d, parseErr := time.ParseDuration(winRaw)
		if parseErr != nil || d <= 0 {
			return nil, fmt.Errorf("invalid LOGIN_RATE_LIMIT_WINDOW %q: must be a positive duration", winRaw)
		}
		cfg.LoginRateLimitWindow = d
	}

	// Validate SQL identifiers strictly before any query formatting.
	for name, val := range map[string]string{
		"DB_SCHEMA":            cfg.DBSchema,
		"DB_TABLE_ACCOUNT":     cfg.DBTableAccount,
		"DB_TABLE_ALIASES":     cfg.DBTableAliases,
		"DB_TABLE_DOMAIN":      cfg.DBTableDomain,
		"DB_TABLE_TLSPOLICIES": cfg.DBTableTLSPolicies,
	} {
		if !validSQLIdent.MatchString(val) {
			return nil, fmt.Errorf("invalid %s %q: must match %s", name, val, validSQLIdent.String())
		}
	}

	switch cfg.PasswordScheme {
	case "SHA512-CRYPT", "ARGON2ID", "BLF-CRYPT":
	default:
		return nil, fmt.Errorf("unsupported PASSWORD_SCHEME %q: supported values are SHA512-CRYPT, ARGON2ID, BLF-CRYPT", cfg.PasswordScheme)
	}

	if cfg.PasswordRounds < 1000 || cfg.PasswordRounds > 999999999 {
		return nil, fmt.Errorf("invalid PASSWORD_ROUNDS %d: must be between 1000 and 999999999", cfg.PasswordRounds)
	}
	if cfg.PasswordMinLength < 8 || cfg.PasswordMinLength > 128 {
		return nil, fmt.Errorf("invalid PASSWORD_MIN_LENGTH %d: must be between 8 and 128", cfg.PasswordMinLength)
	}
	if cfg.LoginRateLimitMax < 1 {
		return nil, fmt.Errorf("invalid LOGIN_RATE_LIMIT_MAX %d: must be >= 1", cfg.LoginRateLimitMax)
	}
	if cfg.MaxUserAliases < 1 || cfg.MaxUserAliases > 10000 {
		return nil, fmt.Errorf("invalid MAX_USER_ALIASES %d: must be between 1 and 10000", cfg.MaxUserAliases)
	}

	secretRaw := strings.TrimSpace(os.Getenv("SESSION_SECRET"))
	if secretRaw == "" {
		buf := make([]byte, 32)
		if _, err := rand.Read(buf); err != nil {
			return nil, fmt.Errorf("generate ephemeral session secret: %w", err)
		}
		cfg.SessionSecret = buf
		cfg.SessionSecretEphemeral = true
	} else {
		if len(secretRaw) < 32 {
			return nil, fmt.Errorf("SESSION_SECRET must be at least 32 characters long")
		}
		if decoded, decErr := hex.DecodeString(secretRaw); decErr == nil && len(decoded) >= 32 {
			cfg.SessionSecret = decoded
		} else {
			cfg.SessionSecret = []byte(secretRaw)
		}
	}

	if totpKeyRaw := strings.TrimSpace(os.Getenv("TOTP_ENCRYPTION_KEY")); totpKeyRaw != "" {
		if len(totpKeyRaw) < 32 {
			return nil, fmt.Errorf("TOTP_ENCRYPTION_KEY must be at least 32 characters long")
		}
		if decoded, decErr := hex.DecodeString(totpKeyRaw); decErr == nil && len(decoded) >= 32 {
			cfg.TOTPEncryptionKey = decoded
		} else {
			cfg.TOTPEncryptionKey = []byte(totpKeyRaw)
		}
	}

	adminEmailRaw := strings.TrimSpace(os.Getenv("INITIAL_ADMIN_EMAIL"))
	adminPassRaw := os.Getenv("INITIAL_ADMIN_PASSWORD")
	if adminEmailRaw != "" || adminPassRaw != "" {
		if adminEmailRaw == "" {
			return nil, fmt.Errorf("INITIAL_ADMIN_EMAIL must be set when INITIAL_ADMIN_PASSWORD is configured")
		}
		if strings.TrimSpace(adminPassRaw) == "" {
			return nil, fmt.Errorf("INITIAL_ADMIN_PASSWORD must be set when INITIAL_ADMIN_EMAIL is configured")
		}
		adminUser, adminDomain, emailErr := parseAdminEmail(adminEmailRaw)
		if emailErr != nil {
			return nil, fmt.Errorf("invalid INITIAL_ADMIN_EMAIL %q: %w", adminEmailRaw, emailErr)
		}
		if utf8.RuneCountInString(adminPassRaw) < cfg.PasswordMinLength {
			return nil, fmt.Errorf("invalid INITIAL_ADMIN_PASSWORD: must be at least %d characters long (PASSWORD_MIN_LENGTH)", cfg.PasswordMinLength)
		}
		maxPassBytes := 1024
		if cfg.PasswordScheme == "BLF-CRYPT" {
			maxPassBytes = 72
		}
		if len(adminPassRaw) > maxPassBytes {
			return nil, fmt.Errorf("invalid INITIAL_ADMIN_PASSWORD: exceeds maximum length of %d bytes for %s", maxPassBytes, cfg.PasswordScheme)
		}
		cfg.InitialAdminUsername = adminUser
		cfg.InitialAdminDomain = adminDomain
		cfg.InitialAdminEmail = adminUser + "@" + adminDomain
		cfg.InitialAdminPassword = adminPassRaw
	}

	return cfg, nil
}

func parseAdminEmail(raw string) (username, domain string, err error) {
	cleaned := strings.ToLower(strings.TrimSpace(raw))
	if cleaned == "" || strings.ContainsAny(cleaned, " \t\r\n") {
		return "", "", fmt.Errorf("must be a valid email address (e.g. admin@example.net)")
	}
	parts := strings.Split(cleaned, "@")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", "", fmt.Errorf("must be a valid email address (e.g. admin@example.net)")
	}
	local, dom := parts[0], parts[1]
	if len(local) > 64 || !validEmailLocalPart.MatchString(local) || strings.Contains(local, "..") {
		return "", "", fmt.Errorf("invalid email username %q", local)
	}
	if len(dom) > 255 || strings.HasPrefix(dom, ".") || strings.HasSuffix(dom, ".") {
		return "", "", fmt.Errorf("invalid email domain %q", dom)
	}
	labels := strings.Split(dom, ".")
	if len(labels) < 2 {
		return "", "", fmt.Errorf("invalid email domain %q", dom)
	}
	for _, label := range labels {
		if !validDomainLabel.MatchString(label) {
			return "", "", fmt.Errorf("invalid email domain %q", dom)
		}
	}
	tld := labels[len(labels)-1]
	if len(tld) < 2 || allDigitsRe.MatchString(tld) {
		return "", "", fmt.Errorf("invalid email domain %q", dom)
	}
	return local, dom, nil
}

// ConnString returns the PostgreSQL connection URI.
func (c *Config) ConnString() string {
	if c.DatabaseURL != "" {
		return c.DatabaseURL
	}
	u := &url.URL{
		Scheme: "postgres",
		Host:   fmt.Sprintf("%s:%d", c.DBHost, c.DBPort),
		Path:   "/" + c.DBName,
	}
	if c.DBUser != "" {
		if c.DBPassword != "" {
			u.User = url.UserPassword(c.DBUser, c.DBPassword)
		} else {
			u.User = url.User(c.DBUser)
		}
	}
	q := url.Values{}
	if c.DBSSLMode != "" {
		q.Set("sslmode", c.DBSSLMode)
	}
	u.RawQuery = q.Encode()
	return u.String()
}

func getEnv(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func getEnvInt(key string, fallback int) (int, error) {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil {
		return 0, fmt.Errorf("invalid %s %q: %w", key, raw, err)
	}
	return n, nil
}

func getEnvBool(key string, fallback bool) bool {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback
	}
	b, err := strconv.ParseBool(raw)
	if err != nil {
		return fallback
	}
	return b
}
