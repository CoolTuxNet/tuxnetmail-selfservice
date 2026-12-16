package db

import (
	"errors"
	"fmt"
	"math"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

func TestParseEmail(t *testing.T) {
	valid := []struct {
		input    string
		wantUser string
		wantDom  string
	}{
		{"alex.meier@example.net", "alex.meier", "example.net"},
		{"  Clara.Fischer@Example.NET ", "clara.fischer", "example.net"},
	}
	for _, tc := range valid {
		u, d, err := ParseEmail(tc.input)
		if err != nil {
			t.Fatalf("ParseEmail(%q) unexpected error: %v", tc.input, err)
		}
		if u != tc.wantUser || d != tc.wantDom {
			t.Fatalf("ParseEmail(%q) = (%q, %q), want (%q, %q)", tc.input, u, d, tc.wantUser, tc.wantDom)
		}
	}

	invalid := []string{"", "nodomain", "@example.net", "user@", "a@b@c", "user name@example.net"}
	for _, in := range invalid {
		if _, _, err := ParseEmail(in); err == nil {
			t.Fatalf("expected ParseEmail(%q) to fail", in)
		}
	}
}

func TestBuildAndValidateAlias(t *testing.T) {
	valid := []struct {
		prefix string
		suffix string
		want   string
	}{
		{"cf-", "gaming", "cf-gaming"},
		{"am-", "EBooks_2026", "am-ebooks_2026"},
		{"lw-", "shop.example-1", "lw-shop.example-1"},
		{"", "simple", "simple"},
	}
	for _, tc := range valid {
		got, err := BuildAndValidateAlias(tc.prefix, tc.suffix)
		if err != nil {
			t.Fatalf("BuildAndValidateAlias(%q, %q) unexpected error: %v", tc.prefix, tc.suffix, err)
		}
		if got != tc.want {
			t.Fatalf("BuildAndValidateAlias(%q, %q) = %q, want %q", tc.prefix, tc.suffix, got, tc.want)
		}
	}

	invalid := []struct {
		prefix string
		suffix string
	}{
		{"cf-", ""},
		{"cf-", "   "},
		{"cf-", ".leadingdot"},
		{"cf-", "trailingdot."},
		{"cf-", "two..dots"},
		{"cf-", "has@at"},
		{"cf-", "has space"},
		{"cf-", "-leadinghyphen"},
		{"cf-", "abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz012345"},
	}
	for _, tc := range invalid {
		if got, err := BuildAndValidateAlias(tc.prefix, tc.suffix); err == nil {
			t.Fatalf("expected BuildAndValidateAlias(%q, %q) to fail, got %q", tc.prefix, tc.suffix, got)
		}
	}
}

func TestAliasLockKey(t *testing.T) {
	k1 := aliasLockKey("cf-gaming", "example.net")
	k2 := aliasLockKey("CF-Gaming", "Example.NET")
	k3 := aliasLockKey("cf-gaming", "example.com")
	if k1 != k2 {
		t.Fatalf("expected case-insensitive equal lock keys, got %d vs %d", k1, k2)
	}
	if k1 == k3 {
		t.Fatalf("expected distinct lock keys for different domains, got %d", k1)
	}
}

func TestAliasLimitLockKey(t *testing.T) {
	k1 := aliasLimitLockKey("clara.fischer", "example.net")
	k2 := aliasLimitLockKey("Clara.Fischer", "Example.NET")
	k3 := aliasLimitLockKey("alex.meier", "example.net")
	kAddr := aliasLockKey("clara.fischer", "example.net")
	if k1 != k2 {
		t.Fatalf("expected case-insensitive equal alias limit lock keys, got %d vs %d", k1, k2)
	}
	if k1 == k3 {
		t.Fatalf("expected distinct alias limit lock keys for different accounts, got %d", k1)
	}
	if k1 == kAddr {
		t.Fatalf("expected alias limit lock key to be namespaced separately from alias address lock key")
	}
}

func TestValidateUsername(t *testing.T) {
	valid := map[string]string{
		"alex.meier":      "alex.meier",
		" System_Client ": "system_client",
		"a":               "a",
		"info-2026":       "info-2026",
	}
	for in, want := range valid {
		got, err := ValidateUsername(in)
		if err != nil {
			t.Fatalf("ValidateUsername(%q) unexpected error: %v", in, err)
		}
		if got != want {
			t.Fatalf("ValidateUsername(%q) = %q, want %q", in, got, want)
		}
	}

	invalid := []string{
		"",
		"   ",
		".leading",
		"trailing.",
		"two..dots",
		"-leading",
		"trailing-",
		"user@domain",
		"with space",
		"user+tag",
		strings.Repeat("a", 65),
	}
	for _, in := range invalid {
		if got, err := ValidateUsername(in); err == nil {
			t.Fatalf("expected ValidateUsername(%q) to fail, got %q", in, got)
		}
	}
}

func TestValidateDestinationUsername(t *testing.T) {
	got, err := ValidateDestinationUsername(" External+Tag ")
	if err != nil || got != "external+tag" {
		t.Fatalf("ValidateDestinationUsername valid +tag got (%q, %v)", got, err)
	}
	if _, err := ValidateDestinationUsername("+leading"); err == nil {
		t.Fatal("expected leading + to fail ValidateDestinationUsername")
	}
}

func TestValidateDomain(t *testing.T) {
	valid := map[string]string{
		"example.net":      "example.net",
		"  Sub.Example.COM": "sub.example.com",
		"xn--bcher-kva.de": "xn--bcher-kva.de",
	}
	for in, want := range valid {
		got, err := ValidateDomain(in)
		if err != nil {
			t.Fatalf("ValidateDomain(%q) unexpected error: %v", in, err)
		}
		if got != want {
			t.Fatalf("ValidateDomain(%q) = %q, want %q", in, got, want)
		}
	}

	invalid := []string{
		"",
		"localhost",
		".example.net",
		"example.net.",
		"bad..domain.net",
		"-bad.net",
		"bad-.net",
		"192.168.1.1",
		"a.b",
		"bad domain.net",
		"user@example.net",
		strings.Repeat("a", 250) + ".net",
	}
	for _, in := range invalid {
		if got, err := ValidateDomain(in); err == nil {
			t.Fatalf("expected ValidateDomain(%q) to fail, got %q", in, got)
		}
	}
}

func TestValidatePrefix(t *testing.T) {
	valid := map[string]string{
		"":     "",
		"   ":  "",
		"am-":  "am-",
		"CF_":  "cf_",
		"a.b-": "a.b-",
	}
	for in, want := range valid {
		got, err := ValidatePrefix(in)
		if err != nil {
			t.Fatalf("ValidatePrefix(%q) unexpected error: %v", in, err)
		}
		if got != want {
			t.Fatalf("ValidatePrefix(%q) = %q, want %q", in, got, want)
		}
	}

	invalid := []string{
		"-lead",
		".lead",
		"two..dots",
		"bad space",
		"bad@char",
		strings.Repeat("a", 33),
	}
	for _, in := range invalid {
		if got, err := ValidatePrefix(in); err == nil {
			t.Fatalf("expected ValidatePrefix(%q) to fail, got %q", in, got)
		}
	}
}

func TestValidateQuota(t *testing.T) {
	for _, q := range []int{0, 1, 2048, math.MaxInt32} {
		if err := ValidateQuota(q); err != nil {
			t.Fatalf("ValidateQuota(%d) unexpected error: %v", q, err)
		}
	}
	if err := ValidateQuota(-1); err == nil {
		t.Fatal("expected negative quota to fail")
	}
	if math.MaxInt > math.MaxInt32 {
		tooLarge := math.MaxInt32
		tooLarge++
		if err := ValidateQuota(tooLarge); err == nil {
			t.Fatal("expected quota above MaxInt32 to fail")
		}
	}
}

func TestValidateMaxAliasesAndResolve(t *testing.T) {
	for _, n := range []int{0, 1, DefaultMaxAliases, 100, MaxAliasesUpperBound} {
		if err := ValidateMaxAliases(n); err != nil {
			t.Fatalf("ValidateMaxAliases(%d) unexpected error: %v", n, err)
		}
	}
	for _, bad := range []int{-1, -100, MaxAliasesUpperBound + 1} {
		if err := ValidateMaxAliases(bad); err == nil {
			t.Fatalf("expected ValidateMaxAliases(%d) to fail", bad)
		}
	}

	r := &Repository{defaultMaxAliases: DefaultMaxAliases}
	if got := r.resolveMaxAliases(nil); got != DefaultMaxAliases {
		t.Fatalf("resolveMaxAliases(nil) = %d, want %d", got, DefaultMaxAliases)
	}
	zero := 0
	if got := r.resolveMaxAliases(&zero); got != 0 {
		t.Fatalf("resolveMaxAliases(&0) = %d, want 0", got)
	}
	custom := 50
	if got := r.resolveMaxAliases(&custom); got != 50 {
		t.Fatalf("resolveMaxAliases(&50) = %d, want 50", got)
	}
	neg := -5
	if got := r.resolveMaxAliases(&neg); got != 0 {
		t.Fatalf("resolveMaxAliases(&-5) = %d, want 0", got)
	}
	r.SetDefaultMaxAliases(35)
	if got := r.resolveMaxAliases(nil); got != 35 {
		t.Fatalf("resolveMaxAliases(nil) after SetDefaultMaxAliases(35) = %d, want 35", got)
	}
}

func TestPlannedTableCreatesAndDDL(t *testing.T) {
	r := &Repository{
		schemaName:           "custom_mail",
		domainTableName:      "domains",
		accountTableName:     "accounts",
		aliasesTableName:     "aliases",
		tlsPoliciesTableName: "tlspolicies",
		domainTable:          `"custom_mail"."domains"`,
		accountTable:         `"custom_mail"."accounts"`,
		aliasesTable:         `"custom_mail"."aliases"`,
		tlsPoliciesTable:     `"custom_mail"."tlspolicies"`,
		defaultMaxAliases:    DefaultMaxAliases,
	}

	if got := schemaDDL(r.schemaName); got != `CREATE SCHEMA IF NOT EXISTS "custom_mail"` {
		t.Fatalf("schemaDDL() = %q", got)
	}

	// 1. Empty database with createTLSPolicies=false creates only domain -> account -> aliases.
	plansCore := r.plannedTableCreates(map[string]bool{}, false)
	if len(plansCore) != 3 {
		t.Fatalf("plannedTableCreates(empty, false) len = %d, want 3", len(plansCore))
	}
	wantCoreNames := []string{"domains", "accounts", "aliases"}
	for i, want := range wantCoreNames {
		if plansCore[i].name != want {
			t.Fatalf("plansCore[%d].name = %q, want %q", i, plansCore[i].name, want)
		}
	}
	if !strings.Contains(plansCore[0].ddl, `CREATE TABLE IF NOT EXISTS "custom_mail"."domains"`) {
		t.Fatalf("unexpected domain DDL: %s", plansCore[0].ddl)
	}
	for _, wantSub := range []string{
		`CREATE TABLE IF NOT EXISTS "custom_mail"."accounts"`,
		`REFERENCES "custom_mail"."domains" (domain)`,
		`max_aliases          INTEGER`,
		`DEFAULT 20`,
		`admin                BOOLEAN`,
		`must_change_password BOOLEAN`,
		`totp_secret          VARCHAR(255)`,
		`totp_last_step       BIGINT`,
	} {
		if !strings.Contains(plansCore[1].ddl, wantSub) {
			t.Fatalf("account DDL missing %q:\n%s", wantSub, plansCore[1].ddl)
		}
	}
	if !strings.Contains(plansCore[2].ddl, `REFERENCES "custom_mail"."domains" (domain)`) {
		t.Fatalf("aliases DDL missing domain FK:\n%s", plansCore[2].ddl)
	}

	// 2. Empty database with createTLSPolicies=true also creates tlspolicies with all 8 policy levels.
	plansAll := r.plannedTableCreates(map[string]bool{}, true)
	if len(plansAll) != 4 || plansAll[3].name != "tlspolicies" {
		t.Fatalf("plannedTableCreates(empty, true) = %+v, want 4 tables ending with tlspolicies", plansAll)
	}
	for _, level := range ValidTLSPolicies {
		if !strings.Contains(plansAll[3].ddl, "'"+level+"'") {
			t.Fatalf("tlspolicies DDL missing policy level %q:\n%s", level, plansAll[3].ddl)
		}
	}

	// 3. Existing core tables with createTLSPolicies=false plans zero tables.
	coreExisting := map[string]bool{"domains": true, "accounts": true, "aliases": true}
	if got := r.plannedTableCreates(coreExisting, false); len(got) != 0 {
		t.Fatalf("plannedTableCreates(coreExisting, false) len = %d, want 0", len(got))
	}

	// 4. Existing core tables with createTLSPolicies=true plans only tlspolicies.
	plansTLSOnly := r.plannedTableCreates(coreExisting, true)
	if len(plansTLSOnly) != 1 || plansTLSOnly[0].name != "tlspolicies" {
		t.Fatalf("plannedTableCreates(coreExisting, true) = %+v, want [tlspolicies]", plansTLSOnly)
	}

	// 5. All tables existing plans zero tables regardless of createTLSPolicies.
	allExisting := map[string]bool{"domains": true, "accounts": true, "aliases": true, "tlspolicies": true}
	if got := r.plannedTableCreates(allExisting, true); len(got) != 0 {
		t.Fatalf("plannedTableCreates(allExisting, true) len = %d, want 0", len(got))
	}
}

func TestSchemaInitLockKey(t *testing.T) {
	k1 := schemaInitLockKey("vmail")
	k2 := schemaInitLockKey("VMAIL")
	k3 := schemaInitLockKey("other_schema")
	if k1 != k2 {
		t.Fatalf("expected case-insensitive equal schema init lock keys, got %d vs %d", k1, k2)
	}
	if k1 == k3 {
		t.Fatalf("expected distinct schema init lock keys for different schemas, got %d", k1)
	}
}

func TestValidateInitialAdminAndSeedSQL(t *testing.T) {
	invalidCases := []*InitialAdmin{
		nil,
		{},
		{Username: "", Domain: "example.net", PasswordHash: "{SHA512-CRYPT}$6$hash"},
		{Username: "bad user", Domain: "example.net", PasswordHash: "{SHA512-CRYPT}$6$hash"},
		{Username: "admin", Domain: "localhost", PasswordHash: "{SHA512-CRYPT}$6$hash"},
		{Username: "admin", Domain: "example.net", PasswordHash: ""},
		{Username: "admin", Domain: "example.net", PasswordHash: "   "},
	}
	for i, tc := range invalidCases {
		if _, _, _, err := validateInitialAdmin(tc); !errors.Is(err, ErrInitialAdminRequired) {
			t.Fatalf("case %d: validateInitialAdmin(%+v) err = %v, want ErrInitialAdminRequired", i, tc, err)
		}
	}

	u, d, pw, err := validateInitialAdmin(&InitialAdmin{
		Username:     " Admin.User ",
		Domain:       " Example.NET ",
		PasswordHash: " {SHA512-CRYPT}$6$hash ",
	})
	if err != nil {
		t.Fatalf("validateInitialAdmin valid case unexpected error: %v", err)
	}
	if u != "admin.user" || d != "example.net" || pw != "{SHA512-CRYPT}$6$hash" {
		t.Fatalf("validateInitialAdmin got (%q, %q, %q)", u, d, pw)
	}

	domSQL := seedDomainSQL(`"vmail"."domains"`)
	if !strings.Contains(domSQL, `INSERT INTO "vmail"."domains" (domain) VALUES ($1) ON CONFLICT (domain) DO NOTHING`) {
		t.Fatalf("unexpected seedDomainSQL: %s", domSQL)
	}
	accSQL := seedInitialAdminSQL(`"vmail"."accounts"`)
	for _, wantSub := range []string{
		`INSERT INTO "vmail"."accounts" (username, domain, password, quota, enabled, sendonly, prefix, max_aliases, admin, must_change_password, totp_secret, totp_last_step)`,
		`VALUES ($1, $2, $3, 0, true, false, '', $4, true, true, '', 0)`,
		`ON CONFLICT (username, domain) DO NOTHING`,
	} {
		if !strings.Contains(accSQL, wantSub) {
			t.Fatalf("seedInitialAdminSQL missing %q:\n%s", wantSub, accSQL)
		}
	}
}

func TestValidateBackupSnapshotAndDBNotFound(t *testing.T) {
	validSnap := func() *BackupSnapshot {
		return &BackupSnapshot{
			FormatVersion: BackupFormatVersion,
			Schema:        "vmail",
			Domains:       []Domain{{ID: 1, Domain: "example.net"}},
			Accounts: []Account{{
				ID:         1,
				Username:   "alex.meier",
				Domain:     "example.net",
				Password:   "{SHA512-CRYPT}$6$salt$hash",
				Quota:      2048,
				Enabled:    true,
				Prefix:     "am-",
				MaxAliases: 20,
				Admin:      true,
			}},
			Aliases: []Alias{{
				ID:                  1,
				SourceUsername:      "am-test",
				SourceDomain:        "example.net",
				DestinationUsername: "alex.meier",
				DestinationDomain:   "example.net",
				Enabled:             true,
			}},
			HasTLSPolicies: true,
			TLSPolicies:    []TLSPolicy{{ID: 1, Domain: "gmx.de", Policy: "encrypt"}},
		}
	}

	if err := ValidateBackupSnapshot(validSnap()); err != nil {
		t.Fatalf("ValidateBackupSnapshot(valid) unexpected error: %v", err)
	}

	noTLS := validSnap()
	noTLS.HasTLSPolicies = false
	noTLS.TLSPolicies = nil
	if err := ValidateBackupSnapshot(noTLS); err != nil {
		t.Fatalf("ValidateBackupSnapshot(noTLS) unexpected error: %v", err)
	}

	badCases := []struct {
		name   string
		mutate func(s *BackupSnapshot) *BackupSnapshot
	}{
		{"nil", func(_ *BackupSnapshot) *BackupSnapshot { return nil }},
		{"bad_version", func(s *BackupSnapshot) *BackupSnapshot { s.FormatVersion = 99; return s }},
		{"dup_domain", func(s *BackupSnapshot) *BackupSnapshot {
			s.Domains = append(s.Domains, Domain{ID: 2, Domain: "EXAMPLE.NET"})
			return s
		}},
		{"account_missing_domain", func(s *BackupSnapshot) *BackupSnapshot {
			s.Accounts[0].Domain = "missing.org"
			return s
		}},
		{"account_empty_password", func(s *BackupSnapshot) *BackupSnapshot {
			s.Accounts[0].Password = ""
			return s
		}},
		{"account_negative_totp_last_step", func(s *BackupSnapshot) *BackupSnapshot {
			s.Accounts[0].TOTPLastStep = -1
			return s
		}},
		{"alias_missing_source_domain", func(s *BackupSnapshot) *BackupSnapshot {
			s.Aliases[0].SourceDomain = "missing.org"
			return s
		}},
		{"tls_policies_when_disabled", func(s *BackupSnapshot) *BackupSnapshot {
			s.HasTLSPolicies = false
			return s
		}},
		{"bad_tls_policy_level", func(s *BackupSnapshot) *BackupSnapshot {
			s.TLSPolicies[0].Policy = "bogus"
			return s
		}},
	}
	for _, tc := range badCases {
		if err := ValidateBackupSnapshot(tc.mutate(validSnap())); !errors.Is(err, ErrInvalidBackupData) {
			t.Fatalf("case %s: err = %v, want ErrInvalidBackupData", tc.name, err)
		}
	}

	if !isDatabaseNotFoundErr(ErrDatabaseNotFound) {
		t.Fatal("expected ErrDatabaseNotFound to match isDatabaseNotFoundErr")
	}
	if !isDatabaseNotFoundErr(fmt.Errorf("connect: %w", &pgconn.PgError{Code: "3D000"})) {
		t.Fatal("expected PG SQLSTATE 3D000 to match isDatabaseNotFoundErr")
	}
	if isDatabaseNotFoundErr(&pgconn.PgError{Code: "23505"}) {
		t.Fatal("did not expect PG SQLSTATE 23505 to match isDatabaseNotFoundErr")
	}
}

func TestValidateTLSPolicyFields(t *testing.T) {
	// Valid recipient domains (exact and Postfix leading-dot subdomain wildcard).
	validDomains := map[string]string{
		"gmx.de":        "gmx.de",
		"  .GMX.DE  ":   ".gmx.de",
		"sub.web.de":    "sub.web.de",
		".sub.mail.org": ".sub.mail.org",
	}
	for in, want := range validDomains {
		got, err := ValidateTLSPolicyDomain(in)
		if err != nil || got != want {
			t.Fatalf("ValidateTLSPolicyDomain(%q) = (%q, %v), want (%q, nil)", in, got, err, want)
		}
	}
	for _, bad := range []string{"", ".", "..gmx.de", "gmx.de.", "localhost", "user@gmx.de", "gmx de"} {
		if got, err := ValidateTLSPolicyDomain(bad); err == nil {
			t.Fatalf("expected ValidateTLSPolicyDomain(%q) to fail, got %q", bad, got)
		}
	}

	// Valid TLS policy levels.
	for _, p := range ValidTLSPolicies {
		got, err := ValidateTLSPolicy(" " + strings.ToUpper(p) + " ")
		if err != nil || got != p {
			t.Fatalf("ValidateTLSPolicy(%q) = (%q, %v), want (%q, nil)", p, got, err, p)
		}
	}
	for _, bad := range []string{"", "mandatory", "strict", "encrypt; DROP TABLE"} {
		if got, err := ValidateTLSPolicy(bad); err == nil {
			t.Fatalf("expected ValidateTLSPolicy(%q) to fail, got %q", bad, got)
		}
	}

	// Valid & invalid TLS params.
	if got, err := ValidateTLSPolicyParams("  match=.gmx.net protocols=>=TLSv1.2  "); err != nil || got != "match=.gmx.net protocols=>=TLSv1.2" {
		t.Fatalf("ValidateTLSPolicyParams valid got (%q, %v)", got, err)
	}
	if got, err := ValidateTLSPolicyParams("   "); err != nil || got != "" {
		t.Fatalf("ValidateTLSPolicyParams empty got (%q, %v)", got, err)
	}
	for _, bad := range []string{"line1\nline2", "bad\rparam", "null\x00byte", strings.Repeat("x", 256)} {
		if got, err := ValidateTLSPolicyParams(bad); err == nil {
			t.Fatalf("expected ValidateTLSPolicyParams(%q) to fail, got %q", bad, got)
		}
	}
}
