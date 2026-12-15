package db

import (
	"math"
	"strings"
	"testing"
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
