package config

import (
	"strings"
	"testing"
)

func TestLoadCreateTLSPoliciesTableAndMaxUserAliases(t *testing.T) {
	t.Run("defaults", func(t *testing.T) {
		t.Setenv("CREATE_TLSPOLICIES_TABLE", "")
		t.Setenv("MAX_USER_ALIASES", "")
		t.Setenv("INITIAL_ADMIN_EMAIL", "")
		t.Setenv("INITIAL_ADMIN_PASSWORD", "")

		cfg, err := Load()
		if err != nil {
			t.Fatalf("Load() unexpected error: %v", err)
		}
		if cfg.CreateTLSPoliciesTable {
			t.Fatal("expected CreateTLSPoliciesTable default to be false")
		}
		if cfg.MaxUserAliases != DefaultMaxUserAliases {
			t.Fatalf("MaxUserAliases = %d, want %d", cfg.MaxUserAliases, DefaultMaxUserAliases)
		}
		if cfg.InitialAdminEmail != "" || cfg.InitialAdminPassword != "" {
			t.Fatal("expected empty initial admin fields when env vars are unset")
		}
	})

	t.Run("enable_create_tlspolicies_table", func(t *testing.T) {
		t.Setenv("CREATE_TLSPOLICIES_TABLE", "true")
		t.Setenv("MAX_USER_ALIASES", "50")
		t.Setenv("INITIAL_ADMIN_EMAIL", "")
		t.Setenv("INITIAL_ADMIN_PASSWORD", "")

		cfg, err := Load()
		if err != nil {
			t.Fatalf("Load() unexpected error: %v", err)
		}
		if !cfg.CreateTLSPoliciesTable {
			t.Fatal("expected CreateTLSPoliciesTable to be true")
		}
		if cfg.MaxUserAliases != 50 {
			t.Fatalf("MaxUserAliases = %d, want 50", cfg.MaxUserAliases)
		}
	})

	t.Run("invalid_max_user_aliases", func(t *testing.T) {
		for _, bad := range []string{"0", "-5", "10001", "abc"} {
			t.Setenv("MAX_USER_ALIASES", bad)
			if _, err := Load(); err == nil {
				t.Fatalf("expected Load() with MAX_USER_ALIASES=%q to fail", bad)
			}
		}
	})
}

func TestLoadInitialAdminConfig(t *testing.T) {
	t.Run("valid_email_and_password", func(t *testing.T) {
		t.Setenv("INITIAL_ADMIN_EMAIL", "  Admin.User@Example.NET ")
		t.Setenv("INITIAL_ADMIN_PASSWORD", "BootstrapPass!2026")

		cfg, err := Load()
		if err != nil {
			t.Fatalf("Load() unexpected error: %v", err)
		}
		if cfg.InitialAdminEmail != "admin.user@example.net" ||
			cfg.InitialAdminUsername != "admin.user" ||
			cfg.InitialAdminDomain != "example.net" {
			t.Fatalf("unexpected parsed admin identity: email=%q user=%q domain=%q",
				cfg.InitialAdminEmail, cfg.InitialAdminUsername, cfg.InitialAdminDomain)
		}
		if cfg.InitialAdminPassword != "BootstrapPass!2026" {
			t.Fatal("InitialAdminPassword mismatch")
		}
	})

	t.Run("email_without_password_fails", func(t *testing.T) {
		for _, pw := range []string{"", "   "} {
			t.Setenv("INITIAL_ADMIN_EMAIL", "admin@example.net")
			t.Setenv("INITIAL_ADMIN_PASSWORD", pw)
			if _, err := Load(); err == nil {
				t.Fatalf("expected Load() with password=%q to fail", pw)
			}
		}
	})

	t.Run("password_without_email_fails", func(t *testing.T) {
		t.Setenv("INITIAL_ADMIN_EMAIL", "")
		t.Setenv("INITIAL_ADMIN_PASSWORD", "BootstrapPass!2026")
		if _, err := Load(); err == nil {
			t.Fatal("expected Load() with INITIAL_ADMIN_PASSWORD and no INITIAL_ADMIN_EMAIL to fail")
		}
	})

	t.Run("invalid_email_addresses_fail", func(t *testing.T) {
		invalidEmails := []string{
			"admin",
			"admin@",
			"@example.net",
			"admin@localhost",
			"bad user@example.net",
			"two..dots@example.net",
			"-leading@example.net",
			"admin@bad..example.net",
		}
		for _, bad := range invalidEmails {
			t.Setenv("INITIAL_ADMIN_EMAIL", bad)
			t.Setenv("INITIAL_ADMIN_PASSWORD", "BootstrapPass!2026")
			if _, err := Load(); err == nil {
				t.Fatalf("expected Load() with INITIAL_ADMIN_EMAIL=%q to fail", bad)
			}
		}
	})

	t.Run("password_length_policy_enforced", func(t *testing.T) {
		t.Setenv("INITIAL_ADMIN_EMAIL", "admin@example.net")
		t.Setenv("PASSWORD_MIN_LENGTH", "12")
		t.Setenv("INITIAL_ADMIN_PASSWORD", "Short1!")
		if _, err := Load(); err == nil {
			t.Fatal("expected short INITIAL_ADMIN_PASSWORD to fail")
		}

		t.Setenv("PASSWORD_SCHEME", "BLF-CRYPT")
		t.Setenv("INITIAL_ADMIN_PASSWORD", strings.Repeat("a", 73))
		if _, err := Load(); err == nil {
			t.Fatal("expected >72 byte INITIAL_ADMIN_PASSWORD under BLF-CRYPT to fail")
		}
	})
}
