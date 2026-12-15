package config

import (
	"testing"
)

func TestLoadCreateTLSPoliciesTableAndMaxUserAliases(t *testing.T) {
	t.Run("defaults", func(t *testing.T) {
		t.Setenv("CREATE_TLSPOLICIES_TABLE", "")
		t.Setenv("MAX_USER_ALIASES", "")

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
	})

	t.Run("enable_create_tlspolicies_table", func(t *testing.T) {
		t.Setenv("CREATE_TLSPOLICIES_TABLE", "true")
		t.Setenv("MAX_USER_ALIASES", "50")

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
