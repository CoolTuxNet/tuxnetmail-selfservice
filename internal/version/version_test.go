package version

import "testing"

func TestDisplay(t *testing.T) {
	orig := Version
	t.Cleanup(func() { Version = orig })

	cases := []struct {
		raw  string
		want string
	}{
		{"", "dev"},
		{"   ", "dev"},
		{"dev", "dev"},
		{"0.9.0", "v0.9.0"},
		{"v0.9.0", "v0.9.0"},
		{" 1.2.3 ", "v1.2.3"},
	}

	for _, tc := range cases {
		Version = tc.raw
		if got := Display(); got != tc.want {
			t.Fatalf("Display() with Version=%q = %q, want %q", tc.raw, got, tc.want)
		}
	}
}
