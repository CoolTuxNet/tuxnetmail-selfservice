package version

import "strings"

// Version is injected at build time from the Containerfile ARG VERSION via
// -ldflags "-X tuxnet-mail/internal/version.Version=...".
var Version = "dev"

// Display returns a normalized human-readable application version (e.g. "v0.9.0" or "dev").
func Display() string {
	v := strings.TrimSpace(Version)
	if v == "" {
		return "dev"
	}
	if v == "dev" || strings.HasPrefix(v, "v") || strings.HasPrefix(v, "V") {
		return v
	}
	return "v" + v
}
