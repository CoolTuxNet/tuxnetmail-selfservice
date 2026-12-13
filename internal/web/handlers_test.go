package web

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"tuxnet-mail/internal/auth"
	"tuxnet-mail/internal/config"
	"tuxnet-mail/internal/db"
	"tuxnet-mail/internal/version"
)

type createdAlias struct {
	id         int64
	sourceUser string
	sourceDom  string
	destUser   string
	destDom    string
	enabled    bool
}

type mockStore struct {
	accounts         map[string]*db.Account
	domains          []string
	domainRecords    []db.Domain
	aliases          []createdAlias
	tlsPolicies      []db.TLSPolicy
	nextAccountID    int64
	nextDomainID     int64
	nextAliasID      int64
	nextTLSPolicyID  int64
}

func (m *mockStore) ensureDomainRecords() {
	if len(m.domainRecords) == 0 && len(m.domains) > 0 {
		for i, d := range m.domains {
			m.domainRecords = append(m.domainRecords, db.Domain{
				ID:     int64(i + 1),
				Domain: d,
			})
		}
		m.nextDomainID = int64(len(m.domainRecords) + 1)
	}
}

func (m *mockStore) syncDomainStrings() {
	m.domains = make([]string, 0, len(m.domainRecords))
	for _, d := range m.domainRecords {
		m.domains = append(m.domains, d.Domain)
	}
	sort.Strings(m.domains)
}

func (m *mockStore) resolveDomain(domain string) (string, bool) {
	m.ensureDomainRecords()
	for _, d := range m.domainRecords {
		if strings.EqualFold(d.Domain, domain) {
			return d.Domain, true
		}
	}
	return "", false
}

func (m *mockStore) domainInUse(domain string) bool {
	for _, acc := range m.accounts {
		if strings.EqualFold(acc.Domain, domain) {
			return true
		}
	}
	for _, a := range m.aliases {
		if strings.EqualFold(a.sourceDom, domain) {
			return true
		}
	}
	return false
}

func (m *mockStore) Ping(_ context.Context) error { return nil }

func (m *mockStore) GetAccountByEmail(_ context.Context, username, domain string) (*db.Account, error) {
	key := strings.ToLower(username + "@" + domain)
	acc, ok := m.accounts[key]
	if !ok {
		return nil, db.ErrAccountNotFound
	}
	cp := *acc
	cp.TOTPSecret = strings.TrimSpace(cp.TOTPSecret)
	cp.TOTPEnabled = cp.TOTPSecret != ""
	return &cp, nil
}

func (m *mockStore) GetAccountByID(_ context.Context, id int64, username, domain string) (*db.Account, error) {
	acc, err := m.GetAccountByEmail(context.Background(), username, domain)
	if err != nil || acc.ID != id {
		return nil, db.ErrAccountNotFound
	}
	return acc, nil
}

func (m *mockStore) UpdatePassword(_ context.Context, id int64, username, domain, newHash string) error {
	key := strings.ToLower(username + "@" + domain)
	acc, ok := m.accounts[key]
	if !ok || acc.ID != id || !acc.Enabled {
		return db.ErrAccountNotFound
	}
	acc.Password = newHash
	return nil
}

func (m *mockStore) SetAccountTOTPSecret(_ context.Context, id int64, username, domain, totpSecret string) error {
	key := strings.ToLower(username + "@" + domain)
	acc, ok := m.accounts[key]
	if !ok || acc.ID != id || !acc.Enabled {
		return db.ErrAccountNotFound
	}
	if strings.TrimSpace(acc.TOTPSecret) != "" {
		return db.ErrTOTPAlreadySet
	}
	acc.TOTPSecret = strings.TrimSpace(totpSecret)
	acc.TOTPEnabled = acc.TOTPSecret != ""
	return nil
}

func (m *mockStore) ListDomains(_ context.Context) ([]string, error) {
	m.ensureDomainRecords()
	m.syncDomainStrings()
	return append([]string(nil), m.domains...), nil
}

func (m *mockStore) ListUserAliasesByPrefix(_ context.Context, destUsername, destDomain, prefix string) ([]db.Alias, error) {
	cleanPrefix := strings.ToLower(strings.TrimSpace(prefix))
	if cleanPrefix == "" {
		return nil, nil
	}
	var out []db.Alias
	for _, a := range m.aliases {
		if !strings.EqualFold(a.destUser, destUsername) || !strings.EqualFold(a.destDom, destDomain) {
			continue
		}
		if !strings.HasPrefix(strings.ToLower(a.sourceUser), cleanPrefix) {
			continue
		}
		out = append(out, db.Alias{
			ID:                  a.id,
			SourceUsername:      a.sourceUser,
			SourceDomain:        a.sourceDom,
			DestinationUsername: a.destUser,
			DestinationDomain:   a.destDom,
			Enabled:             a.enabled,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].SourceDomain != out[j].SourceDomain {
			return out[i].SourceDomain < out[j].SourceDomain
		}
		return out[i].SourceUsername < out[j].SourceUsername
	})
	return out, nil
}

func (m *mockStore) CreateAlias(_ context.Context, sourceUsername, sourceDomain, destUsername, destDomain string) error {
	validDomain := false
	for _, d := range m.domains {
		if d == sourceDomain {
			validDomain = true
			break
		}
	}
	if !validDomain {
		return db.ErrDomainNotFound
	}
	for _, a := range m.aliases {
		if strings.EqualFold(a.sourceUser, sourceUsername) && strings.EqualFold(a.sourceDom, sourceDomain) {
			if strings.EqualFold(a.destUser, destUsername) && strings.EqualFold(a.destDom, destDomain) {
				return db.ErrAliasExists
			}
			return db.ErrAliasConflict
		}
	}
	m.aliases = append(m.aliases, createdAlias{
		id:         int64(len(m.aliases) + 1),
		sourceUser: sourceUsername,
		sourceDom:  sourceDomain,
		destUser:   destUsername,
		destDom:    destDomain,
		enabled:    true,
	})
	return nil
}

func (m *mockStore) SetAliasEnabled(_ context.Context, id int64, destUsername, destDomain, prefix string, enabled bool) (*db.Alias, error) {
	cleanPrefix := strings.ToLower(strings.TrimSpace(prefix))
	if id <= 0 || cleanPrefix == "" {
		return nil, db.ErrAliasNotFound
	}
	for i := range m.aliases {
		a := &m.aliases[i]
		if a.id == id &&
			strings.EqualFold(a.destUser, destUsername) &&
			strings.EqualFold(a.destDom, destDomain) &&
			strings.HasPrefix(strings.ToLower(a.sourceUser), cleanPrefix) {
			a.enabled = enabled
			return &db.Alias{
				ID:                  a.id,
				SourceUsername:      a.sourceUser,
				SourceDomain:        a.sourceDom,
				DestinationUsername: a.destUser,
				DestinationDomain:   a.destDom,
				Enabled:             a.enabled,
			}, nil
		}
	}
	return nil, db.ErrAliasNotFound
}

func (m *mockStore) DeleteAlias(_ context.Context, id int64, destUsername, destDomain, prefix string) (*db.Alias, error) {
	cleanPrefix := strings.ToLower(strings.TrimSpace(prefix))
	if id <= 0 || cleanPrefix == "" {
		return nil, db.ErrAliasNotFound
	}
	for i := range m.aliases {
		a := m.aliases[i]
		if a.id == id &&
			strings.EqualFold(a.destUser, destUsername) &&
			strings.EqualFold(a.destDom, destDomain) &&
			strings.HasPrefix(strings.ToLower(a.sourceUser), cleanPrefix) {
			m.aliases = append(m.aliases[:i], m.aliases[i+1:]...)
			return &db.Alias{
				ID:                  a.id,
				SourceUsername:      a.sourceUser,
				SourceDomain:        a.sourceDom,
				DestinationUsername: a.destUser,
				DestinationDomain:   a.destDom,
				Enabled:             a.enabled,
			}, nil
		}
	}
	return nil, db.ErrAliasNotFound
}

func (m *mockStore) ListAccounts(_ context.Context) ([]db.Account, error) {
	out := make([]db.Account, 0, len(m.accounts))
	for _, acc := range m.accounts {
		cp := *acc
		cp.TOTPEnabled = strings.TrimSpace(cp.TOTPSecret) != ""
		cp.Password = ""
		cp.TOTPSecret = ""
		out = append(out, cp)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Domain != out[j].Domain {
			return out[i].Domain < out[j].Domain
		}
		if out[i].Username != out[j].Username {
			return out[i].Username < out[j].Username
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

func (m *mockStore) GetAccountRecordByID(_ context.Context, id int64) (*db.Account, error) {
	for _, acc := range m.accounts {
		if acc.ID == id {
			cp := *acc
			cp.TOTPEnabled = strings.TrimSpace(cp.TOTPSecret) != ""
			cp.Password = ""
			cp.TOTPSecret = ""
			return &cp, nil
		}
	}
	return nil, db.ErrAccountNotFound
}

func (m *mockStore) CreateAccount(_ context.Context, acc db.Account) (*db.Account, error) {
	canonicalDomain, ok := m.resolveDomain(acc.Domain)
	if !ok {
		return nil, db.ErrDomainNotFound
	}
	key := strings.ToLower(acc.Username + "@" + canonicalDomain)
	if _, exists := m.accounts[key]; exists {
		return nil, db.ErrAccountExists
	}
	if m.nextAccountID == 0 {
		var maxID int64
		for _, existing := range m.accounts {
			if existing.ID > maxID {
				maxID = existing.ID
			}
		}
		m.nextAccountID = maxID + 1
	}
	stored := acc
	stored.ID = m.nextAccountID
	m.nextAccountID++
	stored.Domain = canonicalDomain
	stored.TOTPSecret = ""
	stored.TOTPEnabled = false
	if m.accounts == nil {
		m.accounts = make(map[string]*db.Account)
	}
	m.accounts[key] = &stored
	ret := stored
	ret.Password = ""
	return &ret, nil
}

func (m *mockStore) UpdateAccount(_ context.Context, acc db.Account, updatePassword bool) (*db.Account, error) {
	canonicalDomain, ok := m.resolveDomain(acc.Domain)
	if !ok {
		return nil, db.ErrDomainNotFound
	}
	var oldKey string
	var existing *db.Account
	for k, v := range m.accounts {
		if v.ID == acc.ID {
			oldKey = k
			existing = v
			break
		}
	}
	if existing == nil {
		return nil, db.ErrAccountNotFound
	}
	newKey := strings.ToLower(acc.Username + "@" + canonicalDomain)
	if other, exists := m.accounts[newKey]; exists && other.ID != acc.ID {
		return nil, db.ErrAccountExists
	}
	updated := acc
	updated.Domain = canonicalDomain
	if !updatePassword {
		updated.Password = existing.Password
	}
	updated.TOTPSecret = existing.TOTPSecret
	updated.TOTPEnabled = strings.TrimSpace(existing.TOTPSecret) != ""
	delete(m.accounts, oldKey)
	m.accounts[newKey] = &updated
	ret := updated
	ret.Password = ""
	ret.TOTPSecret = ""
	return &ret, nil
}

func (m *mockStore) DeleteAccount(_ context.Context, id int64) (*db.Account, error) {
	for k, v := range m.accounts {
		if v.ID == id {
			delete(m.accounts, k)
			ret := *v
			ret.TOTPEnabled = strings.TrimSpace(ret.TOTPSecret) != ""
			ret.Password = ""
			ret.TOTPSecret = ""
			return &ret, nil
		}
	}
	return nil, db.ErrAccountNotFound
}

func (m *mockStore) ResetAccountTOTP(_ context.Context, id int64) (*db.Account, error) {
	for _, acc := range m.accounts {
		if acc.ID == id {
			acc.TOTPSecret = ""
			acc.TOTPEnabled = false
			ret := *acc
			ret.Password = ""
			ret.TOTPSecret = ""
			return &ret, nil
		}
	}
	return nil, db.ErrAccountNotFound
}

func (m *mockStore) ListDomainRecords(_ context.Context) ([]db.Domain, error) {
	m.ensureDomainRecords()
	out := append([]db.Domain(nil), m.domainRecords...)
	sort.Slice(out, func(i, j int) bool {
		if out[i].Domain != out[j].Domain {
			return out[i].Domain < out[j].Domain
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

func (m *mockStore) GetDomainByID(_ context.Context, id int64) (*db.Domain, error) {
	m.ensureDomainRecords()
	for _, d := range m.domainRecords {
		if d.ID == id {
			cp := d
			return &cp, nil
		}
	}
	return nil, db.ErrDomainNotFound
}

func (m *mockStore) CreateDomain(_ context.Context, domain string) (*db.Domain, error) {
	m.ensureDomainRecords()
	for _, d := range m.domainRecords {
		if strings.EqualFold(d.Domain, domain) {
			return nil, db.ErrDomainExists
		}
	}
	if m.nextDomainID == 0 {
		var maxID int64
		for _, d := range m.domainRecords {
			if d.ID > maxID {
				maxID = d.ID
			}
		}
		m.nextDomainID = maxID + 1
	}
	created := db.Domain{ID: m.nextDomainID, Domain: domain}
	m.nextDomainID++
	m.domainRecords = append(m.domainRecords, created)
	m.syncDomainStrings()
	return &created, nil
}

func (m *mockStore) UpdateDomain(_ context.Context, id int64, domain string) (*db.Domain, error) {
	m.ensureDomainRecords()
	idx := -1
	for i, d := range m.domainRecords {
		if d.ID == id {
			idx = i
		} else if strings.EqualFold(d.Domain, domain) {
			return nil, db.ErrDomainExists
		}
	}
	if idx < 0 {
		return nil, db.ErrDomainNotFound
	}
	if m.domainRecords[idx].Domain != domain && m.domainInUse(m.domainRecords[idx].Domain) {
		return nil, db.ErrDomainInUse
	}
	m.domainRecords[idx].Domain = domain
	m.syncDomainStrings()
	cp := m.domainRecords[idx]
	return &cp, nil
}

func (m *mockStore) DeleteDomain(_ context.Context, id int64) (*db.Domain, error) {
	m.ensureDomainRecords()
	idx := -1
	for i, d := range m.domainRecords {
		if d.ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		return nil, db.ErrDomainNotFound
	}
	if m.domainInUse(m.domainRecords[idx].Domain) {
		return nil, db.ErrDomainInUse
	}
	deleted := m.domainRecords[idx]
	m.domainRecords = append(m.domainRecords[:idx], m.domainRecords[idx+1:]...)
	m.syncDomainStrings()
	return &deleted, nil
}

func (m *mockStore) ListAllAliases(_ context.Context) ([]db.Alias, error) {
	out := make([]db.Alias, 0, len(m.aliases))
	for _, a := range m.aliases {
		out = append(out, db.Alias{
			ID:                  a.id,
			SourceUsername:      a.sourceUser,
			SourceDomain:        a.sourceDom,
			DestinationUsername: a.destUser,
			DestinationDomain:   a.destDom,
			Enabled:             a.enabled,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].SourceDomain != out[j].SourceDomain {
			return out[i].SourceDomain < out[j].SourceDomain
		}
		if out[i].SourceUsername != out[j].SourceUsername {
			return out[i].SourceUsername < out[j].SourceUsername
		}
		if out[i].DestinationDomain != out[j].DestinationDomain {
			return out[i].DestinationDomain < out[j].DestinationDomain
		}
		if out[i].DestinationUsername != out[j].DestinationUsername {
			return out[i].DestinationUsername < out[j].DestinationUsername
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

func (m *mockStore) GetAliasByID(_ context.Context, id int64) (*db.Alias, error) {
	for _, a := range m.aliases {
		if a.id == id {
			return &db.Alias{
				ID:                  a.id,
				SourceUsername:      a.sourceUser,
				SourceDomain:        a.sourceDom,
				DestinationUsername: a.destUser,
				DestinationDomain:   a.destDom,
				Enabled:             a.enabled,
			}, nil
		}
	}
	return nil, db.ErrAliasNotFound
}

func (m *mockStore) CreateAdminAlias(_ context.Context, alias db.Alias) (*db.Alias, error) {
	canonicalDomain, ok := m.resolveDomain(alias.SourceDomain)
	if !ok {
		return nil, db.ErrDomainNotFound
	}
	for _, a := range m.aliases {
		if strings.EqualFold(a.sourceUser, alias.SourceUsername) &&
			strings.EqualFold(a.sourceDom, canonicalDomain) &&
			strings.EqualFold(a.destUser, alias.DestinationUsername) &&
			strings.EqualFold(a.destDom, alias.DestinationDomain) {
			return nil, db.ErrAliasExists
		}
	}
	if m.nextAliasID == 0 {
		var maxID int64
		for _, a := range m.aliases {
			if a.id > maxID {
				maxID = a.id
			}
		}
		m.nextAliasID = maxID + 1
	}
	rec := createdAlias{
		id:         m.nextAliasID,
		sourceUser: alias.SourceUsername,
		sourceDom:  canonicalDomain,
		destUser:   alias.DestinationUsername,
		destDom:    alias.DestinationDomain,
		enabled:    alias.Enabled,
	}
	m.nextAliasID++
	m.aliases = append(m.aliases, rec)
	return &db.Alias{
		ID:                  rec.id,
		SourceUsername:      rec.sourceUser,
		SourceDomain:        rec.sourceDom,
		DestinationUsername: rec.destUser,
		DestinationDomain:   rec.destDom,
		Enabled:             rec.enabled,
	}, nil
}

func (m *mockStore) UpdateAdminAlias(_ context.Context, alias db.Alias) (*db.Alias, error) {
	canonicalDomain, ok := m.resolveDomain(alias.SourceDomain)
	if !ok {
		return nil, db.ErrDomainNotFound
	}
	idx := -1
	for i, a := range m.aliases {
		if a.id == alias.ID {
			idx = i
			continue
		}
		if strings.EqualFold(a.sourceUser, alias.SourceUsername) &&
			strings.EqualFold(a.sourceDom, canonicalDomain) &&
			strings.EqualFold(a.destUser, alias.DestinationUsername) &&
			strings.EqualFold(a.destDom, alias.DestinationDomain) {
			return nil, db.ErrAliasExists
		}
	}
	if idx < 0 {
		return nil, db.ErrAliasNotFound
	}
	m.aliases[idx].sourceUser = alias.SourceUsername
	m.aliases[idx].sourceDom = canonicalDomain
	m.aliases[idx].destUser = alias.DestinationUsername
	m.aliases[idx].destDom = alias.DestinationDomain
	m.aliases[idx].enabled = alias.Enabled
	rec := m.aliases[idx]
	return &db.Alias{
		ID:                  rec.id,
		SourceUsername:      rec.sourceUser,
		SourceDomain:        rec.sourceDom,
		DestinationUsername: rec.destUser,
		DestinationDomain:   rec.destDom,
		Enabled:             rec.enabled,
	}, nil
}

func (m *mockStore) DeleteAdminAlias(_ context.Context, id int64) (*db.Alias, error) {
	for i, a := range m.aliases {
		if a.id == id {
			m.aliases = append(m.aliases[:i], m.aliases[i+1:]...)
			return &db.Alias{
				ID:                  a.id,
				SourceUsername:      a.sourceUser,
				SourceDomain:        a.sourceDom,
				DestinationUsername: a.destUser,
				DestinationDomain:   a.destDom,
				Enabled:             a.enabled,
			}, nil
		}
	}
	return nil, db.ErrAliasNotFound
}

func (m *mockStore) ListTLSPolicies(_ context.Context) ([]db.TLSPolicy, error) {
	out := append([]db.TLSPolicy(nil), m.tlsPolicies...)
	sort.Slice(out, func(i, j int) bool {
		if out[i].Domain != out[j].Domain {
			return out[i].Domain < out[j].Domain
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

func (m *mockStore) GetTLSPolicyByID(_ context.Context, id int64) (*db.TLSPolicy, error) {
	for _, p := range m.tlsPolicies {
		if p.ID == id {
			cp := p
			return &cp, nil
		}
	}
	return nil, db.ErrTLSPolicyNotFound
}

func (m *mockStore) CreateTLSPolicy(_ context.Context, p db.TLSPolicy) (*db.TLSPolicy, error) {
	for _, existing := range m.tlsPolicies {
		if strings.EqualFold(existing.Domain, p.Domain) {
			return nil, db.ErrTLSPolicyExists
		}
	}
	if m.nextTLSPolicyID == 0 {
		var maxID int64
		for _, existing := range m.tlsPolicies {
			if existing.ID > maxID {
				maxID = existing.ID
			}
		}
		m.nextTLSPolicyID = maxID + 1
	}
	created := p
	created.ID = m.nextTLSPolicyID
	m.nextTLSPolicyID++
	m.tlsPolicies = append(m.tlsPolicies, created)
	return &created, nil
}

func (m *mockStore) UpdateTLSPolicy(_ context.Context, p db.TLSPolicy) (*db.TLSPolicy, error) {
	idx := -1
	for i, existing := range m.tlsPolicies {
		if existing.ID == p.ID {
			idx = i
		} else if strings.EqualFold(existing.Domain, p.Domain) {
			return nil, db.ErrTLSPolicyExists
		}
	}
	if idx < 0 {
		return nil, db.ErrTLSPolicyNotFound
	}
	m.tlsPolicies[idx].Domain = p.Domain
	m.tlsPolicies[idx].Policy = p.Policy
	m.tlsPolicies[idx].Params = p.Params
	cp := m.tlsPolicies[idx]
	return &cp, nil
}

func (m *mockStore) DeleteTLSPolicy(_ context.Context, id int64) (*db.TLSPolicy, error) {
	for i, existing := range m.tlsPolicies {
		if existing.ID == id {
			m.tlsPolicies = append(m.tlsPolicies[:i], m.tlsPolicies[i+1:]...)
			cp := existing
			return &cp, nil
		}
	}
	return nil, db.ErrTLSPolicyNotFound
}

var csrfRe = regexp.MustCompile(`name="csrf_token" value="([a-f0-9]+)"`)

func extractCSRF(t *testing.T, body string) string {
	t.Helper()
	m := csrfRe.FindStringSubmatch(body)
	if len(m) < 2 {
		t.Fatalf("could not find csrf_token in HTML response")
	}
	return m[1]
}

func newTestServer(t *testing.T, store *mockStore) *Server {
	t.Helper()
	cfg := &config.Config{
		ListenAddr:           ":8080",
		DBSchema:             "vmail",
		DBTableAccount:       "account",
		DBTableAliases:       "aliases",
		DBTableDomain:        "domain",
		PasswordScheme:       auth.SchemeSHA512Crypt,
		PasswordRounds:       1000, // fast for unit tests
		PasswordMinLength:    12,
		SessionSecret:        []byte("0123456789abcdef0123456789abcdef"),
		SessionTTL:           time.Hour,
		CookieSecure:         false,
		TrustProxyHeaders:    false,
		AllowSendOnlyLogin:   false,
		RequireAliasPrefix:   true,
		TOTPIssuer:           "TuxNet-Mail",
		LoginRateLimitMax:    20,
		LoginRateLimitWindow: time.Minute,
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	srv, err := NewServer(cfg, store, logger)
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}
	return srv
}

func TestFooterDisplaysAppVersion(t *testing.T) {
	orig := version.Version
	version.Version = "0.9.0"
	t.Cleanup(func() { version.Version = orig })

	srv := newTestServer(t, &mockStore{})
	req := httptest.NewRequest(http.MethodGet, "/login", nil)
	req.Header.Set("Accept-Language", "en")
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("GET /login status = %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	if !strings.Contains(body, "TuxNet-Mail Account Management") {
		t.Fatal("expected footer note in HTML response")
	}
	if !strings.Contains(body, `<span class="footer-version">v0.9.0</span>`) {
		t.Fatal("expected formatted application version v0.9.0 in footer HTML")
	}
}

func TestEndToEndLoginAliasAndPasswordChange(t *testing.T) {
	hasher := auth.NewHasher(auth.SchemeSHA512Crypt, 1000)
	initialHash, err := hasher.Hash("InitialPass!2026")
	if err != nil {
		t.Fatalf("Hash failed: %v", err)
	}

	const claraTOTPSecret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
	store := &mockStore{
		accounts: map[string]*db.Account{
			"clara.fischer@example.net": {
				ID:         7,
				Username:   "clara.fischer",
				Domain:     "example.net",
				Password:   initialHash,
				Quota:      2048,
				Enabled:    true,
				SendOnly:   false,
				Prefix:     "cf-",
				TOTPSecret: claraTOTPSecret,
			},
			"system_client@example.net": {
				ID:       5,
				Username: "system_client",
				Domain:   "example.net",
				Password: initialHash,
				Quota:    1,
				Enabled:  true,
				SendOnly: true,
				Prefix:   "",
			},
		},
		domains: []string{"example.com", "example.net"},
		aliases: []createdAlias{
			{id: 1, sourceUser: "cf-invoices", sourceDom: "example.net", destUser: "clara.fischer", destDom: "example.net", enabled: true},
			{id: 2, sourceUser: "cf-archive", sourceDom: "example.com", destUser: "clara.fischer", destDom: "example.net", enabled: false},
			{id: 3, sourceUser: "ticket", sourceDom: "example.net", destUser: "clara.fischer", destDom: "example.net", enabled: true},
			{id: 4, sourceUser: "newsletter-archive", sourceDom: "example.net", destUser: "clara.fischer", destDom: "example.net", enabled: true},
			{id: 5, sourceUser: "am-ebooks", sourceDom: "example.net", destUser: "alex.meier", destDom: "example.net", enabled: true},
			{id: 6, sourceUser: "cf-otheruser", sourceDom: "example.net", destUser: "alex.meier", destDom: "example.net", enabled: true},
		},
	}

	srv := newTestServer(t, store)
	handler := srv.Handler()

	// 1. GET /login yields login page + login CSRF cookie.
	getLogin := httptest.NewRequest(http.MethodGet, "/login", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, getLogin)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /login status = %d, want 200", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "/static/TuxNet-Mail_logo.png") {
		t.Fatalf("expected logo reference on /login page")
	}

	// Verify embedded logo static asset is served.
	reqLogo := httptest.NewRequest(http.MethodGet, "/static/TuxNet-Mail_logo.png", nil)
	recLogo := httptest.NewRecorder()
	handler.ServeHTTP(recLogo, reqLogo)
	if recLogo.Code != http.StatusOK || recLogo.Body.Len() == 0 {
		t.Fatalf("GET /static/TuxNet-Mail_logo.png status=%d len=%d, want 200 non-empty", recLogo.Code, recLogo.Body.Len())
	}
	loginCSRF := extractCSRF(t, rec.Body.String())
	loginCookies := rec.Result().Cookies()

	// 2. SendOnly account is denied login by default.
	formSendOnly := url.Values{
		"csrf_token": {loginCSRF},
		"email":      {"system_client@example.net"},
		"password":   {"InitialPass!2026"},
	}
	reqSO := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(formSendOnly.Encode()))
	reqSO.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for _, c := range loginCookies {
		reqSO.AddCookie(c)
	}
	recSO := httptest.NewRecorder()
	handler.ServeHTTP(recSO, reqSO)
	if recSO.Code != http.StatusUnauthorized {
		t.Fatalf("sendonly login status = %d, want 401", recSO.Code)
	}

	// 3. Valid user logs in, passes 2FA verification, and receives signed session cookie.
	formLogin := url.Values{
		"csrf_token": {loginCSRF},
		"email":      {"clara.fischer@example.net"},
		"password":   {"InitialPass!2026"},
	}
	reqLogin := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(formLogin.Encode()))
	reqLogin.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for _, c := range loginCookies {
		reqLogin.AddCookie(c)
	}
	recLogin := httptest.NewRecorder()
	handler.ServeHTTP(recLogin, reqLogin)
	if recLogin.Code != http.StatusSeeOther || recLogin.Header().Get("Location") != "/2fa/verify" {
		t.Fatalf("POST /login got %d -> %q, want 303 -> /2fa/verify", recLogin.Code, recLogin.Header().Get("Location"))
	}

	var pendingCookie *http.Cookie
	for _, c := range recLogin.Result().Cookies() {
		if c.Name == auth.Pending2FACookieName {
			pendingCookie = c
		}
	}
	if pendingCookie == nil {
		t.Fatal("expected pending 2FA cookie after password login")
	}

	reqVerifyPage := httptest.NewRequest(http.MethodGet, "/2fa/verify", nil)
	reqVerifyPage.AddCookie(pendingCookie)
	recVerifyPage := httptest.NewRecorder()
	handler.ServeHTTP(recVerifyPage, reqVerifyPage)
	if recVerifyPage.Code != http.StatusOK {
		t.Fatalf("GET /2fa/verify status = %d, want 200", recVerifyPage.Code)
	}
	verifyCSRF := extractCSRF(t, recVerifyPage.Body.String())

	code, err := auth.GenerateTOTPCode(claraTOTPSecret, time.Now())
	if err != nil {
		t.Fatalf("GenerateTOTPCode failed: %v", err)
	}
	formVerify := url.Values{
		"csrf_token": {verifyCSRF},
		"code":       {code},
	}
	reqVerify := httptest.NewRequest(http.MethodPost, "/2fa/verify", strings.NewReader(formVerify.Encode()))
	reqVerify.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqVerify.AddCookie(pendingCookie)
	recVerify := httptest.NewRecorder()
	handler.ServeHTTP(recVerify, reqVerify)
	if recVerify.Code != http.StatusSeeOther || recVerify.Header().Get("Location") != "/" {
		t.Fatalf("POST /2fa/verify got %d -> %q, want 303 -> /", recVerify.Code, recVerify.Header().Get("Location"))
	}

	var sessCookie *http.Cookie
	for _, c := range recVerify.Result().Cookies() {
		if c.Name == auth.SessionCookieName {
			sessCookie = c
		}
	}
	if sessCookie == nil {
		t.Fatal("expected session cookie after 2FA verification")
	}

	// 4. GET / shows static prefix "cf-" and available domains.
	reqDash := httptest.NewRequest(http.MethodGet, "/", nil)
	reqDash.AddCookie(sessCookie)
	recDash := httptest.NewRecorder()
	handler.ServeHTTP(recDash, reqDash)
	if recDash.Code != http.StatusOK {
		t.Fatalf("GET / status = %d, want 200", recDash.Code)
	}
	dashBody := recDash.Body.String()
	if !strings.Contains(dashBody, `<span class="prefix-addon" title="Prefix">cf-</span>`) {
		t.Fatalf("expected static prefix cf- in dashboard HTML")
	}
	if !strings.Contains(dashBody, "example.com") || !strings.Contains(dashBody, "example.net") {
		t.Fatalf("expected domains in dashboard HTML")
	}
	// Alias list must contain only Clara's "cf-" prefixed aliases and hide unprefixed or other users' aliases.
	for _, want := range []string{"cf-invoices@example.net", "cf-archive@example.com"} {
		if !strings.Contains(dashBody, want) {
			t.Fatalf("expected prefixed alias %q in dashboard HTML", want)
		}
	}
	for _, forbid := range []string{"ticket@example.net", "newsletter-archive@example.net", "am-ebooks@example.net", "cf-otheruser@example.net"} {
		if strings.Contains(dashBody, forbid) {
			t.Fatalf("did not expect non-matching alias %q in dashboard HTML", forbid)
		}
	}
	dashCSRF := extractCSRF(t, dashBody)

	// 5. POST /aliases creates "cf-gaming@example.net" -> "clara.fischer@example.net".
	initialAliasCount := len(store.aliases)
	formAlias := url.Values{
		"csrf_token": {dashCSRF},
		"domain":     {"example.net"},
		"alias":      {"gaming"},
	}
	reqAlias := httptest.NewRequest(http.MethodPost, "/aliases", strings.NewReader(formAlias.Encode()))
	reqAlias.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqAlias.AddCookie(sessCookie)
	recAlias := httptest.NewRecorder()
	handler.ServeHTTP(recAlias, reqAlias)
	if recAlias.Code != http.StatusSeeOther {
		t.Fatalf("POST /aliases status = %d, want 303", recAlias.Code)
	}
	if len(store.aliases) != initialAliasCount+1 {
		t.Fatalf("expected %d aliases after create, got %d", initialAliasCount+1, len(store.aliases))
	}
	gotAlias := store.aliases[len(store.aliases)-1]
	if gotAlias.sourceUser != "cf-gaming" || gotAlias.sourceDom != "example.net" ||
		gotAlias.destUser != "clara.fischer" || gotAlias.destDom != "example.net" {
		t.Fatalf("unexpected alias record: %+v", gotAlias)
	}

	// Verify newly created alias immediately appears in GET / list.
	reqDashAfter := httptest.NewRequest(http.MethodGet, "/", nil)
	reqDashAfter.AddCookie(sessCookie)
	recDashAfter := httptest.NewRecorder()
	handler.ServeHTTP(recDashAfter, reqDashAfter)
	if recDashAfter.Code != http.StatusOK {
		t.Fatalf("GET / after alias create status = %d, want 200", recDashAfter.Code)
	}
	if !strings.Contains(recDashAfter.Body.String(), "cf-gaming@example.net") {
		t.Fatalf("expected newly created alias cf-gaming@example.net in dashboard list")
	}

	// 5b. Deactivate own prefixed alias (id=1: cf-invoices@example.net -> enabled=false).
	formDeactivate := url.Values{
		"csrf_token": {dashCSRF},
		"enabled":    {"false"},
	}
	reqDeact := httptest.NewRequest(http.MethodPost, "/aliases/1/status", strings.NewReader(formDeactivate.Encode()))
	reqDeact.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqDeact.AddCookie(sessCookie)
	recDeact := httptest.NewRecorder()
	handler.ServeHTTP(recDeact, reqDeact)
	if recDeact.Code != http.StatusSeeOther {
		t.Fatalf("POST /aliases/1/status (deactivate) status = %d, want 303", recDeact.Code)
	}
	if store.aliases[0].enabled {
		t.Fatalf("expected alias id=1 to have enabled=false after deactivation")
	}

	// 5c. Reactivate own prefixed alias (id=2: cf-archive@example.com -> enabled=true).
	formActivate := url.Values{
		"csrf_token": {dashCSRF},
		"enabled":    {"true"},
	}
	reqAct := httptest.NewRequest(http.MethodPost, "/aliases/2/status", strings.NewReader(formActivate.Encode()))
	reqAct.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqAct.AddCookie(sessCookie)
	recAct := httptest.NewRecorder()
	handler.ServeHTTP(recAct, reqAct)
	if recAct.Code != http.StatusSeeOther {
		t.Fatalf("POST /aliases/2/status (activate) status = %d, want 303", recAct.Code)
	}
	if !store.aliases[1].enabled {
		t.Fatalf("expected alias id=2 to have enabled=true after activation")
	}

	// 5d. Security check: cannot deactivate or delete unprefixed alias (id=3) or another user's alias (id=6).
	for _, targetID := range []string{"3", "6"} {
		reqUnauthStatus := httptest.NewRequest(http.MethodPost, "/aliases/"+targetID+"/status", strings.NewReader(formDeactivate.Encode()))
		reqUnauthStatus.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		reqUnauthStatus.AddCookie(sessCookie)
		recUnauthStatus := httptest.NewRecorder()
		handler.ServeHTTP(recUnauthStatus, reqUnauthStatus)
		if recUnauthStatus.Code != http.StatusNotFound {
			t.Fatalf("POST /aliases/%s/status got %d, want 404", targetID, recUnauthStatus.Code)
		}

		formDel := url.Values{"csrf_token": {dashCSRF}}
		reqUnauthDel := httptest.NewRequest(http.MethodPost, "/aliases/"+targetID+"/delete", strings.NewReader(formDel.Encode()))
		reqUnauthDel.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		reqUnauthDel.AddCookie(sessCookie)
		recUnauthDel := httptest.NewRecorder()
		handler.ServeHTTP(recUnauthDel, reqUnauthDel)
		if recUnauthDel.Code != http.StatusNotFound {
			t.Fatalf("POST /aliases/%s/delete got %d, want 404", targetID, recUnauthDel.Code)
		}
	}

	// 5e. Delete newly created prefixed alias (cf-gaming@example.net).
	delID := strconv.FormatInt(gotAlias.id, 10)
	formDelOwn := url.Values{"csrf_token": {dashCSRF}}
	reqDelOwn := httptest.NewRequest(http.MethodPost, "/aliases/"+delID+"/delete", strings.NewReader(formDelOwn.Encode()))
	reqDelOwn.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqDelOwn.AddCookie(sessCookie)
	recDelOwn := httptest.NewRecorder()
	handler.ServeHTTP(recDelOwn, reqDelOwn)
	if recDelOwn.Code != http.StatusSeeOther {
		t.Fatalf("POST /aliases/%s/delete status = %d, want 303", delID, recDelOwn.Code)
	}

	reqDashAfterDel := httptest.NewRequest(http.MethodGet, "/", nil)
	reqDashAfterDel.AddCookie(sessCookie)
	recDashAfterDel := httptest.NewRecorder()
	handler.ServeHTTP(recDashAfterDel, reqDashAfterDel)
	if strings.Contains(recDashAfterDel.Body.String(), "cf-gaming@example.net") {
		t.Fatalf("expected deleted alias cf-gaming@example.net to be removed from dashboard list")
	}

	// 6. POST /password rejects wrong current password.
	formBadPw := url.Values{
		"csrf_token":       {dashCSRF},
		"current_password": {"WrongCurrent!2026"},
		"new_password":     {"BrandNewPass!2026"},
		"confirm_password": {"BrandNewPass!2026"},
	}
	reqBadPw := httptest.NewRequest(http.MethodPost, "/password", strings.NewReader(formBadPw.Encode()))
	reqBadPw.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqBadPw.AddCookie(sessCookie)
	recBadPw := httptest.NewRecorder()
	handler.ServeHTTP(recBadPw, reqBadPw)
	if recBadPw.Code != http.StatusBadRequest {
		t.Fatalf("POST /password with wrong current pw status = %d, want 400", recBadPw.Code)
	}

	// 7. POST /password with valid current + matching confirmation updates DB hash & rotates session.
	formGoodPw := url.Values{
		"csrf_token":       {dashCSRF},
		"current_password": {"InitialPass!2026"},
		"new_password":     {"BrandNewPass!2026"},
		"confirm_password": {"BrandNewPass!2026"},
	}
	reqGoodPw := httptest.NewRequest(http.MethodPost, "/password", strings.NewReader(formGoodPw.Encode()))
	reqGoodPw.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqGoodPw.AddCookie(sessCookie)
	recGoodPw := httptest.NewRecorder()
	handler.ServeHTTP(recGoodPw, reqGoodPw)
	if recGoodPw.Code != http.StatusSeeOther {
		t.Fatalf("POST /password status = %d, want 303", recGoodPw.Code)
	}

	updatedHash := store.accounts["clara.fischer@example.net"].Password
	if !strings.HasPrefix(updatedHash, "{SHA512-CRYPT}$6$") {
		t.Fatalf("expected SHA512-CRYPT hash, got %q", updatedHash)
	}
	ok, err := auth.VerifyPassword("BrandNewPass!2026", updatedHash)
	if err != nil || !ok {
		t.Fatalf("new password failed verification against stored hash: ok=%v err=%v", ok, err)
	}

	// 8. Old session cookie must now be rejected because password fingerprint changed.
	reqOldSess := httptest.NewRequest(http.MethodGet, "/", nil)
	reqOldSess.AddCookie(sessCookie)
	recOldSess := httptest.NewRecorder()
	handler.ServeHTTP(recOldSess, reqOldSess)
	if recOldSess.Code != http.StatusSeeOther || recOldSess.Header().Get("Location") != "/login" {
		t.Fatalf("expected old session to redirect to /login after password change, got %d -> %q", recOldSess.Code, recOldSess.Header().Get("Location"))
	}
}
