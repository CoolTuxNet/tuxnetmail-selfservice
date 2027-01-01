package web

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"tuxnet-mail/internal/aboutmeta"
	"tuxnet-mail/internal/auth"
	"tuxnet-mail/internal/backup"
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
	accounts           map[string]*db.Account
	domains            []string
	domainRecords      []db.Domain
	aliases            []createdAlias
	tlsPolicies        []db.TLSPolicy
	tlsPoliciesMissing bool
	dbNotFound         bool
	nextAccountID      int64
	nextDomainID       int64
	nextAliasID        int64
	nextTLSPolicyID    int64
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
	sortDomainStrings(m.domains)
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
	acc.MustChangePassword = false
	return nil
}

func (m *mockStore) SetAccountTOTPSecret(_ context.Context, id int64, username, domain, totpSecret string, lastStep int64) error {
	key := strings.ToLower(username + "@" + domain)
	acc, ok := m.accounts[key]
	if !ok || acc.ID != id || !acc.Enabled {
		return db.ErrAccountNotFound
	}
	if strings.TrimSpace(acc.TOTPSecret) != "" {
		return db.ErrTOTPAlreadySet
	}
	if lastStep < 0 {
		lastStep = 0
	}
	acc.TOTPSecret = strings.TrimSpace(totpSecret)
	acc.TOTPEnabled = acc.TOTPSecret != ""
	acc.TOTPLastStep = lastStep
	return nil
}

func (m *mockStore) ConsumeAccountTOTPStep(_ context.Context, id int64, username, domain string, step int64) (bool, error) {
	if m.dbNotFound {
		return false, db.ErrDatabaseNotFound
	}
	if id <= 0 || step <= 0 {
		return false, nil
	}
	key := strings.ToLower(username + "@" + domain)
	acc, ok := m.accounts[key]
	if !ok || acc.ID != id || !acc.Enabled || strings.TrimSpace(acc.TOTPSecret) == "" {
		return false, nil
	}
	if acc.TOTPLastStep >= step {
		return false, nil
	}
	acc.TOTPLastStep = step
	return true, nil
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
	sortAliases(out)
	return out, nil
}

func (m *mockStore) CreateAlias(_ context.Context, sourceUsername, sourceDomain, destUsername, destDomain, prefix string, maxAliases int) error {
	if _, validDomain := m.resolveDomain(sourceDomain); !validDomain {
		return db.ErrDomainNotFound
	}
	if maxAliases <= 0 {
		return db.ErrAliasLimitReached
	}
	cleanPrefix := strings.ToLower(strings.TrimSpace(prefix))
	count := 0
	for _, a := range m.aliases {
		if !strings.EqualFold(a.destUser, destUsername) || !strings.EqualFold(a.destDom, destDomain) {
			continue
		}
		if cleanPrefix != "" && !strings.HasPrefix(strings.ToLower(a.sourceUser), cleanPrefix) {
			continue
		}
		count++
	}
	if count >= maxAliases {
		return db.ErrAliasLimitReached
	}
	for _, a := range m.aliases {
		if strings.EqualFold(a.sourceUser, sourceUsername) && strings.EqualFold(a.sourceDom, sourceDomain) {
			if strings.EqualFold(a.destUser, destUsername) && strings.EqualFold(a.destDom, destDomain) {
				return db.ErrAliasExists
			}
			return db.ErrAliasConflict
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
	id := m.nextAliasID
	m.nextAliasID++
	m.aliases = append(m.aliases, createdAlias{
		id:         id,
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
	sortAccounts(out)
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
	updated.TOTPLastStep = existing.TOTPLastStep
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
			acc.TOTPLastStep = 0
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
	sortDomainRecords(out)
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
	sortAliases(out)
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

func (m *mockStore) HasTLSPoliciesTable(_ context.Context) (bool, error) {
	return !m.tlsPoliciesMissing, nil
}

func (m *mockStore) ListTLSPolicies(_ context.Context) ([]db.TLSPolicy, error) {
	out := append([]db.TLSPolicy(nil), m.tlsPolicies...)
	sortTLSPolicies(out)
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

func (m *mockStore) ExportBackup(_ context.Context) (*db.BackupSnapshot, error) {
	if m.dbNotFound {
		return nil, db.ErrDatabaseNotFound
	}
	m.ensureDomainRecords()
	snap := &db.BackupSnapshot{
		FormatVersion:  db.BackupFormatVersion,
		CreatedAt:      time.Now().UTC(),
		Schema:         "vmail",
		Domains:        append([]db.Domain(nil), m.domainRecords...),
		HasTLSPolicies: !m.tlsPoliciesMissing,
	}
	for _, acc := range m.accounts {
		cp := *acc
		cp.TOTPSecret = strings.TrimSpace(cp.TOTPSecret)
		cp.TOTPEnabled = cp.TOTPSecret != ""
		snap.Accounts = append(snap.Accounts, cp)
	}
	for _, a := range m.aliases {
		snap.Aliases = append(snap.Aliases, db.Alias{
			ID:                  a.id,
			SourceUsername:      a.sourceUser,
			SourceDomain:        a.sourceDom,
			DestinationUsername: a.destUser,
			DestinationDomain:   a.destDom,
			Enabled:             a.enabled,
		})
	}
	if !m.tlsPoliciesMissing {
		snap.TLSPolicies = append([]db.TLSPolicy(nil), m.tlsPolicies...)
	}
	return snap, nil
}

func (m *mockStore) RestoreBackup(_ context.Context, snap *db.BackupSnapshot) error {
	if m.dbNotFound {
		return db.ErrDatabaseNotFound
	}
	if err := db.ValidateBackupSnapshot(snap); err != nil {
		return err
	}

	m.domainRecords = append([]db.Domain(nil), snap.Domains...)
	m.syncDomainStrings()
	var maxDomID int64
	for _, d := range m.domainRecords {
		if d.ID > maxDomID {
			maxDomID = d.ID
		}
	}
	m.nextDomainID = maxDomID + 1

	m.accounts = make(map[string]*db.Account, len(snap.Accounts))
	var maxAccID int64
	for _, acc := range snap.Accounts {
		cp := acc
		cp.TOTPSecret = strings.TrimSpace(cp.TOTPSecret)
		cp.TOTPEnabled = cp.TOTPSecret != ""
		key := strings.ToLower(cp.Username + "@" + cp.Domain)
		m.accounts[key] = &cp
		if cp.ID > maxAccID {
			maxAccID = cp.ID
		}
	}
	m.nextAccountID = maxAccID + 1

	m.aliases = make([]createdAlias, 0, len(snap.Aliases))
	var maxAliasID int64
	for _, a := range snap.Aliases {
		m.aliases = append(m.aliases, createdAlias{
			id:         a.ID,
			sourceUser: a.SourceUsername,
			sourceDom:  a.SourceDomain,
			destUser:   a.DestinationUsername,
			destDom:    a.DestinationDomain,
			enabled:    a.Enabled,
		})
		if a.ID > maxAliasID {
			maxAliasID = a.ID
		}
	}
	m.nextAliasID = maxAliasID + 1

	if snap.HasTLSPolicies {
		m.tlsPoliciesMissing = false
		m.tlsPolicies = append([]db.TLSPolicy(nil), snap.TLSPolicies...)
		var maxTLSID int64
		for _, p := range m.tlsPolicies {
			if p.ID > maxTLSID {
				maxTLSID = p.ID
			}
		}
		m.nextTLSPolicyID = maxTLSID + 1
	}
	return nil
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
		DBTableTLSPolicies:   "tlspolicies",
		PasswordScheme:       auth.SchemeSHA512Crypt,
		PasswordRounds:       1000, // fast for unit tests
		PasswordMinLength:    12,
		SessionSecret:        []byte("0123456789abcdef0123456789abcdef"),
		SessionTTL:           time.Hour,
		CookieSecure:         false,
		TrustProxyHeaders:    false,
		AllowSendOnlyLogin:   false,
		RequireAliasPrefix:   true,
		MaxUserAliases:       config.DefaultMaxUserAliases,
		TOTPIssuer:           "TuxNet-Mail",
		LoginRateLimitMax:    20,
		LoginRateLimitWindow: time.Minute,
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	srv, err := NewServer(cfg, store, logger)
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}
	srv.backupKDF = backup.KDFParams{Time: 1, MemoryKiB: 1024, Threads: 1}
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
				MaxAliases: 20,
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

func TestSelfServiceAliasMaxLimit20(t *testing.T) {
	hasher := auth.NewHasher(auth.SchemeSHA512Crypt, 1000)
	pwHash, err := hasher.Hash("LimitPass!2026")
	if err != nil {
		t.Fatalf("Hash failed: %v", err)
	}

	const totpSecret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
	var seeded []createdAlias
	// Seed 19 prefixed aliases for Clara (including one disabled alias to verify
	// inactive aliases still count toward the 20-alias limit).
	for i := 1; i <= 19; i++ {
		seeded = append(seeded, createdAlias{
			id:         int64(i),
			sourceUser: "cf-alias" + strconv.Itoa(i),
			sourceDom:  "example.net",
			destUser:   "clara.fischer",
			destDom:    "example.net",
			enabled:    i != 19,
		})
	}
	// Seed unprefixed admin-assigned aliases for Clara and aliases for another user;
	// none of these should reduce Clara's 20 self-service alias slots.
	seeded = append(seeded,
		createdAlias{id: 100, sourceUser: "ticket", sourceDom: "example.net", destUser: "clara.fischer", destDom: "example.net", enabled: true},
		createdAlias{id: 101, sourceUser: "newsletter", sourceDom: "example.net", destUser: "clara.fischer", destDom: "example.net", enabled: true},
		createdAlias{id: 102, sourceUser: "am-other", sourceDom: "example.net", destUser: "alex.meier", destDom: "example.net", enabled: true},
		createdAlias{id: 103, sourceUser: "cf-other", sourceDom: "example.net", destUser: "alex.meier", destDom: "example.net", enabled: true},
	)

	store := &mockStore{
		accounts: map[string]*db.Account{
			"clara.fischer@example.net": {
				ID:         7,
				Username:   "clara.fischer",
				Domain:     "example.net",
				Password:   pwHash,
				Quota:      2048,
				Enabled:    true,
				Prefix:     "cf-",
				MaxAliases: 20,
				TOTPSecret: totpSecret,
			},
		},
		domains: []string{"example.net"},
		aliases: seeded,
	}

	srv := newTestServer(t, store)
	// Verify zero config cleanly falls back to default 20.
	srv.cfg.MaxUserAliases = 0
	if got := srv.defaultMaxUserAliases(); got != 20 {
		t.Fatalf("defaultMaxUserAliases() = %d, want 20", got)
	}
	handler := srv.Handler()

	sessCookie, csrf := loginTestUser(t, handler, "clara.fischer@example.net", "LimitPass!2026", totpSecret)

	// 1. At 19/20, dashboard shows 19 / 20 and keeps create form visible.
	req19 := httptest.NewRequest(http.MethodGet, "/", nil)
	req19.Header.Set("Accept-Language", "en")
	req19.AddCookie(sessCookie)
	rec19 := httptest.NewRecorder()
	handler.ServeHTTP(rec19, req19)
	if rec19.Code != http.StatusOK {
		t.Fatalf("GET / at 19 aliases status = %d, want 200", rec19.Code)
	}
	body19 := rec19.Body.String()
	if !strings.Contains(body19, `<span class="count-badge">19 / 20</span>`) {
		t.Fatal("expected 19 / 20 alias count badge on dashboard")
	}
	if !strings.Contains(body19, `action="/aliases"`) {
		t.Fatal("expected alias creation form when below 20-alias limit")
	}

	// 2. Creating the 20th alias succeeds.
	form20 := url.Values{
		"csrf_token": {csrf},
		"domain":     {"example.net"},
		"alias":      {"alias20"},
	}
	reqCreate20 := httptest.NewRequest(http.MethodPost, "/aliases", strings.NewReader(form20.Encode()))
	reqCreate20.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqCreate20.AddCookie(sessCookie)
	recCreate20 := httptest.NewRecorder()
	handler.ServeHTTP(recCreate20, reqCreate20)
	if recCreate20.Code != http.StatusSeeOther || recCreate20.Header().Get("Location") != "/" {
		t.Fatalf("POST /aliases (20th) = %d -> %q, want 303 -> /", recCreate20.Code, recCreate20.Header().Get("Location"))
	}

	// 3. At 20/20, dashboard shows 20 / 20, hides create form, and displays limit notice.
	req20 := httptest.NewRequest(http.MethodGet, "/", nil)
	req20.Header.Set("Accept-Language", "en")
	req20.AddCookie(sessCookie)
	rec20 := httptest.NewRecorder()
	handler.ServeHTTP(rec20, req20)
	if rec20.Code != http.StatusOK {
		t.Fatalf("GET / at 20 aliases status = %d, want 200", rec20.Code)
	}
	body20 := rec20.Body.String()
	if !strings.Contains(body20, `<span class="count-badge">20 / 20</span>`) {
		t.Fatal("expected 20 / 20 alias count badge on dashboard")
	}
	if strings.Contains(body20, `action="/aliases"`) {
		t.Fatal("did not expect alias creation form once 20-alias limit is reached")
	}
	if !strings.Contains(body20, "maximum of 20 aliases") {
		t.Fatal("expected alias limit reached notice on dashboard")
	}

	// 4. Direct POST /aliases for a 21st alias is rejected with 409 Conflict.
	totalBefore := len(store.aliases)
	form21 := url.Values{
		"csrf_token": {csrf},
		"domain":     {"example.net"},
		"alias":      {"alias21"},
	}
	reqCreate21 := httptest.NewRequest(http.MethodPost, "/aliases", strings.NewReader(form21.Encode()))
	reqCreate21.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqCreate21.Header.Set("Accept-Language", "en")
	reqCreate21.AddCookie(sessCookie)
	recCreate21 := httptest.NewRecorder()
	handler.ServeHTTP(recCreate21, reqCreate21)
	if recCreate21.Code != http.StatusConflict {
		t.Fatalf("POST /aliases (21st) status = %d, want 409", recCreate21.Code)
	}
	if !strings.Contains(recCreate21.Body.String(), "maximum limit of 20 aliases") {
		t.Fatal("expected localized alias limit error message on 409 response")
	}
	if len(store.aliases) != totalBefore {
		t.Fatalf("store aliases mutated after hitting limit: got %d, want %d", len(store.aliases), totalBefore)
	}

	// 5. Deleting one alias drops count to 19/20 and allows creating alias21.
	reqDel := httptest.NewRequest(http.MethodPost, "/aliases/1/delete", strings.NewReader(url.Values{"csrf_token": {csrf}}.Encode()))
	reqDel.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqDel.AddCookie(sessCookie)
	recDel := httptest.NewRecorder()
	handler.ServeHTTP(recDel, reqDel)
	if recDel.Code != http.StatusSeeOther {
		t.Fatalf("POST /aliases/1/delete status = %d, want 303", recDel.Code)
	}

	reqRetry21 := httptest.NewRequest(http.MethodPost, "/aliases", strings.NewReader(form21.Encode()))
	reqRetry21.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqRetry21.AddCookie(sessCookie)
	recRetry21 := httptest.NewRecorder()
	handler.ServeHTTP(recRetry21, reqRetry21)
	if recRetry21.Code != http.StatusSeeOther || recRetry21.Header().Get("Location") != "/" {
		t.Fatalf("POST /aliases after delete = %d -> %q, want 303 -> /", recRetry21.Code, recRetry21.Header().Get("Location"))
	}
}

func TestPerUserCustomAliasLimitFromAccountColumn(t *testing.T) {
	store, password := newAdminTestStore(t)
	store.accounts["clara.fischer@example.net"].MaxAliases = 3
	store.aliases = append(store.aliases, createdAlias{
		id:         10,
		sourceUser: "cf-second",
		sourceDom:  "example.net",
		destUser:   "clara.fischer",
		destDom:    "example.net",
		enabled:    true,
	})

	srv := newTestServer(t, store)
	handler := srv.Handler()

	adminCookie, adminCSRF := loginTestUser(t, handler, "alex.meier@example.net", password, testAdminTOTPSecret)
	userCookie, userCSRF := loginTestUser(t, handler, "clara.fischer@example.net", password, testUserTOTPSecret)

	// 1. Clara has 2 prefixed aliases and individual max_aliases=3.
	reqDash := httptest.NewRequest(http.MethodGet, "/", nil)
	reqDash.Header.Set("Accept-Language", "en")
	reqDash.AddCookie(userCookie)
	recDash := httptest.NewRecorder()
	handler.ServeHTTP(recDash, reqDash)
	if recDash.Code != http.StatusOK || !strings.Contains(recDash.Body.String(), `<span class="count-badge">2 / 3</span>`) {
		t.Fatalf("expected 2 / 3 badge for Clara (status=%d)", recDash.Code)
	}

	// 2. Creating 3rd alias succeeds; creating 4th fails with 409 Conflict.
	createAlias := func(suffix string) *httptest.ResponseRecorder {
		form := url.Values{
			"csrf_token": {userCSRF},
			"domain":     {"example.net"},
			"alias":      {suffix},
		}
		req := httptest.NewRequest(http.MethodPost, "/aliases", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Accept-Language", "en")
		req.AddCookie(userCookie)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	if rec3 := createAlias("third"); rec3.Code != http.StatusSeeOther {
		t.Fatalf("3rd alias status = %d, want 303", rec3.Code)
	}
	rec4 := createAlias("fourth")
	if rec4.Code != http.StatusConflict || !strings.Contains(rec4.Body.String(), "maximum limit of 3 aliases") {
		t.Fatalf("4th alias status = %d, want 409 with limit-3 error", rec4.Code)
	}

	// 3. Admin raises Clara's individual max_aliases to 5 -> 4th alias now succeeds.
	updateClaraLimit := func(limit string) {
		form := url.Values{
			"csrf_token":  {adminCSRF},
			"username":    {"clara.fischer"},
			"domain":      {"example.net"},
			"quota":       {"2048"},
			"prefix":      {"cf-"},
			"max_aliases": {limit},
			"enabled":     {"true"},
		}
		req := httptest.NewRequest(http.MethodPost, "/admin/accounts/7/update", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(adminCookie)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusSeeOther {
			t.Fatalf("admin update max_aliases=%s status = %d, want 303", limit, rec.Code)
		}
	}

	updateClaraLimit("5")
	if store.accounts["clara.fischer@example.net"].MaxAliases != 5 {
		t.Fatalf("expected stored MaxAliases=5, got %d", store.accounts["clara.fischer@example.net"].MaxAliases)
	}

	reqDash5 := httptest.NewRequest(http.MethodGet, "/", nil)
	reqDash5.Header.Set("Accept-Language", "en")
	reqDash5.AddCookie(userCookie)
	recDash5 := httptest.NewRecorder()
	handler.ServeHTTP(recDash5, reqDash5)
	if !strings.Contains(recDash5.Body.String(), `<span class="count-badge">3 / 5</span>`) || !strings.Contains(recDash5.Body.String(), `action="/aliases"`) {
		t.Fatal("expected 3 / 5 badge and visible form after admin raised max_aliases to 5")
	}
	if rec4After := createAlias("fourth"); rec4After.Code != http.StatusSeeOther {
		t.Fatalf("4th alias after raising limit status = %d, want 303", rec4After.Code)
	}

	// 4. Admin sets Clara's max_aliases to 0 -> creation is disabled and rejected with 409.
	updateClaraLimit("0")
	reqDash0 := httptest.NewRequest(http.MethodGet, "/", nil)
	reqDash0.Header.Set("Accept-Language", "en")
	reqDash0.AddCookie(userCookie)
	recDash0 := httptest.NewRecorder()
	handler.ServeHTTP(recDash0, reqDash0)
	body0 := recDash0.Body.String()
	if strings.Contains(body0, `action="/aliases"`) || !strings.Contains(body0, "limit: 0") {
		t.Fatal("expected hidden create form and limit: 0 notice when max_aliases=0")
	}
	rec5 := createAlias("fifth")
	if rec5.Code != http.StatusConflict || !strings.Contains(rec5.Body.String(), "limit: 0") {
		t.Fatalf("POST /aliases with max_aliases=0 status = %d, want 409 with limit: 0 message", rec5.Code)
	}
}

func tableBody(t *testing.T, html string) string {
	t.Helper()
	start := strings.Index(html, "<tbody>")
	end := strings.Index(html, "</tbody>")
	if start < 0 || end < start {
		t.Fatalf("could not find <tbody>...</tbody> in HTML response")
	}
	return html[start:end]
}

func assertSubstringsInOrder(t *testing.T, body string, want []string) {
	t.Helper()
	pos := 0
	for _, s := range want {
		idx := strings.Index(body[pos:], s)
		if idx < 0 {
			t.Fatalf("expected %q to appear after byte %d in HTML response", s, pos)
		}
		pos += idx + len(s)
	}
}

func TestSelfServiceAlphabeticalOrdering(t *testing.T) {
	hasher := auth.NewHasher(auth.SchemeSHA512Crypt, 1000)
	pwHash, err := hasher.Hash("OrderPass!2026")
	if err != nil {
		t.Fatalf("Hash failed: %v", err)
	}

	const totpSecret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
	store := &mockStore{
		accounts: map[string]*db.Account{
			"clara.fischer@zebra.net": {
				ID:         7,
				Username:   "clara.fischer",
				Domain:     "zebra.net",
				Password:   pwHash,
				Quota:      2048,
				Enabled:    true,
				Prefix:     "cf-",
				MaxAliases: 20,
				TOTPSecret: totpSecret,
			},
		},
		domains: []string{"zebra.net", "alpha.org", "middle.com"},
		aliases: []createdAlias{
			{id: 1, sourceUser: "cf-zebra", sourceDom: "alpha.org", destUser: "clara.fischer", destDom: "zebra.net", enabled: true},
			{id: 2, sourceUser: "cf-Beta", sourceDom: "middle.com", destUser: "clara.fischer", destDom: "zebra.net", enabled: true},
			{id: 3, sourceUser: "cf-alpha", sourceDom: "zebra.net", destUser: "clara.fischer", destDom: "zebra.net", enabled: true},
			{id: 4, sourceUser: "cf-beta", sourceDom: "alpha.org", destUser: "clara.fischer", destDom: "zebra.net", enabled: true},
		},
	}

	srv := newTestServer(t, store)
	handler := srv.Handler()
	sessCookie, _ := loginTestUser(t, handler, "clara.fischer@zebra.net", "OrderPass!2026", totpSecret)

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(sessCookie)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET / status = %d, want 200", rec.Code)
	}
	body := rec.Body.String()

	// Domains dropdown must be in ascending alphabetical order.
	assertSubstringsInOrder(t, body, []string{
		`<option value="alpha.org"`,
		`<option value="middle.com"`,
		`<option value="zebra.net"`,
	})

	// Self-service aliases table must be in ascending alphabetical order by displayed address.
	assertSubstringsInOrder(t, tableBody(t, body), []string{
		`>cf-alpha@zebra.net<`,
		`>cf-beta@alpha.org<`,
		`>cf-Beta@middle.com<`,
		`>cf-zebra@alpha.org<`,
	})
}

func TestAboutPopupAndDeleteConfirmationPopups(t *testing.T) {
	store, password := newAdminTestStore(t)
	srv := newTestServer(t, store)
	handler := srv.Handler()

	// 1. Static about.json file is served directly from /static/.
	reqStatic := httptest.NewRequest(http.MethodGet, "/static/about.json", nil)
	recStatic := httptest.NewRecorder()
	handler.ServeHTTP(recStatic, reqStatic)
	if recStatic.Code != http.StatusOK || !strings.Contains(recStatic.Body.String(), `"author"`) {
		t.Fatalf("GET /static/about.json status=%d, expected 200 with author metadata", recStatic.Code)
	}
	if os.Getenv("CONTAINER_BUILD") == "1" {
		if strings.Contains(recStatic.Body.String(), "${") {
			t.Fatalf("GET /static/about.json still contains unresolved placeholders in container build: %s", recStatic.Body.String())
		}
	} else if strings.Contains(recStatic.Body.String(), "${") {
		cfBytes, err := os.ReadFile("../../Containerfile")
		if err != nil {
			t.Fatalf("read Containerfile: %v", err)
		}
		rendered, err := aboutmeta.Render(recStatic.Body.Bytes(), aboutmeta.ParseContainerfileArgs(string(cfBytes)))
		if err != nil {
			t.Fatalf("render about.json from Containerfile: %v", err)
		}
		parsed, err := loadAboutInfo(fstest.MapFS{"about.json": &fstest.MapFile{Data: rendered}})
		if err != nil {
			t.Fatalf("loadAboutInfo(rendered): %v", err)
		}
		srv.aboutInfo = parsed
	}

	// Verify stylesheet declares light/dark color-scheme and dark-mode popover styling.
	reqCSS := httptest.NewRequest(http.MethodGet, "/static/style.css?v="+srv.styleHash, nil)
	recCSS := httptest.NewRecorder()
	handler.ServeHTTP(recCSS, reqCSS)
	if recCSS.Code != http.StatusOK {
		t.Fatalf("GET /static/style.css status=%d, want 200", recCSS.Code)
	}
	cssBody := recCSS.Body.String()
	for _, want := range []string{"color-scheme: light dark;", "--modal-backdrop:", ".modal-popover::backdrop"} {
		if !strings.Contains(cssBody, want) {
			t.Fatalf("style.css missing dark-mode popover rule %q", want)
		}
	}

	adminCookie, _ := loginTestUser(t, handler, "alex.meier@example.net", password, testAdminTOTPSecret)
	userCookie, _ := loginTestUser(t, handler, "clara.fischer@example.net", password, testUserTOTPSecret)

	// 2. Topbar places About button between language selector (/lang) and logout (/logout)
	// and renders About pop-up populated from static/about.json in both EN and DE.
	for _, tc := range []struct {
		lang       string
		wantButton string
		wantLabel  string
		wantDesc   string
	}{
		{"en", `popovertarget="about-dialog">About</button>`, `<dt>Author</dt>`, "security-hardened Go web portal"},
		{"de", `popovertarget="about-dialog">Über</button>`, `<dt>Autor</dt>`, "sicherheitsgehärtetes Go-Webportal"},
	} {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Header.Set("Accept-Language", tc.lang)
		req.AddCookie(userCookie)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET / (%s) status = %d, want 200", tc.lang, rec.Code)
		}
		body := rec.Body.String()
		assertSubstringsInOrder(t, body, []string{
			`action="/lang"`,
			tc.wantButton,
			`action="/logout"`,
		})
		for _, want := range []string{
			`<meta name="color-scheme" content="light dark">`,
			`/static/style.css?v=` + srv.styleHash,
			`id="about-dialog" popover`,
			"TuxNet-Mail Self-Service Portal",
			"Marko Oldenburg",
			"development@cooltux.net",
			"https://git.cooltux.net/marko/tuxnetmail-selfservice",
			"<dt>GitHub</dt>",
			"https://github.com/CoolTuxNet/tuxnetmail-selfservice",
			"GNU General Public License v3.0 (GPL-3.0-or-later)",
			tc.wantLabel,
			tc.wantDesc,
		} {
			if !strings.Contains(body, want) {
				t.Fatalf("GET / (%s) missing %q in About pop-up", tc.lang, want)
			}
		}
	}

	// 3. Self-service alias deletion uses a confirmation context pop-up.
	reqDash := httptest.NewRequest(http.MethodGet, "/", nil)
	reqDash.AddCookie(userCookie)
	recDash := httptest.NewRecorder()
	handler.ServeHTTP(recDash, reqDash)
	dashBody := recDash.Body.String()
	for _, want := range []string{
		`popovertarget="confirm-delete-self-alias-2"`,
		`id="confirm-delete-self-alias-2" popover`,
		`action="/aliases/2/delete"`,
	} {
		if !strings.Contains(dashBody, want) {
			t.Fatalf("dashboard missing self-service delete confirmation popup element %q", want)
		}
	}

	// 4. All 4 admin table deletions use confirmation context pop-ups.
	adminChecks := []struct {
		path string
		want []string
	}{
		{"/admin/accounts", []string{`popovertarget="confirm-delete-account-7"`, `id="confirm-delete-account-7" popover`, `action="/admin/accounts/7/delete"`}},
		{"/admin/domains", []string{`popovertarget="confirm-delete-domain-2"`, `id="confirm-delete-domain-2" popover`, `action="/admin/domains/2/delete"`}},
		{"/admin/aliases", []string{`popovertarget="confirm-delete-admin-alias-1"`, `id="confirm-delete-admin-alias-1" popover`, `action="/admin/aliases/1/delete"`}},
		{"/admin/tlspolicies", []string{`popovertarget="confirm-delete-tlspolicy-1"`, `id="confirm-delete-tlspolicy-1" popover`, `action="/admin/tlspolicies/1/delete"`}},
	}
	for _, chk := range adminChecks {
		req := httptest.NewRequest(http.MethodGet, chk.path, nil)
		req.AddCookie(adminCookie)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s status = %d, want 200", chk.path, rec.Code)
		}
		body := rec.Body.String()
		for _, want := range chk.want {
			if !strings.Contains(body, want) {
				t.Fatalf("GET %s missing delete confirmation popup element %q", chk.path, want)
			}
		}
	}
}

func TestSelfServiceAliasSearch(t *testing.T) {
	hasher := auth.NewHasher(auth.SchemeSHA512Crypt, 1000)
	pwHash, err := hasher.Hash("SearchPass!2026")
	if err != nil {
		t.Fatalf("Hash failed: %v", err)
	}

	const totpSecret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
	store := &mockStore{
		accounts: map[string]*db.Account{
			"clara.fischer@example.net": {
				ID:         7,
				Username:   "clara.fischer",
				Domain:     "example.net",
				Password:   pwHash,
				Quota:      2048,
				Enabled:    true,
				Prefix:     "cf-",
				MaxAliases: 3,
				TOTPSecret: totpSecret,
			},
			"noprefix@example.net": {
				ID:         8,
				Username:   "noprefix",
				Domain:     "example.net",
				Password:   pwHash,
				Quota:      2048,
				Enabled:    true,
				Prefix:     "",
				MaxAliases: 20,
				TOTPSecret: totpSecret,
			},
		},
		domains: []string{"example.net", "example.org"},
		aliases: []createdAlias{
			{id: 1, sourceUser: "cf-shop", sourceDom: "example.net", destUser: "clara.fischer", destDom: "example.net", enabled: true},
			{id: 2, sourceUser: "cf-archive", sourceDom: "example.org", destUser: "clara.fischer", destDom: "example.net", enabled: false},
			{id: 3, sourceUser: "cf-shopping", sourceDom: "example.org", destUser: "clara.fischer", destDom: "example.net", enabled: true},
			{id: 4, sourceUser: "am-shop", sourceDom: "example.net", destUser: "alex.meier", destDom: "example.net", enabled: true},
		},
	}

	srv := newTestServer(t, store)
	handler := srv.Handler()

	// 0. Static filter.js is served and CSP permits only script-src 'self' (no unsafe-inline).
	reqJS := httptest.NewRequest(http.MethodGet, "/static/filter.js?v="+srv.scriptHash, nil)
	recJS := httptest.NewRecorder()
	handler.ServeHTTP(recJS, reqJS)
	if recJS.Code != http.StatusOK || !strings.Contains(recJS.Body.String(), "data-realtime-filter") {
		t.Fatalf("GET /static/filter.js status=%d, expected 200 with realtime filter script", recJS.Code)
	}
	csp := recJS.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "script-src 'self'") || strings.Contains(csp, "unsafe-inline") || strings.Contains(csp, "unsafe-eval") {
		t.Fatalf("unexpected CSP header %q", csp)
	}

	// Unauthenticated login page must not include filter.js.
	recLogin := httptest.NewRecorder()
	handler.ServeHTTP(recLogin, httptest.NewRequest(http.MethodGet, "/login", nil))
	if strings.Contains(recLogin.Body.String(), "/static/filter.js") {
		t.Fatal("did not expect filter.js script tag on /login page")
	}

	userCookie, csrf := loginTestUser(t, handler, "clara.fischer@example.net", "SearchPass!2026", totpSecret)

	// 1. Unfiltered dashboard shows real-time filter controls (reset hidden) and all 3 aliases.
	reqAll := httptest.NewRequest(http.MethodGet, "/", nil)
	reqAll.Header.Set("Accept-Language", "en")
	reqAll.AddCookie(userCookie)
	recAll := httptest.NewRecorder()
	handler.ServeHTTP(recAll, reqAll)
	if recAll.Code != http.StatusOK {
		t.Fatalf("GET / status = %d, want 200", recAll.Code)
	}
	allBody := recAll.Body.String()
	for _, want := range []string{
		`/static/filter.js?v=` + srv.scriptHash,
		`id="aliases-section" data-realtime-filter`,
		`id="self-alias-search"`,
		`type="search"`,
		`name="q"`,
		`data-filter-input`,
		`data-server-filtered="false"`,
		`data-filter-reset hidden`,
		`<span class="count-badge">3 / 3</span>`,
		`data-filter-badge="secondary" data-total="3" hidden`,
		`data-filter-text="cf-shop@example.net"`,
		`data-filter-empty`,
	} {
		if !strings.Contains(allBody, want) {
			t.Fatalf("GET / missing realtime filter element %q", want)
		}
	}

	// 2. Case-insensitive search filters aliases, keeps alphabetical order, and shows filtered badge.
	reqSearch := httptest.NewRequest(http.MethodGet, "/?q=SHOP", nil)
	reqSearch.Header.Set("Accept-Language", "en")
	reqSearch.AddCookie(userCookie)
	recSearch := httptest.NewRecorder()
	handler.ServeHTTP(recSearch, reqSearch)
	if recSearch.Code != http.StatusOK {
		t.Fatalf("GET /?q=SHOP status = %d, want 200", recSearch.Code)
	}
	searchBody := recSearch.Body.String()
	for _, want := range []string{
		`value="SHOP"`,
		`data-server-filtered="true"`,
		`<span class="count-badge">3 / 3</span>`,
		`<span class="count-badge count-badge-active" data-filter-badge="secondary" data-total="3">2 / 3</span>`,
		`href="/#aliases-section"`,
		`name="q" value="SHOP"`,
	} {
		if !strings.Contains(searchBody, want) {
			t.Fatalf("GET /?q=SHOP missing %q", want)
		}
	}
	tbl := tableBody(t, searchBody)
	assertSubstringsInOrder(t, tbl, []string{
		`>cf-shop@example.net<`,
		`>cf-shopping@example.org<`,
	})
	for _, forbid := range []string{"cf-archive@example.org", "am-shop@example.net"} {
		if strings.Contains(tbl, forbid) {
			t.Fatalf("filtered self-service table should not contain %q", forbid)
		}
	}

	// 3. Domain search matches domain part and still enforces total alias limit (3/3 -> create form hidden).
	reqEmpty := httptest.NewRequest(http.MethodGet, "/?q="+url.QueryEscape("<nomatch>"), nil)
	reqEmpty.Header.Set("Accept-Language", "en")
	reqEmpty.AddCookie(userCookie)
	recEmpty := httptest.NewRecorder()
	handler.ServeHTTP(recEmpty, reqEmpty)
	if recEmpty.Code != http.StatusOK {
		t.Fatalf("GET /?q=<nomatch> status = %d, want 200", recEmpty.Code)
	}
	emptyBody := recEmpty.Body.String()
	if strings.Contains(emptyBody, `action="/aliases"`) {
		t.Fatal("alias creation form must stay hidden at 3/3 even when search filters to 0 results")
	}
	if !strings.Contains(emptyBody, `No aliases matching &#34;&lt;nomatch&gt;&#34;.`) {
		t.Fatalf("expected HTML-escaped empty search state in EN")
	}
	if strings.Contains(emptyBody, "<nomatch>") {
		t.Fatal("search query must be HTML-escaped in response")
	}

	// 4. German empty search message renders properly.
	reqEmptyDE := httptest.NewRequest(http.MethodGet, "/?q=nixda", nil)
	reqEmptyDE.Header.Set("Accept-Language", "de")
	reqEmptyDE.AddCookie(userCookie)
	recEmptyDE := httptest.NewRecorder()
	handler.ServeHTTP(recEmptyDE, reqEmptyDE)
	if !strings.Contains(recEmptyDE.Body.String(), `Keine Aliase für „nixda“ gefunden.`) {
		t.Fatal("expected German empty search state message")
	}

	// 5. Status toggle and delete preserve active search query in redirect Location.
	formToggle := url.Values{
		"csrf_token": {csrf},
		"enabled":    {"false"},
		"q":          {"SHOP"},
	}
	reqToggle := httptest.NewRequest(http.MethodPost, "/aliases/1/status", strings.NewReader(formToggle.Encode()))
	reqToggle.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqToggle.AddCookie(userCookie)
	recToggle := httptest.NewRecorder()
	handler.ServeHTTP(recToggle, reqToggle)
	if recToggle.Code != http.StatusSeeOther || recToggle.Header().Get("Location") != "/?q=SHOP" {
		t.Fatalf("POST /aliases/1/status with q=SHOP -> %d %q, want 303 /?q=SHOP", recToggle.Code, recToggle.Header().Get("Location"))
	}

	formDel := url.Values{
		"csrf_token": {csrf},
		"q":          {"SHOP"},
	}
	reqDel := httptest.NewRequest(http.MethodPost, "/aliases/3/delete", strings.NewReader(formDel.Encode()))
	reqDel.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqDel.AddCookie(userCookie)
	recDel := httptest.NewRecorder()
	handler.ServeHTTP(recDel, reqDel)
	if recDel.Code != http.StatusSeeOther || recDel.Header().Get("Location") != "/?q=SHOP" {
		t.Fatalf("POST /aliases/3/delete with q=SHOP -> %d %q, want 303 /?q=SHOP", recDel.Code, recDel.Header().Get("Location"))
	}

	// 6. User without alias prefix does not see the alias search bar.
	noPrefixCookie, _ := loginTestUser(t, handler, "noprefix@example.net", "SearchPass!2026", totpSecret)
	reqNoPrefix := httptest.NewRequest(http.MethodGet, "/", nil)
	reqNoPrefix.AddCookie(noPrefixCookie)
	recNoPrefix := httptest.NewRecorder()
	handler.ServeHTTP(recNoPrefix, reqNoPrefix)
	if strings.Contains(recNoPrefix.Body.String(), `id="self-alias-search"`) {
		t.Fatal("did not expect alias search bar when account has no prefix")
	}
}
