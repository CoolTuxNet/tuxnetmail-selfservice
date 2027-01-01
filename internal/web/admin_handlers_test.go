package web

import (
	"bytes"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"tuxnet-mail/internal/auth"
	"tuxnet-mail/internal/db"
)

const (
	testAdminTOTPSecret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
	testUserTOTPSecret  = "KRSXG5CTMVRXEZLUJBSWY3DPEHPK3PXP"
)

func loginTestUser(t *testing.T, handler http.Handler, email, password, totpSecret string) (*http.Cookie, string) {
	t.Helper()

	recGet := httptest.NewRecorder()
	handler.ServeHTTP(recGet, httptest.NewRequest(http.MethodGet, "/login", nil))
	if recGet.Code != http.StatusOK {
		t.Fatalf("GET /login status = %d, want 200", recGet.Code)
	}
	loginCSRF := extractCSRF(t, recGet.Body.String())

	form := url.Values{
		"csrf_token": {loginCSRF},
		"email":      {email},
		"password":   {password},
	}
	reqPost := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
	reqPost.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for _, c := range recGet.Result().Cookies() {
		reqPost.AddCookie(c)
	}
	recPost := httptest.NewRecorder()
	handler.ServeHTTP(recPost, reqPost)
	if recPost.Code != http.StatusSeeOther || recPost.Header().Get("Location") != "/2fa/verify" {
		t.Fatalf("POST /login for %s got %d -> %q, want 303 -> /2fa/verify", email, recPost.Code, recPost.Header().Get("Location"))
	}

	var pendingCookie *http.Cookie
	for _, c := range recPost.Result().Cookies() {
		if c.Name == auth.Pending2FACookieName {
			pendingCookie = c
		}
	}
	if pendingCookie == nil {
		t.Fatalf("expected pending 2FA cookie for %s", email)
	}

	reqVerifyPage := httptest.NewRequest(http.MethodGet, "/2fa/verify", nil)
	reqVerifyPage.AddCookie(pendingCookie)
	recVerifyPage := httptest.NewRecorder()
	handler.ServeHTTP(recVerifyPage, reqVerifyPage)
	if recVerifyPage.Code != http.StatusOK {
		t.Fatalf("GET /2fa/verify for %s status = %d, want 200", email, recVerifyPage.Code)
	}
	verifyCSRF := extractCSRF(t, recVerifyPage.Body.String())

	code, err := auth.GenerateTOTPCode(totpSecret, time.Now())
	if err != nil {
		t.Fatalf("GenerateTOTPCode failed: %v", err)
	}
	reqVerify := httptest.NewRequest(http.MethodPost, "/2fa/verify", strings.NewReader(url.Values{
		"csrf_token": {verifyCSRF},
		"code":       {code},
	}.Encode()))
	reqVerify.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqVerify.AddCookie(pendingCookie)
	recVerify := httptest.NewRecorder()
	handler.ServeHTTP(recVerify, reqVerify)
	if recVerify.Code != http.StatusSeeOther || recVerify.Header().Get("Location") != "/" {
		t.Fatalf("POST /2fa/verify for %s got %d -> %q, want 303 -> /", email, recVerify.Code, recVerify.Header().Get("Location"))
	}

	var sessCookie *http.Cookie
	for _, c := range recVerify.Result().Cookies() {
		if c.Name == auth.SessionCookieName {
			sessCookie = c
		}
	}
	if sessCookie == nil {
		t.Fatalf("expected session cookie for %s", email)
	}

	reqDash := httptest.NewRequest(http.MethodGet, "/", nil)
	reqDash.AddCookie(sessCookie)
	recDash := httptest.NewRecorder()
	handler.ServeHTTP(recDash, reqDash)
	if recDash.Code != http.StatusOK {
		t.Fatalf("GET / for %s status = %d, want 200", email, recDash.Code)
	}
	return sessCookie, extractCSRF(t, recDash.Body.String())
}

func newAdminTestStore(t *testing.T) (*mockStore, string) {
	t.Helper()
	hasher := auth.NewHasher(auth.SchemeSHA512Crypt, 1000)
	pwHash, err := hasher.Hash("AdminPass!2026")
	if err != nil {
		t.Fatalf("Hash failed: %v", err)
	}
	store := &mockStore{
		accounts: map[string]*db.Account{
			"alex.meier@example.net": {
				ID:         2,
				Username:   "alex.meier",
				Domain:     "example.net",
				Password:   pwHash,
				Quota:      2048,
				Enabled:    true,
				SendOnly:   false,
				Prefix:     "am-",
				MaxAliases: 20,
				Admin:      true,
				TOTPSecret: testAdminTOTPSecret,
			},
			"clara.fischer@example.net": {
				ID:         7,
				Username:   "clara.fischer",
				Domain:     "example.net",
				Password:   pwHash,
				Quota:      2048,
				Enabled:    true,
				SendOnly:   false,
				Prefix:     "cf-",
				MaxAliases: 20,
				Admin:      false,
				TOTPSecret: testUserTOTPSecret,
			},
		},
		domainRecords: []db.Domain{
			{ID: 2, Domain: "example.net"},
			{ID: 3, Domain: "example.com"},
		},
		aliases: []createdAlias{
			{id: 1, sourceUser: "postmaster", sourceDom: "example.net", destUser: "alex.meier", destDom: "example.net", enabled: true},
			{id: 2, sourceUser: "cf-invoices", sourceDom: "example.net", destUser: "clara.fischer", destDom: "example.net", enabled: true},
		},
		tlsPolicies: []db.TLSPolicy{
			{ID: 1, Domain: "gmx.de", Policy: "encrypt", Params: ""},
		},
	}
	return store, "AdminPass!2026"
}

func TestAdminAccessControl(t *testing.T) {
	store, password := newAdminTestStore(t)
	srv := newTestServer(t, store)
	handler := srv.Handler()

	// 1. Unauthenticated access redirects to /login.
	for _, path := range []string{"/admin", "/admin/", "/admin/accounts", "/admin/domains", "/admin/aliases", "/admin/tlspolicies", "/admin/backup"} {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/login" {
			t.Fatalf("unauthenticated GET %s = %d -> %q, want 303 -> /login", path, rec.Code, rec.Header().Get("Location"))
		}
	}

	// 2. Regular non-admin user must not see Admin link and gets 403 on all admin routes.
	userCookie, userCSRF := loginTestUser(t, handler, "clara.fischer@example.net", password, testUserTOTPSecret)

	reqDash := httptest.NewRequest(http.MethodGet, "/", nil)
	reqDash.AddCookie(userCookie)
	recDash := httptest.NewRecorder()
	handler.ServeHTTP(recDash, reqDash)
	if strings.Contains(recDash.Body.String(), `href="/admin/accounts"`) {
		t.Fatal("non-admin user should not see Admin navigation link on dashboard")
	}

	for _, path := range []string{"/admin", "/admin/", "/admin/accounts", "/admin/domains", "/admin/aliases", "/admin/tlspolicies", "/admin/backup"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.AddCookie(userCookie)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("non-admin GET %s status = %d, want 403", path, rec.Code)
		}
	}

	postRoutes := []string{
		"/admin/accounts",
		"/admin/accounts/2/update",
		"/admin/accounts/2/delete",
		"/admin/accounts/2/reset-2fa",
		"/admin/domains",
		"/admin/domains/2/update",
		"/admin/domains/2/delete",
		"/admin/aliases",
		"/admin/aliases/1/update",
		"/admin/aliases/1/delete",
		"/admin/tlspolicies",
		"/admin/tlspolicies/1/update",
		"/admin/tlspolicies/1/delete",
		"/admin/backup/export",
		"/admin/backup/restore",
	}
	for _, path := range postRoutes {
		form := url.Values{"csrf_token": {userCSRF}, "domain": {"evil.example"}, "policy": {"none"}}
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(userCookie)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("non-admin POST %s status = %d, want 403", path, rec.Code)
		}
	}
	if len(store.accounts) != 2 || len(store.domainRecords) != 2 || len(store.aliases) != 2 || len(store.tlsPolicies) != 1 {
		t.Fatal("non-admin requests must not mutate store state")
	}

	// 3. Revoking admin=FALSE in DB takes effect immediately for an active session.
	adminCookie, _ := loginTestUser(t, handler, "alex.meier@example.net", password, testAdminTOTPSecret)
	reqOK := httptest.NewRequest(http.MethodGet, "/admin/accounts", nil)
	reqOK.AddCookie(adminCookie)
	recOK := httptest.NewRecorder()
	handler.ServeHTTP(recOK, reqOK)
	if recOK.Code != http.StatusOK {
		t.Fatalf("admin GET /admin/accounts status = %d, want 200", recOK.Code)
	}

	store.accounts["alex.meier@example.net"].Admin = false
	reqRevoked := httptest.NewRequest(http.MethodGet, "/admin/accounts", nil)
	reqRevoked.AddCookie(adminCookie)
	recRevoked := httptest.NewRecorder()
	handler.ServeHTTP(recRevoked, reqRevoked)
	if recRevoked.Code != http.StatusForbidden {
		t.Fatalf("revoked admin GET /admin/accounts status = %d, want 403", recRevoked.Code)
	}
}

func TestAdminDomainsCRUD(t *testing.T) {
	store, password := newAdminTestStore(t)
	srv := newTestServer(t, store)
	handler := srv.Handler()
	adminCookie, csrf := loginTestUser(t, handler, "alex.meier@example.net", password, testAdminTOTPSecret)

	// Admin sees navigation link and /admin redirects to /admin/accounts.
	reqDash := httptest.NewRequest(http.MethodGet, "/", nil)
	reqDash.AddCookie(adminCookie)
	recDash := httptest.NewRecorder()
	handler.ServeHTTP(recDash, reqDash)
	if !strings.Contains(recDash.Body.String(), `href="/admin/accounts"`) {
		t.Fatal("expected Admin navigation link on dashboard for admin user")
	}

	reqIdx := httptest.NewRequest(http.MethodGet, "/admin", nil)
	reqIdx.AddCookie(adminCookie)
	recIdx := httptest.NewRecorder()
	handler.ServeHTTP(recIdx, reqIdx)
	if recIdx.Code != http.StatusSeeOther || recIdx.Header().Get("Location") != "/admin/accounts" {
		t.Fatalf("GET /admin = %d -> %q, want 303 -> /admin/accounts", recIdx.Code, recIdx.Header().Get("Location"))
	}

	// Create valid domain.
	formCreate := url.Values{"csrf_token": {csrf}, "domain": {"Example.ORG"}}
	reqCreate := httptest.NewRequest(http.MethodPost, "/admin/domains", strings.NewReader(formCreate.Encode()))
	reqCreate.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqCreate.AddCookie(adminCookie)
	recCreate := httptest.NewRecorder()
	handler.ServeHTTP(recCreate, reqCreate)
	if recCreate.Code != http.StatusSeeOther || recCreate.Header().Get("Location") != "/admin/domains" {
		t.Fatalf("POST /admin/domains = %d -> %q, want 303 -> /admin/domains", recCreate.Code, recCreate.Header().Get("Location"))
	}

	// Duplicate domain returns 409 Conflict.
	reqDup := httptest.NewRequest(http.MethodPost, "/admin/domains", strings.NewReader(formCreate.Encode()))
	reqDup.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqDup.AddCookie(adminCookie)
	recDup := httptest.NewRecorder()
	handler.ServeHTTP(recDup, reqDup)
	if recDup.Code != http.StatusConflict {
		t.Fatalf("duplicate POST /admin/domains = %d, want 409", recDup.Code)
	}

	// Invalid domain returns 400 Bad Request.
	formBad := url.Values{"csrf_token": {csrf}, "domain": {"not_a_valid_domain"}}
	reqBad := httptest.NewRequest(http.MethodPost, "/admin/domains", strings.NewReader(formBad.Encode()))
	reqBad.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqBad.AddCookie(adminCookie)
	recBad := httptest.NewRecorder()
	handler.ServeHTTP(recBad, reqBad)
	if recBad.Code != http.StatusBadRequest {
		t.Fatalf("invalid POST /admin/domains = %d, want 400", recBad.Code)
	}

	// Find created domain ID.
	var newDomainID int64
	for _, d := range store.domainRecords {
		if d.Domain == "example.org" {
			newDomainID = d.ID
		}
	}
	if newDomainID == 0 {
		t.Fatal("expected example.org to be stored")
	}

	// Edit page renders prefilled form and Domains table omits the ID column.
	reqEdit := httptest.NewRequest(http.MethodGet, "/admin/domains?edit="+strconv.FormatInt(newDomainID, 10), nil)
	reqEdit.AddCookie(adminCookie)
	recEdit := httptest.NewRecorder()
	handler.ServeHTTP(recEdit, reqEdit)
	editBody := recEdit.Body.String()
	if recEdit.Code != http.StatusOK || !strings.Contains(editBody, `value="example.org"`) {
		t.Fatalf("GET /admin/domains?edit=%d status=%d, expected prefilled example.org", newDomainID, recEdit.Code)
	}
	if strings.Contains(editBody, `>#`+strconv.FormatInt(newDomainID, 10)+`<`) {
		t.Fatalf("did not expect domain ID column in /admin/domains table")
	}

	// Rename unused domain.
	formRename := url.Values{"csrf_token": {csrf}, "domain": {"renamed.org"}}
	reqRename := httptest.NewRequest(http.MethodPost, "/admin/domains/"+strconv.FormatInt(newDomainID, 10)+"/update", strings.NewReader(formRename.Encode()))
	reqRename.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqRename.AddCookie(adminCookie)
	recRename := httptest.NewRecorder()
	handler.ServeHTTP(recRename, reqRename)
	if recRename.Code != http.StatusSeeOther {
		t.Fatalf("POST /admin/domains/%d/update status = %d, want 303", newDomainID, recRename.Code)
	}

	// Attempting to rename or delete in-use domain (example.net, id=2) returns 409 Conflict.
	reqInUseUpd := httptest.NewRequest(http.MethodPost, "/admin/domains/2/update", strings.NewReader(url.Values{"csrf_token": {csrf}, "domain": {"other.net"}}.Encode()))
	reqInUseUpd.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqInUseUpd.AddCookie(adminCookie)
	recInUseUpd := httptest.NewRecorder()
	handler.ServeHTTP(recInUseUpd, reqInUseUpd)
	if recInUseUpd.Code != http.StatusConflict {
		t.Fatalf("rename in-use domain status = %d, want 409", recInUseUpd.Code)
	}

	reqInUseDel := httptest.NewRequest(http.MethodPost, "/admin/domains/2/delete", strings.NewReader(url.Values{"csrf_token": {csrf}}.Encode()))
	reqInUseDel.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqInUseDel.AddCookie(adminCookie)
	recInUseDel := httptest.NewRecorder()
	handler.ServeHTTP(recInUseDel, reqInUseDel)
	if recInUseDel.Code != http.StatusConflict {
		t.Fatalf("delete in-use domain status = %d, want 409", recInUseDel.Code)
	}

	// Delete unused domain succeeds.
	reqDel := httptest.NewRequest(http.MethodPost, "/admin/domains/"+strconv.FormatInt(newDomainID, 10)+"/delete", strings.NewReader(url.Values{"csrf_token": {csrf}}.Encode()))
	reqDel.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqDel.AddCookie(adminCookie)
	recDel := httptest.NewRecorder()
	handler.ServeHTTP(recDel, reqDel)
	if recDel.Code != http.StatusSeeOther {
		t.Fatalf("delete unused domain status = %d, want 303", recDel.Code)
	}
	if len(store.domainRecords) != 2 {
		t.Fatalf("expected 2 remaining domains, got %d", len(store.domainRecords))
	}

	// Language switcher preserves /admin/domains path.
	reqLang := httptest.NewRequest(http.MethodPost, "/lang", strings.NewReader(url.Values{"lang": {"de"}, "next": {"/admin/domains"}}.Encode()))
	reqLang.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recLang := httptest.NewRecorder()
	handler.ServeHTTP(recLang, reqLang)
	if recLang.Code != http.StatusSeeOther || recLang.Header().Get("Location") != "/admin/domains" {
		t.Fatalf("POST /lang from /admin/domains = %d -> %q, want 303 -> /admin/domains", recLang.Code, recLang.Header().Get("Location"))
	}
}

func TestAdminAccountsCRUD(t *testing.T) {
	store, password := newAdminTestStore(t)
	srv := newTestServer(t, store)
	handler := srv.Handler()
	adminCookie, csrf := loginTestUser(t, handler, "alex.meier@example.net", password, testAdminTOTPSecret)

	// 0. GET /admin/accounts pre-fills default max_aliases=20.
	reqPage := httptest.NewRequest(http.MethodGet, "/admin/accounts", nil)
	reqPage.Header.Set("Accept-Language", "en")
	reqPage.AddCookie(adminCookie)
	recPage := httptest.NewRecorder()
	handler.ServeHTTP(recPage, reqPage)
	if recPage.Code != http.StatusOK || !strings.Contains(recPage.Body.String(), `name="max_aliases"`) || !strings.Contains(recPage.Body.String(), `value="20"`) {
		t.Fatalf("GET /admin/accounts status=%d, expected default max_aliases=20 input", recPage.Code)
	}

	// 1. Create a new account with custom max_aliases=35.
	formCreate := url.Values{
		"csrf_token":       {csrf},
		"username":         {"alice.smith"},
		"domain":           {"example.com"},
		"password":         {"AliceSecret!2026"},
		"confirm_password": {"AliceSecret!2026"},
		"quota":            {"4096"},
		"prefix":           {"as-"},
		"max_aliases":      {"35"},
		"enabled":          {"true"},
	}
	reqCreate := httptest.NewRequest(http.MethodPost, "/admin/accounts", strings.NewReader(formCreate.Encode()))
	reqCreate.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqCreate.AddCookie(adminCookie)
	recCreate := httptest.NewRecorder()
	handler.ServeHTTP(recCreate, reqCreate)
	if recCreate.Code != http.StatusSeeOther || recCreate.Header().Get("Location") != "/admin/accounts" {
		t.Fatalf("POST /admin/accounts = %d -> %q, want 303 -> /admin/accounts", recCreate.Code, recCreate.Header().Get("Location"))
	}

	alice, ok := store.accounts["alice.smith@example.com"]
	if !ok {
		t.Fatal("expected alice.smith@example.com in store")
	}
	if alice.Quota != 4096 || alice.Prefix != "as-" || alice.MaxAliases != 35 || !alice.Enabled || alice.SendOnly || alice.Admin || !alice.MustChangePassword {
		t.Fatalf("unexpected created account fields: %+v", alice)
	}
	verified, err := auth.VerifyPassword("AliceSecret!2026", alice.Password)
	if err != nil || !verified {
		t.Fatalf("created account password verification failed: ok=%v err=%v", verified, err)
	}
	origAliceHash := alice.Password

	// 1b. Invalid max_aliases is rejected with 400 Bad Request.
	for _, badLimit := range []string{"-1", "10001", "abc", ""} {
		formBadLimit := url.Values{
			"csrf_token":       {csrf},
			"username":         {"bob.bad"},
			"domain":           {"example.com"},
			"password":         {"BobSecret!2026"},
			"confirm_password": {"BobSecret!2026"},
			"quota":            {"2048"},
			"prefix":           {"bb-"},
			"max_aliases":      {badLimit},
			"enabled":          {"true"},
		}
		reqBad := httptest.NewRequest(http.MethodPost, "/admin/accounts", strings.NewReader(formBadLimit.Encode()))
		reqBad.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		reqBad.AddCookie(adminCookie)
		recBad := httptest.NewRecorder()
		handler.ServeHTTP(recBad, reqBad)
		if recBad.Code != http.StatusBadRequest {
			t.Fatalf("POST /admin/accounts with max_aliases=%q status = %d, want 400", badLimit, recBad.Code)
		}
	}

	// 2. Duplicate account returns 409 Conflict.
	reqDup := httptest.NewRequest(http.MethodPost, "/admin/accounts", strings.NewReader(formCreate.Encode()))
	reqDup.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqDup.AddCookie(adminCookie)
	recDup := httptest.NewRecorder()
	handler.ServeHTTP(recDup, reqDup)
	if recDup.Code != http.StatusConflict {
		t.Fatalf("duplicate POST /admin/accounts = %d, want 409", recDup.Code)
	}

	// 3. Edit account without changing password keeps existing hash and updates flags/quota/max_aliases.
	aliceIDStr := strconv.FormatInt(alice.ID, 10)
	reqEditPage := httptest.NewRequest(http.MethodGet, "/admin/accounts?edit="+aliceIDStr, nil)
	reqEditPage.AddCookie(adminCookie)
	recEditPage := httptest.NewRecorder()
	handler.ServeHTTP(recEditPage, reqEditPage)
	if recEditPage.Code != http.StatusOK || !strings.Contains(recEditPage.Body.String(), `value="35"`) {
		t.Fatalf("GET /admin/accounts?edit=%s status=%d, expected prefilled max_aliases=35", aliceIDStr, recEditPage.Code)
	}

	formUpdateNoPw := url.Values{
		"csrf_token":  {csrf},
		"username":    {"alice.smith"},
		"domain":      {"example.net"},
		"quota":       {"8192"},
		"prefix":      {"asm-"},
		"max_aliases": {"50"},
		"enabled":     {"true"},
		"admin":       {"true"},
	}
	reqUpd := httptest.NewRequest(http.MethodPost, "/admin/accounts/"+aliceIDStr+"/update", strings.NewReader(formUpdateNoPw.Encode()))
	reqUpd.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqUpd.AddCookie(adminCookie)
	recUpd := httptest.NewRecorder()
	handler.ServeHTTP(recUpd, reqUpd)
	if recUpd.Code != http.StatusSeeOther {
		t.Fatalf("POST /admin/accounts/%s/update (no pw) status = %d, want 303", aliceIDStr, recUpd.Code)
	}
	aliceUpdated := store.accounts["alice.smith@example.net"]
	if aliceUpdated == nil {
		t.Fatal("expected updated account at alice.smith@example.net")
	}
	if aliceUpdated.Password != origAliceHash || aliceUpdated.Quota != 8192 || aliceUpdated.Prefix != "asm-" || aliceUpdated.MaxAliases != 50 || !aliceUpdated.Admin {
		t.Fatalf("unexpected updated account: %+v", aliceUpdated)
	}

	// 4. Edit account with new password updates hash.
	formUpdatePw := url.Values{
		"csrf_token":       {csrf},
		"username":         {"alice.smith"},
		"domain":           {"example.net"},
		"password":         {"AliceNewPass!2026"},
		"confirm_password": {"AliceNewPass!2026"},
		"quota":            {"8192"},
		"prefix":           {"asm-"},
		"max_aliases":      {"50"},
		"enabled":          {"true"},
	}
	reqUpdPw := httptest.NewRequest(http.MethodPost, "/admin/accounts/"+aliceIDStr+"/update", strings.NewReader(formUpdatePw.Encode()))
	reqUpdPw.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqUpdPw.AddCookie(adminCookie)
	recUpdPw := httptest.NewRecorder()
	handler.ServeHTTP(recUpdPw, reqUpdPw)
	if recUpdPw.Code != http.StatusSeeOther {
		t.Fatalf("POST /admin/accounts/%s/update (with pw) status = %d, want 303", aliceIDStr, recUpdPw.Code)
	}
	verifiedNew, err := auth.VerifyPassword("AliceNewPass!2026", store.accounts["alice.smith@example.net"].Password)
	if err != nil || !verifiedNew {
		t.Fatalf("new password failed verification: ok=%v err=%v", verifiedNew, err)
	}

	// 5. Self-lockout and self-delete protections for currently signed-in admin (id=2).
	formSelfDemote := url.Values{
		"csrf_token":  {csrf},
		"username":    {"alex.meier"},
		"domain":      {"example.net"},
		"quota":       {"2048"},
		"prefix":      {"am-"},
		"max_aliases": {"20"},
		"enabled":     {"true"},
	}
	reqDemote := httptest.NewRequest(http.MethodPost, "/admin/accounts/2/update", strings.NewReader(formSelfDemote.Encode()))
	reqDemote.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqDemote.AddCookie(adminCookie)
	recDemote := httptest.NewRecorder()
	handler.ServeHTTP(recDemote, reqDemote)
	if recDemote.Code != http.StatusBadRequest {
		t.Fatalf("self-demote status = %d, want 400", recDemote.Code)
	}
	if !store.accounts["alex.meier@example.net"].Admin {
		t.Fatal("admin must not be able to revoke own admin flag")
	}

	reqSelfDel := httptest.NewRequest(http.MethodPost, "/admin/accounts/2/delete", strings.NewReader(url.Values{"csrf_token": {csrf}}.Encode()))
	reqSelfDel.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqSelfDel.AddCookie(adminCookie)
	recSelfDel := httptest.NewRecorder()
	handler.ServeHTTP(recSelfDel, reqSelfDel)
	if recSelfDel.Code != http.StatusBadRequest {
		t.Fatalf("self-delete status = %d, want 400", recSelfDel.Code)
	}
	if store.accounts["alex.meier@example.net"] == nil {
		t.Fatal("admin must not be able to delete own account")
	}

	// 6. Admin updating own account (including password) re-issues a valid session cookie.
	formSelfUpdate := url.Values{
		"csrf_token":       {csrf},
		"username":         {"alex.meier"},
		"domain":           {"example.net"},
		"password":         {"AlexRotated!2026"},
		"confirm_password": {"AlexRotated!2026"},
		"quota":            {"4096"},
		"prefix":           {"am-"},
		"max_aliases":      {"20"},
		"enabled":          {"true"},
		"admin":            {"true"},
	}
	reqSelfUpd := httptest.NewRequest(http.MethodPost, "/admin/accounts/2/update", strings.NewReader(formSelfUpdate.Encode()))
	reqSelfUpd.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqSelfUpd.AddCookie(adminCookie)
	recSelfUpd := httptest.NewRecorder()
	handler.ServeHTTP(recSelfUpd, reqSelfUpd)
	if recSelfUpd.Code != http.StatusSeeOther {
		t.Fatalf("self-update status = %d, want 303", recSelfUpd.Code)
	}
	var rotatedCookie *http.Cookie
	for _, c := range recSelfUpd.Result().Cookies() {
		if c.Name == auth.SessionCookieName {
			rotatedCookie = c
		}
	}
	if rotatedCookie == nil {
		t.Fatal("expected re-issued session cookie after admin updated own password")
	}
	reqAfterSelf := httptest.NewRequest(http.MethodGet, "/admin/accounts", nil)
	reqAfterSelf.AddCookie(rotatedCookie)
	recAfterSelf := httptest.NewRecorder()
	handler.ServeHTTP(recAfterSelf, reqAfterSelf)
	if recAfterSelf.Code != http.StatusOK {
		t.Fatalf("GET /admin/accounts with rotated cookie status = %d, want 200", recAfterSelf.Code)
	}
	adminCookie = rotatedCookie
	csrf = extractCSRF(t, recAfterSelf.Body.String())

	// 7. Delete another account succeeds.
	reqDel := httptest.NewRequest(http.MethodPost, "/admin/accounts/"+aliceIDStr+"/delete", strings.NewReader(url.Values{"csrf_token": {csrf}}.Encode()))
	reqDel.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqDel.AddCookie(adminCookie)
	recDel := httptest.NewRecorder()
	handler.ServeHTTP(recDel, reqDel)
	if recDel.Code != http.StatusSeeOther {
		t.Fatalf("delete account status = %d, want 303", recDel.Code)
	}
	if store.accounts["alice.smith@example.net"] != nil {
		t.Fatal("expected deleted account to be removed from store")
	}

	// 8. Bad CSRF token is rejected with 403.
	reqBadCSRF := httptest.NewRequest(http.MethodPost, "/admin/accounts/7/delete", strings.NewReader(url.Values{"csrf_token": {"invalid"}}.Encode()))
	reqBadCSRF.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqBadCSRF.AddCookie(adminCookie)
	recBadCSRF := httptest.NewRecorder()
	handler.ServeHTTP(recBadCSRF, reqBadCSRF)
	if recBadCSRF.Code != http.StatusForbidden {
		t.Fatalf("bad CSRF on delete account status = %d, want 403", recBadCSRF.Code)
	}
}

func TestAdminAliasesCRUD(t *testing.T) {
	store, password := newAdminTestStore(t)
	srv := newTestServer(t, store)
	handler := srv.Handler()
	adminCookie, csrf := loginTestUser(t, handler, "alex.meier@example.net", password, testAdminTOTPSecret)

	// 1. GET /admin/aliases lists all aliases across users (including unprefixed).
	reqList := httptest.NewRequest(http.MethodGet, "/admin/aliases", nil)
	reqList.AddCookie(adminCookie)
	recList := httptest.NewRecorder()
	handler.ServeHTTP(recList, reqList)
	if recList.Code != http.StatusOK {
		t.Fatalf("GET /admin/aliases status = %d, want 200", recList.Code)
	}
	body := recList.Body.String()
	for _, want := range []string{"postmaster@example.net", "cf-invoices@example.net"} {
		if !strings.Contains(body, want) {
			t.Fatalf("expected alias %q in admin aliases list", want)
		}
	}

	// 2. Create unprefixed alias and fan-out alias with same source -> different destination.
	for _, destUser := range []string{"alex.meier", "clara.fischer"} {
		form := url.Values{
			"csrf_token":           {csrf},
			"source_username":      {"info"},
			"source_domain":        {"example.net"},
			"destination_username": {destUser},
			"destination_domain":   {"example.net"},
			"enabled":              {"true"},
		}
		req := httptest.NewRequest(http.MethodPost, "/admin/aliases", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(adminCookie)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusSeeOther {
			t.Fatalf("POST /admin/aliases (info -> %s) status = %d, want 303", destUser, rec.Code)
		}
	}

	// 3. Exact duplicate alias returns 409 Conflict.
	dupForm := url.Values{
		"csrf_token":           {csrf},
		"source_username":      {"info"},
		"source_domain":        {"example.net"},
		"destination_username": {"alex.meier"},
		"destination_domain":   {"example.net"},
		"enabled":              {"true"},
	}
	reqDup := httptest.NewRequest(http.MethodPost, "/admin/aliases", strings.NewReader(dupForm.Encode()))
	reqDup.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqDup.AddCookie(adminCookie)
	recDup := httptest.NewRecorder()
	handler.ServeHTTP(recDup, reqDup)
	if recDup.Code != http.StatusConflict {
		t.Fatalf("duplicate POST /admin/aliases status = %d, want 409", recDup.Code)
	}

	// 4. Create catch-all alias (empty source_username) forwarding to an external address.
	catchAllForm := url.Values{
		"csrf_token":           {csrf},
		"source_username":      {""},
		"source_domain":        {"example.com"},
		"destination_username": {"archive+mail"},
		"destination_domain":   {"external.example"},
		"enabled":              {"true"},
	}
	reqCatchAll := httptest.NewRequest(http.MethodPost, "/admin/aliases", strings.NewReader(catchAllForm.Encode()))
	reqCatchAll.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqCatchAll.AddCookie(adminCookie)
	recCatchAll := httptest.NewRecorder()
	handler.ServeHTTP(recCatchAll, reqCatchAll)
	if recCatchAll.Code != http.StatusSeeOther {
		t.Fatalf("POST /admin/aliases (catch-all) status = %d, want 303", recCatchAll.Code)
	}

	var catchAllID int64
	for _, a := range store.aliases {
		if a.sourceUser == "" && a.sourceDom == "example.com" {
			catchAllID = a.id
		}
	}
	if catchAllID == 0 {
		t.Fatal("expected catch-all alias in store")
	}

	// 5. Edit catch-all alias: disable and update destination.
	editForm := url.Values{
		"csrf_token":           {csrf},
		"source_username":      {""},
		"source_domain":        {"example.com"},
		"destination_username": {"alex.meier"},
		"destination_domain":   {"example.net"},
	}
	reqUpd := httptest.NewRequest(http.MethodPost, "/admin/aliases/"+strconv.FormatInt(catchAllID, 10)+"/update", strings.NewReader(editForm.Encode()))
	reqUpd.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqUpd.AddCookie(adminCookie)
	recUpd := httptest.NewRecorder()
	handler.ServeHTTP(recUpd, reqUpd)
	if recUpd.Code != http.StatusSeeOther {
		t.Fatalf("POST /admin/aliases/%d/update status = %d, want 303", catchAllID, recUpd.Code)
	}
	updated, err := store.GetAliasByID(t.Context(), catchAllID)
	if err != nil {
		t.Fatalf("GetAliasByID(%d) failed: %v", catchAllID, err)
	}
	if updated.Enabled || updated.DestinationEmail() != "alex.meier@example.net" {
		t.Fatalf("unexpected updated alias: %+v", updated)
	}

	// 6. Delete alias succeeds.
	reqDel := httptest.NewRequest(http.MethodPost, "/admin/aliases/"+strconv.FormatInt(catchAllID, 10)+"/delete", strings.NewReader(url.Values{"csrf_token": {csrf}}.Encode()))
	reqDel.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqDel.AddCookie(adminCookie)
	recDel := httptest.NewRecorder()
	handler.ServeHTTP(recDel, reqDel)
	if recDel.Code != http.StatusSeeOther {
		t.Fatalf("POST /admin/aliases/%d/delete status = %d, want 303", catchAllID, recDel.Code)
	}
	if _, err := store.GetAliasByID(t.Context(), catchAllID); err == nil {
		t.Fatal("expected deleted alias to be absent from store")
	}
}

func TestAdminTLSPoliciesCRUD(t *testing.T) {
	store, password := newAdminTestStore(t)
	srv := newTestServer(t, store)
	handler := srv.Handler()
	adminCookie, csrf := loginTestUser(t, handler, "alex.meier@example.net", password, testAdminTOTPSecret)

	// 1. GET /admin/tlspolicies renders existing policy (gmx.de -> encrypt) and all 8 policy levels.
	reqList := httptest.NewRequest(http.MethodGet, "/admin/tlspolicies", nil)
	reqList.AddCookie(adminCookie)
	recList := httptest.NewRecorder()
	handler.ServeHTTP(recList, reqList)
	if recList.Code != http.StatusOK {
		t.Fatalf("GET /admin/tlspolicies status = %d, want 200", recList.Code)
	}
	listBody := recList.Body.String()
	if !strings.Contains(listBody, "gmx.de") || !strings.Contains(listBody, "dane-only") || !strings.Contains(listBody, "fingerprint") {
		t.Fatal("expected existing gmx.de policy and Postfix policy levels in /admin/tlspolicies")
	}

	// 2. Create TLS policy with subdomain wildcard and params.
	formCreate := url.Values{
		"csrf_token": {csrf},
		"domain":     {".Web.DE"},
		"policy":     {"secure"},
		"params":     {"match=.web.de"},
	}
	reqCreate := httptest.NewRequest(http.MethodPost, "/admin/tlspolicies", strings.NewReader(formCreate.Encode()))
	reqCreate.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqCreate.AddCookie(adminCookie)
	recCreate := httptest.NewRecorder()
	handler.ServeHTTP(recCreate, reqCreate)
	if recCreate.Code != http.StatusSeeOther || recCreate.Header().Get("Location") != "/admin/tlspolicies" {
		t.Fatalf("POST /admin/tlspolicies = %d -> %q, want 303 -> /admin/tlspolicies", recCreate.Code, recCreate.Header().Get("Location"))
	}

	var newID int64
	for _, p := range store.tlsPolicies {
		if p.Domain == ".web.de" {
			newID = p.ID
			if p.Policy != "secure" || p.Params != "match=.web.de" {
				t.Fatalf("unexpected created TLS policy: %+v", p)
			}
		}
	}
	if newID == 0 {
		t.Fatal("expected .web.de TLS policy in store")
	}

	// 3. Duplicate domain returns 409 Conflict; invalid policy returns 400 Bad Request.
	reqDup := httptest.NewRequest(http.MethodPost, "/admin/tlspolicies", strings.NewReader(formCreate.Encode()))
	reqDup.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqDup.AddCookie(adminCookie)
	recDup := httptest.NewRecorder()
	handler.ServeHTTP(recDup, reqDup)
	if recDup.Code != http.StatusConflict {
		t.Fatalf("duplicate POST /admin/tlspolicies status = %d, want 409", recDup.Code)
	}

	formBadPolicy := url.Values{
		"csrf_token": {csrf},
		"domain":     {"example.org"},
		"policy":     {"bogus"},
	}
	reqBad := httptest.NewRequest(http.MethodPost, "/admin/tlspolicies", strings.NewReader(formBadPolicy.Encode()))
	reqBad.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqBad.AddCookie(adminCookie)
	recBad := httptest.NewRecorder()
	handler.ServeHTTP(recBad, reqBad)
	if recBad.Code != http.StatusBadRequest {
		t.Fatalf("invalid policy POST /admin/tlspolicies status = %d, want 400", recBad.Code)
	}

	// 4. Edit page pre-fills policy fields, and update persists changes.
	idStr := strconv.FormatInt(newID, 10)
	reqEdit := httptest.NewRequest(http.MethodGet, "/admin/tlspolicies?edit="+idStr, nil)
	reqEdit.AddCookie(adminCookie)
	recEdit := httptest.NewRecorder()
	handler.ServeHTTP(recEdit, reqEdit)
	if recEdit.Code != http.StatusOK || !strings.Contains(recEdit.Body.String(), `value="match=.web.de"`) {
		t.Fatalf("GET /admin/tlspolicies?edit=%s status=%d, expected prefilled params", idStr, recEdit.Code)
	}

	formUpdate := url.Values{
		"csrf_token": {csrf},
		"domain":     {"web.de"},
		"policy":     {"dane-only"},
		"params":     {""},
	}
	reqUpd := httptest.NewRequest(http.MethodPost, "/admin/tlspolicies/"+idStr+"/update", strings.NewReader(formUpdate.Encode()))
	reqUpd.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqUpd.AddCookie(adminCookie)
	recUpd := httptest.NewRecorder()
	handler.ServeHTTP(recUpd, reqUpd)
	if recUpd.Code != http.StatusSeeOther {
		t.Fatalf("POST /admin/tlspolicies/%s/update status = %d, want 303", idStr, recUpd.Code)
	}
	updated, err := store.GetTLSPolicyByID(t.Context(), newID)
	if err != nil {
		t.Fatalf("GetTLSPolicyByID(%d) failed: %v", newID, err)
	}
	if updated.Domain != "web.de" || updated.Policy != "dane-only" || updated.Params != "" {
		t.Fatalf("unexpected updated TLS policy: %+v", updated)
	}

	// 5. Delete TLS policy removes entry.
	reqDel := httptest.NewRequest(http.MethodPost, "/admin/tlspolicies/"+idStr+"/delete", strings.NewReader(url.Values{"csrf_token": {csrf}}.Encode()))
	reqDel.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqDel.AddCookie(adminCookie)
	recDel := httptest.NewRecorder()
	handler.ServeHTTP(recDel, reqDel)
	if recDel.Code != http.StatusSeeOther {
		t.Fatalf("POST /admin/tlspolicies/%s/delete status = %d, want 303", idStr, recDel.Code)
	}
	if _, err := store.GetTLSPolicyByID(t.Context(), newID); err == nil {
		t.Fatal("expected deleted TLS policy to be absent from store")
	}

	// 6. Language switcher preserves /admin/tlspolicies path.
	reqLang := httptest.NewRequest(http.MethodPost, "/lang", strings.NewReader(url.Values{"lang": {"de"}, "next": {"/admin/tlspolicies"}}.Encode()))
	reqLang.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recLang := httptest.NewRecorder()
	handler.ServeHTTP(recLang, reqLang)
	if recLang.Code != http.StatusSeeOther || recLang.Header().Get("Location") != "/admin/tlspolicies" {
		t.Fatalf("POST /lang from /admin/tlspolicies = %d -> %q, want 303 -> /admin/tlspolicies", recLang.Code, recLang.Header().Get("Location"))
	}
}

func TestAdminTLSPoliciesOptionalWhenTableMissing(t *testing.T) {
	store, password := newAdminTestStore(t)
	store.tlsPoliciesMissing = true

	srv := newTestServer(t, store)
	handler := srv.Handler()

	adminCookie, adminCSRF := loginTestUser(t, handler, "alex.meier@example.net", password, testAdminTOTPSecret)
	userCookie, userCSRF := loginTestUser(t, handler, "clara.fischer@example.net", password, testUserTOTPSecret)

	// 1. Admin tabs for accounts, domains, and aliases render without the TLS Policies tab.
	for _, path := range []string{"/admin/accounts", "/admin/domains", "/admin/aliases"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Accept-Language", "en")
		req.AddCookie(adminCookie)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s status = %d, want 200", path, rec.Code)
		}
		body := rec.Body.String()
		if strings.Contains(body, `href="/admin/tlspolicies"`) {
			t.Fatalf("did not expect TLS Policies tab link on %s when tlspolicies table is missing", path)
		}
		if !strings.Contains(body, "Manage accounts, domains, and aliases") {
			t.Fatalf("expected subtitle without TLS policies on %s when table is missing", path)
		}
	}

	// 2. Direct GET /admin/tlspolicies returns 404 Not Found with a clear message and no form.
	reqTLS := httptest.NewRequest(http.MethodGet, "/admin/tlspolicies", nil)
	reqTLS.Header.Set("Accept-Language", "en")
	reqTLS.AddCookie(adminCookie)
	recTLS := httptest.NewRecorder()
	handler.ServeHTTP(recTLS, reqTLS)
	if recTLS.Code != http.StatusNotFound {
		t.Fatalf("GET /admin/tlspolicies when table missing status = %d, want 404", recTLS.Code)
	}
	tlsBody := recTLS.Body.String()
	if strings.Contains(tlsBody, `action="/admin/tlspolicies"`) {
		t.Fatal("did not expect TLS policy creation form when tlspolicies table is missing")
	}
	if !strings.Contains(tlsBody, "tlspolicies") {
		t.Fatal("expected unavailable notice mentioning tlspolicies table on 404 response")
	}

	// 3. Direct POST mutations on /admin/tlspolicies* return 404 and do not mutate store.
	initialCount := len(store.tlsPolicies)
	for _, path := range []string{"/admin/tlspolicies", "/admin/tlspolicies/1/update", "/admin/tlspolicies/1/delete"} {
		form := url.Values{
			"csrf_token": {adminCSRF},
			"domain":     {"web.de"},
			"policy":     {"encrypt"},
		}
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(adminCookie)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("POST %s when table missing status = %d, want 404", path, rec.Code)
		}
	}
	if len(store.tlsPolicies) != initialCount {
		t.Fatalf("store.tlsPolicies mutated when table missing: got %d, want %d", len(store.tlsPolicies), initialCount)
	}

	// 4. Non-admin users still receive 403 Forbidden (authz runs before table check).
	reqNonAdmin := httptest.NewRequest(http.MethodGet, "/admin/tlspolicies", nil)
	reqNonAdmin.AddCookie(userCookie)
	recNonAdmin := httptest.NewRecorder()
	handler.ServeHTTP(recNonAdmin, reqNonAdmin)
	if recNonAdmin.Code != http.StatusForbidden {
		t.Fatalf("non-admin GET /admin/tlspolicies status = %d, want 403", recNonAdmin.Code)
	}
	reqNonAdminPost := httptest.NewRequest(http.MethodPost, "/admin/tlspolicies", strings.NewReader(url.Values{
		"csrf_token": {userCSRF},
		"domain":     {"web.de"},
		"policy":     {"encrypt"},
	}.Encode()))
	reqNonAdminPost.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqNonAdminPost.AddCookie(userCookie)
	recNonAdminPost := httptest.NewRecorder()
	handler.ServeHTTP(recNonAdminPost, reqNonAdminPost)
	if recNonAdminPost.Code != http.StatusForbidden {
		t.Fatalf("non-admin POST /admin/tlspolicies status = %d, want 403", recNonAdminPost.Code)
	}

	// 5. Once the tlspolicies table becomes available, the tab and route automatically activate.
	store.tlsPoliciesMissing = false
	reqAvail := httptest.NewRequest(http.MethodGet, "/admin/accounts", nil)
	reqAvail.AddCookie(adminCookie)
	recAvail := httptest.NewRecorder()
	handler.ServeHTTP(recAvail, reqAvail)
	if recAvail.Code != http.StatusOK || !strings.Contains(recAvail.Body.String(), `href="/admin/tlspolicies"`) {
		t.Fatalf("expected TLS Policies tab link once table exists (status=%d)", recAvail.Code)
	}
	reqTLSAvail := httptest.NewRequest(http.MethodGet, "/admin/tlspolicies", nil)
	reqTLSAvail.AddCookie(adminCookie)
	recTLSAvail := httptest.NewRecorder()
	handler.ServeHTTP(recTLSAvail, reqTLSAvail)
	if recTLSAvail.Code != http.StatusOK {
		t.Fatalf("GET /admin/tlspolicies once table exists status = %d, want 200", recTLSAvail.Code)
	}
}

func TestAdminAlphabeticalOrdering(t *testing.T) {
	hasher := auth.NewHasher(auth.SchemeSHA512Crypt, 1000)
	pwHash, err := hasher.Hash("AdminOrder!2026")
	if err != nil {
		t.Fatalf("Hash failed: %v", err)
	}

	store := &mockStore{
		accounts: map[string]*db.Account{
			"zoe.baker@alpha.org": {
				ID:         1,
				Username:   "zoe.baker",
				Domain:     "alpha.org",
				Password:   pwHash,
				Enabled:    true,
				MaxAliases: 20,
				TOTPSecret: testUserTOTPSecret,
			},
			"alex.meier@zebra.net": {
				ID:         2,
				Username:   "alex.meier",
				Domain:     "zebra.net",
				Password:   pwHash,
				Enabled:    true,
				Admin:      true,
				MaxAliases: 20,
				TOTPSecret: testAdminTOTPSecret,
			},
			"clara.fischer@middle.com": {
				ID:         3,
				Username:   "clara.fischer",
				Domain:     "middle.com",
				Password:   pwHash,
				Enabled:    true,
				MaxAliases: 20,
				TOTPSecret: testUserTOTPSecret,
			},
			"bruno.klein@alpha.org": {
				ID:         4,
				Username:   "bruno.klein",
				Domain:     "alpha.org",
				Password:   pwHash,
				Enabled:    true,
				MaxAliases: 20,
				TOTPSecret: testUserTOTPSecret,
			},
		},
		domainRecords: []db.Domain{
			{ID: 1, Domain: "zebra.net"},
			{ID: 2, Domain: "alpha.org"},
			{ID: 3, Domain: "middle.com"},
		},
		aliases: []createdAlias{
			{id: 1, sourceUser: "z-sales", sourceDom: "alpha.org", destUser: "zoe.baker", destDom: "alpha.org", enabled: true},
			{id: 2, sourceUser: "info", sourceDom: "zebra.net", destUser: "zoe.baker", destDom: "alpha.org", enabled: true},
			{id: 3, sourceUser: "", sourceDom: "zebra.net", destUser: "alex.meier", destDom: "zebra.net", enabled: true},
			{id: 4, sourceUser: "a-help", sourceDom: "zebra.net", destUser: "clara.fischer", destDom: "middle.com", enabled: true},
			{id: 5, sourceUser: "info", sourceDom: "zebra.net", destUser: "alex.meier", destDom: "zebra.net", enabled: true},
			{id: 6, sourceUser: "", sourceDom: "alpha.org", destUser: "alex.meier", destDom: "zebra.net", enabled: true},
		},
		tlsPolicies: []db.TLSPolicy{
			{ID: 1, Domain: "web.de", Policy: "encrypt"},
			{ID: 2, Domain: "gmx.de", Policy: "dane"},
			{ID: 3, Domain: "alpha.org", Policy: "secure"},
			{ID: 4, Domain: ".gmx.de", Policy: "encrypt"},
		},
	}

	srv := newTestServer(t, store)
	handler := srv.Handler()
	adminCookie, _ := loginTestUser(t, handler, "alex.meier@zebra.net", "AdminOrder!2026", testAdminTOTPSecret)

	getBody := func(path string) string {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.AddCookie(adminCookie)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s status = %d, want 200", path, rec.Code)
		}
		return rec.Body.String()
	}

	// 1. Admin Accounts: domain dropdown and accounts table in ascending alphabetical order.
	accBody := getBody("/admin/accounts")
	assertSubstringsInOrder(t, accBody, []string{
		`<option value="alpha.org"`,
		`<option value="middle.com"`,
		`<option value="zebra.net"`,
	})
	assertSubstringsInOrder(t, tableBody(t, accBody), []string{
		`>alex.meier@zebra.net<`,
		`>bruno.klein@alpha.org<`,
		`>clara.fischer@middle.com<`,
		`>zoe.baker@alpha.org<`,
	})

	// 2. Admin Domains: domains table in ascending alphabetical order.
	domBody := getBody("/admin/domains")
	assertSubstringsInOrder(t, tableBody(t, domBody), []string{
		`>alpha.org<`,
		`>middle.com<`,
		`>zebra.net<`,
	})

	// 3. Admin Aliases: aliases table in ascending alphabetical order by source, then destination.
	aliasBody := getBody("/admin/aliases")
	assertSubstringsInOrder(t, tableBody(t, aliasBody), []string{
		`>@alpha.org<`,
		`>@zebra.net<`,
		`>a-help@zebra.net<`,
		`>info@zebra.net<`,
		`>alex.meier@zebra.net<`,
		`>info@zebra.net<`,
		`>zoe.baker@alpha.org<`,
		`>z-sales@alpha.org<`,
	})

	// 4. Admin TLS Policies: TLS policies table in ascending alphabetical order by domain.
	tlsBody := getBody("/admin/tlspolicies")
	assertSubstringsInOrder(t, tableBody(t, tlsBody), []string{
		`>alpha.org<`,
		`>.gmx.de<`,
		`>gmx.de<`,
		`>web.de<`,
	})
}

func buildRestoreMultipartRequest(t *testing.T, csrf, passphrase, confirm string, fileBytes []byte, cookie *http.Cookie) *http.Request {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	if err := mw.WriteField("csrf_token", csrf); err != nil {
		t.Fatalf("write csrf field: %v", err)
	}
	if err := mw.WriteField("passphrase", passphrase); err != nil {
		t.Fatalf("write passphrase field: %v", err)
	}
	if confirm != "" {
		if err := mw.WriteField("confirm_restore", confirm); err != nil {
			t.Fatalf("write confirm field: %v", err)
		}
	}
	if fileBytes != nil {
		fw, err := mw.CreateFormFile("backup_file", "backup.tmbak")
		if err != nil {
			t.Fatalf("create form file: %v", err)
		}
		if _, err := fw.Write(fileBytes); err != nil {
			t.Fatalf("write form file: %v", err)
		}
	}
	if err := mw.Close(); err != nil {
		t.Fatalf("close multipart writer: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/admin/backup/restore", &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set("Accept-Language", "en")
	req.AddCookie(cookie)
	return req
}

func TestAdminBackupAndRestoreEndToEnd(t *testing.T) {
	store, password := newAdminTestStore(t)
	srv := newTestServer(t, store)
	handler := srv.Handler()
	adminCookie, csrf := loginTestUser(t, handler, "alex.meier@example.net", password, testAdminTOTPSecret)

	// 1. GET /admin/backup renders export and restore forms.
	reqPage := httptest.NewRequest(http.MethodGet, "/admin/backup", nil)
	reqPage.Header.Set("Accept-Language", "en")
	reqPage.AddCookie(adminCookie)
	recPage := httptest.NewRecorder()
	handler.ServeHTTP(recPage, reqPage)
	if recPage.Code != http.StatusOK {
		t.Fatalf("GET /admin/backup status = %d, want 200", recPage.Code)
	}
	pageBody := recPage.Body.String()
	if !strings.Contains(pageBody, `action="/admin/backup/export"`) || !strings.Contains(pageBody, `action="/admin/backup/restore"`) {
		t.Fatal("expected export and restore forms on /admin/backup")
	}

	// 2. Export passphrase validations (empty, mismatch, too short).
	for _, tc := range []struct {
		p1, p2 string
	}{
		{"", ""},
		{"BackupPass!2026", "DifferentPass!2026"},
		{"short", "short"},
	} {
		form := url.Values{
			"csrf_token":         {csrf},
			"passphrase":         {tc.p1},
			"confirm_passphrase": {tc.p2},
		}
		req := httptest.NewRequest(http.MethodPost, "/admin/backup/export", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(adminCookie)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("POST /admin/backup/export (%q/%q) status = %d, want 400", tc.p1, tc.p2, rec.Code)
		}
	}

	// 3. Valid export downloads an encrypted .tmbak file.
	const backupPass = "MyBackupSecret!2026"
	formExport := url.Values{
		"csrf_token":         {csrf},
		"passphrase":         {backupPass},
		"confirm_passphrase": {backupPass},
	}
	reqExp := httptest.NewRequest(http.MethodPost, "/admin/backup/export", strings.NewReader(formExport.Encode()))
	reqExp.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqExp.AddCookie(adminCookie)
	recExp := httptest.NewRecorder()
	handler.ServeHTTP(recExp, reqExp)
	if recExp.Code != http.StatusOK {
		t.Fatalf("POST /admin/backup/export status = %d, want 200", recExp.Code)
	}
	if ct := recExp.Header().Get("Content-Type"); ct != "application/octet-stream" {
		t.Fatalf("Content-Type = %q, want application/octet-stream", ct)
	}
	if cd := recExp.Header().Get("Content-Disposition"); !strings.Contains(cd, ".tmbak") {
		t.Fatalf("Content-Disposition = %q, expected .tmbak attachment", cd)
	}
	encryptedBackup := append([]byte(nil), recExp.Body.Bytes()...)
	if len(encryptedBackup) == 0 {
		t.Fatal("expected non-empty encrypted backup download")
	}
	if bytes.Contains(encryptedBackup, []byte("clara.fischer")) || bytes.Contains(encryptedBackup, []byte(testUserTOTPSecret)) {
		t.Fatal("encrypted backup download must not contain plaintext user data or TOTP secrets")
	}

	// Capture original Clara password hash before mutating store.
	origClaraHash := store.accounts["clara.fischer@example.net"].Password

	// 4. Mutate all tables so DB diverges completely from the backup.
	delete(store.accounts, "clara.fischer@example.net")
	store.aliases = nil
	store.tlsPolicies = nil
	store.domainRecords = []db.Domain{{ID: 2, Domain: "example.net"}, {ID: 99, Domain: "temporary.org"}}
	store.syncDomainStrings()

	// 5. Restore validation failures must not mutate DB.
	recNoConfirm := httptest.NewRecorder()
	handler.ServeHTTP(recNoConfirm, buildRestoreMultipartRequest(t, csrf, backupPass, "", encryptedBackup, adminCookie))
	if recNoConfirm.Code != http.StatusBadRequest {
		t.Fatalf("restore without confirmation status = %d, want 400", recNoConfirm.Code)
	}

	recWrongPass := httptest.NewRecorder()
	handler.ServeHTTP(recWrongPass, buildRestoreMultipartRequest(t, csrf, "WrongPass!2026", "true", encryptedBackup, adminCookie))
	if recWrongPass.Code != http.StatusBadRequest || !strings.Contains(recWrongPass.Body.String(), "Decryption failed") {
		t.Fatalf("restore with wrong passphrase status = %d, want 400 with Decryption failed", recWrongPass.Code)
	}

	recBadFile := httptest.NewRecorder()
	handler.ServeHTTP(recBadFile, buildRestoreMultipartRequest(t, csrf, backupPass, "true", []byte("corrupted garbage"), adminCookie))
	if recBadFile.Code != http.StatusBadRequest {
		t.Fatalf("restore with bad file status = %d, want 400", recBadFile.Code)
	}

	recBadCSRF := httptest.NewRecorder()
	handler.ServeHTTP(recBadCSRF, buildRestoreMultipartRequest(t, "invalid-csrf", backupPass, "true", encryptedBackup, adminCookie))
	if recBadCSRF.Code != http.StatusForbidden {
		t.Fatalf("restore with bad CSRF status = %d, want 403", recBadCSRF.Code)
	}

	// 6. Missing database returns 503 with clear error (never creates DB).
	store.dbNotFound = true
	recMissingDBRestore := httptest.NewRecorder()
	handler.ServeHTTP(recMissingDBRestore, buildRestoreMultipartRequest(t, csrf, backupPass, "true", encryptedBackup, adminCookie))
	if recMissingDBRestore.Code != http.StatusServiceUnavailable || !strings.Contains(recMissingDBRestore.Body.String(), "database does not exist") {
		t.Fatalf("restore with missing DB status = %d, want 503 with missing database message", recMissingDBRestore.Code)
	}
	reqExpMissingDB := httptest.NewRequest(http.MethodPost, "/admin/backup/export", strings.NewReader(formExport.Encode()))
	reqExpMissingDB.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqExpMissingDB.Header.Set("Accept-Language", "en")
	reqExpMissingDB.AddCookie(adminCookie)
	recExpMissingDB := httptest.NewRecorder()
	handler.ServeHTTP(recExpMissingDB, reqExpMissingDB)
	if recExpMissingDB.Code != http.StatusServiceUnavailable || !strings.Contains(recExpMissingDB.Body.String(), "database does not exist") {
		t.Fatalf("export with missing DB status = %d, want 503 with missing database message", recExpMissingDB.Code)
	}
	store.dbNotFound = false

	// 7. Valid restore with exact same passphrase restores all tables and contents.
	recRestore := httptest.NewRecorder()
	handler.ServeHTTP(recRestore, buildRestoreMultipartRequest(t, csrf, backupPass, "true", encryptedBackup, adminCookie))
	if recRestore.Code != http.StatusSeeOther || recRestore.Header().Get("Location") != "/admin/backup" {
		t.Fatalf("POST /admin/backup/restore = %d -> %q, want 303 -> /admin/backup", recRestore.Code, recRestore.Header().Get("Location"))
	}

	if len(store.domainRecords) != 2 || len(store.accounts) != 2 || len(store.aliases) != 2 || len(store.tlsPolicies) != 1 {
		t.Fatalf("unexpected restored table counts: domains=%d accounts=%d aliases=%d tlspolicies=%d",
			len(store.domainRecords), len(store.accounts), len(store.aliases), len(store.tlsPolicies))
	}
	restoredClara := store.accounts["clara.fischer@example.net"]
	if restoredClara == nil || restoredClara.Password != origClaraHash || restoredClara.TOTPSecret != testUserTOTPSecret || restoredClara.MaxAliases != 20 {
		t.Fatalf("Clara account not fully restored: %+v", restoredClara)
	}
	if store.tlsPolicies[0].Domain != "gmx.de" || store.tlsPolicies[0].Policy != "encrypt" {
		t.Fatalf("TLS policy not restored: %+v", store.tlsPolicies[0])
	}

	// 8. Language switcher preserves /admin/backup.
	reqLang := httptest.NewRequest(http.MethodPost, "/lang", strings.NewReader(url.Values{"lang": {"de"}, "next": {"/admin/backup"}}.Encode()))
	reqLang.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recLang := httptest.NewRecorder()
	handler.ServeHTTP(recLang, reqLang)
	if recLang.Code != http.StatusSeeOther || recLang.Header().Get("Location") != "/admin/backup" {
		t.Fatalf("POST /lang from /admin/backup = %d -> %q, want 303 -> /admin/backup", recLang.Code, recLang.Header().Get("Location"))
	}
}

func TestAdminAccountsAndAliasesSearch(t *testing.T) {
	store, password := newAdminTestStore(t)
	pwHash := store.accounts["alex.meier@example.net"].Password
	store.accounts["bruno.klein@example.com"] = &db.Account{
		ID:         9,
		Username:   "bruno.klein",
		Domain:     "example.com",
		Password:   pwHash,
		Quota:      1024,
		Enabled:    true,
		Prefix:     "bk-",
		MaxAliases: 15,
		TOTPSecret: testUserTOTPSecret,
	}
	store.aliases = append(store.aliases,
		createdAlias{id: 3, sourceUser: "sales", sourceDom: "example.com", destUser: "bruno.klein", destDom: "example.com", enabled: true},
		createdAlias{id: 4, sourceUser: "", sourceDom: "example.com", destUser: "archive", destDom: "external.example", enabled: false},
	)

	srv := newTestServer(t, store)
	handler := srv.Handler()
	adminCookie, csrf := loginTestUser(t, handler, "alex.meier@example.net", password, testAdminTOTPSecret)

	getPage := func(path, lang string) string {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Accept-Language", lang)
		req.AddCookie(adminCookie)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s status = %d, want 200", path, rec.Code)
		}
		return rec.Body.String()
	}

	// --- Admin Accounts Search ---
	// 1. Unfiltered accounts view renders real-time filter controls and total count badge.
	accAll := getPage("/admin/accounts", "en")
	for _, want := range []string{
		`/static/filter.js?v=` + srv.scriptHash,
		`id="admin-accounts-list" data-realtime-filter`,
		`id="admin-account-search"`,
		`type="search"`,
		`name="q"`,
		`data-filter-input`,
		`data-filter-reset hidden`,
		`<span class="count-badge" data-filter-badge="primary" data-total="3">3</span>`,
		`data-filter-text="bruno.klein@example.com bk-"`,
		`data-filter-empty`,
	} {
		if !strings.Contains(accAll, want) {
			t.Fatalf("GET /admin/accounts missing %q", want)
		}
	}

	// 2. Search accounts by email substring (case-insensitive).
	accClara := getPage("/admin/accounts?q=CLARA", "en")
	for _, want := range []string{
		`value="CLARA"`,
		`data-server-filtered="true"`,
		`<span class="count-badge count-badge-active" data-filter-badge="primary" data-total="3">1 / 3</span>`,
		`href="/admin/accounts?edit=7&amp;q=CLARA"`,
		`href="/admin/accounts#admin-accounts-list"`,
	} {
		if !strings.Contains(accClara, want) {
			t.Fatalf("GET /admin/accounts?q=CLARA missing %q", want)
		}
	}
	accTbl := tableBody(t, accClara)
	if !strings.Contains(accTbl, `>clara.fischer@example.net<`) {
		t.Fatal("expected clara.fischer@example.net in filtered accounts table")
	}
	for _, forbid := range []string{"alex.meier@example.net", "bruno.klein@example.com"} {
		if strings.Contains(accTbl, forbid) {
			t.Fatalf("did not expect %q in filtered accounts table", forbid)
		}
	}

	// 3. Search accounts by prefix ("bk-") and by domain ("example.net").
	accPrefix := tableBody(t, getPage("/admin/accounts?q=bk-", "en"))
	if !strings.Contains(accPrefix, `>bruno.klein@example.com<`) || strings.Contains(accPrefix, "alex.meier@example.net") {
		t.Fatal("expected prefix search bk- to match only bruno.klein@example.com")
	}
	accDom := tableBody(t, getPage("/admin/accounts?q=example.net", "en"))
	assertSubstringsInOrder(t, accDom, []string{
		`>alex.meier@example.net<`,
		`>clara.fischer@example.net<`,
	})
	if strings.Contains(accDom, "bruno.klein@example.com") {
		t.Fatal("did not expect example.com account in example.net search")
	}

	// 4. Empty accounts search renders localized message (EN & DE) and escapes HTML.
	accEmptyEN := getPage("/admin/accounts?q="+url.QueryEscape("<b>none</b>"), "en")
	if !strings.Contains(accEmptyEN, `No accounts matching &#34;&lt;b&gt;none&lt;/b&gt;&#34;.`) || strings.Contains(accEmptyEN, "<b>none</b>") {
		t.Fatal("expected HTML-escaped EN empty accounts search state")
	}
	accEmptyDE := getPage("/admin/accounts?q=niemand", "de")
	if !strings.Contains(accEmptyDE, `Keine Konten für „niemand“ gefunden.`) {
		t.Fatal("expected DE empty accounts search state")
	}

	// 5. Edit/update & reset-2fa preserve active account search query in redirect.
	accEdit := getPage("/admin/accounts?edit=9&q=bruno", "en")
	if !strings.Contains(accEdit, `name="q" value="bruno"`) || !strings.Contains(accEdit, `href="/admin/accounts?q=bruno"`) {
		t.Fatal("expected edit form and cancel link to preserve q=bruno")
	}
	formUpdAcc := url.Values{
		"csrf_token":  {csrf},
		"q":           {"bruno"},
		"username":    {"bruno.klein"},
		"domain":      {"example.com"},
		"quota":       {"2048"},
		"prefix":      {"bk-"},
		"max_aliases": {"15"},
		"enabled":     {"true"},
	}
	reqUpdAcc := httptest.NewRequest(http.MethodPost, "/admin/accounts/9/update", strings.NewReader(formUpdAcc.Encode()))
	reqUpdAcc.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqUpdAcc.AddCookie(adminCookie)
	recUpdAcc := httptest.NewRecorder()
	handler.ServeHTTP(recUpdAcc, reqUpdAcc)
	if recUpdAcc.Code != http.StatusSeeOther || recUpdAcc.Header().Get("Location") != "/admin/accounts?q=bruno" {
		t.Fatalf("POST /admin/accounts/9/update with q=bruno -> %d %q, want 303 /admin/accounts?q=bruno", recUpdAcc.Code, recUpdAcc.Header().Get("Location"))
	}

	// --- Admin Aliases Search ---
	// 6. Unfiltered aliases view renders real-time filter controls and total count badge.
	aliasAll := getPage("/admin/aliases", "en")
	for _, want := range []string{
		`id="admin-aliases-list" data-realtime-filter`,
		`id="admin-alias-search"`,
		`type="search"`,
		`name="q"`,
		`data-filter-input`,
		`data-filter-reset hidden`,
		`<span class="count-badge" data-filter-badge="primary" data-total="4">4</span>`,
		`data-filter-text="sales@example.com bruno.klein@example.com"`,
		`data-filter-empty`,
	} {
		if !strings.Contains(aliasAll, want) {
			t.Fatalf("GET /admin/aliases missing %q", want)
		}
	}

	// 7. Search aliases by source address ("POSTMASTER"), destination ("external.example"), and multi-token ("sales bruno").
	aliasSrc := getPage("/admin/aliases?q=POSTMASTER", "en")
	for _, want := range []string{
		`value="POSTMASTER"`,
		`data-server-filtered="true"`,
		`<span class="count-badge count-badge-active" data-filter-badge="primary" data-total="4">1 / 4</span>`,
		`href="/admin/aliases?edit=1&amp;q=POSTMASTER"`,
		`href="/admin/aliases#admin-aliases-list"`,
	} {
		if !strings.Contains(aliasSrc, want) {
			t.Fatalf("GET /admin/aliases?q=POSTMASTER missing %q", want)
		}
	}
	aliasSrcTbl := tableBody(t, aliasSrc)
	if !strings.Contains(aliasSrcTbl, `>postmaster@example.net<`) || strings.Contains(aliasSrcTbl, "sales@example.com") {
		t.Fatal("expected only postmaster@example.net in POSTMASTER alias search")
	}

	aliasMultiTbl := tableBody(t, getPage("/admin/aliases?q="+url.QueryEscape("sales bruno"), "en"))
	if !strings.Contains(aliasMultiTbl, `>sales@example.com<`) || strings.Contains(aliasMultiTbl, "postmaster@example.net") {
		t.Fatal("expected multi-token search 'sales bruno' to match only sales@example.com -> bruno.klein@example.com")
	}

	aliasDestTbl := tableBody(t, getPage("/admin/aliases?q=external.example", "en"))
	if !strings.Contains(aliasDestTbl, `>@example.com<`) || !strings.Contains(aliasDestTbl, `>archive@external.example<`) || strings.Contains(aliasDestTbl, "postmaster@example.net") {
		t.Fatal("expected destination search external.example to match only catch-all forwarding alias")
	}

	// 8. Search aliases across multiple matches preserves alphabetical ordering.
	aliasDomTbl := tableBody(t, getPage("/admin/aliases?q=example.com", "en"))
	assertSubstringsInOrder(t, aliasDomTbl, []string{
		`>@example.com<`,
		`>sales@example.com<`,
	})
	if strings.Contains(aliasDomTbl, "postmaster@example.net") || strings.Contains(aliasDomTbl, "cf-invoices@example.net") {
		t.Fatal("did not expect example.net-only aliases in example.com search")
	}

	// 9. Empty aliases search renders localized message (EN & DE) and escapes HTML.
	aliasEmptyEN := getPage("/admin/aliases?q="+url.QueryEscape("<x>"), "en")
	if !strings.Contains(aliasEmptyEN, `No aliases matching &#34;&lt;x&gt;&#34;.`) || strings.Contains(aliasEmptyEN, "<x>") {
		t.Fatal("expected HTML-escaped EN empty aliases search state")
	}
	aliasEmptyDE := getPage("/admin/aliases?q=unbekannt", "de")
	if !strings.Contains(aliasEmptyDE, `Keine Aliase für „unbekannt“ gefunden.`) {
		t.Fatal("expected DE empty aliases search state")
	}

	// 10. Deleting an alias preserves active search query in redirect.
	formDelAlias := url.Values{
		"csrf_token": {csrf},
		"q":          {"sales"},
	}
	reqDelAlias := httptest.NewRequest(http.MethodPost, "/admin/aliases/3/delete", strings.NewReader(formDelAlias.Encode()))
	reqDelAlias.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqDelAlias.AddCookie(adminCookie)
	recDelAlias := httptest.NewRecorder()
	handler.ServeHTTP(recDelAlias, reqDelAlias)
	if recDelAlias.Code != http.StatusSeeOther || recDelAlias.Header().Get("Location") != "/admin/aliases?q=sales" {
		t.Fatalf("POST /admin/aliases/3/delete with q=sales -> %d %q, want 303 /admin/aliases?q=sales", recDelAlias.Code, recDelAlias.Header().Get("Location"))
	}
}
