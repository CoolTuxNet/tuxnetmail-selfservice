package web

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"tuxnet-mail/internal/auth"
	"tuxnet-mail/internal/db"
)

var secretCodeRe = regexp.MustCompile(`class="secret-code">([^<]+)</code>`)

func extractManualSecret(t *testing.T, body string) string {
	t.Helper()
	m := secretCodeRe.FindStringSubmatch(body)
	if len(m) < 2 {
		t.Fatalf("could not find manual 2FA secret in HTML response")
	}
	return strings.ReplaceAll(strings.TrimSpace(m[1]), " ", "")
}

func submitPasswordLogin(t *testing.T, handler http.Handler, email, password string) (*httptest.ResponseRecorder, *http.Cookie) {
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

	var pendingCookie *http.Cookie
	for _, c := range recPost.Result().Cookies() {
		if c.Name == auth.Pending2FACookieName {
			pendingCookie = c
		}
	}
	return recPost, pendingCookie
}

func TestMandatoryTwoFASetupOnFirstLogin(t *testing.T) {
	hasher := auth.NewHasher(auth.SchemeSHA512Crypt, 1000)
	pwHash, err := hasher.Hash("FirstLogin!2026")
	if err != nil {
		t.Fatalf("Hash failed: %v", err)
	}
	store := &mockStore{
		accounts: map[string]*db.Account{
			"clara.fischer@example.net": {
				ID:         7,
				Username:   "clara.fischer",
				Domain:     "example.net",
				Password:   pwHash,
				Quota:      2048,
				Enabled:    true,
				SendOnly:   false,
				Prefix:     "cf-",
				Admin:      false,
				TOTPSecret: "", // 2FA not yet configured
			},
		},
		domains: []string{"example.net"},
	}

	srv := newTestServer(t, store)
	fixedNow := time.Unix(1700000100, 0)
	srv.now = func() time.Time { return fixedNow }
	handler := srv.Handler()

	// 1. Password login redirects to mandatory /2fa/setup (not /).
	recLogin, pendingCookie := submitPasswordLogin(t, handler, "clara.fischer@example.net", "FirstLogin!2026")
	if recLogin.Code != http.StatusSeeOther || recLogin.Header().Get("Location") != "/2fa/setup" {
		t.Fatalf("POST /login = %d -> %q, want 303 -> /2fa/setup", recLogin.Code, recLogin.Header().Get("Location"))
	}
	if pendingCookie == nil {
		t.Fatal("expected pending 2FA cookie")
	}

	// 2. Trying to bypass setup and access / bounces back to /2fa/setup.
	reqBypass := httptest.NewRequest(http.MethodGet, "/", nil)
	reqBypass.AddCookie(pendingCookie)
	recBypass := httptest.NewRecorder()
	handler.ServeHTTP(recBypass, reqBypass)
	if recBypass.Code != http.StatusSeeOther || recBypass.Header().Get("Location") != "/2fa/setup" {
		t.Fatalf("GET / before 2FA setup = %d -> %q, want 303 -> /2fa/setup", recBypass.Code, recBypass.Header().Get("Location"))
	}

	// 3. GET /2fa/setup displays QR code data URI and manual Base32 secret.
	reqSetup := httptest.NewRequest(http.MethodGet, "/2fa/setup", nil)
	reqSetup.AddCookie(pendingCookie)
	recSetup := httptest.NewRecorder()
	handler.ServeHTTP(recSetup, reqSetup)
	if recSetup.Code != http.StatusOK {
		t.Fatalf("GET /2fa/setup status = %d, want 200", recSetup.Code)
	}
	setupBody := recSetup.Body.String()
	if !strings.Contains(setupBody, `src="data:image/png;base64,`) {
		t.Fatal("expected QR code PNG data URI on /2fa/setup page")
	}
	setupCSRF := extractCSRF(t, setupBody)
	manualSecret := extractManualSecret(t, setupBody)
	if len(manualSecret) != 32 {
		t.Fatalf("expected 32-char Base32 manual secret, got %q", manualSecret)
	}

	// 4. Invalid code fails with 400 and does NOT persist totp_secret.
	reqBadCode := httptest.NewRequest(http.MethodPost, "/2fa/setup", strings.NewReader(url.Values{
		"csrf_token": {setupCSRF},
		"code":       {"000000"},
	}.Encode()))
	reqBadCode.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqBadCode.AddCookie(pendingCookie)
	recBadCode := httptest.NewRecorder()
	handler.ServeHTTP(recBadCode, reqBadCode)
	if recBadCode.Code != http.StatusBadRequest {
		t.Fatalf("POST /2fa/setup with invalid code status = %d, want 400", recBadCode.Code)
	}
	if store.accounts["clara.fischer@example.net"].TOTPSecret != "" {
		t.Fatal("totp_secret must not be saved when verification code is invalid")
	}

	// 5. Valid 6-digit code completes setup, saves totp_secret, and issues full session cookie.
	validCode, err := auth.GenerateTOTPCode(manualSecret, fixedNow)
	if err != nil {
		t.Fatalf("GenerateTOTPCode failed: %v", err)
	}
	reqGoodCode := httptest.NewRequest(http.MethodPost, "/2fa/setup", strings.NewReader(url.Values{
		"csrf_token": {setupCSRF},
		"code":       {validCode},
	}.Encode()))
	reqGoodCode.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqGoodCode.AddCookie(pendingCookie)
	recGoodCode := httptest.NewRecorder()
	handler.ServeHTTP(recGoodCode, reqGoodCode)
	if recGoodCode.Code != http.StatusSeeOther || recGoodCode.Header().Get("Location") != "/" {
		t.Fatalf("POST /2fa/setup valid code = %d -> %q, want 303 -> /", recGoodCode.Code, recGoodCode.Header().Get("Location"))
	}
	if store.accounts["clara.fischer@example.net"].TOTPSecret != manualSecret {
		t.Fatalf("expected stored TOTP secret %q, got %q", manualSecret, store.accounts["clara.fischer@example.net"].TOTPSecret)
	}

	var sessCookie *http.Cookie
	for _, c := range recGoodCode.Result().Cookies() {
		if c.Name == auth.SessionCookieName {
			sessCookie = c
		}
	}
	if sessCookie == nil {
		t.Fatal("expected full session cookie after 2FA setup")
	}

	reqDash := httptest.NewRequest(http.MethodGet, "/", nil)
	reqDash.AddCookie(sessCookie)
	recDash := httptest.NewRecorder()
	handler.ServeHTTP(recDash, reqDash)
	if recDash.Code != http.StatusOK {
		t.Fatalf("GET / after 2FA setup status = %d, want 200", recDash.Code)
	}

	// 6. Language switcher preserves /2fa/setup and /2fa/verify.
	for _, nextPath := range []string{"/2fa/setup", "/2fa/verify"} {
		reqLang := httptest.NewRequest(http.MethodPost, "/lang", strings.NewReader(url.Values{
			"lang": {"de"},
			"next": {nextPath},
		}.Encode()))
		reqLang.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		recLang := httptest.NewRecorder()
		handler.ServeHTTP(recLang, reqLang)
		if recLang.Code != http.StatusSeeOther || recLang.Header().Get("Location") != nextPath {
			t.Fatalf("POST /lang next=%s = %d -> %q", nextPath, recLang.Code, recLang.Header().Get("Location"))
		}
	}
}

func TestTwoFAVerifyReplayProtectionAndEncryption(t *testing.T) {
	hasher := auth.NewHasher(auth.SchemeSHA512Crypt, 1000)
	pwHash, err := hasher.Hash("VerifyPass!2026")
	if err != nil {
		t.Fatalf("Hash failed: %v", err)
	}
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
				TOTPSecret: "",
			},
		},
		domains: []string{"example.net"},
	}

	srv := newTestServer(t, store)
	encCipher, err := auth.NewTOTPCipher([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatalf("NewTOTPCipher failed: %v", err)
	}
	srv.totpCipher = encCipher
	now := time.Unix(1700000300, 0)
	srv.now = func() time.Time { return now }
	handler := srv.Handler()

	// Complete initial setup with encrypted storage.
	_, pendingSetup := submitPasswordLogin(t, handler, "clara.fischer@example.net", "VerifyPass!2026")
	reqSetupPage := httptest.NewRequest(http.MethodGet, "/2fa/setup", nil)
	reqSetupPage.AddCookie(pendingSetup)
	recSetupPage := httptest.NewRecorder()
	handler.ServeHTTP(recSetupPage, reqSetupPage)
	secret := extractManualSecret(t, recSetupPage.Body.String())
	setupCSRF := extractCSRF(t, recSetupPage.Body.String())

	setupCode, _ := auth.GenerateTOTPCode(secret, now)
	reqSetupPost := httptest.NewRequest(http.MethodPost, "/2fa/setup", strings.NewReader(url.Values{
		"csrf_token": {setupCSRF},
		"code":       {setupCode},
	}.Encode()))
	reqSetupPost.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqSetupPost.AddCookie(pendingSetup)
	recSetupPost := httptest.NewRecorder()
	handler.ServeHTTP(recSetupPost, reqSetupPost)
	if recSetupPost.Code != http.StatusSeeOther {
		t.Fatalf("POST /2fa/setup status = %d, want 303", recSetupPost.Code)
	}

	storedVal := store.accounts["clara.fischer@example.net"].TOTPSecret
	if !strings.HasPrefix(storedVal, "enc:v1:") {
		t.Fatalf("expected encrypted totp_secret with enc:v1: prefix, got %q", storedVal)
	}

	// Second login within the SAME 30s window must reject replay of setupCode.
	recLogin2, pendingVerify := submitPasswordLogin(t, handler, "clara.fischer@example.net", "VerifyPass!2026")
	if recLogin2.Code != http.StatusSeeOther || recLogin2.Header().Get("Location") != "/2fa/verify" {
		t.Fatalf("second POST /login = %d -> %q, want 303 -> /2fa/verify", recLogin2.Code, recLogin2.Header().Get("Location"))
	}
	reqVerifyPage := httptest.NewRequest(http.MethodGet, "/2fa/verify", nil)
	reqVerifyPage.AddCookie(pendingVerify)
	recVerifyPage := httptest.NewRecorder()
	handler.ServeHTTP(recVerifyPage, reqVerifyPage)
	verifyCSRF := extractCSRF(t, recVerifyPage.Body.String())

	reqReplay := httptest.NewRequest(http.MethodPost, "/2fa/verify", strings.NewReader(url.Values{
		"csrf_token": {verifyCSRF},
		"code":       {setupCode},
	}.Encode()))
	reqReplay.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqReplay.AddCookie(pendingVerify)
	recReplay := httptest.NewRecorder()
	handler.ServeHTTP(recReplay, reqReplay)
	if recReplay.Code != http.StatusUnauthorized {
		t.Fatalf("replayed TOTP code status = %d, want 401", recReplay.Code)
	}

	// Advancing clock by 30s allows the next TOTP code to succeed.
	now = now.Add(30 * time.Second)
	nextCode, _ := auth.GenerateTOTPCode(secret, now)
	reqNext := httptest.NewRequest(http.MethodPost, "/2fa/verify", strings.NewReader(url.Values{
		"csrf_token": {verifyCSRF},
		"code":       {nextCode},
	}.Encode()))
	reqNext.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqNext.AddCookie(pendingVerify)
	recNext := httptest.NewRecorder()
	handler.ServeHTTP(recNext, reqNext)
	if recNext.Code != http.StatusSeeOther || recNext.Header().Get("Location") != "/" {
		t.Fatalf("POST /2fa/verify next step = %d -> %q, want 303 -> /", recNext.Code, recNext.Header().Get("Location"))
	}
}

func TestAdminResetTwoFA(t *testing.T) {
	store, password := newAdminTestStore(t)
	srv := newTestServer(t, store)
	handler := srv.Handler()

	// 1. Both admin and regular user sign in with active 2FA sessions.
	adminCookie, adminCSRF := loginTestUser(t, handler, "alex.meier@example.net", password, testAdminTOTPSecret)
	userCookie, _ := loginTestUser(t, handler, "clara.fischer@example.net", password, testUserTOTPSecret)

	// Confirm user currently has active access to /.
	reqUserBefore := httptest.NewRequest(http.MethodGet, "/", nil)
	reqUserBefore.AddCookie(userCookie)
	recUserBefore := httptest.NewRecorder()
	handler.ServeHTTP(recUserBefore, reqUserBefore)
	if recUserBefore.Code != http.StatusOK {
		t.Fatalf("user GET / before reset status = %d, want 200", recUserBefore.Code)
	}

	// 2. Admin accounts page shows Reset 2FA action for accounts with active 2FA.
	reqAdminPage := httptest.NewRequest(http.MethodGet, "/admin/accounts", nil)
	reqAdminPage.AddCookie(adminCookie)
	recAdminPage := httptest.NewRecorder()
	handler.ServeHTTP(recAdminPage, reqAdminPage)
	if recAdminPage.Code != http.StatusOK || !strings.Contains(recAdminPage.Body.String(), `/admin/accounts/7/reset-2fa`) {
		t.Fatalf("expected /admin/accounts/7/reset-2fa form in admin accounts page (status=%d)", recAdminPage.Code)
	}

	// 3. Admin resets Clara's 2FA (id=7).
	reqReset := httptest.NewRequest(http.MethodPost, "/admin/accounts/7/reset-2fa", strings.NewReader(url.Values{
		"csrf_token": {adminCSRF},
	}.Encode()))
	reqReset.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqReset.AddCookie(adminCookie)
	recReset := httptest.NewRecorder()
	handler.ServeHTTP(recReset, reqReset)
	if recReset.Code != http.StatusSeeOther || recReset.Header().Get("Location") != "/admin/accounts" {
		t.Fatalf("POST /admin/accounts/7/reset-2fa = %d -> %q, want 303 -> /admin/accounts", recReset.Code, recReset.Header().Get("Location"))
	}
	if store.accounts["clara.fischer@example.net"].TOTPSecret != "" {
		t.Fatal("expected Clara's totp_secret to be cleared after admin reset")
	}

	// 4. Clara's existing session is immediately invalidated.
	reqUserAfter := httptest.NewRequest(http.MethodGet, "/", nil)
	reqUserAfter.AddCookie(userCookie)
	recUserAfter := httptest.NewRecorder()
	handler.ServeHTTP(recUserAfter, reqUserAfter)
	if recUserAfter.Code != http.StatusSeeOther || recUserAfter.Header().Get("Location") != "/login" {
		t.Fatalf("user GET / after 2FA reset = %d -> %q, want 303 -> /login", recUserAfter.Code, recUserAfter.Header().Get("Location"))
	}

	// 5. Clara's next login forces mandatory 2FA re-enrollment on /2fa/setup.
	recRelogin, _ := submitPasswordLogin(t, handler, "clara.fischer@example.net", password)
	if recRelogin.Code != http.StatusSeeOther || recRelogin.Header().Get("Location") != "/2fa/setup" {
		t.Fatalf("user relogin after 2FA reset = %d -> %q, want 303 -> /2fa/setup", recRelogin.Code, recRelogin.Header().Get("Location"))
	}

	// 6. Admin resetting their own 2FA clears their session and redirects to /login.
	reqSelfReset := httptest.NewRequest(http.MethodPost, "/admin/accounts/2/reset-2fa", strings.NewReader(url.Values{
		"csrf_token": {adminCSRF},
	}.Encode()))
	reqSelfReset.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqSelfReset.AddCookie(adminCookie)
	recSelfReset := httptest.NewRecorder()
	handler.ServeHTTP(recSelfReset, reqSelfReset)
	if recSelfReset.Code != http.StatusSeeOther || recSelfReset.Header().Get("Location") != "/login" {
		t.Fatalf("admin self 2FA reset = %d -> %q, want 303 -> /login", recSelfReset.Code, recSelfReset.Header().Get("Location"))
	}
	if store.accounts["alex.meier@example.net"].TOTPSecret != "" {
		t.Fatal("expected admin totp_secret to be cleared after self-reset")
	}
	if store.accounts["alex.meier@example.net"].TOTPLastStep != 0 {
		t.Fatalf("expected admin totp_last_step to be reset to 0, got %d", store.accounts["alex.meier@example.net"].TOTPLastStep)
	}
}

func TestTwoFAVerifyReplayProtectionAcrossReplicas(t *testing.T) {
	hasher := auth.NewHasher(auth.SchemeSHA512Crypt, 1000)
	pwHash, err := hasher.Hash("ClusterPass!2026")
	if err != nil {
		t.Fatalf("Hash failed: %v", err)
	}

	// Shared database store behind two independent Kubernetes pod instances (podA & podB).
	sharedStore := &mockStore{
		accounts: map[string]*db.Account{
			"alex.meier@example.net": {
				ID:         2,
				Username:   "alex.meier",
				Domain:     "example.net",
				Password:   pwHash,
				Quota:      2048,
				Enabled:    true,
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
				Prefix:     "cf-",
				MaxAliases: 20,
				TOTPSecret: "",
			},
		},
		domains: []string{"example.net"},
	}

	now := time.Unix(1700000600, 0)
	podA := newTestServer(t, sharedStore)
	podB := newTestServer(t, sharedStore)
	podA.now = func() time.Time { return now }
	podB.now = func() time.Time { return now }
	handlerA := podA.Handler()
	handlerB := podB.Handler()

	// 1. Clara completes 2FA setup on Pod A -> totp_last_step is persisted in DB.
	_, pendingSetupA := submitPasswordLogin(t, handlerA, "clara.fischer@example.net", "ClusterPass!2026")
	reqSetupPage := httptest.NewRequest(http.MethodGet, "/2fa/setup", nil)
	reqSetupPage.AddCookie(pendingSetupA)
	recSetupPage := httptest.NewRecorder()
	handlerA.ServeHTTP(recSetupPage, reqSetupPage)
	secret := extractManualSecret(t, recSetupPage.Body.String())
	setupCSRF := extractCSRF(t, recSetupPage.Body.String())

	setupCode, err := auth.GenerateTOTPCode(secret, now)
	if err != nil {
		t.Fatalf("GenerateTOTPCode failed: %v", err)
	}
	reqSetupPost := httptest.NewRequest(http.MethodPost, "/2fa/setup", strings.NewReader(url.Values{
		"csrf_token": {setupCSRF},
		"code":       {setupCode},
	}.Encode()))
	reqSetupPost.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqSetupPost.AddCookie(pendingSetupA)
	recSetupPost := httptest.NewRecorder()
	handlerA.ServeHTTP(recSetupPost, reqSetupPost)
	if recSetupPost.Code != http.StatusSeeOther || recSetupPost.Header().Get("Location") != "/" {
		t.Fatalf("Pod A POST /2fa/setup = %d -> %q, want 303 -> /", recSetupPost.Code, recSetupPost.Header().Get("Location"))
	}
	expectedStep := now.Unix() / 30
	if gotStep := sharedStore.accounts["clara.fischer@example.net"].TOTPLastStep; gotStep != expectedStep {
		t.Fatalf("stored TOTPLastStep after setup = %d, want %d", gotStep, expectedStep)
	}

	// 2. Replaying the exact same 6-digit code against Pod B in the SAME 30s window MUST fail with 401.
	_, pendingVerifyB := submitPasswordLogin(t, handlerB, "clara.fischer@example.net", "ClusterPass!2026")
	reqVerifyPageB := httptest.NewRequest(http.MethodGet, "/2fa/verify", nil)
	reqVerifyPageB.AddCookie(pendingVerifyB)
	recVerifyPageB := httptest.NewRecorder()
	handlerB.ServeHTTP(recVerifyPageB, reqVerifyPageB)
	verifyCSRFB := extractCSRF(t, recVerifyPageB.Body.String())

	reqReplayB := httptest.NewRequest(http.MethodPost, "/2fa/verify", strings.NewReader(url.Values{
		"csrf_token": {verifyCSRFB},
		"code":       {setupCode},
	}.Encode()))
	reqReplayB.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqReplayB.AddCookie(pendingVerifyB)
	recReplayB := httptest.NewRecorder()
	handlerB.ServeHTTP(recReplayB, reqReplayB)
	if recReplayB.Code != http.StatusUnauthorized {
		t.Fatalf("Pod B replay of setup code status = %d, want 401", recReplayB.Code)
	}

	// 3. Advancing clock by 30s allows login on Pod B, and immediately blocks replay on Pod A.
	now = now.Add(30 * time.Second)
	nextCode, err := auth.GenerateTOTPCode(secret, now)
	if err != nil {
		t.Fatalf("GenerateTOTPCode next step failed: %v", err)
	}
	reqNextB := httptest.NewRequest(http.MethodPost, "/2fa/verify", strings.NewReader(url.Values{
		"csrf_token": {verifyCSRFB},
		"code":       {nextCode},
	}.Encode()))
	reqNextB.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqNextB.AddCookie(pendingVerifyB)
	recNextB := httptest.NewRecorder()
	handlerB.ServeHTTP(recNextB, reqNextB)
	if recNextB.Code != http.StatusSeeOther || recNextB.Header().Get("Location") != "/" {
		t.Fatalf("Pod B POST /2fa/verify next step = %d -> %q, want 303 -> /", recNextB.Code, recNextB.Header().Get("Location"))
	}

	_, pendingVerifyA := submitPasswordLogin(t, handlerA, "clara.fischer@example.net", "ClusterPass!2026")
	reqVerifyPageA := httptest.NewRequest(http.MethodGet, "/2fa/verify", nil)
	reqVerifyPageA.AddCookie(pendingVerifyA)
	recVerifyPageA := httptest.NewRecorder()
	handlerA.ServeHTTP(recVerifyPageA, reqVerifyPageA)
	verifyCSRFA := extractCSRF(t, recVerifyPageA.Body.String())

	reqReplayA := httptest.NewRequest(http.MethodPost, "/2fa/verify", strings.NewReader(url.Values{
		"csrf_token": {verifyCSRFA},
		"code":       {nextCode},
	}.Encode()))
	reqReplayA.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqReplayA.AddCookie(pendingVerifyA)
	recReplayA := httptest.NewRecorder()
	handlerA.ServeHTTP(recReplayA, reqReplayA)
	if recReplayA.Code != http.StatusUnauthorized {
		t.Fatalf("Pod A replay of Pod B code status = %d, want 401", recReplayA.Code)
	}

	// 4. Admin resets Clara's 2FA on Pod A -> clears totp_last_step=0 so re-enrollment works immediately on Pod B.
	adminCode, err := auth.GenerateTOTPCode(testAdminTOTPSecret, now)
	if err != nil {
		t.Fatalf("GenerateTOTPCode admin failed: %v", err)
	}
	_, pendingAdmin := submitPasswordLogin(t, handlerA, "alex.meier@example.net", "ClusterPass!2026")
	reqAdminVerPage := httptest.NewRequest(http.MethodGet, "/2fa/verify", nil)
	reqAdminVerPage.AddCookie(pendingAdmin)
	recAdminVerPage := httptest.NewRecorder()
	handlerA.ServeHTTP(recAdminVerPage, reqAdminVerPage)
	reqAdminVer := httptest.NewRequest(http.MethodPost, "/2fa/verify", strings.NewReader(url.Values{
		"csrf_token": {extractCSRF(t, recAdminVerPage.Body.String())},
		"code":       {adminCode},
	}.Encode()))
	reqAdminVer.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqAdminVer.AddCookie(pendingAdmin)
	recAdminVer := httptest.NewRecorder()
	handlerA.ServeHTTP(recAdminVer, reqAdminVer)
	var adminCookie *http.Cookie
	for _, c := range recAdminVer.Result().Cookies() {
		if c.Name == auth.SessionCookieName {
			adminCookie = c
		}
	}
	if adminCookie == nil {
		t.Fatal("expected admin session cookie on Pod A")
	}
	reqAdminDash := httptest.NewRequest(http.MethodGet, "/admin/accounts", nil)
	reqAdminDash.AddCookie(adminCookie)
	recAdminDash := httptest.NewRecorder()
	handlerA.ServeHTTP(recAdminDash, reqAdminDash)
	adminCSRF := extractCSRF(t, recAdminDash.Body.String())

	reqReset := httptest.NewRequest(http.MethodPost, "/admin/accounts/7/reset-2fa", strings.NewReader(url.Values{
		"csrf_token": {adminCSRF},
	}.Encode()))
	reqReset.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqReset.AddCookie(adminCookie)
	recReset := httptest.NewRecorder()
	handlerA.ServeHTTP(recReset, reqReset)
	if recReset.Code != http.StatusSeeOther {
		t.Fatalf("Pod A reset-2fa status = %d, want 303", recReset.Code)
	}
	if sharedStore.accounts["clara.fischer@example.net"].TOTPLastStep != 0 {
		t.Fatalf("expected TOTPLastStep=0 after admin reset, got %d", sharedStore.accounts["clara.fischer@example.net"].TOTPLastStep)
	}
}

func TestMandatoryInitialPasswordChangeOnFirstLogin(t *testing.T) {
	store, adminPassword := newAdminTestStore(t)
	srv := newTestServer(t, store)
	handler := srv.Handler()

	// 1. Admin creates a new user account -> MustChangePassword is automatically true.
	adminCookie, adminCSRF := loginTestUser(t, handler, "alex.meier@example.net", adminPassword, testAdminTOTPSecret)
	fixedNow := time.Unix(1700001000, 0)
	srv.now = func() time.Time { return fixedNow }
	formCreate := url.Values{
		"csrf_token":       {adminCSRF},
		"username":         {"new.user"},
		"domain":           {"example.net"},
		"password":         {"InitialTemp!2026"},
		"confirm_password": {"InitialTemp!2026"},
		"quota":            {"2048"},
		"prefix":           {"nu-"},
		"max_aliases":      {"20"},
		"enabled":          {"true"},
		"admin":            {"true"},
	}
	reqCreate := httptest.NewRequest(http.MethodPost, "/admin/accounts", strings.NewReader(formCreate.Encode()))
	reqCreate.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqCreate.AddCookie(adminCookie)
	recCreate := httptest.NewRecorder()
	handler.ServeHTTP(recCreate, reqCreate)
	if recCreate.Code != http.StatusSeeOther || recCreate.Header().Get("Location") != "/admin/accounts" {
		t.Fatalf("admin create user = %d -> %q, want 303 -> /admin/accounts", recCreate.Code, recCreate.Header().Get("Location"))
	}
	newAcc := store.accounts["new.user@example.net"]
	if newAcc == nil || !newAcc.MustChangePassword {
		t.Fatalf("expected newly created user to require initial password change, got %+v", newAcc)
	}

	// Admin accounts list shows the password-change-required badge for the new user.
	reqAdminList := httptest.NewRequest(http.MethodGet, "/admin/accounts", nil)
	reqAdminList.Header.Set("Accept-Language", "en")
	reqAdminList.AddCookie(adminCookie)
	recAdminList := httptest.NewRecorder()
	handler.ServeHTTP(recAdminList, reqAdminList)
	if !strings.Contains(recAdminList.Body.String(), "Password change required") {
		t.Fatal("expected Password change required badge in admin accounts table")
	}

	// 2. New user signs in for the first time -> completes mandatory 2FA setup -> immediately redirected to /password/change.
	recLogin, pendingCookie := submitPasswordLogin(t, handler, "new.user@example.net", "InitialTemp!2026")
	if recLogin.Code != http.StatusSeeOther || recLogin.Header().Get("Location") != "/2fa/setup" || pendingCookie == nil {
		t.Fatalf("first POST /login = %d -> %q, want 303 -> /2fa/setup", recLogin.Code, recLogin.Header().Get("Location"))
	}
	reqSetupPage := httptest.NewRequest(http.MethodGet, "/2fa/setup", nil)
	reqSetupPage.AddCookie(pendingCookie)
	recSetupPage := httptest.NewRecorder()
	handler.ServeHTTP(recSetupPage, reqSetupPage)
	setupCSRF := extractCSRF(t, recSetupPage.Body.String())
	manualSecret := extractManualSecret(t, recSetupPage.Body.String())

	setupCode, err := auth.GenerateTOTPCode(manualSecret, fixedNow)
	if err != nil {
		t.Fatalf("GenerateTOTPCode failed: %v", err)
	}
	reqSetupPost := httptest.NewRequest(http.MethodPost, "/2fa/setup", strings.NewReader(url.Values{
		"csrf_token": {setupCSRF},
		"code":       {setupCode},
	}.Encode()))
	reqSetupPost.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqSetupPost.AddCookie(pendingCookie)
	recSetupPost := httptest.NewRecorder()
	handler.ServeHTTP(recSetupPost, reqSetupPost)
	if recSetupPost.Code != http.StatusSeeOther || recSetupPost.Header().Get("Location") != "/password/change" {
		t.Fatalf("POST /2fa/setup for new user = %d -> %q, want 303 -> /password/change", recSetupPost.Code, recSetupPost.Header().Get("Location"))
	}

	var initialSessCookie *http.Cookie
	for _, c := range recSetupPost.Result().Cookies() {
		if c.Name == auth.SessionCookieName {
			initialSessCookie = c
		}
	}
	if initialSessCookie == nil {
		t.Fatal("expected session cookie after 2FA setup")
	}

	// 3. Trying to bypass /password/change and access /, /aliases, /admin/accounts, or /admin/domains bounces to /password/change.
	for _, bypass := range []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/"},
		{http.MethodGet, "/login"},
		{http.MethodGet, "/2fa/setup"},
		{http.MethodGet, "/admin/accounts"},
		{http.MethodPost, "/aliases"},
		{http.MethodPost, "/admin/domains"},
	} {
		req := httptest.NewRequest(bypass.method, bypass.path, nil)
		req.AddCookie(initialSessCookie)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/password/change" {
			t.Fatalf("%s %s while MustChangePassword=true got %d -> %q, want 303 -> /password/change",
				bypass.method, bypass.path, rec.Code, rec.Header().Get("Location"))
		}
	}

	// 4. GET /password/change renders the initial password change form with the 2FA notice and without admin nav links.
	reqPwPage := httptest.NewRequest(http.MethodGet, "/password/change", nil)
	reqPwPage.Header.Set("Accept-Language", "en")
	for _, c := range recSetupPost.Result().Cookies() {
		if c.Name == auth.SessionCookieName || c.Name == auth.FlashCookieName {
			reqPwPage.AddCookie(c)
		}
	}
	recPwPage := httptest.NewRecorder()
	handler.ServeHTTP(recPwPage, reqPwPage)
	if recPwPage.Code != http.StatusOK {
		t.Fatalf("GET /password/change status = %d, want 200", recPwPage.Code)
	}
	pwPageBody := recPwPage.Body.String()
	if !strings.Contains(pwPageBody, `action="/password/change"`) ||
		!strings.Contains(pwPageBody, "Change initial password") ||
		!strings.Contains(pwPageBody, "Please change your initial password now.") {
		t.Fatal("expected initial password change form and 2FA setup notice on GET /password/change")
	}
	if strings.Contains(pwPageBody, `href="/admin/accounts"`) {
		t.Fatal("admin nav links must be hidden until initial password is changed")
	}
	pwCSRF := extractCSRF(t, pwPageBody)

	// 5. Validation errors (wrong current password, same as initial password, too short, mismatch) return 400 and keep flag set.
	for _, tc := range []struct {
		name    string
		cur     string
		newPw   string
		confirm string
	}{
		{"bad_current", "WrongTemp!2026", "MyPersonalPass!2026", "MyPersonalPass!2026"},
		{"same_password", "InitialTemp!2026", "InitialTemp!2026", "InitialTemp!2026"},
		{"too_short", "InitialTemp!2026", "short123", "short123"},
		{"mismatch", "InitialTemp!2026", "MyPersonalPass!2026", "DifferentPass!2026"},
	} {
		form := url.Values{
			"csrf_token":       {pwCSRF},
			"current_password": {tc.cur},
			"new_password":     {tc.newPw},
			"confirm_password": {tc.confirm},
		}
		req := httptest.NewRequest(http.MethodPost, "/password/change", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(initialSessCookie)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("POST /password/change (%s) status = %d, want 400", tc.name, rec.Code)
		}
		if !store.accounts["new.user@example.net"].MustChangePassword {
			t.Fatalf("MustChangePassword must remain true after failed %s attempt", tc.name)
		}
	}

	// 6. Language switcher preserves /password/change.
	reqLang := httptest.NewRequest(http.MethodPost, "/lang", strings.NewReader(url.Values{
		"lang": {"de"},
		"next": {"/password/change"},
	}.Encode()))
	reqLang.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recLang := httptest.NewRecorder()
	handler.ServeHTTP(recLang, reqLang)
	if recLang.Code != http.StatusSeeOther || recLang.Header().Get("Location") != "/password/change" {
		t.Fatalf("POST /lang next=/password/change = %d -> %q, want 303 -> /password/change", recLang.Code, recLang.Header().Get("Location"))
	}

	// 7. Submitting a valid new password updates password hash, clears MustChangePassword, rotates session, and redirects to /.
	validForm := url.Values{
		"csrf_token":       {pwCSRF},
		"current_password": {"InitialTemp!2026"},
		"new_password":     {"MyPersonalPass!2026"},
		"confirm_password": {"MyPersonalPass!2026"},
	}
	reqGoodPw := httptest.NewRequest(http.MethodPost, "/password/change", strings.NewReader(validForm.Encode()))
	reqGoodPw.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqGoodPw.AddCookie(initialSessCookie)
	recGoodPw := httptest.NewRecorder()
	handler.ServeHTTP(recGoodPw, reqGoodPw)
	if recGoodPw.Code != http.StatusSeeOther || recGoodPw.Header().Get("Location") != "/" {
		t.Fatalf("POST /password/change valid = %d -> %q, want 303 -> /", recGoodPw.Code, recGoodPw.Header().Get("Location"))
	}
	if store.accounts["new.user@example.net"].MustChangePassword {
		t.Fatal("expected MustChangePassword=false after successful initial password change")
	}

	var rotatedSessCookie *http.Cookie
	for _, c := range recGoodPw.Result().Cookies() {
		if c.Name == auth.SessionCookieName {
			rotatedSessCookie = c
		}
	}
	if rotatedSessCookie == nil {
		t.Fatal("expected rotated session cookie after initial password change")
	}

	// Old session cookie (bound to initial password hash) is now rejected.
	reqOldSess := httptest.NewRequest(http.MethodGet, "/", nil)
	reqOldSess.AddCookie(initialSessCookie)
	recOldSess := httptest.NewRecorder()
	handler.ServeHTTP(recOldSess, reqOldSess)
	if recOldSess.Code != http.StatusSeeOther || recOldSess.Header().Get("Location") != "/login" {
		t.Fatalf("old session cookie after initial password change = %d -> %q, want 303 -> /login", recOldSess.Code, recOldSess.Header().Get("Location"))
	}

	// New session cookie accesses / and /admin/accounts normally, and /password/change redirects to /.
	reqDash := httptest.NewRequest(http.MethodGet, "/", nil)
	reqDash.AddCookie(rotatedSessCookie)
	recDash := httptest.NewRecorder()
	handler.ServeHTTP(recDash, reqDash)
	if recDash.Code != http.StatusOK {
		t.Fatalf("GET / after initial password change status = %d, want 200", recDash.Code)
	}
	reqPwDone := httptest.NewRequest(http.MethodGet, "/password/change", nil)
	reqPwDone.AddCookie(rotatedSessCookie)
	recPwDone := httptest.NewRecorder()
	handler.ServeHTTP(recPwDone, reqPwDone)
	if recPwDone.Code != http.StatusSeeOther || recPwDone.Header().Get("Location") != "/" {
		t.Fatalf("GET /password/change after completion = %d -> %q, want 303 -> /", recPwDone.Code, recPwDone.Header().Get("Location"))
	}

	// 8. Existing user with 2FA enabled whose admin forces MustChangePassword must still pass /2fa/verify before /password/change.
	store.accounts["clara.fischer@example.net"].MustChangePassword = true
	recClaraLogin, claraPending := submitPasswordLogin(t, handler, "clara.fischer@example.net", adminPassword)
	if recClaraLogin.Code != http.StatusSeeOther || recClaraLogin.Header().Get("Location") != "/2fa/verify" || claraPending == nil {
		t.Fatalf("POST /login for 2FA-enabled user with MustChangePassword = %d -> %q, want 303 -> /2fa/verify", recClaraLogin.Code, recClaraLogin.Header().Get("Location"))
	}
	reqClaraVerPage := httptest.NewRequest(http.MethodGet, "/2fa/verify", nil)
	reqClaraVerPage.AddCookie(claraPending)
	recClaraVerPage := httptest.NewRecorder()
	handler.ServeHTTP(recClaraVerPage, reqClaraVerPage)
	claraCode, err := auth.GenerateTOTPCode(testUserTOTPSecret, fixedNow.Add(30*time.Second))
	if err != nil {
		t.Fatalf("GenerateTOTPCode clara failed: %v", err)
	}
	srv.now = func() time.Time { return fixedNow.Add(30 * time.Second) }
	reqClaraVer := httptest.NewRequest(http.MethodPost, "/2fa/verify", strings.NewReader(url.Values{
		"csrf_token": {extractCSRF(t, recClaraVerPage.Body.String())},
		"code":       {claraCode},
	}.Encode()))
	reqClaraVer.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqClaraVer.AddCookie(claraPending)
	recClaraVer := httptest.NewRecorder()
	handler.ServeHTTP(recClaraVer, reqClaraVer)
	if recClaraVer.Code != http.StatusSeeOther || recClaraVer.Header().Get("Location") != "/password/change" {
		t.Fatalf("POST /2fa/verify with MustChangePassword=true = %d -> %q, want 303 -> /password/change", recClaraVer.Code, recClaraVer.Header().Get("Location"))
	}
}
