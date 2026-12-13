package auth

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestSessionLifecycleAndTampering(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef")
	mgr := NewSessionManager(secret, time.Hour, false)

	rec := httptest.NewRecorder()
	issued, err := mgr.Issue(rec, 7, "clara.fischer", "example.net", "{SHA512-CRYPT}$6$abc$xyz", "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP")
	if err != nil {
		t.Fatalf("Issue failed: %v", err)
	}
	if issued.CSRFToken == "" || issued.TOTPFingerprint == "" {
		t.Fatal("expected non-empty CSRF token and TOTP fingerprint")
	}

	resp := rec.Result()
	cookies := resp.Cookies()
	if len(cookies) != 1 || cookies[0].Name != SessionCookieName {
		t.Fatalf("expected session cookie, got %+v", cookies)
	}

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(cookies[0])

	got, err := mgr.Read(req)
	if err != nil {
		t.Fatalf("Read failed: %v", err)
	}
	if got.AccountID != 7 || got.Username != "clara.fischer" || got.Domain != "example.net" {
		t.Fatalf("unexpected session contents: %+v", got)
	}
	if !VerifyCSRF(got.CSRFToken, issued.CSRFToken) {
		t.Fatal("expected CSRF token verification to succeed")
	}

	// Tampered cookie must fail validation.
	tampered := *cookies[0]
	tampered.Value = tampered.Value + "x"
	reqBad := httptest.NewRequest(http.MethodGet, "/", nil)
	reqBad.AddCookie(&tampered)
	if _, err := mgr.Read(reqBad); err == nil {
		t.Fatal("expected tampered session cookie to fail")
	}

	// Expired session must fail validation.
	mgr.now = func() time.Time { return time.Now().Add(2 * time.Hour) }
	if _, err := mgr.Read(req); err == nil {
		t.Fatal("expected expired session cookie to fail")
	}
}

func TestPasswordAndTOTPFingerprintsChange(t *testing.T) {
	mgr := NewSessionManager([]byte("0123456789abcdef0123456789abcdef"), time.Hour, true)
	fp1 := mgr.PasswordFingerprint("{SHA512-CRYPT}$6$salt1$hash1")
	fp2 := mgr.PasswordFingerprint("{SHA512-CRYPT}$6$salt2$hash2")
	if fp1 == fp2 {
		t.Fatal("expected different fingerprints for different password hashes")
	}

	tf1 := mgr.TOTPFingerprint("JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP")
	tf2 := mgr.TOTPFingerprint("KRSXG5CTMVRXEZLUJBSWY3DPEHPK3PXP")
	if tf1 == tf2 {
		t.Fatal("expected different fingerprints for different TOTP secrets")
	}
}

func TestPending2FACookieLifecycle(t *testing.T) {
	mgr := NewSessionManager([]byte("0123456789abcdef0123456789abcdef"), time.Hour, false)

	rec := httptest.NewRecorder()
	pending, err := mgr.IssuePending2FA(rec, 2, "alex.meier", "example.net", "hash", Pending2FAModeSetup, "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP")
	if err != nil {
		t.Fatalf("IssuePending2FA failed: %v", err)
	}
	if pending.Mode != Pending2FAModeSetup || pending.SetupSecret == "" {
		t.Fatalf("unexpected pending payload: %+v", pending)
	}

	cookies := rec.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != Pending2FACookieName {
		t.Fatalf("expected pending 2FA cookie, got %+v", cookies)
	}

	req := httptest.NewRequest(http.MethodGet, "/2fa/setup", nil)
	req.AddCookie(cookies[0])
	got, err := mgr.ReadPending2FA(req)
	if err != nil {
		t.Fatalf("ReadPending2FA failed: %v", err)
	}
	if got.AccountID != 2 || got.SetupSecret != pending.SetupSecret {
		t.Fatalf("unexpected pending read: %+v", got)
	}

	// Must not validate as a full session cookie.
	if _, err := mgr.Read(req); err == nil {
		t.Fatal("pending 2FA cookie must not be accepted as a full session")
	}

	// Expired pending cookie must fail.
	mgr.now = func() time.Time { return time.Now().Add(Pending2FATTL + time.Minute) }
	if _, err := mgr.ReadPending2FA(req); err == nil {
		t.Fatal("expected expired pending 2FA cookie to fail")
	}
}
