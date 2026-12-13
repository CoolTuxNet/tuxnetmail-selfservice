package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
)

const (
	SessionCookieName    = "tuxnet_session"
	Pending2FACookieName = "tuxnet_2fa_pending"
	FlashCookieName      = "tuxnet_flash"
	LoginCSRFCookie      = "tuxnet_login_csrf"

	Pending2FAModeSetup  = "setup"
	Pending2FAModeVerify = "verify"
	Pending2FATTL        = 10 * time.Minute
)

var ErrInvalidSession = errors.New("invalid or expired session")

// Session stores authenticated user state inside an HMAC-SHA256 signed cookie.
// PasswordFingerprint and TOTPFingerprint bind the session to the account's
// current password hash and stored TOTP secret so password changes or 2FA
// resets invalidate prior sessions automatically.
type Session struct {
	AccountID           int64  `json:"id"`
	Username            string `json:"u"`
	Domain              string `json:"d"`
	PasswordFingerprint string `json:"pf"`
	TOTPFingerprint     string `json:"tf"`
	CSRFToken           string `json:"csrf"`
	ExpiresAt           int64  `json:"exp"`
}

// Pending2FA stores the intermediate authentication state after password
// verification and prior to completing 2FA setup or TOTP verification.
type Pending2FA struct {
	AccountID           int64  `json:"id"`
	Username            string `json:"u"`
	Domain              string `json:"d"`
	PasswordFingerprint string `json:"pf"`
	Mode                string `json:"m"`
	SetupSecret         string `json:"sec,omitempty"`
	CSRFToken           string `json:"csrf"`
	ExpiresAt           int64  `json:"exp"`
}

// Flash represents a one-shot signed message shown after a Post/Redirect/Get cycle.
type Flash struct {
	Section string `json:"s"` // "alias", "password", or "global"
	Kind    string `json:"k"` // "success" or "error"
	Message string `json:"m"`
}

// SessionManager signs, verifies, and sets session and flash cookies.
type SessionManager struct {
	secret       []byte
	ttl          time.Duration
	cookieSecure bool
	now          func() time.Time
}

// NewSessionManager creates a SessionManager with the given HMAC key and TTL.
func NewSessionManager(secret []byte, ttl time.Duration, cookieSecure bool) *SessionManager {
	keyCopy := make([]byte, len(secret))
	copy(keyCopy, secret)
	return &SessionManager{
		secret:       keyCopy,
		ttl:          ttl,
		cookieSecure: cookieSecure,
		now:          time.Now,
	}
}

// PasswordFingerprint derives a short keyed fingerprint of a stored password hash.
func (m *SessionManager) PasswordFingerprint(passwordHash string) string {
	mac := hmac.New(sha256.New, m.secret)
	mac.Write([]byte("pw-fp:"))
	mac.Write([]byte(passwordHash))
	return hex.EncodeToString(mac.Sum(nil))[:24]
}

// TOTPFingerprint derives a short keyed fingerprint of a stored TOTP secret.
func (m *SessionManager) TOTPFingerprint(storedTOTPSecret string) string {
	mac := hmac.New(sha256.New, m.secret)
	mac.Write([]byte("totp-fp:"))
	mac.Write([]byte(storedTOTPSecret))
	return hex.EncodeToString(mac.Sum(nil))[:24]
}

// Issue creates a new signed Session for the given account and writes the cookie.
func (m *SessionManager) Issue(w http.ResponseWriter, accountID int64, username, domain, passwordHash, storedTOTPSecret string) (*Session, error) {
	csrfToken, err := RandomToken(32)
	if err != nil {
		return nil, err
	}
	sess := &Session{
		AccountID:           accountID,
		Username:            username,
		Domain:              domain,
		PasswordFingerprint: m.PasswordFingerprint(passwordHash),
		TOTPFingerprint:     m.TOTPFingerprint(storedTOTPSecret),
		CSRFToken:           csrfToken,
		ExpiresAt:           m.now().Add(m.ttl).Unix(),
	}
	token, err := m.seal("sess:", sess)
	if err != nil {
		return nil, err
	}
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		Secure:   m.cookieSecure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(m.ttl.Seconds()),
	})
	return sess, nil
}

// Read extracts and validates the Session from the request cookie.
func (m *SessionManager) Read(r *http.Request) (*Session, error) {
	c, err := r.Cookie(SessionCookieName)
	if err != nil || c.Value == "" {
		return nil, ErrInvalidSession
	}
	var sess Session
	if err := m.open("sess:", c.Value, &sess); err != nil {
		return nil, ErrInvalidSession
	}
	if sess.AccountID <= 0 || sess.Username == "" || sess.Domain == "" || sess.CSRFToken == "" || sess.TOTPFingerprint == "" {
		return nil, ErrInvalidSession
	}
	if m.now().Unix() >= sess.ExpiresAt {
		return nil, ErrInvalidSession
	}
	return &sess, nil
}

// Clear removes the session cookie.
func (m *SessionManager) Clear(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   m.cookieSecure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})
}

// IssuePending2FA creates a short-lived signed cookie representing a password-verified
// user who must complete 2FA setup or TOTP verification before receiving a full session.
func (m *SessionManager) IssuePending2FA(w http.ResponseWriter, accountID int64, username, domain, passwordHash, mode, setupSecret string) (*Pending2FA, error) {
	if mode != Pending2FAModeSetup && mode != Pending2FAModeVerify {
		return nil, ErrInvalidSession
	}
	if mode == Pending2FAModeSetup && setupSecret == "" {
		return nil, ErrInvalidTOTPSecret
	}
	csrfToken, err := RandomToken(32)
	if err != nil {
		return nil, err
	}
	pending := &Pending2FA{
		AccountID:           accountID,
		Username:            username,
		Domain:              domain,
		PasswordFingerprint: m.PasswordFingerprint(passwordHash),
		Mode:                mode,
		SetupSecret:         setupSecret,
		CSRFToken:           csrfToken,
		ExpiresAt:           m.now().Add(Pending2FATTL).Unix(),
	}
	token, err := m.seal("2fa-pending:", pending)
	if err != nil {
		return nil, err
	}
	http.SetCookie(w, &http.Cookie{
		Name:     Pending2FACookieName,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		Secure:   m.cookieSecure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(Pending2FATTL.Seconds()),
	})
	return pending, nil
}

// ReadPending2FA extracts and validates the pending 2FA cookie from the request.
func (m *SessionManager) ReadPending2FA(r *http.Request) (*Pending2FA, error) {
	c, err := r.Cookie(Pending2FACookieName)
	if err != nil || c.Value == "" {
		return nil, ErrInvalidSession
	}
	var p Pending2FA
	if err := m.open("2fa-pending:", c.Value, &p); err != nil {
		return nil, ErrInvalidSession
	}
	if p.AccountID <= 0 || p.Username == "" || p.Domain == "" || p.CSRFToken == "" {
		return nil, ErrInvalidSession
	}
	if p.Mode != Pending2FAModeSetup && p.Mode != Pending2FAModeVerify {
		return nil, ErrInvalidSession
	}
	if p.Mode == Pending2FAModeSetup && p.SetupSecret == "" {
		return nil, ErrInvalidSession
	}
	if m.now().Unix() >= p.ExpiresAt {
		return nil, ErrInvalidSession
	}
	return &p, nil
}

// ClearPending2FA removes the intermediate 2FA cookie.
func (m *SessionManager) ClearPending2FA(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     Pending2FACookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   m.cookieSecure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})
}

// VerifyCSRF performs a constant-time check of a submitted CSRF token against the session token.
func VerifyCSRF(expected, provided string) bool {
	if expected == "" || provided == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(expected), []byte(provided)) == 1
}

// IssueLoginCSRF issues a short-lived signed CSRF token cookie for the unauthenticated login form.
func (m *SessionManager) IssueLoginCSRF(w http.ResponseWriter, r *http.Request) (string, error) {
	if existing, err := m.readLoginCSRF(r); err == nil {
		return existing, nil
	}
	tok, err := RandomToken(32)
	if err != nil {
		return "", err
	}
	signed := m.signRaw("login-csrf:", tok)
	http.SetCookie(w, &http.Cookie{
		Name:     LoginCSRFCookie,
		Value:    signed,
		Path:     "/",
		HttpOnly: true,
		Secure:   m.cookieSecure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   3600,
	})
	return tok, nil
}

// ValidateLoginCSRF verifies the submitted login form CSRF token against the signed cookie.
func (m *SessionManager) ValidateLoginCSRF(r *http.Request, submitted string) bool {
	expected, err := m.readLoginCSRF(r)
	if err != nil {
		return false
	}
	return VerifyCSRF(expected, submitted)
}

// ClearLoginCSRF removes the login CSRF cookie after authentication succeeds.
func (m *SessionManager) ClearLoginCSRF(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     LoginCSRFCookie,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   m.cookieSecure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})
}

func (m *SessionManager) readLoginCSRF(r *http.Request) (string, error) {
	c, err := r.Cookie(LoginCSRFCookie)
	if err != nil || c.Value == "" {
		return "", ErrInvalidSession
	}
	return m.verifyRaw("login-csrf:", c.Value)
}

// SetFlash writes a signed one-shot flash message cookie.
func (m *SessionManager) SetFlash(w http.ResponseWriter, f Flash) {
	token, err := m.seal("flash:", f)
	if err != nil {
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     FlashCookieName,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		Secure:   m.cookieSecure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   120,
	})
}

// ConsumeFlash reads and immediately clears any pending flash message cookie.
func (m *SessionManager) ConsumeFlash(w http.ResponseWriter, r *http.Request) *Flash {
	c, err := r.Cookie(FlashCookieName)
	if err != nil || c.Value == "" {
		return nil
	}
	http.SetCookie(w, &http.Cookie{
		Name:     FlashCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   m.cookieSecure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})
	var f Flash
	if err := m.open("flash:", c.Value, &f); err != nil {
		return nil
	}
	return &f
}

// RandomToken returns a URL-safe cryptographically random hex string of n bytes.
func RandomToken(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate random token: %w", err)
	}
	return hex.EncodeToString(buf), nil
}

func (m *SessionManager) seal(purpose string, v any) (string, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return "", fmt.Errorf("marshal cookie payload: %w", err)
	}
	payload := base64.RawURLEncoding.EncodeToString(raw)
	return m.signRaw(purpose, payload), nil
}

func (m *SessionManager) open(purpose, token string, out any) error {
	payload, err := m.verifyRaw(purpose, token)
	if err != nil {
		return err
	}
	raw, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		return ErrInvalidSession
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return ErrInvalidSession
	}
	return nil
}

func (m *SessionManager) signRaw(purpose, payload string) string {
	mac := hmac.New(sha256.New, m.secret)
	mac.Write([]byte(purpose))
	mac.Write([]byte(payload))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return payload + "." + sig
}

func (m *SessionManager) verifyRaw(purpose, token string) (string, error) {
	payload, sig, ok := strings.Cut(token, ".")
	if !ok || payload == "" || sig == "" {
		return "", ErrInvalidSession
	}
	expected := m.signRaw(purpose, payload)
	if subtle.ConstantTimeCompare([]byte(expected), []byte(token)) != 1 {
		return "", ErrInvalidSession
	}
	return payload, nil
}
