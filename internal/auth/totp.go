package auth

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // RFC 6238 / RFC 4226 TOTP standard uses HMAC-SHA1 for authenticator app compatibility.
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	TOTPPeriodSeconds = 30
	TOTPDigits        = 6
	TOTPSecretBytes   = 20
	TOTPAllowedSkew   = 1

	totpEncryptedPrefix = "enc:v1:"
)

var (
	ErrInvalidTOTPSecret    = errors.New("invalid TOTP secret")
	ErrTOTPEncryptionKeyReq = errors.New("TOTP_ENCRYPTION_KEY is required to decrypt stored TOTP secret")
	ErrTOTPDecryptFailed    = errors.New("failed to decrypt stored TOTP secret")
)

var base32NoPad = base32.StdEncoding.WithPadding(base32.NoPadding)

// GenerateTOTPSecret generates a 160-bit cryptographically random Base32 TOTP secret.
func GenerateTOTPSecret() (string, error) {
	buf := make([]byte, TOTPSecretBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate TOTP secret: %w", err)
	}
	return base32NoPad.EncodeToString(buf), nil
}

// NormalizeTOTPSecret normalizes and validates a Base32-encoded TOTP secret.
func NormalizeTOTPSecret(secret string) (string, error) {
	cleaned := strings.ToUpper(strings.TrimSpace(secret))
	cleaned = strings.ReplaceAll(cleaned, " ", "")
	cleaned = strings.ReplaceAll(cleaned, "-", "")
	cleaned = strings.TrimRight(cleaned, "=")
	if cleaned == "" {
		return "", ErrInvalidTOTPSecret
	}
	decoded, err := base32NoPad.DecodeString(cleaned)
	if err != nil || len(decoded) < 10 {
		return "", ErrInvalidTOTPSecret
	}
	return cleaned, nil
}

// FormatTOTPSecret groups a Base32 secret into readable 4-character blocks for manual entry.
func FormatTOTPSecret(secret string) string {
	s := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(secret), " ", ""))
	if len(s) <= 4 {
		return s
	}
	var b strings.Builder
	b.Grow(len(s) + len(s)/4)
	for i := 0; i < len(s); i++ {
		if i > 0 && i%4 == 0 {
			b.WriteByte(' ')
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// BuildTOTPURI constructs an otpauth://totp URI compatible with standard authenticator apps.
func BuildTOTPURI(issuer, accountEmail, secret string) string {
	cleanIssuer := strings.TrimSpace(issuer)
	if cleanIssuer == "" {
		cleanIssuer = "TuxNet-Mail"
	}
	label := url.PathEscape(cleanIssuer) + ":" + url.PathEscape(strings.TrimSpace(accountEmail))
	q := url.Values{}
	q.Set("secret", strings.ToUpper(strings.TrimSpace(secret)))
	q.Set("issuer", cleanIssuer)
	q.Set("algorithm", "SHA1")
	q.Set("digits", "6")
	q.Set("period", "30")
	return "otpauth://totp/" + label + "?" + q.Encode()
}

// GenerateTOTPCode computes the 6-digit RFC 6238 TOTP code at the given instant.
func GenerateTOTPCode(secret string, at time.Time) (string, error) {
	norm, err := NormalizeTOTPSecret(secret)
	if err != nil {
		return "", err
	}
	key, err := base32NoPad.DecodeString(norm)
	if err != nil {
		return "", ErrInvalidTOTPSecret
	}
	step := at.Unix() / TOTPPeriodSeconds
	if step < 0 {
		step = 0
	}
	return GenerateHOTPCode(key, uint64(step), TOTPDigits), nil
}

// GenerateHOTPCode implements RFC 4226 HOTP with HMAC-SHA1 for the requested digit length.
func GenerateHOTPCode(key []byte, counter uint64, digits int) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], counter)

	mac := hmac.New(sha1.New, key) //nolint:gosec // RFC 4226 / RFC 6238 TOTP standard.
	mac.Write(msg[:])
	sum := mac.Sum(nil)

	offset := sum[len(sum)-1] & 0x0f
	binCode := (uint32(sum[offset]&0x7f) << 24) |
		(uint32(sum[offset+1]) << 16) |
		(uint32(sum[offset+2]) << 8) |
		uint32(sum[offset+3])

	mod := uint32(1)
	for range digits {
		mod *= 10
	}
	return fmt.Sprintf("%0*d", digits, binCode%mod)
}

// VerifyTOTP validates a user-supplied 6-digit TOTP code against secret within
// +/- TOTPAllowedSkew time steps of at. On success it returns the matched step
// counter and true.
func VerifyTOTP(secret, rawCode string, at time.Time) (int64, bool) {
	code := normalizeTOTPCode(rawCode)
	if len(code) != TOTPDigits {
		return 0, false
	}
	normSecret, err := NormalizeTOTPSecret(secret)
	if err != nil {
		return 0, false
	}
	key, err := base32NoPad.DecodeString(normSecret)
	if err != nil {
		return 0, false
	}

	currentStep := at.Unix() / TOTPPeriodSeconds
	var matchedStep int64
	matched := false
	for delta := int64(-TOTPAllowedSkew); delta <= TOTPAllowedSkew; delta++ {
		step := currentStep + delta
		if step < 0 {
			continue
		}
		expected := GenerateHOTPCode(key, uint64(step), TOTPDigits)
		if subtle.ConstantTimeCompare([]byte(expected), []byte(code)) == 1 && !matched {
			matchedStep = step
			matched = true
		}
	}
	return matchedStep, matched
}

func normalizeTOTPCode(raw string) string {
	var b strings.Builder
	b.Grow(TOTPDigits)
	for i := 0; i < len(raw); i++ {
		ch := raw[i]
		if ch == ' ' || ch == '-' || ch == '\t' {
			continue
		}
		if ch < '0' || ch > '9' {
			return ""
		}
		b.WriteByte(ch)
	}
	return b.String()
}

// TOTPCipher optionally encrypts TOTP secrets at rest using AES-256-GCM.
// When constructed with an empty key, secrets are stored as plain Base32.
type TOTPCipher struct {
	aead cipher.AEAD
}

// NewTOTPCipher creates a TOTPCipher. If key is empty, encryption is disabled.
func NewTOTPCipher(key []byte) (*TOTPCipher, error) {
	if len(key) == 0 {
		return &TOTPCipher{}, nil
	}
	var aesKey [32]byte
	if len(key) == 32 {
		copy(aesKey[:], key)
	} else {
		aesKey = sha256.Sum256(key)
	}
	block, err := aes.NewCipher(aesKey[:])
	if err != nil {
		return nil, fmt.Errorf("init TOTP AES cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("init TOTP GCM: %w", err)
	}
	return &TOTPCipher{aead: aead}, nil
}

// Encrypt seals a Base32 TOTP secret when an encryption key is configured.
func (c *TOTPCipher) Encrypt(secret string) (string, error) {
	norm, err := NormalizeTOTPSecret(secret)
	if err != nil {
		return "", err
	}
	if c == nil || c.aead == nil {
		return norm, nil
	}
	nonce := make([]byte, c.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", fmt.Errorf("generate TOTP nonce: %w", err)
	}
	sealed := c.aead.Seal(nonce, nonce, []byte(norm), []byte(totpEncryptedPrefix))
	return totpEncryptedPrefix + base64.RawStdEncoding.EncodeToString(sealed), nil
}

// Decrypt unseals a stored TOTP secret, supporting both encrypted ("enc:v1:...")
// and plain Base32 values for smooth migrations.
func (c *TOTPCipher) Decrypt(stored string) (string, error) {
	trimmed := strings.TrimSpace(stored)
	if trimmed == "" {
		return "", ErrInvalidTOTPSecret
	}
	if !strings.HasPrefix(trimmed, totpEncryptedPrefix) {
		return NormalizeTOTPSecret(trimmed)
	}
	if c == nil || c.aead == nil {
		return "", ErrTOTPEncryptionKeyReq
	}
	raw, err := base64.RawStdEncoding.DecodeString(strings.TrimPrefix(trimmed, totpEncryptedPrefix))
	if err != nil || len(raw) <= c.aead.NonceSize() {
		return "", ErrTOTPDecryptFailed
	}
	nonce := raw[:c.aead.NonceSize()]
	ciphertext := raw[c.aead.NonceSize():]
	plain, err := c.aead.Open(nil, nonce, ciphertext, []byte(totpEncryptedPrefix))
	if err != nil {
		return "", ErrTOTPDecryptFailed
	}
	return NormalizeTOTPSecret(string(plain))
}

// TOTPReplayGuard prevents reuse of a TOTP code from the same or an earlier
// time step for a given account.
type TOTPReplayGuard struct {
	mu       sync.Mutex
	lastStep map[int64]int64
}

// NewTOTPReplayGuard initializes a bounded in-memory replay tracker.
func NewTOTPReplayGuard() *TOTPReplayGuard {
	return &TOTPReplayGuard{
		lastStep: make(map[int64]int64),
	}
}

// Consume records step for accountID if it is strictly newer than any previously
// accepted step for that account.
func (g *TOTPReplayGuard) Consume(accountID, step int64) bool {
	g.mu.Lock()
	defer g.mu.Unlock()

	if prev, ok := g.lastStep[accountID]; ok && step <= prev {
		return false
	}
	// Keep memory bounded on long-running processes by pruning stale entries.
	if len(g.lastStep) > 4096 {
		cutoff := step - 120
		for id, s := range g.lastStep {
			if s < cutoff {
				delete(g.lastStep, id)
			}
		}
	}
	g.lastStep[accountID] = step
	return true
}

// Reset removes any tracked TOTP step state for an account (e.g. after admin 2FA reset).
func (g *TOTPReplayGuard) Reset(accountID int64) {
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.lastStep, accountID)
}
