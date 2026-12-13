package auth

import (
	"bytes"
	"image/png"
	"strings"
	"testing"
	"time"
)

func TestHOTPAndTOTPRFC6238Vectors(t *testing.T) {
	// Official RFC 6238 Appendix B SHA-1 test vectors (key = ASCII "12345678901234567890").
	key := []byte("12345678901234567890")
	vectors := []struct {
		unixSec int64
		want8   string
	}{
		{59, "94287082"},
		{1111111109, "07081804"},
		{1111111111, "14050471"},
		{1234567890, "89005924"},
		{2000000000, "69279037"},
		{20000000000, "65353130"},
	}

	for _, tc := range vectors {
		counter := uint64(tc.unixSec / TOTPPeriodSeconds)
		got := GenerateHOTPCode(key, counter, 8)
		if got != tc.want8 {
			t.Fatalf("RFC 6238 SHA1 at t=%d: got %s, want %s", tc.unixSec, got, tc.want8)
		}
	}
}

func TestTOTPGenerateVerifyAndSkew(t *testing.T) {
	secret, err := GenerateTOTPSecret()
	if err != nil {
		t.Fatalf("GenerateTOTPSecret failed: %v", err)
	}
	if len(secret) != 32 {
		t.Fatalf("expected 32-char Base32 secret, got len=%d (%q)", len(secret), secret)
	}

	formatted := FormatTOTPSecret(secret)
	if strings.ReplaceAll(formatted, " ", "") != secret {
		t.Fatalf("FormatTOTPSecret roundtrip mismatch: %q vs %q", formatted, secret)
	}

	uri := BuildTOTPURI("TuxNet-Mail", "alex.meier@example.net", secret)
	if !strings.HasPrefix(uri, "otpauth://totp/TuxNet-Mail:alex.meier@example.net?") || !strings.Contains(uri, "secret="+secret) {
		t.Fatalf("unexpected otpauth URI: %q", uri)
	}

	now := time.Unix(1700000010, 0)
	codeNow, err := GenerateTOTPCode(secret, now)
	if err != nil {
		t.Fatalf("GenerateTOTPCode failed: %v", err)
	}

	// Exact step + formatting spaces/hyphens accepted.
	if step, ok := VerifyTOTP(secret, codeNow[:3]+" "+codeNow[3:], now); !ok || step != now.Unix()/30 {
		t.Fatalf("expected current code to verify, got step=%d ok=%v", step, ok)
	}

	// +/- 1 step skew accepted.
	codePrev, _ := GenerateTOTPCode(secret, now.Add(-30*time.Second))
	if _, ok := VerifyTOTP(secret, codePrev, now); !ok {
		t.Fatal("expected -1 step code to verify within skew")
	}
	codeNext, _ := GenerateTOTPCode(secret, now.Add(30*time.Second))
	if _, ok := VerifyTOTP(secret, codeNext, now); !ok {
		t.Fatal("expected +1 step code to verify within skew")
	}

	// +/- 2 step skew rejected.
	codeOld, _ := GenerateTOTPCode(secret, now.Add(-60*time.Second))
	if _, ok := VerifyTOTP(secret, codeOld, now); ok {
		t.Fatal("expected -2 step code to be rejected")
	}

	// Non-numeric / wrong length rejected.
	for _, bad := range []string{"", "12345", "1234567", "abcdef"} {
		if _, ok := VerifyTOTP(secret, bad, now); ok {
			t.Fatalf("expected invalid code %q to fail", bad)
		}
	}
}

func TestTOTPCipherRoundTripAndMigration(t *testing.T) {
	secret := "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"

	plainCipher, err := NewTOTPCipher(nil)
	if err != nil {
		t.Fatalf("NewTOTPCipher(nil) failed: %v", err)
	}
	storedPlain, err := plainCipher.Encrypt(secret)
	if err != nil || storedPlain != secret {
		t.Fatalf("passthrough Encrypt = (%q, %v), want %q", storedPlain, err, secret)
	}
	decPlain, err := plainCipher.Decrypt(storedPlain)
	if err != nil || decPlain != secret {
		t.Fatalf("passthrough Decrypt = (%q, %v), want %q", decPlain, err, secret)
	}

	encCipher, err := NewTOTPCipher([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatalf("NewTOTPCipher(key) failed: %v", err)
	}
	sealed, err := encCipher.Encrypt(secret)
	if err != nil {
		t.Fatalf("Encrypt failed: %v", err)
	}
	if !strings.HasPrefix(sealed, "enc:v1:") || strings.Contains(sealed, secret) {
		t.Fatalf("expected encrypted payload with enc:v1: prefix, got %q", sealed)
	}
	unsealed, err := encCipher.Decrypt(sealed)
	if err != nil || unsealed != secret {
		t.Fatalf("Decrypt failed: got (%q, %v), want %q", unsealed, err, secret)
	}

	// Encrypted cipher still reads legacy unencrypted Base32 values seamlessly.
	migrated, err := encCipher.Decrypt(secret)
	if err != nil || migrated != secret {
		t.Fatalf("Decrypt legacy plain failed: got (%q, %v)", migrated, err)
	}

	// Missing or wrong key must fail decryption of sealed payload.
	if _, err := plainCipher.Decrypt(sealed); err == nil {
		t.Fatal("expected error decrypting enc:v1: without key")
	}
	wrongCipher, _ := NewTOTPCipher([]byte("fedcba9876543210fedcba9876543210"))
	if _, err := wrongCipher.Decrypt(sealed); err == nil {
		t.Fatal("expected error decrypting enc:v1: with wrong key")
	}
}

func TestTOTPReplayGuard(t *testing.T) {
	guard := NewTOTPReplayGuard()
	if !guard.Consume(42, 100) {
		t.Fatal("first consume should succeed")
	}
	if guard.Consume(42, 100) {
		t.Fatal("replaying same step must fail")
	}
	if guard.Consume(42, 99) {
		t.Fatal("replaying older step must fail")
	}
	if !guard.Consume(42, 101) {
		t.Fatal("newer step should succeed")
	}
	guard.Reset(42)
	if !guard.Consume(42, 101) {
		t.Fatal("consume after Reset should succeed")
	}
}

func TestEncodeQRPNGAndDataURI(t *testing.T) {
	uri := BuildTOTPURI("TuxNet-Mail", "alex.meier@example.net", "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP")
	pngBytes, err := EncodeQRPNG(uri, 5)
	if err != nil {
		t.Fatalf("EncodeQRPNG failed: %v", err)
	}
	img, err := png.Decode(bytes.NewReader(pngBytes))
	if err != nil {
		t.Fatalf("png.Decode failed: %v", err)
	}
	b := img.Bounds()
	if b.Dx() != b.Dy() || b.Dx() < 100 {
		t.Fatalf("unexpected QR PNG dimensions: %dx%d", b.Dx(), b.Dy())
	}

	// Top-left corner pixel must be white (quiet zone).
	r, g, bl, _ := img.At(0, 0).RGBA()
	if r != 0xffff || g != 0xffff || bl != 0xffff {
		t.Fatalf("expected white quiet zone at (0,0), got (%d,%d,%d)", r, g, bl)
	}

	dataURI, err := EncodeQRDataURI(uri, 5)
	if err != nil || !strings.HasPrefix(dataURI, "data:image/png;base64,") {
		t.Fatalf("EncodeQRDataURI = (%q, %v)", dataURI, err)
	}

	// Oversized payload returns ErrQRPayloadTooLarge.
	if _, err := EncodeQRMatrix([]byte(strings.Repeat("a", 500))); err != ErrQRPayloadTooLarge {
		t.Fatalf("expected ErrQRPayloadTooLarge, got %v", err)
	}
}
