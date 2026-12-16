package backup

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"
	"time"

	"tuxnet-mail/internal/db"
)

func sampleSnapshot() *db.BackupSnapshot {
	return &db.BackupSnapshot{
		FormatVersion: db.BackupFormatVersion,
		CreatedAt:     time.Date(2026, 12, 15, 18, 0, 0, 0, time.UTC),
		AppVersion:    "v0.14.0",
		Schema:        "vmail",
		Domains: []db.Domain{
			{ID: 2, Domain: "example.net"},
			{ID: 3, Domain: "example.com"},
		},
		Accounts: []db.Account{
			{
				ID:         2,
				Username:   "alex.meier",
				Domain:     "example.net",
				Password:   "{SHA512-CRYPT}$6$testsalt$hashedvalue",
				Quota:      2048,
				Enabled:    true,
				SendOnly:   false,
				Prefix:     "am-",
				MaxAliases:         25,
				Admin:              true,
				MustChangePassword: true,
				TOTPSecret:         "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP",
				TOTPLastStep:       56666680,
			},
		},
		Aliases: []db.Alias{
			{
				ID:                  1,
				SourceUsername:      "am-shop",
				SourceDomain:        "example.net",
				DestinationUsername: "alex.meier",
				DestinationDomain:   "example.net",
				Enabled:             true,
			},
			{
				ID:                  2,
				SourceUsername:      "",
				SourceDomain:        "example.com",
				DestinationUsername: "alex.meier",
				DestinationDomain:   "example.net",
				Enabled:             false,
			},
		},
		HasTLSPolicies: true,
		TLSPolicies: []db.TLSPolicy{
			{ID: 1, Domain: "gmx.de", Policy: "encrypt", Params: "protocols=>=TLSv1.2"},
		},
	}
}

func TestEncryptDecryptRoundTrip(t *testing.T) {
	snap := sampleSnapshot()
	const passphrase = "StrongBackupPassphrase!2026"

	enc1, err := EncryptSnapshot(snap, passphrase)
	if err != nil {
		t.Fatalf("EncryptSnapshot failed: %v", err)
	}
	enc2, err := EncryptSnapshot(snap, passphrase)
	if err != nil {
		t.Fatalf("second EncryptSnapshot failed: %v", err)
	}
	if bytes.Equal(enc1, enc2) {
		t.Fatal("expected distinct ciphertexts due to random salt and nonce")
	}

	// Plaintext secrets and identifiers must never appear in the encrypted archive.
	for _, secret := range []string{"alex.meier", "JBSWY3DPEHPK3PXP", "hashedvalue", "gmx.de"} {
		if bytes.Contains(enc1, []byte(secret)) {
			t.Fatalf("encrypted backup unexpectedly contains plaintext %q", secret)
		}
	}

	got, err := DecryptSnapshot(enc1, passphrase)
	if err != nil {
		t.Fatalf("DecryptSnapshot failed: %v", err)
	}
	if got.FormatVersion != db.BackupFormatVersion || got.Schema != "vmail" || got.AppVersion != "v0.14.0" {
		t.Fatalf("unexpected snapshot metadata: %+v", got)
	}
	if len(got.Domains) != 2 || got.Domains[0].Domain != "example.net" || got.Domains[1].ID != 3 {
		t.Fatalf("unexpected domains: %+v", got.Domains)
	}
	if len(got.Accounts) != 1 || got.Accounts[0].Password != snap.Accounts[0].Password ||
		got.Accounts[0].TOTPSecret != snap.Accounts[0].TOTPSecret ||
		got.Accounts[0].TOTPLastStep != 56666680 ||
		!got.Accounts[0].MustChangePassword ||
		got.Accounts[0].MaxAliases != 25 || !got.Accounts[0].Admin {
		t.Fatalf("unexpected accounts: %+v", got.Accounts)
	}
	if len(got.Aliases) != 2 || got.Aliases[1].SourceUsername != "" || got.Aliases[1].SourceDomain != "example.com" {
		t.Fatalf("unexpected aliases: %+v", got.Aliases)
	}
	if !got.HasTLSPolicies || len(got.TLSPolicies) != 1 || got.TLSPolicies[0].Params != "protocols=>=TLSv1.2" {
		t.Fatalf("unexpected tls policies: has=%v list=%+v", got.HasTLSPolicies, got.TLSPolicies)
	}
}

func TestDecryptFailuresAndTampering(t *testing.T) {
	fast := KDFParams{Time: 1, MemoryKiB: 1024, Threads: 1}
	snap := sampleSnapshot()
	enc, err := EncryptSnapshotWithParams(snap, "CorrectPass!2026", fast)
	if err != nil {
		t.Fatalf("EncryptSnapshotWithParams failed: %v", err)
	}

	// Wrong passphrase fails authentication.
	if _, err := DecryptSnapshot(enc, "WrongPass!2026"); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("wrong passphrase err = %v, want ErrDecryptFailed", err)
	}

	// Empty passphrase rejected.
	if _, err := DecryptSnapshot(enc, ""); !errors.Is(err, ErrEmptyPassphrase) {
		t.Fatalf("empty passphrase err = %v, want ErrEmptyPassphrase", err)
	}

	// Tampering with ciphertext fails GCM authentication.
	tamperedCT := append([]byte(nil), enc...)
	tamperedCT[len(tamperedCT)-1] ^= 0x01
	if _, err := DecryptSnapshot(tamperedCT, "CorrectPass!2026"); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("tampered ciphertext err = %v, want ErrDecryptFailed", err)
	}

	// Tampering with authenticated header (salt/KDF params) fails GCM AAD verification.
	tamperedAAD := append([]byte(nil), enc...)
	tamperedAAD[20] ^= 0x80
	if _, err := DecryptSnapshot(tamperedAAD, "CorrectPass!2026"); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("tampered header AAD err = %v, want ErrDecryptFailed", err)
	}

	// Invalid magic, truncated buffer, unsupported version, or excessive KDF memory rejected before KDF runs.
	if _, err := DecryptSnapshot([]byte("not a backup file"), "CorrectPass!2026"); !errors.Is(err, ErrInvalidFormat) {
		t.Fatalf("invalid magic err = %v, want ErrInvalidFormat", err)
	}
	badVer := append([]byte(nil), enc...)
	badVer[8] = 99
	if _, err := DecryptSnapshot(badVer, "CorrectPass!2026"); !errors.Is(err, ErrInvalidFormat) {
		t.Fatalf("unsupported version err = %v, want ErrInvalidFormat", err)
	}
	dosHeader := append([]byte(nil), enc...)
	binary.BigEndian.PutUint32(dosHeader[14:18], 1024*1024) // 1 GiB > maxKDFMemoryKiB
	if _, err := DecryptSnapshot(dosHeader, "CorrectPass!2026"); !errors.Is(err, ErrInvalidFormat) {
		t.Fatalf("excessive KDF memory err = %v, want ErrInvalidFormat", err)
	}

	// Invalid snapshot payload rejected on encrypt.
	badSnap := sampleSnapshot()
	badSnap.Domains = nil // accounts reference missing domain
	if _, err := EncryptSnapshotWithParams(badSnap, "CorrectPass!2026", fast); !errors.Is(err, ErrInvalidPayload) {
		t.Fatalf("invalid snapshot encrypt err = %v, want ErrInvalidPayload", err)
	}
}
