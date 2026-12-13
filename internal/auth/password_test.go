package auth

import (
	"crypto/sha512"
	"encoding/base64"
	"strings"
	"testing"
)

func TestVerifySHA512CryptKnownVectors(t *testing.T) {
	// Official Ulrich Drepper / glibc libcrypt verified test vectors.
	vectors := []struct {
		name     string
		password string
		hash     string
	}{
		{
			name:     "default 5000 rounds",
			password: "Hello world!",
			hash:     "{SHA512-CRYPT}$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1",
		},
		{
			name:     "bare crypt string without scheme prefix",
			password: "Hello world!",
			hash:     "$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1",
		},
		{
			name:     "explicit rounds=10000 with 16-char salt",
			password: "Hello world!",
			hash:     "{SHA512-CRYPT}$6$rounds=10000$saltstringsaltst$OW1/O6BYHV6BcXZu8QVeXbDWra3Oeqh0sbHbbMCVNSnCM/UrjmM0Dp8vOuZeHBy/YTBmSK6H9qs/y3RnOaw5v.",
		},
		{
			name:     "explicit rounds=5000",
			password: "This is just a test",
			hash:     "{SHA512-CRYPT}$6$rounds=5000$toolongsaltstrin$lQ8jolhgVRVhY4b5pZKaysCLi0QBxGoNeKQzQ3glMhwllF7oGDZxUhx1yxdYcz/e1JSbq3y6JMxxl8audkUEm0",
		},
		{
			name:     "long password (>64 bytes) with rounds=1400",
			password: "a very much longer text to encrypt.  This one even stretches over morethan one line.",
			hash:     "{SHA512-CRYPT}$6$rounds=1400$anotherlongsalts$POfYwTEok97VWcjxIiSOjiykti.o/pQs.wPvMxQ6Fm7I6IoYN3CmLs66x9t0oSwbtEW7o7UmJEiDwGqd8p4ur1",
		},
		{
			name:     "lowercase scheme prefix",
			password: "Hello world!",
			hash:     "{sha512-crypt}$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1",
		},
	}

	for _, tc := range vectors {
		t.Run(tc.name, func(t *testing.T) {
			ok, err := VerifyPassword(tc.password, tc.hash)
			if err != nil {
				t.Fatalf("VerifyPassword returned unexpected error: %v", err)
			}
			if !ok {
				t.Fatalf("expected password %q to verify against %q", tc.password, tc.hash)
			}

			okWrong, err := VerifyPassword(tc.password+"x", tc.hash)
			if err != nil {
				t.Fatalf("VerifyPassword for wrong password returned error: %v", err)
			}
			if okWrong {
				t.Fatalf("expected wrong password to fail verification")
			}
		})
	}
}

func TestHasherRoundTrips(t *testing.T) {
	schemes := []struct {
		scheme string
		rounds int
		prefix string
	}{
		{SchemeSHA512Crypt, 5000, "{SHA512-CRYPT}$6$"},
		{SchemeSHA512Crypt, 10000, "{SHA512-CRYPT}$6$rounds=10000$"},
		{SchemeArgon2ID, 0, "{ARGON2ID}$argon2id$v=19$"},
		{SchemeBLFCrypt, 0, "{BLF-CRYPT}$2"},
	}

	const secret = "TuxNet!Mail#2026_äöü"
	for _, tc := range schemes {
		t.Run(tc.scheme, func(t *testing.T) {
			h := NewHasher(tc.scheme, tc.rounds)
			encoded, err := h.Hash(secret)
			if err != nil {
				t.Fatalf("Hash failed: %v", err)
			}
			if !strings.HasPrefix(encoded, tc.prefix) {
				t.Fatalf("expected prefix %q, got %q", tc.prefix, encoded)
			}
			ok, err := VerifyPassword(secret, encoded)
			if err != nil || !ok {
				t.Fatalf("expected valid verification, got ok=%v err=%v", ok, err)
			}
			ok, err = VerifyPassword("wrong-password", encoded)
			if err != nil || ok {
				t.Fatalf("expected failed verification for wrong password, got ok=%v err=%v", ok, err)
			}
		})
	}
}

func TestVerifySSHA512(t *testing.T) {
	salt := []byte("0123456789abcdef")
	pw := "my-secret-mail-password"
	sum := sha512.New()
	sum.Write([]byte(pw))
	sum.Write(salt)
	payload := append(sum.Sum(nil), salt...)
	stored := "{SSHA512}" + base64.StdEncoding.EncodeToString(payload)

	ok, err := VerifyPassword(pw, stored)
	if err != nil || !ok {
		t.Fatalf("expected SSHA512 verification to pass, got ok=%v err=%v", ok, err)
	}
	ok, err = VerifyPassword("wrong", stored)
	if err != nil || ok {
		t.Fatalf("expected SSHA512 verification to fail for wrong password, got ok=%v err=%v", ok, err)
	}
}
