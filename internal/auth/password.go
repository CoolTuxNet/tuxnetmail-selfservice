package auth

import (
	"crypto/rand"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/bcrypt"
)

const (
	SchemeSHA512Crypt = "SHA512-CRYPT"
	SchemeArgon2ID    = "ARGON2ID"
	SchemeBLFCrypt    = "BLF-CRYPT"
)

// DummySHA512Hash is used to equalize response timing when a login targets a
// non-existent or disabled account.
const DummySHA512Hash = "{SHA512-CRYPT}$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1"

// Hasher generates Dovecot-formatted password hashes for storage in vmail.account.
type Hasher struct {
	Scheme string
	Rounds int
}

// NewHasher returns a password hasher for the configured Dovecot scheme.
func NewHasher(scheme string, rounds int) *Hasher {
	if rounds <= 0 {
		rounds = sha512CryptDefaultRounds
	}
	return &Hasher{
		Scheme: strings.ToUpper(strings.TrimSpace(scheme)),
		Rounds: rounds,
	}
}

// Hash encodes password into a Dovecot "{SCHEME}..." password hash.
func (h *Hasher) Hash(password string) (string, error) {
	switch h.Scheme {
	case "", SchemeSHA512Crypt:
		digest, err := hashSHA512Crypt(password, h.Rounds)
		if err != nil {
			return "", err
		}
		return "{SHA512-CRYPT}" + digest, nil

	case SchemeArgon2ID:
		digest, err := hashArgon2ID(password)
		if err != nil {
			return "", err
		}
		return "{ARGON2ID}" + digest, nil

	case SchemeBLFCrypt:
		if len(password) > 72 {
			return "", errors.New("password exceeds 72-byte limit for BLF-CRYPT")
		}
		digest, err := bcrypt.GenerateFromPassword([]byte(password), 12)
		if err != nil {
			return "", fmt.Errorf("generate bcrypt hash: %w", err)
		}
		return "{BLF-CRYPT}" + string(digest), nil

	default:
		return "", fmt.Errorf("unsupported password scheme %q", h.Scheme)
	}
}

// VerifyPassword verifies a plaintext password against a Dovecot password hash
// from vmail.account. Supported schemes:
//   - {SHA512-CRYPT} (and bare $6$...)
//   - {ARGON2ID} / {ARGON2I} (and bare $argon2id$... / $argon2i$...)
//   - {BLF-CRYPT} (and bare $2a$/$2b$/$2y$...)
//   - {SSHA512}
func VerifyPassword(password, storedHash string) (bool, error) {
	storedHash = strings.TrimSpace(storedHash)
	if storedHash == "" {
		return false, errors.New("empty password hash")
	}

	scheme, payload := splitDovecotScheme(storedHash)
	switch scheme {
	case "SHA512-CRYPT":
		return verifySHA512Crypt(password, payload)
	case "ARGON2ID":
		return verifyArgon2(password, payload, "argon2id")
	case "ARGON2I":
		return verifyArgon2(password, payload, "argon2i")
	case "BLF-CRYPT":
		err := bcrypt.CompareHashAndPassword([]byte(payload), []byte(password))
		if err == nil {
			return true, nil
		}
		if errors.Is(err, bcrypt.ErrMismatchedHashAndPassword) {
			return false, nil
		}
		return false, err
	case "SSHA512":
		return verifySSHA512(password, payload)
	default:
		return false, fmt.Errorf("unsupported Dovecot password scheme %q", scheme)
	}
}

func splitDovecotScheme(stored string) (scheme, payload string) {
	if strings.HasPrefix(stored, "{") {
		if end := strings.IndexByte(stored, '}'); end > 1 {
			return strings.ToUpper(stored[1:end]), stored[end+1:]
		}
	}
	// Fallback detection when the leading {SCHEME} prefix is omitted.
	switch {
	case strings.HasPrefix(stored, "$6$"):
		return "SHA512-CRYPT", stored
	case strings.HasPrefix(stored, "$argon2id$"):
		return "ARGON2ID", stored
	case strings.HasPrefix(stored, "$argon2i$"):
		return "ARGON2I", stored
	case strings.HasPrefix(stored, "$2a$"), strings.HasPrefix(stored, "$2b$"), strings.HasPrefix(stored, "$2y$"):
		return "BLF-CRYPT", stored
	default:
		return "", stored
	}
}

// hashArgon2ID generates a PHC-formatted Argon2id hash matching Dovecot's defaults
// (m=65536 KiB, t=3, p=1, 16-byte salt, 32-byte key).
func hashArgon2ID(password string) (string, error) {
	const (
		memory      uint32 = 65536
		iterations  uint32 = 3
		parallelism uint8  = 1
		saltLen            = 16
		keyLen      uint32 = 32
	)
	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("generate argon2id salt: %w", err)
	}
	key := argon2.IDKey([]byte(password), salt, iterations, memory, parallelism, keyLen)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version,
		memory,
		iterations,
		parallelism,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key),
	), nil
}

func verifyArgon2(password, encoded, expectedVariant string) (bool, error) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[0] != "" {
		return false, errors.New("malformed argon2 hash")
	}
	if parts[1] != expectedVariant {
		return false, fmt.Errorf("argon2 variant mismatch: got %q", parts[1])
	}

	var version int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil || version != argon2.Version {
		return false, errors.New("unsupported argon2 version")
	}

	var memory, iterations uint32
	var parallelism uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &memory, &iterations, &parallelism); err != nil {
		return false, errors.New("malformed argon2 parameters")
	}
	if memory == 0 || memory > 1024*1024 || iterations == 0 || iterations > 100 || parallelism == 0 || parallelism > 64 {
		return false, errors.New("argon2 parameters out of bounds")
	}

	salt, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(parts[4], "="))
	if err != nil || len(salt) == 0 {
		return false, errors.New("invalid argon2 salt encoding")
	}
	expectedKey, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(parts[5], "="))
	if err != nil || len(expectedKey) == 0 {
		return false, errors.New("invalid argon2 key encoding")
	}

	var derived []byte
	if expectedVariant == "argon2id" {
		derived = argon2.IDKey([]byte(password), salt, iterations, memory, parallelism, uint32(len(expectedKey)))
	} else {
		derived = argon2.Key([]byte(password), salt, iterations, memory, parallelism, uint32(len(expectedKey)))
	}
	return subtle.ConstantTimeCompare(derived, expectedKey) == 1, nil
}

func verifySSHA512(password, b64Payload string) (bool, error) {
	decoded, err := base64.StdEncoding.DecodeString(b64Payload)
	if err != nil {
		return false, errors.New("invalid SSHA512 base64 payload")
	}
	if len(decoded) <= sha512.Size {
		return false, errors.New("invalid SSHA512 payload length")
	}
	expectedDigest := decoded[:sha512.Size]
	salt := decoded[sha512.Size:]

	h := sha512.New()
	h.Write([]byte(password))
	h.Write(salt)
	computed := h.Sum(nil)
	return subtle.ConstantTimeCompare(computed, expectedDigest) == 1, nil
}
