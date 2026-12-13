package auth

import (
	"crypto/rand"
	"crypto/sha512"
	"crypto/subtle"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

const (
	sha512CryptAlphabet      = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	sha512CryptDefaultRounds = 5000
	sha512CryptMinRounds     = 1000
	sha512CryptMaxRounds     = 999999999
	sha512CryptMaxSaltLen    = 16
)

// Transposition indices defined by Ulrich Drepper's SHA-512-crypt specification.
var sha512CryptOrder = [21][3]int{
	{0, 21, 42}, {22, 43, 1}, {44, 2, 23}, {3, 24, 45}, {25, 46, 4},
	{47, 5, 26}, {6, 27, 48}, {28, 49, 7}, {50, 8, 29}, {9, 30, 51},
	{31, 52, 10}, {53, 11, 32}, {12, 33, 54}, {34, 55, 13}, {56, 14, 35},
	{15, 36, 57}, {37, 58, 16}, {59, 17, 38}, {18, 39, 60}, {40, 61, 19},
	{62, 20, 41},
}

func b64From24Bit(b2, b1, b0 byte, n int, out *strings.Builder) {
	w := (uint32(b2) << 16) | (uint32(b1) << 8) | uint32(b0)
	for range n {
		out.WriteByte(sha512CryptAlphabet[w&0x3f])
		w >>= 6
	}
}

func generateSHA512CryptSalt(length int) ([]byte, error) {
	if length <= 0 || length > sha512CryptMaxSaltLen {
		length = sha512CryptMaxSaltLen
	}
	raw := make([]byte, length)
	if _, err := rand.Read(raw); err != nil {
		return nil, fmt.Errorf("generate salt: %w", err)
	}
	salt := make([]byte, length)
	for i, b := range raw {
		salt[i] = sha512CryptAlphabet[int(b)%len(sha512CryptAlphabet)]
	}
	return salt, nil
}

// sha512CryptDigest implements Ulrich Drepper's SHA-512-crypt algorithm (glibc crypt "$6$").
func sha512CryptDigest(password, salt []byte, rounds int, explicitRounds bool) string {
	if len(salt) > sha512CryptMaxSaltLen {
		salt = salt[:sha512CryptMaxSaltLen]
	}
	if rounds < sha512CryptMinRounds {
		rounds = sha512CryptMinRounds
	} else if rounds > sha512CryptMaxRounds {
		rounds = sha512CryptMaxRounds
	}

	// Steps 1-3: Digest A starts with password and salt.
	ctxA := sha512.New()
	ctxA.Write(password)
	ctxA.Write(salt)

	// Steps 4-8: Alternate digest B = SHA512(password || salt || password).
	ctxB := sha512.New()
	ctxB.Write(password)
	ctxB.Write(salt)
	ctxB.Write(password)
	digestB := ctxB.Sum(nil)

	// Steps 9-10: Add bytes from digest B for the length of password.
	plen := len(password)
	n := plen
	for n > sha512.Size {
		ctxA.Write(digestB)
		n -= sha512.Size
	}
	ctxA.Write(digestB[:n])

	// Step 11: Bitwise fold of password length.
	for n = plen; n > 0; n >>= 1 {
		if n&1 != 0 {
			ctxA.Write(digestB)
		} else {
			ctxA.Write(password)
		}
	}

	// Step 12: Finish digest A.
	digestA := ctxA.Sum(nil)

	// Steps 13-15: Digest DP = SHA512(password repeated len(password) times).
	ctxDP := sha512.New()
	for range plen {
		ctxDP.Write(password)
	}
	digestDP := ctxDP.Sum(nil)

	// Step 16: Produce byte sequence P of length len(password).
	pBytes := make([]byte, 0, plen)
	n = plen
	for n > sha512.Size {
		pBytes = append(pBytes, digestDP...)
		n -= sha512.Size
	}
	pBytes = append(pBytes, digestDP[:n]...)

	// Steps 17-19: Digest DS = SHA512(salt repeated 16 + digestA[0] times).
	ctxDS := sha512.New()
	for range 16 + int(digestA[0]) {
		ctxDS.Write(salt)
	}
	digestDS := ctxDS.Sum(nil)

	// Step 20: Produce byte sequence S of length len(salt).
	slen := len(salt)
	sBytes := make([]byte, 0, slen)
	n = slen
	for n > sha512.Size {
		sBytes = append(sBytes, digestDS...)
		n -= sha512.Size
	}
	sBytes = append(sBytes, digestDS[:n]...)

	// Step 21: Iterated rounds loop.
	digestC := digestA
	ctxC := sha512.New()
	var bufC [sha512.Size]byte
	for i := range rounds {
		ctxC.Reset()
		if i&1 != 0 {
			ctxC.Write(pBytes)
		} else {
			ctxC.Write(digestC)
		}
		if i%3 != 0 {
			ctxC.Write(sBytes)
		}
		if i%7 != 0 {
			ctxC.Write(pBytes)
		}
		if i&1 != 0 {
			ctxC.Write(digestC)
		} else {
			ctxC.Write(pBytes)
		}
		digestC = ctxC.Sum(bufC[:0])
	}

	// Step 22: Transposition and crypt-base64 encoding.
	var out strings.Builder
	out.Grow(128)
	out.WriteString("$6$")
	if explicitRounds {
		out.WriteString("rounds=")
		out.WriteString(strconv.Itoa(rounds))
		out.WriteByte('$')
	}
	out.Write(salt)
	out.WriteByte('$')
	for _, t := range sha512CryptOrder {
		b64From24Bit(digestC[t[0]], digestC[t[1]], digestC[t[2]], 4, &out)
	}
	b64From24Bit(0, 0, digestC[63], 2, &out)
	return out.String()
}

// hashSHA512Crypt creates a new "$6$..." hash using a 16-char cryptographic salt.
func hashSHA512Crypt(password string, rounds int) (string, error) {
	if rounds <= 0 {
		rounds = sha512CryptDefaultRounds
	}
	salt, err := generateSHA512CryptSalt(sha512CryptMaxSaltLen)
	if err != nil {
		return "", err
	}
	explicitRounds := rounds != sha512CryptDefaultRounds
	return sha512CryptDigest([]byte(password), salt, rounds, explicitRounds), nil
}

// verifySHA512Crypt checks a plaintext password against a "$6$..." crypt string.
func verifySHA512Crypt(password, encoded string) (bool, error) {
	if !strings.HasPrefix(encoded, "$6$") {
		return false, errors.New("not a SHA512-CRYPT hash")
	}
	rest := strings.TrimPrefix(encoded, "$6$")

	rounds := sha512CryptDefaultRounds
	explicitRounds := false
	if strings.HasPrefix(rest, "rounds=") {
		sep := strings.IndexByte(rest, '$')
		if sep < 0 {
			return false, errors.New("malformed SHA512-CRYPT rounds segment")
		}
		roundsStr := strings.TrimPrefix(rest[:sep], "rounds=")
		parsed, err := strconv.Atoi(roundsStr)
		if err != nil || parsed < sha512CryptMinRounds || parsed > sha512CryptMaxRounds {
			return false, errors.New("invalid SHA512-CRYPT rounds value")
		}
		rounds = parsed
		explicitRounds = true
		rest = rest[sep+1:]
	}

	sep := strings.IndexByte(rest, '$')
	if sep <= 0 || sep >= len(rest)-1 {
		return false, errors.New("malformed SHA512-CRYPT salt/hash")
	}
	salt := rest[:sep]
	if len(salt) > sha512CryptMaxSaltLen {
		return false, errors.New("SHA512-CRYPT salt exceeds maximum length")
	}

	computed := sha512CryptDigest([]byte(password), []byte(salt), rounds, explicitRounds)
	match := subtle.ConstantTimeCompare([]byte(computed), []byte(encoded)) == 1
	return match, nil
}
