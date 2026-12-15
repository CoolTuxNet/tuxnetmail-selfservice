package backup

import (
	"bytes"
	"compress/gzip"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/argon2"

	"tuxnet-mail/internal/db"
)

const (
	// FileExtension is the filename extension for encrypted TuxNet-Mail backups.
	FileExtension = ".tmbak"
	// MinPassphraseLength is the minimum rune length for a new backup encryption passphrase.
	MinPassphraseLength = 8
	// MaxPassphraseBytes caps passphrase size to avoid excessive memory/CPU use.
	MaxPassphraseBytes = 1024
	// MaxUploadBytes caps uploaded backup archive size (in-memory, read-only FS safe).
	MaxUploadBytes = 16 << 20 // 16 MiB
	// MaxDecompressedBytes guards against decompression bombs when inflating a backup.
	MaxDecompressedBytes = 64 << 20 // 64 MiB

	envelopeVersion uint8  = 1
	kdfArgon2id     uint8  = 1
	headerSize             = 47 // 8 magic + 1 ver + 1 kdf + 4 time + 4 mem + 1 threads + 16 salt + 12 nonce
	saltSize               = 16
	nonceSize              = 12
	aesKeySize             = 32
	gcmTagSize             = 16
	minKDFTime      uint32 = 1
	maxKDFTime      uint32 = 10
	minKDFMemoryKiB uint32 = 1024       // 1 MiB
	maxKDFMemoryKiB uint32 = 256 * 1024 // 256 MiB
	minKDFThreads   uint8  = 1
	maxKDFThreads   uint8  = 8

	defaultKDFTime      uint32 = 3
	defaultKDFMemoryKiB uint32 = 64 * 1024 // 64 MiB
	defaultKDFThreads   uint8  = 1
)

var magicHeader = [8]byte{'T', 'U', 'X', 'M', 'A', 'I', 'L', 'B'}

var (
	// ErrEmptyPassphrase indicates that no encryption/decryption passphrase was provided.
	ErrEmptyPassphrase = errors.New("passphrase is required")
	// ErrInvalidFormat indicates the input does not carry a valid TuxNet-Mail backup header.
	ErrInvalidFormat = errors.New("invalid or unsupported backup file format")
	// ErrDecryptFailed indicates wrong passphrase or tampered ciphertext/header.
	ErrDecryptFailed = errors.New("backup decryption failed")
	// ErrInvalidPayload indicates the decrypted content could not be inflated or failed validation.
	ErrInvalidPayload = errors.New("backup payload is corrupted or invalid")
)

// KDFParams configures Argon2id key derivation parameters for backup encryption.
type KDFParams struct {
	Time      uint32
	MemoryKiB uint32
	Threads   uint8
}

// DefaultKDFParams returns the production Argon2id parameters (t=3, m=64 MiB, p=1).
func DefaultKDFParams() KDFParams {
	return KDFParams{
		Time:      defaultKDFTime,
		MemoryKiB: defaultKDFMemoryKiB,
		Threads:   defaultKDFThreads,
	}
}

// EncryptSnapshot validates, serializes, gzip-compresses, and encrypts a database
// BackupSnapshot using Argon2id + AES-256-GCM with the envelope header bound as AAD.
func EncryptSnapshot(snapshot *db.BackupSnapshot, passphrase string) ([]byte, error) {
	return EncryptSnapshotWithParams(snapshot, passphrase, DefaultKDFParams())
}

// EncryptSnapshotWithParams encrypts a BackupSnapshot with explicit Argon2id parameters.
func EncryptSnapshotWithParams(snapshot *db.BackupSnapshot, passphrase string, params KDFParams) ([]byte, error) {
	if passphrase == "" {
		return nil, ErrEmptyPassphrase
	}
	if len(passphrase) > MaxPassphraseBytes {
		return nil, fmt.Errorf("passphrase exceeds %d bytes", MaxPassphraseBytes)
	}
	if snapshot == nil {
		return nil, ErrInvalidPayload
	}
	if params.Time < minKDFTime || params.Time > maxKDFTime ||
		params.MemoryKiB < minKDFMemoryKiB || params.MemoryKiB > maxKDFMemoryKiB ||
		params.Threads < minKDFThreads || params.Threads > maxKDFThreads {
		return nil, ErrInvalidFormat
	}

	copySnap := *snapshot
	if copySnap.FormatVersion == 0 {
		copySnap.FormatVersion = db.BackupFormatVersion
	}
	if err := db.ValidateBackupSnapshot(&copySnap); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidPayload, err)
	}

	rawJSON, err := json.Marshal(&copySnap)
	if err != nil {
		return nil, fmt.Errorf("marshal backup snapshot: %w", err)
	}

	var compressed bytes.Buffer
	gz, err := gzip.NewWriterLevel(&compressed, gzip.BestCompression)
	if err != nil {
		return nil, fmt.Errorf("init gzip writer: %w", err)
	}
	if _, err := gz.Write(rawJSON); err != nil {
		_ = gz.Close()
		return nil, fmt.Errorf("compress backup snapshot: %w", err)
	}
	if err := gz.Close(); err != nil {
		return nil, fmt.Errorf("finalize gzip stream: %w", err)
	}

	var header [headerSize]byte
	copy(header[0:8], magicHeader[:])
	header[8] = envelopeVersion
	header[9] = kdfArgon2id
	binary.BigEndian.PutUint32(header[10:14], params.Time)
	binary.BigEndian.PutUint32(header[14:18], params.MemoryKiB)
	header[18] = params.Threads

	salt := header[19 : 19+saltSize]
	if _, err := rand.Read(salt); err != nil {
		return nil, fmt.Errorf("generate backup salt: %w", err)
	}
	nonce := header[35 : 35+nonceSize]
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("generate backup nonce: %w", err)
	}

	key := argon2.IDKey([]byte(passphrase), salt, params.Time, params.MemoryKiB, params.Threads, aesKeySize)
	block, err := aes.NewCipher(key)
	clear(key)
	if err != nil {
		return nil, fmt.Errorf("init AES cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("init AES-GCM: %w", err)
	}

	ciphertext := gcm.Seal(nil, nonce, compressed.Bytes(), header[:])
	out := make([]byte, headerSize+len(ciphertext))
	copy(out[:headerSize], header[:])
	copy(out[headerSize:], ciphertext)
	return out, nil
}

// DecryptSnapshot authenticates and decrypts an encrypted backup archive using
// passphrase, inflates the JSON payload, and validates the resulting BackupSnapshot.
func DecryptSnapshot(data []byte, passphrase string) (*db.BackupSnapshot, error) {
	if passphrase == "" {
		return nil, ErrEmptyPassphrase
	}
	if len(passphrase) > MaxPassphraseBytes {
		return nil, ErrDecryptFailed
	}
	if len(data) < headerSize+gcmTagSize {
		return nil, ErrInvalidFormat
	}
	if !bytes.Equal(data[0:8], magicHeader[:]) {
		return nil, ErrInvalidFormat
	}
	if data[8] != envelopeVersion || data[9] != kdfArgon2id {
		return nil, ErrInvalidFormat
	}

	kdfTime := binary.BigEndian.Uint32(data[10:14])
	kdfMemoryKiB := binary.BigEndian.Uint32(data[14:18])
	kdfThreads := data[18]
	if kdfTime < minKDFTime || kdfTime > maxKDFTime ||
		kdfMemoryKiB < minKDFMemoryKiB || kdfMemoryKiB > maxKDFMemoryKiB ||
		kdfThreads < minKDFThreads || kdfThreads > maxKDFThreads {
		return nil, ErrInvalidFormat
	}

	aad := data[:headerSize]
	salt := data[19 : 19+saltSize]
	nonce := data[35 : 35+nonceSize]
	ciphertext := data[headerSize:]

	key := argon2.IDKey([]byte(passphrase), salt, kdfTime, kdfMemoryKiB, kdfThreads, aesKeySize)
	block, err := aes.NewCipher(key)
	clear(key)
	if err != nil {
		return nil, fmt.Errorf("init AES cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("init AES-GCM: %w", err)
	}

	compressed, err := gcm.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, ErrDecryptFailed
	}

	gz, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return nil, fmt.Errorf("%w: invalid gzip stream", ErrInvalidPayload)
	}
	defer gz.Close()

	limited := io.LimitReader(gz, MaxDecompressedBytes+1)
	rawJSON, err := io.ReadAll(limited)
	if err != nil {
		return nil, fmt.Errorf("%w: failed to decompress payload", ErrInvalidPayload)
	}
	if int64(len(rawJSON)) > MaxDecompressedBytes {
		return nil, fmt.Errorf("%w: backup exceeds maximum decompressed size", ErrInvalidPayload)
	}

	var snap db.BackupSnapshot
	if err := json.Unmarshal(rawJSON, &snap); err != nil {
		return nil, fmt.Errorf("%w: invalid JSON payload", ErrInvalidPayload)
	}
	if err := db.ValidateBackupSnapshot(&snap); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidPayload, err)
	}
	return &snap, nil
}
