// Package identity holds post-quantum ML-DSA-65 identity keys, canonical key
// encoding, instance names, and the agentd:// URI forms (design 3.1, protocol 3.1, 8).
//
// Every identity key (node, workspace, group, relay, edge, agentserver) is an
// ML-DSA-65 (FIPS 204) key pair backed by Go 1.27 stdlib crypto/mldsa.
// Private keys are stored as 32-byte seeds (mldsa.PrivateKeySize).
// Public keys are 1952 bytes (mldsa.MLDSA65().PublicKeySize()), encoded as
// unpadded base64url (2603 characters).
package identity

import (
	"bufio"
	"bytes"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

const (
	keyHeader = "# agentd ML-DSA-65 key v2\n"

	// SeedSize is the ML-DSA-65 private key seed size in bytes (32).
	SeedSize = mldsa.PrivateKeySize
	// PublicKeySize is the raw ML-DSA-65 public key size in bytes (1952).
	PublicKeySize = 1952
	// SignatureSize is the raw ML-DSA-65 signature size in bytes (3309).
	SignatureSize = 3309
	// EncodedPublicKeyLen is base64.RawURLEncoding.EncodedLen(PublicKeySize) (2603).
	EncodedPublicKeyLen = 2603
)

// PrivateKey is an ML-DSA-65 private key.
type PrivateKey = *mldsa.PrivateKey

// PublicKey is the raw 1952-byte ML-DSA-65 public key encoding.
type PublicKey = []byte

// GenerateKey returns a brand-new ML-DSA-65 private key.
func GenerateKey() (PrivateKey, error) {
	return mldsa.GenerateKey(mldsa.MLDSA65())
}

// NewKeyFromSeed reconstructs an ML-DSA-65 private key from its 32-byte seed.
func NewKeyFromSeed(seed []byte) (PrivateKey, error) {
	if len(seed) != SeedSize {
		return nil, fmt.Errorf("ML-DSA-65 seed must be %d bytes, got %d", SeedSize, len(seed))
	}
	return mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
}

// ParsePublicKey validates a raw 1952-byte ML-DSA-65 public key.
func ParsePublicKey(pub []byte) (*mldsa.PublicKey, error) {
	if len(pub) != PublicKeySize {
		return nil, fmt.Errorf("ML-DSA-65 public key must be %d bytes, got %d", PublicKeySize, len(pub))
	}
	return mldsa.NewPublicKey(mldsa.MLDSA65(), pub)
}

// LoadKey reads a key file. Accepted contents: the canonical format
// ("private-key: <base64url 32-byte seed>"), or a bare 32-byte seed in
// base64url or standard base64 (as mounted from a Kubernetes Secret).
func LoadKey(path string) (PrivateKey, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if runtime.GOOS != "windows" && st.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("key file %s has permissions %v; it must not be readable by group or others (chmod 600)", path, st.Mode().Perm())
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParseKey(data)
}

// ParseKey parses key file contents (see LoadKey).
func ParseKey(data []byte) (PrivateKey, error) {
	var seedText string
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if v, ok := strings.CutPrefix(line, "private-key:"); ok {
			seedText = strings.TrimSpace(v)
			break
		}
		if seedText == "" {
			seedText = line
		}
	}
	if seedText == "" {
		return nil, errors.New("key file has no private-key")
	}
	seed, err := decodeAny(seedText)
	if err != nil {
		return nil, fmt.Errorf("key file: %w", err)
	}
	if len(seed) != SeedSize {
		return nil, fmt.Errorf("key file: seed must be %d bytes, got %d", SeedSize, len(seed))
	}
	return NewKeyFromSeed(seed)
}

// SaveKey writes priv in the canonical format with mode 0600, creating the
// directory (0700) if needed.
func SaveKey(path string, priv PrivateKey) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	content := keyHeader + "private-key: " + base64.RawURLEncoding.EncodeToString(priv.Bytes()) + "\n"
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(content), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// LoadOrCreateKey loads path, or generates and saves a new key if the file does
// not exist. created reports whether a new key was generated.
func LoadOrCreateKey(path string) (priv PrivateKey, created bool, err error) {
	priv, err = LoadKey(path)
	if err == nil {
		return priv, false, nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return nil, false, err
	}
	priv, err = GenerateKey()
	if err != nil {
		return nil, false, err
	}
	if err := SaveKey(path, priv); err != nil {
		return nil, false, err
	}
	return priv, true, nil
}

// Public returns the raw 1952-byte ML-DSA-65 public key of priv.
func Public(priv PrivateKey) PublicKey {
	return priv.PublicKey().Bytes()
}

// Fingerprint returns a short human-readable SHA-256 prefix for logs.
func Fingerprint(pub []byte) string {
	sum := sha256.Sum256(pub)
	return base64.RawURLEncoding.EncodeToString(sum[:12])
}

// EncodeKey renders a public key as base64url without padding.
func EncodeKey(pub []byte) string { return base64.RawURLEncoding.EncodeToString(pub) }

// DecodeKey parses a base64url-encoded ML-DSA-65 public key (2603 characters),
// optionally prefixed with "agentd://".
func DecodeKey(s string) ([]byte, error) {
	s = strings.TrimPrefix(strings.TrimSpace(s), "agentd://")
	if len(s) != EncodedPublicKeyLen {
		return nil, fmt.Errorf("ML-DSA-65 public key must be %d base64url characters, got %d", EncodedPublicKeyLen, len(s))
	}
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("invalid public key: %w", err)
	}
	if _, err := ParsePublicKey(b); err != nil {
		return nil, err
	}
	return b, nil
}

// MustDecodeKey is DecodeKey for tests and constants.
func MustDecodeKey(s string) []byte {
	b, err := DecodeKey(s)
	if err != nil {
		panic(err)
	}
	return b
}

func decodeAny(s string) ([]byte, error) {
	for _, enc := range []*base64.Encoding{base64.RawURLEncoding, base64.URLEncoding, base64.StdEncoding, base64.RawStdEncoding} {
		if b, err := enc.DecodeString(s); err == nil {
			return b, nil
		}
	}
	return nil, errors.New("not valid base64")
}

// ValidLabel reports whether s is a lowercase RFC 1123 label (instance,
// service, group and workspace names).
func ValidLabel(s string) bool {
	if len(s) == 0 || len(s) > 63 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		alnum := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
		if !alnum && !(c == '-' && i > 0 && i < len(s)-1) {
			return false
		}
	}
	return true
}

// SanitizeLabel turns an arbitrary hostname into a valid label: lowercase,
// non-alphanumerics replaced by '-', trimmed and truncated to 63 characters.
func SanitizeLabel(s string) string {
	s = strings.ToLower(s)
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), "-")
	for strings.Contains(out, "--") {
		out = strings.ReplaceAll(out, "--", "-")
	}
	if len(out) > 63 {
		out = strings.Trim(out[:63], "-")
	}
	if out == "" {
		out = "node"
	}
	return out
}
