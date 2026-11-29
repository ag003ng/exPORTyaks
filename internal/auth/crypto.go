package auth

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/argon2"
)

const (
	argonMemoryKiB = 19456
	argonTime      = 2
	argonThreads   = 1
	argonKeyLen    = 32
	argonSaltLen   = 16

	apiKeyPrefixLen = 8
)

// pairwiseSub menghasilkan identitas pengguna yang berbeda untuk tiap audiens
// dan tidak bisa dibalik menjadi user_id.
func pairwiseSub(secret []byte, userID, aud string) string {
	m := hmac.New(sha256.New, secret)
	m.Write([]byte(userID + "|" + aud))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// hashPassword membuat hash argon2id dalam format PHC.
func hashPassword(password string) (string, error) {
	salt := make([]byte, argonSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key := argon2.IDKey([]byte(password), salt, argonTime, argonMemoryKiB, argonThreads, argonKeyLen)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, argonMemoryKiB, argonTime, argonThreads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key)), nil
}

// verifyPassword membandingkan kata sandi dengan hash PHC dalam waktu konstan.
func verifyPassword(password, phc string) bool {
	parts := strings.Split(phc, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false
	}
	var mem uint32
	var t uint32
	var p uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &mem, &t, &p); err != nil {
		return false
	}
	salt, err1 := base64.RawStdEncoding.DecodeString(parts[4])
	want, err2 := base64.RawStdEncoding.DecodeString(parts[5])
	if err1 != nil || err2 != nil || len(want) == 0 {
		return false
	}
	got := argon2.IDKey([]byte(password), salt, t, mem, p, uint32(len(want))) //nolint:gosec // panjang hash argon2 selalu kecil, tidak pernah mendekati batas uint32
	return subtle.ConstantTimeCompare(got, want) == 1
}

// newAPIKey membuat kunci berformat ak_<prefix>_<secret>. Hanya prefix dan
// hash SHA-256 yang disimpan di basis data.
func newAPIKey() (key, prefix string, err error) {
	raw := make([]byte, 24)
	if _, err := rand.Read(raw); err != nil {
		return "", "", err
	}
	enc := strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw))
	prefix = enc[:apiKeyPrefixLen]
	return "ak_" + prefix + "_" + enc[apiKeyPrefixLen:], prefix, nil
}

// parseAPIKey mengambil prefix dari kunci. Kunci yang bentuknya salah ditolak
// sebelum menyentuh basis data.
func parseAPIKey(key string) (string, bool) {
	parts := strings.Split(key, "_")
	if len(parts) != 3 || parts[0] != "ak" || len(parts[1]) != apiKeyPrefixLen || parts[2] == "" {
		return "", false
	}
	return parts[1], true
}

// newRefreshToken membuat token buram 32 byte. Yang disimpan hanya hash-nya.
func newRefreshToken() (raw, hash string, err error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", "", err
	}
	raw = base64.RawURLEncoding.EncodeToString(b)
	return raw, sha256Hex(raw), nil
}

// seal mengenkripsi data dengan AES-256-GCM. Nonce ditaruh di depan hasil.
func seal(key, plain []byte) ([]byte, error) {
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return gcm.Seal(nonce, nonce, plain, nil), nil
}

func unseal(key, data []byte) ([]byte, error) {
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	n := gcm.NonceSize()
	if len(data) < n {
		return nil, errors.New("data terenkripsi terlalu pendek")
	}
	return gcm.Open(nil, data[:n], data[n:], nil)
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func b64url(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// constantEqual membandingkan dua string dalam waktu konstan.
func constantEqual(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}
