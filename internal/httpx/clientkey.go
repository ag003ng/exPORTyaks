package httpx

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
)

// SignClientKey menandatangani kunci klien dengan HMAC-SHA256 lalu mengodekannya
// dalam base64url tanpa padding. IL memakai fungsi yang sama dengan rahasia yang sama.
func SignClientKey(secret []byte, key string) string {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(key))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// signedClientKey mengembalikan kunci klien dari X-Client-Key bila tanda tangan
// X-Client-Key-Sig cocok. Tanpa rahasia, fitur ini mati.
// shortcut: tanpa timestamp, pemutaran ulang hanya mengulang kunci klien yang sama dan lewat TLS, naikkan bila perlu
func signedClientKey(r *http.Request, secret []byte) (string, bool) {
	if len(secret) == 0 {
		return "", false
	}
	key := r.Header.Get("X-Client-Key")
	sig := r.Header.Get("X-Client-Key-Sig")
	if key == "" || sig == "" {
		return "", false
	}
	if !hmac.Equal([]byte(SignClientKey(secret, key)), []byte(sig)) {
		return "", false
	}
	return key, true
}
