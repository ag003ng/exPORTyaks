// Package httpx berisi format galat seragam, pembantu respons JSON, dan
// pembantu permintaan yang dipakai seluruh modul HTTP layanan.
package httpx

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"

	"github.com/KimoonTheCreator/exportyaks-core/internal/authapi"
)

// Detail menunjuk satu kolom atau bagian masukan yang bermasalah.
type Detail struct {
	Field string `json:"field,omitempty"`
	Issue string `json:"issue"`
}

// Error adalah galat yang dikirim ke klien dalam format baku.
type Error struct {
	Status  int
	Code    string
	Message string
	Details []Detail
}

func (e *Error) Error() string { return e.Code + ": " + e.Message }

// Invalid membuat galat 400 untuk permintaan yang tidak valid.
func Invalid(msg string, d ...Detail) *Error {
	return &Error{http.StatusBadRequest, "invalid_request", msg, d}
}

// Unauthorized membuat galat 401.
func Unauthorized(msg string) *Error {
	return &Error{http.StatusUnauthorized, "unauthorized", msg, nil}
}

// Forbidden membuat galat 403.
func Forbidden(msg string) *Error {
	return &Error{http.StatusForbidden, "forbidden", msg, nil}
}

// NotFound membuat galat 404.
func NotFound(msg string) *Error {
	return &Error{http.StatusNotFound, "not_found", msg, nil}
}

// Conflict membuat galat 409.
func Conflict(msg string) *Error {
	return &Error{http.StatusConflict, "conflict", msg, nil}
}

// Unprocessable membuat galat 422 untuk masukan yang valid secara format tetapi gagal diproses.
func Unprocessable(msg string, d ...Detail) *Error {
	return &Error{http.StatusUnprocessableEntity, "unprocessable", msg, d}
}

// RateLimited membuat galat 429.
func RateLimited() *Error {
	return &Error{http.StatusTooManyRequests, "rate_limited", "Terlalu banyak permintaan", nil}
}

// Unavailable membuat galat 503 saat layanan upstream tidak bisa dihubungi.
func Unavailable(msg string) *Error {
	return &Error{http.StatusServiceUnavailable, "upstream_unavailable", msg, nil}
}

type envelope struct {
	Error errorPayload `json:"error"`
}

type errorPayload struct {
	Code    string   `json:"code"`
	Message string   `json:"message"`
	Details []Detail `json:"details,omitempty"`
}

// Write menulis galat ke respons. Galat yang tidak dikenal menjadi 500 tanpa
// detail internal, sedangkan isinya dicatat di log.
func Write(w http.ResponseWriter, err error) {
	var e *Error
	if !errors.As(err, &e) {
		slog.Error("galat internal", "error", err.Error())
		e = &Error{http.StatusInternalServerError, "internal", "Terjadi kesalahan internal", nil}
	}
	// Retry-After bawaan hanya bila pemanggil belum mengisinya.
	if w.Header().Get("Retry-After") == "" {
		switch e.Code {
		case "busy":
			w.Header().Set("Retry-After", "2")
		case "rate_limited":
			w.Header().Set("Retry-After", "5")
		}
	}
	JSON(w, e.Status, envelope{errorPayload{e.Code, e.Message, e.Details}})
}

// JSON menulis respons JSON dengan header keamanan dasar.
func JSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// Decode membaca badan JSON dengan batas 1 MiB.
func Decode(w http.ResponseWriter, r *http.Request, v any) *Error {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if err := json.NewDecoder(r.Body).Decode(v); err != nil {
		return Invalid("Badan permintaan tidak valid")
	}
	return nil
}

// Page membaca page dan page_size. Bawaan 1 dan 20, maksimal 50 per halaman.
func Page(r *http.Request) (page, size int, e *Error) {
	page, size = 1, 20
	q := r.URL.Query()
	if v := q.Get("page"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			return 0, 0, Invalid("page tidak valid", Detail{"page", "harus bilangan bulat mulai 1"})
		}
		page = n
	}
	if v := q.Get("page_size"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 50 {
			return 0, 0, Invalid("page_size tidak valid", Detail{"page_size", "harus 1 sampai 50"})
		}
		size = n
	}
	return page, size, nil
}

// Cacheable mengirim respons katalog dengan ETag dari isi. Permintaan dengan
// If-None-Match yang cocok dijawab 304 tanpa badan.
func Cacheable(w http.ResponseWriter, r *http.Request, v any, maxAge int) {
	body, err := json.Marshal(v)
	if err != nil {
		Write(w, err)
		return
	}
	sum := sha256.Sum256(body)
	etag := `"` + hex.EncodeToString(sum[:16]) + `"`
	h := w.Header()
	h.Set("ETag", etag)
	h.Set("Cache-Control", fmt.Sprintf("public, max-age=%d", maxAge))
	if r.Header.Get("If-None-Match") == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	h.Set("Content-Type", "application/json; charset=utf-8")
	h.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

// RequireUser memastikan permintaan membawa token pengguna dengan scope "user".
func RequireUser(r *http.Request) (authapi.Principal, *Error) {
	p := authapi.FromContext(r.Context())
	if p.UserSub == "" || !p.HasScope("user") {
		return p, Unauthorized("Masuk diperlukan")
	}
	return p, nil
}
