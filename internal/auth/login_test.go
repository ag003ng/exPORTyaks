package auth

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/KimoonTheCreator/exportyaks-core/internal/config"
	"github.com/KimoonTheCreator/exportyaks-core/internal/store"
)

const sandiUji = "kata-sandi-uji-123"

// newTestService menyiapkan Service dengan basis data sementara dan rute auth.
func newTestService(t *testing.T, ubah func(*config.Config)) (*Service, *http.ServeMux) {
	t.Helper()
	ctx := context.Background()
	db, err := store.Open(filepath.Join(t.TempDir(), "auth.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := store.Migrate(ctx, db.Write); err != nil {
		t.Fatal(err)
	}
	rahasia := bytes.Repeat([]byte{7}, 32)
	cfg := config.Config{
		ServiceID:      "tourism-core",
		PublicBaseURL:  "https://uji.example",
		KeyEncSecret:   rahasia,
		PairwiseSecret: rahasia,
		AccessTTL:      15 * time.Minute,
		RefreshTTL:     720 * time.Hour,
		RateRegPerHour: 1000,
	}
	if ubah != nil {
		ubah(&cfg)
	}
	s, err := NewService(ctx, cfg, db)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	s.Routes(mux)
	return s, mux
}

func kirimLogin(mux *http.ServeMux, alamat, email, sandi string) *httptest.ResponseRecorder {
	body := fmt.Sprintf(`{"email":%q,"password":%q}`, email, sandi)
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/api/v1/auth/login", strings.NewReader(body))
	req.RemoteAddr = alamat + ":4000"
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec
}

func kirimRegister(mux *http.ServeMux, alamat, email string) *httptest.ResponseRecorder {
	body := fmt.Sprintf(`{"email":%q,"password":%q,"display_name":"Uji"}`, email, sandiUji)
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/api/v1/auth/register", strings.NewReader(body))
	req.RemoteAddr = alamat + ":4000"
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec
}

func TestLoginDibatasiPerKunciKlien(t *testing.T) {
	_, mux := newTestService(t, nil)
	var terakhir *httptest.ResponseRecorder
	for i := 0; i < 30; i++ {
		terakhir = kirimLogin(mux, "198.51.100.1", fmt.Sprintf("orang%d@uji.test", i), sandiUji)
	}
	if terakhir.Code != http.StatusTooManyRequests {
		t.Fatalf("satu kunci klien: status %d, ingin 429", terakhir.Code)
	}
	if rec := kirimLogin(mux, "198.51.100.2", "lain@uji.test", sandiUji); rec.Code != http.StatusUnauthorized {
		t.Fatalf("kunci klien lain: status %d, ingin 401 (tidak terblokir)", rec.Code)
	}
}

// Jatah kegagalan berlaku per pasangan (akun, kunci klien). Batas per kunci klien
// dinaikkan agar uji ini hanya mengukur jatah pasangan.
func TestLoginDibatasiPerPasangan(t *testing.T) {
	s, mux := newTestService(t, func(c *config.Config) { c.RateLoginPerMin = 1000 })
	if _, err := s.Register(context.Background(), "korban@uji.test", sandiUji, "Korban"); err != nil {
		t.Fatal(err)
	}
	var terakhir *httptest.ResponseRecorder
	for i := 0; i < 10; i++ {
		terakhir = kirimLogin(mux, "198.51.100.1", "korban@uji.test", "sandi-salah-000")
	}
	if terakhir.Code != http.StatusTooManyRequests {
		t.Fatalf("satu pasangan: status %d, ingin 429", terakhir.Code)
	}
	if got := terakhir.Header().Get("Retry-After"); got != "60" {
		t.Fatalf("Retry-After %q, ingin 60", got)
	}
}

// Kegagalan satu kunci klien tidak boleh memblok kunci klien lain ke akun yang sama.
func TestLoginTidakMemblokAkunKorbanOlehOrangLain(t *testing.T) {
	s, mux := newTestService(t, func(c *config.Config) { c.RateLoginPerMin = 1000 })
	if _, err := s.Register(context.Background(), "korban@uji.test", sandiUji, "Korban"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		kirimLogin(mux, "198.51.100.1", "korban@uji.test", "sandi-salah-000")
	}
	if rec := kirimLogin(mux, "198.51.100.1", "korban@uji.test", sandiUji); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("prasyarat: jatah pasangan penyerang harus habis, status %d", rec.Code)
	}
	if rec := kirimLogin(mux, "203.0.113.9", "korban@uji.test", sandiUji); rec.Code != http.StatusOK {
		t.Fatalf("pemilik akun dari kunci klien lain: status %d, ingin 200", rec.Code)
	}
}

// Setelah jatah pasangan habis, kata sandi yang benar pun ditolak tanpa argon2.
// Semua slot hash dipenuhi: jika argon2 tetap dipanggil, jawabannya 503 setelah menunggu.
func TestLoginDitolakSebelumArgon2BilaJatahPasanganHabis(t *testing.T) {
	s, mux := newTestService(t, func(c *config.Config) { c.RateLoginPerMin = 1000 })
	if _, err := s.Register(context.Background(), "korban@uji.test", sandiUji, "Korban"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		kirimLogin(mux, "198.51.100.1", "korban@uji.test", "sandi-salah-000")
	}
	for i := 0; i < cap(s.hashSem); i++ {
		s.hashSem <- struct{}{}
	}
	rec := kirimLogin(mux, "198.51.100.1", "korban@uji.test", sandiUji)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("kata sandi benar saat jatah habis: status %d, ingin 429 tanpa argon2", rec.Code)
	}
	if got := rec.Header().Get("Retry-After"); got != "60" {
		t.Fatalf("Retry-After %q, ingin 60", got)
	}
}

func TestLoginLangitLangitGlobal(t *testing.T) {
	s, mux := newTestService(t, func(c *config.Config) { c.RateLoginGlobalPerMin = 1 })
	ctx := context.Background()
	for i := 1; i <= 6; i++ {
		email := fmt.Sprintf("pengguna%d@uji.test", i)
		if _, err := s.Register(ctx, email, sandiUji, "Pengguna"); err != nil {
			t.Fatal(err)
		}
	}
	var terakhir *httptest.ResponseRecorder
	for i := 1; i <= 6; i++ {
		terakhir = kirimLogin(mux, fmt.Sprintf("198.51.100.%d", i), fmt.Sprintf("pengguna%d@uji.test", i), sandiUji)
	}
	if terakhir.Code != http.StatusTooManyRequests {
		t.Fatalf("langit-langit global: status %d, ingin 429", terakhir.Code)
	}
	if got := terakhir.Header().Get("Retry-After"); got != "5" {
		t.Fatalf("Retry-After %q, ingin 5", got)
	}
}

// Email tidak dikenal tidak boleh memakai slot argon2. Semua slot dibuat penuh,
// jika jalur argon2 tetap dipakai, jawabannya 503 setelah menunggu, bukan 401.
func TestLoginEmailTidakDikenalTidakMenjalankanArgon2(t *testing.T) {
	s, mux := newTestService(t, nil)
	for i := 0; i < cap(s.hashSem); i++ {
		s.hashSem <- struct{}{}
	}
	rec := kirimLogin(mux, "198.51.100.1", "tidak-ada@uji.test", sandiUji)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status %d, ingin 401 tanpa memakai slot argon2", rec.Code)
	}
}

// Register menjawab 409 untuk email yang sudah ada (Service.Register memetakan
// UNIQUE ke httpx.Conflict). Hasil ini dicek sebelum mengubah pola login.
func TestRegisterEmailGandaDijawab409(t *testing.T) {
	_, mux := newTestService(t, nil)
	if rec := kirimRegister(mux, "198.51.100.1", "ganda@uji.test"); rec.Code != http.StatusCreated {
		t.Fatalf("registrasi pertama: status %d, ingin 201", rec.Code)
	}
	if rec := kirimRegister(mux, "198.51.100.2", "ganda@uji.test"); rec.Code != http.StatusConflict {
		t.Fatalf("email ganda: status %d, ingin 409", rec.Code)
	}
}

func TestRegisterDibatasiGlobal(t *testing.T) {
	_, mux := newTestService(t, func(c *config.Config) { c.RateRegGlobalPerHour = 1 })
	var terakhir *httptest.ResponseRecorder
	for i := 1; i <= 6; i++ {
		terakhir = kirimRegister(mux, fmt.Sprintf("198.51.100.%d", i), fmt.Sprintf("baru%d@uji.test", i))
	}
	if terakhir.Code != http.StatusTooManyRequests {
		t.Fatalf("langit-langit registrasi: status %d, ingin 429", terakhir.Code)
	}
	if got := terakhir.Header().Get("Retry-After"); got != "5" {
		t.Fatalf("Retry-After %q, ingin 5", got)
	}
}
