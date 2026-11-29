package app

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/KimoonTheCreator/exportyaks-core/internal/config"
	"github.com/KimoonTheCreator/exportyaks-core/internal/domain"
	"github.com/KimoonTheCreator/exportyaks-core/internal/store"
)

func newServer(t *testing.T) http.Handler {
	t.Helper()
	ctx := context.Background()
	db, err := store.Open(filepath.Join(t.TempDir(), "app.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := store.Migrate(ctx, db.Write); err != nil {
		t.Fatal(err)
	}
	if err := domain.Seed(ctx, db); err != nil {
		t.Fatal(err)
	}
	secret := bytes.Repeat([]byte{7}, 32)
	cfg := config.Config{
		ServiceID:        "tourism-core",
		PublicBaseURL:    "https://exportyaks-test.example",
		KeyEncSecret:     secret,
		PairwiseSecret:   secret,
		ExchangeAllow:    map[string]map[string]bool{"education-core": {"quiz:attempt": true}},
		AccessTTL:        15 * time.Minute,
		RefreshTTL:       720 * time.Hour,
		RatePublicPerMin: 1000,
		RateKeyPerMin:    1000,
		RateUserPerMin:   1000,
		RateRegPerHour:   100,
		TrustedProxies:   []string{"127.0.0.0/8"},
	}
	h, err := New(ctx, cfg, db)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

type client struct {
	t *testing.T
	h http.Handler
}

// do mengirim permintaan. headers berisi pasangan nama dan nilai.
func (c client) do(method, path, token, body string, headers ...string) (*httptest.ResponseRecorder, map[string]any) {
	c.t.Helper()
	req := httptest.NewRequestWithContext(c.t.Context(), method, path, strings.NewReader(body))
	req.RemoteAddr = "203.0.113.5:1234"
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	rec := httptest.NewRecorder()
	c.h.ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec, out
}

func expectStatus(t *testing.T, rec *httptest.ResponseRecorder, want int) {
	t.Helper()
	if rec.Code != want {
		body, _ := io.ReadAll(rec.Body)
		t.Fatalf("status = %d, mau %d, body %s", rec.Code, want, body)
	}
}

func register(t *testing.T, c client, email string) (access, refresh string) {
	t.Helper()
	rec, out := c.do("POST", "/api/v1/auth/register", "",
		fmt.Sprintf(`{"email":%q,"password":"kata-sandi-aman-1","display_name":"Rani"}`, email))
	expectStatus(t, rec, http.StatusCreated)
	return out["access_token"].(string), out["refresh_token"].(string)
}

func TestHealthAndJWKS(t *testing.T) {
	c := client{t, newServer(t)}
	rec, out := c.do("GET", "/api/v1/health", "", "")
	expectStatus(t, rec, http.StatusOK)
	if out["status"] != "ok" {
		t.Fatalf("health = %v", out)
	}
	rec, out = c.do("GET", "/.well-known/jwks.json", "", "")
	expectStatus(t, rec, http.StatusOK)
	if keys, ok := out["keys"].([]any); !ok || len(keys) != 1 {
		t.Fatalf("jwks = %v", out)
	}
}

func TestAuthFlow(t *testing.T) {
	c := client{t, newServer(t)}
	access, refresh := register(t, c, "rani@example.test")

	rec, _ := c.do("POST", "/api/v1/auth/register", "",
		`{"email":"rani@example.test","password":"kata-sandi-aman-1","display_name":"Lagi"}`)
	expectStatus(t, rec, http.StatusConflict)

	rec, _ = c.do("POST", "/api/v1/auth/login", "", `{"email":"rani@example.test","password":"salah-sekali"}`)
	expectStatus(t, rec, http.StatusUnauthorized)

	rec, out := c.do("GET", "/api/v1/me", access, "")
	expectStatus(t, rec, http.StatusOK)
	if out["email"] != "rani@example.test" || out["display_name"] != "Rani" {
		t.Fatalf("profil tidak sesuai: %v", out)
	}
	rec, _ = c.do("GET", "/api/v1/me", "", "")
	expectStatus(t, rec, http.StatusUnauthorized)
	rec, _ = c.do("GET", "/api/v1/me", "token.palsu.sama", "")
	expectStatus(t, rec, http.StatusUnauthorized)

	// Rotasi refresh token. Pemakaian ulang token lama mencabut seluruh keluarga.
	rec, out = c.do("POST", "/api/v1/auth/refresh", "", fmt.Sprintf(`{"refresh_token":%q}`, refresh))
	expectStatus(t, rec, http.StatusOK)
	newRefresh := out["refresh_token"].(string)
	rec, _ = c.do("POST", "/api/v1/auth/refresh", "", fmt.Sprintf(`{"refresh_token":%q}`, refresh))
	expectStatus(t, rec, http.StatusUnauthorized)
	rec, _ = c.do("POST", "/api/v1/auth/refresh", "", fmt.Sprintf(`{"refresh_token":%q}`, newRefresh))
	expectStatus(t, rec, http.StatusUnauthorized)

	rec, out = c.do("POST", "/api/v1/auth/login", "", `{"email":"rani@example.test","password":"kata-sandi-aman-1"}`)
	expectStatus(t, rec, http.StatusOK)
	if out["access_token"] == nil {
		t.Fatalf("login tanpa access token: %v", out)
	}
}

func TestTokenExchange(t *testing.T) {
	c := client{t, newServer(t)}
	access, _ := register(t, c, "tukar@example.test")
	rec, out := c.do("POST", "/api/v1/auth/token/exchange", access, `{"aud":"education-core","scope":"quiz:attempt"}`)
	expectStatus(t, rec, http.StatusOK)
	if out["access_token"] == nil {
		t.Fatalf("exchange = %v", out)
	}
	rec, _ = c.do("POST", "/api/v1/auth/token/exchange", access, `{"aud":"health-core","scope":"quiz:attempt"}`)
	expectStatus(t, rec, http.StatusForbidden)
}

func TestAPIKeyAndCatalog(t *testing.T) {
	c := client{t, newServer(t)}
	rec, out := c.do("POST", "/api/v1/clients", "", `{"name":"Kriwils","contact":"kontak@example.test"}`)
	expectStatus(t, rec, http.StatusCreated)
	key := out["key"].(string)

	rec, _ = c.do("GET", "/api/v1/destinations", "", "", "X-API-Key", "ak_salahsalah_xxxxxxxx")
	expectStatus(t, rec, http.StatusUnauthorized)
	rec, _ = c.do("GET", "/api/v1/destinations", "", "", "X-API-Key", key)
	expectStatus(t, rec, http.StatusOK)

	// Daftar terurut jarak dari Borobudur dengan radius terbatas.
	rec, out = c.do("GET", "/api/v1/destinations?lat=-7.6079&lon=110.2038&radius_km=30&page_size=5", "", "")
	expectStatus(t, rec, http.StatusOK)
	items := out["items"].([]any)
	if len(items) == 0 {
		t.Fatalf("daftar kosong: %v", out)
	}
	first := items[0].(map[string]any)
	if first["id"] != "dst_borobudur" || first["distance_km"].(float64) != 0 {
		t.Fatalf("urutan jarak salah: %v", first)
	}

	cases := map[string]int{
		"/api/v1/destinations?lat=-7.6&radius_km=10":       http.StatusBadRequest,
		"/api/v1/destinations?sort=distance":               http.StatusBadRequest,
		"/api/v1/destinations?category=tidak-ada":          http.StatusUnprocessableEntity,
		"/api/v1/destinations?page_size=51":                http.StatusBadRequest,
		"/api/v1/destinations/dst_tidak_ada":               http.StatusNotFound,
		"/api/v1/destinations/dst_borobudur/stories":       http.StatusOK,
		"/api/v1/categories":                               http.StatusOK,
		"/api/v1/destinations?q=50%25_tidak-mungkin-cocok": http.StatusOK,
	}
	for path, want := range cases {
		rec, _ := c.do("GET", path, "", "", "X-API-Key", key)
		if rec.Code != want {
			t.Errorf("%s: status %d, mau %d", path, rec.Code, want)
		}
	}

	rec, _ = c.do("GET", "/api/v1/destinations/dst_borobudur", "", "")
	etag := rec.Header().Get("ETag")
	if etag == "" {
		t.Fatal("ETag kosong")
	}
	rec, _ = c.do("GET", "/api/v1/destinations/dst_borobudur", "", "", "If-None-Match", etag)
	expectStatus(t, rec, http.StatusNotModified)
}

func TestReviewsAndAccountDeletion(t *testing.T) {
	c := client{t, newServer(t)}
	access, _ := register(t, c, "ulas@example.test")

	rec, _ := c.do("GET", "/api/v1/destinations/dst_borobudur/reviews", "", "")
	expectStatus(t, rec, http.StatusUnauthorized)

	rec, out := c.do("POST", "/api/v1/destinations/dst_borobudur/reviews", access, `{"rating":4,"body":"Indah"}`)
	expectStatus(t, rec, http.StatusCreated)
	if out["author_name"] != "Rani" || out["mine"] != true {
		t.Fatalf("ulasan = %v", out)
	}
	rec, _ = c.do("POST", "/api/v1/destinations/dst_borobudur/reviews", access, `{"rating":5}`)
	expectStatus(t, rec, http.StatusOK)

	rec, _ = c.do("POST", "/api/v1/destinations/dst_borobudur/reviews", access, `{"rating":0}`)
	expectStatus(t, rec, http.StatusBadRequest)
	rec, _ = c.do("POST", "/api/v1/destinations/dst_borobudur/reviews", access,
		fmt.Sprintf(`{"rating":3,"body":%q}`, strings.Repeat("a", 1001)))
	expectStatus(t, rec, http.StatusBadRequest)

	rec, out = c.do("GET", "/api/v1/destinations/dst_borobudur/reviews", access, "")
	expectStatus(t, rec, http.StatusOK)
	summary := out["summary"].(map[string]any)
	if summary["count"].(float64) != 1 || summary["avg"].(float64) != 5 {
		t.Fatalf("ringkasan = %v", summary)
	}

	rec, out = c.do("GET", "/api/v1/me/reviews", access, "")
	expectStatus(t, rec, http.StatusOK)
	if len(out["items"].([]any)) != 1 {
		t.Fatalf("ulasanku = %v", out)
	}

	rec, _ = c.do("DELETE", "/api/v1/me", access, "")
	expectStatus(t, rec, http.StatusNoContent)
	rec, _ = c.do("GET", "/api/v1/me", access, "")
	expectStatus(t, rec, http.StatusUnauthorized)

	// Ulasan pengguna yang sudah dihapus tidak boleh tersisa.
	access2, _ := register(t, c, "lain@example.test")
	rec, out = c.do("GET", "/api/v1/destinations/dst_borobudur/reviews", access2, "")
	expectStatus(t, rec, http.StatusOK)
	if out["total"].(float64) != 0 {
		t.Fatalf("ulasan tersisa setelah hapus akun: %v", out)
	}
}
