package httpx

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestWriteMenambahRetryAfterUntukBusyDanRateLimited(t *testing.T) {
	cases := []struct {
		nama string
		err  error
		awal string
		want string
	}{
		{"busy diisi 2", &Error{http.StatusServiceUnavailable, "busy", "sibuk", nil}, "", "2"},
		{"rate_limited diisi 5", RateLimited(), "", "5"},
		{"not_found tanpa header", NotFound("tidak ada"), "", ""},
		{"header pemanggil tidak ditimpa", RateLimited(), "60", "60"},
	}
	for _, c := range cases {
		t.Run(c.nama, func(t *testing.T) {
			rec := httptest.NewRecorder()
			if c.awal != "" {
				rec.Header().Set("Retry-After", c.awal)
			}
			Write(rec, c.err)
			if got := rec.Header().Get("Retry-After"); got != c.want {
				t.Fatalf("Retry-After = %q, ingin %q", got, c.want)
			}
		})
	}
}

func TestLimitInFlight(t *testing.T) {
	masuk := make(chan struct{})
	tahan := make(chan struct{})
	h := LimitInFlight(1, "/api/v1/health")(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/tahan" {
			close(masuk)
			<-tahan
		}
		w.WriteHeader(http.StatusOK)
	}))
	selesai := make(chan struct{})
	go func() {
		defer close(selesai)
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/tahan", nil))
	}()
	<-masuk
	defer func() {
		close(tahan)
		<-selesai
	}()

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/lain", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("slot penuh: status %d, ingin 503", rec.Code)
	}
	if got := rec.Header().Get("Retry-After"); got != "2" {
		t.Fatalf("slot penuh: Retry-After %q, ingin 2", got)
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/api/v1/health", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("health saat slot penuh: status %d, ingin 200", rec.Code)
	}
}

func TestLimiterBurstLaluTolak(t *testing.T) {
	l := NewLimiter(20, time.Minute)
	diizinkan := 0
	for i := 0; i < 10; i++ {
		if l.Allow("kunci") {
			diizinkan++
		}
	}
	// Burst minimal 5 (20 dibagi 4 dibulatkan ke atas oleh batas minimal).
	if diizinkan != 5 {
		t.Fatalf("diizinkan %d dari 10, ingin 5", diizinkan)
	}
	if !NewLimiter(20, time.Minute).Allow("lain") {
		t.Fatal("kunci lain harus punya jatah sendiri")
	}
}

func TestLimiterExhaustedTanpaMengonsumsi(t *testing.T) {
	l := NewLimiter(20, time.Minute)
	if l.Exhausted("a") {
		t.Fatal("kunci yang belum pernah dipakai tidak boleh dianggap habis")
	}
	for i := 0; i < 5; i++ {
		if !l.Allow("a") {
			t.Fatalf("Allow ke-%d ditolak, ingin diizinkan (burst 5)", i+1)
		}
	}
	for i := 0; i < 3; i++ {
		if !l.Exhausted("a") {
			t.Fatal("setelah burst habis, Exhausted harus true")
		}
	}
	if l.Allow("a") {
		t.Fatal("Exhausted tidak boleh mengonsumsi, tetapi Allow tetap harus menolak")
	}
	if l.Exhausted("b") {
		t.Fatal("kunci lain tidak boleh ikut habis")
	}
}
