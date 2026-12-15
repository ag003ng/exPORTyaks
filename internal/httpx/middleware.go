package httpx

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"golang.org/x/time/rate"

	"github.com/ag003ng/exportyaks-core/internal/authapi"
)

// Middleware membungkus handler HTTP.
type Middleware func(http.Handler) http.Handler

// Chain memasang mw dengan urutan yang sama seperti penulisannya: mw[0] paling luar.
func Chain(h http.Handler, mws ...Middleware) http.Handler {
	for i := len(mws) - 1; i >= 0; i-- {
		h = mws[i](h)
	}
	return h
}

type reqIDKey struct{}

// reqInfo menampung metadata rute dan identitas untuk log akses.
// Hanya ID klien dan cuplikan hash sub yang disimpan, tidak ada rahasia.
type reqInfo struct {
	Route    string
	ClientID string
	SubHash  string
}

type reqInfoKey struct{}

// NoteIdentity mencatat ID klien dan hash sub ke log akses permintaan ini.
func NoteIdentity(ctx context.Context, clientID, sub string) {
	info, ok := ctx.Value(reqInfoKey{}).(*reqInfo)
	if !ok {
		return
	}
	info.ClientID = clientID
	if sub != "" {
		sum := sha256.Sum256([]byte(sub))
		info.SubHash = hex.EncodeToString(sum[:])[:8]
	}
}

// CaptureRoute membungkus ServeMux agar pola rute yang cocok terekam di log akses
// walaupun middleware di antara AccessLog dan mux membuat salinan Request lewat WithContext.
func CaptureRoute(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r)
		if info, ok := r.Context().Value(reqInfoKey{}).(*reqInfo); ok {
			info.Route = r.Pattern
		}
	})
}

func normalizeRoute(pattern string) string {
	if pattern == "" {
		return "unmatched"
	}
	if _, rest, ok := strings.Cut(pattern, " "); ok && strings.HasPrefix(rest, "/") {
		return rest
	}
	return pattern
}

func logLevel(status int) slog.Level {
	switch {
	case status >= http.StatusInternalServerError:
		return slog.LevelError
	case status >= http.StatusBadRequest:
		return slog.LevelWarn
	default:
		return slog.LevelInfo
	}
}

// Recover mengubah panik menjadi 500 agar satu permintaan tidak menjatuhkan proses.
func Recover() Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer func() {
				if rec := recover(); rec != nil {
					reqID, _ := r.Context().Value(reqIDKey{}).(string)
					if reqID == "" {
						reqID = w.Header().Get("X-Request-ID")
					}
					slog.Error("panic",
						"request_id", reqID,
						"method", r.Method,
						"path", r.URL.Path,
						"panic", fmt.Sprint(rec),
					)
					Write(w, fmt.Errorf("panik: %v", rec))
				}
			}()
			next.ServeHTTP(w, r)
		})
	}
}

// RequestID menerima X-Request-ID yang valid atau membuat yang baru.
func RequestID() Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			id := r.Header.Get("X-Request-ID")
			if _, err := uuid.Parse(id); err != nil {
				id = uuid.NewString()
			}
			w.Header().Set("X-Request-ID", id)
			ctx := context.WithValue(r.Context(), reqIDKey{}, id)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

type statusWriter struct {
	http.ResponseWriter
	status int
	bytes  int
}

func (s *statusWriter) WriteHeader(code int) {
	s.status = code
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusWriter) Write(b []byte) (int, error) {
	if s.status == 0 {
		s.status = http.StatusOK
	}
	n, err := s.ResponseWriter.Write(b)
	s.bytes += n
	return n, err
}

func (s *statusWriter) Unwrap() http.ResponseWriter { return s.ResponseWriter }

// AccessLog mencatat satu baris JSON per permintaan.
func AccessLog() Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := time.Now()
			info := &reqInfo{}
			ctx := context.WithValue(r.Context(), reqInfoKey{}, info)
			sw := &statusWriter{ResponseWriter: w}
			next.ServeHTTP(sw, r.WithContext(ctx))
			status := sw.status
			if status == 0 {
				status = http.StatusOK
			}
			route := info.Route
			if route == "" {
				route = r.Pattern
			}
			id, _ := ctx.Value(reqIDKey{}).(string)
			attrs := []any{
				"request_id", id,
				"method", r.Method,
				"route", normalizeRoute(route),
				"path", r.URL.Path,
				"status", status,
				"duration_ms", time.Since(start).Milliseconds(),
				"bytes_out", sw.bytes,
			}
			if info.ClientID != "" {
				attrs = append(attrs, "client_id", info.ClientID)
			}
			if info.SubHash != "" {
				attrs = append(attrs, "user_sub_hash", info.SubHash)
			}
			slog.Log(ctx, logLevel(status), "request", attrs...)
		})
	}
}

// ClientIP mengambil kunci klien. Kunci yang ditandatangani IL dipakai lebih dulu.
// Selain itu, header penerusan hanya dipercaya bila koneksi datang dari proxy tepercaya.
func ClientIP(r *http.Request, trusted []*net.IPNet, secret []byte) string {
	if key, ok := signedClientKey(r, secret); ok {
		return key
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	ip := net.ParseIP(host)
	if ip != nil && containsIP(trusted, ip) {
		if v := strings.TrimSpace(r.Header.Get("CF-Connecting-IP")); net.ParseIP(v) != nil {
			return v
		}
		if v := r.Header.Get("X-Forwarded-For"); v != "" {
			first := strings.TrimSpace(strings.Split(v, ",")[0])
			if net.ParseIP(first) != nil {
				return first
			}
		}
	}
	return host
}

func containsIP(nets []*net.IPNet, ip net.IP) bool {
	for _, n := range nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// LimitInFlight membatasi permintaan yang diproses bersamaan. Kelebihannya dijawab
// 503 + Retry-After (load shedding) alih-alih menumpuk di memori. Rute exempt
// (healthcheck) selalu lolos supaya Docker tidak menandai layanan sibuk sebagai mati.
func LimitInFlight(limit int, exempt string) Middleware {
	if limit <= 0 { // nilai kosong atau salah tidak boleh menolak semua permintaan
		limit = 64
	}
	sem := make(chan struct{}, limit)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == exempt {
				next.ServeHTTP(w, r)
				return
			}
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
				next.ServeHTTP(w, r)
			default:
				Write(w, &Error{http.StatusServiceUnavailable, "busy", "Server sedang sibuk, coba lagi sebentar", nil})
			}
		})
	}
}

// ParseCIDRs mengubah daftar CIDR menjadi jaringan yang siap dicocokkan.
func ParseCIDRs(list []string) ([]*net.IPNet, error) {
	out := make([]*net.IPNet, 0, len(list))
	for _, c := range list {
		_, n, err := net.ParseCIDR(c)
		if err != nil {
			return nil, fmt.Errorf("TRUSTED_PROXY_CIDRS tidak valid: %q", c)
		}
		out = append(out, n)
	}
	return out, nil
}

// RateLimit menerapkan batas per API key, per pengguna, atau per IP bagi
// permintaan tanpa kredensial. Harus dipasang setelah lapisan identifikasi.
func RateLimit(trusted []*net.IPNet, secret []byte, public, byKey, byUser *Limiter) Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p := authapi.FromContext(r.Context())
			allowed := p.ClientID == "" || byKey.Allow("k:"+p.ClientID)
			if p.UserSub != "" && !byUser.Allow("u:"+p.UserSub) {
				allowed = false
			}
			if p.ClientID == "" && p.UserSub == "" && !public.Allow("ip:"+ClientIP(r, trusted, secret)) {
				allowed = false
			}
			if !allowed {
				Write(w, RateLimited())
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// Limiter menyimpan satu pembatas laju per kunci. Entri yang lama tidak dipakai
// dibersihkan secara berkala tanpa goroutine tambahan.
type Limiter struct {
	mu    sync.Mutex
	lim   rate.Limit
	burst int
	m     map[string]*limEntry
	calls int
}

type limEntry struct {
	l    *rate.Limiter
	seen time.Time
}

// NewLimiter mengizinkan perWindow permintaan dalam satu window per kunci.
func NewLimiter(perWindow int, window time.Duration) *Limiter {
	burst := perWindow / 4
	if burst < 5 {
		burst = 5
	}
	return &Limiter{
		lim:   rate.Limit(float64(perWindow) / window.Seconds()),
		burst: burst,
		m:     map[string]*limEntry{},
	}
}

// Exhausted melaporkan apakah jatah kunci sudah habis tanpa mengonsumsinya.
func (l *Limiter) Exhausted(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	e, ok := l.m[key]
	return ok && e.l.Tokens() < 1
}

// Allow melaporkan apakah kunci masih punya jatah.
func (l *Limiter) Allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	l.calls++
	if l.calls%1024 == 0 {
		for k, e := range l.m {
			if now.Sub(e.seen) > 10*time.Minute {
				delete(l.m, k)
			}
		}
	}
	e, ok := l.m[key]
	if !ok {
		e = &limEntry{l: rate.NewLimiter(l.lim, l.burst)}
		l.m[key] = e
	}
	e.seen = now
	return e.l.Allow()
}
