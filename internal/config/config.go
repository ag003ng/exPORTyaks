// Package config memuat pengaturan layanan dari environment variable.
package config

import (
	"encoding/base64"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// Config berisi seluruh pengaturan yang dibutuhkan saat layanan berjalan.
type Config struct {
	ServiceID             string
	PublicBaseURL         string
	HTTPAddr              string
	DBPath                string
	AppEnv                string
	LogLevel              string
	KeyEncSecret          []byte
	PairwiseSecret        []byte
	ExchangeAllow         map[string]map[string]bool
	AccessTTL             time.Duration
	RefreshTTL            time.Duration
	RatePublicPerMin      int
	RateKeyPerMin         int
	RateUserPerMin        int
	RateRegPerHour        int // per kunci klien
	RateRegGlobalPerHour  int // langit-langit semua registrasi
	RateLoginPerMin       int // per kunci klien
	RateLoginAcctPerMin   int // kegagalan per pasangan (akun, kunci klien)
	RateLoginGlobalPerMin int // langit-langit login yang memakai argon2
	MaxInFlight           int // permintaan bersamaan sebelum 503
	TrustedProxies        []string
	ILCoreHMACKey         []byte // rahasia penanda kunci klien dari IL, kosong berarti mati
}

// loader mengumpulkan seluruh galat konfigurasi agar pesannya lengkap sekaligus.
type loader struct {
	errs []string
}

func (l *loader) str(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

func (l *loader) required(key string) string {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		l.errs = append(l.errs, key+" wajib diisi")
	}
	return v
}

// secret membaca rahasia 32 byte yang dikodekan base64.
func (l *loader) secret(key string) []byte {
	raw := l.required(key)
	if raw == "" {
		return nil
	}
	b, err := base64.StdEncoding.DecodeString(raw)
	if err != nil || len(b) != 32 {
		l.errs = append(l.errs, key+" harus base64 dari 32 byte")
		return nil
	}
	return b
}

// optionalSecret sama dengan secret, tetapi nilai kosong berarti fitur dimatikan.
func (l *loader) optionalSecret(key string) []byte {
	if strings.TrimSpace(os.Getenv(key)) == "" {
		return nil
	}
	return l.secret(key)
}

func (l *loader) num(key string, def int) int {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil || n <= 0 {
		l.errs = append(l.errs, key+" harus bilangan bulat positif")
		return def
	}
	return n
}

func (l *loader) dur(key string, def time.Duration) time.Duration {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return def
	}
	d, err := time.ParseDuration(v)
	if err != nil || d <= 0 {
		l.errs = append(l.errs, key+" harus durasi seperti 15m atau 720h")
		return def
	}
	return d
}

// Load membaca seluruh konfigurasi. Nilai wajib yang hilang menghasilkan galat
// yang menyebutkan semua environment variable bermasalah.
func Load() (Config, error) {
	l := &loader{}
	c := Config{
		ServiceID:             l.str("SERVICE_ID", "tourism-core"),
		PublicBaseURL:         strings.TrimRight(l.required("PUBLIC_BASE_URL"), "/"),
		HTTPAddr:              l.str("HTTP_ADDR", ":8080"),
		DBPath:                l.str("DB_PATH", "data/app.db"),
		AppEnv:                l.str("APP_ENV", "development"),
		LogLevel:              l.str("LOG_LEVEL", "info"),
		KeyEncSecret:          l.secret("KEY_ENCRYPTION_SECRET"),
		PairwiseSecret:        l.secret("PAIRWISE_SECRET"),
		AccessTTL:             l.dur("ACCESS_TOKEN_TTL", 15*time.Minute),
		RefreshTTL:            l.dur("REFRESH_TOKEN_TTL", 720*time.Hour),
		RatePublicPerMin:      l.num("RATE_PUBLIC_PER_MIN", 240),
		RateKeyPerMin:         l.num("RATE_KEY_PER_MIN", 120),
		RateUserPerMin:        l.num("RATE_USER_PER_MIN", 240),
		RateRegPerHour:        l.num("RATE_REGISTER_PER_HOUR", 10),
		RateRegGlobalPerHour:  l.num("RATE_REGISTER_GLOBAL_PER_HOUR", 120),
		RateLoginPerMin:       l.num("RATE_LOGIN_PER_MIN", 20),
		RateLoginAcctPerMin:   l.num("RATE_LOGIN_ACCT_PER_MIN", 20),
		RateLoginGlobalPerMin: l.num("RATE_LOGIN_GLOBAL_PER_MIN", 300),
		MaxInFlight:           l.num("MAX_IN_FLIGHT", 64),
		TrustedProxies:        splitList(l.str("TRUSTED_PROXY_CIDRS", "127.0.0.0/8,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16")),
		ILCoreHMACKey:         l.optionalSecret("IL_CORE_HMAC_KEY"),
	}
	allow, err := parseExchange(l.str("EXCHANGE_ALLOW", "education-core=quiz:attempt,participant:delete"))
	if err != nil {
		l.errs = append(l.errs, err.Error())
	}
	c.ExchangeAllow = allow

	if c.AccessTTL > 15*time.Minute {
		l.errs = append(l.errs, "ACCESS_TOKEN_TTL maksimal 15m")
	}
	if len(l.errs) > 0 {
		return Config{}, fmt.Errorf("konfigurasi tidak valid: %s", strings.Join(l.errs, "; "))
	}
	return c, nil
}

// parseExchange membaca daftar izin tukar token dengan format
// "aud=scope1,scope2;aud2=scope3".
func parseExchange(raw string) (map[string]map[string]bool, error) {
	out := map[string]map[string]bool{}
	for _, part := range strings.Split(raw, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		aud, scopes, ok := strings.Cut(part, "=")
		aud = strings.TrimSpace(aud)
		if !ok || aud == "" {
			return nil, fmt.Errorf("EXCHANGE_ALLOW tidak valid pada %q", part)
		}
		set := map[string]bool{}
		for _, s := range strings.Split(scopes, ",") {
			if s = strings.TrimSpace(s); s != "" {
				set[s] = true
			}
		}
		out[aud] = set
	}
	return out, nil
}

func splitList(raw string) []string {
	var out []string
	for _, p := range strings.Split(raw, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}
