package auth

import (
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/KimoonTheCreator/exportyaks-core/internal/httpx"
)

var emailPattern = regexp.MustCompile(`^[^@\s]+@[^@\s]+\.[^@\s]+$`)

// Routes memasang endpoint modul auth.
func (s *Service) Routes(mux *http.ServeMux) {
	mux.HandleFunc("GET /.well-known/jwks.json", s.handleJWKS)
	mux.HandleFunc("POST /api/v1/clients", s.handleCreateClient)
	mux.HandleFunc("POST /api/v1/auth/register", s.handleRegister)
	mux.HandleFunc("POST /api/v1/auth/login", s.handleLogin)
	mux.HandleFunc("POST /api/v1/auth/refresh", s.handleRefresh)
	mux.HandleFunc("POST /api/v1/auth/logout", s.handleLogout)
	mux.HandleFunc("POST /api/v1/auth/token/exchange", s.handleExchange)
	mux.HandleFunc("GET /api/v1/me", s.handleMe)
	mux.HandleFunc("DELETE /api/v1/me", s.handleDeleteMe)
}

func noStore(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
}

func (s *Service) handleJWKS(w http.ResponseWriter, r *http.Request) {
	rows, err := s.db.Read.QueryContext(r.Context(),
		`SELECT public_jwk FROM auth_signing_keys WHERE retire_at IS NULL OR retire_at > ? ORDER BY active_from DESC`,
		fmtTime(time.Now()))
	if err != nil {
		httpx.Write(w, err)
		return
	}
	defer func() { _ = rows.Close() }()
	keys := []json.RawMessage{}
	for rows.Next() {
		var jwk string
		if err := rows.Scan(&jwk); err != nil {
			httpx.Write(w, err)
			return
		}
		keys = append(keys, json.RawMessage(jwk))
	}
	if err := rows.Err(); err != nil {
		httpx.Write(w, err)
		return
	}
	// Respons berisi JSON jwk yang sudah valid, sehingga disisipkan apa adanya.
	httpx.Cacheable(w, r, map[string]any{"keys": keys}, 300)
}

func (s *Service) handleCreateClient(w http.ResponseWriter, r *http.Request) {
	if !s.clientLim.Allow(httpx.ClientIP(r, s.trusted, s.cfg.ILCoreHMACKey)) {
		httpx.Write(w, httpx.RateLimited())
		return
	}
	var in struct {
		Name    string `json:"name"`
		Contact string `json:"contact"`
	}
	if e := httpx.Decode(w, r, &in); e != nil {
		httpx.Write(w, e)
		return
	}
	in.Name, in.Contact = strings.TrimSpace(in.Name), strings.TrimSpace(in.Contact)
	var details []httpx.Detail
	if n := len([]rune(in.Name)); n < 1 || n > 100 {
		details = append(details, httpx.Detail{Field: "name", Issue: "harus 1 sampai 100 karakter"})
	}
	if n := len([]rune(in.Contact)); n < 3 || n > 200 {
		details = append(details, httpx.Detail{Field: "contact", Issue: "harus 3 sampai 200 karakter"})
	}
	if len(details) > 0 {
		httpx.Write(w, httpx.Invalid("Data klien tidak valid", details...))
		return
	}
	id, key, err := s.CreateClient(r.Context(), in.Name, in.Contact)
	if err != nil {
		httpx.Write(w, err)
		return
	}
	noStore(w)
	httpx.JSON(w, http.StatusCreated, map[string]string{"id": id, "key": key, "tier": "basic"})
}

func (s *Service) handleRegister(w http.ResponseWriter, r *http.Request) {
	if !s.registerLim.Allow(httpx.ClientIP(r, s.trusted, s.cfg.ILCoreHMACKey)) || !s.registerGlobal.Allow("semua") {
		httpx.Write(w, httpx.RateLimited())
		return
	}
	var in struct {
		Email       string `json:"email"`
		Password    string `json:"password"`
		DisplayName string `json:"display_name"`
	}
	if e := httpx.Decode(w, r, &in); e != nil {
		httpx.Write(w, e)
		return
	}
	in.DisplayName = strings.TrimSpace(in.DisplayName)
	var details []httpx.Detail
	if len(in.Email) > 254 || !emailPattern.MatchString(in.Email) {
		details = append(details, httpx.Detail{Field: "email", Issue: "format email tidak valid"})
	}
	if n := len(in.Password); n < 10 || n > 128 {
		details = append(details, httpx.Detail{Field: "password", Issue: "harus 10 sampai 128 karakter"})
	}
	if n := len([]rune(in.DisplayName)); n < 1 || n > 50 {
		details = append(details, httpx.Detail{Field: "display_name", Issue: "harus 1 sampai 50 karakter"})
	}
	if len(details) > 0 {
		httpx.Write(w, httpx.Invalid("Data pendaftaran tidak valid", details...))
		return
	}
	pair, err := s.Register(r.Context(), in.Email, in.Password, in.DisplayName)
	if err != nil {
		httpx.Write(w, err)
		return
	}
	noStore(w)
	httpx.JSON(w, http.StatusCreated, pair)
}

func (s *Service) handleLogin(w http.ResponseWriter, r *http.Request) {
	kunci := httpx.ClientIP(r, s.trusted, s.cfg.ILCoreHMACKey)
	if !s.loginLim.Allow(kunci) || !s.loginGlobal.Allow("semua") {
		httpx.Write(w, httpx.RateLimited())
		return
	}
	var in struct {
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	if e := httpx.Decode(w, r, &in); e != nil {
		httpx.Write(w, e)
		return
	}
	if in.Email == "" || in.Password == "" {
		httpx.Write(w, httpx.Invalid("Email dan kata sandi wajib diisi"))
		return
	}
	if len(in.Email) > 254 || len(in.Password) > 128 {
		httpx.Write(w, errInvalidCredentials)
		return
	}
	// Jatah kegagalan dihitung per pasangan (akun, kunci klien). Jatah yang habis
	// ditolak sebelum argon2 dan sebelum kata sandi dilihat. Kunci klien lain tetap bisa masuk.
	// shortcut: serangan terdistribusi lintas banyak kunci klien hanya dibatasi langit-langit global, naikkan dengan verifikasi token atau CAPTCHA bila perlu
	pasangan := strings.ToLower(strings.TrimSpace(in.Email)) + "|" + kunci
	if s.loginAcct.Exhausted(pasangan) {
		w.Header().Set("Retry-After", "60")
		httpx.Write(w, httpx.RateLimited())
		return
	}
	pair, err := s.Login(r.Context(), in.Email, in.Password)
	if errors.Is(err, errInvalidCredentials) {
		_ = s.loginAcct.Allow(pasangan) // hanya kegagalan yang memakai jatah pasangan ini
		httpx.Write(w, err)
		return
	}
	if err != nil {
		httpx.Write(w, err)
		return
	}
	noStore(w)
	httpx.JSON(w, http.StatusOK, pair)
}

func (s *Service) handleRefresh(w http.ResponseWriter, r *http.Request) {
	var in struct {
		RefreshToken string `json:"refresh_token"`
	}
	if e := httpx.Decode(w, r, &in); e != nil || in.RefreshToken == "" {
		httpx.Write(w, httpx.Invalid("refresh_token wajib diisi"))
		return
	}
	pair, err := s.Refresh(r.Context(), in.RefreshToken)
	if err != nil {
		httpx.Write(w, err)
		return
	}
	noStore(w)
	httpx.JSON(w, http.StatusOK, pair)
}

func (s *Service) handleLogout(w http.ResponseWriter, r *http.Request) {
	var in struct {
		RefreshToken string `json:"refresh_token"`
	}
	if e := httpx.Decode(w, r, &in); e != nil || in.RefreshToken == "" {
		httpx.Write(w, httpx.Invalid("refresh_token wajib diisi"))
		return
	}
	if err := s.Logout(r.Context(), in.RefreshToken); err != nil {
		httpx.Write(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Service) handleExchange(w http.ResponseWriter, r *http.Request) {
	p, e := httpx.RequireUser(r)
	if e != nil {
		httpx.Write(w, e)
		return
	}
	var in struct {
		Aud   string `json:"aud"`
		Scope string `json:"scope"`
	}
	if e := httpx.Decode(w, r, &in); e != nil || in.Aud == "" || in.Scope == "" {
		httpx.Write(w, httpx.Invalid("aud dan scope wajib diisi"))
		return
	}
	token, err := s.Exchange(r.Context(), p.UserSub, in.Aud, in.Scope)
	if err != nil {
		httpx.Write(w, err)
		return
	}
	noStore(w)
	httpx.JSON(w, http.StatusOK, map[string]any{
		"access_token": token,
		"token_type":   "Bearer",
		"expires_in":   int(s.cfg.AccessTTL.Seconds()),
	})
}

func (s *Service) handleMe(w http.ResponseWriter, r *http.Request) {
	p, e := httpx.RequireUser(r)
	if e != nil {
		httpx.Write(w, e)
		return
	}
	profile, err := s.Profile(r.Context(), p.UserSub)
	if err != nil {
		httpx.Write(w, err)
		return
	}
	noStore(w)
	httpx.JSON(w, http.StatusOK, profile)
}

func (s *Service) handleDeleteMe(w http.ResponseWriter, r *http.Request) {
	p, e := httpx.RequireUser(r)
	if e != nil {
		httpx.Write(w, e)
		return
	}
	if err := s.DeleteAccount(r.Context(), p.UserSub); err != nil {
		httpx.Write(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
