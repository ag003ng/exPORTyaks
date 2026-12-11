// Package auth mengelola identitas pengguna, token, dan API key layanan.
package auth

import (
	"cmp"
	"context"
	"crypto/ecdsa"
	"database/sql"
	"errors"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/KimoonTheCreator/exportyaks-core/internal/authapi"
	"github.com/KimoonTheCreator/exportyaks-core/internal/config"
	"github.com/KimoonTheCreator/exportyaks-core/internal/httpx"
	"github.com/KimoonTheCreator/exportyaks-core/internal/store"
)

var (
	errInvalidCredentials = httpx.Unauthorized("Email atau kata sandi salah")
	errInvalidRefresh     = httpx.Unauthorized("Sesi tidak valid, silakan masuk lagi")
	errInvalidKey         = httpx.Unauthorized("API key tidak valid")
)

// Service menjalankan seluruh aturan modul auth.
type Service struct {
	cfg      config.Config
	db       *store.DB
	encKey   []byte
	trusted  []*net.IPNet
	deleters []authapi.UserDataDeleter
	hashSem  chan struct{}

	keysMu    sync.RWMutex
	keys      map[string]*ecdsa.PrivateKey
	activeKid string

	registerLim    *httpx.Limiter // per kunci klien
	registerGlobal *httpx.Limiter // langit-langit semua registrasi
	loginLim       *httpx.Limiter // per kunci klien
	loginAcct      *httpx.Limiter // kegagalan login per akun, lintas kunci klien
	loginGlobal    *httpx.Limiter // langit-langit login yang memakai argon2
	clientLim      *httpx.Limiter
}

// NewService menyiapkan kunci penandatangan dan pembatas laju.
func NewService(ctx context.Context, cfg config.Config, db *store.DB) (*Service, error) {
	trusted, err := httpx.ParseCIDRs(cfg.TrustedProxies)
	if err != nil {
		return nil, err
	}
	s := &Service{
		cfg:            cfg,
		db:             db,
		encKey:         cfg.KeyEncSecret,
		trusted:        trusted,
		hashSem:        make(chan struct{}, argonParallel()),
		registerLim:    httpx.NewLimiter(cfg.RateRegPerHour, time.Hour),
		registerGlobal: httpx.NewLimiter(cmp.Or(cfg.RateRegGlobalPerHour, 120), time.Hour),
		loginLim:       httpx.NewLimiter(cmp.Or(cfg.RateLoginPerMin, 20), time.Minute),
		loginAcct:      httpx.NewLimiter(cmp.Or(cfg.RateLoginAcctPerMin, 20), time.Minute),
		loginGlobal:    httpx.NewLimiter(cmp.Or(cfg.RateLoginGlobalPerMin, 300), time.Minute),
		clientLim:      httpx.NewLimiter(cfg.RateRegPerHour, time.Hour),
	}
	if err := s.ensureSigningKey(ctx); err != nil {
		return nil, err
	}
	return s, nil
}

// AddDeleter mendaftarkan modul yang ikut menghapus data saat akun dihapus.
func (s *Service) AddDeleter(d authapi.UserDataDeleter) {
	s.deleters = append(s.deleters, d)
}

// TokenPair adalah respons saat sesi dimulai atau diperbarui.
type TokenPair struct {
	AccessToken  string    `json:"access_token"`
	RefreshToken string    `json:"refresh_token"`
	TokenType    string    `json:"token_type"`
	ExpiresIn    int       `json:"expires_in"`
	User         UserBrief `json:"user"`
}

// UserBrief memuat data publik pengguna. ID internal tidak dikirim.
type UserBrief struct {
	DisplayName string `json:"display_name"`
}

type user struct {
	id, subSelf, email, passwordHash, displayName, createdAt string
}

type queryer interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// errBusy dijawab 503: kata sandi belum diperiksa karena semua slot argon2 terpakai.
var errBusy = &httpx.Error{Status: http.StatusServiceUnavailable, Code: "busy", Message: "Server sedang sibuk, coba lagi sebentar"}

// Satu hash argon2id memakai argonMemoryKiB (sekitar 19 MiB), jadi jumlah yang berjalan
// bersamaan dibatasi (ARGON2_MAX_PARALLEL, bawaan 2) agar tidak melampaui mem_limit
// kontainer. Kelebihan mengantre paling lama hashWait lalu ditolak.
var hashWait = 8 * time.Second

func argonParallel() int {
	if n, err := strconv.Atoi(os.Getenv("ARGON2_MAX_PARALLEL")); err == nil && n > 0 {
		return n
	}
	return 2
}

func (s *Service) acquire(ctx context.Context) (func(), error) {
	t := time.NewTimer(hashWait)
	defer t.Stop()
	select {
	case s.hashSem <- struct{}{}:
		return func() { <-s.hashSem }, nil
	case <-t.C:
		return nil, errBusy
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (s *Service) hash(ctx context.Context, password string) (string, error) {
	release, err := s.acquire(ctx)
	if err != nil {
		return "", err
	}
	defer release()
	return hashPassword(password)
}

func (s *Service) check(ctx context.Context, password, phc string) (bool, error) {
	release, err := s.acquire(ctx)
	if err != nil {
		return false, err
	}
	defer release()
	return verifyPassword(password, phc), nil
}

func isUnique(err error) bool {
	return err != nil && strings.Contains(err.Error(), "UNIQUE constraint failed")
}

// Register membuat akun baru lalu langsung masuk.
func (s *Service) Register(ctx context.Context, email, password, displayName string) (TokenPair, error) {
	pwHash, err := s.hash(ctx, password)
	if err != nil {
		return TokenPair{}, err
	}
	now := fmtTime(time.Now())
	u := user{
		id:           uuid.NewString(),
		email:        strings.ToLower(strings.TrimSpace(email)),
		passwordHash: pwHash,
		displayName:  displayName,
		createdAt:    now,
	}
	u.subSelf = pairwiseSub(s.cfg.PairwiseSecret, u.id, s.cfg.ServiceID)

	var pair TokenPair
	err = s.db.WithTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx,
			`INSERT INTO auth_users (id, sub_self, email, password_hash, display_name, created_at)
			 VALUES (?, ?, ?, ?, ?, ?)`,
			u.id, u.subSelf, u.email, u.passwordHash, u.displayName, u.createdAt)
		if isUnique(err) {
			return httpx.Conflict("Email sudah terdaftar")
		}
		if err != nil {
			return err
		}
		pair, err = s.issuePair(ctx, tx, u, uuid.NewString(), uuid.NewString())
		return err
	})
	return pair, err
}

// Login memeriksa kredensial. Email yang tidak dikenal ditolak tanpa argon2, jadi
// email acak tidak memakai slot hash maupun langit-langit global.
func (s *Service) Login(ctx context.Context, email, password string) (TokenPair, error) {
	u, err := s.userByEmail(ctx, strings.ToLower(strings.TrimSpace(email)))
	if errors.Is(err, sql.ErrNoRows) {
		return TokenPair{}, errInvalidCredentials
	}
	if err != nil {
		return TokenPair{}, err
	}
	if !s.loginGlobal.Allow("semua") {
		return TokenPair{}, httpx.RateLimited()
	}
	ok, err := s.check(ctx, password, u.passwordHash)
	if err != nil {
		return TokenPair{}, err
	}
	if !ok {
		return TokenPair{}, errInvalidCredentials
	}
	var pair TokenPair
	err = s.db.WithTx(ctx, func(tx *sql.Tx) error {
		var err error
		pair, err = s.issuePair(ctx, tx, u, uuid.NewString(), uuid.NewString())
		return err
	})
	return pair, err
}

// Refresh memutar refresh token. Token yang sudah pernah dipakai ulang berarti
// kebocoran, sehingga seluruh keluarga token dicabut.
func (s *Service) Refresh(ctx context.Context, raw string) (TokenPair, error) {
	hash := sha256Hex(raw)
	var pair TokenPair
	var failure error
	err := s.db.WithTx(ctx, func(tx *sql.Tx) error {
		var rowID, userID, family, expiresAt string
		var revokedAt sql.NullString
		err := tx.QueryRowContext(ctx,
			`SELECT id, user_id, family_id, expires_at, revoked_at FROM auth_refresh_tokens WHERE token_hash = ?`,
			hash).Scan(&rowID, &userID, &family, &expiresAt, &revokedAt)
		if errors.Is(err, sql.ErrNoRows) {
			failure = errInvalidRefresh
			return nil
		}
		if err != nil {
			return err
		}
		now := time.Now().UTC()
		if revokedAt.Valid {
			failure = errInvalidRefresh
			_, err := tx.ExecContext(ctx,
				`UPDATE auth_refresh_tokens SET revoked_at = ? WHERE family_id = ? AND revoked_at IS NULL`,
				fmtTime(now), family)
			return err
		}
		exp, err := time.Parse(time.RFC3339, expiresAt)
		if err != nil || now.After(exp) {
			failure = errInvalidRefresh
			return nil //nolint:nilerr // galat ditangkap lewat failure, bukan dipakai utk rollback tx
		}
		u, err := userByID(ctx, tx, userID)
		if err != nil {
			failure = errInvalidRefresh
			return nil //nolint:nilerr // galat ditangkap lewat failure, bukan dipakai utk rollback tx
		}
		newID := uuid.NewString()
		pair, err = s.issuePair(ctx, tx, u, family, newID)
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx,
			`UPDATE auth_refresh_tokens SET revoked_at = ?, replaced_by = ? WHERE id = ?`,
			fmtTime(now), newID, rowID)
		return err
	})
	if err != nil {
		return TokenPair{}, err
	}
	if failure != nil {
		return TokenPair{}, failure
	}
	return pair, nil
}

// Logout mencabut keluarga refresh token. Pemanggilan ulang tetap berhasil.
func (s *Service) Logout(ctx context.Context, raw string) error {
	_, err := s.db.Write.ExecContext(ctx,
		`UPDATE auth_refresh_tokens SET revoked_at = COALESCE(revoked_at, ?)
		 WHERE family_id = (SELECT family_id FROM auth_refresh_tokens WHERE token_hash = ?)`,
		fmtTime(time.Now()), sha256Hex(raw))
	return err
}

// issuePair membuat refresh token baru dalam keluarga tertentu dan access token.
func (s *Service) issuePair(ctx context.Context, tx *sql.Tx, u user, family, rowID string) (TokenPair, error) {
	raw, hash, err := newRefreshToken()
	if err != nil {
		return TokenPair{}, err
	}
	now := time.Now().UTC()
	_, err = tx.ExecContext(ctx,
		`INSERT INTO auth_refresh_tokens (id, user_id, family_id, token_hash, expires_at, created_at)
		 VALUES (?, ?, ?, ?, ?, ?)`,
		rowID, u.id, family, hash, fmtTime(now.Add(s.cfg.RefreshTTL)), fmtTime(now))
	if err != nil {
		return TokenPair{}, err
	}
	access, err := s.signAccess(u.subSelf, s.cfg.ServiceID, "user")
	if err != nil {
		return TokenPair{}, err
	}
	return TokenPair{
		AccessToken:  access,
		RefreshToken: raw,
		TokenType:    "Bearer",
		ExpiresIn:    int(s.cfg.AccessTTL.Seconds()),
		User:         UserBrief{DisplayName: u.displayName},
	}, nil
}

// Exchange menerbitkan token untuk audiens lain. Hanya pasangan aud dan scope
// yang tercantum di EXCHANGE_ALLOW yang diterima.
func (s *Service) Exchange(ctx context.Context, subSelf, aud, scope string) (string, error) {
	if !s.cfg.ExchangeAllow[aud][scope] {
		return "", httpx.Forbidden("Tukar token untuk audiens atau scope ini tidak diizinkan")
	}
	u, err := s.userBySub(ctx, s.db.Read, subSelf)
	if err != nil {
		return "", errInvalidRefresh
	}
	return s.signAccess(pairwiseSub(s.cfg.PairwiseSecret, u.id, aud), aud, scope)
}

// Profile mengembalikan data akun untuk pemilik token.
func (s *Service) Profile(ctx context.Context, subSelf string) (map[string]string, error) {
	u, err := s.userBySub(ctx, s.db.Read, subSelf)
	if err != nil {
		return nil, errInvalidRefresh
	}
	return map[string]string{
		"email":        u.email,
		"display_name": u.displayName,
		"created_at":   u.createdAt,
	}, nil
}

// DisplayName mengimplementasikan authapi.Profiles.
func (s *Service) DisplayName(ctx context.Context, subSelf string) (string, error) {
	u, err := s.userBySub(ctx, s.db.Read, subSelf)
	if err != nil {
		return "", err
	}
	return u.displayName, nil
}

// DeleteAccount menghapus seluruh data akun dalam satu transaksi.
func (s *Service) DeleteAccount(ctx context.Context, subSelf string) error {
	return s.db.WithTx(ctx, func(tx *sql.Tx) error {
		u, err := s.userBySub(ctx, tx, subSelf)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		for _, d := range s.deleters {
			if err := d.DeleteUserData(ctx, tx, subSelf); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM auth_refresh_tokens WHERE user_id = ?`, u.id); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `DELETE FROM auth_users WHERE id = ?`, u.id)
		return err
	})
}

// CreateClient mendaftarkan API key baru dengan tier basic. Kunci hanya
// ditampilkan sekali.
func (s *Service) CreateClient(ctx context.Context, name, contact string) (id, key string, err error) {
	key, prefix, err := newAPIKey()
	if err != nil {
		return "", "", err
	}
	id = uuid.NewString()
	_, err = s.db.Write.ExecContext(ctx,
		`INSERT INTO auth_api_clients (id, name, contact, key_prefix, key_hash, scopes, tier, created_at)
		 VALUES (?, ?, ?, ?, ?, '', 'basic', ?)`,
		id, name, contact, prefix, sha256Hex(key), fmtTime(time.Now()))
	return id, key, err
}

// GrantClient menaikkan tier dan scope sebuah API key. Dipakai dari CLI oleh
// pemilik layanan, tidak tersedia lewat HTTP.
func GrantClient(ctx context.Context, db *store.DB, id, tier string, scopes []string) error {
	if tier != "basic" && tier != "write" && tier != "admin" {
		return errors.New("tier harus basic, write, atau admin")
	}
	res, err := db.Write.ExecContext(ctx,
		`UPDATE auth_api_clients SET tier = ?, scopes = ? WHERE id = ?`,
		tier, strings.Join(scopes, " "), id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return errors.New("klien tidak ditemukan")
	}
	return nil
}

// Identify membaca X-API-Key dan Bearer secara oportunistik. Kredensial yang
// ada tetapi tidak valid langsung dijawab 401.
func (s *Service) Identify(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		p := authapi.Principal{Kind: authapi.KindAnon}

		if raw := r.Header.Get("X-API-Key"); raw != "" {
			c, err := s.lookupKey(ctx, raw)
			if err != nil {
				httpx.Write(w, errInvalidKey)
				return
			}
			p.ClientID, p.Tier, p.ClientScopes = c.id, c.tier, c.scopes
		}

		if h := r.Header.Get("Authorization"); h != "" {
			if len(h) < 8 || !strings.EqualFold(h[:7], "Bearer ") {
				httpx.Write(w, httpx.Unauthorized("Format Authorization tidak valid"))
				return
			}
			claims, err := s.verifyAccess(ctx, strings.TrimSpace(h[7:]))
			if err != nil {
				httpx.Write(w, httpx.Unauthorized("Token tidak valid atau kedaluwarsa"))
				return
			}
			p.UserSub = claims.Subject
			p.Scopes = strings.Fields(claims.Scope)
		}

		switch {
		case p.ClientID != "" && p.UserSub != "":
			p.Kind = authapi.KindUserClient
		case p.ClientID != "":
			p.Kind = authapi.KindClient
		case p.UserSub != "":
			p.Kind = authapi.KindUser
		}
		httpx.NoteIdentity(ctx, p.ClientID, p.UserSub)
		next.ServeHTTP(w, r.WithContext(authapi.WithPrincipal(ctx, p)))
	})
}

type apiClient struct {
	id, tier string
	scopes   []string
}

// lookupKey mencari klien dari prefix lalu membandingkan hash dalam waktu konstan.
func (s *Service) lookupKey(ctx context.Context, raw string) (apiClient, error) {
	prefix, ok := parseAPIKey(raw)
	if !ok {
		return apiClient{}, errInvalidKey
	}
	var c apiClient
	var hash, scopes string
	err := s.db.Read.QueryRowContext(ctx,
		`SELECT id, key_hash, scopes, tier FROM auth_api_clients WHERE key_prefix = ? AND revoked_at IS NULL`,
		prefix).Scan(&c.id, &hash, &scopes, &c.tier)
	if err != nil {
		return apiClient{}, errInvalidKey
	}
	if !constantEqual(hash, sha256Hex(raw)) {
		return apiClient{}, errInvalidKey
	}
	c.scopes = strings.Fields(scopes)
	return c, nil
}

func (s *Service) userByEmail(ctx context.Context, email string) (user, error) {
	var u user
	err := s.db.Read.QueryRowContext(ctx,
		`SELECT id, sub_self, email, password_hash, display_name, created_at FROM auth_users WHERE email = ?`,
		email).Scan(&u.id, &u.subSelf, &u.email, &u.passwordHash, &u.displayName, &u.createdAt)
	return u, err
}

func (s *Service) userBySub(ctx context.Context, q queryer, sub string) (user, error) {
	var u user
	err := q.QueryRowContext(ctx,
		`SELECT id, sub_self, email, password_hash, display_name, created_at FROM auth_users WHERE sub_self = ?`,
		sub).Scan(&u.id, &u.subSelf, &u.email, &u.passwordHash, &u.displayName, &u.createdAt)
	return u, err
}

func userByID(ctx context.Context, q queryer, id string) (user, error) {
	var u user
	err := q.QueryRowContext(ctx,
		`SELECT id, sub_self, email, password_hash, display_name, created_at FROM auth_users WHERE id = ?`,
		id).Scan(&u.id, &u.subSelf, &u.email, &u.passwordHash, &u.displayName, &u.createdAt)
	return u, err
}
