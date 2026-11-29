package auth

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
)

func fmtTime(t time.Time) string { return t.UTC().Format(time.RFC3339) }

// loadKeys memuat kunci penandatangan yang masih aktif atau belum pensiun dari
// basis data ke memori. Kunci aktif adalah yang terbaru dan belum pensiun.
func (s *Service) loadKeys(ctx context.Context) error {
	rows, err := s.db.Read.QueryContext(ctx,
		`SELECT kid, private_key_enc, retire_at FROM auth_signing_keys
		 WHERE retire_at IS NULL OR retire_at > ? ORDER BY active_from DESC`, fmtTime(time.Now()))
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()

	keys := map[string]*ecdsa.PrivateKey{}
	active := ""
	for rows.Next() {
		var kid string
		var enc []byte
		var retire sql.NullString
		if err := rows.Scan(&kid, &enc, &retire); err != nil {
			return err
		}
		der, err := unseal(s.encKey, enc)
		if err != nil {
			return fmt.Errorf("buka kunci %s: %w", kid, err)
		}
		k, err := x509.ParsePKCS8PrivateKey(der)
		if err != nil {
			return fmt.Errorf("baca kunci %s: %w", kid, err)
		}
		ec, ok := k.(*ecdsa.PrivateKey)
		if !ok {
			return fmt.Errorf("kunci %s bukan ECDSA", kid)
		}
		keys[kid] = ec
		if active == "" && !retire.Valid {
			active = kid
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}

	s.keysMu.Lock()
	s.keys, s.activeKid = keys, active
	s.keysMu.Unlock()
	return nil
}

// ensureSigningKey membuat kunci P-256 pertama bila belum ada kunci aktif.
func (s *Service) ensureSigningKey(ctx context.Context) error {
	s.keysMu.RLock()
	hasActive := s.activeKid != ""
	s.keysMu.RUnlock()
	if hasActive {
		return nil
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return err
	}
	enc, err := seal(s.encKey, der)
	if err != nil {
		return err
	}
	kid := uuid.NewString()
	jwk, err := publicJWK(kid, &priv.PublicKey)
	if err != nil {
		return err
	}
	_, err = s.db.Write.ExecContext(ctx,
		`INSERT INTO auth_signing_keys (kid, alg, private_key_enc, public_jwk, active_from, retire_at)
		 VALUES (?, 'ES256', ?, ?, ?, NULL)`, kid, enc, jwk, fmtTime(time.Now()))
	if err != nil {
		return err
	}
	return s.loadKeys(ctx)
}

// publicJWK mengubah kunci publik P-256 menjadi JWK untuk JWKS.
func publicJWK(kid string, pub *ecdsa.PublicKey) (string, error) {
	raw, err := pub.Bytes() // 0x04 || X(32) || Y(32), format tak terkompresi
	if err != nil {
		return "", err
	}
	x, y := raw[1:33], raw[33:65]
	b, err := json.Marshal(map[string]string{
		"kty": "EC", "crv": "P-256", "alg": "ES256", "use": "sig",
		"kid": kid, "x": b64url(x), "y": b64url(y),
	})
	return string(b), err
}

// signingKey mengembalikan kunci penandatangan aktif.
func (s *Service) signingKey() (string, *ecdsa.PrivateKey, error) {
	s.keysMu.RLock()
	defer s.keysMu.RUnlock()
	k, ok := s.keys[s.activeKid]
	if !ok {
		return "", nil, errors.New("tidak ada kunci penandatangan aktif")
	}
	return s.activeKid, k, nil
}

// publicKey mencari kunci verifikasi berdasarkan kid. Kid yang tidak dikenal
// memicu pemuatan ulang sekali.
func (s *Service) publicKey(ctx context.Context, kid string) (*ecdsa.PublicKey, bool) {
	lookup := func() (*ecdsa.PublicKey, bool) {
		s.keysMu.RLock()
		defer s.keysMu.RUnlock()
		k, ok := s.keys[kid]
		if !ok {
			return nil, false
		}
		return &k.PublicKey, true
	}
	if pub, ok := lookup(); ok {
		return pub, true
	}
	if err := s.loadKeys(ctx); err != nil {
		return nil, false
	}
	return lookup()
}
