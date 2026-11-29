package auth

import (
	"context"
	"errors"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

// accessClaims memuat klaim token akses. Tidak ada email atau data pribadi.
type accessClaims struct {
	Scope string `json:"scope"`
	jwt.RegisteredClaims
}

var errBadToken = errors.New("token tidak valid")

// signAccess menerbitkan token ES256 untuk audiens dan scope tertentu.
func (s *Service) signAccess(sub, aud, scope string) (string, error) {
	kid, priv, err := s.signingKey()
	if err != nil {
		return "", err
	}
	now := time.Now()
	claims := accessClaims{
		Scope: scope,
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    s.cfg.PublicBaseURL,
			Subject:   sub,
			Audience:  jwt.ClaimStrings{aud},
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(s.cfg.AccessTTL)),
			ID:        uuid.NewString(),
		},
	}
	t := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
	t.Header["kid"] = kid
	return t.SignedString(priv)
}

// verifyAccess memeriksa token yang diterbitkan layanan ini: tanda tangan,
// penerbit, audiens, dan masa berlaku.
func (s *Service) verifyAccess(ctx context.Context, raw string) (accessClaims, error) {
	tok, err := jwt.ParseWithClaims(raw, &accessClaims{}, func(t *jwt.Token) (any, error) {
		kid, _ := t.Header["kid"].(string)
		pub, ok := s.publicKey(ctx, kid)
		if !ok {
			return nil, errBadToken
		}
		return pub, nil
	},
		jwt.WithValidMethods([]string{"ES256"}),
		jwt.WithIssuer(s.cfg.PublicBaseURL),
		jwt.WithAudience(s.cfg.ServiceID),
		jwt.WithExpirationRequired(),
		jwt.WithLeeway(5*time.Second),
	)
	if err != nil || !tok.Valid {
		return accessClaims{}, errBadToken
	}
	return *tok.Claims.(*accessClaims), nil
}
