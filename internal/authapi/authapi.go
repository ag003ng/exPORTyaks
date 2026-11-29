// Package authapi berisi tipe yang dipakai bersama oleh modul auth dan domain.
// Modul domain hanya boleh mengimpor paket ini, tidak pernah internal/auth.
package authapi

import (
	"context"
	"database/sql"
)

// Kind menggambarkan kombinasi kredensial yang menyertai permintaan.
type Kind string

// Nilai-nilai Kind yang mungkin muncul pada satu permintaan.
const (
	KindAnon       Kind = "anon"
	KindClient     Kind = "client"
	KindUser       Kind = "user"
	KindUserClient Kind = "user+client"
)

// Principal adalah hasil identifikasi satu permintaan.
type Principal struct {
	Kind         Kind
	UserSub      string
	ClientID     string
	Tier         string
	Scopes       []string
	ClientScopes []string
}

// HasScope melaporkan apakah token pengguna memuat scope tertentu.
func (p Principal) HasScope(scope string) bool {
	for _, s := range p.Scopes {
		if s == scope {
			return true
		}
	}
	return false
}

type principalKey struct{}

// WithPrincipal menyimpan principal di context permintaan.
func WithPrincipal(ctx context.Context, p Principal) context.Context {
	return context.WithValue(ctx, principalKey{}, p)
}

// FromContext mengambil principal. Permintaan tanpa kredensial menghasilkan
// principal kosong.
func FromContext(ctx context.Context) Principal {
	p, _ := ctx.Value(principalKey{}).(Principal)
	return p
}

// Profiles menyediakan nama tampilan pengguna untuk domain.
type Profiles interface {
	DisplayName(ctx context.Context, sub string) (string, error)
}

// UserDataDeleter menghapus data domain milik pengguna di dalam transaksi
// penghapusan akun yang sama.
type UserDataDeleter interface {
	DeleteUserData(ctx context.Context, tx *sql.Tx, sub string) error
}
