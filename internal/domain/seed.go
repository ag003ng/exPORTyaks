package domain

import (
	"context"
	"database/sql"
	_ "embed"
	"fmt"

	"github.com/KimoonTheCreator/exportyaks-core/internal/store"
)

//go:embed seed.sql
var seedSQL string

// Seed mengisi data kurasi bila belum ada destinasi sama sekali. Data yang
// sudah ada tidak pernah ditimpa.
func Seed(ctx context.Context, db *store.DB) error {
	return db.WithTx(ctx, func(tx *sql.Tx) error {
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM destinations`).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			return nil
		}
		if _, err := tx.ExecContext(ctx, seedSQL); err != nil {
			return fmt.Errorf("muat seed.sql: %w", err)
		}
		return nil
	})
}
