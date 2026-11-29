// Package store membuka basis data SQLite tertanam dan menjalankan migrasi.
package store

import (
	"context"
	"database/sql"
	"embed"
	"fmt"
	"io/fs"

	"github.com/pressly/goose/v3"
	_ "modernc.org/sqlite" // mendaftarkan driver database/sql "sqlite"
)

//go:embed migrations/*.sql
var migrationFiles embed.FS

// DB memisahkan kolam tulis (satu koneksi, sehingga penulis tidak saling
// berebut kunci) dari kolam baca.
type DB struct {
	Write *sql.DB
	Read  *sql.DB
}

// Open membuka berkas SQLite dengan pragma yang sesuai untuk penggunaan
// bersamaan dengan proses replikasi.
func Open(path string) (*DB, error) {
	dsn := "file:" + path +
		"?_pragma=foreign_keys(1)&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)" +
		"&_pragma=busy_timeout(5000)&_pragma=temp_store(MEMORY)"

	w, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("buka kolam tulis: %w", err)
	}
	w.SetMaxOpenConns(1)

	r, err := sql.Open("sqlite", dsn)
	if err != nil {
		_ = w.Close()
		return nil, fmt.Errorf("buka kolam baca: %w", err)
	}
	r.SetMaxOpenConns(4)

	return &DB{Write: w, Read: r}, nil
}

// Close menutup kedua kolam.
func (d *DB) Close() error {
	rErr := d.Read.Close()
	if err := d.Write.Close(); err != nil {
		return err
	}
	return rErr
}

// WithTx menjalankan fn dalam satu transaksi tulis. Galat dari fn membatalkan
// seluruh perubahan.
func (d *DB) WithTx(ctx context.Context, fn func(*sql.Tx) error) error {
	tx, err := d.Write.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

// Migrate menerapkan seluruh migrasi yang belum berjalan.
func Migrate(ctx context.Context, db *sql.DB) error {
	sub, err := fs.Sub(migrationFiles, "migrations")
	if err != nil {
		return err
	}
	p, err := goose.NewProvider(goose.DialectSQLite3, db, sub)
	if err != nil {
		return fmt.Errorf("siapkan migrasi: %w", err)
	}
	if _, err := p.Up(ctx); err != nil {
		return fmt.Errorf("jalankan migrasi: %w", err)
	}
	return nil
}
