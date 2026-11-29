// Perintah exportyaks menjalankan layanan inti Tourism beserta alat pemeliharaannya.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/KimoonTheCreator/exportyaks-core/internal/app"
	"github.com/KimoonTheCreator/exportyaks-core/internal/auth"
	"github.com/KimoonTheCreator/exportyaks-core/internal/config"
	"github.com/KimoonTheCreator/exportyaks-core/internal/domain"
	"github.com/KimoonTheCreator/exportyaks-core/internal/store"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "serve":
		err = serve()
	case "healthcheck":
		err = healthcheck()
	case "admin":
		err = admin(os.Args[2:])
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "galat:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `penggunaan:
  exportyaks serve
  exportyaks healthcheck
  exportyaks admin grant-client --id <id> --tier basic|write|admin --scopes <scope,...>`)
}

func setupLogger(cfg config.Config) {
	level := slog.LevelInfo
	switch strings.ToLower(cfg.LogLevel) {
	case "debug":
		level = slog.LevelDebug
	case "warn":
		level = slog.LevelWarn
	case "error":
		level = slog.LevelError
	}
	opts := &slog.HandlerOptions{Level: level}
	var h slog.Handler = slog.NewTextHandler(os.Stdout, opts)
	if cfg.AppEnv == "production" {
		h = slog.NewJSONHandler(os.Stdout, opts)
	}
	slog.SetDefault(slog.New(h))
}

func openDB(ctx context.Context, path string) (*store.DB, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil { //nolint:gosec // path berasal dari DB_PATH milik operator, bukan masukan pengguna
		return nil, err
	}
	db, err := store.Open(path)
	if err != nil {
		return nil, err
	}
	if err := store.Migrate(ctx, db.Write); err != nil {
		_ = db.Close()
		return nil, err
	}
	return db, nil
}

func serve() error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	setupLogger(cfg)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	db, err := openDB(ctx, cfg.DBPath)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()

	if err := domain.Seed(ctx, db); err != nil {
		return err
	}
	handler, err := app.New(ctx, cfg, db)
	if err != nil {
		return err
	}

	srv := &http.Server{
		Addr:              cfg.HTTPAddr,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}()

	slog.Info("layanan dimulai", "service", cfg.ServiceID, "addr", cfg.HTTPAddr, "version", app.Version)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func healthcheck() error {
	addr := os.Getenv("HTTP_ADDR")
	if addr == "" {
		addr = ":8080"
	}
	if strings.HasPrefix(addr, ":") {
		addr = "127.0.0.1" + addr
	}
	client := &http.Client{Timeout: 2 * time.Second}
	resp, err := client.Get("http://" + addr + "/api/v1/health") //nolint:gosec,noctx // target selalu alamat lokal milik proses sendiri
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("status %d", resp.StatusCode)
	}
	return nil
}

func admin(args []string) error {
	if len(args) == 0 || args[0] != "grant-client" {
		return errors.New("perintah admin yang tersedia: grant-client")
	}
	fs := flag.NewFlagSet("grant-client", flag.ContinueOnError)
	id := fs.String("id", "", "ID klien")
	tier := fs.String("tier", "basic", "basic, write, atau admin")
	scopes := fs.String("scopes", "", "scope dipisah koma")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if *id == "" {
		return errors.New("--id wajib diisi")
	}
	path := os.Getenv("DB_PATH")
	if path == "" {
		path = "data/app.db"
	}
	ctx := context.Background()
	db, err := openDB(ctx, path)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	var list []string
	for _, s := range strings.Split(*scopes, ",") {
		if s = strings.TrimSpace(s); s != "" {
			list = append(list, s)
		}
	}
	if err := auth.GrantClient(ctx, db, *id, *tier, list); err != nil {
		return err
	}
	fmt.Println("klien diperbarui:", *id, "tier", *tier)
	return nil
}
