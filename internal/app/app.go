// Package app merakit seluruh modul layanan menjadi satu handler HTTP.
package app

import (
	"context"
	"net/http"
	"time"

	"github.com/KimoonTheCreator/exportyaks-core/api/openapi"
	"github.com/KimoonTheCreator/exportyaks-core/internal/auth"
	"github.com/KimoonTheCreator/exportyaks-core/internal/config"
	"github.com/KimoonTheCreator/exportyaks-core/internal/domain"
	"github.com/KimoonTheCreator/exportyaks-core/internal/httpx"
	"github.com/KimoonTheCreator/exportyaks-core/internal/store"
)

// Version diisi saat build lewat -ldflags.
var Version = "dev"

// New merakit layanan. Urutan lapisan: pemulihan panik, ID permintaan, log
// akses, kompresi, identifikasi kredensial, lalu pembatasan laju.
func New(ctx context.Context, cfg config.Config, db *store.DB) (http.Handler, error) {
	authSvc, err := auth.NewService(ctx, cfg, db)
	if err != nil {
		return nil, err
	}
	domainSvc := domain.NewService(db, authSvc)
	authSvc.AddDeleter(domainSvc)

	mux := http.NewServeMux()
	openapi.Mount(mux)
	mux.HandleFunc("GET /api/v1/health", healthHandler(db, cfg.ServiceID))
	authSvc.Routes(mux)
	domainSvc.Routes(mux)

	trusted, err := httpx.ParseCIDRs(cfg.TrustedProxies)
	if err != nil {
		return nil, err
	}
	publicLim := httpx.NewLimiter(cfg.RatePublicPerMin, time.Minute)
	keyLim := httpx.NewLimiter(cfg.RateKeyPerMin, time.Minute)
	userLim := httpx.NewLimiter(cfg.RateUserPerMin, time.Minute)

	return httpx.Chain(mux,
		httpx.Recover(),
		httpx.RequestID(),
		httpx.AccessLog(),
		httpx.Compress(),
		httpx.LimitInFlight(cfg.MaxInFlight, "/api/v1/health"),
		authSvc.Identify,
		httpx.RateLimit(trusted, cfg.ILCoreHMACKey, publicLim, keyLim, userLim),
	), nil
}

func healthHandler(db *store.DB, serviceID string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := db.Read.PingContext(r.Context()); err != nil {
			httpx.Write(w, httpx.Unavailable("Basis data belum siap"))
			return
		}
		httpx.JSON(w, http.StatusOK, map[string]string{
			"status":  "ok",
			"service": serviceID,
			"version": Version,
			"time":    time.Now().UTC().Format(time.RFC3339),
		})
	}
}
