package main

import (
	"context"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/l3montree-dev/harbor-scanner-devguard/pkg/config"
	"github.com/l3montree-dev/harbor-scanner-devguard/pkg/devguard"
	"github.com/l3montree-dev/harbor-scanner-devguard/pkg/handler"
	"github.com/l3montree-dev/harbor-scanner-devguard/pkg/store"
)

func main() {
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{
		Level: slog.LevelInfo,
	})))

	cfg, err := config.Load()
	if err != nil {
		slog.Error("failed to load config", "err", err)
		os.Exit(1)
	}

	dc, err := devguard.NewClient(cfg.DevGuardAPIURL, cfg.DevGuardAPIToken)
	if err != nil {
		slog.Error("failed to create DevGuard client", "err", err)
		os.Exit(1)
	}

	jobStore := store.New()
	h := &handler.Handlers{
		Cfg:            cfg,
		Store:          jobStore,
		DevguardClient: dc,
	}
	router := handler.NewRouter(h)

	srv := &http.Server{
		Addr:         cfg.ListenAddr,
		Handler:      router,
		ReadTimeout:  30 * time.Second,
		WriteTimeout: 300 * time.Second, // long — scan reports can take time
		IdleTimeout:  60 * time.Second,
	}

	// Graceful shutdown
	done := make(chan os.Signal, 1)
	signal.Notify(done, os.Interrupt, syscall.SIGTERM)

	go func() {
		slog.Info("starting harbor-scanner-devguard", "addr", cfg.ListenAddr)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			slog.Error("server error", "err", err)
			os.Exit(1)
		}
	}()

	<-done
	slog.Info("shutting down")

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	if err := srv.Shutdown(ctx); err != nil {
		slog.Error("shutdown error", "err", err)
	}
}
