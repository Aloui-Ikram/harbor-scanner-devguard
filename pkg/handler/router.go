package handler

import (
	"log/slog"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
)

// NewRouter creates the chi router with all Harbor scanner adapter routes.
func NewRouter(h *Handlers) chi.Router {
	r := chi.NewRouter()

	r.Use(middleware.Recoverer)
	r.Use(middleware.RequestID)
	r.Use(requestLogger)

	// Bearer token auth if configured
	if h.Cfg.AdapterBearerToken != "" {
		r.Use(bearerAuth(h.Cfg.AdapterBearerToken))
	}

	// Health probes (outside auth — k8s needs unauthenticated access)
	r.Get("/probe/healthz", h.Healthz)
	r.Get("/probe/readyz", h.Readyz)

	// Harbor scanner adapter API v1
	r.Route("/api/v1", func(r chi.Router) {
		r.Get("/metadata", h.GetMetadata)
		r.Post("/scan", h.AcceptScanRequest)
		r.Get("/scan/{scan_request_id}/report", h.GetScanReport)
	})

	return r
}

// bearerAuth is middleware that validates the Authorization header against
// the configured shared secret.
func bearerAuth(expected string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Skip auth for health probes
			if strings.HasPrefix(r.URL.Path, "/probe/") {
				next.ServeHTTP(w, r)
				return
			}

			auth := r.Header.Get("Authorization")
			token := strings.TrimPrefix(auth, "Bearer ")
			if token == auth || token != expected {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

// requestLogger logs each incoming request using slog.
func requestLogger(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		slog.Info("request",
			"method", r.Method,
			"path", r.URL.Path,
			"remote", r.RemoteAddr,
		)
		next.ServeHTTP(w, r)
	})
}
