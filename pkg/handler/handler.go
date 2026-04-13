package handler

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/l3montree-dev/harbor-scanner-devguard/pkg/config"
	"github.com/l3montree-dev/harbor-scanner-devguard/pkg/devguard"
	"github.com/l3montree-dev/harbor-scanner-devguard/pkg/harbor"
	"github.com/l3montree-dev/harbor-scanner-devguard/pkg/scanner"
	"github.com/l3montree-dev/harbor-scanner-devguard/pkg/store"
	"github.com/l3montree-dev/harbor-scanner-devguard/pkg/translator"
)

// Handlers holds dependencies for the Harbor scanner adapter HTTP handlers.
type Handlers struct {
	Cfg            config.Config
	Store          *store.Store
	DevguardClient *devguard.Client
}

// GetMetadata handles GET /api/v1/metadata
func (h *Handlers) GetMetadata(w http.ResponseWriter, r *http.Request) {
	meta := harbor.ScannerAdapterMetadata{
		Scanner: translator.ScannerInfo(),
		Capabilities: []harbor.ScannerCapability{
			{
				Type: "vulnerability",
				ConsumesMIMETypes: []string{
					"application/vnd.oci.image.manifest.v1+json",
					"application/vnd.docker.distribution.manifest.v2+json",
				},
				ProducesMIMETypes: []string{
					"application/vnd.security.vulnerability.report; version=1.1",
				},
			},
			{
				Type: "sbom",
				ConsumesMIMETypes: []string{
					"application/vnd.oci.image.manifest.v1+json",
					"application/vnd.docker.distribution.manifest.v2+json",
				},
				ProducesMIMETypes: []string{
					"application/vnd.security.sbom.report+json; version=1.0",
				},
				AdditionalAttributes: map[string]any{
					"sbom_media_types": []string{
						"application/vnd.cyclonedx+json",
					},
				},
			},
		},
		Properties: map[string]string{
			"harbor.scanner-adapter/scanner-type": "os-package-vulnerability",
		},
	}

	writeJSON(w, http.StatusOK, meta)
}

// AcceptScanRequest handles POST /api/v1/scan
func (h *Handlers) AcceptScanRequest(w http.ResponseWriter, r *http.Request) {
	var req harbor.ScanRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}

	if req.Artifact.Repository == "" || req.Artifact.Digest == "" {
		writeError(w, http.StatusUnprocessableEntity, "artifact.repository and artifact.digest are required")
		return
	}

	scanID := uuid.New().String()
	h.Store.Create(scanID)

	// Extract authorization for image pull, then discard the request body
	authorization := req.Registry.Authorization

	slog.Info("scan accepted",
		"scan_id", scanID,
		"repository", req.Artifact.Repository,
		"digest", req.Artifact.Digest,
	)

	go h.runScan(scanID, req, authorization)

	writeJSON(w, http.StatusAccepted, harbor.ScanResponse{ID: scanID})
}

// GetScanReport handles GET /api/v1/scan/{scan_request_id}/report
func (h *Handlers) GetScanReport(w http.ResponseWriter, r *http.Request) {
	scanID := chi.URLParam(r, "scan_request_id")

	job := h.Store.Get(scanID)
	if job == nil {
		writeError(w, http.StatusNotFound, "scan request not found")
		return
	}

	switch job.Status {
	case store.JobPending:
		w.Header().Set("Refresh-After", "5")
		w.WriteHeader(http.StatusFound)
	case store.JobFinished:
		writeJSON(w, http.StatusOK, job.Report)
	case store.JobFailed:
		writeError(w, http.StatusInternalServerError, job.Error)
	}
}

// Healthz handles GET /probe/healthz
func (h *Handlers) Healthz(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusOK)
	fmt.Fprint(w, "ok")
}

// Readyz handles GET /probe/readyz
func (h *Handlers) Readyz(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusOK)
	fmt.Fprint(w, "ok")
}

// runScan is the background goroutine that performs the actual scanning work.
func (h *Handlers) runScan(scanID string, req harbor.ScanRequest, authorization string) {
	registryURL := req.Registry.URL

	// Step 1: Pull image and generate CycloneDX SBOM
	sbomBytes, err := scanner.GenerateSBOM(
		context.Background(),
		registryURL,
		req.Artifact.Repository,
		req.Artifact.Digest,
		authorization,
	)
	// Drop the authorization token immediately after use
	authorization = ""
	if err != nil {
		slog.Error("scan failed: SBOM generation", "scan_id", scanID, "err", err)
		h.Store.Fail(scanID, "SBOM generation failed: "+err.Error())
		return
	}

	// Step 2: Derive DevGuard asset mapping from Harbor repository path
	project, asset := splitRepository(req.Artifact.Repository)
	assetName := fmt.Sprintf("%s/%s/%s", h.Cfg.DevGuardOrgSlug, project, asset)
	assetRef := req.Artifact.Digest

	// Step 3: Upload SBOM to DevGuard (synchronous — returns findings inline)
	slog.Info("uploading SBOM to DevGuard", "scan_id", scanID, "asset", assetName)
	scanResp, err := h.DevguardClient.UploadSBOM(sbomBytes, assetName, assetRef)
	if err != nil {
		slog.Error("scan failed: DevGuard upload", "scan_id", scanID, "err", err)
		h.Store.Fail(scanID, "DevGuard scan failed: "+err.Error())
		return
	}

	// Step 4: Translate to Harbor report (with VEX filtering)
	report := translator.ToHarborReport(scanResp, req.Artifact, h.Cfg.DevGuardAPIURL, h.Cfg.DevGuardOrgSlug)

	slog.Info("scan complete",
		"scan_id", scanID,
		"total_findings", len(scanResp.DependencyVulns),
		"reported_findings", len(report.Vulnerabilities),
	)

	h.Store.Complete(scanID, report)
}

// splitRepository splits a Harbor repository path into project and asset.
// "library/mongo" → ("library", "mongo")
// "team/sub/app" → ("team", "sub/app")
func splitRepository(repo string) (project, asset string) {
	idx := strings.Index(repo, "/")
	if idx < 0 {
		return repo, repo
	}
	return repo[:idx], repo[idx+1:]
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, harbor.ErrorResponse{
		Error: harbor.Error{Message: msg},
	})
}
