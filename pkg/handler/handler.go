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

const (
	mimeVulnReport = "application/vnd.security.vulnerability.report; version=1.1"
	mimeSBOMReport = "application/vnd.security.sbom.report+json; version=1.0"
)

// Handlers holds dependencies for the Harbor scanner adapter HTTP handlers.
type Handlers struct {
	Cfg            config.Config
	Store          *store.Store
	DevguardClient *devguard.Client
}

// GetMetadata handles GET /api/v1/metadata
func (h *Handlers) GetMetadata(w http.ResponseWriter, r *http.Request) {
	capabilities := []harbor.ScannerCapability{
		{
			Type: "vulnerability",
			ConsumesMIMETypes: []string{
				"application/vnd.oci.image.manifest.v1+json",
				"application/vnd.docker.distribution.manifest.v2+json",
			},
			ProducesMIMETypes: []string{
				mimeVulnReport,
			},
		},
	}

	if h.Cfg.EnableSBOMCapability {
		capabilities = append(capabilities, harbor.ScannerCapability{
			Type: "sbom",
			ConsumesMIMETypes: []string{
				"application/vnd.oci.image.manifest.v1+json",
				"application/vnd.docker.distribution.manifest.v2+json",
			},
			ProducesMIMETypes: []string{
				mimeSBOMReport,
			},
			AdditionalAttributes: map[string]any{
				"sbom_media_types": []string{
					"application/spdx+json",
				},
			},
		})
	}

	meta := harbor.ScannerAdapterMetadata{
		Scanner:      translator.ScannerInfo(),
		Capabilities: capabilities,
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
// Returns vulnerability report or SBOM report depending on Accept header.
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
		accept := r.Header.Get("Accept")
		if strings.Contains(accept, "sbom") && job.SBOMReport != nil {
			w.Header().Set("Content-Type", mimeSBOMReport)
			w.WriteHeader(http.StatusOK)
			json.NewEncoder(w).Encode(job.SBOMReport)
		} else {
			w.Header().Set("Content-Type", mimeVulnReport)
			w.WriteHeader(http.StatusOK)
			json.NewEncoder(w).Encode(job.Report)
		}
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

	// Step 1: Pull image and generate SBOM in both CycloneDX (for DevGuard)
	// and SPDX (for Harbor — v2.12 only stores SPDX accessory artifacts).
	sboms, err := scanner.GenerateSBOM(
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
	sbomBytes := sboms.CycloneDX

	// Step 2: Derive DevGuard asset mapping from Harbor repository path
	project, asset := splitRepository(req.Artifact.Repository)
	assetName := fmt.Sprintf("%s/%s/%s", h.Cfg.DevGuardOrgSlug, project, asset)
	assetRef := req.Artifact.Digest
	artifactPurl := "pkg:devguard/" + assetName

	// Step 3: Upload SBOM to DevGuard (synchronous — returns findings inline)
	slog.Info("uploading SBOM to DevGuard", "scan_id", scanID, "asset", assetName)
	scanResp, err := h.DevguardClient.UploadSBOM(sbomBytes, assetName, assetRef)
	if err != nil {
		slog.Error("scan failed: DevGuard upload", "scan_id", scanID, "err", err)
		h.Store.Fail(scanID, "DevGuard scan failed: "+err.Error())
		return
	}

	// Step 4: Fetch VEX document from DevGuard (non-fatal if unavailable)
	vexDoc, err := h.DevguardClient.FetchVEX(
		h.Cfg.DevGuardOrgSlug, project, asset, assetRef, artifactPurl,
	)
	if err != nil {
		slog.Warn("VEX fetch failed (non-fatal)", "scan_id", scanID, "err", err)
	} else {
		slog.Info("VEX document fetched", "scan_id", scanID)
	}

	// Step 5: Translate to Harbor vulnerability report (with VEX filtering)
	vulnReport := translator.ToHarborReport(scanResp, req.Artifact, h.Cfg.DevGuardAPIURL, h.Cfg.DevGuardOrgSlug)

	// Include VEX document in vulnerability report vendor_attributes if available
	if vexDoc != nil && len(vulnReport.Vulnerabilities) > 0 {
		for i := range vulnReport.Vulnerabilities {
			if vulnReport.Vulnerabilities[i].VendorAttributes == nil {
				vulnReport.Vulnerabilities[i].VendorAttributes = map[string]any{}
			}
			vulnReport.Vulnerabilities[i].VendorAttributes["devguard/vex_available"] = true
		}
	}

	// Step 6: Build SBOM report for Harbor (SPDX — Harbor v2.12 only handles SPDX accessories)
	sbomReport := translator.ToSbomReport(sboms.SPDX, "application/spdx+json", req.Artifact)

	// Step 7: Cosign-sign the SBOM and create attestation in DevGuard (non-fatal)
	attestation := translator.BuildAttestation(
		req.Artifact,
		len(scanResp.DependencyVulns),
		len(vulnReport.Vulnerabilities),
	)

	sbomSig, sigFingerprint, err := h.DevguardClient.SignSBOM(sbomBytes)
	if err != nil {
		slog.Warn("SBOM signing failed (non-fatal)", "scan_id", scanID, "err", err)
		// Fall back to unsigned attestation
		if err := h.DevguardClient.CreateAttestation(assetName, assetRef, attestation); err != nil {
			slog.Warn("attestation upload failed (non-fatal)", "scan_id", scanID, "err", err)
		} else {
			slog.Info("attestation created (unsigned)", "scan_id", scanID)
		}
	} else {
		slog.Info("SBOM signed with Cosign", "scan_id", scanID, "fingerprint", sigFingerprint)
		if err := h.DevguardClient.CreateSignedAttestation(assetName, assetRef, attestation, sbomSig, sigFingerprint); err != nil {
			slog.Warn("signed attestation upload failed (non-fatal)", "scan_id", scanID, "err", err)
		} else {
			slog.Info("signed attestation created in DevGuard", "scan_id", scanID)
		}
	}

	slog.Info("scan complete",
		"scan_id", scanID,
		"total_findings", len(scanResp.DependencyVulns),
		"reported_findings", len(vulnReport.Vulnerabilities),
		"sbom_size", len(sbomBytes),
		"vex_available", vexDoc != nil,
	)

	h.Store.Complete(scanID, vulnReport, sbomReport)
}

// splitRepository splits a Harbor repository path into project and asset.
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
