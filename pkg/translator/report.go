package translator

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/l3montree-dev/harbor-scanner-devguard/pkg/devguard"
	"github.com/l3montree-dev/harbor-scanner-devguard/pkg/harbor"
)

// ToHarborReport translates DevGuard scan results into a Harbor vulnerability report.
// It applies VEX filtering (excluding fixed/accepted/falsePositive findings) and
// maps severity from CVSS scores.
func ToHarborReport(
	scanResp *devguard.ScanResponse,
	artifact harbor.Artifact,
	devguardURL string,
	orgSlug string,
) *harbor.HarborVulnerabilityReport {
	report := &harbor.HarborVulnerabilityReport{
		GeneratedAt: time.Now().UTC(),
		Artifact:    artifact,
		Scanner:     ScannerInfo(),
		Severity:    harbor.SevUnknown,
	}

	var maxSeverity harbor.Severity
	var vulns []harbor.VulnerabilityItem

	for _, dv := range scanResp.DependencyVulns {
		// VEX filter: exclude non-open vulnerabilities
		if dv.State.IsExcluded() {
			continue
		}

		v := translateVuln(dv, devguardURL, orgSlug)
		vulns = append(vulns, v)

		if severityRank(v.Severity) > severityRank(maxSeverity) {
			maxSeverity = v.Severity
		}
	}

	report.Vulnerabilities = vulns
	if len(vulns) > 0 {
		report.Severity = maxSeverity
	}

	return report
}

// ScannerInfo returns the scanner metadata block for all Harbor responses.
func ScannerInfo() harbor.Scanner {
	return harbor.Scanner{
		Name:    "DevGuard",
		Vendor:  "l3montree",
		Version: "1.0.0",
	}
}

func translateVuln(dv devguard.DependencyVuln, devguardURL, orgSlug string) harbor.VulnerabilityItem {
	sev := MapSeverity(dv.CVE.CVSS)

	pkg, version := parsePurl(dv.ComponentPurl)

	var fixVersion string
	if dv.ComponentFixedVersion != nil {
		fixVersion = *dv.ComponentFixedVersion
	}

	var links []string
	if dv.CVE.References != "" {
		for _, ref := range strings.Split(dv.CVE.References, "\n") {
			ref = strings.TrimSpace(ref)
			if ref != "" {
				links = append(links, ref)
			}
		}
	}

	cvssScore := float64(dv.CVE.CVSS)
	cvss := &harbor.CVSSDetails{
		ScoreV3:  &cvssScore,
		VectorV3: dv.CVE.Vector,
	}

	vendorAttrs := map[string]any{
		"devguard/vex_status": string(dv.State),
	}
	if dv.RawRiskAssessment != nil {
		vendorAttrs["devguard/risk_score"] = *dv.RawRiskAssessment
	}
	if dv.CVE.EPSS != nil {
		vendorAttrs["devguard/epss"] = *dv.CVE.EPSS
	}
	if devguardURL != "" && orgSlug != "" {
		vendorAttrs["devguard/url"] = fmt.Sprintf("%s/%s", strings.TrimRight(devguardURL, "/"), orgSlug)
	}

	return harbor.VulnerabilityItem{
		ID:               dv.CVEID,
		Package:          pkg,
		Version:          version,
		FixVersion:       fixVersion,
		Severity:         sev,
		Description:      dv.CVE.Description,
		Links:            links,
		PreferredCVSS:    cvss,
		VendorAttributes: vendorAttrs,
	}
}

// ToSbomReport builds a Harbor SBOM report. mediaType must be
// "application/spdx+json" (Harbor v2.12+ only stores SPDX accessories) or
// "application/vnd.cyclonedx+json".
func ToSbomReport(sbomBytes []byte, mediaType string, artifact harbor.Artifact) *harbor.HarborSbomReport {
	var sbomData map[string]any
	json.Unmarshal(sbomBytes, &sbomData)

	return &harbor.HarborSbomReport{
		GeneratedAt: time.Now().UTC(),
		Artifact:    artifact,
		Scanner:     ScannerInfo(),
		MediaType:   mediaType,
		SBOM:        sbomData,
	}
}

// BuildAttestation creates an In-Toto-style scan attestation payload.
func BuildAttestation(artifact harbor.Artifact, vulnCount, filteredCount int) map[string]any {
	return map[string]any{
		"_type":         "https://in-toto.io/Statement/v0.1",
		"predicateType": "https://devguard.io/scan/v1",
		"subject": []map[string]any{
			{
				"name":   artifact.Repository,
				"digest": map[string]string{"sha256": strings.TrimPrefix(artifact.Digest, "sha256:")},
			},
		},
		"predicate": map[string]any{
			"scanner":              "DevGuard",
			"scannerVersion":       "1.0.0",
			"timestamp":            time.Now().UTC().Format(time.RFC3339),
			"totalVulnerabilities": vulnCount,
			"reportedAfterVEX":     filteredCount,
		},
	}
}

// MapSeverity converts a CVSS v3 score to a Harbor severity level.
func MapSeverity(cvss float32) harbor.Severity {
	switch {
	case cvss >= 9.0:
		return harbor.SevCritical
	case cvss >= 7.0:
		return harbor.SevHigh
	case cvss >= 4.0:
		return harbor.SevMedium
	case cvss > 0:
		return harbor.SevLow
	default:
		return harbor.SevUnknown
	}
}

// severityRank returns a numeric rank for comparison (higher = more severe).
func severityRank(s harbor.Severity) int {
	switch s {
	case harbor.SevCritical:
		return 5
	case harbor.SevHigh:
		return 4
	case harbor.SevMedium:
		return 3
	case harbor.SevLow:
		return 2
	case harbor.SevNegligible:
		return 1
	default:
		return 0
	}
}

// parsePurl extracts the package name and version from a Package URL.
// Example: "pkg:npm/lodash@4.17.21" → ("lodash", "4.17.21")
func parsePurl(purl string) (name, version string) {
	// strip scheme "pkg:"
	s := purl
	if idx := strings.Index(s, ":"); idx >= 0 {
		s = s[idx+1:]
	}
	// strip type "npm/"
	if idx := strings.Index(s, "/"); idx >= 0 {
		s = s[idx+1:]
	}
	// strip qualifiers "?..."
	if idx := strings.Index(s, "?"); idx >= 0 {
		s = s[:idx]
	}
	// strip subpath "#..."
	if idx := strings.Index(s, "#"); idx >= 0 {
		s = s[:idx]
	}
	// split name@version
	if idx := strings.LastIndex(s, "@"); idx >= 0 {
		return s[:idx], s[idx+1:]
	}
	return s, ""
}
