package devguard

import (
	"time"
)

// ScanResponse is returned by POST /api/v1/scan/.
// Source: devguard/dtos/scan_dto.go:17-21
type ScanResponse struct {
	AmountOpened    int              `json:"amountOpened"`
	AmountClosed    int              `json:"amountClosed"`
	DependencyVulns []DependencyVuln `json:"dependencyVulns"`
}

// DependencyVuln represents a single vulnerability finding.
// Source: devguard/dtos/dependency_vuln_dto.go:88-113
// We only model fields we consume; the JSON decoder ignores the rest.
type DependencyVuln struct {
	ID                    string    `json:"id"`
	State                 VulnState `json:"state"`
	CVE                   CVE       `json:"cve"`
	CVEID                 string    `json:"cveID"`
	ComponentPurl         string    `json:"componentPurl"`
	ComponentFixedVersion *string   `json:"componentFixedVersion"`
	RawRiskAssessment     *float64  `json:"rawRiskAssessment"`
	RiskAssessment        *int      `json:"riskAssessment"`
	CreatedAt             time.Time `json:"createdAt"`
	LastDetected          time.Time `json:"lastDetected"`
}

// VulnState represents the lifecycle state of a vulnerability.
// Source: devguard/dtos/dependency_vuln_dto.go:62-69
type VulnState string

const (
	VulnStateOpen              VulnState = "open"
	VulnStateFixed             VulnState = "fixed"
	VulnStateAccepted          VulnState = "accepted"
	VulnStateFalsePositive     VulnState = "falsePositive"
	VulnStateMarkedForTransfer VulnState = "markedForTransfer"
)

// IsExcluded returns true if the vulnerability should be filtered out of
// the Harbor report (VEX filtering per requirement #4e/#4f).
func (s VulnState) IsExcluded() bool {
	switch s {
	case VulnStateFixed, VulnStateAccepted, VulnStateFalsePositive:
		return true
	default:
		return false
	}
}

// CVE holds CVE metadata including severity scores and threat intelligence.
// Source: devguard/dtos/dependency_vuln_dto.go:40-59
type CVE struct {
	CVE              string      `json:"cve"`
	Description      string      `json:"description"`
	CVSS             float32     `json:"cvss"`
	EPSS             *float64    `json:"epss"`
	Percentile       *float32    `json:"percentile"`
	Vector           string      `json:"vector"`
	Risk             RiskMetrics `json:"risk"`
	References       string      `json:"references"`
	DatePublished    time.Time   `json:"datePublished"`
	DateLastModified time.Time   `json:"dateLastModified"`
}

// RiskMetrics holds DevGuard's enriched risk scoring.
// Source: devguard/dtos/cve_obj.go:20-25
type RiskMetrics struct {
	BaseScore                            float64 `json:"baseScore"`
	WithEnvironment                      float64 `json:"withEnvironment"`
	WithThreatIntelligence               float64 `json:"withThreatIntelligence"`
	WithEnvironmentAndThreatIntelligence float64 `json:"withEnvironmentAndThreatIntelligence"`
}
