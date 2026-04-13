package harbor

import "time"

// --- Metadata (spec lines 196–265) ---

type Scanner struct {
	Name    string `json:"name"`
	Vendor  string `json:"vendor"`
	Version string `json:"version"`
}

type ScannerCapability struct {
	Type                 string         `json:"type,omitempty"`
	ConsumesMIMETypes    []string       `json:"consumes_mime_types"`
	ProducesMIMETypes    []string       `json:"produces_mime_types"`
	AdditionalAttributes map[string]any `json:"additional_attributes,omitempty"`
}

type ScannerAdapterMetadata struct {
	Scanner      Scanner             `json:"scanner"`
	Capabilities []ScannerCapability `json:"capabilities"`
	Properties   map[string]string   `json:"properties,omitempty"`
}

// --- Scan Request / Response (spec lines 331–389) ---

type Registry struct {
	URL           string `json:"url"`
	Authorization string `json:"authorization,omitempty"`
}

type Artifact struct {
	Repository string `json:"repository"`
	Digest     string `json:"digest"`
	Tag        string `json:"tag,omitempty"`
	MIMEType   string `json:"mime_type,omitempty"`
}

type SbomParameters struct {
	SBOMMediaTypes []string `json:"sbom_media_types,omitempty"`
}

type ScanRequestCapability struct {
	Type              string          `json:"type"`
	ProducesMIMETypes []string        `json:"produces_mime_types,omitempty"`
	Parameters        *SbomParameters `json:"parameters,omitempty"`
}

type ScanRequest struct {
	Registry            Registry                `json:"registry"`
	Artifact            Artifact                `json:"artifact"`
	EnabledCapabilities []ScanRequestCapability  `json:"enabled_capabilities,omitempty"`
}

type ScanResponse struct {
	ID string `json:"id"`
}

// --- Vulnerability Report (spec lines 434–505) ---

type Severity string

const (
	SevUnknown    Severity = "Unknown"
	SevNegligible Severity = "Negligible"
	SevLow        Severity = "Low"
	SevMedium     Severity = "Medium"
	SevHigh       Severity = "High"
	SevCritical   Severity = "Critical"
)

type CVSSDetails struct {
	ScoreV3  *float64 `json:"score_v3,omitempty"`
	ScoreV2  *float64 `json:"score_v2,omitempty"`
	VectorV3 string   `json:"vector_v3,omitempty"`
	VectorV2 string   `json:"vector_v2,omitempty"`
}

type VulnerabilityItem struct {
	ID               string         `json:"id"`
	Package          string         `json:"package"`
	Version          string         `json:"version"`
	FixVersion       string         `json:"fix_version,omitempty"`
	Severity         Severity       `json:"severity"`
	Description      string         `json:"description,omitempty"`
	Links            []string       `json:"links,omitempty"`
	PreferredCVSS    *CVSSDetails   `json:"preferred_cvss,omitempty"`
	CWEIDs           []string       `json:"cwe_ids,omitempty"`
	VendorAttributes map[string]any `json:"vendor_attributes,omitempty"`
}

type HarborVulnerabilityReport struct {
	GeneratedAt     time.Time           `json:"generated_at"`
	Artifact        Artifact            `json:"artifact"`
	Scanner         Scanner             `json:"scanner"`
	Severity        Severity            `json:"severity"`
	Vulnerabilities []VulnerabilityItem `json:"vulnerabilities"`
}

// --- SBOM Report (spec lines 531–555) ---

type HarborSbomReport struct {
	GeneratedAt      time.Time      `json:"generated_at"`
	Artifact         Artifact       `json:"artifact"`
	Scanner          Scanner        `json:"scanner"`
	VendorAttributes map[string]any `json:"vendor_attributes,omitempty"`
	MediaType        string         `json:"media_type"`
	SBOM             map[string]any `json:"sbom"`
}

// --- Error (spec lines 556–566) ---

type Error struct {
	Message string `json:"message"`
}

type ErrorResponse struct {
	Error Error `json:"error"`
}
