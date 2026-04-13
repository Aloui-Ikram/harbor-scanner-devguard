package translator

import (
	"testing"

	"github.com/l3montree-dev/harbor-scanner-devguard/pkg/devguard"
	"github.com/l3montree-dev/harbor-scanner-devguard/pkg/harbor"
)

func TestMapSeverity(t *testing.T) {
	tests := []struct {
		cvss float32
		want harbor.Severity
	}{
		{0.0, harbor.SevUnknown},
		{0.1, harbor.SevLow},
		{3.9, harbor.SevLow},
		{4.0, harbor.SevMedium},
		{6.9, harbor.SevMedium},
		{7.0, harbor.SevHigh},
		{8.9, harbor.SevHigh},
		{9.0, harbor.SevCritical},
		{10.0, harbor.SevCritical},
	}

	for _, tc := range tests {
		got := MapSeverity(tc.cvss)
		if got != tc.want {
			t.Errorf("MapSeverity(%v) = %q, want %q", tc.cvss, got, tc.want)
		}
	}
}

func TestVEXFiltering(t *testing.T) {
	epss := 0.05
	risk := 7.5

	mkVuln := func(cveID string, state devguard.VulnState, cvss float32) devguard.DependencyVuln {
		return devguard.DependencyVuln{
			ID:                "test-id",
			State:             state,
			CVEID:             cveID,
			ComponentPurl:     "pkg:golang/example.com/lib@1.0.0",
			RawRiskAssessment: &risk,
			CVE: devguard.CVE{
				CVE:         cveID,
				Description: "test vuln",
				CVSS:        cvss,
				EPSS:        &epss,
				Vector:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
			},
		}
	}

	scanResp := &devguard.ScanResponse{
		AmountOpened: 5,
		AmountClosed: 2,
		DependencyVulns: []devguard.DependencyVuln{
			mkVuln("CVE-2024-0001", devguard.VulnStateOpen, 9.8),
			mkVuln("CVE-2024-0002", devguard.VulnStateFixed, 8.0),
			mkVuln("CVE-2024-0003", devguard.VulnStateAccepted, 7.5),
			mkVuln("CVE-2024-0004", devguard.VulnStateFalsePositive, 6.0),
			mkVuln("CVE-2024-0005", devguard.VulnStateOpen, 4.0),
			mkVuln("CVE-2024-0006", devguard.VulnStateMarkedForTransfer, 3.0),
		},
	}

	artifact := harbor.Artifact{
		Repository: "library/test",
		Digest:     "sha256:abc123",
	}

	report := ToHarborReport(scanResp, artifact, "https://devguard.example.com", "myorg")

	// Only "open" and "markedForTransfer" should pass through
	// fixed, accepted, falsePositive are excluded
	if len(report.Vulnerabilities) != 3 {
		t.Fatalf("expected 3 vulnerabilities after VEX filtering, got %d", len(report.Vulnerabilities))
	}

	// Verify the correct CVEs survived
	ids := map[string]bool{}
	for _, v := range report.Vulnerabilities {
		ids[v.ID] = true
	}
	if !ids["CVE-2024-0001"] {
		t.Error("CVE-2024-0001 (open) should be in report")
	}
	if !ids["CVE-2024-0005"] {
		t.Error("CVE-2024-0005 (open) should be in report")
	}
	if !ids["CVE-2024-0006"] {
		t.Error("CVE-2024-0006 (markedForTransfer) should be in report")
	}
	if ids["CVE-2024-0002"] {
		t.Error("CVE-2024-0002 (fixed) should be excluded")
	}
	if ids["CVE-2024-0003"] {
		t.Error("CVE-2024-0003 (accepted) should be excluded")
	}
	if ids["CVE-2024-0004"] {
		t.Error("CVE-2024-0004 (falsePositive) should be excluded")
	}

	// Overall severity should be Critical (from CVE-2024-0001 at 9.8)
	if report.Severity != harbor.SevCritical {
		t.Errorf("report severity = %q, want %q", report.Severity, harbor.SevCritical)
	}
}

func TestVendorAttributes(t *testing.T) {
	epss := 0.042
	risk := 7.3

	scanResp := &devguard.ScanResponse{
		DependencyVulns: []devguard.DependencyVuln{
			{
				ID:                "test-id",
				State:             devguard.VulnStateOpen,
				CVEID:             "CVE-2024-1000",
				ComponentPurl:     "pkg:npm/lodash@4.17.21",
				RawRiskAssessment: &risk,
				CVE: devguard.CVE{
					CVE:         "CVE-2024-1000",
					Description: "prototype pollution",
					CVSS:        7.5,
					EPSS:        &epss,
					Vector:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N",
				},
			},
		},
	}

	artifact := harbor.Artifact{Repository: "team/app", Digest: "sha256:def456"}
	report := ToHarborReport(scanResp, artifact, "https://devguard.example.com", "myorg")

	if len(report.Vulnerabilities) != 1 {
		t.Fatalf("expected 1 vulnerability, got %d", len(report.Vulnerabilities))
	}

	v := report.Vulnerabilities[0]
	attrs := v.VendorAttributes

	if attrs["devguard/risk_score"] != 7.3 {
		t.Errorf("risk_score = %v, want 7.3", attrs["devguard/risk_score"])
	}
	if attrs["devguard/epss"] != 0.042 {
		t.Errorf("epss = %v, want 0.042", attrs["devguard/epss"])
	}
	if attrs["devguard/vex_status"] != "open" {
		t.Errorf("vex_status = %v, want open", attrs["devguard/vex_status"])
	}
	if attrs["devguard/url"] != "https://devguard.example.com/myorg" {
		t.Errorf("url = %v, want https://devguard.example.com/myorg", attrs["devguard/url"])
	}
}

func TestParsePurl(t *testing.T) {
	tests := []struct {
		purl    string
		wantPkg string
		wantVer string
	}{
		{"pkg:npm/lodash@4.17.21", "lodash", "4.17.21"},
		{"pkg:golang/example.com/lib@1.2.3", "example.com/lib", "1.2.3"},
		{"pkg:maven/org.apache/commons-lang3@3.12.0", "org.apache/commons-lang3", "3.12.0"},
		{"pkg:deb/debian/openssl@1.1.1?arch=amd64", "debian/openssl", "1.1.1"},
		{"pkg:npm/@scope/package@2.0.0", "@scope/package", "2.0.0"},
		{"pkg:pypi/requests@2.28.0#subpath", "requests", "2.28.0"},
		{"pkg:apk/alpine/musl", "alpine/musl", ""},
	}

	for _, tc := range tests {
		pkg, ver := parsePurl(tc.purl)
		if pkg != tc.wantPkg || ver != tc.wantVer {
			t.Errorf("parsePurl(%q) = (%q, %q), want (%q, %q)", tc.purl, pkg, ver, tc.wantPkg, tc.wantVer)
		}
	}
}

func TestEmptyScanResponse(t *testing.T) {
	scanResp := &devguard.ScanResponse{}
	artifact := harbor.Artifact{Repository: "lib/test", Digest: "sha256:000"}

	report := ToHarborReport(scanResp, artifact, "", "")

	if len(report.Vulnerabilities) != 0 {
		t.Errorf("expected 0 vulnerabilities, got %d", len(report.Vulnerabilities))
	}
	if report.Severity != harbor.SevUnknown {
		t.Errorf("severity = %q, want %q", report.Severity, harbor.SevUnknown)
	}
}
