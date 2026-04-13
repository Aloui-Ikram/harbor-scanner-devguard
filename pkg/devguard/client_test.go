package devguard

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestUploadSBOM_Success(t *testing.T) {
	expectedResp := ScanResponse{
		AmountOpened: 2,
		AmountClosed: 1,
		DependencyVulns: []DependencyVuln{
			{
				State: VulnStateOpen,
				CVEID: "CVE-2024-1234",
				CVE: CVE{
					CVE:  "CVE-2024-1234",
					CVSS: 7.5,
				},
				ComponentPurl: "pkg:npm/example@1.0.0",
			},
		},
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Auto-provision requests (project + asset creation) — return 200
		if r.URL.Path == "/api/v1/organizations/myorg/projects/" ||
			r.URL.Path == "/api/v1/organizations/myorg/projects/myproject/assets/" {
			w.WriteHeader(http.StatusOK)
			w.Write([]byte(`{}`))
			return
		}

		// Verify scan request
		if r.Method != http.MethodPost {
			t.Errorf("expected POST, got %s", r.Method)
		}
		if r.URL.Path != "/api/v1/scan/" {
			t.Errorf("expected /api/v1/scan/, got %s", r.URL.Path)
		}
		if r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("expected application/json content type, got %s", r.Header.Get("Content-Type"))
		}
		if r.Header.Get("X-Asset-Name") != "myorg/myproject/myasset" {
			t.Errorf("expected X-Asset-Name=myorg/myproject/myasset, got %s", r.Header.Get("X-Asset-Name"))
		}
		if r.Header.Get("X-Asset-Ref") != "sha256:abc" {
			t.Errorf("expected X-Asset-Ref=sha256:abc, got %s", r.Header.Get("X-Asset-Ref"))
		}
		if r.Header.Get("X-Fingerprint") == "" {
			t.Error("expected X-Fingerprint header to be set")
		}
		if r.Header.Get("Signature") == "" {
			t.Error("expected Signature header to be set")
		}
		if r.Header.Get("Signature-Input") == "" {
			t.Error("expected Signature-Input header to be set")
		}

		// Read body to confirm SBOM was sent
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatalf("reading body: %v", err)
		}
		if string(body) != `{"fake":"sbom"}` {
			t.Errorf("unexpected body: %s", string(body))
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(expectedResp)
	}))
	defer server.Close()

	// Generate a valid test ECDSA P-256 private key in hex
	// This is a well-known test key — never use in production
	testToken := "c6b506a1a685c10c4c2567a4e0da3b8cb08a5c5ad9b44e10c34294885618c1a1"

	client, err := NewClient(server.URL, testToken)
	if err != nil {
		t.Fatalf("creating client: %v", err)
	}

	resp, err := client.UploadSBOM(
		[]byte(`{"fake":"sbom"}`),
		"myorg/myproject/myasset",
		"sha256:abc",
	)
	if err != nil {
		t.Fatalf("UploadSBOM: %v", err)
	}

	if resp.AmountOpened != 2 {
		t.Errorf("AmountOpened = %d, want 2", resp.AmountOpened)
	}
	if len(resp.DependencyVulns) != 1 {
		t.Fatalf("expected 1 vuln, got %d", len(resp.DependencyVulns))
	}
	if resp.DependencyVulns[0].CVEID != "CVE-2024-1234" {
		t.Errorf("CVEID = %q, want CVE-2024-1234", resp.DependencyVulns[0].CVEID)
	}
}

func TestUploadSBOM_ServerError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Auto-provision requests — return OK
		if r.URL.Path != "/api/v1/scan/" {
			w.WriteHeader(http.StatusOK)
			w.Write([]byte(`{}`))
			return
		}
		w.WriteHeader(http.StatusInternalServerError)
		w.Write([]byte(`{"error":"internal"}`))
	}))
	defer server.Close()

	testToken := "c6b506a1a685c10c4c2567a4e0da3b8cb08a5c5ad9b44e10c34294885618c1a1"

	client, err := NewClient(server.URL, testToken)
	if err != nil {
		t.Fatalf("creating client: %v", err)
	}

	_, err = client.UploadSBOM([]byte(`{}`), "org/proj/asset", "sha256:def")
	if err == nil {
		t.Fatal("expected error for 500 response")
	}
}

func TestUploadSBOM_InvalidURL(t *testing.T) {
	_, err := NewClient("://bad-url", "abc")
	if err == nil {
		t.Fatal("expected error for invalid URL")
	}
}

func TestHexTokenToECDSA_Invalid(t *testing.T) {
	_, _, err := hexTokenToECDSA("not-hex")
	if err == nil {
		t.Fatal("expected error for invalid hex token")
	}
}
