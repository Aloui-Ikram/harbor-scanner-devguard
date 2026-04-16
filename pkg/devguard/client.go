package devguard

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/yaronf/httpsign"
)

// Client talks to the DevGuard API.
type Client struct {
	httpClient *http.Client
	apiURL     *url.URL
	token      string // hex-encoded ECDSA P-256 private key
}

// NewClient creates a DevGuard API client.
func NewClient(apiURL, token string) (*Client, error) {
	u, err := url.Parse(apiURL)
	if err != nil {
		return nil, fmt.Errorf("invalid DEVGUARD_API_URL: %w", err)
	}
	return &Client{
		httpClient: &http.Client{},
		apiURL:     u,
		token:      token,
	}, nil
}

// UploadSBOM posts a CycloneDX SBOM to DevGuard and returns findings synchronously.
// assetName is "{org}/{project}/{asset}", assetRef is the version/digest reference.
// It auto-creates the project and asset in DevGuard if they don't exist.
func (c *Client) UploadSBOM(sbomJSON []byte, assetName, assetRef string) (*ScanResponse, error) {
	// Auto-provision project and asset before uploading
	parts := strings.SplitN(assetName, "/", 3)
	if len(parts) == 3 {
		org, project, asset := parts[0], parts[1], parts[2]
		if err := c.ensureProjectAndAsset(org, project, asset); err != nil {
			slog.Warn("auto-provision failed (may already exist)", "err", err)
		}
	}

	endpoint := c.apiURL.JoinPath("/api/v1/scan/").String()

	req, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(sbomJSON))
	if err != nil {
		return nil, fmt.Errorf("creating request: %w", err)
	}

	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Asset-Name", assetName)
	req.Header.Set("X-Asset-Ref", assetRef)
	req.Header.Set("X-Tag", "1")
	req.Header.Set("X-Origin", "harbor-scanner-adapter")

	if err := signRequest(c.token, req); err != nil {
		return nil, fmt.Errorf("signing request: %w", err)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("executing request: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("reading response body: %w", err)
	}

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("devguard returned %d: %s", resp.StatusCode, string(body))
	}

	var scanResp ScanResponse
	if err := json.Unmarshal(body, &scanResp); err != nil {
		return nil, fmt.Errorf("decoding scan response: %w", err)
	}
	return &scanResp, nil
}

// ensureProjectAndAsset creates the project and asset in DevGuard if they don't exist.
// Errors are non-fatal — 409 Conflict means it already exists.
func (c *Client) ensureProjectAndAsset(org, project, asset string) error {
	// Create project (ignore 409 = already exists)
	if err := c.createResource(
		fmt.Sprintf("/api/v1/organizations/%s/projects/", org),
		map[string]string{"name": project, "slug": project},
	); err != nil {
		slog.Warn("project auto-create failed", "project", project, "err", err)
	}

	// Create asset (ignore 409 = already exists)
	if err := c.createResource(
		fmt.Sprintf("/api/v1/organizations/%s/projects/%s/assets/", org, project),
		map[string]string{
			"name":                       asset,
			"slug":                       asset,
			"type":                       "container",
			"confidentialityRequirement": "high",
			"integrityRequirement":       "high",
			"availabilityRequirement":    "high",
		},
	); err != nil {
		slog.Warn("asset auto-create failed", "asset", asset, "err", err)
	}

	return nil
}

// createResource sends a signed POST to create a DevGuard resource.
// Returns nil on success or 409 (already exists).
func (c *Client) createResource(path string, body map[string]string) error {
	jsonBody, err := json.Marshal(body)
	if err != nil {
		return err
	}

	endpoint := c.apiURL.JoinPath(path).String()
	req, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(jsonBody))
	if err != nil {
		return err
	}

	req.Header.Set("Content-Type", "application/json")
	if err := signRequest(c.token, req); err != nil {
		return err
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	// 200 = created, 409 = already exists — both are fine
	if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusConflict {
		return nil
	}

	respBody, _ := io.ReadAll(resp.Body)
	return fmt.Errorf("create %s returned %d: %s", path, resp.StatusCode, string(respBody))
}

// FetchVEX retrieves the VEX document for a scanned artifact from DevGuard.
// Returns nil if VEX is not available (non-fatal).
func (c *Client) FetchVEX(org, project, asset, ref, artifactName string) (map[string]any, error) {
	// DevGuard stores refs with dashes instead of colons in the slug
	refSlug := strings.ReplaceAll(ref, ":", "-")

	path := fmt.Sprintf("/api/v1/organizations/%s/projects/%s/assets/%s/refs/%s/artifacts/%s/vex.json/",
		org, project, asset, refSlug, url.PathEscape(artifactName))

	endpoint := c.apiURL.JoinPath(path).String()
	req, err := http.NewRequest(http.MethodGet, endpoint, http.NoBody)
	if err != nil {
		return nil, err
	}

	if err := signRequest(c.token, req); err != nil {
		return nil, err
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("VEX fetch returned %d", resp.StatusCode)
	}

	var vex map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&vex); err != nil {
		return nil, err
	}
	return vex, nil
}

// CreateAttestation uploads a scan attestation to DevGuard, recording
// that this image was scanned and providing the scan summary as proof.
func (c *Client) CreateAttestation(assetName, assetRef string, attestation map[string]any) error {
	jsonBody, err := json.Marshal(attestation)
	if err != nil {
		return err
	}

	endpoint := c.apiURL.JoinPath("/api/v1/attestations/").String()
	req, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(jsonBody))
	if err != nil {
		return err
	}

	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Asset-Name", assetName)
	req.Header.Set("X-Asset-Ref", assetRef)
	req.Header.Set("X-Predicate-Type", "https://devguard.io/scan/v1")
	req.Header.Set("X-Artifact-Name", "pkg:devguard/"+assetName)

	if err := signRequest(c.token, req); err != nil {
		return err
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("attestation upload returned %d: %s", resp.StatusCode, string(body))
	}

	return nil
}

// SignSBOM creates a Cosign-compatible signature over the SBOM content using
// the adapter's ECDSA P-256 key (the same PAT key). Returns the signature
// as a hex-encoded string plus the public key fingerprint.
func (c *Client) SignSBOM(sbomBytes []byte) (signature, fingerprint string, err error) {
	privKey, pubKey, err := hexTokenToECDSA(c.token)
	if err != nil {
		return "", "", fmt.Errorf("parsing token for signing: %w", err)
	}

	// Compute SHA-256 digest of the SBOM
	digest := sha256.Sum256(sbomBytes)

	// Sign the digest with ECDSA P-256
	r, s, err := ecdsa.Sign(rand.Reader, &privKey, digest[:])
	if err != nil {
		return "", "", fmt.Errorf("ECDSA signing failed: %w", err)
	}

	// Encode signature as hex (r || s)
	sigBytes := append(r.Bytes(), s.Bytes()...)
	signature = hex.EncodeToString(sigBytes)

	// Compute fingerprint of the public key
	pubKeyHex := hex.EncodeToString(pubKey.X.Bytes()) + hex.EncodeToString(pubKey.Y.Bytes())
	fingerprint = sha256Hex(pubKeyHex)

	return signature, fingerprint, nil
}

// CreateSignedAttestation uploads a Cosign-signed scan attestation to DevGuard.
// The attestation includes the SBOM digest, ECDSA signature, and scan summary.
func (c *Client) CreateSignedAttestation(assetName, assetRef string, attestation map[string]any, sbomSignature, signerFingerprint string) error {
	// Add Cosign signature fields to the attestation
	attestation["cosign"] = map[string]any{
		"algorithm":   "ECDSA-P256-SHA256",
		"signature":   sbomSignature,
		"fingerprint": signerFingerprint,
		"signed_at":   time.Now().UTC().Format(time.RFC3339),
	}

	return c.CreateAttestation(assetName, assetRef, attestation)
}

// signRequest signs an HTTP request using HTTP Message Signatures (RFC 9421)
// with an ECDSA P-256 key, matching DevGuard's PAT verification.
// Source: devguard/services/pat_service.go:135-169
func signRequest(hexPrivKey string, req *http.Request) error {
	privKey, pubKey, err := hexTokenToECDSA(hexPrivKey)
	if err != nil {
		return fmt.Errorf("parsing token: %w", err)
	}

	pubKeyHex := hex.EncodeToString(pubKey.X.Bytes()) + hex.EncodeToString(pubKey.Y.Bytes())
	fingerprint := sha256Hex(pubKeyHex)

	fields := httpsign.Headers("@method", "content-digest")
	signer, err := httpsign.NewP256Signer(privKey, nil, fields)
	if err != nil {
		return fmt.Errorf("creating signer: %w", err)
	}

	req.Header.Set("X-Fingerprint", fingerprint)

	digest, err := httpsign.GenerateContentDigestHeader(&req.Body, []string{httpsign.DigestSha256})
	if err != nil {
		return fmt.Errorf("generating content digest: %w", err)
	}
	req.Header.Set("Content-Digest", digest)

	sigInput, sig, err := httpsign.SignRequest("sig77", *signer, req)
	if err != nil {
		return fmt.Errorf("signing: %w", err)
	}

	req.Header.Set("Signature-Input", sigInput)
	req.Header.Set("Signature", sig)

	return nil
}

func hexTokenToECDSA(hexToken string) (ecdsa.PrivateKey, ecdsa.PublicKey, error) {
	d := new(big.Int)
	if _, ok := d.SetString(hexToken, 16); !ok {
		return ecdsa.PrivateKey{}, ecdsa.PublicKey{}, fmt.Errorf("invalid hex token")
	}

	curve := elliptic.P256()
	x, y := curve.ScalarBaseMult(d.Bytes())

	priv := ecdsa.PrivateKey{
		PublicKey: ecdsa.PublicKey{
			Curve: curve,
			X:     x,
			Y:     y,
		},
		D: d,
	}

	return priv, priv.PublicKey, nil
}

func sha256Hex(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}
