package scanner

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"strings"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/crane"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"

	"github.com/anchore/syft/syft"
	"github.com/anchore/syft/syft/format/cyclonedxjson"
	"github.com/anchore/syft/syft/format/spdxjson"
	syftsbom "github.com/anchore/syft/syft/sbom"
)

// SBOMs holds the generated SBOM in both supported formats.
// CycloneDX is uploaded to DevGuard; SPDX is returned to Harbor (v2.12+ only supports SPDX).
type SBOMs struct {
	CycloneDX []byte
	SPDX      []byte
}

// GenerateSBOM pulls a container image and produces CycloneDX + SPDX SBOMs from a
// single syft analysis pass. The authorization token is used once for pulling
// and then discarded.
func GenerateSBOM(ctx context.Context, registryURL, repository, digest, authorization string) (*SBOMs, error) {
	// Parse the registry URL to get host:port for the image reference.
	// go-containerregistry needs a proper registry host (e.g. "localhost:80")
	// otherwise "localhost/library/alpine" gets routed to Docker Hub.
	registryHost, err := registryHostFromURL(registryURL)
	if err != nil {
		return nil, fmt.Errorf("parsing registry URL: %w", err)
	}

	imageRef := fmt.Sprintf("%s/%s@%s", registryHost, repository, digest)
	slog.Info("pulling image", "ref", imageRef)

	img, err := pullImage(imageRef, authorization)
	if err != nil {
		return nil, fmt.Errorf("pulling image: %w", err)
	}
	// authorization is no longer needed past this point

	tmpFile, err := saveImageToTempTar(img)
	if err != nil {
		return nil, fmt.Errorf("saving image to temp tar: %w", err)
	}
	defer os.Remove(tmpFile)

	slog.Info("generating SBOM", "ref", imageRef)

	src, err := syft.GetSource(
		ctx,
		tmpFile,
		syft.DefaultGetSourceConfig().WithSources("docker-archive"),
	)
	if err != nil {
		return nil, fmt.Errorf("creating syft source: %w", err)
	}
	defer src.Close()

	sbom, err := syft.CreateSBOM(ctx, src, syft.DefaultCreateSBOMConfig())
	if err != nil {
		return nil, fmt.Errorf("creating SBOM: %w", err)
	}

	cdxBytes, err := encodeCycloneDX(sbom)
	if err != nil {
		return nil, fmt.Errorf("encoding CycloneDX: %w", err)
	}

	spdxBytes, err := encodeSPDX(sbom)
	if err != nil {
		return nil, fmt.Errorf("encoding SPDX: %w", err)
	}

	slog.Info("SBOM generated", "ref", imageRef, "cyclonedx_size", len(cdxBytes), "spdx_size", len(spdxBytes))
	return &SBOMs{CycloneDX: cdxBytes, SPDX: spdxBytes}, nil
}

// registryHostFromURL extracts host:port from a registry URL.
// "http://localhost"    → "localhost:80"
// "https://harbor.io"   → "harbor.io"
// "http://reg:5000"     → "reg:5000"
func registryHostFromURL(rawURL string) (string, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "", err
	}
	host := u.Host
	// If no explicit port, add the default for the scheme so that
	// go-containerregistry doesn't mistake "localhost" for Docker Hub.
	if !strings.Contains(host, ":") {
		if u.Scheme == "http" {
			host += ":80"
		}
	}
	return host, nil
}

// pullImage fetches the image from the registry using the provided authorization.
func pullImage(imageRef, authorization string) (v1.Image, error) {
	// Allow insecure (HTTP) registries — Harbor may run on plain HTTP locally.
	ref, err := name.ParseReference(imageRef, name.Insecure)
	if err != nil {
		return nil, fmt.Errorf("parsing image reference: %w", err)
	}

	var opts []remote.Option
	if authorization != "" {
		auth := parseAuthorization(authorization)
		opts = append(opts, remote.WithAuth(auth))
	}

	img, err := remote.Image(ref, opts...)
	if err != nil {
		return nil, fmt.Errorf("fetching image: %w", err)
	}
	return img, nil
}

// parseAuthorization converts a raw HTTP Authorization header value into
// an authn.Authenticator that go-containerregistry understands.
// Handles "Basic <base64>" and "Bearer <token>" formats.
func parseAuthorization(authHeader string) authn.Authenticator {
	if strings.HasPrefix(authHeader, "Basic ") {
		encoded := strings.TrimPrefix(authHeader, "Basic ")
		decoded, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil {
			slog.Warn("failed to decode Basic auth, using as-is")
			return &staticAuth{header: authHeader}
		}
		parts := strings.SplitN(string(decoded), ":", 2)
		if len(parts) == 2 {
			return authn.FromConfig(authn.AuthConfig{
				Username: parts[0],
				Password: parts[1],
			})
		}
	}
	if strings.HasPrefix(authHeader, "Bearer ") {
		token := strings.TrimPrefix(authHeader, "Bearer ")
		return authn.FromConfig(authn.AuthConfig{
			RegistryToken: token,
		})
	}
	// Fallback: pass raw header
	return &staticAuth{header: authHeader}
}

// staticAuth injects a raw Authorization header value.
type staticAuth struct {
	header string
}

func (s *staticAuth) Authorization() (*authn.AuthConfig, error) {
	return &authn.AuthConfig{Auth: s.header}, nil
}

// saveImageToTempTar writes the image to a temporary docker-archive tarball
// and returns the file path.
func saveImageToTempTar(img v1.Image) (string, error) {
	tmpFile, err := os.CreateTemp("", "harbor-scan-*.tar")
	if err != nil {
		return "", fmt.Errorf("creating temp file: %w", err)
	}
	path := tmpFile.Name()
	tmpFile.Close()

	tag, err := name.NewTag("scanner/image:latest")
	if err != nil {
		os.Remove(path)
		return "", fmt.Errorf("creating tag: %w", err)
	}

	if err := crane.Save(img, tag.String(), path); err != nil {
		os.Remove(path)
		return "", fmt.Errorf("saving image tarball: %w", err)
	}

	return path, nil
}

func encodeCycloneDX(sbom *syftsbom.SBOM) ([]byte, error) {
	encoder, err := cyclonedxjson.NewFormatEncoderWithConfig(cyclonedxjson.EncoderConfig{
		Version: "1.6",
	})
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	if err := encoder.Encode(&buf, *sbom); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func encodeSPDX(sbom *syftsbom.SBOM) ([]byte, error) {
	encoder, err := spdxjson.NewFormatEncoderWithConfig(spdxjson.DefaultEncoderConfig())
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	if err := encoder.Encode(&buf, *sbom); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
