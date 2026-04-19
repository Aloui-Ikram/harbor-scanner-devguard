package config

import (
	"fmt"
	"os"
)

type Config struct {
	// DevGuard connection
	DevGuardAPIURL   string // DEVGUARD_API_URL — base URL of the DevGuard instance
	DevGuardAPIToken string // DEVGUARD_API_TOKEN — hex-encoded ECDSA P-256 private key (PAT)
	DevGuardOrgSlug  string // DEVGUARD_ORG_SLUG — default organization slug

	// Adapter authentication
	AdapterBearerToken string // ADAPTER_BEARER_TOKEN — shared secret Harbor sends to authenticate

	// Server
	ListenAddr string // LISTEN_ADDR — address to bind (default :8080)

	// Feature flags
	EnableSBOMCapability bool // ENABLE_SBOM_CAPABILITY — advertise SBOM in /metadata (Harbor v2.11+). Default true.
}

func Load() (Config, error) {
	c := Config{
		DevGuardAPIURL:       os.Getenv("DEVGUARD_API_URL"),
		DevGuardAPIToken:     os.Getenv("DEVGUARD_API_TOKEN"),
		DevGuardOrgSlug:      os.Getenv("DEVGUARD_ORG_SLUG"),
		AdapterBearerToken:   os.Getenv("ADAPTER_BEARER_TOKEN"),
		ListenAddr:           os.Getenv("LISTEN_ADDR"),
		EnableSBOMCapability: os.Getenv("ENABLE_SBOM_CAPABILITY") != "false",
	}

	if c.ListenAddr == "" {
		c.ListenAddr = ":8080"
	}

	if c.DevGuardAPIURL == "" {
		return c, fmt.Errorf("DEVGUARD_API_URL is required")
	}
	if c.DevGuardAPIToken == "" {
		return c, fmt.Errorf("DEVGUARD_API_TOKEN is required")
	}
	if c.DevGuardOrgSlug == "" {
		return c, fmt.Errorf("DEVGUARD_ORG_SLUG is required")
	}

	return c, nil
}
