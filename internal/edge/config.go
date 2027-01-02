// Package edge implements agentedge, the stateless horizontally scalable HTTP
// service edge (design 4.4).
//
// agentedge:
//   - holds ONLY workspace wildcard TLS certificates (*.<ws>) in memory
//   - terminates public HTTPS (:443) and authenticated member HTTP streams
//   - authorizes every request via ControlService gRPC (system:edges)
//   - dials unidirectional SESSION_EDGE (Noise_IK + yamux) to target_relay
//   - exposes /healthz, /readyz, /metrics on a dedicated internal ops port
package edge

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"agentd/internal/control"
	"agentd/internal/identity"
)

// Version is the agentedge build version (set with -ldflags).
var Version = "dev"

// Config is AgentedgeConfiguration (design 8.3).
type Config struct {
	APIVersion string `yaml:"apiVersion"`
	Kind       string `yaml:"kind"`

	Name                 string            `yaml:"name"`                   // edge instance name (RFC 1123 label)
	ListenHTTPS          string            `yaml:"listen_https"`           // public *.<ws> HTTPS listener; default ":443"
	ListenHTTP           string            `yaml:"listen_http"`            // optional plain HTTP 301 redirect listener
	ListenMemberInternal string            `yaml:"listen_member_internal"` // PQ TLS 1.3 mTLS listener for trusted Relay -> Edge member HTTP; default ":8444"
	InternalURL          string            `yaml:"internal_url"`           // address relays dial to reach ListenMemberInternal
	ListenOps            string            `yaml:"listen_ops"`             // dedicated ops port (/healthz, /readyz, /metrics); default ":9090"
	KeyFile              string            `yaml:"key_file"`               // optional ML-DSA-65 key file (ephemeral generated if empty)
	KeyEnv               string            `yaml:"key_env"`                // optional env var holding ML-DSA-65 key
	Control              ControlConfig     `yaml:"control"`
	Cache                CacheConfig       `yaml:"cache"`
	Log                  control.LogConfig `yaml:"log"`
}

// ControlConfig locates agentserver's ControlService gRPC endpoint.
type ControlConfig struct {
	GRPCAddr          string `yaml:"grpc_addr"`
	ServerName        string `yaml:"server_name"`
	AuthMode          string `yaml:"auth_mode"` // mtls (default) | bearer
	CAFile            string `yaml:"ca_file"`
	CAFetchURL        string `yaml:"ca_fetch_url"`
	BootstrapTokenEnv string `yaml:"bootstrap_token_env"` // default AGENTEDGE_BOOTSTRAP_TOKEN
	JoinTokenEnv      string `yaml:"join_token_env"`      // alias for bootstrap_token_env (preferred for bound tokens)
}

// CacheConfig bounds the edge lookup cache.
type CacheConfig struct {
	TTL        time.Duration `yaml:"ttl"`
	MaxEntries int           `yaml:"max_entries"`
}

// LoadConfig reads and validates an AgentedgeConfiguration file.
func LoadConfig(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParseConfig(b)
}

// ParseConfig parses YAML strictly and validates it.
func ParseConfig(b []byte) (*Config, error) {
	c := &Config{}
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(c); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	c.SetDefaults()
	return c, c.Validate()
}

// SetDefaults fills unset fields.
func (c *Config) SetDefaults() {
	// Only default Name to pod hostname when using the legacy shared bootstrap
	// flow (no join_token_env). When enrolling with a bound join_token_env, an
	// empty Name lets agentserver return the authoritative edge_name on Enroll.
	if c.Name == "" && c.Control.JoinTokenEnv == "" {
		if h, err := os.Hostname(); err == nil {
			c.Name = identity.SanitizeLabel(strings.Split(h, ".")[0])
		}
		if c.Name == "" {
			c.Name = "edge-1"
		}
	}
	if c.ListenHTTPS == "" {
		c.ListenHTTPS = ":443"
	}
	if c.ListenMemberInternal == "" {
		c.ListenMemberInternal = ":8444"
	}
	if c.ListenOps == "" {
		c.ListenOps = ":9090"
	}
	if c.Control.AuthMode == "" {
		c.Control.AuthMode = "mtls"
	}
	if c.Control.BootstrapTokenEnv == "" {
		if c.Control.JoinTokenEnv != "" {
			c.Control.BootstrapTokenEnv = c.Control.JoinTokenEnv
		} else {
			c.Control.BootstrapTokenEnv = "AGENTEDGE_BOOTSTRAP_TOKEN"
		}
	}
	if c.Cache.TTL == 0 {
		c.Cache.TTL = 60 * time.Second
	}
	if c.Cache.MaxEntries == 0 {
		c.Cache.MaxEntries = 100000
	}
}

// Validate checks the configuration.
func (c *Config) Validate() error {
	if c.APIVersion != "agentd/v1" || c.Kind != "AgentedgeConfiguration" {
		return fmt.Errorf("expected apiVersion agentd/v1 and kind AgentedgeConfiguration, got %q %q", c.APIVersion, c.Kind)
	}
	if c.Name != "" && !identity.ValidLabel(c.Name) {
		return fmt.Errorf("invalid edge name %q", c.Name)
	}
	if strings.TrimSpace(c.Control.GRPCAddr) == "" {
		return errors.New("control.grpc_addr is required")
	}
	if c.Control.AuthMode != "mtls" && c.Control.AuthMode != "bearer" {
		return fmt.Errorf("control.auth_mode must be mtls or bearer, got %q", c.Control.AuthMode)
	}
	for _, a := range []string{c.ListenHTTPS, c.ListenHTTP, c.ListenMemberInternal, c.ListenOps} {
		if a == "" {
			continue
		}
		if _, p, err := net.SplitHostPort(a); err != nil {
			return fmt.Errorf("invalid listen address %q: %w", a, err)
		} else if _, err := strconv.Atoi(p); err != nil {
			return fmt.Errorf("invalid port in %q", a)
		}
	}
	if c.Cache.MaxEntries < 0 || c.Cache.TTL < 0 {
		return errors.New("cache values must be positive")
	}
	return nil
}
