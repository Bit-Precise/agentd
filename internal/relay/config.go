// Package relay is agentrelay, the pure-hub data plane and node access point
// (design 4.3).
//
// agentrelay:
//   - holds ONLY its own single-domain TLS certificate (ZERO workspace wildcard keys)
//   - terminates agentd node sessions (SESSION_NODE) and Stream 1 control streams
//   - communicates with stateless agentserver replicas via PQ gRPC ControlService
//   - forwards cross-relay non-HTTP streams via 1-hop SESSION_RELAY_PEER
//   - accepts unidirectional SESSION_EDGE streams from trusted agentedge replicas
//   - relays member HTTP service streams to trusted agentedge with verified identity
package relay

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"agentd/internal/control"
	"agentd/internal/identity"
	"agentd/internal/tlsutil"
)

// Config is AgentrelayConfiguration (design 8.3).
type Config struct {
	APIVersion string `yaml:"apiVersion"`
	Kind       string `yaml:"kind"`

	Name       string            `yaml:"name"`        // relay name (RFC 1123 label)
	Domain     string            `yaml:"domain"`      // this relay's exact single domain
	URL        string            `yaml:"url"`         // https base URL nodes & peers dial; default https://<domain>
	Listen     string            `yaml:"listen"`      // TLS listener; default ":443"
	HTTPListen string            `yaml:"http_listen"` // optional plain listener that only redirects to https
	KeyFile    string            `yaml:"key_file"`    // relay ML-DSA-65 key; created on first start
	KeyEnv     string            `yaml:"key_env"`     // env var holding ML-DSA-65 key (wins over key_file)
	Control    ControlConfig     `yaml:"control"`
	TLS        tlsutil.Config    `yaml:"tls"`
	Transports map[string]string `yaml:"transports"`
	Cache      CacheConfig       `yaml:"cache"`
	STUN       string            `yaml:"stun"` // UDP address of STUN responder; empty disables

	Log control.LogConfig `yaml:"log"`
}

// ControlConfig locates agentserver's ControlService gRPC endpoint.
type ControlConfig struct {
	GRPCAddr          string `yaml:"grpc_addr"`           // host:port of agentserver ControlService gRPC
	URL               string `yaml:"url"`                 // optional alias for grpc_addr (https://host:port)
	ServerName        string `yaml:"server_name"`         // optional TLS SNI override
	AuthMode          string `yaml:"auth_mode"`           // mtls (default) | bearer
	CAFile            string `yaml:"ca_file"`             // ML-DSA-65 control CA PEM file
	CAFetchURL        string `yaml:"ca_fetch_url"`        // optional fallback URL (/.well-known/control-ca.pem)
	BootstrapTokenEnv string `yaml:"bootstrap_token_env"` // bootstrap token env var; default AGENTRELAY_BOOTSTRAP_TOKEN
	JoinTokenEnv      string `yaml:"join_token_env"`      // alias for bootstrap_token_env
}

// CacheConfig bounds the answer cache.
type CacheConfig struct {
	TTL        time.Duration `yaml:"ttl"`
	MaxEntries int           `yaml:"max_entries"`
}

// LoadConfig reads a configuration file.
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
	if c.Listen == "" {
		c.Listen = ":443"
	}
	if c.URL == "" && c.Domain != "" {
		c.URL = "https://" + c.Domain
		if _, port, err := net.SplitHostPort(c.Listen); err == nil && port != "443" && port != "0" {
			c.URL += ":" + port
		}
	}
	if len(c.Transports) == 0 {
		c.Transports = map[string]string{"ws": "/ws", "httpupgrade": "/up", "xhttp": "/x"}
	}
	if c.Control.GRPCAddr == "" && c.Control.URL != "" {
		c.Control.GRPCAddr = c.Control.URL
	}
	if c.Control.AuthMode == "" {
		c.Control.AuthMode = "mtls"
	}
	if c.Control.BootstrapTokenEnv == "" {
		if c.Control.JoinTokenEnv != "" {
			c.Control.BootstrapTokenEnv = c.Control.JoinTokenEnv
		} else {
			c.Control.BootstrapTokenEnv = "AGENTRELAY_BOOTSTRAP_TOKEN"
		}
	}
	if c.TLS.Mode == "" {
		c.TLS.Mode = "control"
	}
	if c.Cache.TTL == 0 {
		c.Cache.TTL = 60 * time.Second
	}
	if c.Cache.MaxEntries == 0 {
		c.Cache.MaxEntries = 100000
	}
	if c.KeyFile == "" {
		c.KeyFile = "/var/lib/agentrelay/relay.key"
	}
}

// Validate checks the configuration.
func (c *Config) Validate() error {
	if c.APIVersion != "agentd/v1" || c.Kind != "AgentrelayConfiguration" {
		return fmt.Errorf("expected apiVersion agentd/v1 and kind AgentrelayConfiguration, got %q %q", c.APIVersion, c.Kind)
	}
	// Name and Domain may be omitted when enrolling with a bound join token
	// (agentserver returns authoritative relay_name, relay_domain, relay_url).
	if c.Name != "" && !identity.ValidLabel(c.Name) {
		return fmt.Errorf("invalid relay name %q", c.Name)
	}
	if c.Domain != "" && !identity.ValidDomain(c.Domain) {
		return fmt.Errorf("invalid domain %q", c.Domain)
	}
	if c.URL != "" {
		if u, err := url.Parse(c.URL); err != nil || u.Scheme != "https" || u.Host == "" {
			return fmt.Errorf("url must be an https URL, got %q", c.URL)
		}
	}
	if strings.TrimSpace(c.Control.GRPCAddr) == "" {
		return errors.New("control.grpc_addr is required")
	}
	if c.Control.AuthMode != "mtls" && c.Control.AuthMode != "bearer" {
		return fmt.Errorf("control.auth_mode must be mtls or bearer, got %q", c.Control.AuthMode)
	}
	if err := c.TLS.Validate(); err != nil {
		return err
	}
	for _, a := range []string{c.Listen, c.HTTPListen, c.STUN} {
		if a == "" {
			continue
		}
		if _, p, err := net.SplitHostPort(a); err != nil {
			return fmt.Errorf("invalid address %q: %w", a, err)
		} else if _, err := strconv.Atoi(p); err != nil {
			return fmt.Errorf("invalid port in %q", a)
		}
	}
	for k, p := range c.Transports {
		if k != "ws" && k != "httpupgrade" && k != "xhttp" {
			return fmt.Errorf("unknown transport %q", k)
		}
		if len(p) < 2 || p[0] != '/' {
			return fmt.Errorf("transport %s path must start with /", k)
		}
	}
	if c.Cache.MaxEntries < 0 || c.Cache.TTL < 0 {
		return errors.New("cache values must be positive")
	}
	return nil
}
