package control

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"os"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"agentd/internal/identity"
	"agentd/internal/tlsutil"
)

// ServerConfig is AgentserverConfiguration (design 9.1).
type ServerConfig struct {
	APIVersion string `yaml:"apiVersion"`
	Kind       string `yaml:"kind"`

	Domain     string            `yaml:"domain"`      // agentserver's own name; default parent of workspace base domains
	Listen     string            `yaml:"listen"`      // ControlService gRPC (PQ TLS 1.3 + ML-DSA-65); default ":8443"
	GRPCListen string            `yaml:"grpc_listen"` // alias for listen
	KeyFile    string            `yaml:"key_file"`    // optional; empty keeps the key sealed in the database
	TLS        tlsutil.Config    `yaml:"tls"`         // optional legacy TLS config (ControlService uses built-in ML-DSA-65 CA)
	Transports map[string]string `yaml:"transports"`  // default transport paths advertised to relays

	ControlAuth ControlAuthConfig `yaml:"control_auth"` // post-quantum ControlService auth settings

	AdminListen   string     `yaml:"admin_listen"`    // admin API and web console (plain HTTP); default 127.0.0.1:7800
	AdminTokenEnv string     `yaml:"admin_token_env"` // default AGENTSERVER_ADMIN_TOKEN
	OIDC          OIDCConfig `yaml:"oidc"`            // optional browser login and instance-admin allowlist

	Database          DatabaseConfig `yaml:"database"`
	StateKeyEnv       string         `yaml:"state_key_env"`        // default AGENTSERVER_STATE_KEY
	RelayJoinTokenEnv string         `yaml:"relay_join_token_env"` // long-lived relay bootstrap token; empty disables
	RelayCertTTL      time.Duration  `yaml:"relay_cert_ttl"`       // default 720h

	// SelfSignedCA seeds the development CA (used by tls.mode selfsigned and
	// the selfsigned dns provider) when the database has none yet.
	SelfSignedCA struct {
		CertFile string `yaml:"cert_file"`
		KeyFile  string `yaml:"key_file"`
	} `yaml:"selfsigned_ca"`

	DNSProviders       map[string]DNSProvider `yaml:"dns_providers"`
	DefaultDNSProvider string                 `yaml:"default_dns_provider"` // for base domains outside every listed zone; default "selfsigned"

	Log LogConfig `yaml:"log"`
}

// ControlAuthConfig configures Kubernetes-style ML-DSA-65 enrollment and
// credential rotation for ControlService.
type ControlAuthConfig struct {
	Mode              string        `yaml:"mode"`                // mtls | bearer | both (default both)
	BootstrapTokenEnv string        `yaml:"bootstrap_token_env"` // optional override for relay_join_token_env
	CertTTL           time.Duration `yaml:"cert_ttl"`            // default 168h (7d)
	BearerTTL         time.Duration `yaml:"bearer_ttl"`          // default 1h
	ServerNames       []string      `yaml:"server_names"`        // extra SAN DNS/IPs for ControlService server cert
}

// DatabaseConfig locates Postgres.
type DatabaseConfig struct {
	URL    string `yaml:"url"`
	URLEnv string `yaml:"url_env"` // default AGENTSERVER_DATABASE_URL; wins over url when set
}

// OIDCConfig configures the browser login used by the admin and user surfaces.
// The provider userinfo endpoint supplies the verified identity; only emails
// in InstanceAdminEmails may use the instance-admin API.
type OIDCConfig struct {
	Enabled             bool     `yaml:"enabled"`
	Issuer              string   `yaml:"issuer"`
	ClientID            string   `yaml:"client_id"`
	ClientSecretEnv     string   `yaml:"client_secret_env"`
	RedirectURL         string   `yaml:"redirect_url"`
	Scopes              []string `yaml:"scopes"`
	InstanceAdminEmails []string `yaml:"instance_admin_emails"`
}

// DNSProvider issues workspace wildcard certificates. A workspace uses the
// provider whose zones hold its base domain (the longest zone wins).
type DNSProvider struct {
	Provider        string        `yaml:"provider"`       // cloudflare | dnspod | selfsigned
	Zones           []string      `yaml:"zones"`          // zones the provider's account hosts; required for cloudflare and dnspod
	TokenEnv        string        `yaml:"token_env"`      // cloudflare API token
	SecretIDEnv     string        `yaml:"secret_id_env"`  // dnspod: Tencent Cloud API 3.0 SecretId
	SecretKeyEnv    string        `yaml:"secret_key_env"` // dnspod: Tencent Cloud API 3.0 SecretKey
	Email           string        `yaml:"email"`          // ACME account contact
	Directory       string        `yaml:"acme_directory"` // default Let's Encrypt
	PropagationWait time.Duration `yaml:"propagation_wait"`
	// External account binding, for CAs that require one (Google Trust
	// Services): the key id and its base64url HMAC key.
	EABKeyIDEnv   string `yaml:"eab_key_id_env"`
	EABHMACKeyEnv string `yaml:"eab_hmac_key_env"`
	// A PEM ACME account key (ECDSA or RSA). By default a key is generated
	// and kept in the state database.
	AccountKeyEnv string `yaml:"account_key_env"`
}

// LogConfig selects the log format.
type LogConfig struct {
	Level  string `yaml:"level"`  // debug | info | warn | error
	Format string `yaml:"format"` // text | json
}

// LoadServerConfig reads and validates a configuration file.
func LoadServerConfig(path string) (*ServerConfig, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParseServerConfig(b)
}

// ParseServerConfig parses YAML strictly (unknown fields are errors).
func ParseServerConfig(b []byte) (*ServerConfig, error) {
	c := &ServerConfig{}
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(c); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	c.SetDefaults()
	return c, c.Validate()
}

// SetDefaults fills unset fields.
func (c *ServerConfig) SetDefaults() {
	if c.Listen == "" && c.GRPCListen != "" {
		c.Listen = c.GRPCListen
	}
	if c.Listen == "" {
		c.Listen = ":8443"
	}
	if c.GRPCListen == "" {
		c.GRPCListen = c.Listen
	}
	if c.ControlAuth.Mode == "" {
		c.ControlAuth.Mode = "both"
	}
	if c.ControlAuth.CertTTL == 0 {
		c.ControlAuth.CertTTL = 7 * 24 * time.Hour
	}
	if c.ControlAuth.BearerTTL == 0 {
		c.ControlAuth.BearerTTL = time.Hour
	}
	if c.ControlAuth.BootstrapTokenEnv != "" && c.RelayJoinTokenEnv == "" {
		c.RelayJoinTokenEnv = c.ControlAuth.BootstrapTokenEnv
	}
	if c.AdminListen == "" {
		c.AdminListen = "127.0.0.1:7800"
	}
	if c.AdminTokenEnv == "" {
		c.AdminTokenEnv = "AGENTSERVER_ADMIN_TOKEN"
	}
	if c.Database.URLEnv == "" {
		c.Database.URLEnv = "AGENTSERVER_DATABASE_URL"
	}
	if c.StateKeyEnv == "" {
		c.StateKeyEnv = "AGENTSERVER_STATE_KEY"
	}
	if c.RelayCertTTL == 0 {
		c.RelayCertTTL = 720 * time.Hour
	}
	if len(c.Transports) == 0 {
		c.Transports = DefaultTransports
	}
	if c.DefaultDNSProvider == "" {
		c.DefaultDNSProvider = "selfsigned"
	}
	if len(c.OIDC.Scopes) == 0 {
		c.OIDC.Scopes = []string{"openid", "profile", "email"}
	}
}

// Validate checks the configuration.
func (c *ServerConfig) Validate() error {
	if c.APIVersion != "agentd/v1" || c.Kind != "AgentserverConfiguration" {
		return fmt.Errorf("expected apiVersion agentd/v1 and kind AgentserverConfiguration, got %q %q", c.APIVersion, c.Kind)
	}
	if !identity.ValidDomain(c.Domain) {
		return fmt.Errorf("invalid domain %q", c.Domain)
	}
	if err := c.TLS.Validate(); err != nil {
		return err
	}
	for _, a := range []string{c.Listen, c.AdminListen} {
		if _, _, err := net.SplitHostPort(a); err != nil {
			return fmt.Errorf("invalid listen address %q: %w", a, err)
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
	zones := map[string]string{}
	for name, p := range c.DNSProviders {
		if !identity.ValidLabel(name) {
			return fmt.Errorf("invalid dns provider name %q", name)
		}
		switch p.Provider {
		case "cloudflare":
			if p.TokenEnv == "" {
				return fmt.Errorf("dns provider %s: cloudflare needs token_env", name)
			}
		case "dnspod":
			if p.SecretIDEnv == "" || p.SecretKeyEnv == "" {
				return fmt.Errorf("dns provider %s: dnspod needs secret_id_env and secret_key_env", name)
			}
		case "selfsigned":
		default:
			return fmt.Errorf("dns provider %s: provider must be cloudflare, dnspod or selfsigned", name)
		}
		if p.Provider != "selfsigned" && len(p.Zones) == 0 {
			return fmt.Errorf("dns provider %s: list the zones its account hosts in zones", name)
		}
		if (p.EABKeyIDEnv == "") != (p.EABHMACKeyEnv == "") {
			return fmt.Errorf("dns provider %s: set both eab_key_id_env and eab_hmac_key_env", name)
		}
		if p.Directory != "" {
			if u, err := url.Parse(p.Directory); err != nil || u.Scheme != "https" || u.Host == "" {
				return fmt.Errorf("dns provider %s: acme_directory must be an https URL", name)
			}
		}
		for i, z := range p.Zones {
			z = strings.ToLower(strings.TrimSuffix(z, "."))
			if !identity.ValidDomain(z) {
				return fmt.Errorf("dns provider %s: invalid zone %q", name, p.Zones[i])
			}
			if other, dup := zones[z]; dup {
				return fmt.Errorf("zone %s is listed by dns providers %s and %s", z, other, name)
			}
			zones[z] = name
			p.Zones[i] = z
		}
		c.DNSProviders[name] = p
	}
	if c.DefaultDNSProvider != "selfsigned" {
		if _, ok := c.DNSProviders[c.DefaultDNSProvider]; !ok {
			return fmt.Errorf("default_dns_provider %q is not defined", c.DefaultDNSProvider)
		}
	}
	if c.OIDC.Enabled {
		if c.OIDC.Issuer == "" || c.OIDC.ClientID == "" || c.OIDC.ClientSecretEnv == "" || c.OIDC.RedirectURL == "" {
			return errors.New("oidc requires issuer, client_id, client_secret_env and redirect_url")
		}
		if u, err := url.Parse(c.OIDC.Issuer); err != nil || u.Scheme != "https" || u.Host == "" {
			return errors.New("oidc.issuer must be an https URL")
		}
		if u, err := url.Parse(c.OIDC.RedirectURL); err != nil || u.Host == "" || (u.Scheme != "https" && !(u.Scheme == "http" && strings.HasPrefix(u.Host, "127.0.0.1"))) {
			return errors.New("oidc.redirect_url must be an https URL")
		}
		if len(c.OIDC.InstanceAdminEmails) == 0 {
			return errors.New("oidc.instance_admin_emails must contain at least one email")
		}
		for i, email := range c.OIDC.InstanceAdminEmails {
			c.OIDC.InstanceAdminEmails[i] = strings.ToLower(strings.TrimSpace(email))
		}
	}
	return nil
}

// DNSZones maps every zone listed in dns_providers to its provider.
func (c *ServerConfig) DNSZones() map[string]string {
	out := map[string]string{}
	for name, p := range c.DNSProviders {
		for _, z := range p.Zones {
			out[z] = name
		}
	}
	return out
}

// DatabaseURL resolves the database URL.
func (c *ServerConfig) DatabaseURL() (string, error) {
	if v := os.Getenv(c.Database.URLEnv); v != "" {
		return v, nil
	}
	if c.Database.URL != "" {
		return c.Database.URL, nil
	}
	return "", fmt.Errorf("no database: set %s or database.url", c.Database.URLEnv)
}

// StateKey derives the 32-byte keybox key from the secret in StateKeyEnv
// (SHA-256 of the value; empty leaves private keys unencrypted).
func (c *ServerConfig) StateKey() []byte {
	v := os.Getenv(c.StateKeyEnv)
	if v == "" {
		return nil
	}
	k := sha256.Sum256([]byte(v))
	return k[:]
}

// AdminToken reads the admin token.
func (c *ServerConfig) AdminToken() (string, error) {
	v := os.Getenv(c.AdminTokenEnv)
	if len(v) < 16 {
		return "", fmt.Errorf("set %s to an admin token of at least 16 characters", c.AdminTokenEnv)
	}
	return v, nil
}

// NewLogger builds the process logger.
func (l LogConfig) NewLogger() (*slog.Logger, error) {
	var level slog.Level
	if err := level.UnmarshalText([]byte(orDefault(l.Level, "info"))); err != nil {
		return nil, err
	}
	opts := &slog.HandlerOptions{Level: level}
	switch l.Format {
	case "", "text":
		return slog.New(slog.NewTextHandler(os.Stderr, opts)), nil
	case "json":
		return slog.New(slog.NewJSONHandler(os.Stderr, opts)), nil
	}
	return nil, errors.New("log.format must be text or json")
}

func orDefault(s, d string) string {
	if s == "" {
		return d
	}
	return s
}
