package control

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"golang.org/x/crypto/acme"

	"agentd/internal/adminapi"
	"agentd/internal/identity"
	"agentd/internal/store"
)

// sealedSecretPrefix marks strings encrypted with store.Store.Seal and
// base64-encoded inside instance_settings JSON.
const sealedSecretPrefix = "enc:v1:"

func sealSecret(st *store.Store, plain string) string {
	if plain == "" || strings.HasPrefix(plain, sealedSecretPrefix) {
		return plain
	}
	if st == nil {
		return plain
	}
	return sealedSecretPrefix + base64.RawStdEncoding.EncodeToString(st.Seal([]byte(plain)))
}

func openSecret(st *store.Store, val string) (string, error) {
	if val == "" || !strings.HasPrefix(val, sealedSecretPrefix) {
		return val, nil
	}
	if st == nil {
		return "", errors.New("cannot decrypt secret without a store")
	}
	raw, err := base64.RawStdEncoding.DecodeString(strings.TrimPrefix(val, sealedSecretPrefix))
	if err != nil {
		return "", fmt.Errorf("decode sealed secret: %w", err)
	}
	plain, err := st.Open(raw)
	if err != nil {
		return "", err
	}
	return string(plain), nil
}

func sealCredMap(st *store.Store, creds *map[string]string) *map[string]string {
	if creds == nil || len(*creds) == 0 {
		return nil
	}
	out := make(map[string]string, len(*creds))
	for k, v := range *creds {
		if strings.TrimSpace(v) == "" {
			continue
		}
		out[k] = sealSecret(st, v)
	}
	if len(out) == 0 {
		return nil
	}
	return &out
}

func openCredMap(st *store.Store, creds *map[string]string) (map[string]string, error) {
	out := map[string]string{}
	if creds == nil {
		return out, nil
	}
	for k, v := range *creds {
		plain, err := openSecret(st, v)
		if err != nil {
			return nil, fmt.Errorf("credential %q: %w", k, err)
		}
		out[k] = plain
	}
	return out, nil
}

func sealStringPtr(st *store.Store, s *string) *string {
	if s == nil || strings.TrimSpace(*s) == "" {
		return nil
	}
	v := sealSecret(st, strings.TrimSpace(*s))
	return &v
}

func openStringPtr(st *store.Store, s *string) (string, error) {
	if s == nil || *s == "" {
		return "", nil
	}
	return openSecret(st, *s)
}

func normalizeZones(zones []string) ([]string, error) {
	if len(zones) == 0 {
		return nil, errors.New("at least one DNS zone is required")
	}
	out := make([]string, 0, len(zones))
	seen := map[string]bool{}
	for _, z := range zones {
		z = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(z), "."))
		if !identity.ValidDomain(z) {
			return nil, fmt.Errorf("invalid zone %q", z)
		}
		if !seen[z] {
			seen[z] = true
			out = append(out, z)
		}
	}
	return out, nil
}

func validateDNSProviderCredentials(kind adminapi.DNSProviderKind, creds *map[string]string) error {
	if creds == nil || len(*creds) == 0 {
		return nil
	}
	switch kind {
	case adminapi.DNSProviderKindCloudflare:
		if firstNonEmpty(*creds, "api_token", "token") == "" {
			return errors.New("cloudflare credentials require api_token")
		}
	case adminapi.DNSProviderKindDnspod:
		if firstNonEmpty(*creds, "secret_id", "secretId", "SecretId") == "" || firstNonEmpty(*creds, "secret_key", "secretKey", "SecretKey") == "" {
			return errors.New("dnspod credentials require secret_id and secret_key")
		}
	}
	return nil
}

func validateIssuerWrite(kind adminapi.CertificateIssuerKind, directory string, eabKeyID, eabHMACKey *string) (string, error) {
	dir := strings.TrimSpace(directory)
	if dir == "" {
		switch kind {
		case adminapi.CertificateIssuerKindGoogleTrustServices:
			dir = GoogleTrustServices
		default:
			dir = LetsEncrypt
		}
	}
	if u, err := url.Parse(dir); err != nil || u.Scheme != "https" || u.Host == "" {
		return "", errors.New("directory must be an https URL")
	}
	hasKID := eabKeyID != nil && strings.TrimSpace(*eabKeyID) != ""
	hasHMAC := eabHMACKey != nil && strings.TrimSpace(*eabHMACKey) != ""
	if hasKID != hasHMAC {
		return "", errors.New("set both eab_key_id and eab_hmac_key")
	}
	if hasHMAC {
		if _, err := DecodeEABKey(*eabHMACKey); err != nil {
			return "", fmt.Errorf("invalid eab_hmac_key: %w", err)
		}
	}
	return dir, nil
}

func firstNonEmpty(m map[string]string, keys ...string) string {
	for _, k := range keys {
		if v := strings.TrimSpace(m[k]); v != "" {
			return v
		}
	}
	return ""
}

// dynamicIssuer resolves workspace certificate issuance from persisted
// instance_settings (domains, dns_providers, certificate_issuers) managed by
// the Web console / admin API, falling back to static config issuers when no
// dynamic provider matches.
type dynamicIssuerResolver struct {
	st          *store.Store
	httpClient  *http.Client // optional override for tests
	propagation time.Duration
	dnsFactory  func(kind adminapi.DNSProviderKind, creds map[string]string) (DNSClient, error)
}

func (r *dynamicIssuerResolver) resolve(ctx context.Context, baseDomain string) (Issuer, string, bool, error) {
	if r == nil || r.st == nil {
		return nil, "", false, nil
	}
	settings, err := r.st.GetInstanceSettings(ctx)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, "", false, nil
		}
		return nil, "", false, err
	}
	var domains []adminapi.InstanceDomain
	var providers []adminapi.DNSProvider
	var issuers []adminapi.CertificateIssuer
	if len(settings.DomainsJSON) > 0 {
		_ = json.Unmarshal(settings.DomainsJSON, &domains)
	}
	if len(settings.DNSProvidersJSON) > 0 {
		_ = json.Unmarshal(settings.DNSProvidersJSON, &providers)
	}
	if len(settings.CertificateIssuersJSON) > 0 {
		_ = json.Unmarshal(settings.CertificateIssuersJSON, &issuers)
	}
	if len(providers) == 0 && len(domains) == 0 {
		return nil, "", false, nil
	}

	target := strings.ToLower(strings.TrimSuffix(baseDomain, "."))
	provByID := map[string]adminapi.DNSProvider{}
	for _, p := range providers {
		if isActiveStatus(p.Status) && p.Id != nil {
			provByID[*p.Id] = p
		}
	}
	issByID := map[string]adminapi.CertificateIssuer{}
	activeIssuers := make([]adminapi.CertificateIssuer, 0, len(issuers))
	for _, ci := range issuers {
		if isActiveIssuerStatus(ci.Status) {
			if ci.Id != nil {
				issByID[*ci.Id] = ci
			}
			activeIssuers = append(activeIssuers, ci)
		}
	}

	// 1. Check longest matching InstanceDomain binding (explicit domain -> dns_provider / certificate_issuer).
	var matchedDomain *adminapi.InstanceDomain
	for i := range domains {
		d := &domains[i]
		if d.Status != nil && (*d.Status == adminapi.DomainStatusDisabled || *d.Status == adminapi.DomainStatusDeleted) {
			continue
		}
		dom := strings.ToLower(strings.TrimSuffix(d.Domain, "."))
		if dom == "" || !inZone(target, dom) {
			continue
		}
		if matchedDomain == nil || len(dom) > len(strings.TrimSuffix(strings.ToLower(matchedDomain.Domain), ".")) {
			matchedDomain = d
		}
	}

	var chosenDNS *adminapi.DNSProvider
	var chosenIssuer *adminapi.CertificateIssuer
	if matchedDomain != nil {
		if matchedDomain.DnsProviderId != nil {
			if p, ok := provByID[*matchedDomain.DnsProviderId]; ok {
				chosenDNS = &p
			} else {
				return nil, "", true, fmt.Errorf("domain %s references unavailable dns provider %s", matchedDomain.Domain, *matchedDomain.DnsProviderId)
			}
		}
		if matchedDomain.CertificateIssuerId != nil {
			if ci, ok := issByID[*matchedDomain.CertificateIssuerId]; ok {
				chosenIssuer = &ci
			} else {
				return nil, "", true, fmt.Errorf("domain %s references unavailable certificate issuer %s", matchedDomain.Domain, *matchedDomain.CertificateIssuerId)
			}
		}
	}

	// 2. If the domain did not explicitly bind a DNS provider, pick the
	// dynamic DNSProvider with the longest matching zone.
	if chosenDNS == nil {
		bestLen := -1
		for i := range providers {
			p := &providers[i]
			if !isActiveStatus(p.Status) {
				continue
			}
			for _, z := range p.Zones {
				z = strings.ToLower(strings.TrimSuffix(z, "."))
				if z != "" && inZone(target, z) && len(z) > bestLen {
					bestLen = len(z)
					chosenDNS = p
				}
			}
		}
	}

	if chosenDNS == nil {
		return nil, "", false, nil
	}

	// Ignore bootstrap placeholders that have no persisted credentials so
	// static config.yaml issuers continue to handle them.
	if chosenDNS.Credentials == nil || len(*chosenDNS.Credentials) == 0 {
		if r.dnsFactory == nil {
			return nil, "", false, nil
		}
	}

	// 3. Pick a certificate issuer if the domain did not specify one.
	if chosenIssuer == nil {
		for i := range activeIssuers {
			if activeIssuers[i].Name == chosenDNS.Name {
				chosenIssuer = &activeIssuers[i]
				break
			}
		}
		if chosenIssuer == nil && len(activeIssuers) == 1 {
			chosenIssuer = &activeIssuers[0]
		}
		if chosenIssuer == nil && len(activeIssuers) > 1 {
			return nil, chosenDNS.Name, true, fmt.Errorf("multiple certificate issuers exist; bind certificate_issuer_id on domain %s", baseDomain)
		}
	}

	// Build DNSClient from decrypted credentials.
	creds, err := openCredMap(r.st, chosenDNS.Credentials)
	if err != nil {
		return nil, issuerNameOf(chosenIssuer, chosenDNS), true, fmt.Errorf("dns provider %s: %w", chosenDNS.Name, err)
	}
	var dnsClient DNSClient
	if r.dnsFactory != nil {
		dnsClient, err = r.dnsFactory(chosenDNS.Kind, creds)
	} else {
		dnsClient, err = buildDNSClient(chosenDNS.Kind, creds)
	}
	if err != nil {
		return nil, issuerNameOf(chosenIssuer, chosenDNS), true, fmt.Errorf("dns provider %s: %w", chosenDNS.Name, err)
	}

	acmeIssuer := &ACMEIssuer{
		Store:           r.st,
		Directory:       LetsEncrypt,
		DNS:             dnsClient,
		PropagationWait: r.propagation,
		http:            r.httpClient,
	}
	if chosenIssuer != nil {
		if chosenIssuer.Directory != "" {
			acmeIssuer.Directory = chosenIssuer.Directory
		} else if chosenIssuer.Kind == adminapi.CertificateIssuerKindGoogleTrustServices {
			acmeIssuer.Directory = GoogleTrustServices
		}
		if chosenIssuer.Email != nil {
			acmeIssuer.Email = string(*chosenIssuer.Email)
		}
		kid, err := openStringPtr(r.st, chosenIssuer.EabKeyId)
		if err != nil {
			return nil, chosenIssuer.Name, true, fmt.Errorf("certificate issuer %s eab_key_id: %w", chosenIssuer.Name, err)
		}
		hmacRaw, err := openStringPtr(r.st, chosenIssuer.EabHmacKey)
		if err != nil {
			return nil, chosenIssuer.Name, true, fmt.Errorf("certificate issuer %s eab_hmac_key: %w", chosenIssuer.Name, err)
		}
		if kid != "" && hmacRaw != "" {
			hmacBytes, err := DecodeEABKey(hmacRaw)
			if err != nil {
				return nil, chosenIssuer.Name, true, fmt.Errorf("certificate issuer %s eab_hmac_key: %w", chosenIssuer.Name, err)
			}
			acmeIssuer.EAB = &acme.ExternalAccountBinding{KID: kid, Key: hmacBytes}
		}
	}
	return acmeIssuer, issuerNameOf(chosenIssuer, chosenDNS), true, nil
}

func issuerNameOf(ci *adminapi.CertificateIssuer, dp *adminapi.DNSProvider) string {
	if ci != nil && ci.Name != "" {
		return ci.Name
	}
	if dp != nil && dp.Name != "" {
		return dp.Name
	}
	return "acme"
}

func isActiveStatus(s *adminapi.DNSProviderStatus) bool {
	if s == nil {
		return false
	}
	return *s == adminapi.DNSProviderStatusReady
}

func isActiveIssuerStatus(s *adminapi.CertificateIssuerStatus) bool {
	if s == nil {
		return false
	}
	return *s == adminapi.CertificateIssuerStatusReady
}

func domainCoveredByZones(domain string, zones []string) bool {
	target := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	if target == "" {
		return false
	}
	for _, z := range zones {
		z = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(z), "."))
		if z != "" && inZone(target, z) {
			return true
		}
	}
	return false
}

// recomputeDomainStatuses derives each InstanceDomain's readiness strictly from
// its bound DNSProvider and CertificateIssuer:
//
//	Domain.status == ready
//	  iff dns_provider_id points to a ready DNSProvider whose zones cover domain
//	  AND certificate_issuer_id points to a ready CertificateIssuer.
//
// Disabled/deleted domains are left untouched. Returns true if any domain
// transitioned into ready.
func recomputeDomainStatuses(domains []adminapi.InstanceDomain, providers []adminapi.DNSProvider, issuers []adminapi.CertificateIssuer, now time.Time) (anyBecameReady bool) {
	provByID := make(map[string]adminapi.DNSProvider, len(providers))
	for _, p := range providers {
		if p.Id != nil {
			provByID[*p.Id] = p
		}
	}
	issByID := make(map[string]adminapi.CertificateIssuer, len(issuers))
	for _, ci := range issuers {
		if ci.Id != nil {
			issByID[*ci.Id] = ci
		}
	}
	for i := range domains {
		d := &domains[i]
		prevReady := d.Status != nil && *d.Status == adminapi.DomainStatusReady
		if d.Status != nil && (*d.Status == adminapi.DomainStatusDisabled || *d.Status == adminapi.DomainStatusDeleted) {
			continue
		}
		var reasons []string
		failed := false

		// Check DNSProvider binding + readiness + zone coverage.
		if d.DnsProviderId == nil || *d.DnsProviderId == "" {
			reasons = append(reasons, "dns_provider_id is not bound")
		} else if dp, ok := provByID[*d.DnsProviderId]; !ok {
			failed = true
			reasons = append(reasons, "bound DNS provider not found")
		} else if !domainCoveredByZones(d.Domain, dp.Zones) {
			failed = true
			reasons = append(reasons, fmt.Sprintf("DNS provider %q zones %v do not cover %s", dp.Name, dp.Zones, d.Domain))
		} else if dp.Status == nil || *dp.Status == adminapi.DNSProviderStatusPending || *dp.Status == adminapi.DNSProviderStatusVerifying {
			reasons = append(reasons, fmt.Sprintf("DNS provider %q is not ready yet", dp.Name))
		} else if *dp.Status != adminapi.DNSProviderStatusReady {
			failed = true
			if dp.LastError != nil && *dp.LastError != "" {
				reasons = append(reasons, fmt.Sprintf("DNS provider %q failed: %s", dp.Name, *dp.LastError))
			} else {
				reasons = append(reasons, fmt.Sprintf("DNS provider %q status is %s", dp.Name, *dp.Status))
			}
		}

		// Check CertificateIssuer binding + readiness.
		if d.CertificateIssuerId == nil || *d.CertificateIssuerId == "" {
			reasons = append(reasons, "certificate_issuer_id is not bound")
		} else if ci, ok := issByID[*d.CertificateIssuerId]; !ok {
			failed = true
			reasons = append(reasons, "bound certificate issuer not found")
		} else if ci.Status == nil || *ci.Status == adminapi.CertificateIssuerStatusPending || *ci.Status == adminapi.CertificateIssuerStatusVerifying {
			reasons = append(reasons, fmt.Sprintf("certificate issuer %q is not ready yet", ci.Name))
		} else if *ci.Status != adminapi.CertificateIssuerStatusReady {
			failed = true
			if ci.LastError != nil && *ci.LastError != "" {
				reasons = append(reasons, fmt.Sprintf("certificate issuer %q failed: %s", ci.Name, *ci.LastError))
			} else {
				reasons = append(reasons, fmt.Sprintf("certificate issuer %q status is %s", ci.Name, *ci.Status))
			}
		}

		if len(reasons) == 0 {
			st := adminapi.DomainStatusReady
			d.Status = &st
			d.LastError = nil
			if !prevReady || d.VerifiedAt == nil {
				t := now.UTC()
				d.VerifiedAt = &t
			}
			if !prevReady {
				anyBecameReady = true
			}
		} else if failed {
			st := adminapi.DomainStatusFailed
			d.Status = &st
			msg := strings.Join(reasons, "; ")
			d.LastError = &msg
		} else {
			st := adminapi.DomainStatusPending
			d.Status = &st
			msg := strings.Join(reasons, "; ")
			d.LastError = &msg
		}
	}
	return anyBecameReady
}

// buildACMEIssuerFromDynamic constructs an ACMEIssuer from a persisted
// CertificateIssuer record (decrypting any sealed EAB credentials).
func (r *dynamicIssuerResolver) buildACMEIssuer(ci adminapi.CertificateIssuer, dnsClient DNSClient) (*ACMEIssuer, error) {
	acmeIssuer := &ACMEIssuer{
		Store:           r.st,
		Directory:       LetsEncrypt,
		DNS:             dnsClient,
		PropagationWait: r.propagation,
		http:            r.httpClient,
	}
	if ci.Directory != "" {
		acmeIssuer.Directory = ci.Directory
	} else if ci.Kind == adminapi.CertificateIssuerKindGoogleTrustServices {
		acmeIssuer.Directory = GoogleTrustServices
	}
	if ci.Email != nil {
		acmeIssuer.Email = string(*ci.Email)
	}
	kid, err := openStringPtr(r.st, ci.EabKeyId)
	if err != nil {
		return nil, fmt.Errorf("certificate issuer %s eab_key_id: %w", ci.Name, err)
	}
	hmacRaw, err := openStringPtr(r.st, ci.EabHmacKey)
	if err != nil {
		return nil, fmt.Errorf("certificate issuer %s eab_hmac_key: %w", ci.Name, err)
	}
	if kid != "" && hmacRaw != "" {
		hmacBytes, err := DecodeEABKey(hmacRaw)
		if err != nil {
			return nil, fmt.Errorf("certificate issuer %s eab_hmac_key: %w", ci.Name, err)
		}
		acmeIssuer.EAB = &acme.ExternalAccountBinding{KID: kid, Key: hmacBytes}
	}
	return acmeIssuer, nil
}

// buildDNSClientFromDynamic constructs a DNSClient from a persisted DNSProvider
// record, respecting r.dnsFactory in tests.
func (r *dynamicIssuerResolver) buildDNSClientFromDynamic(dp adminapi.DNSProvider) (DNSClient, error) {
	creds, err := openCredMap(r.st, dp.Credentials)
	if err != nil {
		return nil, fmt.Errorf("dns provider %s: %w", dp.Name, err)
	}
	if r.dnsFactory != nil {
		return r.dnsFactory(dp.Kind, creds)
	}
	return buildDNSClient(dp.Kind, creds)
}

// hasReadyDomain reports whether host is covered by an InstanceDomain whose
// status is ready.
func (r *dynamicIssuerResolver) hasReadyDomain(ctx context.Context, host string) (matchedDomain *adminapi.InstanceDomain, allDomains []adminapi.InstanceDomain, err error) {
	if r == nil || r.st == nil {
		return nil, nil, nil
	}
	settings, err := r.st.GetInstanceSettings(ctx)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, nil, nil
		}
		return nil, nil, err
	}
	if len(settings.DomainsJSON) > 0 {
		_ = json.Unmarshal(settings.DomainsJSON, &allDomains)
	}
	target := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	for i := range allDomains {
		d := &allDomains[i]
		dom := strings.ToLower(strings.TrimSuffix(d.Domain, "."))
		if dom == "" || !inZone(target, dom) {
			continue
		}
		if matchedDomain == nil || len(dom) > len(strings.TrimSuffix(strings.ToLower(matchedDomain.Domain), ".")) {
			matchedDomain = d
		}
	}
	return matchedDomain, allDomains, nil
}

func buildDNSClient(kind adminapi.DNSProviderKind, creds map[string]string) (DNSClient, error) {
	switch kind {
	case adminapi.DNSProviderKindCloudflare:
		tok := firstNonEmpty(creds, "api_token", "token")
		if tok == "" {
			return nil, errors.New("missing cloudflare credentials.api_token")
		}
		return &CloudflareClient{Token: tok}, nil
	case adminapi.DNSProviderKindDnspod:
		id := firstNonEmpty(creds, "secret_id", "secretId", "SecretId")
		key := firstNonEmpty(creds, "secret_key", "secretKey", "SecretKey")
		if id == "" || key == "" {
			return nil, errors.New("missing dnspod credentials.secret_id or credentials.secret_key")
		}
		return &DNSPodClient{SecretID: id, SecretKey: key}, nil
	default:
		return nil, fmt.Errorf("unsupported dns provider kind %q", kind)
	}
}
