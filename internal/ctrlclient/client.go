// Package ctrlclient implements the post-quantum gRPC ControlService client
// shared by agentrelay (system:relays) and agentedge (system:edges).
//
// It implements the Kubernetes kubelet bootstrap & rotation flow:
//  1. Connects over TLS 1.3 + X25519MLKEM768 trusting the ML-DSA-65 control CA.
//  2. Calls Enroll with a Bootstrap Token and locally generated ML-DSA-65 CSR
//     to obtain a short-lived SPIFFE X.509 mTLS certificate (and/or ML-DSA-65
//     signed Bearer Token for L7 GRPCRoute/CDN mode).
//  3. Automatically rotates credentials before half-life.
//  4. Maintains periodic RenewLease heartbeats and Watch(since_version) stream
//     with automatic cross-replica resume.
package ctrlclient

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"

	"agentd/internal/identity"
	"agentd/internal/pqc"
	"agentd/internal/wire/pb"
)

// Config configures a ControlService gRPC client.
type Config struct {
	Kind           pb.ComponentKind // COMPONENT_RELAY | COMPONENT_EDGE
	Name           string
	DataKey        identity.PrivateKey
	RelayReg       *pb.RelayRegistration
	EdgeReg        *pb.EdgeRegistration
	GRPCAddr       string // host:port (or https://host:port)
	ServerName     string // optional TLS SNI override
	AuthMode       string // "mtls" (default) | "bearer"
	BootstrapToken string
	CAPEM          []byte // ML-DSA-65 control CA PEM
	CAFile         string // path to control CA PEM
	CAFetchURL     string // optional fallback URL (e.g. http://agentserver:7800/.well-known/control-ca.pem)
	LeaseTTL       time.Duration
	DialContext    func(ctx context.Context, addr string) (net.Conn, error)
	Logger         *slog.Logger
}

// Client manages enrollment, rotation, RPC calls, leases, and Watch streaming.
type Client struct {
	cfg Config
	log *slog.Logger

	OnWatchEvent func(*pb.WatchEvent)
	OnEnrolled   func(*pb.EnrollResponse)
	OnlineNodes  func() [][]byte
	IsReady      func() bool
	PeerStatus   func() (connected []string, failed []*pb.PeerDialFailure, rttMs map[string]uint32)

	mu           sync.RWMutex
	caPEM        []byte
	workloadCert *tls.Certificate
	conn         *grpc.ClientConn
	rpc          pb.ControlServiceClient
	spiffeID     string
	bearerToken  string
	certExp      time.Time
	bearerExp    time.Time
	ready        bool
	readyCh      chan struct{}
	lastVersion  uint64
	leaseWake    chan struct{}
}

// New creates a ControlService client.
func New(cfg Config) *Client {
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.AuthMode == "" {
		cfg.AuthMode = "mtls"
	}
	if cfg.LeaseTTL <= 0 {
		cfg.LeaseTTL = 30 * time.Second
	}
	return &Client{
		cfg:       cfg,
		log:       cfg.Logger,
		caPEM:     append([]byte(nil), cfg.CAPEM...),
		readyCh:   make(chan struct{}),
		leaseWake: make(chan struct{}, 1),
	}
}

// TriggerLease requests an immediate RenewLease heartbeat (e.g. as soon as the
// relay receives its TLS certificate and transitions to ready=true).
func (c *Client) TriggerLease() {
	select {
	case c.leaseWake <- struct{}{}:
	default:
	}
}

// Name returns the component's authoritative name (updated after Enroll if
// initially omitted by a standalone relay enrolling with a bound token).
func (c *Client) Name() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.cfg.Name
}

func (c *Client) kindString() string {
	if c.cfg.Kind == pb.ComponentKind_COMPONENT_EDGE {
		return "edge"
	}
	return "relay"
}

func (c *Client) targetAddrAndSNI() (addr, sni string) {
	raw := strings.TrimSpace(c.cfg.GRPCAddr)
	if strings.Contains(raw, "://") {
		if u, err := url.Parse(raw); err == nil && u.Host != "" {
			raw = u.Host
			if !strings.Contains(raw, ":") {
				raw += ":8443"
			}
		}
	}
	addr = raw
	if c.cfg.ServerName != "" {
		return addr, c.cfg.ServerName
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return addr, addr
	}
	return addr, host
}

func (c *Client) loadCA(ctx context.Context) ([]byte, error) {
	c.mu.RLock()
	if len(c.caPEM) > 0 {
		out := append([]byte(nil), c.caPEM...)
		c.mu.RUnlock()
		return out, nil
	}
	c.mu.RUnlock()
	if c.cfg.CAFile != "" {
		b, err := os.ReadFile(c.cfg.CAFile)
		if err != nil {
			return nil, fmt.Errorf("read control ca_file: %w", err)
		}
		c.mu.Lock()
		c.caPEM = b
		c.mu.Unlock()
		return b, nil
	}
	if c.cfg.CAFetchURL != "" {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.cfg.CAFetchURL, nil)
		if err != nil {
			return nil, err
		}
		resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("fetch control CA: HTTP %d", resp.StatusCode)
		}
		b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if err != nil {
			return nil, err
		}
		if _, err := pqc.ClientTLSConfig(b, "localhost", nil); err != nil {
			return nil, fmt.Errorf("fetch control CA: response is not a valid PEM certificate: %w", err)
		}
		c.mu.Lock()
		c.caPEM = b
		c.mu.Unlock()
		return b, nil
	}
	return nil, errors.New("no control CA configured (set ca_file, CAPEM or CAFetchURL)")
}

func (c *Client) dialGRPC(caPEM []byte, clientCert *tls.Certificate) (*grpc.ClientConn, error) {
	addr, sni := c.targetAddrAndSNI()
	tlsCfg, err := pqc.ClientTLSConfig(caPEM, sni, clientCert)
	if err != nil {
		return nil, err
	}
	opts := []grpc.DialOption{
		grpc.WithTransportCredentials(credentials.NewTLS(tlsCfg)),
		grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(32<<20), grpc.MaxCallSendMsgSize(32<<20)),
	}
	if c.cfg.DialContext != nil {
		opts = append(opts, grpc.WithContextDialer(c.cfg.DialContext))
		// Bypass default DNS resolver so custom DialContext resolves synthetic
		// test hostnames directly without external DNS lookup.
		if !strings.Contains(addr, ":///") {
			addr = "passthrough:///" + addr
		}
	}
	return grpc.NewClient(addr, opts...)
}

// enroll performs initial ML-DSA-65 CSR enrollment or credential rotation.
func (c *Client) enroll(ctx context.Context) error {
	caPEM, err := c.loadCA(ctx)
	if err != nil {
		return err
	}
	c.mu.RLock()
	currentName := c.cfg.Name
	existingRPC := c.rpc
	existingBearer := c.bearerToken
	c.mu.RUnlock()

	csrName := currentName
	if csrName == "" {
		csrName = "pending"
	}
	_, keyPEM, csrDER, err := pqc.CreateWorkloadCSR(c.kindString(), csrName)
	if err != nil {
		return fmt.Errorf("create ML-DSA-65 CSR: %w", err)
	}

	var tmpConn *grpc.ClientConn
	rpcClient := existingRPC
	callCtx := ctx
	if rpcClient == nil {
		var err error
		tmpConn, err = c.dialGRPC(caPEM, nil)
		if err != nil {
			return err
		}
		defer tmpConn.Close()
		rpcClient = pb.NewControlServiceClient(tmpConn)
		if c.cfg.BootstrapToken != "" {
			callCtx = metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+c.cfg.BootstrapToken)
		}
	} else if c.cfg.AuthMode == "bearer" && existingBearer != "" {
		callCtx = metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+existingBearer)
	}

	req := &pb.EnrollRequest{
		Kind:          c.cfg.Kind,
		Name:          currentName,
		CsrDer:        csrDER,
		DataPublicKey: identity.Public(c.cfg.DataKey),
		Relay:         c.cfg.RelayReg,
		Edge:          c.cfg.EdgeReg,
		IssueBearer:   c.cfg.AuthMode == "bearer",
	}
	resp, err := rpcClient.Enroll(callCtx, req)
	if err != nil && existingRPC != nil && c.cfg.BootstrapToken != "" {
		// Existing credential may have expired; retry with bootstrap token.
		bc, derr := c.dialGRPC(caPEM, nil)
		if derr != nil {
			return err
		}
		defer bc.Close()
		bctx := metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+c.cfg.BootstrapToken)
		resp, err = pb.NewControlServiceClient(bc).Enroll(bctx, req)
	}
	if err != nil {
		return fmt.Errorf("enroll: %w", err)
	}
	if len(resp.CaCertPem) > 0 {
		caPEM = resp.CaCertPem
	}

	var clientCert *tls.Certificate
	var workloadCert *tls.Certificate
	if len(resp.CertPem) > 0 {
		pair, err := tls.X509KeyPair(resp.CertPem, keyPEM)
		if err != nil {
			return fmt.Errorf("load enrolled ML-DSA-65 cert: %w", err)
		}
		workloadCert = &pair
		if c.cfg.AuthMode != "bearer" {
			clientCert = &pair
		}
	}
	newConn, err := c.dialGRPC(caPEM, clientCert)
	if err != nil {
		return fmt.Errorf("dial authenticated control gRPC: %w", err)
	}
	newRPC := pb.NewControlServiceClient(newConn)

	c.mu.Lock()
	oldConn := c.conn
	if resp.RelayName != "" {
		c.cfg.Name = resp.RelayName
	} else if resp.EdgeName != "" {
		c.cfg.Name = resp.EdgeName
	}
	c.caPEM = caPEM
	c.workloadCert = workloadCert
	c.conn = newConn
	c.rpc = newRPC
	c.spiffeID = resp.SpiffeId
	c.bearerToken = resp.BearerToken
	if resp.CertExpiresAt > 0 {
		c.certExp = time.Unix(int64(resp.CertExpiresAt), 0)
	}
	if resp.BearerExpiresAt > 0 {
		c.bearerExp = time.Unix(int64(resp.BearerExpiresAt), 0)
	}
	if !c.ready {
		c.ready = true
		close(c.readyCh)
	}
	c.mu.Unlock()
	if oldConn != nil {
		_ = oldConn.Close()
	}
	if c.OnEnrolled != nil {
		c.OnEnrolled(resp)
	}
	c.log.Info("control plane enrolled", "spiffe_id", resp.SpiffeId, "auth_mode", c.cfg.AuthMode)
	return nil
}

// Connected reports whether the client holds an enrolled control connection.
func (c *Client) Connected() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.ready && c.rpc != nil
}

// SPIFFEID returns the enrolled SPIFFE workload identity.
func (c *Client) SPIFFEID() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.spiffeID
}

// WorkloadTLS returns the current control-plane ML-DSA-65 CA PEM and enrolled
// SPIFFE workload mTLS certificate for internal Relay <-> Edge PQ TLS 1.3 links.
func (c *Client) WorkloadTLS() (caPEM []byte, cert tls.Certificate, ok bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if len(c.caPEM) == 0 || c.workloadCert == nil {
		return nil, tls.Certificate{}, false
	}
	return append([]byte(nil), c.caPEM...), *c.workloadCert, true
}

func (c *Client) authContext(ctx context.Context) (pb.ControlServiceClient, context.Context, error) {
	c.mu.RLock()
	rpc := c.rpc
	tok := c.bearerToken
	c.mu.RUnlock()
	if rpc == nil {
		return nil, ctx, errors.New("control client not enrolled yet")
	}
	if c.cfg.AuthMode == "bearer" && tok != "" {
		ctx = metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+tok)
	}
	return rpc, ctx, nil
}

// Lookup invokes ControlService.Lookup.
func (c *Client) Lookup(ctx context.Context, q *pb.RelayLookup) (*pb.RelayAnswer, error) {
	rpc, actx, err := c.authContext(ctx)
	if err != nil {
		return nil, err
	}
	return rpc.Lookup(actx, q)
}

// ReportNodeMessage invokes ControlService.ReportNodeMessage (system:relays).
func (c *Client) ReportNodeMessage(ctx context.Context, nm *pb.NodeMessage) (*pb.ReportAck, error) {
	rpc, actx, err := c.authContext(ctx)
	if err != nil {
		return nil, err
	}
	return rpc.ReportNodeMessage(actx, nm)
}

// RenewLease invokes ControlService.RenewLease.
func (c *Client) RenewLease(ctx context.Context, fullSync bool, allKeys, newlyOn, newlyOff [][]byte) error {
	rpc, actx, err := c.authContext(ctx)
	if err != nil {
		return err
	}
	ready := true
	if c.IsReady != nil {
		ready = c.IsReady()
	}
	var connectedPeers []string
	var failedPeers []*pb.PeerDialFailure
	var peerRTTMs map[string]uint32
	if fullSync && c.PeerStatus != nil {
		connectedPeers, failedPeers, peerRTTMs = c.PeerStatus()
	}
	_, err = rpc.RenewLease(actx, &pb.LeaseRequest{
		Kind:           c.cfg.Kind,
		Name:           c.Name(),
		TtlSeconds:     uint32(c.cfg.LeaseTTL / time.Second),
		OnlineNodes:    allKeys,
		FullSync:       fullSync,
		NewlyOnline:    newlyOn,
		NewlyOffline:   newlyOff,
		Ready:          ready,
		ConnectedPeers: connectedPeers,
		FailedPeers:    failedPeers,
		PeerRttMs:      peerRTTMs,
	})
	return err
}

// Run maintains enrollment, periodic RenewLease heartbeats, credential
// rotation, and the Watch stream until ctx is cancelled.
func (c *Client) Run(ctx context.Context) {
	defer c.Close()

	// Step 1: initial enrollment loop with backoff.
	backoff := 200 * time.Millisecond
	for ctx.Err() == nil {
		ectx, cancel := context.WithTimeout(ctx, 15*time.Second)
		err := c.enroll(ectx)
		cancel()
		if err == nil {
			break
		}
		c.log.Warn("control enrollment failed; retrying", "err", err)
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		if backoff *= 2; backoff > 10*time.Second {
			backoff = 10 * time.Second
		}
	}

	// Step 2: start lease heartbeat + credential rotation loop.
	go c.leaseAndRotateLoop(ctx)

	// Step 3: watch loop with automatic reconnect and since_version resume.
	watchBackoff := 200 * time.Millisecond
	for ctx.Err() == nil {
		start := time.Now()
		err := c.watchOnce(ctx)
		if ctx.Err() != nil {
			return
		}
		c.log.Warn("control watch ended; reconnecting", "err", err)
		if time.Since(start) > 30*time.Second {
			watchBackoff = 200 * time.Millisecond
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(watchBackoff):
		}
		if watchBackoff *= 2; watchBackoff > 10*time.Second {
			watchBackoff = 10 * time.Second
		}
	}
}

func (c *Client) watchOnce(ctx context.Context) error {
	rpc, actx, err := c.authContext(ctx)
	if err != nil {
		return err
	}
	c.mu.RLock()
	since := c.lastVersion
	c.mu.RUnlock()
	stream, err := rpc.Watch(actx, &pb.WatchRequest{
		Kind:         c.cfg.Kind,
		Name:         c.Name(),
		SinceVersion: since,
	})
	if err != nil {
		return err
	}
	for {
		ev, err := stream.Recv()
		if err != nil {
			return err
		}
		if ev.Version > 0 {
			c.mu.Lock()
			if ev.Version > c.lastVersion {
				c.lastVersion = ev.Version
			}
			c.mu.Unlock()
		}
		if c.OnWatchEvent != nil {
			c.OnWatchEvent(ev)
		}
	}
}

func (c *Client) leaseAndRotateLoop(ctx context.Context) {
	interval := c.cfg.LeaseTTL / 3
	if interval < 2*time.Second {
		interval = 2 * time.Second
	}
	sendFull := func() {
		var nodes [][]byte
		if c.OnlineNodes != nil {
			nodes = c.OnlineNodes()
		}
		lctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		err := c.RenewLease(lctx, true, nodes, nil, nil)
		cancel()
		if err != nil && ctx.Err() == nil {
			c.log.Debug("renew lease failed", "err", err)
		}
	}
	sendFull()
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-c.leaseWake:
			sendFull()
			continue
		case <-t.C:
		}
		sendFull()
		if c.needsRotation() {
			rctx, cancel := context.WithTimeout(ctx, 15*time.Second)
			if err := c.enroll(rctx); err != nil {
				c.log.Warn("credential rotation failed", "err", err)
			}
			cancel()
		}
	}
}

func (c *Client) needsRotation() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	now := time.Now()
	if c.cfg.AuthMode == "bearer" {
		return !c.bearerExp.IsZero() && now.After(c.bearerExp.Add(-15*time.Minute))
	}
	return !c.certExp.IsZero() && now.After(c.certExp.Add(-24*time.Hour))
}

// Close shuts down the underlying gRPC connection.
func (c *Client) Close() {
	c.mu.Lock()
	conn := c.conn
	c.conn = nil
	c.rpc = nil
	c.ready = false
	c.mu.Unlock()
	if conn != nil {
		_ = conn.Close()
	}
}
