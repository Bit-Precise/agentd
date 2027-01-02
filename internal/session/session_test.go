package session

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"sync"
	"testing"
	"time"

	"agentd/internal/identity"
	"agentd/internal/wire"
	"agentd/internal/wire/pb"
)

func keys(t *testing.T) (identity.PublicKey, identity.PrivateKey) {
	t.Helper()
	priv, err := identity.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return identity.Public(priv), priv
}

type result struct {
	conn  *Conn
	hello *pb.ClientHello
	err   error
}

func handshake(t *testing.T, clientPriv identity.PrivateKey, serverPub identity.PublicKey, serverPriv identity.PrivateKey, decide DecideFunc, hello *pb.ClientHello) (*Conn, *pb.ServerHello, error, result) {
	t.Helper()
	a, b := net.Pipe()
	done := make(chan result, 1)
	go func() {
		c, h, err := Server(b, ResponderConfig{Local: serverPriv, Decide: decide})
		done <- result{c, h, err}
	}()
	c, sh, err := Client(a, InitiatorConfig{Local: clientPriv, Remote: serverPub, Hello: hello})
	if err != nil {
		a.Close()
	}
	r := <-done
	return c, sh, err, r
}

func okDecide(_ *pb.ClientHello, _ identity.PublicKey) *pb.ServerHello {
	return &pb.ServerHello{Status: pb.Status_OK, Workspace: "home.example.com", Name: "laptop"}
}

func TestHandshakeAndDataTransfer(t *testing.T) {
	cpub, cpriv := keys(t)
	spub, spriv := keys(t)
	var gotIdentity identity.PublicKey
	decide := func(h *pb.ClientHello, id identity.PublicKey) *pb.ServerHello {
		gotIdentity = id
		return okDecide(h, id)
	}
	c, sh, err, r := handshake(t, cpriv, spub, spriv, decide, &pb.ClientHello{SessionKind: pb.SessionKind_SESSION_NODE})
	if err != nil || r.err != nil {
		t.Fatalf("handshake: client=%v server=%v", err, r.err)
	}
	defer c.Close()
	defer r.conn.Close()
	if !bytes.Equal(gotIdentity, cpub) || !bytes.Equal(r.conn.RemoteIdentity(), cpub) || !bytes.Equal(c.RemoteIdentity(), spub) {
		t.Fatal("identities not propagated")
	}
	if sh.Name != "laptop" || !bytes.Equal(sh.ServerIdentity, spub) || len(sh.SessionId) != 16 || sh.Version != wire.MinorVersion {
		t.Fatalf("server hello: %v", sh)
	}
	payload := make([]byte, 1<<20+123)
	rand.Read(payload)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		if _, err := c.Write(payload); err != nil {
			t.Errorf("write: %v", err)
		}
	}()
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(r.conn, got); err != nil {
		t.Fatalf("read: %v", err)
	}
	wg.Wait()
	if !bytes.Equal(got, payload) {
		t.Fatal("payload corrupted")
	}
}

func TestWrongResponderKeyFails(t *testing.T) {
	_, cpriv := keys(t)
	_, spriv := keys(t)
	otherPub, _ := keys(t)
	_, _, err, r := handshake(t, cpriv, otherPub, spriv, okDecide, &pb.ClientHello{})
	if err == nil {
		t.Fatal("client accepted a responder with the wrong static key")
	}
	if r.err == nil {
		t.Fatal("server should see connection closed after client rejects server auth")
	}
}

func TestRejectionIsDeliveredToClient(t *testing.T) {
	_, cpriv := keys(t)
	spub, spriv := keys(t)
	decide := func(*pb.ClientHello, identity.PublicKey) *pb.ServerHello {
		return &pb.ServerHello{Status: pb.Status_NOT_A_MEMBER, Message: "removed"}
	}
	_, sh, err, r := handshake(t, cpriv, spub, spriv, decide, &pb.ClientHello{})
	var he *HelloError
	if !errors.As(err, &he) || he.Hello.Status != pb.Status_NOT_A_MEMBER || sh.GetMessage() != "removed" {
		t.Fatalf("client: %v %v", err, sh)
	}
	if r.err == nil || r.conn != nil {
		t.Fatal("server should report the rejection and return no conn")
	}
}

func TestIdentityMismatchRejected(t *testing.T) {
	_, cpriv := keys(t)
	spub, spriv := keys(t)
	otherPub, _ := keys(t)
	called := false
	decide := func(*pb.ClientHello, identity.PublicKey) *pb.ServerHello { called = true; return &pb.ServerHello{} }
	_, _, err, _ := handshake(t, cpriv, spub, spriv, decide, &pb.ClientHello{Identity: otherPub})
	var he *HelloError
	if !errors.As(err, &he) || he.Hello.Status != pb.Status_IDENTITY_MISMATCH || called {
		t.Fatalf("expected IDENTITY_MISMATCH before Decide, got %v (decide called %v)", err, called)
	}
}

func TestVersionMismatchRejected(t *testing.T) {
	_, cpriv := keys(t)
	spub, spriv := keys(t)
	_, _, err, _ := handshake(t, cpriv, spub, spriv, okDecide, &pb.ClientHello{MinVersion: 5, MaxVersion: 9})
	var he *HelloError
	if !errors.As(err, &he) || he.Hello.Status != pb.Status_VERSION_MISMATCH {
		t.Fatalf("expected VERSION_MISMATCH, got %v", err)
	}
}

func TestRekeyKeepsBothSidesInSync(t *testing.T) {
	old := rekeyInterval
	rekeyInterval = 3
	defer func() { rekeyInterval = old }()
	_, cpriv := keys(t)
	spub, spriv := keys(t)
	c, _, err, r := handshake(t, cpriv, spub, spriv, okDecide, &pb.ClientHello{})
	if err != nil || r.err != nil {
		t.Fatal(err, r.err)
	}
	defer c.Close()
	defer r.conn.Close()
	writerDone := make(chan struct{})
	go func() {
		defer close(writerDone)
		for i := 0; i < 50; i++ {
			c.Write([]byte{byte(i)})
		}
	}()
	buf := make([]byte, 50)
	if _, err := io.ReadFull(r.conn, buf); err != nil {
		t.Fatal(err)
	}
	<-writerDone
	for i, b := range buf {
		if b != byte(i) {
			t.Fatalf("byte %d = %d", i, b)
		}
	}
}

func TestYamuxOverSession(t *testing.T) {
	_, cpriv := keys(t)
	spub, spriv := keys(t)
	c, _, err, r := handshake(t, cpriv, spub, spriv, okDecide, &pb.ClientHello{})
	if err != nil || r.err != nil {
		t.Fatal(err, r.err)
	}
	cmux, err := NewMux(c, true)
	if err != nil {
		t.Fatal(err)
	}
	defer cmux.Close()
	smux, err := NewMux(r.conn, false)
	if err != nil {
		t.Fatal(err)
	}
	defer smux.Close()

	go func() {
		for {
			s, err := smux.AcceptStream()
			if err != nil {
				return
			}
			go func(s *Stream) {
				defer s.Close()
				io.Copy(s, s)
			}(s)
		}
	}()

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			s, err := cmux.OpenStream(t.Context())
			if err != nil {
				t.Errorf("open %d: %v", i, err)
				return
			}
			defer s.Close()
			msg := bytes.Repeat([]byte{byte(i + 1)}, 1024)
			if _, err := s.Write(msg); err != nil {
				t.Errorf("write: %v", err)
				return
			}
			s.CloseWrite()
			got, err := io.ReadAll(s)
			if err != nil || !bytes.Equal(got, msg) {
				t.Errorf("echo %d: %v len=%d", i, err, len(got))
			}
		}(i)
	}
	wg.Wait()
	_ = time.Second
}

func makeLoopbackTLSConfigs(t *testing.T, curves []tls.CurveID) (*tls.Config, *tls.Config) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "relay.test"},
		DNSNames:     []string{"relay.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(parsed)
	srvCfg := &tls.Config{
		Certificates:     []tls.Certificate{cert},
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: curves,
	}
	cliCfg := &tls.Config{
		RootCAs:          pool,
		ServerName:       "relay.test",
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: curves,
	}
	return cliCfg, srvCfg
}

func tlsPipe(t *testing.T, cliCfg, srvCfg *tls.Config) (*tls.Conn, *tls.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	type srvRes struct {
		c   *tls.Conn
		err error
	}
	srvCh := make(chan srvRes, 1)
	go func() {
		raw, err := ln.Accept()
		if err != nil {
			srvCh <- srvRes{nil, err}
			return
		}
		sc := tls.Server(raw, srvCfg)
		if err := sc.Handshake(); err != nil {
			raw.Close()
			srvCh <- srvRes{nil, err}
			return
		}
		srvCh <- srvRes{sc, nil}
	}()
	cc, err := tls.Dial("tcp", ln.Addr().String(), cliCfg)
	if err != nil {
		t.Fatalf("client tls handshake: %v", err)
	}
	sr := <-srvCh
	if sr.err != nil {
		cc.Close()
		t.Fatalf("server tls handshake: %v", sr.err)
	}
	return cc, sr.c
}

func TestChannelBoundSingleLayerPQHandshakeAndDataTransfer(t *testing.T) {
	cpub, cpriv := keys(t)
	spub, spriv := keys(t)
	cliCfg, srvCfg := makeLoopbackTLSConfigs(t, []tls.CurveID{tls.X25519MLKEM768})
	cc, sc := tlsPipe(t, cliCfg, srvCfg)
	defer cc.Close()
	defer sc.Close()

	done := make(chan result, 1)
	go func() {
		c, h, err := Server(sc, ResponderConfig{Local: spriv, Decide: okDecide})
		done <- result{c, h, err}
	}()
	c, sh, err := Client(cc, InitiatorConfig{Local: cpriv, Remote: spub, Hello: &pb.ClientHello{SessionKind: pb.SessionKind_SESSION_NODE}})
	r := <-done
	if err != nil || r.err != nil {
		t.Fatalf("channel-bound handshake: client=%v server=%v", err, r.err)
	}
	defer c.Close()
	defer r.conn.Close()

	if !c.ChannelBound() || !r.conn.ChannelBound() {
		t.Fatalf("expected channel-bound single-layer mode on both ends, got client=%v server=%v", c.ChannelBound(), r.conn.ChannelBound())
	}
	if c.OuterCurveID() != tls.X25519MLKEM768 || r.conn.OuterCurveID() != tls.X25519MLKEM768 {
		t.Fatalf("unexpected outer curve: client=%v server=%v", c.OuterCurveID(), r.conn.OuterCurveID())
	}
	if !bytes.Equal(r.conn.RemoteIdentity(), cpub) || !bytes.Equal(c.RemoteIdentity(), spub) || sh.Name != "laptop" {
		t.Fatalf("identities or hello mismatch: sh=%v", sh)
	}

	// Verify yamux + large bidirectional payload transfer directly over the single outer PQ TLS 1.3 stream.
	cmux, err := NewMux(c, true)
	if err != nil {
		t.Fatal(err)
	}
	defer cmux.Close()
	smux, err := NewMux(r.conn, false)
	if err != nil {
		t.Fatal(err)
	}
	defer smux.Close()

	go func() {
		for {
			s, err := smux.AcceptStream()
			if err != nil {
				return
			}
			go func(s *Stream) {
				defer s.Close()
				io.Copy(s, s)
			}(s)
		}
	}()

	s, err := cmux.OpenStream(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	payload := make([]byte, 1<<20+77)
	rand.Read(payload)
	go func() {
		_, _ = s.Write(payload)
		_ = s.CloseWrite()
	}()
	got, err := io.ReadAll(s)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("channel-bound yamux echo mismatch: err=%v len=%d", err, len(got))
	}
}

func TestChannelBoundMITMRejectedBeforeClientHello(t *testing.T) {
	_, cpriv := keys(t)
	spub, spriv := keys(t)
	cliCfg, srvCfg := makeLoopbackTLSConfigs(t, []tls.CurveID{tls.X25519MLKEM768})

	// Two independent PQ TLS 1.3 connections bridged by a MITM proxy: each leg
	// has a different RFC 9266 ExportKeyingMaterial, so serverSig must fail on
	// the client before ClientHello (and any JoinToken) is ever sent.
	clientLegC, mitmClientLeg := tlsPipe(t, cliCfg, srvCfg)
	mitmServerLeg, serverLegS := tlsPipe(t, cliCfg, srvCfg)
	defer clientLegC.Close()
	defer mitmClientLeg.Close()
	defer mitmServerLeg.Close()
	defer serverLegS.Close()

	var mitmSawToken sync.Mutex
	seenClientBytes := bytes.Buffer{}
	go func() {
		_, _ = io.Copy(mitmServerLeg, io.TeeReader(mitmClientLeg, &syncWriter{mu: &mitmSawToken, buf: &seenClientBytes}))
		_ = mitmServerLeg.Close()
	}()
	go func() {
		_, _ = io.Copy(mitmClientLeg, mitmServerLeg)
		_ = mitmClientLeg.Close()
	}()

	decideCalled := false
	done := make(chan result, 1)
	go func() {
		c, h, err := Server(serverLegS, ResponderConfig{
			Local: spriv,
			Decide: func(ch *pb.ClientHello, id identity.PublicKey) *pb.ServerHello {
				decideCalled = true
				return okDecide(ch, id)
			},
		})
		done <- result{c, h, err}
	}()

	secretToken := "super-secret-join-token-must-not-leak"
	_, _, err := Client(clientLegC, InitiatorConfig{
		Local:  cpriv,
		Remote: spub,
		Hello:  &pb.ClientHello{JoinToken: secretToken},
	})
	_ = clientLegC.Close()
	r := <-done

	if err == nil {
		t.Fatal("client accepted a TLS MITM with mismatched RFC 9266 channel binding")
	}
	if r.err == nil || decideCalled {
		t.Fatalf("server should not accept MITM session (err=%v decideCalled=%v)", r.err, decideCalled)
	}
	mitmSawToken.Lock()
	leaked := bytes.Contains(seenClientBytes.Bytes(), []byte(secretToken))
	mitmSawToken.Unlock()
	if leaked {
		t.Fatal("client leaked JoinToken before verifying server RFC 9266 binding")
	}
}

type syncWriter struct {
	mu  *sync.Mutex
	buf *bytes.Buffer
}

func (w *syncWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.Write(p)
}

// hideTLSConn wraps a net.Conn without implementing TLSBindingProvider,
// simulating a responder behind an L7 TLS-terminating proxy (tls.mode=none).
type hideTLSConn struct{ net.Conn }

func TestChannelBoundFallsBackBehindL7Proxy(t *testing.T) {
	_, cpriv := keys(t)
	spub, spriv := keys(t)
	cliCfg, srvCfg := makeLoopbackTLSConfigs(t, []tls.CurveID{tls.X25519MLKEM768})
	cc, sc := tlsPipe(t, cliCfg, srvCfg)
	defer cc.Close()
	defer sc.Close()

	done := make(chan result, 1)
	go func() {
		// Server sees no outer TLS (r.TLS == nil in tls.mode=none).
		c, h, err := Server(hideTLSConn{sc}, ResponderConfig{Local: spriv, Decide: okDecide})
		done <- result{c, h, err}
	}()
	// Client sees outer PQ TLS 1.3 (terminated at L7 proxy) -> sends AGDB1 ->
	// server replies AGDFB -> both fall back cleanly to full inner PQ-AEAD!
	c, sh, err := Client(cc, InitiatorConfig{Local: cpriv, Remote: spub, Hello: &pb.ClientHello{SessionKind: pb.SessionKind_SESSION_NODE}})
	r := <-done
	if err != nil || r.err != nil {
		t.Fatalf("L7 proxy fallback handshake failed: client=%v server=%v", err, r.err)
	}
	defer c.Close()
	defer r.conn.Close()

	if c.ChannelBound() || r.conn.ChannelBound() {
		t.Fatalf("expected fallback to inner PQ-AEAD when server has no outer TLS, got client=%v server=%v", c.ChannelBound(), r.conn.ChannelBound())
	}
	if sh.Name != "laptop" {
		t.Fatalf("unexpected ServerHello: %v", sh)
	}
	msg := []byte("end-to-end encrypted through L7 proxy")
	go func() { _, _ = c.Write(msg) }()
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(r.conn, got); err != nil || !bytes.Equal(got, msg) {
		t.Fatalf("fallback data mismatch: err=%v got=%q", err, got)
	}
}

func TestClassicalTLSFallsBackToInnerPQAEAD(t *testing.T) {
	_, cpriv := keys(t)
	spub, spriv := keys(t)
	// Classical X25519 TLS 1.3 (not post-quantum) must NOT skip the inner ML-KEM-768 layer.
	cliCfg, srvCfg := makeLoopbackTLSConfigs(t, []tls.CurveID{tls.X25519})
	cc, sc := tlsPipe(t, cliCfg, srvCfg)
	defer cc.Close()
	defer sc.Close()

	done := make(chan result, 1)
	go func() {
		c, h, err := Server(sc, ResponderConfig{Local: spriv, Decide: okDecide})
		done <- result{c, h, err}
	}()
	c, _, err := Client(cc, InitiatorConfig{Local: cpriv, Remote: spub, Hello: &pb.ClientHello{}})
	r := <-done
	if err != nil || r.err != nil {
		t.Fatalf("classical TLS fallback failed: client=%v server=%v", err, r.err)
	}
	defer c.Close()
	defer r.conn.Close()
	if c.ChannelBound() || r.conn.ChannelBound() {
		t.Fatalf("classical X25519 TLS must NOT activate single-layer mode (client=%v server=%v)", c.ChannelBound(), r.conn.ChannelBound())
	}
}
