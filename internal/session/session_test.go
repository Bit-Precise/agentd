package session

import (
	"bytes"
	"crypto/rand"
	"errors"
	"io"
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
