// Package session implements the post-quantum authenticated session layer
// (protocol 3):
//
//   - Direct single-layer mode (RFC 9266 TLS Channel Binding): when the outer
//     transport runs directly over a single post-quantum TLS 1.3 connection
//     (X25519MLKEM768 / SecP256r1MLKEM768 / SecP384r1MLKEM1024 / MLKEM1024),
//     mutual ML-DSA-65 authentication is cryptographically bound to the outer
//     TLS 1.3 handshake via ExportKeyingMaterial("EXPORTER-Channel-Binding")
//     and yamux runs directly over the single outer PQ TLS 1.3 stream (no
//     TLS-in-TLS double encryption).
//   - Fallback inner PQ-AEAD mode: when the outer transport is not end-to-end
//     PQ TLS 1.3 (e.g. tls.mode=none behind an L7 reverse proxy/CDN, XHTTP
//     multi-request transport, or classical TLS 1.2/1.3), the session performs
//     a hybrid X25519 + ML-KEM-768 + ML-DSA-65 SIGMA-I handshake with
//     ChaCha20-Poly1305 per-frame AEAD and periodic symmetric rekeying.
//   - Multiplexing: yamux on top of Conn
package session

import (
	"bytes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"google.golang.org/protobuf/proto"

	"agentd/internal/identity"
	"agentd/internal/wire"
	"agentd/internal/wire/pb"
)

// FrameMaxPlaintext is the largest plaintext carried in one encrypted frame.
const FrameMaxPlaintext = 16 << 10

// HandshakeTimeout bounds the handshake exchange.
const HandshakeTimeout = 10 * time.Second

// MaxHandshakeFrame bounds handshake frames (accommodates ML-KEM-768 + ML-DSA-65
// public keys, signatures, and signed Welcome payloads).
const MaxHandshakeFrame = 1 << 20

const (
	ctxServerAuth      = "agentd/pq-session/server-auth/v2"
	ctxClientAuth      = "agentd/pq-session/client-auth/v2"
	ctxBoundServerAuth = "agentd/pq-session/tls-bound-server-auth/v3"
	ctxBoundClientAuth = "agentd/pq-session/tls-bound-client-auth/v3"

	// rfc9266Label is the tls-exporter channel binding label (RFC 9266 §4).
	rfc9266Label = "EXPORTER-Channel-Binding"
	rfc9266Len   = 32

	boundNonceSize = 32
)

var (
	// boundProbeMagic identifies a client attempting RFC 9266 single-layer PQ
	// TLS channel-bound mode. The full probe frame is 5 + 32 = 37 bytes, which
	// cannot collide with the legacy inner-AEAD ClientKeyShare (1216 bytes).
	boundProbeMagic = []byte("AGDB1")
	// boundFallbackMagic is returned by a responder that cannot bind to outer
	// PQ TLS 1.3 (e.g. tls.mode: none behind an L7 TLS-terminating proxy),
	// instructing the client to fall back to the full inner PQ-AEAD handshake.
	boundFallbackMagic = []byte("AGDFB")
)

// TLSBindingProvider is optionally implemented by transport net.Conns that sit
// directly over a single TLS connection terminated by the peer.
type TLSBindingProvider interface {
	TLSConnectionState() (tls.ConnectionState, bool)
}

func isPQCurve(id tls.CurveID) bool {
	switch id {
	case tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024, tls.MLKEM1024:
		return true
	default:
		return false
	}
}

func extractChannelBinding(raw net.Conn) ([]byte, tls.ConnectionState, bool) {
	var (
		cs tls.ConnectionState
		ok bool
	)
	if p, has := raw.(TLSBindingProvider); has {
		cs, ok = p.TLSConnectionState()
	} else if tc, isTLS := raw.(*tls.Conn); isTLS {
		cs, ok = tc.ConnectionState(), true
	}
	if !ok || cs.Version != tls.VersionTLS13 || !isPQCurve(cs.CurveID) {
		return nil, tls.ConnectionState{}, false
	}
	ekm, err := cs.ExportKeyingMaterial(rfc9266Label, nil, rfc9266Len)
	if err != nil || len(ekm) != rfc9266Len {
		return nil, tls.ConnectionState{}, false
	}
	return ekm, cs, true
}

// rekeyInterval is the number of messages per direction between rekeys
// (protocol 3.3). A variable so tests can exercise rekeying quickly.
var rekeyInterval uint64 = 1 << 20

// HelloError is returned by Client when the responder completed the handshake
// but rejected the session; Hello carries the status and message.
type HelloError struct{ Hello *pb.ServerHello }

func (e *HelloError) Error() string {
	return fmt.Sprintf("session rejected: %s %s", e.Hello.Status, e.Hello.Message)
}

// InitiatorConfig configures Client.
type InitiatorConfig struct {
	Local  identity.PrivateKey // initiator's ML-DSA-65 private key
	Remote identity.PublicKey  // responder's expected ML-DSA-65 public key
	Hello  *pb.ClientHello     // identity, timestamp and versions are filled in when empty
}

// DecideFunc inspects a verified ClientHello and returns the ServerHello to
// send. A non-OK status rejects the session after the handshake completes.
type DecideFunc func(hello *pb.ClientHello, remote identity.PublicKey) *pb.ServerHello

// ResponderConfig configures Server.
type ResponderConfig struct {
	Local  identity.PrivateKey // responder's ML-DSA-65 private key
	Decide DecideFunc
}

type aeadState struct {
	key   []byte
	aead  cipher.AEAD
	nonce uint64
}

func newAEADState(key []byte) (*aeadState, error) {
	a, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, err
	}
	return &aeadState{key: append([]byte(nil), key...), aead: a}, nil
}

func (s *aeadState) seal(ad, plaintext []byte) ([]byte, error) {
	var nonce [chacha20poly1305.NonceSize]byte
	binary.BigEndian.PutUint64(nonce[4:], s.nonce)
	s.nonce++
	return s.aead.Seal(nil, nonce[:], plaintext, ad), nil
}

func (s *aeadState) open(ad, ciphertext []byte) ([]byte, error) {
	var nonce [chacha20poly1305.NonceSize]byte
	binary.BigEndian.PutUint64(nonce[4:], s.nonce)
	s.nonce++
	return s.aead.Open(nil, nonce[:], ciphertext, ad)
}

func (s *aeadState) rekey() error {
	next, err := hkdf.Key(sha256.New, s.key, nil, "agentd/pq-session/rekey/v2", chacha20poly1305.KeySize)
	if err != nil {
		return err
	}
	a, err := chacha20poly1305.New(next)
	if err != nil {
		return err
	}
	s.key = next
	s.aead = a
	s.nonce = 0
	return nil
}

// Conn is an established post-quantum authenticated session. It implements
// net.Conn. When direct is true, outer PQ TLS 1.3 provides transport encryption
// (authenticated via RFC 9266 channel binding) and Read/Write pass straight
// through to raw without a second inner AEAD layer.
type Conn struct {
	raw    net.Conn
	remote identity.PublicKey
	direct bool
	curve  tls.CurveID
	send   *aeadState
	recv   *aeadState

	wmu   sync.Mutex
	sent  uint64
	rmu   sync.Mutex
	rcvd  uint64
	rbuf  []byte
	frame []byte
}

// ChannelBound reports whether this session uses single-layer outer PQ TLS 1.3
// with RFC 9266 channel binding (zero inner ChaCha20-Poly1305 double encryption).
func (c *Conn) ChannelBound() bool { return c.direct }

// OuterCurveID returns the negotiated outer TLS 1.3 key-exchange group when
// ChannelBound() is true, or 0 in inner PQ-AEAD mode.
func (c *Conn) OuterCurveID() tls.CurveID { return c.curve }

func deriveHandshakeKeys(xShared, kemShared, transcriptHash []byte) (c2s, s2c, master []byte, err error) {
	ikm := make([]byte, 0, len(xShared)+len(kemShared))
	ikm = append(ikm, xShared...)
	ikm = append(ikm, kemShared...)
	prk, err := hkdf.Extract(sha256.New, ikm, transcriptHash)
	if err != nil {
		return nil, nil, nil, err
	}
	c2s, err = hkdf.Expand(sha256.New, prk, "agentd/pq-session/hs-c2s/v2", chacha20poly1305.KeySize)
	if err != nil {
		return nil, nil, nil, err
	}
	s2c, err = hkdf.Expand(sha256.New, prk, "agentd/pq-session/hs-s2c/v2", chacha20poly1305.KeySize)
	if err != nil {
		return nil, nil, nil, err
	}
	master, err = hkdf.Expand(sha256.New, prk, "agentd/pq-session/master/v2", 32)
	if err != nil {
		return nil, nil, nil, err
	}
	return c2s, s2c, master, nil
}

func deriveTrafficKeys(master, finalTranscript []byte) (c2s, s2c *aeadState, err error) {
	prk, err := hkdf.Extract(sha256.New, master, finalTranscript)
	if err != nil {
		return nil, nil, err
	}
	k1, err := hkdf.Expand(sha256.New, prk, "agentd/pq-session/app-c2s/v2", chacha20poly1305.KeySize)
	if err != nil {
		return nil, nil, err
	}
	k2, err := hkdf.Expand(sha256.New, prk, "agentd/pq-session/app-s2c/v2", chacha20poly1305.KeySize)
	if err != nil {
		return nil, nil, err
	}
	c2s, err = newAEADState(k1)
	if err != nil {
		return nil, nil, err
	}
	s2c, err = newAEADState(k2)
	if err != nil {
		return nil, nil, err
	}
	return c2s, s2c, nil
}

func writeHSFrame(w io.Writer, msg []byte) error {
	if len(msg) > MaxHandshakeFrame {
		return errors.New("handshake frame too large")
	}
	buf := make([]byte, 4+len(msg))
	binary.BigEndian.PutUint32(buf, uint32(len(msg)))
	copy(buf[4:], msg)
	_, err := w.Write(buf)
	return err
}

func readHSFrame(r io.Reader) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if int(n) > MaxHandshakeFrame {
		return nil, fmt.Errorf("handshake frame of %d bytes exceeds limit", n)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

// Client runs the initiator side of the hybrid ML-KEM-768 + X25519 + ML-DSA-65
// mutual authentication handshake over raw.
//
// Wire layout (1.5 RTT before ServerHello, zero plaintext identity exposure):
//  1. C -> S: [X25519 epub (32)] || [ML-KEM-768 ek (1184)]
//  2. S -> C: [X25519 epub (32)] || [ML-KEM-768 ct (1088)] || AEAD_s2c(server_pub || server_sig)
//  3. C -> S: AEAD_c2s(client_hello_len(4) || client_hello || client_sig)
//  4. S -> C: AEAD_s2c(server_hello)
func Client(raw net.Conn, cfg InitiatorConfig) (*Conn, *pb.ServerHello, error) {
	if cfg.Local == nil {
		return nil, nil, errors.New("handshake: local private key required")
	}
	if _, err := identity.ParsePublicKey(cfg.Remote); err != nil {
		return nil, nil, fmt.Errorf("handshake: invalid remote public key: %w", err)
	}
	hello := &pb.ClientHello{}
	if cfg.Hello != nil {
		hello = proto.Clone(cfg.Hello).(*pb.ClientHello)
	}
	if len(hello.Identity) == 0 {
		hello.Identity = identity.Public(cfg.Local)
	}
	if len(hello.Timestamp) == 0 {
		hello.Timestamp = wire.TAI64N(time.Now())
	}
	if hello.MinVersion == 0 && hello.MaxVersion == 0 {
		hello.MinVersion, hello.MaxVersion = wire.MinorVersion, wire.MinorVersion
	}

	_ = raw.SetDeadline(time.Now().Add(HandshakeTimeout))
	defer raw.SetDeadline(time.Time{})
	timer := time.AfterFunc(HandshakeTimeout, func() { raw.Close() })
	defer timer.Stop()

	// Fast path (Layer 1, RFC 9266): if the outer transport is directly over
	// post-quantum TLS 1.3, attempt channel-bound mutual ML-DSA-65 auth with
	// zero inner ChaCha20-Poly1305 double encryption. If the server is behind an
	// L7 TLS-terminating proxy (tls.mode=none), it replies with boundFallbackMagic
	// and we seamlessly fall through to the full inner PQ-AEAD handshake.
	if ekm, cs, ok := extractChannelBinding(raw); ok {
		conn, sh, fallback, err := clientBound(raw, cfg, hello, ekm, cs)
		if !fallback {
			return conn, sh, err
		}
	}

	return clientInnerAEAD(raw, cfg, hello)
}

// clientBound runs the RFC 9266 single-layer PQ TLS 1.3 handshake.
//
// Wire layout (server-authenticated BEFORE client sends ClientHello/JoinToken):
//  1. C -> S: "AGDB1" || cNonce(32)
//  2. S -> C: "AGDFB" (fallback to inner PQ-AEAD)
//     OR serverPub(1952) || sNonce(32) || ML-DSA-65.Sign(serverPriv, ctxBoundServerAuth, t1)
//  3. C -> S: uint32(len(helloBytes)) || helloBytes || ML-DSA-65.Sign(clientPriv, ctxBoundClientAuth, t2 || helloBytes)
//  4. S -> C: ServerHello protobuf bytes
func clientBound(raw net.Conn, cfg InitiatorConfig, hello *pb.ClientHello, ekm []byte, cs tls.ConnectionState) (*Conn, *pb.ServerHello, bool, error) {
	var cNonce [boundNonceSize]byte
	if _, err := io.ReadFull(rand.Reader, cNonce[:]); err != nil {
		return nil, nil, false, err
	}
	probe := make([]byte, len(boundProbeMagic)+boundNonceSize)
	copy(probe, boundProbeMagic)
	copy(probe[len(boundProbeMagic):], cNonce[:])
	if err := writeHSFrame(raw, probe); err != nil {
		return nil, nil, false, err
	}

	msg2, err := readHSFrame(raw)
	if err != nil {
		return nil, nil, false, fmt.Errorf("handshake: %w", err)
	}
	if bytes.Equal(msg2, boundFallbackMagic) {
		return nil, nil, true, nil
	}
	const wantMsg2Len = identity.PublicKeySize + boundNonceSize + identity.SignatureSize
	if len(msg2) != wantMsg2Len {
		return nil, nil, false, errors.New("handshake: malformed channel-bound server auth")
	}
	serverPub := msg2[:identity.PublicKeySize]
	sNonce := msg2[identity.PublicKeySize : identity.PublicKeySize+boundNonceSize]
	serverSig := msg2[identity.PublicKeySize+boundNonceSize:]

	if !bytes.Equal(serverPub, cfg.Remote) {
		return nil, nil, false, errors.New("handshake: responder key does not match expected remote identity")
	}
	tr := sha256.New()
	tr.Write([]byte(wire.Prologue))
	tr.Write(ekm)
	tr.Write(probe)
	tr.Write(serverPub)
	tr.Write(sNonce)
	t1 := tr.Sum(nil)
	if !wire.Verify(serverPub, ctxBoundServerAuth, t1, serverSig) {
		return nil, nil, false, errors.New("handshake: responder ML-DSA-65 channel-bound signature invalid (possible TLS MITM)")
	}
	tr.Write(serverSig)
	t2 := tr.Sum(nil)

	helloBytes, err := proto.Marshal(hello)
	if err != nil {
		return nil, nil, false, err
	}
	signInput := make([]byte, 0, len(t2)+len(helloBytes))
	signInput = append(signInput, t2...)
	signInput = append(signInput, helloBytes...)
	clientSig := wire.Sign(cfg.Local, ctxBoundClientAuth, signInput)

	msg3 := make([]byte, 4+len(helloBytes)+len(clientSig))
	binary.BigEndian.PutUint32(msg3, uint32(len(helloBytes)))
	copy(msg3[4:], helloBytes)
	copy(msg3[4+len(helloBytes):], clientSig)
	if err := writeHSFrame(raw, msg3); err != nil {
		return nil, nil, false, err
	}

	shBytes, err := readHSFrame(raw)
	if err != nil {
		return nil, nil, false, fmt.Errorf("handshake: %w", err)
	}
	var sh pb.ServerHello
	if err := proto.Unmarshal(shBytes, &sh); err != nil {
		return nil, nil, false, fmt.Errorf("handshake: decode ServerHello: %w", err)
	}
	if sh.Status != pb.Status_OK {
		return nil, &sh, false, &HelloError{Hello: &sh}
	}
	return &Conn{
		raw:    raw,
		remote: append([]byte(nil), cfg.Remote...),
		direct: true,
		curve:  cs.CurveID,
	}, &sh, false, nil
}

func clientInnerAEAD(raw net.Conn, cfg InitiatorConfig, hello *pb.ClientHello) (*Conn, *pb.ServerHello, error) {
	// Step 1: Generate ephemeral X25519 + ML-KEM-768 keys and send ClientKeyShare.
	cXPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	cDK, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, nil, err
	}
	cXPub := cXPriv.PublicKey().Bytes()
	cEK := cDK.EncapsulationKey().Bytes()

	msg1 := make([]byte, 0, len(cXPub)+len(cEK))
	msg1 = append(msg1, cXPub...)
	msg1 = append(msg1, cEK...)
	if err := writeHSFrame(raw, msg1); err != nil {
		return nil, nil, err
	}

	// Step 2: Receive ServerKeyShare + encrypted ServerAuth.
	msg2, err := readHSFrame(raw)
	if err != nil {
		return nil, nil, fmt.Errorf("handshake: %w", err)
	}
	const sPubPart = 32 + mlkem.CiphertextSize768
	if len(msg2) <= sPubPart {
		return nil, nil, errors.New("handshake: truncated server key share")
	}
	sXPubBytes := msg2[:32]
	sCT := msg2[32:sPubPart]
	encServerAuth := msg2[sPubPart:]

	sXPub, err := ecdh.X25519().NewPublicKey(sXPubBytes)
	if err != nil {
		return nil, nil, fmt.Errorf("handshake: invalid server X25519 key: %w", err)
	}
	xShared, err := cXPriv.ECDH(sXPub)
	if err != nil {
		return nil, nil, fmt.Errorf("handshake: X25519 ECDH: %w", err)
	}
	kemShared, err := cDK.Decapsulate(sCT)
	if err != nil {
		return nil, nil, fmt.Errorf("handshake: ML-KEM-768 decapsulate: %w", err)
	}

	tr := sha256.New()
	tr.Write([]byte(wire.Prologue))
	tr.Write(msg1)
	tr.Write(msg2[:sPubPart])
	t1 := tr.Sum(nil)

	hsC2SKey, hsS2CKey, master, err := deriveHandshakeKeys(xShared, kemShared, t1)
	if err != nil {
		return nil, nil, err
	}
	hsC2S, err := newAEADState(hsC2SKey)
	if err != nil {
		return nil, nil, err
	}
	hsS2C, err := newAEADState(hsS2CKey)
	if err != nil {
		return nil, nil, err
	}

	serverAuth, err := hsS2C.open(t1, encServerAuth)
	if err != nil {
		return nil, nil, fmt.Errorf("handshake: decrypt server auth: %w", err)
	}
	if len(serverAuth) != identity.PublicKeySize+identity.SignatureSize {
		return nil, nil, errors.New("handshake: malformed server auth")
	}
	serverPub := serverAuth[:identity.PublicKeySize]
	serverSig := serverAuth[identity.PublicKeySize:]
	if !bytes.Equal(serverPub, cfg.Remote) {
		return nil, nil, errors.New("handshake: responder key does not match expected remote identity")
	}
	if !wire.Verify(serverPub, ctxServerAuth, t1, serverSig) {
		return nil, nil, errors.New("handshake: responder ML-DSA-65 signature invalid")
	}
	tr.Write(encServerAuth)
	t2 := tr.Sum(nil)

	// Step 3: Send encrypted ClientHello + ML-DSA-65 proof of possession.
	helloBytes, err := proto.Marshal(hello)
	if err != nil {
		return nil, nil, err
	}
	signInput := make([]byte, 0, len(t2)+len(helloBytes))
	signInput = append(signInput, t2...)
	signInput = append(signInput, helloBytes...)
	clientSig := wire.Sign(cfg.Local, ctxClientAuth, signInput)

	plain3 := make([]byte, 4+len(helloBytes)+len(clientSig))
	binary.BigEndian.PutUint32(plain3, uint32(len(helloBytes)))
	copy(plain3[4:], helloBytes)
	copy(plain3[4+len(helloBytes):], clientSig)
	msg3, err := hsC2S.seal(t2, plain3)
	if err != nil {
		return nil, nil, err
	}
	if err := writeHSFrame(raw, msg3); err != nil {
		return nil, nil, err
	}
	tr.Write(msg3)
	t3 := tr.Sum(nil)

	// Step 4: Receive encrypted ServerHello.
	msg4, err := readHSFrame(raw)
	if err != nil {
		return nil, nil, fmt.Errorf("handshake: %w", err)
	}
	shBytes, err := hsS2C.open(t3, msg4)
	if err != nil {
		return nil, nil, fmt.Errorf("handshake: decrypt ServerHello: %w", err)
	}
	var sh pb.ServerHello
	if err := proto.Unmarshal(shBytes, &sh); err != nil {
		return nil, nil, fmt.Errorf("handshake: decode ServerHello: %w", err)
	}
	if sh.Status != pb.Status_OK {
		return nil, &sh, &HelloError{Hello: &sh}
	}
	tr.Write(msg4)
	t4 := tr.Sum(nil)

	appC2S, appS2C, err := deriveTrafficKeys(master, t4)
	if err != nil {
		return nil, nil, err
	}
	return &Conn{raw: raw, remote: append([]byte(nil), cfg.Remote...), send: appC2S, recv: appS2C}, &sh, nil
}

// Server runs the responder side. On rejection it sends the encrypted
// ServerHello, closes raw, and returns an error together with the decoded
// ClientHello.
func Server(raw net.Conn, cfg ResponderConfig) (*Conn, *pb.ClientHello, error) {
	if cfg.Local == nil {
		raw.Close()
		return nil, nil, errors.New("handshake: local private key required")
	}
	_ = raw.SetDeadline(time.Now().Add(HandshakeTimeout))
	timer := time.AfterFunc(HandshakeTimeout, func() { raw.Close() })
	defer timer.Stop()

	// Step 1: Receive either an RFC 9266 channel-bound probe ("AGDB1" || cNonce)
	// or a legacy/L7 inner-AEAD ClientKeyShare (32 + 1184 bytes).
	msg1, err := readHSFrame(raw)
	if err != nil {
		raw.Close()
		return nil, nil, fmt.Errorf("handshake: %w", err)
	}
	if len(msg1) == len(boundProbeMagic)+boundNonceSize && bytes.Equal(msg1[:len(boundProbeMagic)], boundProbeMagic) {
		if ekm, cs, ok := extractChannelBinding(raw); ok {
			return serverBound(raw, cfg, msg1, ekm, cs)
		}
		// Responder does not directly terminate outer PQ TLS 1.3 (e.g. behind
		// an L7 proxy with tls.mode=none). Signal fallback and read ClientKeyShare.
		if err := writeHSFrame(raw, boundFallbackMagic); err != nil {
			raw.Close()
			return nil, nil, err
		}
		msg1, err = readHSFrame(raw)
		if err != nil {
			raw.Close()
			return nil, nil, fmt.Errorf("handshake: %w", err)
		}
	}
	return serverInnerAEAD(raw, cfg, msg1)
}

func serverBound(raw net.Conn, cfg ResponderConfig, probe, ekm []byte, cs tls.ConnectionState) (*Conn, *pb.ClientHello, error) {
	var sNonce [boundNonceSize]byte
	if _, err := io.ReadFull(rand.Reader, sNonce[:]); err != nil {
		raw.Close()
		return nil, nil, err
	}
	serverPub := identity.Public(cfg.Local)
	tr := sha256.New()
	tr.Write([]byte(wire.Prologue))
	tr.Write(ekm)
	tr.Write(probe)
	tr.Write(serverPub)
	tr.Write(sNonce[:])
	t1 := tr.Sum(nil)
	serverSig := wire.Sign(cfg.Local, ctxBoundServerAuth, t1)

	msg2 := make([]byte, 0, len(serverPub)+boundNonceSize+len(serverSig))
	msg2 = append(msg2, serverPub...)
	msg2 = append(msg2, sNonce[:]...)
	msg2 = append(msg2, serverSig...)
	if err := writeHSFrame(raw, msg2); err != nil {
		raw.Close()
		return nil, nil, err
	}
	tr.Write(serverSig)
	t2 := tr.Sum(nil)

	msg3, err := readHSFrame(raw)
	if err != nil {
		raw.Close()
		return nil, nil, fmt.Errorf("handshake: %w", err)
	}
	if len(msg3) < 4+identity.SignatureSize {
		raw.Close()
		return nil, nil, errors.New("handshake: truncated channel-bound client auth")
	}
	helloLen := int(binary.BigEndian.Uint32(msg3[:4]))
	if 4+helloLen+identity.SignatureSize != len(msg3) {
		raw.Close()
		return nil, nil, errors.New("handshake: malformed channel-bound client auth framing")
	}
	helloBytes := msg3[4 : 4+helloLen]
	clientSig := msg3[4+helloLen:]

	var hello pb.ClientHello
	sh := &pb.ServerHello{}
	signInput := make([]byte, 0, len(t2)+len(helloBytes))
	signInput = append(signInput, t2...)
	signInput = append(signInput, helloBytes...)

	if err := proto.Unmarshal(helloBytes, &hello); err != nil {
		sh.Status, sh.Message = pb.Status_BAD_REQUEST, "undecodable ClientHello"
	} else if len(hello.Identity) != identity.PublicKeySize || len(hello.Timestamp) != 12 {
		sh.Status, sh.Message = pb.Status_BAD_REQUEST, "identity or timestamp malformed"
	} else if hello.MinVersion > wire.MinorVersion || hello.MaxVersion < wire.MinorVersion {
		sh.Status, sh.Message = pb.Status_VERSION_MISMATCH, fmt.Sprintf("server supports minor version %d", wire.MinorVersion)
	} else if !wire.Verify(hello.Identity, ctxBoundClientAuth, signInput, clientSig) {
		sh.Status, sh.Message = pb.Status_IDENTITY_MISMATCH, "client ML-DSA-65 proof of possession failed"
	} else {
		sh = cfg.Decide(&hello, hello.Identity)
		if sh == nil {
			sh = &pb.ServerHello{Status: pb.Status_SERVER_BUSY}
		}
	}
	sh.Version = wire.MinorVersion
	sh.ServerIdentity = serverPub
	sh.ServerTime = uint64(time.Now().Unix())
	if len(sh.SessionId) == 0 {
		sh.SessionId = make([]byte, 16)
		_, _ = rand.Read(sh.SessionId)
	}
	shBytes, err := proto.Marshal(sh)
	if err != nil {
		raw.Close()
		return nil, &hello, err
	}
	if err := writeHSFrame(raw, shBytes); err != nil {
		raw.Close()
		return nil, &hello, err
	}
	_ = raw.SetDeadline(time.Time{})
	if sh.Status != pb.Status_OK {
		go func() { time.Sleep(100 * time.Millisecond); raw.Close() }()
		return nil, &hello, &HelloError{Hello: sh}
	}
	return &Conn{
		raw:    raw,
		remote: append([]byte(nil), hello.Identity...),
		direct: true,
		curve:  cs.CurveID,
	}, &hello, nil
}

func serverInnerAEAD(raw net.Conn, cfg ResponderConfig, msg1 []byte) (*Conn, *pb.ClientHello, error) {
	if len(msg1) != 32+mlkem.EncapsulationKeySize768 {
		raw.Close()
		return nil, nil, errors.New("handshake: malformed client key share")
	}
	cXPub, err := ecdh.X25519().NewPublicKey(msg1[:32])
	if err != nil {
		raw.Close()
		return nil, nil, fmt.Errorf("handshake: invalid client X25519 key: %w", err)
	}
	cEK, err := mlkem.NewEncapsulationKey768(msg1[32:])
	if err != nil {
		raw.Close()
		return nil, nil, fmt.Errorf("handshake: invalid client ML-KEM-768 key: %w", err)
	}

	// Step 2: Encapsulate ML-KEM-768, generate ephemeral X25519, sign transcript.
	sXPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		raw.Close()
		return nil, nil, err
	}
	xShared, err := sXPriv.ECDH(cXPub)
	if err != nil {
		raw.Close()
		return nil, nil, err
	}
	kemShared, sCT := cEK.Encapsulate()
	sXPub := sXPriv.PublicKey().Bytes()

	sPubPart := make([]byte, 0, len(sXPub)+len(sCT))
	sPubPart = append(sPubPart, sXPub...)
	sPubPart = append(sPubPart, sCT...)

	tr := sha256.New()
	tr.Write([]byte(wire.Prologue))
	tr.Write(msg1)
	tr.Write(sPubPart)
	t1 := tr.Sum(nil)

	hsC2SKey, hsS2CKey, master, err := deriveHandshakeKeys(xShared, kemShared, t1)
	if err != nil {
		raw.Close()
		return nil, nil, err
	}
	hsC2S, err := newAEADState(hsC2SKey)
	if err != nil {
		raw.Close()
		return nil, nil, err
	}
	hsS2C, err := newAEADState(hsS2CKey)
	if err != nil {
		raw.Close()
		return nil, nil, err
	}

	serverPub := identity.Public(cfg.Local)
	serverSig := wire.Sign(cfg.Local, ctxServerAuth, t1)
	serverAuth := make([]byte, 0, len(serverPub)+len(serverSig))
	serverAuth = append(serverAuth, serverPub...)
	serverAuth = append(serverAuth, serverSig...)
	encServerAuth, err := hsS2C.seal(t1, serverAuth)
	if err != nil {
		raw.Close()
		return nil, nil, err
	}
	msg2 := make([]byte, 0, len(sPubPart)+len(encServerAuth))
	msg2 = append(msg2, sPubPart...)
	msg2 = append(msg2, encServerAuth...)
	if err := writeHSFrame(raw, msg2); err != nil {
		raw.Close()
		return nil, nil, err
	}
	tr.Write(encServerAuth)
	t2 := tr.Sum(nil)

	// Step 3: Receive encrypted ClientHello + ML-DSA-65 signature.
	msg3, err := readHSFrame(raw)
	if err != nil {
		raw.Close()
		return nil, nil, fmt.Errorf("handshake: %w", err)
	}
	plain3, err := hsC2S.open(t2, msg3)
	if err != nil {
		raw.Close()
		return nil, nil, fmt.Errorf("handshake: decrypt client auth: %w", err)
	}
	if len(plain3) < 4+identity.SignatureSize {
		raw.Close()
		return nil, nil, errors.New("handshake: truncated client auth")
	}
	helloLen := int(binary.BigEndian.Uint32(plain3[:4]))
	if 4+helloLen+identity.SignatureSize != len(plain3) {
		raw.Close()
		return nil, nil, errors.New("handshake: malformed client auth framing")
	}
	helloBytes := plain3[4 : 4+helloLen]
	clientSig := plain3[4+helloLen:]

	var hello pb.ClientHello
	sh := &pb.ServerHello{}
	signInput := make([]byte, 0, len(t2)+len(helloBytes))
	signInput = append(signInput, t2...)
	signInput = append(signInput, helloBytes...)

	if err := proto.Unmarshal(helloBytes, &hello); err != nil {
		sh.Status, sh.Message = pb.Status_BAD_REQUEST, "undecodable ClientHello"
	} else if len(hello.Identity) != identity.PublicKeySize || len(hello.Timestamp) != 12 {
		sh.Status, sh.Message = pb.Status_BAD_REQUEST, "identity or timestamp malformed"
	} else if hello.MinVersion > wire.MinorVersion || hello.MaxVersion < wire.MinorVersion {
		sh.Status, sh.Message = pb.Status_VERSION_MISMATCH, fmt.Sprintf("server supports minor version %d", wire.MinorVersion)
	} else if !wire.Verify(hello.Identity, ctxClientAuth, signInput, clientSig) {
		sh.Status, sh.Message = pb.Status_IDENTITY_MISMATCH, "client ML-DSA-65 proof of possession failed"
	} else {
		sh = cfg.Decide(&hello, hello.Identity)
		if sh == nil {
			sh = &pb.ServerHello{Status: pb.Status_SERVER_BUSY}
		}
	}
	sh.Version = wire.MinorVersion
	sh.ServerIdentity = serverPub
	sh.ServerTime = uint64(time.Now().Unix())
	if len(sh.SessionId) == 0 {
		sh.SessionId = make([]byte, 16)
		_, _ = rand.Read(sh.SessionId)
	}
	shBytes, err := proto.Marshal(sh)
	if err != nil {
		raw.Close()
		return nil, &hello, err
	}
	tr.Write(msg3)
	t3 := tr.Sum(nil)

	msg4, err := hsS2C.seal(t3, shBytes)
	if err != nil {
		raw.Close()
		return nil, &hello, err
	}
	if err := writeHSFrame(raw, msg4); err != nil {
		raw.Close()
		return nil, &hello, err
	}
	_ = raw.SetDeadline(time.Time{})
	if sh.Status != pb.Status_OK {
		go func() { time.Sleep(100 * time.Millisecond); raw.Close() }()
		return nil, &hello, &HelloError{Hello: sh}
	}
	tr.Write(msg4)
	t4 := tr.Sum(nil)

	appC2S, appS2C, err := deriveTrafficKeys(master, t4)
	if err != nil {
		raw.Close()
		return nil, &hello, err
	}
	return &Conn{raw: raw, remote: append([]byte(nil), hello.Identity...), send: appS2C, recv: appC2S}, &hello, nil
}

func readFrame(r io.Reader, buf []byte) ([]byte, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(hdr[:]))
	if cap(buf) < n {
		buf = make([]byte, n)
	}
	buf = buf[:n]
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

// RemoteIdentity is the peer's ML-DSA-65 public key.
func (c *Conn) RemoteIdentity() identity.PublicKey { return c.remote }

// Write sends p over the session. In RFC 9266 single-layer PQ TLS mode it
// writes directly to raw; in fallback inner PQ-AEAD mode it encrypts in frames
// of at most FrameMaxPlaintext bytes.
func (c *Conn) Write(p []byte) (int, error) {
	if c.direct {
		return c.raw.Write(p)
	}
	c.wmu.Lock()
	defer c.wmu.Unlock()
	written := 0
	for len(p) > 0 {
		chunk := p
		if len(chunk) > FrameMaxPlaintext {
			chunk = chunk[:FrameMaxPlaintext]
		}
		ct, err := c.send.seal(nil, chunk)
		if err != nil {
			return written, err
		}
		out := make([]byte, 2+len(ct))
		binary.BigEndian.PutUint16(out, uint16(len(ct)))
		copy(out[2:], ct)
		if _, err := c.raw.Write(out); err != nil {
			return written, err
		}
		c.sent++
		if c.sent%rekeyInterval == 0 {
			if err := c.send.rekey(); err != nil {
				return written, err
			}
		}
		written += len(chunk)
		p = p[len(chunk):]
	}
	return written, nil
}

// Read returns plaintext bytes from the session. In RFC 9266 single-layer PQ
// TLS mode it reads directly from raw; in fallback inner PQ-AEAD mode a
// decryption failure is fatal.
func (c *Conn) Read(p []byte) (int, error) {
	if c.direct {
		return c.raw.Read(p)
	}
	c.rmu.Lock()
	defer c.rmu.Unlock()
	for len(c.rbuf) == 0 {
		frame, err := readFrame(c.raw, c.frame)
		if err != nil {
			return 0, err
		}
		c.frame = frame
		pt, err := c.recv.open(nil, frame)
		if err != nil {
			c.raw.Close()
			return 0, fmt.Errorf("session: decrypt failed: %w", err)
		}
		c.rcvd++
		if c.rcvd%rekeyInterval == 0 {
			if err := c.recv.rekey(); err != nil {
				c.raw.Close()
				return 0, err
			}
		}
		c.rbuf = pt
	}
	n := copy(p, c.rbuf)
	c.rbuf = c.rbuf[n:]
	return n, nil
}

// Close closes the underlying connection.
func (c *Conn) Close() error { return c.raw.Close() }

// LocalAddr delegates to the underlying connection.
func (c *Conn) LocalAddr() net.Addr { return c.raw.LocalAddr() }

// RemoteAddr delegates to the underlying connection.
func (c *Conn) RemoteAddr() net.Addr { return c.raw.RemoteAddr() }

// SetDeadline delegates to the underlying connection.
func (c *Conn) SetDeadline(t time.Time) error { return c.raw.SetDeadline(t) }

// SetReadDeadline delegates to the underlying connection.
func (c *Conn) SetReadDeadline(t time.Time) error { return c.raw.SetReadDeadline(t) }

// SetWriteDeadline delegates to the underlying connection.
func (c *Conn) SetWriteDeadline(t time.Time) error { return c.raw.SetWriteDeadline(t) }
