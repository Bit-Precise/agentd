// Package session implements the post-quantum authenticated encrypted session
// layer (protocol 3):
//
//   - Key exchange: Hybrid X25519 + ML-KEM-768 (FIPS 203, Go stdlib crypto/mlkem)
//   - Authentication: Mutual ML-DSA-65 (FIPS 204, Go stdlib crypto/mldsa) over
//     the full SHA-256 handshake transcript (SIGMA-I style, zero Ed25519)
//   - Key derivation: HKDF-SHA256 (crypto/hkdf)
//   - Transport AEAD: ChaCha20-Poly1305 with per-frame 96-bit counter nonces and
//     periodic forward-secret symmetric rekeying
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
	ctxServerAuth = "agentd/pq-session/server-auth/v2"
	ctxClientAuth = "agentd/pq-session/client-auth/v2"
)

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

// Conn is an established post-quantum encrypted session. It implements net.Conn.
type Conn struct {
	raw    net.Conn
	remote identity.PublicKey
	send   *aeadState
	recv   *aeadState

	wmu   sync.Mutex
	sent  uint64
	rmu   sync.Mutex
	rcvd  uint64
	rbuf  []byte
	frame []byte
}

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

	// Step 1: Receive ClientKeyShare.
	msg1, err := readHSFrame(raw)
	if err != nil {
		raw.Close()
		return nil, nil, fmt.Errorf("handshake: %w", err)
	}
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

// Write encrypts p in frames of at most FrameMaxPlaintext bytes.
func (c *Conn) Write(p []byte) (int, error) {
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

// Read returns decrypted bytes. A decryption failure is fatal.
func (c *Conn) Read(p []byte) (int, error) {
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
