package hytale

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/didntpot/hyserver-go/hytale/auth"
	"github.com/didntpot/hyserver-go/hytale/protocol"
	"github.com/didntpot/hyserver-go/hytale/protocol/packet"
	"github.com/quic-go/quic-go"
)

const (
	ALPNProtocol         = "hytale/1"
	ExpectedProtocolHash = "6708f121966c1c443f4b0eb525b2f81d0a8dc61f5003a692a8fa157e5e02cea9"
)

// AuthMode ...
type AuthMode uint8

const (
	AuthModeInsecure AuthMode = iota
	AuthModeAuthenticated
)

func (m AuthMode) String() string {
	switch m {
	case AuthModeInsecure:
		return "insecure"
	case AuthModeAuthenticated:
		return "authenticated"
	default:
		return "unknown"
	}
}

// ListenConfig ...
type ListenConfig struct {
	ErrorLog      *slog.Logger
	AuthMode      AuthMode
	SessionToken  string
	IdentityToken string
}

// Listener ...
type Listener struct {
	cfg          ListenConfig
	authClient   *auth.Client
	jwtValidator *auth.Validator
	listener     *quic.Listener
	tlsCert      tls.Certificate
	pool         packet.Pool

	incoming    chan *Conn
	close       chan struct{}
	closed      atomic.Bool
	playerCount atomic.Int32

	mu sync.RWMutex
}

// Listen ...
func (cfg ListenConfig) Listen(address string) (*Listener, error) {
	if cfg.ErrorLog == nil {
		cfg.ErrorLog = slog.Default()
	}

	cert, err := generateSelfSignedCert()
	if err != nil {
		return nil, fmt.Errorf("generate cert: %w", err)
	}

	addr, err := net.ResolveUDPAddr("udp", address)
	if err != nil {
		return nil, fmt.Errorf("resolve address: %w", err)
	}

	udpConn, err := net.ListenUDP("udp", addr)
	if err != nil {
		return nil, fmt.Errorf("listen UDP: %w", err)
	}

	quicListener, err := quic.Listen(udpConn, &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{ALPNProtocol},
		ClientAuth:   tls.RequestClientCert,
		MinVersion:   tls.VersionTLS13,
	}, &quic.Config{
		MaxIdleTimeout:        30 * time.Second,
		MaxIncomingStreams:    1,
		MaxIncomingUniStreams: 0,
		Allow0RTT:             false,
	})
	if err != nil {
		return nil, fmt.Errorf("create QUIC listener: %w", err)
	}

	listener := &Listener{
		cfg:          cfg,
		authClient:   auth.NewClient(),
		jwtValidator: auth.NewValidator(auth.NewClient(), "https://sessions.hytale.com", "hytale:server"),
		listener:     quicListener,
		tlsCert:      cert,
		pool:         packet.NewPool(),
		incoming:     make(chan *Conn),
		close:        make(chan struct{}),
	}

	cfg.ErrorLog.Info("hytale server listening", "address", listener.Addr(), "alpn", ALPNProtocol, "auth", cfg.AuthMode.String())
	go listener.acceptLoop()

	return listener, nil
}

// Listen ...
func Listen(address string) (*Listener, error) {
	var cfg ListenConfig
	return cfg.Listen(address)
}

// Accept ...
func (l *Listener) Accept() (*Conn, error) {
	select {
	case conn, ok := <-l.incoming:
		if !ok {
			return nil, fmt.Errorf("listener closed")
		}
		return conn, nil
	case <-l.close:
		return nil, fmt.Errorf("listener closed")
	}
}

// Close ...
func (l *Listener) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.closed.Swap(true) {
		return nil
	}

	err := l.listener.Close()

	close(l.close)
	close(l.incoming)
	return err
}

// Addr ...
func (l *Listener) Addr() net.Addr {
	return l.listener.Addr()
}

// PlayerCount ...
func (l *Listener) PlayerCount() int {
	return int(l.playerCount.Load())
}

// acceptLoop ...
func (l *Listener) acceptLoop() {
	for {
		sess, err := l.listener.Accept(context.Background())
		if err != nil {
			if l.closed.Load() {
				return
			}
			l.cfg.ErrorLog.Error("accept QUIC connection", "err", err)
			continue
		}

		go l.handleConnection(sess)
	}
}

// handleConnection ...
func (l *Listener) handleConnection(quicConn *quic.Conn) {
	defer l.playerCount.Add(-1)

	var clientCert *x509.Certificate
	state := quicConn.ConnectionState()
	if len(state.TLS.PeerCertificates) > 0 {
		clientCert = state.TLS.PeerCertificates[0]
	}

	stream, err := quicConn.AcceptStream(context.Background())
	if err != nil {
		l.cfg.ErrorLog.Error("accept stream", "error", err)
		_ = quicConn.CloseWithError(1, "stream error")
		return
	}

	conn := newConn(quicConn, stream, clientCert, l.pool, l.cfg.ErrorLog)
	if err = l.handleLogin(conn); err != nil {
		l.cfg.ErrorLog.Error("login failed", "remote", conn.RemoteAddr(), "error", err)
		_ = conn.WritePacket(&packet.Disconnect{Reason: protocol.Option(err.Error())})
		_ = conn.Close()
		return
	}

	select {
	case <-l.close:
		_ = conn.Close()
		return
	case l.incoming <- conn:
	}
}

// handleLogin ...
func (l *Listener) handleLogin(conn *Conn) error {
	pk, err := conn.ReadPacket()
	if err != nil {
		return fmt.Errorf("read connect: %w", err)
	}

	connectPk, ok := pk.(*packet.Connect)
	if !ok {
		return fmt.Errorf("expected Connect, got %T", pk)
	}

	clientType := "hytale:client"
	if connectPk.ClientType == packet.ClientTypeEditor {
		clientType = "hytale:editor"
	}
	conn.log.Info("player connecting",
		"username", connectPk.Username,
		"uuid", connectPk.UUID.String(),
		"client", clientType,
	)

	if connectPk.ProtocolHash != ExpectedProtocolHash {
		conn.log.Warn("protocol mismatch",
			"expected", ExpectedProtocolHash,
			"got", connectPk.ProtocolHash,
		)
		return fmt.Errorf("protocol mismatch")
	}

	conn.gameData = GameData{
		UUID:          connectPk.UUID,
		Username:      connectPk.Username,
		IdentityToken: connectPk.IdentityToken.Get(),
		ClientType:    connectPk.ClientType,
	}
	if l.cfg.AuthMode == AuthModeAuthenticated {
		if !connectPk.IdentityToken.Set() {
			conn.log.Warn("missing identity token in authenticated mode")
			return fmt.Errorf("authentication required")
		}

		identityClaims, err := l.jwtValidator.ValidateIdentity(connectPk.IdentityToken.Get())
		if err != nil {
			conn.log.Warn("identity token validation failed", "error", err)
			return fmt.Errorf("invalid identity token: %w", err)
		}

		if identityClaims.Subject != connectPk.UUID.String() {
			conn.log.Warn("UUID mismatch", "token", identityClaims.Subject, "packet", connectPk.UUID.String())
			return fmt.Errorf("UUID mismatch")
		}

		requiredScope := "hytale:client"
		if connectPk.ClientType == packet.ClientTypeEditor {
			requiredScope = "hytale:editor"
		}
		if !identityClaims.HasScope(requiredScope) {
			conn.log.Warn("missing scope", "required", requiredScope, "got", identityClaims.Scope)
			return fmt.Errorf("missing required scope")
		}

		conn.log.Info("identity validated", "scope", identityClaims.Scope)
		grant, err := l.authClient.RequestAuthGrant(
			connectPk.IdentityToken.Get(),
			"hytale:server",
			l.cfg.SessionToken,
		)
		if err != nil {
			return fmt.Errorf("request auth grant: %w", err)
		}

		if err = conn.WritePacket(&packet.AuthGrant{
			AuthorizationGrant:  protocol.Option(grant),
			ServerIdentityToken: protocol.Option(l.cfg.IdentityToken),
		}); err != nil {
			return fmt.Errorf("write auth grant: %w", err)
		}

		pk, err := conn.ReadPacket()
		if err != nil {
			return fmt.Errorf("read auth token: %w", err)
		}
		authPk, ok := pk.(*packet.AuthToken)
		if !ok {
			return fmt.Errorf("expected AuthToken, got %T", pk)
		}

		if !authPk.AccessToken.Set() {
			return fmt.Errorf("missing access token")
		}

		var certFP string
		if conn.clientCert != nil {
			certFP = auth.CertFingerprint(conn.clientCert.Raw)
		}

		accessClaims, err := l.jwtValidator.ValidateAccess(authPk.AccessToken.Get(), certFP)
		if err != nil {
			conn.log.Warn("access token validation failed", "error", err)
			return fmt.Errorf("invalid access token: %w", err)
		}
		if accessClaims.Subject != connectPk.UUID.String() {
			conn.log.Warn("access token UUID mismatch")
			return fmt.Errorf("access token UUID mismatch")
		}

		conn.log.Info("access token validated", "username", accessClaims.Username)
		if authPk.ServerAuthorizationGrant.Set() {
			serverCertFP := auth.CertFingerprint(l.tlsCert.Certificate[0])
			serverAccessToken, err := l.authClient.ExchangeAuthGrant(
				authPk.ServerAuthorizationGrant.Get(),
				serverCertFP,
				l.cfg.SessionToken,
			)
			if err != nil {
				conn.log.Warn("server auth grant exchange failed", "error", err)
			} else {
				if err := conn.WritePacket(&packet.ServerAuthToken{
					ServerAccessToken: protocol.Option(serverAccessToken),
				}); err != nil {
					return fmt.Errorf("write server auth token: %w", err)
				}
			}
		}
		return nil
	}

	conn.log.Debug("accepting insecure connection")
	return conn.WritePacket(&packet.ConnectAccept{})
}

// generateSelfSignedCert ...
func generateSelfSignedCert() (tls.Certificate, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return tls.Certificate{}, err
	}

	template := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			CommonName:   "localhost",
			Organization: []string{"didntpot/hyserver-go"},
		},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}

	certDER, err := x509.CreateCertificate(rand.Reader, &template, &template, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}

	return tls.Certificate{
		Certificate: [][]byte{certDER},
		PrivateKey:  key,
	}, nil
}
