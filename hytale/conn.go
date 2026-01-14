package hytale

import (
	"crypto/x509"
	"log/slog"
	"net"
	"sync"

	"github.com/didntpot/hyserver-go/hytale/protocol"
	"github.com/didntpot/hyserver-go/hytale/protocol/packet"
	"github.com/quic-go/quic-go"
)

// Conn ...
type Conn struct {
	gameData GameData

	quicConn   *quic.Conn
	stream     *quic.Stream
	clientCert *x509.Certificate

	pool packet.Pool
	log  *slog.Logger
	mu   sync.Mutex
}

// newConn ...
func newConn(quicConn *quic.Conn, stream *quic.Stream, clientCert *x509.Certificate, pool packet.Pool, log *slog.Logger) *Conn {
	return &Conn{
		quicConn:   quicConn,
		stream:     stream,
		clientCert: clientCert,
		pool:       pool,
		log:        log.With("remote", quicConn.RemoteAddr()),
	}
}

// GameData ...
func (c *Conn) GameData() GameData {
	return c.gameData
}

// RemoteAddr ...
func (c *Conn) RemoteAddr() net.Addr {
	return c.quicConn.RemoteAddr()
}

// LocalAddr ...
func (c *Conn) LocalAddr() net.Addr {
	return c.quicConn.LocalAddr()
}

// ClientCert ...
func (c *Conn) ClientCert() *x509.Certificate {
	return c.clientCert
}

// Close ...
func (c *Conn) Close() error {
	_ = c.stream.Close()
	return c.quicConn.CloseWithError(quic.ApplicationErrorCode(quic.NoError), "connection closed")
}

// Disconnect ...
func (c *Conn) Disconnect(reason string) error {
	_ = c.WritePacket(&packet.Disconnect{Reason: protocol.Option(reason)})
	return c.Close()
}
