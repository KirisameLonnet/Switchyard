package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"log"
	"net"
	"sync"
	"time"

	"google.golang.org/grpc/credentials"
)

const (
	nodeCertificateWarnBefore = 48 * time.Hour
	// The enrollment agent rotates within the last 24 hours, so an enrolled
	// certificate this close to expiry means that rotation keeps failing.
	enrolledCertificateWarnBefore = 12 * time.Hour
	nodeCertificateWarnEvery      = 24 * time.Hour
)

// nodeCredentialCheckInterval is how often an open connection checks whether
// its client certificate expired or was replaced on disk.
var nodeCredentialCheckInterval = 30 * time.Second

// nodeCredentialSource reads the node's client certificate from disk each time
// it is needed, so no private key is kept between TLS handshakes.
type nodeCredentialSource struct {
	load       func() (tls.Certificate, error)
	warnBefore time.Duration

	mu     sync.Mutex
	warned time.Time
}

func (s *nodeCredentialSource) current() (tls.Certificate, error) {
	certificate, err := s.load()
	if err != nil {
		return tls.Certificate{}, err
	}
	if certificate.Leaf == nil {
		if certificate.Leaf, err = x509.ParseCertificate(certificate.Certificate[0]); err != nil {
			return tls.Certificate{}, err
		}
	}
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if expires := certificate.Leaf.NotAfter; expires.Sub(now) < s.warnBefore && now.Sub(s.warned) >= nodeCertificateWarnEvery {
		s.warned = now
		log.Printf("node client certificate expires at %s (less than %s left)", expires.UTC().Format(time.RFC3339), s.warnBefore)
	}
	return certificate, nil
}

// nodeReceiptTLS validates the configured identity once so that a broken
// configuration still fails at startup.
func nodeReceiptTLS(config nodeReceiptEndpoint) (*tls.Config, *nodeCredentialSource, error) {
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(config.CAPEM)) {
		return nil, nil, errors.New("invalid CA")
	}
	source := &nodeCredentialSource{warnBefore: nodeCertificateWarnBefore, load: func() (tls.Certificate, error) {
		return tls.LoadX509KeyPair(config.CertFile, config.KeyFile)
	}}
	if directory := config.EnrollmentDirectory; directory != "" {
		if config.CertFile != "" || config.KeyFile != "" {
			return nil, nil, errors.New("enrollmentDirectory excludes clientCertFile and clientKeyFile")
		}
		source.load = func() (tls.Certificate, error) { return loadEnrollmentCertificate(directory) }
		source.warnBefore = enrolledCertificateWarnBefore
	}
	if _, err := source.current(); err != nil {
		return nil, nil, err
	}
	return &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, ServerName: config.ServerName}, source, nil
}

// nodeCredentials is TLS transport credentials that present whatever
// certificate is on disk at handshake time, and drop the connection once that
// certificate expires or is replaced so that gRPC reconnects with the new one.
type nodeCredentials struct {
	credentials.TransportCredentials
	config *tls.Config
	source *nodeCredentialSource
}

func newNodeCredentials(config *tls.Config, source *nodeCredentialSource) credentials.TransportCredentials {
	return nodeCredentials{TransportCredentials: credentials.NewTLS(config.Clone()), config: config, source: source}
}

func (c nodeCredentials) Clone() credentials.TransportCredentials {
	return newNodeCredentials(c.config, c.source)
}

func (c nodeCredentials) ClientHandshake(ctx context.Context, authority string, raw net.Conn) (net.Conn, credentials.AuthInfo, error) {
	var used []byte
	var expires time.Time
	config := c.config.Clone()
	config.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
		certificate, err := c.source.current()
		if err != nil {
			return nil, err
		}
		used, expires = certificate.Certificate[0], certificate.Leaf.NotAfter
		return &certificate, nil
	}
	connection, info, err := credentials.NewTLS(config).ClientHandshake(ctx, authority, raw)
	if err != nil || used == nil {
		return connection, info, err
	}
	watched := &nodeCredentialConn{Conn: connection, closed: make(chan struct{})}
	go watched.watch(c.source, used, expires, nodeCredentialCheckInterval)
	return watched, info, nil
}

type nodeCredentialConn struct {
	net.Conn
	once   sync.Once
	closed chan struct{}
}

func (c *nodeCredentialConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return c.Conn.Close()
}

func (c *nodeCredentialConn) watch(source *nodeCredentialSource, used []byte, expires time.Time, every time.Duration) {
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for {
		select {
		case <-c.closed:
			return
		case <-ticker.C:
		}
		// A file that cannot be read right now (for example only half of a
		// static pair was replaced) keeps the working connection.
		current, err := source.current()
		if !time.Now().Before(expires) || err == nil && !bytes.Equal(current.Certificate[0], used) {
			_ = c.Close()
			return
		}
	}
}
