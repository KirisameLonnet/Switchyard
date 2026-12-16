package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"switchyard/internal/adapters/etcd"
	"switchyard/internal/observability"
	"switchyard/internal/service/siteconflict"
	"switchyard/internal/sitereplication"
	"switchyard/internal/sitereplication/grpctransport"
)

// serveSiteReplication enables replication between the two sites of the
// control plane. Leaving it out keeps a single-site deployment exactly as it
// was: no listener, no sidecar keys, no site qualified identifiers.
type serveSiteReplication struct {
	// SiteID names this site. It is configuration, never derived from a host
	// or place name.
	SiteID string `json:"siteId"`
	// Listen is the address that receives the peer's replication calls.
	Listen string        `json:"listen"`
	Peer   serveSitePeer `json:"peer"`
	// PeerCAPEM is the CA that issued the peer's certificate. It verifies the
	// peer both as a server and as a client.
	PeerCAPEM string `json:"peerCaPem"`
	// CertFile and KeyFile default to the serve TLS key pair.
	CertFile string `json:"certFile,omitempty"`
	KeyFile  string `json:"keyFile,omitempty"`
	// ReconcileSeconds is the period of the full reconciliation (default 30).
	ReconcileSeconds int `json:"reconcileSeconds,omitempty"`
}

type serveSitePeer struct {
	SiteID string `json:"siteId"`
	// Address is the peer's replication listener, reachable over an existing,
	// verified link. The product creates no tunnel.
	Address string `json:"address"`
	// ServerName is the name the peer's certificate must carry.
	ServerName string `json:"serverName"`
}

func validateSiteReplication(c *serveSiteReplication) error {
	if c == nil {
		return nil
	}
	ok := func(s string) bool {
		return s != "" && len(s) <= 64 && strings.TrimSpace(s) == s && !strings.ContainsAny(s, "/\x00 ")
	}
	if !ok(c.SiteID) || !ok(c.Peer.SiteID) || c.SiteID == c.Peer.SiteID {
		return errors.New("site replication requires distinct site and peer site identifiers")
	}
	if c.Listen == "" || c.Peer.Address == "" || c.Peer.ServerName == "" || c.PeerCAPEM == "" {
		return errors.New("site replication requires listen, peer address, peer server name and peer CA")
	}
	if (c.CertFile == "") != (c.KeyFile == "") {
		return errors.New("site replication certificate and key must be given together")
	}
	if c.ReconcileSeconds < 0 || c.ReconcileSeconds > 3600 {
		return errors.New("invalid site replication reconcile period")
	}
	return nil
}

func (c serveConfig) siteID() string {
	if c.SiteReplication == nil {
		return ""
	}
	return c.SiteReplication.SiteID
}

// startSiteReplication runs the listener and the replicator until ctx ends.
// It returns once they are started; the returned function waits for them.
func startSiteReplication(ctx context.Context, c serveConfig, store *etcd.Store, events *siteconflict.EventLog) (*sitereplication.Replicator, func(), error) {
	cfg := c.SiteReplication
	if cfg == nil {
		return nil, func() {}, nil
	}
	certFile, keyFile := cfg.CertFile, cfg.KeyFile
	if certFile == "" {
		certFile, keyFile = c.TLSCertFile, c.TLSKeyFile
	}
	certificate, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, nil, fmt.Errorf("load site replication key pair: %w", err)
	}
	peers := x509.NewCertPool()
	if !peers.AppendCertsFromPEM([]byte(cfg.PeerCAPEM)) {
		return nil, nil, errors.New("invalid site replication peer CA")
	}
	observability.CertificateExpiriesFromPEM("site_replication_peer_ca", []byte(cfg.PeerCAPEM))
	sidecars, err := etcd.NewSiteReplicationStore(store)
	if err != nil {
		return nil, nil, err
	}
	replicator, err := sitereplication.New(sitereplication.Config{
		Site: cfg.SiteID, Peer: cfg.Peer.SiteID, Root: sidecars.Root(),
		ReconcileInterval: time.Duration(cfg.ReconcileSeconds) * time.Second,
		OnEvent: func(e sitereplication.Event) {
			observability.Event("site_replication", string(e.Kind))
			events.Record(e)
		},
	}, sidecars)
	if err != nil {
		return nil, nil, err
	}
	listener, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return nil, nil, fmt.Errorf("site replication listener: %w", err)
	}
	client, err := grpctransport.Dial(cfg.SiteID, cfg.Peer.Address, &tls.Config{MinVersion: tls.VersionTLS12,
		Certificates: []tls.Certificate{certificate}, RootCAs: peers, ServerName: cfg.Peer.ServerName})
	if err != nil {
		_ = listener.Close()
		return nil, nil, err
	}
	done := make(chan struct{}, 3)
	go func() {
		defer func() { done <- struct{}{} }()
		_ = grpctransport.NewServer(replicator).ServeTLS(ctx, listener, &tls.Config{MinVersion: tls.VersionTLS12,
			Certificates: []tls.Certificate{certificate}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: peers})
	}()
	go func() {
		defer func() { done <- struct{}{} }()
		replicator.Run(ctx, client)
		_ = client.Close()
	}()
	go func() {
		defer func() { done <- struct{}{} }()
		tick := time.NewTicker(5 * time.Second)
		defer tick.Stop()
		for {
			status := replicator.Status()
			observability.SiteReplication(status.Connected, status.OpenConflicts)
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
		}
	}()
	return replicator, func() {
		for range 3 {
			<-done
		}
	}, nil
}
