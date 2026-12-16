// Package grpctransport carries the site replication protocol over gRPC with
// mutual TLS. The messages are defined in
// api/switchyard/sitereplication/v1/site_replication.proto.
package grpctransport

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"

	pb "switchyard/api/switchyard/sitereplication/v1"
	"switchyard/internal/sitereplication"
)

const (
	maxMessage  = 64 << 20
	callTimeout = 30 * time.Second
)

func vvToPB(v sitereplication.VersionVector) *pb.VersionVector {
	return &pb.VersionVector{Counters: v.Clone()}
}

func vvFromPB(v *pb.VersionVector) sitereplication.VersionVector {
	if v == nil {
		return sitereplication.VersionVector{}
	}
	return sitereplication.VersionVector(v.Counters).Clone()
}

func entryToPB(e sitereplication.Entry) *pb.Entry {
	return &pb.Entry{Key: e.Key, Value: e.Value, Version: vvToPB(e.VV), OriginSiteId: e.Origin, Tombstone: e.Tombstone}
}

func entryFromPB(e *pb.Entry) sitereplication.Entry {
	return sitereplication.Entry{Key: e.GetKey(), Value: e.GetValue(), VV: vvFromPB(e.GetVersion()), Origin: e.GetOriginSiteId(), Tombstone: e.GetTombstone()}
}

func outcomeToPB(o sitereplication.Outcome) pb.Outcome {
	switch o {
	case sitereplication.Applied:
		return pb.Outcome_OUTCOME_APPLIED
	case sitereplication.Duplicate:
		return pb.Outcome_OUTCOME_DUPLICATE
	case sitereplication.Discarded:
		return pb.Outcome_OUTCOME_DISCARDED
	case sitereplication.Conflicted:
		return pb.Outcome_OUTCOME_CONFLICTED
	}
	return pb.Outcome_OUTCOME_REJECTED
}

func outcomeFromPB(o pb.Outcome) sitereplication.Outcome {
	switch o {
	case pb.Outcome_OUTCOME_APPLIED:
		return sitereplication.Applied
	case pb.Outcome_OUTCOME_DUPLICATE:
		return sitereplication.Duplicate
	case pb.Outcome_OUTCOME_DISCARDED:
		return sitereplication.Discarded
	case pb.Outcome_OUTCOME_CONFLICTED:
		return sitereplication.Conflicted
	}
	return sitereplication.Rejected
}

// Server serves the receiving side of a Replicator.
type Server struct {
	pb.UnimplementedSiteReplicationServer
	rep *sitereplication.Replicator
	rx  *sitereplication.Receiver
}

// NewServer wraps a replicator.
func NewServer(rep *sitereplication.Replicator) *Server {
	return &Server{rep: rep, rx: rep.Receiver()}
}

// ServeTLS serves on lis with the given TLS configuration, which must require
// and verify client certificates.
func (s *Server) ServeTLS(ctx context.Context, lis net.Listener, config *tls.Config) error {
	if config == nil || config.ClientAuth != tls.RequireAndVerifyClientCert || config.ClientCAs == nil {
		return errors.New("site replication requires mutual TLS")
	}
	server := grpc.NewServer(grpc.Creds(credentials.NewTLS(config)), grpc.MaxRecvMsgSize(maxMessage), grpc.MaxSendMsgSize(maxMessage))
	pb.RegisterSiteReplicationServer(server, s)
	go func() { <-ctx.Done(); server.GracefulStop() }()
	err := server.Serve(lis)
	if ctx.Err() != nil {
		return nil
	}
	return err
}

func protocolError(err error) error {
	switch {
	case errors.Is(err, sitereplication.ErrIncompatibleProtocol):
		return status.Error(codes.FailedPrecondition, err.Error())
	case errors.Is(err, sitereplication.ErrWrongPeer):
		return status.Error(codes.PermissionDenied, err.Error())
	}
	return status.Error(codes.Internal, "site replication failed")
}

func (s *Server) check(site string, protocol uint32) error {
	_, err := s.rep.Hello(sitereplication.Hello{Site: site, Protocol: protocol})
	if err != nil {
		return protocolError(err)
	}
	return nil
}

// Hello implements the handshake.
func (s *Server) Hello(_ context.Context, in *pb.HelloRequest) (*pb.HelloResponse, error) {
	out, err := s.rep.Hello(sitereplication.Hello{Site: in.GetSiteId(), Protocol: in.GetProtocolVersion()})
	if err != nil {
		return nil, protocolError(err)
	}
	return &pb.HelloResponse{SiteId: out.Site, ProtocolVersion: out.Protocol}, nil
}

// Push applies the entries.
func (s *Server) Push(ctx context.Context, in *pb.PushRequest) (*pb.PushResponse, error) {
	if err := s.check(in.GetSiteId(), in.GetProtocolVersion()); err != nil {
		return nil, err
	}
	entries := make([]sitereplication.Entry, len(in.GetEntries()))
	for i, e := range in.GetEntries() {
		entries[i] = entryFromPB(e)
	}
	results, err := s.rx.Push(ctx, entries)
	if err != nil {
		return nil, status.Error(codes.Unavailable, "site replication storage failed")
	}
	out := &pb.PushResponse{}
	for _, r := range results {
		out.Results = append(out.Results, &pb.Result{Key: r.Key, Outcome: outcomeToPB(r.Outcome)})
	}
	return out, nil
}

// Summary lists versions.
func (s *Server) Summary(ctx context.Context, in *pb.SummaryRequest) (*pb.SummaryResponse, error) {
	if err := s.check(in.GetSiteId(), in.GetProtocolVersion()); err != nil {
		return nil, err
	}
	entries, err := s.rx.Summary(ctx)
	if err != nil {
		return nil, status.Error(codes.Unavailable, "site replication storage failed")
	}
	out := &pb.SummaryResponse{}
	for _, e := range entries {
		out.Entries = append(out.Entries, &pb.SummaryEntry{Key: e.Key, Version: vvToPB(e.VV), Tombstone: e.Tombstone, OriginSiteId: e.Origin})
	}
	return out, nil
}

// Fetch returns entries.
func (s *Server) Fetch(ctx context.Context, in *pb.FetchRequest) (*pb.FetchResponse, error) {
	if err := s.check(in.GetSiteId(), in.GetProtocolVersion()); err != nil {
		return nil, err
	}
	entries, err := s.rx.Fetch(ctx, in.GetKeys())
	if err != nil {
		return nil, status.Error(codes.Unavailable, "site replication storage failed")
	}
	out := &pb.FetchResponse{}
	for _, e := range entries {
		out.Entries = append(out.Entries, entryToPB(e))
	}
	return out, nil
}

// Client is the sitereplication.Peer of a remote site.
type Client struct {
	site string
	conn *grpc.ClientConn
	api  pb.SiteReplicationClient
}

var _ sitereplication.Peer = (*Client)(nil)

// Dial prepares a client. The connection is established lazily and reconnects
// on its own, so an unreachable peer surfaces as call errors, not as a failure
// to start.
func Dial(site, address string, config *tls.Config) (*Client, error) {
	if site == "" || address == "" || config == nil || len(config.Certificates) == 0 {
		return nil, errors.New("site replication client requires a site id, an address and a client certificate")
	}
	conn, err := grpc.NewClient(address, grpc.WithTransportCredentials(credentials.NewTLS(config)),
		grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(maxMessage), grpc.MaxCallSendMsgSize(maxMessage)))
	if err != nil {
		return nil, err
	}
	return &Client{site: site, conn: conn, api: pb.NewSiteReplicationClient(conn)}, nil
}

// Close releases the connection.
func (c *Client) Close() error { return c.conn.Close() }

func peerError(err error) error {
	switch status.Code(err) {
	case codes.FailedPrecondition:
		return fmt.Errorf("%w: %s", sitereplication.ErrIncompatibleProtocol, status.Convert(err).Message())
	case codes.PermissionDenied:
		return fmt.Errorf("%w: %s", sitereplication.ErrWrongPeer, status.Convert(err).Message())
	}
	return err
}

func (c *Client) call(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(ctx, callTimeout)
}

// Hello performs the handshake.
func (c *Client) Hello(ctx context.Context, local sitereplication.Hello) (sitereplication.Hello, error) {
	ctx, cancel := c.call(ctx)
	defer cancel()
	out, err := c.api.Hello(ctx, &pb.HelloRequest{SiteId: local.Site, ProtocolVersion: local.Protocol})
	if err != nil {
		return sitereplication.Hello{}, peerError(err)
	}
	return sitereplication.Hello{Site: out.GetSiteId(), Protocol: out.GetProtocolVersion()}, nil
}

// Push sends entries.
func (c *Client) Push(ctx context.Context, entries []sitereplication.Entry) ([]sitereplication.Result, error) {
	ctx, cancel := c.call(ctx)
	defer cancel()
	in := &pb.PushRequest{SiteId: c.site, ProtocolVersion: sitereplication.ProtocolVersion}
	for _, e := range entries {
		in.Entries = append(in.Entries, entryToPB(e))
	}
	out, err := c.api.Push(ctx, in)
	if err != nil {
		return nil, peerError(err)
	}
	results := make([]sitereplication.Result, 0, len(out.GetResults()))
	for _, r := range out.GetResults() {
		results = append(results, sitereplication.Result{Key: r.GetKey(), Outcome: outcomeFromPB(r.GetOutcome())})
	}
	return results, nil
}

// Summary reads the peer's versions.
func (c *Client) Summary(ctx context.Context) ([]sitereplication.SummaryEntry, error) {
	ctx, cancel := c.call(ctx)
	defer cancel()
	out, err := c.api.Summary(ctx, &pb.SummaryRequest{SiteId: c.site, ProtocolVersion: sitereplication.ProtocolVersion})
	if err != nil {
		return nil, peerError(err)
	}
	entries := make([]sitereplication.SummaryEntry, 0, len(out.GetEntries()))
	for _, e := range out.GetEntries() {
		entries = append(entries, sitereplication.SummaryEntry{Key: e.GetKey(), VV: vvFromPB(e.GetVersion()), Tombstone: e.GetTombstone(), Origin: e.GetOriginSiteId()})
	}
	return entries, nil
}

// Fetch pulls entries.
func (c *Client) Fetch(ctx context.Context, keys []string) ([]sitereplication.Entry, error) {
	ctx, cancel := c.call(ctx)
	defer cancel()
	out, err := c.api.Fetch(ctx, &pb.FetchRequest{SiteId: c.site, ProtocolVersion: sitereplication.ProtocolVersion, Keys: keys})
	if err != nil {
		return nil, peerError(err)
	}
	entries := make([]sitereplication.Entry, 0, len(out.GetEntries()))
	for _, e := range out.GetEntries() {
		entries = append(entries, entryFromPB(e))
	}
	return entries, nil
}
