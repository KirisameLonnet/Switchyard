package main

import (
	"context"
	"errors"
	"net"
	"strconv"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/backoff"
	"google.golang.org/grpc/metadata"

	"go.opentelemetry.io/otel/propagation"
	"switchyard/internal/agent"
	"switchyard/internal/observability"
)

type nodeReceiptEndpoint struct {
	Address  string `json:"address"`
	CAPEM    string `json:"caPem"`
	CertFile string `json:"clientCertFile"`
	KeyFile  string `json:"clientKeyFile"`
	// EnrollmentDirectory is the node enrollment state directory. When set the
	// current enrolled certificate is read from it on every TLS handshake, so
	// rotation by node-enrollment-agent needs no restart. It excludes
	// clientCertFile and clientKeyFile.
	EnrollmentDirectory string `json:"enrollmentDirectory,omitempty"`
	ServerName          string `json:"tlsServerName,omitempty"`
	// Addresses is the ordered control plane list of a two-site deployment:
	// the node's own site first, the peer after it. Each is host:port, where
	// host is a loopback or private address or a name, and TLS verifies it as
	// before (ServerName, when set, applies to every address). When Address is
	// also set it must be the first entry; a config with only Address behaves
	// as a one-entry list.
	Addresses []string `json:"addresses,omitempty"`
	// FailoverAfter is how long the active address may keep failing before the
	// node moves to the next. ProbeInterval is how often a non-preferred node
	// checks whether a more preferred address is back. Zero means the defaults
	// (15s and 10s).
	FailoverAfter time.Duration `json:"failoverAfter,omitempty"`
	ProbeInterval time.Duration `json:"probeInterval,omitempty"`
	// AuthorityIDs is the trust set of control plane authorities, one per
	// address in the same order: the writer-head authority id the control plane at
	// that address serves. With it the node keeps a fence mark per authority and
	// accepts route artifacts only from the authority of the control plane it is
	// connected to; any other authority is refused. AuthorityRegistry is the
	// absolute path of that durable state.
	AuthorityIDs      []string `json:"authorityIds,omitempty"`
	AuthorityRegistry string   `json:"authorityRegistry,omitempty"`
}

// controlAddresses returns the ordered, validated address list.
func (c nodeReceiptEndpoint) controlAddresses() ([]string, error) {
	list := c.Addresses
	if c.Address != "" {
		if len(list) > 0 && list[0] != c.Address {
			return nil, errors.New("invalid routed receipt service address")
		}
		if len(list) == 0 {
			list = []string{c.Address}
		}
	}
	if len(list) == 0 || len(list) > 4 {
		return nil, errors.New("invalid routed receipt service address")
	}
	seen := map[string]bool{}
	for _, address := range list {
		host, port, addressErr := net.SplitHostPort(address)
		number, portErr := strconv.ParseUint(port, 10, 16)
		if addressErr != nil || host == "" || portErr != nil || number == 0 || seen[address] {
			return nil, errors.New("invalid routed receipt service address")
		}
		seen[address] = true
	}
	return list, nil
}

// openNodeReceiptConnection opens the node's control plane connection. It is
// a failover view over every configured address (see nodeControlSwitch); the
// connections are lazy, so an unreachable site does not fail the open.
func openNodeReceiptConnection(config nodeReceiptEndpoint) (*nodeControlSwitch, error) {
	addresses, err := config.controlAddresses()
	if err != nil {
		return nil, err
	}
	transport, source, err := nodeReceiptTLS(config)
	if err != nil {
		return nil, errors.New("invalid routed receipt service credentials")
	}
	targets := make([]controlTarget, 0, len(addresses))
	for _, address := range addresses {
		connection, err := grpc.NewClient("passthrough:///"+address, grpc.WithTransportCredentials(newNodeCredentials(transport, source)),
			grpc.WithUnaryInterceptor(injectNodeTrace), grpc.WithConnectParams(grpc.ConnectParams{
				Backoff:           backoff.Config{BaseDelay: time.Second, Multiplier: 1.6, Jitter: 0.2, MaxDelay: 10 * time.Second},
				MinConnectTimeout: 3 * time.Second,
			}))
		if err != nil {
			for _, opened := range targets {
				opened.Close()
			}
			return nil, err
		}
		targets = append(targets, grpcControlTarget{connection})
	}
	control := newNodeControlSwitch(addresses, targets, config.FailoverAfter, config.ProbeInterval)
	if len(config.AuthorityIDs) != 0 {
		registry, err := openNodeAuthorityRegistry(config, len(addresses))
		if err != nil {
			control.Close()
			return nil, err
		}
		control.bindAuthorities(config.AuthorityIDs, registry)
		agent.SetRouteAuthorityRegistry(registry)
	}
	control.start()
	return control, nil
}

func injectNodeTrace(ctx context.Context, method string, request, reply any, connection *grpc.ClientConn, invoke grpc.UnaryInvoker, options ...grpc.CallOption) error {
	headers := propagation.MapCarrier{}
	observability.TraceContext.Inject(ctx, headers)
	for key, value := range headers {
		ctx = metadata.AppendToOutgoingContext(ctx, key, value)
	}
	return invoke(ctx, method, request, reply, connection, options...)
}

func openNodeAuthorityRegistry(config nodeReceiptEndpoint, addresses int) (*agent.AuthorityRegistry, error) {
	if len(config.AuthorityIDs) != addresses || config.AuthorityRegistry == "" {
		return nil, errors.New("invalid control plane authority trust set")
	}
	return agent.OpenAuthorityRegistry(config.AuthorityRegistry, config.AuthorityIDs, config.AuthorityIDs[0])
}
