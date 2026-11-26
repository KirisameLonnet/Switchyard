package main

import (
	"errors"
	"net"
	"strconv"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

type nodeReceiptEndpoint struct {
	Address    string `json:"address"`
	CAPEM      string `json:"caPem"`
	CertFile   string `json:"clientCertFile"`
	KeyFile    string `json:"clientKeyFile"`
	ServerName string `json:"tlsServerName,omitempty"`
}

func openNodeReceiptConnection(config nodeReceiptEndpoint) (*grpc.ClientConn, error) {
	host, port, addressErr := net.SplitHostPort(config.Address)
	number, portErr := strconv.ParseUint(port, 10, 16)
	if addressErr != nil || host == "" || portErr != nil || number == 0 {
		return nil, errors.New("invalid routed receipt service address")
	}
	transport, err := etcdClientTLS(serveETCD{CAPEM: config.CAPEM, CertFile: config.CertFile, KeyFile: config.KeyFile})
	if err != nil {
		return nil, errors.New("invalid routed receipt service credentials")
	}
	transport.ServerName = config.ServerName
	return grpc.NewClient("passthrough:///"+config.Address, grpc.WithTransportCredentials(credentials.NewTLS(transport)))
}
