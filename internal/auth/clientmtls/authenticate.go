// Package clientmtls identifies a control API caller from its verified client
// certificate. The control plane independently decides resource permissions.
package clientmtls

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"time"

	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"

	"switchyard/internal/service/inventory"
)

type Authenticator struct{}

var _ inventory.Authenticator = Authenticator{}

// Authenticate accepts peers from a gRPC listener configured with a dedicated
// client CA and RequireAndVerifyClientCert. It checks expiry on each request,
// including those sent on a connection opened before certificate expiry.
func (Authenticator) Authenticate(ctx context.Context) (inventory.Principal, error) {
	if ctx == nil {
		return inventory.Principal{}, inventory.ErrUnauthenticated
	}
	if err := ctx.Err(); err != nil {
		return inventory.Principal{}, err
	}
	remote, ok := peer.FromContext(ctx)
	if !ok || remote == nil {
		return inventory.Principal{}, inventory.ErrUnauthenticated
	}
	info, ok := remote.AuthInfo.(credentials.TLSInfo)
	if !ok || !info.State.HandshakeComplete || len(info.State.PeerCertificates) == 0 {
		return inventory.Principal{}, inventory.ErrUnauthenticated
	}
	leaf := info.State.PeerCertificates[0]
	if leaf == nil || leaf.IsCA || len(leaf.Raw) == 0 {
		return inventory.Principal{}, inventory.ErrUnauthenticated
	}
	now := time.Now()
	for _, chain := range info.State.VerifiedChains {
		if len(chain) < 2 || chain[0] == nil || !bytes.Equal(chain[0].Raw, leaf.Raw) {
			continue
		}
		valid := true
		for _, cert := range chain {
			if cert == nil || now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) {
				valid = false
				break
			}
		}
		if valid {
			digest := sha256.Sum256(leaf.Raw)
			return inventory.Principal{ID: "mtls:v1:" + hex.EncodeToString(digest[:])}, nil
		}
	}
	return inventory.Principal{}, inventory.ErrUnauthenticated
}
