// Package nodemtls contains an experimental, unexported node identity boundary.
// It has no production constructor or listener and does not validate receipts.
package nodemtls

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"reflect"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
)

var errIdentity = errors.New("node identity unavailable or denied")

type nodeBinding struct{ tenant, node string }

// registry must return a current snapshot for every request; unknown, revoked,
// missing and ambiguous mappings must not grant access. It is not an authority
// or a revocation implementation. Callers must enforce atomic authorization
// and fence checks before persisting any effects.
type registry interface {
	lookup(context.Context, [sha256.Size]byte) ([]nodeBinding, error)
}

// matchScope requires a context supplied directly by a correctly configured
// gRPC server with RequireAndVerifyClientCert and dedicated trusted roots.
// It does not establish trust in a caller-constructed peer context. Matching a
// certificate authenticates its holder, not the truth of a receipt, current
// authorization, fence ownership, or a successful platform operation.
// VerifiedChains reflects handshake-time roots, not live CA trust or revocation.
// A CA policy change requires a current trust-generation check on every
// request or isolation of older connections; neither is implemented here.
func matchScope(ctx context.Context, reg registry, tenant, node string) error {
	if ctx == nil || nilRegistry(reg) || ctx.Err() != nil || !validID(tenant) || !validID(node) {
		return errIdentity
	}
	p, ok := peer.FromContext(ctx)
	if !ok || p == nil {
		return errIdentity
	}
	info, ok := p.AuthInfo.(credentials.TLSInfo)
	if !ok || !info.State.HandshakeComplete || len(info.State.PeerCertificates) == 0 || info.State.PeerCertificates[0] == nil {
		return errIdentity
	}
	leaf := info.State.PeerCertificates[0]
	if len(leaf.Raw) == 0 {
		return errIdentity
	}
	chain := currentCertificateChain(info.State, time.Now())
	if chain == nil {
		return errIdentity
	}
	bindings, err := reg.lookup(ctx, sha256.Sum256(leaf.Raw))
	if ctx.Err() != nil || err != nil || len(bindings) != 1 || !validID(bindings[0].tenant) || !validID(bindings[0].node) || bindings[0].tenant != tenant || bindings[0].node != node {
		return errIdentity
	}
	// The registry may block across expiry; recheck after lookup as well.
	// This is not an atomic guarantee about later effects or trust changes.
	if !validCertificateChain(chain, leaf, time.Now()) || ctx.Err() != nil {
		return errIdentity
	}
	return nil
}

func currentCertificateChain(state tls.ConnectionState, now time.Time) []*x509.Certificate {
	leaf := state.PeerCertificates[0] // matchScope has already validated it.
	for _, chain := range state.VerifiedChains {
		if validCertificateChain(chain, leaf, now) {
			return chain
		}
	}
	return nil
}

func validCertificateChain(chain []*x509.Certificate, leaf *x509.Certificate, now time.Time) bool {
	if len(chain) == 0 || chain[0] == nil || !bytes.Equal(chain[0].Raw, leaf.Raw) {
		return false
	}
	for _, cert := range chain {
		if cert == nil || now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) {
			return false
		}
	}
	return true
}

func nilRegistry(reg registry) bool {
	if reg == nil {
		return true
	}
	v := reflect.ValueOf(reg)
	switch v.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return v.IsNil()
	default:
		return false
	}
}

func validID(s string) bool {
	if s == "" || len(s) > 1024 || !utf8.ValidString(s) || strings.TrimSpace(s) != s {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}
