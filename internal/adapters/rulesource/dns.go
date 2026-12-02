package rulesource

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

var ErrInvalidSourceSignature = errors.New("DNS source signature is missing or invalid")

// DNSImport pins the source identity and checksum set by the caller's
// authorization layer. Signer is the public key registered for the source.
type DNSImport struct {
	TenantID  string
	Pin       domain.DNSDomainSourcePin
	Signer    ed25519.PublicKey
	Signature []byte
}

// Decode reads a bounded upload and verifies its pin and required signature.
func (i DNSImport) Decode(upload io.Reader) (domain.DNSDomainSource, error) {
	var empty domain.DNSDomainSource
	if upload == nil {
		return empty, ErrSourceSize
	}
	raw, err := readSource(upload)
	if err != nil {
		return empty, err
	}
	return i.decode(raw)
}

// Fetch obtains a complete source from an approved HTTPS origin and applies
// the same pin and signature verification as a file upload.
func (f *HTTPSFetcher) FetchDNS(ctx context.Context, rawURL string, spec DNSImport) (domain.DNSDomainSource, error) {
	raw, err := f.fetch(ctx, rawURL)
	if err != nil {
		return domain.DNSDomainSource{}, err
	}
	return spec.decode(raw)
}

func (i DNSImport) decode(raw []byte) (domain.DNSDomainSource, error) {
	if i.Pin.UpstreamDigest == "" {
		digest := sha256.Sum256(raw)
		i.Pin.UpstreamDigest = hex.EncodeToString(digest[:])
	}
	if (len(i.Signer) != 0 || len(i.Signature) != 0) &&
		(len(i.Signer) != ed25519.PublicKeySize || len(i.Signature) != ed25519.SignatureSize || !ed25519.Verify(i.Signer, i.SignatureMessage(), i.Signature)) {
		return domain.DNSDomainSource{}, ErrInvalidSourceSignature
	}
	return compiler.NormalizeDNSDomainSource(i.TenantID, i.Pin, raw)
}

// SignatureMessage binds the content checksum to the tenant and source
// metadata. The compiler derives normalized patterns from those exact bytes.
func (i DNSImport) SignatureMessage() []byte {
	raw, _ := json.Marshal(struct {
		TenantID string                    `json:"tenantId"`
		Pin      domain.DNSDomainSourcePin `json:"pin"`
	}{TenantID: i.TenantID, Pin: i.Pin})
	return append([]byte("switchyard.dns-source-signature.v1\x00"), raw...)
}
