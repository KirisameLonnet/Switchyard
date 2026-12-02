package nodeenrollment

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"math/big"
	"time"

	"switchyard/internal/domain"
)

type Issuer struct {
	certificate *x509.Certificate
	key         any
}

// NewIssuer binds signing to the exact dedicated enrollment CA loaded by the
// deployment. Enrollment certificates are limited to client authentication.
func NewIssuer(keyPair tls.Certificate) (*Issuer, error) {
	if len(keyPair.Certificate) != 1 || keyPair.PrivateKey == nil {
		return nil, errors.New("one enrollment CA certificate and private key are required")
	}
	ca, err := x509.ParseCertificate(keyPair.Certificate[0])
	now := time.Now()
	if err != nil || !ca.BasicConstraintsValid || !ca.IsCA || ca.KeyUsage&x509.KeyUsageCertSign == 0 ||
		now.Before(ca.NotBefore) || !now.Before(ca.NotAfter) {
		return nil, errors.New("invalid enrollment CA")
	}
	return &Issuer{certificate: ca, key: keyPair.PrivateKey}, nil
}

func (i *Issuer) PrepareCSR(raw []byte) (string, func(domain.NodeRecoveryScope) (domain.EnrolledNodeCertificate, error), error) {
	if i == nil || i.certificate == nil || len(raw) == 0 || len(raw) > domain.NodeEnrollmentCSRLimit {
		return "", nil, domain.ErrNodeEnrollmentInvalid
	}
	csr, err := x509.ParseCertificateRequest(raw)
	if err != nil || csr.CheckSignature() != nil || csr.PublicKeyAlgorithm != x509.Ed25519 {
		return "", nil, domain.ErrNodeEnrollmentInvalid
	}
	sum := sha256.Sum256(raw)
	digest := hex.EncodeToString(sum[:])
	return digest, func(scope domain.NodeRecoveryScope) (domain.EnrolledNodeCertificate, error) {
		return i.issue(csr.PublicKey, scope, digest)
	}, nil
}

func (i *Issuer) issue(nodeKey any, scope domain.NodeRecoveryScope, csrDigest string) (domain.EnrolledNodeCertificate, error) {
	var empty domain.EnrolledNodeCertificate
	now := time.Now().UTC().Truncate(time.Second)
	if now.Before(i.certificate.NotBefore) || !now.Before(i.certificate.NotAfter) {
		return empty, errors.New("enrollment CA is expired")
	}
	expires := now.Add(domain.NodeCertificateLifetime)
	if i.certificate.NotAfter.Before(expires) {
		expires = i.certificate.NotAfter
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return empty, err
	}
	serial.SetBit(serial, 127, 1)
	template := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: scope.NodeID},
		NotBefore: now, NotAfter: expires, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	raw, err := x509.CreateCertificate(rand.Reader, template, i.certificate, nodeKey, i.key)
	if err != nil {
		return empty, err
	}
	leaf, err := x509.ParseCertificate(raw)
	if err != nil {
		return empty, err
	}
	expected := nodeKey.(ed25519.PublicKey)
	actual, ok := leaf.PublicKey.(ed25519.PublicKey)
	if !ok || !bytes.Equal(actual, expected) || leaf.CheckSignatureFrom(i.certificate) != nil {
		return empty, errors.New("issued node certificate is inconsistent")
	}
	return domain.EnrolledNodeCertificate{DER: raw, CSRSHA256: csrDigest, ExpiresAt: expires}, nil
}
