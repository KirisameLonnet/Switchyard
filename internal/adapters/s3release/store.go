// Package s3release stores immutable release bytes outside the intent database.
package s3release

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/signer/v4"
)

const MaxBytes = 4 << 20

var (
	ErrInvalid     = errors.New("invalid release object reference or configuration")
	ErrUnavailable = errors.New("release object could not be verified")
	bucketName     = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)
	regionName     = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)
	sha256Hex      = regexp.MustCompile(`^[a-f0-9]{64}$`)
)

// Reference is the portion of a publication needed to recover exact bytes.
// Endpoint, storage bucket and credentials are deployment configuration.
type Reference struct {
	TenantID   string
	ResourceID string
	SHA256     string
	Size       int
}

func (r Reference) Valid() bool {
	return validScope(r.TenantID) && validScope(r.ResourceID) && sha256Hex.MatchString(r.SHA256) && r.Size > 0 && r.Size <= MaxBytes
}

func (r Reference) key() string {
	return "switchyard/releases/v1/" + digest([]byte(r.TenantID)) + "/" + digest([]byte(r.ResourceID)) + "/" + r.SHA256
}

type Store struct {
	endpoint    url.URL
	region      string
	bucket      string
	credentials aws.Credentials
	signer      *v4.Signer
	readClient  *http.Client
	writeClient *http.Client
}

func New(endpoint, region, bucket string, credentials aws.Credentials, roots *x509.CertPool) (*Store, error) {
	parsed, err := url.Parse(endpoint)
	if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil ||
		parsed.Opaque != "" || (parsed.Path != "" && parsed.Path != "/") || parsed.RawPath != "" ||
		parsed.Fragment != "" || parsed.RawFragment != "" || parsed.RawQuery != "" || parsed.ForceQuery ||
		!regionName.MatchString(region) || !bucketName.MatchString(bucket) || strings.Contains(bucket, "..") ||
		!credentials.HasKeys() || roots == nil {
		return nil, ErrInvalid
	}
	transport := &http.Transport{
		DialContext:           (&net.Dialer{Timeout: 3 * time.Second}).DialContext,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots.Clone()},
		ForceAttemptHTTP2:     true,
		TLSHandshakeTimeout:   3 * time.Second,
		ResponseHeaderTimeout: 4 * time.Second,
		IdleConnTimeout:       20 * time.Second,
		MaxIdleConnsPerHost:   4,
		DisableCompression:    true,
	}
	reader := &http.Client{Transport: transport, Timeout: 6 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	// Conditional creation can wait for storage allocation after a restart.
	// Keep verified reads on their existing shorter transport deadline.
	writeTransport := transport.Clone()
	writeTransport.ResponseHeaderTimeout = 10 * time.Second
	writer := &http.Client{Transport: writeTransport, Timeout: 12 * time.Second, CheckRedirect: reader.CheckRedirect}
	return &Store{endpoint: *parsed, region: region, bucket: bucket, credentials: credentials,
		signer:     v4.NewSigner(func(options *v4.SignerOptions) { options.DisableURIPathEscaping = true }),
		readClient: reader, writeClient: writer}, nil
}

func (s *Store) CloseIdleConnections() {
	s.readClient.CloseIdleConnections()
	s.writeClient.CloseIdleConnections()
}

// Stage creates a scoped object once and then independently verifies its
// bytes. A concurrent write or a lost response must prove the same result.
func (s *Store) Stage(ctx context.Context, ref Reference, content []byte) error {
	if s == nil || s.writeClient == nil || ctx == nil || !ref.Valid() || len(content) != ref.Size || digest(content) != ref.SHA256 {
		return ErrInvalid
	}
	response, err := s.request(ctx, http.MethodPut, ref, content)
	if err == nil {
		_ = response.Body.Close()
		switch response.StatusCode {
		case http.StatusOK, http.StatusCreated, http.StatusNoContent, http.StatusConflict, http.StatusPreconditionFailed:
		default:
			return ErrUnavailable
		}
	}
	_, err = s.Read(ctx, ref)
	return err
}

// Read checks the exact published length and SHA-256 before returning bytes.
func (s *Store) Read(ctx context.Context, ref Reference) ([]byte, error) {
	if s == nil || s.readClient == nil || ctx == nil || !ref.Valid() {
		return nil, ErrInvalid
	}
	response, err := s.request(ctx, http.MethodGet, ref, nil)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK ||
		(response.ContentLength != -1 && response.ContentLength != int64(ref.Size)) ||
		response.Header.Get("Content-Encoding") != "" {
		return nil, ErrUnavailable
	}
	content, err := io.ReadAll(io.LimitReader(response.Body, int64(ref.Size)+1))
	if err != nil || len(content) != ref.Size || digest(content) != ref.SHA256 {
		return nil, ErrUnavailable
	}
	return content, nil
}

func (s *Store) request(ctx context.Context, method string, ref Reference, content []byte) (*http.Response, error) {
	if s.credentials.Expired() {
		return nil, ErrUnavailable
	}
	endpoint := s.endpoint
	endpoint.Path = "/" + s.bucket + "/" + ref.key()
	request, err := http.NewRequestWithContext(ctx, method, endpoint.String(), bytes.NewReader(content))
	if err != nil {
		return nil, ErrUnavailable
	}
	payloadDigest := digest(nil)
	client := s.readClient
	if method == http.MethodPut {
		request.Header.Set("If-None-Match", "*")
		request.Header.Set("Content-Type", "application/octet-stream")
		payloadDigest = ref.SHA256
		client = s.writeClient
	}
	request.Header.Set("X-Amz-Content-Sha256", payloadDigest)
	if err := s.signer.SignHTTP(ctx, s.credentials, request, payloadDigest, "s3", s.region, time.Now()); err != nil {
		return nil, ErrUnavailable
	}
	return client.Do(request)
}

func validScope(value string) bool {
	return value != "" && len(value) <= 1024 && utf8.ValidString(value) && strings.TrimSpace(value) == value &&
		strings.IndexFunc(value, unicode.IsControl) == -1
}

func digest(content []byte) string {
	hash := sha256.Sum256(content)
	return hex.EncodeToString(hash[:])
}
