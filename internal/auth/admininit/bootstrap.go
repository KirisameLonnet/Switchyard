package admininit

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"

	"github.com/google/uuid"
)

const bootstrapExternalID = "switchyard:first-administrator:v1"

type BootstrapState struct {
	OperationID string
	RequestTag  [sha256.Size]byte
	IdentityID  string
	Sealed      bool
}

// Ledger stores one installation-wide operation. Reserve must keep the first
// durable reservation across replicas. Complete and MarkSealed must compare
// the operation identity and tolerate retries for the same completed identity.
type Ledger interface {
	ReadBootstrap(context.Context) (BootstrapState, error)
	ReserveBootstrap(context.Context, BootstrapState) (BootstrapState, error)
	CompleteBootstrap(context.Context, BootstrapState, string) error
	MarkBootstrapSealed(context.Context, string, string) error
}

type Bootstrap struct {
	admin  Initializer
	socket string
	ledger Ledger
	key    [sha256.Size]byte
}

// NewBootstrap uses Kratos's Unix admin listener in an owner-only directory.
// All Kratos bootstrap replicas must share the same identity database.
func NewBootstrap(socket string, ledger Ledger, key []byte) (*Bootstrap, error) {
	if !filepath.IsAbs(socket) || filepath.Clean(socket) != socket || ledger == nil || len(key) != sha256.Size {
		return nil, ErrUnavailable
	}
	b := &Bootstrap{socket: socket, ledger: ledger, key: [sha256.Size]byte(key)}
	b.admin = Initializer{
		base: "http://kratos-bootstrap",
		client: &http.Client{
			Timeout: timeout,
			Transport: &http.Transport{
				DisableKeepAlives: true,
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					exists, err := b.checkSocket()
					if err != nil || !exists {
						return nil, ErrUnavailable
					}
					return (&net.Dialer{Timeout: timeout}).DialContext(ctx, "unix", b.socket)
				},
			},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
	return b, nil
}

func (b *Bootstrap) checkSocket() (bool, error) {
	return checkSocket(b.socket)
}

// VerifySealedSocket requires the configured bootstrap listener to have no
// filesystem entry. It also rejects a replacement with another file type.
func VerifySealedSocket(socket string) error {
	exists, err := checkSocket(socket)
	if err != nil || exists {
		return ErrUnavailable
	}
	return nil
}

func checkSocket(path string) (bool, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return false, ErrUnavailable
	}
	dir := filepath.Dir(path)
	resolved, err := filepath.EvalSymlinks(dir)
	if err != nil || resolved != dir {
		return false, ErrUnavailable
	}
	parent, err := os.Stat(dir)
	if err != nil || !parent.IsDir() || parent.Mode().Perm() != 0700 {
		return false, ErrUnavailable
	}
	socket, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil || socket.Mode().Type() != os.ModeSocket || socket.Mode().Perm() != 0600 {
		return false, ErrUnavailable
	}
	return true, nil
}

// Initialize persists the exact credential attempt before reaching Kratos.
// Kratos's unique external ID prevents duplicate creation even if a request
// remains in flight after its caller loses the response or dies.
func (b *Bootstrap) Initialize(ctx context.Context, username, password string) (string, error) {
	if b == nil || ctx == nil || !validUsername(username) || !validSecret(password) {
		return "", ErrUnavailable
	}
	state, err := b.ledger.ReadBootstrap(ctx)
	if err != nil {
		return "", ErrUnavailable
	}
	if state.IdentityID != "" {
		if err := b.seal(ctx, state); err != nil {
			return "", err
		}
		return "", ErrAdminExists
	}
	tag := b.requestTag(username, password)
	if state.OperationID == "" {
		records, err := b.admin.list(ctx)
		if err != nil {
			return "", err
		}
		if len(records) != 0 {
			return "", ErrAdminExists
		}
		op, err := uuid.NewRandom()
		if err != nil {
			return "", ErrUnavailable
		}
		state, err = b.ledger.ReserveBootstrap(ctx, BootstrapState{OperationID: op.String(), RequestTag: tag})
		if err != nil {
			return "", ErrUnavailable
		}
		if state.IdentityID != "" {
			return "", ErrAdminExists
		}
	}
	if !canonicalUUID(state.OperationID) || !hmac.Equal(tag[:], state.RequestTag[:]) {
		return "", ErrUnavailable
	}
	identity, err := b.reconcileIdentity(ctx, state.OperationID, username, password)
	if err != nil {
		return "", err
	}
	if err := b.ledger.CompleteBootstrap(ctx, state, identity); err != nil {
		return "", ErrUnavailable
	}
	state.IdentityID = identity
	if err := b.seal(ctx, state); err != nil {
		return "", err
	}
	return identity, nil
}

func (b *Bootstrap) requestTag(username, password string) [sha256.Size]byte {
	mac := hmac.New(sha256.New, b.key[:])
	_, _ = mac.Write([]byte("switchyard/bootstrap-request/v1\x00" + username + "\x00" + password))
	var tag [sha256.Size]byte
	copy(tag[:], mac.Sum(nil))
	return tag
}

func (b *Bootstrap) reconcileIdentity(ctx context.Context, operation, username, password string) (string, error) {
	records, err := b.admin.list(ctx)
	if err != nil {
		return "", err
	}
	if len(records) == 0 {
		// The subsequent read resolves a lost response, a duplicate POST,
		// and any committed identity left by a crashed initializer.
		_, _ = b.admin.create(ctx, username, password, operation)
		records, err = b.admin.list(ctx)
		if err != nil {
			return "", err
		}
	}
	if len(records) != 1 {
		return "", ErrUnavailable
	}
	identity := records[0]
	if !canonicalUUID(identity.ID) || identity.State != "active" || identity.SchemaID != defaultSchemaID ||
		identity.Traits.Username != username || identity.ExternalID != bootstrapExternalID || identity.MetadataAdmin.Operation != operation {
		return "", ErrUnavailable
	}
	return identity.ID, nil
}

// SealCompleted can recover a crash between persisting completion and
// removing the bootstrap listener's filesystem entry, without credentials.
func (b *Bootstrap) SealCompleted(ctx context.Context) error {
	if b == nil || ctx == nil {
		return ErrUnavailable
	}
	state, err := b.ledger.ReadBootstrap(ctx)
	if err != nil {
		return ErrUnavailable
	}
	return b.seal(ctx, state)
}

func (b *Bootstrap) seal(ctx context.Context, state BootstrapState) error {
	if !canonicalUUID(state.OperationID) || !canonicalUUID(state.IdentityID) {
		return ErrUnavailable
	}
	exists, err := b.checkSocket()
	if err != nil {
		return err
	}
	if exists {
		if err := os.Remove(b.socket); err != nil && !errors.Is(err, os.ErrNotExist) {
			return ErrUnavailable
		}
	}
	if err := b.ledger.MarkBootstrapSealed(ctx, state.OperationID, state.IdentityID); err != nil {
		return ErrUnavailable
	}
	return nil
}
