// Package postgres contains an experimental login persistence adapter.
// It is not wired into a server and cannot be constructed for production.
// Restore-safe external generations and production session integration are absent.
package postgres

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"switchyard/internal/auth/login"
)

var (
	ErrProductionDisabled = errors.New("postgres login production construction is disabled")
	ErrUnavailable        = errors.New("login storage unavailable")
	ErrCapacity           = errors.New("login storage capacity exhausted")
	ErrInvalid            = errors.New("invalid login storage input")
)

const schemaVersion = 2
const maxCapacity = 10000
const gcBatch = 256
const operationTimeout = 2 * time.Second
const maxSealedBytes = 2048

// NewProduction always fails. A non-rollbackable restore trust root, safe
// production session integration and schema/credential lifecycle must be
// implemented and reviewed before any deployment can enable this adapter.
func NewProduction() (*Store, error) { return nil, ErrProductionDisabled }

// Store implements login.Transactions and provides a separate SessionStore.
// There is no exported working constructor. Metadata, locks and records are
// confined to the dedicated schema; no application tables are touched.
type Store struct {
	pool          *pgxpool.Pool
	aead          cipher.AEAD
	sessionMACKey [sha256.Size]byte
}

var _ login.Transactions = (*Store)(nil)

// newStore is intentionally internal: it is exercised against an isolated
// test database only, not a supported way to open an arbitrary server.
func newStore(pool *pgxpool.Pool, key []byte) (*Store, error) {
	if pool == nil || len(key) != 32 {
		return nil, ErrInvalid
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, ErrInvalid
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, ErrInvalid
	}
	// Separate session authentication from AES-GCM use of the supplied key.
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte("switchyard/session-mac-key/v1"))
	store := &Store{pool: pool, aead: aead}
	copy(store.sessionMACKey[:], mac.Sum(nil))
	return store, nil
}

type secrets struct {
	Nonce string `json:"nonce"`
	PKCE  string `json:"pkce"`
}

func validRandom(s string) bool {
	if len(s) != 43 {
		return false
	}
	b, e := base64.RawURLEncoding.DecodeString(s)
	return e == nil && len(b) == 32 && base64.RawURLEncoding.EncodeToString(b) == s
}
func associated(s, b login.Digest, exp time.Time) []byte {
	v := make([]byte, 0, 81)
	v = append(v, []byte("switchyard-login-v1")...)
	v = append(v, s[:]...)
	v = append(v, b[:]...)
	var t [8]byte
	binary.BigEndian.PutUint64(t[:], uint64(exp.UnixMicro()))
	return append(v, t[:]...)
}
func (s *Store) seal(tx login.Transaction, exp time.Time) ([]byte, error) {
	p, e := json.Marshal(secrets{tx.Nonce, tx.PKCEVerifier})
	if e != nil {
		return nil, ErrInvalid
	}
	n := make([]byte, s.aead.NonceSize())
	if _, e = io.ReadFull(rand.Reader, n); e != nil {
		return nil, ErrUnavailable
	}
	return s.aead.Seal(n, n, p, associated(tx.State, tx.Browser, exp)), nil
}
func (s *Store) open(state, browser login.Digest, exp time.Time, data []byte) (secrets, error) {
	var out secrets
	n := s.aead.NonceSize()
	if len(data) < n+s.aead.Overhead() || len(data) > maxSealedBytes {
		return out, ErrUnavailable
	}
	p, e := s.aead.Open(nil, data[:n], data[n:], associated(state, browser, exp))
	if e != nil {
		return out, ErrUnavailable
	}
	if e = json.Unmarshal(p, &out); e != nil || !validRandom(out.Nonce) || !validRandom(out.PKCE) {
		return secrets{}, ErrUnavailable
	}
	return out, nil
}
func validCtx(ctx context.Context, s *Store) bool {
	return ctx != nil && ctx.Err() == nil && s != nil && s.pool != nil && s.aead != nil
}
func rollback(tx pgx.Tx) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_ = tx.Rollback(ctx)
}

// lockMeta serializes all Create operations, which makes count + insertion an
// atomic global capacity decision across replicas. Every writer must use this
// contract; a database role that can bypass it invalidates the bound.
func lockMeta(ctx context.Context, tx pgx.Tx) (int, int, error) {
	var version, tc, sc int
	err := tx.QueryRow(ctx, `SELECT schema_version, transaction_capacity, session_capacity FROM switchyard_login.metadata WHERE singleton = true FOR UPDATE`).Scan(&version, &tc, &sc)
	if err != nil || version != schemaVersion || tc < 1 || tc > maxCapacity || sc < 1 || sc > maxCapacity {
		return 0, 0, ErrUnavailable
	}
	return tc, sc, nil
}
func commit(ctx context.Context, tx pgx.Tx) error {
	if err := tx.Commit(ctx); err != nil {
		return ErrUnavailable
	}
	return nil
}

// Create stores an encrypted, expiring login transaction. Cleanup is bounded;
// when quota remains full, cleanup is committed even though creation fails.
func (s *Store) Create(ctx context.Context, v login.Transaction) error {
	if !validCtx(ctx, s) {
		return ErrUnavailable
	}
	if v.State == (login.Digest{}) || v.Browser == (login.Digest{}) || !validRandom(v.Nonce) || !validRandom(v.PKCEVerifier) || v.ExpiresAt.IsZero() {
		return ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, operationTimeout)
	defer cancel()
	exp := v.ExpiresAt.UTC().Truncate(time.Microsecond)
	sealed, err := s.seal(v, exp)
	if err != nil {
		return err
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return ErrUnavailable
	}
	defer rollback(tx)
	cap, _, err := lockMeta(ctx, tx)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `DELETE FROM switchyard_login.transactions WHERE state IN (SELECT state FROM switchyard_login.transactions WHERE expires_at <= clock_timestamp() ORDER BY expires_at LIMIT $1)`, gcBatch)
	if err != nil {
		return ErrUnavailable
	}
	var count int
	var valid bool
	err = tx.QueryRow(ctx, `SELECT count(*), $1::timestamptz > clock_timestamp() AND $1::timestamptz <= clock_timestamp() + interval '15 minutes' FROM switchyard_login.transactions`, exp).Scan(&count, &valid)
	if err != nil {
		return ErrUnavailable
	}
	if !valid {
		return ErrInvalid
	}
	if count >= cap {
		if err = commit(ctx, tx); err != nil {
			return err
		}
		return ErrCapacity
	}
	_, err = tx.Exec(ctx, `INSERT INTO switchyard_login.transactions(state,browser,expires_at,secrets) VALUES($1,$2,$3,$4)`, v.State[:], v.Browser[:], exp, sealed)
	if err != nil {
		return ErrUnavailable
	}
	return commit(ctx, tx)
}

// Consume performs one matching, unexpired delete and never reinserts it.
// Its expiry comparison uses DB time after any row lock wait. A commit whose
// result is unknown returns an error; no caller may assume the state survived.
func (s *Store) Consume(ctx context.Context, state, browser login.Digest) (login.Transaction, error) {
	var out login.Transaction
	if !validCtx(ctx, s) {
		return out, ErrUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, operationTimeout)
	defer cancel()
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return out, ErrUnavailable
	}
	defer rollback(tx)
	// Serialize against all writers and metadata changes; DB time is checked
	// in a separate statement after locking, not before a possible lock wait.
	if _, _, err = lockMeta(ctx, tx); err != nil {
		return out, ErrUnavailable
	}
	var exists int
	err = tx.QueryRow(ctx, `SELECT 1 FROM switchyard_login.transactions WHERE state=$1 AND browser=$2 FOR UPDATE`, state[:], browser[:]).Scan(&exists)
	if errors.Is(err, pgx.ErrNoRows) {
		return out, login.ErrTransactionNotFound
	}
	if err != nil {
		return out, ErrUnavailable
	}
	var exp time.Time
	var data []byte
	err = tx.QueryRow(ctx, `DELETE FROM switchyard_login.transactions WHERE state=$1 AND browser=$2 AND expires_at > clock_timestamp() RETURNING expires_at, CASE WHEN octet_length(secrets) <= 2048 THEN secrets ELSE NULL END`, state[:], browser[:]).Scan(&exp, &data)
	if errors.Is(err, pgx.ErrNoRows) {
		return out, login.ErrTransactionNotFound
	}
	if err != nil {
		return out, ErrUnavailable
	}
	secret, err := s.open(state, browser, exp, data)
	// Corrupted entries are deleted, never returned and never restored.
	if err != nil {
		if commit(ctx, tx) != nil {
			return out, ErrUnavailable
		}
		return out, ErrUnavailable
	}
	if err = commit(ctx, tx); err != nil {
		return out, err
	}
	return login.Transaction{State: state, Browser: browser, ExpiresAt: exp, Nonce: secret.Nonce, PKCEVerifier: secret.PKCE}, nil
}

// CreateSession inserts a session digest and verified identity without storing
// the raw cookie. It does not authenticate the identity or grant permissions.
func (s *Store) CreateSession(ctx context.Context, v login.Session) error {
	if !validCtx(ctx, s) {
		return ErrUnavailable
	}
	if v.ID == (login.Digest{}) || v.ExpiresAt.IsZero() || !sessionIdentityValid(v.Identity) {
		return ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, operationTimeout)
	defer cancel()
	exp := v.ExpiresAt.UTC().Truncate(time.Microsecond)
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return ErrUnavailable
	}
	defer rollback(tx)
	_, cap, err := lockMeta(ctx, tx)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `DELETE FROM switchyard_login.sessions WHERE id IN (SELECT id FROM switchyard_login.sessions WHERE expires_at <= clock_timestamp() ORDER BY expires_at LIMIT $1)`, gcBatch)
	if err != nil {
		return ErrUnavailable
	}
	var count int
	var valid bool
	err = tx.QueryRow(ctx, `SELECT count(*), $1::timestamptz > clock_timestamp() AND $1::timestamptz <= clock_timestamp() + interval '24 hours' FROM switchyard_login.sessions`, exp).Scan(&count, &valid)
	if err != nil {
		return ErrUnavailable
	}
	if !valid {
		return ErrInvalid
	}
	if count >= cap {
		if err = commit(ctx, tx); err != nil {
			return err
		}
		return ErrCapacity
	}
	tag := s.sessionTag(v.ID, v.Identity, exp)
	_, err = tx.Exec(ctx, `INSERT INTO switchyard_login.sessions(id,issuer,subject,client_id,expires_at,auth_tag) VALUES($1,$2,$3,$4,$5,$6)`, v.ID[:], v.Identity.Issuer, v.Identity.Subject, v.Identity.ClientID, exp, tag[:])
	if err != nil {
		return ErrUnavailable
	}
	return commit(ctx, tx)
}

// SessionStore resolves the identical Create method name in the two login
// interfaces. It cannot be constructed for production independently of Store.
type SessionStore struct{ parent *Store }

var _ login.Sessions = (*SessionStore)(nil)

func (s *SessionStore) Create(ctx context.Context, v login.Session) error {
	if s == nil {
		return ErrUnavailable
	}
	return s.parent.CreateSession(ctx, v)
}
func (s *Store) Sessions() *SessionStore { return &SessionStore{parent: s} }
