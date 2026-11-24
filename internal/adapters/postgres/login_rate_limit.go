package postgres

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"net/netip"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	loginGlobalLimit  = 128
	loginSourceLimit  = 24
	loginAccountLimit = 8
)

type LoginRateLimit struct {
	pool   *pgxpool.Pool
	key    [sha256.Size]byte
	keyTag [sha256.Size]byte
}

func NewLoginRateLimit(pool *pgxpool.Pool, key []byte) (*LoginRateLimit, error) {
	if pool == nil || len(key) != sha256.Size {
		return nil, ErrInvalid
	}
	limit := &LoginRateLimit{pool: pool, key: [sha256.Size]byte(key)}
	limit.keyTag = limit.digest("binding", "")
	return limit, nil
}

func (l *LoginRateLimit) digest(scope, value string) [sha256.Size]byte {
	mac := hmac.New(sha256.New, l.key[:])
	_, _ = mac.Write([]byte("switchyard/login-rate/v1\x00" + scope + "\x00" + value))
	var digest [sha256.Size]byte
	copy(digest[:], mac.Sum(nil))
	return digest
}

func (l *LoginRateLimit) Ready(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, operationTimeout)
	defer cancel()
	var tag []byte
	err := l.pool.QueryRow(ctx, `SELECT key_tag FROM switchyard_identity.login_rate_state WHERE singleton = true`).Scan(&tag)
	if err != nil || tag != nil && !hmac.Equal(tag, l.keyTag[:]) {
		return ErrUnavailable
	}
	return nil
}

// Admit atomically reserves a login attempt from the installation, source
// and, for a password submission, account quotas. All replicas use the
// database clock and serialize admission through the installation row.
func (l *LoginRateLimit) Admit(ctx context.Context, source netip.Addr, account string) (bool, error) {
	if l == nil || ctx == nil || !source.IsValid() || source.Zone() != "" || len(account) > 64 {
		return false, ErrUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, operationTimeout)
	defer cancel()
	tx, err := l.pool.Begin(ctx)
	if err != nil {
		return false, ErrUnavailable
	}
	defer rollback(tx)

	var window int64
	var count int
	var tag []byte
	err = tx.QueryRow(ctx, `SELECT window_start, attempts, key_tag FROM switchyard_identity.login_rate_state
		WHERE singleton = true FOR UPDATE`).Scan(&window, &count, &tag)
	if err != nil || tag != nil && !hmac.Equal(tag, l.keyTag[:]) {
		return false, ErrUnavailable
	}
	var now int64
	err = tx.QueryRow(ctx, `SELECT floor(extract(epoch FROM clock_timestamp()))::bigint`).Scan(&now)
	if err != nil || now < window {
		return false, ErrUnavailable
	}
	if now-window >= 60 {
		if _, err := tx.Exec(ctx, `DELETE FROM switchyard_identity.login_rate_buckets`); err != nil {
			return false, ErrUnavailable
		}
		count = 0
		window = now
	}
	if count >= loginGlobalLimit {
		return false, nil
	}
	if ok, err := incrementLoginBucket(ctx, tx, 1, l.digest("source", source.Unmap().String()), loginSourceLimit); err != nil || !ok {
		return false, err
	}
	if account != "" {
		if ok, err := incrementLoginBucket(ctx, tx, 2, l.digest("account", account), loginAccountLimit); err != nil || !ok {
			return false, err
		}
	}
	_, err = tx.Exec(ctx, `UPDATE switchyard_identity.login_rate_state SET window_start = $1, attempts = $2, key_tag = $3
		WHERE singleton = true`, window, count+1, l.keyTag[:])
	if err != nil {
		return false, ErrUnavailable
	}
	if err := commit(ctx, tx); err != nil {
		return false, err
	}
	return true, nil
}

func incrementLoginBucket(ctx context.Context, tx pgx.Tx, scope int, key [sha256.Size]byte, limit int) (bool, error) {
	var count int
	err := tx.QueryRow(ctx, `INSERT INTO switchyard_identity.login_rate_buckets AS bucket (scope,bucket,attempts)
		VALUES ($1,$2,1) ON CONFLICT (scope,bucket) DO UPDATE SET attempts = bucket.attempts + 1
		WHERE bucket.attempts < $3 RETURNING attempts`, scope, key[:], limit).Scan(&count)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, ErrUnavailable
	}
	return true, nil
}
