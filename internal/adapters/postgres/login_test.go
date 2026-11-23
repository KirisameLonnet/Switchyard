package postgres

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"switchyard/internal/auth/login"
	oidc "switchyard/internal/auth/oidc"
)

func TestProductionDisabled(t *testing.T) {
	if s, e := NewProduction(); s != nil || !errors.Is(e, ErrProductionDisabled) {
		t.Fatal("production construction must fail")
	}
	if _, e := newStore(nil, make([]byte, 32)); !errors.Is(e, ErrInvalid) {
		t.Fatal("nil pool accepted")
	}
}

func privateSocketTmpfs(mountinfo string) bool {
	for _, line := range strings.Split(mountinfo, "\n") {
		parts := strings.SplitN(line, " - ", 2)
		if len(parts) != 2 {
			continue
		}
		before, after := strings.Fields(parts[0]), strings.Fields(parts[1])
		if len(before) >= 5 && len(after) >= 1 && before[3] == "/" && before[4] == "/switchyard-socket" && after[0] == "tmpfs" {
			return true
		}
	}
	return false
}

// This test is only run by copying a static test binary into our specifically
// created --network none container. It has no configurable address or DSN and
// will not execute on a host or container with any non-loopback interface.
func TestIsolatedPostgres(t *testing.T) {
	if os.Getenv("SWITCHYARD_ISOLATED_PG_ICS432") != "only-network-none-v1" {
		t.Skip("requires dedicated isolated test container")
	}
	if _, e := os.Stat("/.dockerenv"); e != nil {
		t.Fatal("not in isolated container")
	}
	dbName := os.Getenv("SWITCHYARD_ISOLATED_DB")
	if !regexp.MustCompile(`^switchyard_[0-9a-f]{32}$`).MatchString(dbName) {
		t.Fatal("invalid isolated database name")
	}
	marker, e := os.ReadFile("/tmp/switchyard-icsm432-marker")
	if e != nil || string(marker) != dbName {
		t.Fatal("dedicated container marker absent")
	}
	mounts, e := os.ReadFile("/proc/self/mountinfo")
	if e != nil || !privateSocketTmpfs(string(mounts)) {
		t.Fatal("dedicated socket tmpfs absent")
	}
	stat, e := os.Lstat("/switchyard-socket/.s.PGSQL.5432")
	if e != nil || stat.Mode()&os.ModeSocket == 0 {
		t.Fatal("dedicated socket absent")
	}
	ifaces, e := net.Interfaces()
	if e != nil {
		t.Fatal(e)
	}
	for _, i := range ifaces {
		if i.Flags&net.FlagLoopback == 0 {
			t.Fatal("container is not network-isolated")
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	pool, e := pgxpool.New(ctx, "host=/switchyard-socket port=5432 user=postgres dbname="+dbName+" sslmode=disable pool_max_conns=20")
	if e != nil {
		t.Fatal(e)
	}
	defer pool.Close()
	if e = pool.Ping(ctx); e != nil {
		t.Fatal("isolated database unavailable")
	}
	_, e = pool.Exec(ctx, `CREATE SCHEMA switchyard_login;
 CREATE TABLE switchyard_login.metadata(singleton boolean PRIMARY KEY CHECK(singleton), schema_version integer NOT NULL, transaction_capacity integer NOT NULL, session_capacity integer NOT NULL);
 INSERT INTO switchyard_login.metadata VALUES(true,1,2,2);
	CREATE TABLE switchyard_login.transactions(state bytea PRIMARY KEY CHECK(octet_length(state)=32), browser bytea NOT NULL CHECK(octet_length(browser)=32), expires_at timestamptz NOT NULL, secrets bytea NOT NULL CONSTRAINT secrets_size_check CHECK(octet_length(secrets)<=2048));
 CREATE TABLE switchyard_login.sessions(id bytea PRIMARY KEY CHECK(octet_length(id)=32), issuer text NOT NULL, subject text NOT NULL, client_id text NOT NULL, expires_at timestamptz NOT NULL);`)
	if e != nil {
		t.Fatal("isolated schema initialization failed")
	}
	key := bytes.Repeat([]byte{7}, 32)
	s, e := newStore(pool, key)
	if e != nil {
		t.Fatal(e)
	}
	randText := func() string {
		b := make([]byte, 32)
		if _, e := rand.Read(b); e != nil {
			t.Fatal(e)
		}
		return base64.RawURLEncoding.EncodeToString(b)
	}
	txValue := func() login.Transaction {
		var a, b login.Digest
		_, _ = rand.Read(a[:])
		_, _ = rand.Read(b[:])
		return login.Transaction{State: a, Browser: b, Nonce: randText(), PKCEVerifier: randText(), ExpiresAt: time.Now().Add(2 * time.Minute)}
	}
	const workers = 16
	values := make([]login.Transaction, workers)
	for i := range values {
		values[i] = txValue()
	}
	results := make(chan int, workers)
	var wg sync.WaitGroup
	for i := range values {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			e := s.Create(ctx, values[i])
			if e == nil {
				results <- i
			} else if errors.Is(e, ErrCapacity) {
				results <- -1
			} else {
				results <- -2
			}
		}(i)
	}
	wg.Wait()
	close(results)
	var winners []int
	for i := range results {
		if i == -2 {
			t.Fatal("create failed unexpectedly")
		}
		if i >= 0 {
			winners = append(winners, i)
		}
	}
	if len(winners) != 2 {
		t.Fatalf("capacity exceeded: %d", len(winners))
	}
	first := values[winners[0]]
	var encrypted []byte
	e = pool.QueryRow(ctx, `SELECT secrets FROM switchyard_login.transactions WHERE state=$1`, first.State[:]).Scan(&encrypted)
	if e != nil || bytes.Contains(encrypted, []byte(first.Nonce)) || bytes.Contains(encrypted, []byte(first.PKCEVerifier)) {
		t.Fatal("transaction secrets not protected")
	}
	wrong := first.Browser
	wrong[0] ^= 0xff
	if _, e = s.Consume(ctx, first.State, wrong); !errors.Is(e, login.ErrTransactionNotFound) {
		t.Fatal("wrong browser accepted")
	}
	outcome := make(chan bool, workers)
	wg = sync.WaitGroup{}
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			v, e := s.Consume(ctx, first.State, first.Browser)
			outcome <- e == nil && v.Nonce == first.Nonce && v.PKCEVerifier == first.PKCEVerifier
		}()
	}
	wg.Wait()
	close(outcome)
	successes := 0
	for ok := range outcome {
		if ok {
			successes++
		}
	}
	if successes != 1 {
		t.Fatalf("consume successes: %d", successes)
	}
	// The second record expires under the database clock and is reclaimed.
	second := values[winners[1]]
	_, e = pool.Exec(ctx, `UPDATE switchyard_login.transactions SET expires_at=clock_timestamp()-interval '1 second' WHERE state=$1`, second.State[:])
	if e != nil {
		t.Fatal(e)
	}
	fresh := txValue()
	if e = s.Create(ctx, fresh); e != nil {
		t.Fatal("expired capacity not reclaimed")
	}
	// Tampering with binding invalidates AEAD and consumes the corrupt row.
	tampered := fresh.Browser
	tampered[0] ^= 0xff
	_, e = pool.Exec(ctx, `UPDATE switchyard_login.transactions SET browser=$1 WHERE state=$2`, tampered[:], fresh.State[:])
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.Consume(ctx, fresh.State, tampered); !errors.Is(e, ErrUnavailable) {
		t.Fatal("tampered associated data accepted")
	}
	if _, e = s.Consume(ctx, fresh.State, tampered); !errors.Is(e, login.ErrTransactionNotFound) {
		t.Fatal("tampered record restored")
	}
	// Wrong key cannot decrypt; no plaintext is returned.
	bad := txValue()
	if e = s.Create(ctx, bad); e != nil {
		t.Fatal(e)
	}
	wrongKey, e := newStore(pool, bytes.Repeat([]byte{8}, 32))
	if e != nil {
		t.Fatal(e)
	}
	if _, e = wrongKey.Consume(ctx, bad.State, bad.Browser); !errors.Is(e, ErrUnavailable) {
		t.Fatal("wrong key accepted")
	}
	// Simulate a corrupt/legacy row after removing the schema guard. Consume
	// must reject it without transmitting the oversized bytea to the client.
	oversized := txValue()
	if e = s.Create(ctx, oversized); e != nil {
		t.Fatal(e)
	}
	_, e = pool.Exec(ctx, `ALTER TABLE switchyard_login.transactions DROP CONSTRAINT secrets_size_check`)
	if e != nil {
		t.Fatal(e)
	}
	_, e = pool.Exec(ctx, `UPDATE switchyard_login.transactions SET secrets=convert_to(repeat('x',1048576),'UTF8') WHERE state=$1`, oversized.State[:])
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.Consume(ctx, oversized.State, oversized.Browser); !errors.Is(e, ErrUnavailable) {
		t.Fatal("oversized ciphertext accepted")
	}
	if _, e = s.Consume(ctx, oversized.State, oversized.Browser); !errors.Is(e, login.ErrTransactionNotFound) {
		t.Fatal("oversized record restored")
	}
	_, e = pool.Exec(ctx, `ALTER TABLE switchyard_login.transactions ADD CONSTRAINT secrets_size_check CHECK(octet_length(secrets)<=2048)`)
	if e != nil {
		t.Fatal(e)
	}
	// Hold the quota lock until after expiry; time must be checked after waiting.
	expiring := txValue()
	expiring.ExpiresAt = time.Now().Add(400 * time.Millisecond)
	if e = s.Create(ctx, expiring); e != nil {
		t.Fatal(e)
	}
	lock, e := pool.Begin(ctx)
	if e != nil {
		t.Fatal(e)
	}
	_, e = lock.Exec(ctx, `SELECT 1 FROM switchyard_login.metadata WHERE singleton=true FOR UPDATE`)
	if e != nil {
		t.Fatal(e)
	}
	consumed := make(chan error, 1)
	go func() { _, e := s.Consume(ctx, expiring.State, expiring.Browser); consumed <- e }()
	time.Sleep(600 * time.Millisecond)
	if e = lock.Commit(ctx); e != nil {
		t.Fatal(e)
	}
	if e = <-consumed; !errors.Is(e, login.ErrTransactionNotFound) {
		t.Fatal("accepted transaction after waiting past expiry")
	}
	// A client with no deadline is still bounded while another transaction
	// holds the quota lock; an earlier caller deadline remains authoritative.
	lock, e = pool.Begin(ctx)
	if e != nil {
		t.Fatal(e)
	}
	_, e = lock.Exec(ctx, `SELECT 1 FROM switchyard_login.metadata WHERE singleton=true FOR UPDATE`)
	if e != nil {
		t.Fatal(e)
	}
	started := time.Now()
	if e = s.Create(context.Background(), txValue()); !errors.Is(e, ErrUnavailable) {
		t.Fatal("blocked create succeeded")
	}
	if time.Since(started) > operationTimeout+2*time.Second {
		t.Fatal("database operation exceeded deadline")
	}
	short, cancelShort := context.WithTimeout(context.Background(), 100*time.Millisecond)
	started = time.Now()
	e = s.Create(short, txValue())
	cancelShort()
	if !errors.Is(e, ErrUnavailable) || time.Since(started) > time.Second {
		t.Fatal("short caller deadline ignored")
	}
	if e = lock.Rollback(ctx); e != nil {
		t.Fatal(e)
	}
	// A bounded cleanup batch must commit even if more expired rows remain
	// than fit in a single batch; the next attempt can make progress.
	_, e = pool.Exec(ctx, `DELETE FROM switchyard_login.transactions`)
	if e != nil {
		t.Fatal(e)
	}
	_, e = pool.Exec(ctx, `INSERT INTO switchyard_login.transactions(state,browser,expires_at,secrets) SELECT decode(md5(i::text)||md5('state-'||i::text),'hex'), decode(repeat('00',32),'hex'), clock_timestamp()-interval '1 second', decode('00','hex') FROM generate_series(1,258) AS i`)
	if e != nil {
		t.Fatal("isolated cleanup fixture failed")
	}
	progress := txValue()
	if e = s.Create(ctx, progress); !errors.Is(e, ErrCapacity) {
		t.Fatal("expected bounded cleanup and temporary full capacity")
	}
	if e = s.Create(ctx, progress); e != nil {
		t.Fatal("cleanup failed to make progress")
	}
	// Session IDs are already digests; capacity is independently enforced.
	var id1, id2, id3 login.Digest
	_, _ = rand.Read(id1[:])
	_, _ = rand.Read(id2[:])
	_, _ = rand.Read(id3[:])
	session := login.Session{ID: id1, Identity: oidc.Identity{Issuer: "https://issuer.test", Subject: "user", ClientID: "client"}, ExpiresAt: time.Now().Add(time.Hour)}
	if e = s.Sessions().Create(ctx, session); e != nil {
		t.Fatal("session creation failed")
	}
	if e = s.Sessions().Create(ctx, session); !errors.Is(e, ErrUnavailable) {
		t.Fatal("duplicate session accepted")
	}
	session.ID = id2
	if e = s.Sessions().Create(ctx, session); e != nil {
		t.Fatal(e)
	}
	session.ID = id3
	if e = s.Sessions().Create(ctx, session); !errors.Is(e, ErrCapacity) {
		t.Fatal("session capacity exceeded")
	}
	_, e = pool.Exec(ctx, `UPDATE switchyard_login.sessions SET expires_at=clock_timestamp()-interval '1 second' WHERE id=$1`, id1[:])
	if e != nil {
		t.Fatal(e)
	}
	if e = s.Sessions().Create(ctx, session); e != nil {
		t.Fatal("session capacity not reclaimed")
	}
	canceled, cancelEarly := context.WithCancel(ctx)
	cancelEarly()
	if e = s.Create(canceled, txValue()); !errors.Is(e, ErrUnavailable) {
		t.Fatal("canceled create accepted")
	}
	if _, e = s.Consume(canceled, progress.State, progress.Browser); !errors.Is(e, ErrUnavailable) {
		t.Fatal("canceled consume accepted")
	}
	if e = s.Sessions().Create(canceled, session); !errors.Is(e, ErrUnavailable) {
		t.Fatal("canceled session accepted")
	}
	_, e = pool.Exec(ctx, `UPDATE switchyard_login.metadata SET schema_version=2`)
	if e != nil {
		t.Fatal(e)
	}
	if e = s.Create(ctx, txValue()); !errors.Is(e, ErrUnavailable) {
		t.Fatal("unknown schema accepted")
	}
}
