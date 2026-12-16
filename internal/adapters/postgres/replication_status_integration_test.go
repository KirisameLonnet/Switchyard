//go:build switchyard_isolated_test

package postgres

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"switchyard/internal/service/accountreplication"
)

// TestReplicationStatusIntegration is driven by
// deploy/postgres/two-site/verify-two-site.sh, which prepares two disposable
// PostgreSQL 18 instances. Without that script's environment it is skipped.
// SWITCHYARD_TWO_SITE_PHASE is "healthy", "conflict" or "interrupted"; the test
// waits until the monitor reports the matching verdict (three
// consecutive Healthy verdicts for "healthy", which spans the two-cycle
// divergence window). SWITCHYARD_TWO_SITE_PEER_DSN, when set, enables the row
// comparison against the peer.
func TestReplicationStatusIntegration(t *testing.T) {
	dsn, name, phase := os.Getenv("SWITCHYARD_TWO_SITE_DSN"), os.Getenv("SWITCHYARD_TWO_SITE_SUBSCRIPTION"), os.Getenv("SWITCHYARD_TWO_SITE_PHASE")
	if dsn == "" || name == "" || phase == "" {
		t.Skip("two-site PostgreSQL environment is not configured")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	source, err := NewReplicationStatus(pool, name)
	if err != nil {
		t.Fatal(err)
	}
	monitor := accountreplication.NewMonitor(name, source, time.Second)
	if peerDSN := os.Getenv("SWITCHYARD_TWO_SITE_PEER_DSN"); peerDSN != "" {
		peer, err := pgxpool.New(ctx, peerDSN)
		if err != nil {
			t.Fatal(err)
		}
		defer peer.Close()
		comparer, err := NewReplicationCompare(pool, peer, name)
		if err != nil {
			t.Fatal(err)
		}
		monitor.WithComparer(comparer)
	}
	want := map[string]accountreplication.Verdict{
		"healthy":     accountreplication.Healthy,
		"conflict":    accountreplication.Conflict,
		"interrupted": accountreplication.Interrupted,
	}
	wantVerdict, known := want[phase]
	if !known {
		t.Fatalf("unknown phase %q", phase)
	}
	need, streak := 1, 0
	if phase == "healthy" {
		need = 3
	}
	var got accountreplication.Verdict
	for ctx.Err() == nil {
		if got, err = monitor.Check(ctx); err != nil {
			t.Fatal(err)
		}
		if got == wantVerdict {
			if streak++; streak >= need {
				return
			}
		} else {
			streak = 0
		}
		time.Sleep(time.Second)
	}
	t.Fatalf("verdict %s, want %s", got, wantVerdict)
}
