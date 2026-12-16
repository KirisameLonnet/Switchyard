//go:build linux

package etcd

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/domain"
	"switchyard/internal/sitereplication"
)

// copyReplicated moves every key the replication rules class as replicated
// intent from one site's intent etcd to the other, byte for byte, which is
// what the replicator leaves at the receiver.
func copyReplicated(t *testing.T, from, to inventoryAuthorityFixture) []string {
	t.Helper()
	got, err := from.primary.Get(from.ctx, from.root+"/", clientv3.WithPrefix())
	if err != nil {
		t.Fatal(err)
	}
	var copied []string
	for _, kv := range got.Kvs {
		relative := strings.TrimPrefix(string(kv.Key), from.root+"/")
		if sitereplication.Classify(sitereplication.IntentRules, relative).Class == sitereplication.Local {
			continue
		}
		key := to.root + "/" + relative
		if have, err := to.primary.Get(to.ctx, key); err != nil || len(have.Kvs) == 1 && string(have.Kvs[0].Value) == string(kv.Value) {
			if err != nil {
				t.Fatal(err)
			}
			continue // the replicator writes only what differs
		}
		if _, err := to.primary.Put(to.ctx, key, string(kv.Value)); err != nil {
			t.Fatal(err)
		}
		copied = append(copied, relative)
	}
	return copied
}

func TestEnrollmentRecognisedAtPeerSiteOnlyThroughReplicatedTrust(t *testing.T) {
	a := newInventoryAuthorityFixtureForAuthority(t, "authority-a", "router", 30*time.Second)
	b := newInventoryAuthorityFixtureForAuthority(t, "authority-b", "router", 30*time.Second)
	const actor = "enrollment-admin"
	tenant := a.scope.TenantID
	fence := publishEnrollmentGrant(t, a, actor)
	spec := domain.NodeEnrollmentSpec{TenantID: tenant, Alias: "Dorm relay", NamespaceID: "root", Platform: domain.NodeEnrollmentLinux, OperationID: uuid.NewString()}
	hash := strings.Repeat("a", 64)
	created, _, err := a.store.CreateNodeEnrollment(a.ctx, actor, fence, spec, hash)
	if err != nil {
		t.Fatal(err)
	}
	receiptKey, signingKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	digest, issue, err := newEnrollmentTestIssuer(t).PrepareCSR(enrollmentTestCSR(t))
	if err != nil {
		t.Fatal(err)
	}
	enrolled, err := a.store.RedeemNodeEnrollment(a.ctx, tenant, created.ID, hash, spec.Platform, base64.RawURLEncoding.EncodeToString(receiptKey), digest, issue)
	if err != nil {
		t.Fatal(err)
	}
	fingerprint := enrolled.CurrentCertificate.SHA256()

	copied := copyReplicated(t, a, b)
	if len(copied) < 2 {
		t.Fatalf("enrollment and certificate index were not classed as replicated: %v", copied)
	}
	// Enrollment facts reached B, but B has no trust record yet.
	if _, err := b.store.LookupEnrolledNodeCertificate(b.ctx, fingerprint); !errors.Is(err, domain.ErrNodeEnrollmentDenied) {
		t.Fatalf("peer enrollment accepted without trust: %v", err)
	}

	// An operator at A records B as trusted and the other way round; the
	// records replicate as intent.
	trustA := domain.SiteTrust{Version: domain.SiteTrustVersion, SiteID: "site-a", AuthorityID: "authority-a"}
	if err := b.store.PutSiteTrust(b.ctx, "site-b", trustA); err != nil {
		t.Fatal(err)
	}
	// A record naming an unrelated authority does not help.
	other := domain.SiteTrust{Version: domain.SiteTrustVersion, SiteID: "site-c", AuthorityID: "authority-c"}
	if err := b.store.PutSiteTrust(b.ctx, "site-b", other); err != nil {
		t.Fatal(err)
	}
	got, err := b.store.LookupEnrolledNodeCertificate(b.ctx, fingerprint)
	if err != nil || got.ID != enrolled.ID || got.Scope != enrolled.Scope {
		t.Fatalf("trusted peer enrollment not recognised: %v", err)
	}
	// Served at B: B seals the peer enrollment under its own epoch, then the
	// node's signed inventory is accepted and its route stage lookups get past
	// enrollment (no assignment has been issued yet).
	obs := b.observation(t, uuid.NewString(), "", 1, time.Now()).Observation
	obs.Scope.NodeRecoveryScope = enrolled.Scope
	proof, err := domain.SignInventoryObservation(obs, signingKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.store.RecordEnrolledInventoryObservation(b.ctx, fingerprint, proof); err != nil {
		t.Fatalf("peer-enrolled node not served at B: %v", err)
	}
	if _, err := b.store.EnrolledRouteStageStore(b.ctx, enrolled.Scope, fingerprint); !errors.Is(err, domain.ErrRouteStageNotIssued) {
		t.Fatalf("peer-enrolled node did not reach the route stage lookup: %v", err)
	}
	// Peer-issued enrollments never reach the operations that rewrite state or
	// sign under B's own epoch.
	if _, _, err := b.store.nodeEnrollmentForCertificate(b.ctx, fingerprint); !errors.Is(err, domain.ErrNodeEnrollmentDenied) {
		t.Fatalf("peer enrollment reached an epoch-bound path: %v", err)
	}
	if _, err := b.store.RotateEnrolledNodeCertificate(b.ctx, fingerprint, strings.Repeat("c", 64), issue); !errors.Is(err, domain.ErrNodeEnrollmentDenied) {
		t.Fatalf("peer enrollment rotated at the wrong site: %v", err)
	}

	// Revoking the trust record withdraws recognition.
	revoked := trustA
	revoked.Revoked = true
	if err := b.store.PutSiteTrust(b.ctx, "site-b", revoked); err != nil {
		t.Fatal(err)
	}
	if _, err := b.store.LookupEnrolledNodeCertificate(b.ctx, fingerprint); !errors.Is(err, domain.ErrNodeEnrollmentDenied) {
		t.Fatalf("revoked trust still recognised: %v", err)
	}
	if _, err := b.store.EnrolledRouteStageStore(b.ctx, enrolled.Scope, fingerprint); !errors.Is(err, domain.ErrNodeEnrollmentDenied) {
		t.Fatalf("revoked trust still served: %v", err)
	}
	if err := b.store.PutSiteTrust(b.ctx, "site-b", trustA); err != nil {
		t.Fatal(err)
	}
	if _, err := b.store.LookupEnrolledNodeCertificate(b.ctx, fingerprint); err != nil {
		t.Fatalf("restored trust not recognised: %v", err)
	}

	// Retirement at A rewrites the enrollment as disabled; once that
	// replicates, B refuses the node too.
	preview, err := a.store.PreviewNodeRetirement(a.ctx, enrolled.Scope, actor, fence)
	if err != nil || preview.PlanDigest == "" {
		t.Fatalf("preview: %+v %v", preview, err)
	}
	if err := a.store.RetireNode(a.ctx, domain.NodeRetirementRequest{Scope: enrolled.Scope, PlanDigest: preview.PlanDigest, OperationID: "retire-dorm-relay"}, actor, fence); err != nil {
		t.Fatal(err)
	}
	copyReplicated(t, a, b)
	if _, err := b.store.LookupEnrolledNodeCertificate(b.ctx, fingerprint); !errors.Is(err, domain.ErrNodeEnrollmentDenied) {
		t.Fatalf("node retired at the peer site still accepted: %v", err)
	}
	// The trust record at A's side also survives copying back (it is intent).
	keys, err := b.store.TrustedAuthorityPublicKeys(b.ctx)
	if err != nil || len(keys) != 0 {
		t.Fatalf("unexpected keys %v %v", keys, err)
	}
}

func TestSiteTrustRejectsSelfAndMalformedRecords(t *testing.T) {
	b := newInventoryAuthorityFixtureForAuthority(t, "authority-b", "router", 30*time.Second)
	key, _, _ := ed25519.GenerateKey(rand.Reader)
	encoded := base64.RawURLEncoding.EncodeToString(key)
	good := domain.SiteTrust{Version: domain.SiteTrustVersion, SiteID: "site-a", AuthorityID: "authority-a", AuthorityPublicKeys: []string{encoded}}
	for name, trust := range map[string]domain.SiteTrust{
		"self authority": {Version: domain.SiteTrustVersion, SiteID: "site-a", AuthorityID: "authority-b"},
		"bad key":        {Version: domain.SiteTrustVersion, SiteID: "site-a", AuthorityID: "authority-a", AuthorityPublicKeys: []string{"nope"}},
		"no version":     {SiteID: "site-a", AuthorityID: "authority-a"},
	} {
		if err := b.store.PutSiteTrust(b.ctx, "site-b", trust); !errors.Is(err, domain.ErrSiteTrustInvalid) {
			t.Fatalf("%s accepted: %v", name, err)
		}
	}
	if err := b.store.PutSiteTrust(b.ctx, "site-a", good); !errors.Is(err, domain.ErrSiteTrustInvalid) {
		t.Fatalf("trust record for the local site accepted: %v", err)
	}
	if err := b.store.PutSiteTrust(b.ctx, "site-b", good); err != nil {
		t.Fatal(err)
	}
	keys, err := b.store.TrustedAuthorityPublicKeys(b.ctx)
	if err != nil || len(keys) != 1 || keys[0] != encoded {
		t.Fatalf("trust set: %v %v", keys, err)
	}
	// A hand-edited, non-canonical record grants nothing.
	if _, err := b.primary.Put(b.ctx, siteTrustKey(b.root, "site-z"), `{"version":"switchyard.site-trust.v1","siteId":"site-z","authorityId":"x"} `); err != nil {
		t.Fatal(err)
	}
	if trusted, _, err := b.store.TrustedPeerAuthority(b.ctx, "x"); err != nil || trusted {
		t.Fatalf("malformed record trusted: %v %v", trusted, err)
	}
}
