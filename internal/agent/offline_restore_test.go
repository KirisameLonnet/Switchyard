//go:build linux

package agent

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
	"switchyard/internal/platform/linuxnft"
)

func TestOfflineRestoreRefusesTamperedActivationSignature(t *testing.T) {
	scope, executor, key := offlineRestoreUnitFixture(t)
	step := compiler.StagedRouteStepID(compiler.StagedRouteScope{
		RouteScope: compiler.RouteScope{NodeID: scope.NodeID, NamespaceID: scope.NamespaceID}, Platform: compiler.RoutePlatformLinux,
	}, domain.ActivateIngress)
	permit := offlineRestorePermit(scope, step, 1, "")
	binding, err := routedDigest(executor)
	if err != nil {
		t.Fatal(err)
	}
	record := linuxActivationRecord{Intent: linuxActivationIntent{Schema: linuxActivationSchema, Permit: permit,
		Projection: []byte(`{"tampered":true}`), Binding: binding, BatchID: strings.Repeat("1", 64),
		HoldID: strings.Repeat("2", 64), HoldDigest: strings.Repeat("3", 64), Before: 1,
		EgressDigest: strings.Repeat("4", 64), ReturnDigest: strings.Repeat("5", 64)},
		Signature: base64.RawURLEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))}
	journal, err := openNodeJournalRaw(executor.JournalDirectory)
	if err != nil {
		t.Fatal(err)
	}
	if err := journal.writeRecord(linuxActivationFile(permit), routeStageJournalLimit, record); err != nil {
		journal.close()
		t.Fatal(err)
	}
	journal.close()
	if _, _, err := executor.readLinuxOfflineActivation(mustOfflineJournal(t, executor), scope, key); !errors.Is(err, ErrJournal) {
		t.Fatalf("tampered node signature was not refused: %v", err)
	}
}

func TestOfflineRestoreRefusesMissingCursorTarget(t *testing.T) {
	scope, executor, key := offlineRestoreUnitFixture(t)
	step := compiler.StagedRouteStepID(compiler.StagedRouteScope{
		RouteScope: compiler.RouteScope{NodeID: scope.NodeID, NamespaceID: scope.NamespaceID}, Platform: compiler.RoutePlatformLinux,
	}, domain.ActivateIngress)
	permit := offlineRestorePermit(scope, step, 2, strings.Repeat("a", 64))
	journal, err := openNodeJournalRaw(executor.JournalDirectory)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeLinuxStageCursor(journal, permit, key); err != nil {
		journal.close()
		t.Fatal(err)
	}
	journal.close()
	journal = mustOfflineJournal(t, executor)
	defer journal.close()
	if _, _, err := executor.readLinuxOfflineActivation(journal, scope, key); !errors.Is(err, ErrLinuxOfflineNoArtifact) {
		t.Fatalf("missing fenced activation was not reported as absent: %v", err)
	}
}

func TestOfflineRestoreMarkerRequiresNodeSignature(t *testing.T) {
	scope, executor, key := offlineRestoreUnitFixture(t)
	step := compiler.StagedRouteStepID(compiler.StagedRouteScope{
		RouteScope: compiler.RouteScope{NodeID: scope.NodeID, NamespaceID: scope.NamespaceID}, Platform: compiler.RoutePlatformLinux,
	}, domain.ActivateIngress)
	permit := offlineRestorePermit(scope, step, 1, "")
	proof, err := domain.SignRouteStageReceipt(domain.RouteStageReceipt{SchemaVersion: domain.RouteStageReceiptVersion,
		Permit: permit, ObservedAt: time.Now().UTC().Format(time.RFC3339Nano),
		ObservationDigest: strings.Repeat("6", 64), JournalDigest: strings.Repeat("7", 64)}, key)
	if err != nil {
		t.Fatal(err)
	}
	record := linuxActivationRecord{Intent: linuxActivationIntent{Permit: permit}, Receipt: &proof}
	journal, err := openNodeJournalRaw(executor.JournalDirectory)
	if err != nil {
		t.Fatal(err)
	}
	native := linuxnft.RoutedNFTObservation{}
	native.Forwarding.Digest = strings.Repeat("8", 64)
	native.Prerouting.Digest = strings.Repeat("9", 64)
	if err := executor.writeLinuxOfflineRestoreMarker(journal, record, native, linuxOfflineRestoreRecord{}, key); err != nil {
		journal.close()
		t.Fatal(err)
	}
	journal.close()
	marker, found := executor.OfflineRestoreMarker(scope, key)
	if !found || marker.Permit.OperationID != permit.OperationID || marker.GuardDigest != strings.Repeat("8", 64) {
		t.Fatalf("valid marker was not read: %+v %v", marker, found)
	}
	marker.Signature = base64.RawURLEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
	journal = mustOfflineJournal(t, executor)
	if err := journal.writeRecord(linuxOfflineRestoreFile, routeStageJournalLimit, marker); err != nil {
		journal.close()
		t.Fatal(err)
	}
	journal.close()
	if _, found := executor.OfflineRestoreMarker(scope, key); found {
		t.Fatal("tampered offline restore marker was accepted")
	}
}

func offlineRestoreUnitFixture(t *testing.T) (domain.NodeRecoveryScope, RoutedExecutor, ed25519.PrivateKey) {
	t.Helper()
	scope := domain.NodeRecoveryScope{TenantID: "tenant", NodeID: "router", NamespaceID: "root"}
	directory := filepath.Join(t.TempDir(), "journal")
	if err := os.Mkdir(directory, 0700); err != nil {
		t.Fatal(err)
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	lease := linuxnft.BlockLease{TenantID: scope.TenantID, NodeID: scope.NodeID, Namespace: scope.NamespaceID,
		Device: 1, Inode: 1, LeaseID: "leased", Table: "t", Chain: "c", HookChain: "h"}
	return scope, RoutedExecutor{JournalDirectory: directory, NFTPath: "/usr/sbin/nft",
		Leases: linuxnft.RoutedLease{Prerouting: lease, Forwarding: lease}}, key
}

func offlineRestorePermit(scope domain.NodeRecoveryScope, step string, fence uint64, predecessor string) domain.RouteStagePermit {
	assignment := domain.RouteStageAssignment{Scope: scope, Platform: "linux", AuthorityID: "authority", Epoch: "epoch-1",
		AuthorityGeneration: 1, Fence: fence, Release: domain.RouteStageRelease{ResourceID: "policy",
			WorkID: "work-" + strings.Repeat("a", 64), Revision: fence, InputGeneration: fence,
			PlanHash: strings.Repeat("b", 64), ArtifactDigest: strings.Repeat("c", 64)},
		ProjectedArtifactDigest: strings.Repeat("d", 64), PredecessorDigest: predecessor}
	if predecessor != "" {
		assignment.ExpectedRevision = 1
	}
	return domain.RouteStagePermit{SchemaVersion: domain.RouteStagePermitVersion, Assignment: assignment,
		Target: domain.RouteStageIdentity{Scope: scope, Platform: "linux", StepID: step, Stage: domain.ActivateIngress,
			ProgramDigest: strings.Repeat("e", 64)},
		AttemptFence: 1, OperationID: "offline-op",
		IssuedAt:  time.Now().Add(-time.Minute).UTC().Format(time.RFC3339Nano),
		ExpiresAt: time.Now().Add(time.Minute).UTC().Format(time.RFC3339Nano)}
}

func mustOfflineJournal(t *testing.T, executor RoutedExecutor) *nodeJournal {
	t.Helper()
	journal, err := openNodeJournalRaw(executor.JournalDirectory)
	if err != nil {
		t.Fatal(err)
	}
	return journal
}
