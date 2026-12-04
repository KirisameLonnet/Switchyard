//go:build linux

package agent

import (
	"testing"
	"time"

	"switchyard/internal/domain"
)

func TestOpenWrtReadinessSampleRequiresTheSameAssignmentAndFreshTime(t *testing.T) {
	capture := time.Now().UTC()
	assignment := domain.RouteStageAssignment{
		Scope: domain.NodeRecoveryScope{TenantID: "tenant", NodeID: "wrt", NamespaceID: "root"}, Fence: 1,
		ProjectedArtifactDigest: "projection",
	}
	sample := OpenWrtReadinessSample{assignment: assignment, digest: "native-evidence", at: capture}
	replaced := assignment
	replaced.Fence++
	changed := assignment
	changed.ProjectedArtifactDigest = "different-projection"
	if !sample.reusable(assignment, capture.Add(5*time.Second)) || sample.reusable(replaced, capture) ||
		sample.reusable(changed, capture) || sample.reusable(assignment, capture.Add(8*time.Second)) ||
		sample.reusable(assignment, capture.Add(-time.Second)) {
		t.Fatal("shared native readiness escaped its original assignment or sample time")
	}
}
