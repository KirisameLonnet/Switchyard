package agent

import "switchyard/internal/observability"

// recordExternalConflict counts a detected external edit to a managed native
// object. The event is bounded and carries no interface or rule contents.
func recordExternalConflict() {
	observability.Event("agent", "external_conflict")
}
