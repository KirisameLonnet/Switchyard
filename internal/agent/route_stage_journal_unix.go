//go:build linux || freebsd

package agent

import "strconv"

// The first assignment keeps its installed filenames. Later assignments
// retain every prior signed checkpoint even when the compiler reuses a step
// identity; attempt renewals within one assignment still share a checkpoint.
func routeStageJournalFile(prefix, step string, assignmentFence uint64) string {
	if assignmentFence == 1 {
		return prefix + step + ".json"
	}
	return prefix + "assignment-" + strconv.FormatUint(assignmentFence, 10) + "-" + step + ".json"
}
