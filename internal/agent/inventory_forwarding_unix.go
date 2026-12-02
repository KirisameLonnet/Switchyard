//go:build linux || freebsd

package agent

import (
	"slices"

	"switchyard/internal/domain"
)

type nativeForwardingSample struct {
	source, outgoing uint32
	sample           domain.InventoryForwardingSample
}

func projectNativeForwarding(rows []nativeForwardingSample, byIndex map[uint32]string) []domain.InventoryForwardingSample {
	if len(rows) == 0 {
		return nil
	}
	result := make([]domain.InventoryForwardingSample, 0, len(rows))
	for _, row := range rows {
		sample := row.sample
		sample.IngressID, sample.OutgoingID = byIndex[row.source], byIndex[row.outgoing]
		if sample.IngressID == "" || sample.OutgoingID == "" {
			return nil
		}
		result = append(result, sample)
	}
	slices.SortFunc(result, domain.CompareInventoryForwarding)
	for i := 1; i < len(result); i++ {
		if domain.CompareInventoryForwarding(result[i-1], result[i]) == 0 {
			return nil
		}
	}
	return result
}
