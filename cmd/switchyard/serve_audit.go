package main

import (
	"context"
	"log"
	"sync"
	"time"

	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

type auditProjectionSource interface {
	AuditProjectionBatch(context.Context, int64) ([]domain.AuditEvent, int64, error)
	AuditLegacyProjectionBatch(context.Context, string) ([]domain.AuditEvent, string, error)
}

func startAuditProjection(ctx context.Context, source auditProjectionSource, projection controller.AuditProjection) *sync.WaitGroup {
	var workers sync.WaitGroup
	workers.Go(func() {
		var after int64
		var legacyAfter string
		var failed, failedLegacy, legacyDone bool
		for ctx.Err() == nil {
			attempt, cancel := context.WithTimeout(ctx, 5*time.Second)
			events, next, err := source.AuditProjectionBatch(attempt, after)
			if err == nil {
				err = projection.ProjectAudit(attempt, events)
			}
			cancel()
			if err == nil {
				failed = false
				after = next
			} else if !failed && ctx.Err() == nil {
				log.Print("audit projection is unavailable, retrying")
				failed = true
			}
			moreLegacy := false
			if !legacyDone {
				attempt, cancel := context.WithTimeout(ctx, 5*time.Second)
				legacy, cursor, legacyErr := source.AuditLegacyProjectionBatch(attempt, legacyAfter)
				if legacyErr == nil {
					legacyErr = projection.ProjectAudit(attempt, legacy)
				}
				cancel()
				if legacyErr == nil {
					failedLegacy = false
					legacyAfter, legacyDone, moreLegacy = cursor, cursor == "", cursor != ""
				} else if !failedLegacy && ctx.Err() == nil {
					log.Print("legacy audit projection is unavailable, retrying")
					failedLegacy = true
				}
			}
			if moreLegacy || err == nil && len(events) > 0 {
				continue
			}
			timer := time.NewTimer(time.Second)
			select {
			case <-ctx.Done():
				timer.Stop()
			case <-timer.C:
			}
		}
	})
	return &workers
}
