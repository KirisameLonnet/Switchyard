package etcd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"go.etcd.io/etcd/api/v3/v3rpc/rpctypes"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"switchyard/internal/controller"
)

func TestPublicationStorageFailureClassifiesCauseWithoutErrorText(t *testing.T) {
	for _, tt := range []struct {
		errorType, detail string
		cause             error
	}{
		{"etcd-transaction-limit", "etcd rejected the transaction operation count", rpctypes.ErrTooManyOps},
		{"etcd-request-size-limit", "etcd rejected the request size", rpctypes.ErrGRPCRequestTooLarge},
		{"etcd-storage-quota", "etcd rejected the write because the storage quota was exhausted", rpctypes.ErrNoSpace},
		{"etcd-timeout", "etcd reported that the storage request timed out", rpctypes.ErrGRPCTimeout},
		{"deadline-exceeded", "the storage call exceeded its deadline", context.DeadlineExceeded},
		{"request-canceled", "the storage call was canceled", context.Canceled},
		{"grpc-Unavailable", "the storage RPC failed", status.Error(codes.Unavailable, "private RPC details")},
		{"writer-fence-unavailable", "the independent writer fence could not be verified", ErrWriterClosed},
	} {
		t.Run(tt.errorType, func(t *testing.T) {
			var events bytes.Buffer
			previous := slog.Default()
			slog.SetDefault(slog.New(slog.NewJSONHandler(&events, nil)))
			t.Cleanup(func() { slog.SetDefault(previous) })
			err := publicationStorageFailure("commit publication transaction", fmt.Errorf("private backend hint: %w", tt.cause))
			if !errors.Is(err, controller.ErrOutcomeUnknown) || err.Error() != controller.ErrOutcomeUnknown.Error() {
				t.Fatalf("unexpected error contract: %v", err)
			}
			controller.LogPublicationOutcomeUnknown(t.Context(), err)
			var event map[string]string
			if err := json.Unmarshal(events.Bytes(), &event); err != nil {
				t.Fatal(err)
			}
			if event["error_type"] != tt.errorType || event["summary"] != "commit publication transaction: "+tt.detail ||
				strings.Contains(events.String(), "private") {
				t.Fatalf("unexpected diagnostic: %v", event)
			}
		})
	}
}
