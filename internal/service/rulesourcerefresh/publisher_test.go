package rulesourcerefresh

import (
	"context"
	"errors"
	"testing"

	"switchyard/internal/compiler"
	"switchyard/internal/controller"
)

func TestPreviewWithPreparationRetriesAfterNativePreflight(t *testing.T) {
	previews, preps := 0, 0
	previewFn := func(_ context.Context, _ controller.PreviewIntentRequest) (controller.PreviewIntentResult, error) {
		previews++
		if previews == 1 {
			return controller.PreviewIntentResult{}, controller.RejectCompilation(compiler.CompileDiagnostic{
				Code: "native-preparation-required", Field: "capabilities", Details: "prepare first",
			})
		}
		return controller.PreviewIntentResult{PlanHash: "abc123"}, nil
	}
	prepFn := func(_ context.Context, _ controller.PreviewIntentRequest) error {
		preps++
		return nil
	}
	result, err := previewWithPreparation(context.Background(), previewFn, prepFn, controller.PreviewIntentRequest{
		TenantID: "lonnet", ResourceID: "wrtdorm-policy", ExpectedRevision: 7,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.PlanHash != "abc123" || previews != 2 || preps != 1 {
		t.Fatalf("got hash=%q previews=%d preps=%d", result.PlanHash, previews, preps)
	}
}

func TestPreviewWithPreparationSkipsOtherRejections(t *testing.T) {
	preps := 0
	wantErr := controller.RejectCompilation(compiler.CompileDiagnostic{
		Code: "unsupported-capability", Field: "capabilities", Details: "nope",
	})
	_, err := previewWithPreparation(context.Background(),
		func(context.Context, controller.PreviewIntentRequest) (controller.PreviewIntentResult, error) {
			return controller.PreviewIntentResult{}, wantErr
		},
		func(context.Context, controller.PreviewIntentRequest) error {
			preps++
			return nil
		},
		controller.PreviewIntentRequest{},
	)
	if !errors.Is(err, controller.ErrPlanRejected) || preps != 0 {
		t.Fatalf("got err=%v preps=%d", err, preps)
	}
}
