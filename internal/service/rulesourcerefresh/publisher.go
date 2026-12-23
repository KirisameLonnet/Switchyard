package rulesourcerefresh

import (
	"context"

	"switchyard/internal/controller"
)

// CommitPublisher adapts the existing preview and commit controllers. It adds
// no write path: each call is the same authorized, CAS-checked flow an
// operator edit uses, only with the control-plane service actor.
type CommitPublisher struct {
	Previewer *controller.PreviewIntentService
	Commits   *controller.CommitService
	// Preparer optionally drives native node preflight when Preview reports
	// native-preparation-required (for example on OpenWrt DNS/fw4 policies).
	Preparer func(context.Context, controller.PreviewIntentRequest) error
	// SyncDraft optionally advances the saved policy-package draft after a
	// clean propagation publish so the console never displays a stale draft.
	SyncDraft func(context.Context, FollowingPolicy, []byte, string) error
}

func (p CommitPublisher) Preview(ctx context.Context, request controller.PreviewIntentRequest) (controller.PreviewIntentResult, error) {
	if p.Previewer == nil {
		return controller.PreviewIntentResult{}, controller.ErrServiceNotConfigured
	}
	return previewWithPreparation(ctx, p.Previewer.Preview, p.Preparer, request)
}

func previewWithPreparation(ctx context.Context, preview func(context.Context, controller.PreviewIntentRequest) (controller.PreviewIntentResult, error),
	preparer func(context.Context, controller.PreviewIntentRequest) error, request controller.PreviewIntentRequest,
) (controller.PreviewIntentResult, error) {
	result, err := preview(ctx, request)
	if err == nil || preparer == nil {
		return result, err
	}
	diagnostic, ok := controller.CompilationRejectionDiagnostic(err)
	if !ok || diagnostic.Code != "native-preparation-required" {
		return result, err
	}
	if prepErr := preparer(ctx, request); prepErr != nil {
		return controller.PreviewIntentResult{}, prepErr
	}
	return preview(ctx, request)
}

func (p CommitPublisher) SyncPolicyDraft(ctx context.Context, policy FollowingPolicy, content []byte, actor string) error {
	if p.SyncDraft == nil {
		return nil
	}
	return p.SyncDraft(ctx, policy, content, actor)
}

func (p CommitPublisher) SubmitPolicy(ctx context.Context, request controller.CommitRequest) (controller.CommitResult, error) {
	if p.Commits == nil {
		return controller.CommitResult{}, controller.ErrServiceNotConfigured
	}
	return p.Commits.Submit(ctx, request)
}

func (p CommitPublisher) PreviewObjectLibrary(ctx context.Context, request controller.PreviewIntentRequest) (controller.ObjectLibraryPreview, error) {
	if p.Commits == nil {
		return controller.ObjectLibraryPreview{}, controller.ErrServiceNotConfigured
	}
	return p.Commits.PreviewObjectLibrary(ctx, request)
}

func (p CommitPublisher) SubmitObjectLibrary(ctx context.Context, request controller.CommitRequest) (controller.CommitResult, error) {
	if p.Commits == nil {
		return controller.CommitResult{}, controller.ErrServiceNotConfigured
	}
	return p.Commits.SubmitObjectLibrary(ctx, request)
}
