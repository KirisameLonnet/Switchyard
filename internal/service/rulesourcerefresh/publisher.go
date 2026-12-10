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
}

func (p CommitPublisher) Preview(ctx context.Context, request controller.PreviewIntentRequest) (controller.PreviewIntentResult, error) {
	if p.Previewer == nil {
		return controller.PreviewIntentResult{}, controller.ErrServiceNotConfigured
	}
	return p.Previewer.Preview(ctx, request)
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
