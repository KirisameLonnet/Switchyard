package controller

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
)

type publicationFailure struct {
	errorType string
	// The summary comes from fixed program text, never from an error message.
	summary string
}

func (f *publicationFailure) Error() string { return ErrOutcomeUnknown.Error() }

func (f *publicationFailure) Unwrap() error { return ErrOutcomeUnknown }

// PublicationOutcomeUnknown carries a storage adapter's safe diagnostic without
// changing the returned error contract or retaining the original error text.
func PublicationOutcomeUnknown(errorType, summary string) error {
	return &publicationFailure{errorType: errorType, summary: summary}
}

func unknownPublicationCause(summary string, cause error) *publicationFailure {
	var known *publicationFailure
	if errors.As(cause, &known) {
		return known
	}
	errorType := "authority-result"
	switch {
	case errors.Is(cause, context.DeadlineExceeded):
		errorType = "deadline-exceeded"
	case errors.Is(cause, context.Canceled):
		errorType = "request-canceled"
	case cause != nil:
		errorType = fmt.Sprintf("%T", cause)
	}
	return &publicationFailure{errorType: errorType, summary: summary}
}

// LogPublicationOutcomeUnknown emits one warning before the release transport
// maps an uncertain publication to its public response.
func LogPublicationOutcomeUnknown(ctx context.Context, cause error) {
	diagnostic := unknownPublicationCause("the publication did not establish a verified result", cause)
	slog.WarnContext(ctx, "policy publication outcome is unknown", "error_type", diagnostic.errorType, "summary", diagnostic.summary)
}
